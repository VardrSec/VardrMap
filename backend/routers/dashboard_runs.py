"""Development-only browser-to-installation handoff; no generic Runner key."""
import hashlib
from datetime import timezone
import secrets
from datetime import timedelta
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy import and_, or_
from sqlalchemy.orm import Session, aliased

import dashboard_run_authority as authority
import execution_control as control
import job_run_requests
import local_auth
import managed_authority
from db import get_db
from deps import require_engagement_owner, require_full_scope
from models import ApiKey, AuditLog, DashboardRunAuthority, Engagement, ScanJob
from routers.local_diagnostics import _host_contact

router = APIRouter(tags=["dashboard-run"])


class DashboardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    binding: str = Field(pattern=r"^[a-f0-9]{64}$")
    snapshot_hash: str = Field(pattern=r"^[a-f0-9]{64}$")


@router.post("/engagements/{program_id}/jobs/{job_id}/dashboard-run")
def authorize_dashboard_run(program_id: UUID, job_id: UUID, body: DashboardRequest,
                            request: Request, response: Response, user=Depends(require_full_scope),
                            db: Session = Depends(get_db)):
    control.no_store(response)
    if not authority.enabled() or user.get("auth_method") != "local":
        raise authority.unavailable()
    owner = user["github_id"]
    managed_authority.begin_write(db)
    engagement = db.query(Engagement).filter_by(id=str(program_id), owner_github_id=owner).with_for_update().first()
    job = db.query(ScanJob).filter_by(
        id=str(job_id), program_id=str(program_id), owner_github_id=owner,
        status="pending", started_at=None,
    ).with_for_update().first()
    contact = db.query(ApiKey).filter_by(
        scope="contact", github_id=owner, installation_binding=body.binding,
        revoked_at=None, contact_operation=None,
    ).filter(ApiKey.contact_dashboard_dispatch_expires > control.now()).first()
    if engagement is None or job is None or contact is None:
        raise authority.unavailable()
    if job.queued_by is not None and job.queued_by != owner:
        raise authority.unavailable()
    require_engagement_owner(engagement, user)
    if db.get(DashboardRunAuthority, job.id) is not None:
        raise HTTPException(409, "Dashboard authorization already recorded; inspect the original job")
    commitment, _ = authority.snapshot(db, job, engagement)
    if commitment != body.snapshot_hash:
        raise HTTPException(409, "Dashboard job or scope changed; review the current selection")
    now = control.now()
    grant = DashboardRunAuthority(
        job_id=job.id, engagement_id=engagement.id, owner_id=owner, contact_id=contact.id,
        binding=body.binding, session_hash=local_auth.digest(request.cookies.get(local_auth.COOKIE_NAME, "")),
        snapshot_hash=commitment, requested_at=now,
        start_expires_at=now + timedelta(seconds=authority.START_SECONDS),
    )
    if authority.active_session(db, grant).first() is None:
        raise authority.unavailable()
    audit = db.query(AuditLog).filter(*job_run_requests.exact_request(job.id, engagement.id, owner)).one_or_none()
    if audit is None:
        db.add(AuditLog(id=job_run_requests.request_id(job.id), github_id=owner, action="request_run",
                        resource_type="scan_job", resource_id=job.id, program_id=engagement.id, timestamp=now))
    db.add(grant)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Dashboard authorization already recorded") from None
    return {"job_id": str(job_id), "profile": authority.PROFILE, "state": "authorized",
            "expires_at": grant.start_expires_at.isoformat() + "Z"}


@router.post("/installation/dashboard-run/next")
def redeem_dashboard_run(response: Response, contact: ApiKey = Depends(_host_contact),
                         db: Session = Depends(get_db)):
    """Deliver a single bounded token once; never reissue after a lost reply."""
    control.no_store(response)
    if not authority.enabled():
        raise authority.unavailable()
    managed_authority.begin_write(db)
    # Retire failed dependencies without requiring a separate legacy queue poll.
    parent = aliased(ScanJob)
    failed = db.query(ScanJob, DashboardRunAuthority).join(
        DashboardRunAuthority, DashboardRunAuthority.job_id == ScanJob.id,
    ).outerjoin(parent, and_(parent.id == ScanJob.depends_on,
                             parent.program_id == ScanJob.program_id)).filter(
        DashboardRunAuthority.contact_id == contact.id,
        DashboardRunAuthority.pipeline.is_(True), ScanJob.status == "pending",
        ScanJob.depends_on.isnot(None),
        or_(parent.id.is_(None), parent.status == "failed"),
    ).all()
    for job, blocked in failed:
        job.status = "failed"
        job.completed_at = control.now()
        job.error_message = "upstream pipeline stage failed or is unavailable"
        blocked.start_expires_at = control.now()
    grant = db.query(DashboardRunAuthority).join(
        ScanJob, ScanJob.id == DashboardRunAuthority.job_id,
    ).outerjoin(parent, and_(parent.id == ScanJob.depends_on,
                             parent.program_id == ScanJob.program_id)).filter(
        DashboardRunAuthority.contact_id == contact.id,
        DashboardRunAuthority.binding == contact.installation_binding,
        DashboardRunAuthority.owner_id == contact.github_id,
        DashboardRunAuthority.redeemed_at.is_(None),
        DashboardRunAuthority.start_expires_at > control.now(), ScanJob.status == "pending",
             or_(ScanJob.depends_on.is_(None), parent.status == "done")).order_by(
        DashboardRunAuthority.requested_at, DashboardRunAuthority.job_id,
    ).first()
    if grant is None:
        changed = db.query(ApiKey).filter_by(
            id=contact.id, key_hash=contact.key_hash, scope="contact", revoked_at=None,
            contact_operation=None, installation_binding=contact.installation_binding,
        ).update({ApiKey.contact_dashboard_dispatch_expires: control.now() + timedelta(seconds=30)},
                 synchronize_session=False)
        if changed != 1:
            raise authority.unavailable()
        db.commit()
        return {"launch": None}
    try:
        if grant.pipeline and grant.snapshot_hash == "0" * 64:
            engagement = db.query(Engagement).filter_by(id=grant.engagement_id).one()
            job = db.query(ScanJob).filter_by(id=grant.job_id).one()
            grant.snapshot_hash = authority.snapshot(db, job, engagement, pipeline=True)[0]
        _, target = authority.validate_start(db, grant, lock=True)
    except HTTPException:
        # An invalid, unredeemed selection must not starve later valid jobs.
        # Retire it without issuing a token or opening a replay path.
        grant.start_expires_at = control.now()
        if grant.pipeline:
            job = db.get(ScanJob, grant.job_id)
            job.status = "failed"
            job.completed_at = control.now()
            job.error_message = "Pipeline stage could not start under the current scope or testing window"
        db.commit()
        return {"launch": None}
    token = authority.TOKEN_PREFIX + secrets.token_urlsafe(32)
    now = control.now()
    changed = db.query(DashboardRunAuthority).filter_by(
        job_id=grant.job_id, contact_id=contact.id, redeemed_at=None,
    ).filter(DashboardRunAuthority.start_expires_at > now).update({
        DashboardRunAuthority.redeemed_at: now,
        DashboardRunAuthority.token_hash: hashlib.sha256(token.encode()).hexdigest(),
        DashboardRunAuthority.token_expires_at: now + timedelta(hours=1),
    }, synchronize_session=False)
    if changed != 1:
        raise authority.unavailable()
    audit = db.query(AuditLog).filter(*job_run_requests.exact_request(
        grant.job_id, grant.engagement_id, grant.owner_id,
    )).one()
    launch = {"job_id": grant.job_id, "engagement_id": grant.engagement_id, "binding": grant.binding,
              "requested_at": audit.timestamp.replace(tzinfo=timezone.utc).isoformat(), "profile": authority.PROFILE,
              "key": token, "target": target}
    db.query(ApiKey).filter_by(id=contact.id).update({ApiKey.contact_dashboard_dispatch_expires: None}, synchronize_session=False)
    db.commit()
    return {"launch": launch}
