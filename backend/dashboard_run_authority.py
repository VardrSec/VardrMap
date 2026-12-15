"""Explicit, installation-bound dashboard launch authority (development candidate).

The existing request_run audit event is never an execution grant. This profile
remains disabled until the complete installed launch path is qualified.
"""
import hashlib
import json
import os
import re
from datetime import timedelta

from fastapi import HTTPException

import enforcement
import execution_control as control
import policy
from models import ApiKey, DashboardRunAuthority, Engagement, LocalSession, ScanJob

PROFILE = "dashboard-httpx/1"
START_SECONDS = 120
# Pilot is intentionally bounded; other tool profiles need their own validation.
TOKEN_PREFIX = "vmap_dashboard_"


def enabled():
    return os.getenv("VARDRMAP_DASHBOARD_RUN_AUTHORITY") == "1"


def unavailable():
    return HTTPException(404, "Dashboard execution authority unavailable", headers={"Cache-Control": "no-store"})


def active_contact(db, grant):
    return db.query(ApiKey).filter_by(
        id=grant.contact_id, github_id=grant.owner_id, scope="contact",
        installation_binding=grant.binding, revoked_at=None, contact_operation=None,
    )


def active_session(db, grant):
    import local_auth
    instant = control.now()
    return db.query(LocalSession).filter(
        LocalSession.token_hash == grant.session_hash,
        LocalSession.user_id == grant.owner_id,
        LocalSession.expires_at > instant,
        LocalSession.last_seen_at > instant - local_auth.IDLE_LIFETIME,
    )


def snapshot(db, job, engagement):
    """Conservative initial profile: one concrete hostname, no custom options."""
    if (engagement.max_request_rate is not None or engagement.concurrency_limit is not None
            or engagement.target_limit is not None or engagement.duration_limit is not None
            or job.tool_type != "httpx" or job.target_source != "scope" or job.config
            or job.authorization_contract_required or job.managed_approval_id
            or job.depends_on or job.owner_github_id != engagement.owner_github_id):
        raise HTTPException(409, "Job is outside the dashboard execution pilot")
    candidate = enforcement.build_input(engagement, job.tool_type, db)
    if not policy.evaluate_engagement(candidate).allowed:
        raise HTTPException(403, "Current engagement authorization required")
    if policy.evaluate_window(candidate) is not None:
        raise HTTPException(403, "Current testing window required")
    targets = sorted({r.value for r in candidate.scope_rules if not r.excluded})
    if (len(targets) != 1 or any(r.excluded or r.kind != "domain" for r in candidate.scope_rules)
            or not re.fullmatch(
        r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}", targets[0]
    ) or not policy.evaluate_scope(candidate, targets[0]).allowed):
        raise HTTPException(409, "Pilot requires exactly one permitted hostname")
    auth = candidate.authorization
    payload = {
        "profile": PROFILE, "job": job.id, "engagement": engagement.id,
        "owner": job.owner_github_id, "target": targets[0],
        "rules": sorted((r.value, r.kind, r.excluded) for r in candidate.scope_rules),
        "engagement_status": candidate.engagement_status,
        "engagement_type": candidate.engagement_type,
        "revision": engagement.managed_authority_revision,
        "max_request_rate": engagement.max_request_rate,
        "authorization": None if auth is None else [
            auth.status, str(auth.window_start), str(auth.window_end),
            sorted(auth.permitted_capabilities),
        ],
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest(), targets[0]


def validate_start(db, grant, *, lock=False):
    """Revalidate before redemption and again under the claim transaction."""
    if not enabled() or grant is None or grant.start_expires_at <= control.now():
        raise unavailable()
    contacts, sessions = active_contact(db, grant), active_session(db, grant)
    if lock:
        contacts, sessions = contacts.with_for_update(), sessions.with_for_update()
    if contacts.first() is None or sessions.first() is None:
        raise unavailable()
    rows = db.query(Engagement).filter_by(id=grant.engagement_id, owner_github_id=grant.owner_id)
    if lock:
        rows = rows.with_for_update()
    engagement = rows.populate_existing().first()
    job = db.query(ScanJob).filter_by(
        id=grant.job_id, program_id=grant.engagement_id, owner_github_id=grant.owner_id,
        status="pending", started_at=None,
    ).populate_existing().first()
    if engagement is None or job is None:
        raise unavailable()
    digest, target = snapshot(db, job, engagement)
    if digest != grant.snapshot_hash:
        raise unavailable()
    return job, target


def route_allowed(method, route, params, grant):
    """Deny all non-enumerated routes, even if they accept legacy Runner keys."""
    job = params.get("job_id") == grant.job_id
    eng = params.get("program_id") == grant.engagement_id
    if route == "/engagements/{program_id}/jobs/{job_id}/ordinary-launch/{binding}":
        return method in {"GET", "POST"} and job and eng and params.get("binding") == grant.binding
    if route == "/engagements/{program_id}/scope":
        return method == "GET" and eng
    if route == "/engagements/{program_id}/imports":
        return method == "POST" and eng
    if route == "/runner/heartbeat":
        return method == "POST"
    if route == "/jobs/{job_id}/execution":
        return method == "GET" and job
    return method == "POST" and job and route in {
        "/jobs/{job_id}/events", "/jobs/{job_id}/control", "/jobs/{job_id}/execution-finish",
    }


def resolve(token, request, db):
    if not enabled() or not re.fullmatch(r"vmap_dashboard_[a-zA-Z0-9_-]{43}", token):
        raise unavailable()
    grant = db.query(DashboardRunAuthority).filter_by(
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
    ).first()
    if (grant is None or grant.redeemed_at is None or grant.token_expires_at is None or grant.token_expires_at <= control.now()
            or active_contact(db, grant).first() is None
            or not route_allowed(request.method, getattr(request.scope.get("route"), "path", ""),
                                 request.path_params, grant)):
        raise unavailable()
    return {"github_id": grant.owner_id, "scope": "runner", "dashboard_job_id": grant.job_id}


def still_current(db, grant, job):
    """Do not renew or declare success after authorization or scope changed."""
    if grant is None or active_session(db, grant).first() is None or active_contact(db, grant).first() is None:
        return False
    try:
        return snapshot(db, job, job.engagement)[0] == grant.snapshot_hash
    except HTTPException:
        return False
