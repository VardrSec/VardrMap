"""Associate a retained run for evidence recovery without changing execution authority."""

import hmac
import json
import secrets
from datetime import datetime, timezone
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError

import execution_control as control
import job_run_requests
from models import ApiKey, OrdinaryClaimEvidence, OrdinaryRecoveryAssociation


MAX_PROOF_SECONDS = 300


class InstallationProof(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key_id: UUID
    binding: str = Field(pattern=r"^[0-9a-f]{64}$")
    expires_at: int = Field(strict=True, ge=1)
    mac: str = Field(pattern=r"^[0-9a-f]{64}$")


class RecoveryRequest(control.ControlRequest):
    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    installation: InstallationProof


class SelectedRunClaim(control.ClaimControl):
    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")


def active_contact(db, owner, binding):
    return db.query(ApiKey).filter_by(
        github_id=owner, scope="contact", installation_binding=binding, revoked_at=None, contact_operation=None,
    )


def _ordinary_owner(job, execution):
    return (not job.authorization_contract_required and not job.managed_approval_id
            and execution.owner == job.owner_github_id == job.engagement.owner_github_id)


def _receipt(row, request_id=None):
    return {
        "job_id": row.job_id,
        "engagement_id": row.engagement_id,
        "binding": row.installation_binding,
        "run_id": row.run_id,
        "association_sha256": row.association_sha256,
        **({"request_id": request_id} if request_id is not None else {}),
    }


def bind_selected_run(db, job, owner, binding, run_id):
    """Bind the exact launch in the transaction that issues its owned lease."""
    request_id = job_run_requests.persisted_id(db, job, owner)
    if request_id is None:
        raise HTTPException(404, "Run request unavailable")
    db.flush()
    row = OrdinaryRecoveryAssociation(
        job_id=job.id, engagement_id=job.program_id, installation_binding=binding,
        run_id=run_id, association_sha256=secrets.token_hex(32),
    )
    db.add(row)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(409, "Run already has an evidence association") from exc
    return _receipt(row, request_id)


def verified_installation(db, job, owner, origin, proof):
    contact = active_contact(db, owner, proof.binding).filter_by(id=str(proof.key_id)).with_for_update().first()
    now = int(datetime.now(timezone.utc).timestamp())
    if contact is None or not now < proof.expires_at <= now + MAX_PROOF_SECONDS:
        return None
    message = json.dumps([
        "vardrsec-ordinary-recovery-v1", str(proof.key_id), proof.binding, owner,
        origin, job.program_id, job.id, proof.expires_at,
    ], ensure_ascii=True, separators=(",", ":")).encode("ascii")
    expected = hmac.digest(bytes.fromhex(contact.key_hash), message, "sha256").hex()
    return contact if hmac.compare_digest(proof.mac, expected) else None


def associate(db, job, execution, body, request_headers):
    if not _ordinary_owner(job, execution):
        raise HTTPException(404, "Ordinary recovery unavailable")
    proof = body.installation
    if verified_installation(db, job, execution.owner, execution.origin, proof) is None:
        raise HTTPException(404, "Ordinary recovery unavailable")

    # The existing control path locked the engagement, job and execution.
    request_id = job_run_requests.persisted_id(db, job, execution.owner)
    if request_id is None or (request_headers and request_headers != [request_id]):
        raise HTTPException(404, "Ordinary recovery unavailable")
    echoed_request_id = request_id if request_headers else None

    row = db.get(OrdinaryRecoveryAssociation, job.id)
    if row is not None:
        if (row.engagement_id, row.installation_binding, row.run_id) != (job.program_id, proof.binding, body.run_id):
            raise HTTPException(409, "Ordinary recovery association conflicts with the retained record")
        return _receipt(row, echoed_request_id)
    if db.get(OrdinaryClaimEvidence, job.id) is not None:
        raise HTTPException(409, "The original claim already has an Ordinary evidence association")
    if job.status != "running" or control.observed_state(execution) != "active":
        raise HTTPException(409, "Ordinary recovery association requires a current owned execution")

    row = OrdinaryRecoveryAssociation(
        job_id=job.id, engagement_id=job.program_id, installation_binding=proof.binding,
        run_id=body.run_id, association_sha256=secrets.token_hex(32),
    )
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Ordinary recovery association conflicts with the retained record") from None
    return _receipt(row, echoed_request_id)


def _association(db, job):
    row = db.get(OrdinaryRecoveryAssociation, job.id)
    return row if row is not None and row.engagement_id == job.program_id else None


def _stop_matches(row, stop, state):
    return row is not None and stop.outcome == state and (
        stop.run_id, stop.association_sha256
    ) == (row.run_id, row.association_sha256)


def _retained_stop(row, state):
    if row is None or row.stop_receipt is None:
        return None
    try:
        stop = control.OrdinaryStopReceipt.model_validate(row.stop_receipt)
    except ValueError:
        return None
    return stop.model_dump() if _stop_matches(row, stop, state) else None


def finish_stop(db, job, execution, body):
    row = _association(db, job) if _ordinary_owner(job, execution) else None
    retained = _retained_stop(row, execution.state)
    if body.stop is None:
        if (row is not None and execution.state not in control.TERMINAL_STATES
                and (body.outcome == "cancelled" or (
                    body.outcome == "failed" and control.observed_state(execution) in {"cancel_requested", "uncertain"}
                ))):
            raise HTTPException(409, "The original Ordinary run requires a confirmed Stop receipt")
        return retained
    if (not _stop_matches(row, body.stop, body.outcome)
            or job_run_requests.persisted_id(db, job, execution.owner) is None):
        raise HTTPException(409, "Stop receipt does not match the original Ordinary run")
    supplied = body.stop.model_dump()
    if execution.state in control.TERMINAL_STATES:
        if retained != supplied:
            raise HTTPException(409, "Stop receipt conflicts with the retained outcome")
    else:
        row.stop_receipt = supplied
    return supplied


def observe(db, job, execution, user, request):
    if user["github_id"] != execution.owner or not _ordinary_owner(job, execution):
        return None
    local_owner = user.get("auth_method") == "local" and user.get("scope") == "full"
    authorization = request.headers.get("authorization", "")
    runner_owner = authorization.startswith("Bearer vmap_") and control.principal(request) == execution.principal_hash
    if not (local_owner or runner_owner):
        return None
    row = _association(db, job)
    request_id = job_run_requests.persisted_id(db, job, execution.owner)
    state = control.observed_state(execution)
    if request_id is None and row is None:
        return None
    details = {}
    if row is not None and request_id is not None:
        details["ordinary_execution"] = _receipt(row, request_id)
        stop = _retained_stop(row, state)
        if stop is not None:
            details["stop"] = stop
    if state == "cancelled" and "stop" not in details:
        details.update(state="uncertain", termination_confirmed=False)
    elif local_owner and "ordinary_execution" in details and state in control.TERMINAL_STATES:
        link = recovery_link(db, row, execution.owner)
        if link is not None:
            details.update(ordinary_request_id=request_id, ordinary_journal_recovery=link)
    return details


def recovery_link(db, row, owner):
    observed = control.now()
    contacts = active_contact(db, owner, row.installation_binding)
    contact = contacts.filter(ApiKey.contact_ordinary_review_expires > observed).first()
    if contact is None:
        return None
    return {
        **_receipt(row),
        "observed_at": observed.replace(tzinfo=timezone.utc).isoformat(),
        "expires_at": contact.contact_ordinary_review_expires.replace(tzinfo=timezone.utc).isoformat(),
    }
