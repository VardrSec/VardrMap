"""Track evidence for an independently authorized plain claim."""

import hashlib
import json
import os
import secrets

from pydantic import BaseModel, ConfigDict, Field, UUID4, ValidationError
from sqlalchemy.exc import IntegrityError

import job_run_requests
import ordinary_recovery
import provenance
from models import OrdinaryClaimEvidence


class ClaimEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(pattern=r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")
    engagement_id: UUID4
    run_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    installation_hint: str = Field(pattern=r"^[0-9a-f]{64}$")


def full_origin(request):
    # Full pins the HTTPS scheme at its trusted proxy. The original Host must
    # identify the Runner endpoint on the port configured for this install.
    url = request.url
    allowed = {origin.strip() for origin in os.getenv("ALLOWED_ORIGINS", "").split(",")}
    try:
        port = url.port or 443
    except ValueError:
        return None
    if url.scheme != "https" or url.netloc != f"vardrsec.localhost:{port}":
        return None
    if f"https://localhost:{port}" not in allowed:
        return None
    return f"https://vardrsec.localhost:{port}/backend"


def record(db, job, owner, request, started_at, upload_token_hash):
    headers = request.headers.getlist("X-Vardr-Ordinary-Evidence")
    if len(headers) != 1 or len(headers[0]) > 2048 or job.started_at is not None:
        return None
    if owner != job.owner_github_id or not request.headers.get("authorization", "").startswith("Bearer vmap_"):
        return None
    try:
        claim = ClaimEvidence.model_validate_json(headers[0])
    except ValidationError:
        return None
    if str(claim.engagement_id) != job.program_id or owner != job.engagement.owner_github_id:
        return None
    if job_run_requests.persisted_id(db, job, owner) != claim.request_id:
        return None
    origin = full_origin(request)
    if origin is None:
        return None
    if db.get(OrdinaryClaimEvidence, job.id) is not None:
        return None

    # The hint selects an installation. The private journal authenticates it later.
    binding = claim.installation_hint
    nonce = secrets.token_hex(32)
    message = json.dumps([
        "vardrsec-ordinary-claim-evidence-v1", claim.request_id, job.id, job.program_id,
        origin, binding, claim.run_id, nonce,
    ], ensure_ascii=True, separators=(",", ":")).encode("ascii")
    digest = hashlib.sha256(message).hexdigest()

    row = OrdinaryClaimEvidence(
        job_id=job.id,
        request_id=claim.request_id,
        engagement_id=job.program_id,
        owner=owner,
        origin=origin,
        started_at=started_at,
        upload_token_hash=upload_token_hash,
        installation_binding=binding,
        run_id=claim.run_id,
        association_sha256=digest,
    )
    try:
        with db.begin_nested():
            db.add(row)
            db.flush()
    except IntegrityError:
        # Another claim already owns this association. Leave the ordinary
        # claim intact and omit the optional evidence receipt.
        return None
    return {
        "request_id": row.request_id,
        "job_id": row.job_id,
        "engagement_id": row.engagement_id,
        "binding": row.installation_binding,
        "run_id": row.run_id,
        "association_sha256": row.association_sha256,
        "claim_nonce": nonce,
    }


def record_transition(db, job, status, upload_token, completed_at):
    if job.status != "running" or not provenance.claim_token_matches(job, upload_token):
        return
    row = db.get(OrdinaryClaimEvidence, job.id)
    if row is None or row.released or row.terminal_status is not None:
        return
    if (row.started_at != job.started_at or row.upload_token_hash != job.upload_token_hash
            or row.engagement_id != job.program_id or row.owner != job.owner_github_id):
        return
    if status == "pending":
        row.released = True
    elif status in {"done", "failed"}:
        row.terminal_status = status
        row.terminal_at = completed_at


def observe(db, job, user):
    if (user.get("auth_method") != "local" or user.get("scope") != "full"
            or user["github_id"] != job.owner_github_id or job.engagement.owner_github_id != job.owner_github_id
            or job.authorization_contract_required or job.managed_approval_id):
        return None
    row = db.get(OrdinaryClaimEvidence, job.id)
    if (row is None or row.released or row.owner != job.owner_github_id or row.engagement_id != job.program_id
            or row.started_at != job.started_at or job.status == "pending"
            or (job.status == "running" and row.upload_token_hash != job.upload_token_hash)):
        return None
    if job_run_requests.persisted_id(db, job, row.owner) != row.request_id:
        return None
    receipt = {
        "job_id": job.id,
        "origin": row.origin,
        "state": "uncertain",
        "status": job.status,
        "termination_confirmed": False,
        "ordinary_claim_observed": True,
        "ordinary_evidence_verification": "local-journal-v1",
        "ordinary_request_id": row.request_id,
        "ordinary_run_id": row.run_id,
    }
    if row.terminal_at is not None and row.terminal_at == job.completed_at and row.terminal_status == job.status:
        receipt["state"] = "completed" if row.terminal_status == "done" else "failed"
        link = ordinary_recovery.recovery_link(db, row, row.owner)
        if link is not None:
            receipt["ordinary_journal_recovery"] = link
    return receipt
