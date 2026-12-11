"""Validate engagement ownership and link each execution to its observed inventory."""
import hashlib
import hmac

from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

from models import JobResultLink, ScanJob


_IMPORT_TOOLS = {"httpx": {"httpx", "subfinder", "dnsx"}}


def claim_token_matches(job: ScanJob, token: str | None) -> bool:
    expected = job.upload_token_hash
    return bool(expected and token and len(token) <= 100 and hmac.compare_digest(
        expected, hashlib.sha256(token.encode()).hexdigest()
    ))


def require_claim_token(job: ScanJob, token: str | None) -> None:
    if not claim_token_matches(job, token):
        raise HTTPException(
            status_code=403,
            detail={"reason": "job_claim_token_required", "message": "Valid job claim token required"},
        )


def verify_upload(job: ScanJob, token: str | None, allowed_tools: set[str]) -> None:
    if job.authorization_contract_required or job.managed_approval_id:
        raise HTTPException(status_code=409, detail="Managed result adapter required")
    if job.status != "running":
        raise HTTPException(status_code=409, detail="Job must be claimed and running")
    if job.tool_type not in allowed_tools:
        raise HTTPException(status_code=409, detail="Job tool does not match result type")
    require_claim_token(job, token)


def require_job(
    db, program_id: str, job_id: str | None, *, upload_token: str | None,
    tool_type: str | None = None, service: bool = False,
):
    if not job_id:
        return None
    job = (
        db.query(ScanJob)
        .filter(ScanJob.id == job_id, ScanJob.program_id == program_id)
        .with_for_update()
        .first()
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    allowed_tools = {"nmap", "naabu"} if service else _IMPORT_TOOLS.get(tool_type, {tool_type})
    verify_upload(job, upload_token, allowed_tools)
    return job


def link_result(db, job_id: str | None, kind: str, item_id: str):
    if not job_id:
        return
    column = getattr(JobResultLink, kind + "_id")
    if db.query(JobResultLink.id).filter(JobResultLink.job_id == job_id, column == item_id).first():
        return
    # A repeated chunk or simultaneous observation must not abort the import.
    try:
        with db.begin_nested():
            db.add(JobResultLink(job_id=job_id, **{kind + "_id": item_id}))
            db.flush()
    except IntegrityError:
        if not db.query(JobResultLink.id).filter(JobResultLink.job_id == job_id, column == item_id).first():
            raise
