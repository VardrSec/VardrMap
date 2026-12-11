"""Canonical identity and audit lookup for Jobs run requests."""

from uuid import NAMESPACE_URL, uuid5

from models import AuditLog


def request_id(job_id: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"urn:vardrmap:job-run-request:{job_id}"))


def exact_request(job_id: str, engagement_id: str, owner: str):
    return (
        AuditLog.id == request_id(job_id),
        AuditLog.action == "request_run",
        AuditLog.resource_type == "scan_job",
        AuditLog.resource_id == job_id,
        AuditLog.program_id == engagement_id,
        AuditLog.github_id == owner,
    )


def persisted_id(db, job, owner):
    return db.query(AuditLog.id).filter(*exact_request(job.id, job.program_id, owner)).scalar()
