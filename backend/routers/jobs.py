import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import exists, or_, text
from sqlalchemy.orm import Session, aliased, load_only

import assessments
import dashboard_run_authority as dashboard_authority
import enforcement
import execution_control as control
import job_run_requests
import managed_authority
from managed_stops import FAIL_CAUSES, stop_hash
import ordinary_claim_evidence
import ordinary_recovery
from managed_wire import WireRefused, digest as managed_digest, timestamp
import concurrency_budget
import target_budget
import duration_budget
import redaction
import provenance
import sse as _sse
from db import get_db
from deps import (
    accessible_engagement_ids,
    get_current_user,
    get_engagement_or_404,
    log_action,
    require_engagement_owner,
    require_full_scope,
    require_member_write,
)
from limiter import limiter
from models import (
    ApiKey,
    AuditLog,
    AuthorizationTestCase,
    DashboardRunAuthority,
    Engagement,
    Evidence,
    JobEvent,
    JobExecution,
    JobResultReceipt,
    ManagedApproval,
    ManagedContract,
    ManagedEnrollment,
    ManagedResult,
    ManagedStop,
    ReconItem,
    ScanItem,
    ScanJob,
    ScopeItem,
    User,
)
from notifications import send_webhook

router = APIRouter(tags=["jobs"])


EventKind = Literal["started", "targets_resolved", "target_stats", "target_warning", "policy_warning", "blocked", "running", "uploaded", "done", "failed", "log"]


class EventCreate(BaseModel):
    kind: EventKind
    text: str = Field(default="", max_length=2000)


# VardrGate jobs are self-contained: the request under test travels inside the
# stored test case rather than being resolved from scope or recon.
_VARDRGATE = "vardrgate_api_test"

_VALID_TOOLS = {"httpx", "nuclei", "subfinder", "nmap", "dnsx", "naabu", "katana", "gau", "ffuf", "dalfox", _VARDRGATE}
_VALID_SOURCES = {"scope", "recon"}

# Per-tool allowed config keys. Keys not in this set are rejected.
_TOOL_CONFIG_KEYS: dict[str, set[str]] = {
    "httpx":     {"status_code", "limit", "rate", "headers"},
    "nuclei":    {"severity", "templates", "rate", "headers"},
    "subfinder": {"recursive", "sources"},
    "nmap":      {"top_ports", "timing"},
    "dnsx":      {"limit", "timeout"},
    "naabu":     {"top_ports", "limit", "timeout"},
    "katana":    {"limit", "status_code", "depth", "js_crawl", "timeout", "rate", "headers"},
    "gau":       {"subs", "providers", "timeout"},
    "dalfox":    {"limit", "status_code", "delay", "worker", "mining", "timeout", "headers"},
    "ffuf":      {"wordlist", "extensions", "match_codes", "rate", "limit", "timeout", "headers"},
    # Only the reference. The spec is stored in authorization_test_cases and
    # inlined at hand-off, which keeps this config flat like every other tool's.
    _VARDRGATE:  {"test_case_id", "timeout"},
}
_NUCLEI_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_GAU_PROVIDERS = {"wayback", "commoncrawl", "otx", "urlscan"}
# A ffuf wordlist is a *name*, resolved by VardrRunner against its own
# ~/.vardrmap/wordlists on the machine that runs the scan. It is never a path:
# a job that could supply one would let this API name any file the runner can
# read for ffuf to read and replay at a target. This pattern mirrors
# VardrRunner's `configs.WORDLIST_NAME` exactly — the runner refuses anything
# else anyway, so accepting it here would only queue a job that cannot run.
_FFUF_WORDLIST = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
_FFUF_EXTENSION = re.compile(r"^\.[A-Za-z0-9]{1,10}$")
_FFUF_STATUS = re.compile(r"^\d{3}$")
# Boolean config keys. A form posts them as "true"/"false"; JSON callers send booleans.
_BOOL_CONFIG_KEYS = {("katana", "js_crawl"), ("gau", "subs"), ("dalfox", "mining")}

# Config keys parsed as plain integers, with the bounds VardrRunner enforces.
# Keeping the bounds here means a bad value is refused at queue time rather than
# failing on the operator's machine after the job has been claimed.
_INT_CONFIG_BOUNDS: dict[tuple[str, str], tuple[int, int]] = {
    ("dnsx", "limit"):       (1, 1_000_000),
    ("dnsx", "timeout"):     (1, 86_400),
    ("naabu", "top_ports"):  (1, 65_535),
    ("naabu", "limit"):      (1, 1_000_000),
    ("naabu", "timeout"):    (1, 86_400),
    ("katana", "limit"):     (1, 1_000_000),
    ("katana", "depth"):     (1, 10),
    ("katana", "timeout"):   (1, 86_400),
    ("gau", "timeout"):      (1, 86_400),
    # dalfox sends payloads at every parameter it finds, so like any active tool
    # its load is bounded at queue time: `worker` caps concurrency and `delay`
    # (milliseconds) spaces requests out.
    ("dalfox", "limit"):     (1, 1_000_000),
    ("dalfox", "worker"):    (1, 100),
    ("dalfox", "delay"):     (0, 10_000),
    ("dalfox", "timeout"):   (1, 86_400),
    # ffuf's rate cap is a safety control, not a tuning knob: it bounds the load a
    # job can put on a client's host. There is deliberately no value meaning
    # "unlimited", and the ceiling matches VardrRunner's FFUF_MAX_RATE.
    ("ffuf", "rate"):        (1, 1_000),
    ("ffuf", "limit"):       (1, 1_000_000),
    ("ffuf", "timeout"):     (1, 86_400),
    # Requests per second for the tools that send live traffic. Mirrors
    # VardrRunner's RATE_MAX; an engagement may set a lower ceiling (below).
    ("httpx", "rate"):       (1, 1_000),
    ("nuclei", "rate"):      (1, 1_000),
    ("katana", "rate"):      (1, 1_000),
}

# Custom request headers a job may add (e.g. a program's identification header).
# Mirrors VardrRunner's _parse_headers so a value refused here can never reach a
# tool: a name must be an HTTP token and a value may carry no control character,
# which closes off header- and request-line injection through a job config.
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
_MAX_HEADERS = 20
_MAX_HEADER_LEN = 2000
_HEADER_TOOLS = {"httpx", "nuclei", "katana", "ffuf", "dalfox"}

# Tools whose request rate an engagement-wide ceiling binds, with the per-tool
# default a tool uses when no rate is set. The ceiling never raises a tool above
# its own default — it only lowers it — so a job is capped without being sped up.
_RATE_TOOL_DEFAULTS = {"httpx": 150, "nuclei": 150, "katana": 150, "ffuf": 50}


def _validate_headers(config: dict) -> None:
    raw = config.get("headers")
    if raw in (None, "", (), []):
        return
    if isinstance(raw, dict):
        pairs = [(str(k), str(v)) for k, v in raw.items()]
    elif isinstance(raw, list):
        pairs = []
        for item in raw:
            if isinstance(item, str):
                name, sep, value = item.partition(":")
                if not sep:
                    raise HTTPException(status_code=400, detail=f"header {item!r} must be 'Name: value'")
                pairs.append((name.strip(), value.strip()))
            else:
                raise HTTPException(status_code=400, detail=f"invalid header entry {item!r}")
    else:
        raise HTTPException(status_code=400, detail="config.headers must be an object or list")
    if len(pairs) > _MAX_HEADERS:
        raise HTTPException(status_code=400, detail=f"too many headers; the limit is {_MAX_HEADERS}")
    seen: set[str] = set()
    for name, value in pairs:
        if not _HEADER_NAME.match(name):
            raise HTTPException(status_code=400, detail=f"invalid header name {name!r}")
        if any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise HTTPException(status_code=400, detail=f"header {name!r} has an invalid value")
        if len(name) + len(value) + 2 > _MAX_HEADER_LEN:
            raise HTTPException(status_code=400, detail=f"header {name!r} is too long")
        key = name.lower()
        if key in seen:
            raise HTTPException(status_code=400, detail=f"duplicate header {name!r}")
        seen.add(key)


def _enforce_rate_ceiling(ceiling: int | None, tool_type: str, config: dict) -> None:
    """Cap a job's request rate to the engagement ceiling, mutating ``config``.

    An explicit rate above the ceiling is refused; a job with no rate for a
    traffic-sending tool has the ceiling applied (never above the tool's default),
    so the ceiling binds even when the operator did not set a rate.
    """
    if ceiling is None or tool_type not in _RATE_TOOL_DEFAULTS:
        return
    raw = config.get("rate")
    if raw not in (None, ""):
        try:
            requested = int(raw)
        except (TypeError, ValueError):
            return  # the int-bounds check reports the bad value
        if requested > ceiling:
            raise HTTPException(
                status_code=400,
                detail=f"{tool_type} config.rate {requested} exceeds this engagement's ceiling of {ceiling}",
            )
        return
    config["rate"] = min(_RATE_TOOL_DEFAULTS[tool_type], ceiling)


def _validate_test_case_ref(program_id: str, config: dict, db: Session) -> AuthorizationTestCase:
    """A vardrgate job must name a test case that exists in this engagement.

    Checked at queue time rather than at hand-off: a job referencing a missing or
    borrowed case can never run, and refusing it here beats letting it sit pending
    until a runner picks it up and fails it. Scoping by `program_id` also stops the
    field being used to pull another engagement's case into a job.
    """
    tc_id = str((config or {}).get("test_case_id") or "").strip()
    if not tc_id:
        raise HTTPException(
            status_code=400,
            detail=f"{_VARDRGATE} requires config.test_case_id",
        )
    case = (
        db.query(AuthorizationTestCase)
        .filter(
            AuthorizationTestCase.id == tc_id,
            AuthorizationTestCase.program_id == program_id,
        )
        .first()
    )
    if case is None:
        raise HTTPException(
            status_code=404,
            detail="Test case not found",
        )
    return case


def _validate_ffuf_config(config: dict) -> None:
    """Check ffuf's wordlist name, extensions and status filter.

    Refusing a path-shaped wordlist here is the important part: see
    ``_FFUF_WORDLIST``. The rest is ordinary shape validation, kept at queue time
    so a bad value is refused while the operator is still looking at it rather
    than failing on their machine after a runner has claimed the job.
    """
    wordlist = config.get("wordlist")
    if wordlist not in (None, ""):
        if not isinstance(wordlist, str) or not _FFUF_WORDLIST.match(wordlist.strip()):
            raise HTTPException(
                status_code=400,
                detail=(
                    "ffuf config.wordlist must be a wordlist name like 'common' or "
                    "'api-paths' (lowercase letters, digits, '-' and '_'), not a path. "
                    "The runner resolves it against its own wordlists directory."
                ),
            )
    # The accepted *types* must match VardrRunner's `configs.FfufConfig` exactly.
    # A type accepted here and refused there clears queue-time validation and then
    # fails on the operator's machine after a runner has claimed the job, which is
    # precisely what validating at queue time is meant to prevent. VardrRunner
    # carries the same table (`test_accepted_types_match_vardrmaps_validator`).
    raw_ext = config.get("extensions")
    if raw_ext not in (None, ""):
        if not isinstance(raw_ext, (str, list)):
            raise HTTPException(
                status_code=400,
                detail=(
                    "ffuf config.extensions must be a string or list, got "
                    f"{type(raw_ext).__name__}"
                ),
            )
        parts = raw_ext if isinstance(raw_ext, list) else str(raw_ext).split(",")
        names = [str(p).strip() for p in parts if str(p).strip()]
        normalized = [n if n.startswith(".") else f".{n}" for n in names]
        bad = [n for n in normalized if not _FFUF_EXTENSION.match(n)]
        if bad:
            raise HTTPException(
                status_code=400,
                detail=f"ffuf config.extensions must look like '.php' or '.bak', got: {bad}",
            )
    raw_codes = config.get("match_codes")
    if raw_codes not in (None, ""):
        # A bare status code is fine (`{"match_codes": 200}` is natural over JSON,
        # and the runner takes it). `bool` is not: `True` is an `int` in Python,
        # and a status of 1 is nobody's intent.
        if isinstance(raw_codes, bool) or not isinstance(raw_codes, (str, list, int)):
            raise HTTPException(
                status_code=400,
                detail=(
                    "ffuf config.match_codes must be a status code, string or list, got "
                    f"{type(raw_codes).__name__}"
                ),
            )
        parts = raw_codes if isinstance(raw_codes, list) else str(raw_codes).split(",")
        codes = [str(p).strip() for p in parts if str(p).strip()]
        if codes != ["all"]:
            bad = [c for c in codes if not _FFUF_STATUS.match(c)]
            if bad:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "ffuf config.match_codes must be three-digit statuses like "
                        f"'200,301,403', or 'all', got: {bad}"
                    ),
                )


def _validate_job_config(tool_type: str, config: dict) -> None:
    if tool_type == _VARDRGATE and "timeout" in config:
        value = config["timeout"]
        if type(value) is not int or not 1 <= value <= 86_400:
            raise HTTPException(status_code=400, detail="vardrgate_api_test config.timeout must be an integer between 1 and 86400")
    allowed = _TOOL_CONFIG_KEYS.get(tool_type, set())
    unknown = set(config.keys()) - allowed
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"unknown config keys for {tool_type}: {sorted(unknown)}",
        )
    if tool_type == "httpx" and "limit" in config:
        try:
            int(config["limit"])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="httpx config.limit must be an integer")
    if tool_type == "nuclei" and config.get("severity"):
        parts = [s.strip() for s in str(config["severity"]).split(",") if s.strip()]
        bad = [s for s in parts if s not in _NUCLEI_SEVERITIES]
        if bad:
            raise HTTPException(
                status_code=400,
                detail=f"nuclei severity must be info/low/medium/high/critical, got: {bad}",
            )
    if tool_type == "nmap" and "timing" in config:
        try:
            t = int(config["timing"])
            if not (0 <= t <= 4):
                raise ValueError
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="nmap config.timing must be 0-4")
    for tool, key in _BOOL_CONFIG_KEYS:
        if tool != tool_type or key not in config or config[key] in (None, ""):
            continue
        value = config[key]
        if not (isinstance(value, bool) or str(value).strip().lower() in ("true", "false")):
            raise HTTPException(status_code=400, detail=f"{tool_type} config.{key} must be true or false")
    if tool_type == "gau" and config.get("providers"):
        raw = config["providers"]
        parts = raw if isinstance(raw, list) else str(raw).split(",")
        names = [str(p).strip() for p in parts if str(p).strip()]
        bad = sorted(set(names) - _GAU_PROVIDERS)
        if bad:
            raise HTTPException(
                status_code=400,
                detail=f"gau providers must be wayback/commoncrawl/otx/urlscan, got: {bad}",
            )
    if tool_type == "ffuf":
        _validate_ffuf_config(config)
    if tool_type in _HEADER_TOOLS:
        _validate_headers(config)
    for key, (low, high) in (
        (k, bounds) for (t, k), bounds in _INT_CONFIG_BOUNDS.items() if t == tool_type
    ):
        if key not in config or config[key] in (None, ""):
            continue
        try:
            value = int(config[key])
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail=f"{tool_type} config.{key} must be an integer")
        if not (low <= value <= high):
            raise HTTPException(
                status_code=400, detail=f"{tool_type} config.{key} must be between {low} and {high}"
            )


class JobCreate(BaseModel):
    tool_type: str              # one of _VALID_TOOLS
    target_source: str          # "scope" or "recon"
    config: Optional[dict] = None
    depends_on: Optional[str] = None  # scan_job id this job waits on before running
    authorization_contract_required: bool = Field(default=False, strict=True)
    auto_run: bool = Field(default=False, strict=True)


class PipelineStage(BaseModel):
    tool_type: str
    target_source: str
    config: Optional[dict] = None
    authorization_contract_required: bool = Field(default=False, strict=True)


class PipelineCreate(BaseModel):
    # Ordered stages: each becomes a scan_job that waits on the one before it.
    # The UI's named chains (Attack Surface, Host Enumeration) are just stage lists;
    # any ordered subset is valid, since depends_on is linked over what arrives.
    stages: list[PipelineStage] = Field(min_length=1, max_length=8)
    authorization_contract_required: bool = Field(default=False, strict=True)
    auto_run: bool = Field(default=False, strict=True)


class JobStatusUpdate(BaseModel):
    status: str                          # "pending" | "done" | "failed"
    error_message: Optional[str] = None


# Status changes PATCH /jobs/{id} may make. Entering `running` is only
# POST /jobs/{id}/claim, whose conditional UPDATE arbitrates between runners and
# freezes the Gate case snapshot. A finished job never reopens: running work
# again is a new job, so a recorded outcome and its evidence are never rewritten.
#   pending -> failed   failed before claim, or cancelled by the operator
#   pending -> done     nothing to run (no targets resolved)
#   running -> pending  released by the runner after a stop-work refusal
#   running -> done | failed   the runner's outcome, or an operator cancel
_PATCH_TRANSITIONS: dict[str, frozenset[str]] = {
    "pending": frozenset({"done", "failed"}),
    "running": frozenset({"pending", "done", "failed"}),
    "done": frozenset(),
    "failed": frozenset(),
}


def serialize_job(j: ScanJob, *, omit_config: bool = False) -> dict:
    return {
        "id": j.id,
        "queued_by": j.queued_by,
        "program_id": j.program_id,
        "tool_type": j.tool_type,
        "target_source": j.target_source,
        "config": {} if omit_config else (j.config or {}),
        **({"authorization_contract_required": True} if j.authorization_contract_required or j.managed_approval_id else {}),
        "status": j.status,
        "assessment": j.assessment,
        "depends_on": j.depends_on,
        "created_at":   j.created_at.isoformat()   if j.created_at   else None,
        "started_at":   j.started_at.isoformat()   if j.started_at   else None,
        "completed_at": j.completed_at.isoformat() if j.completed_at else None,
        "error_message": j.error_message or "",
    }


def notify_enqueued_job(job: ScanJob) -> None:
    """Publish only after the caller has committed the complete enqueue transaction."""
    _sse.notify(job.program_id, {"type": "job_update", "job_id": job.id, "status": job.status})


def _auto_dispatch_contacts(db, owner):
    """An installed worker can be busy or briefly offline while Map queues work."""
    return db.query(ApiKey).filter(
        ApiKey.github_id == owner, ApiKey.scope == "contact",
        ApiKey.revoked_at.is_(None), ApiKey.contact_operation.is_(None),
        ApiKey.installation_binding.isnot(None),
    ).all()


def _auto_dispatch_contact(db, current_user, engagement):
    """Select the one active installation for this signed-in local owner."""
    if (not dashboard_authority.auto_enabled() or current_user.get("auth_method") != "local"
            or engagement.owner_github_id != current_user["github_id"]):
        raise dashboard_authority.unavailable()
    contacts = _auto_dispatch_contacts(db, current_user["github_id"])
    if len(contacts) != 1 or not re.fullmatch(r"[0-9a-f]{64}", contacts[0].installation_binding):
        raise HTTPException(409, "Exactly one active Full installation is required")
    return contacts[0]


def enqueue_job(program_id: str, body: JobCreate, current_user: dict, db: Session):
    """Validate and flush one job/audit in the caller-owned transaction; never commit."""
    require_full_scope(current_user)
    engagement = get_engagement_or_404(program_id, current_user, db)
    require_member_write(engagement, current_user, db)
    if body.tool_type not in _VALID_TOOLS:
        raise HTTPException(status_code=400, detail=f"tool_type must be one of {sorted(_VALID_TOOLS)}")
    if body.authorization_contract_required and body.tool_type != _VARDRGATE:
        raise HTTPException(400, "authorization contract profile supports fixed Gate jobs only")
    if body.target_source not in _VALID_SOURCES:
        raise HTTPException(status_code=400, detail="target_source must be scope or recon")
    config = dict(body.config or {})
    if config:
        _validate_job_config(body.tool_type, config)
    _enforce_rate_ceiling(engagement.max_request_rate, body.tool_type, config)
    if body.tool_type == _VARDRGATE:
        _validate_test_case_ref(program_id, config, db)
    if body.depends_on:
        _validate_dependency(body.depends_on, program_id, current_user["github_id"], db)

    # Recheck the scope and window again at claim using the current records.
    decision = enforcement.check(
        db,
        engagement,
        capability=body.tool_type,
        targets=_job_policy_targets(program_id, body.tool_type, body.target_source, config, db),
    )

    job = ScanJob(
        program_id=program_id,
        owner_github_id=current_user["github_id"],
        queued_by=current_user["github_id"],
        tool_type=body.tool_type,
        target_source=body.target_source,
        config=config,
        depends_on=body.depends_on,
        authorization_contract_required=body.authorization_contract_required,
    )
    db.add(job)
    db.flush()  # assigns job.id without committing
    log_action(db, current_user["github_id"], "create", "scan_job", job.id, program_id)
    return job, decision


@router.post("/engagements/{program_id}/jobs")
def create_job(
    program_id: str,
    body: JobCreate,
    request: Request,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    engagement = get_engagement_or_404(program_id, current_user, db)
    require_member_write(engagement, current_user, db)
    job, decision = enqueue_job(program_id, body, current_user, db)
    if body.auto_run:
        if body.authorization_contract_required or body.depends_on:
            raise dashboard_authority.unavailable()
        engagement = get_engagement_or_404(program_id, current_user, db)
        contact = _auto_dispatch_contact(db, current_user, engagement)
        snapshot_hash, _ = dashboard_authority.snapshot(db, job, engagement)
        now = control.now()
        grant = DashboardRunAuthority(
            job_id=job.id, engagement_id=program_id, owner_id=current_user["github_id"],
            contact_id=contact.id, binding=contact.installation_binding,
            session_hash=dashboard_authority.session_digest(request), snapshot_hash=snapshot_hash, queued=True,
            requested_at=now, start_expires_at=now + dashboard_authority.timedelta(seconds=dashboard_authority.AUTO_START_SECONDS),
        )
        if dashboard_authority.active_session(db, grant).first() is None:
            raise dashboard_authority.unavailable()
        db.add(AuditLog(id=job_run_requests.request_id(job.id), github_id=current_user["github_id"],
                        action="request_run", resource_type="scan_job", resource_id=job.id,
                        program_id=program_id, timestamp=now))
        db.add(grant)
    db.commit()
    db.refresh(job)
    notify_enqueued_job(job)
    return {**serialize_job(job), "warnings": enforcement.as_warnings(decision)}


def _writable_engagement(job: ScanJob, current_user: dict, db: Session):
    """Resolve the job's engagement and refuse viewers.

    The global /jobs/{id} endpoints resolve access through
    accessible_engagement_ids, which answers "can this caller see the
    engagement" — not "may they change it". Without this, an organization
    viewer could mutate jobs they are only entitled to read.
    """
    engagement = get_engagement_or_404(job.program_id, current_user, db)
    require_member_write(engagement, current_user, db)
    return engagement


def _validate_dependency(parent_id: str, program_id: str, github_id: str, db: Session) -> None:
    """A dependency must be an existing job the caller owns in the same engagement.
    Prevents dangling waits and cross-engagement/cross-user references."""
    parent = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == parent_id,
            ScanJob.program_id.in_(accessible_engagement_ids(github_id, db)),
            ScanJob.program_id == program_id,
        )
        .first()
    )
    if not parent:
        raise HTTPException(status_code=400, detail="depends_on must reference an existing job in this engagement")


def enqueue_pipeline(program_id: str, body: PipelineCreate, current_user: dict, db: Session):
    """Validate all stages and flush their jobs/audits without committing or notifying."""
    require_full_scope(current_user)
    engagement = get_engagement_or_404(program_id, current_user, db)
    require_member_write(engagement, current_user, db)
    stage_configs: list[dict] = []
    if body.authorization_contract_required or any(stage.authorization_contract_required for stage in body.stages):
        raise HTTPException(400, "contract-required pipelines are unsupported")
    for i, stage in enumerate(body.stages):
        if stage.tool_type not in _VALID_TOOLS:
            raise HTTPException(status_code=400, detail=f"stage {i}: tool_type must be one of {sorted(_VALID_TOOLS)}")
        if stage.target_source not in _VALID_SOURCES:
            raise HTTPException(status_code=400, detail=f"stage {i}: target_source must be scope or recon")
        config = dict(stage.config or {})
        if config:
            _validate_job_config(stage.tool_type, config)
        _enforce_rate_ceiling(engagement.max_request_rate, stage.tool_type, config)
        if stage.tool_type == _VARDRGATE:
            _validate_test_case_ref(program_id, config, db)
        stage_configs.append(config)

    # Apply all hard policy gates before flushing any pipeline stage.
    for stage, config in zip(body.stages, stage_configs):
        enforcement.check(
            db, engagement, capability=stage.tool_type,
            targets=_job_policy_targets(program_id, stage.tool_type, stage.target_source, config, db),
        )

    created: list[ScanJob] = []
    prev_id: Optional[str] = None
    for stage, config in zip(body.stages, stage_configs):
        job = ScanJob(
            program_id=program_id,
            owner_github_id=current_user["github_id"],
            queued_by=current_user["github_id"],
            tool_type=stage.tool_type,
            target_source=stage.target_source,
            config=config,
            depends_on=prev_id,
        )
        db.add(job)
        db.flush()  # assign job.id so the next stage can depend on it
        log_action(db, current_user["github_id"], "create", "scan_job", job.id, program_id)
        created.append(job)
        prev_id = job.id
    return created


@router.post("/engagements/{program_id}/pipelines", status_code=201)
def create_pipeline(
    program_id: str,
    body: PipelineCreate,
    request: Request,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Queue an ordered chain of jobs where each stage waits on the previous one.

    The canonical recon pipeline is subfinder -> httpx -> nuclei: one click queues
    all three, and each stage only becomes eligible in GET /jobs/pending once its
    parent completes. Validation is per-stage and identical to single-job creation,
    so a bad stage rejects the whole pipeline before anything is written.
    """
    engagement = get_engagement_or_404(program_id, current_user, db)
    require_member_write(engagement, current_user, db)
    contact = _auto_dispatch_contact(db, current_user, engagement) if body.auto_run else None
    created = enqueue_pipeline(program_id, body, current_user, db)
    if contact is not None:
        now = control.now()
        session = dashboard_authority.session_digest(request)
        # The signed-in queue action authorizes the selected chain. Later stages
        # resolve their recon targets only after the prior stage completes.
        for index, job in enumerate(created):
            if job.tool_type not in dashboard_authority.TOOLS:
                raise HTTPException(409, "Pipeline stage is outside the automatic execution profile")
            snapshot_hash = (dashboard_authority.snapshot(db, job, engagement, queued=True)[0]
                             if index == 0 else "0" * 64)
            grant = DashboardRunAuthority(
                job_id=job.id, engagement_id=program_id, owner_id=current_user["github_id"],
                contact_id=contact.id, binding=contact.installation_binding,
                session_hash=session, snapshot_hash=snapshot_hash, queued=True,
                requested_at=now, start_expires_at=now + dashboard_authority.timedelta(
                    seconds=dashboard_authority.AUTO_START_SECONDS),
            )
            if dashboard_authority.active_session(db, grant).first() is None:
                raise dashboard_authority.unavailable()
            db.add(AuditLog(id=job_run_requests.request_id(job.id), github_id=current_user["github_id"],
                            action="request_run", resource_type="scan_job", resource_id=job.id,
                            program_id=program_id, timestamp=now))
            db.add(grant)
    db.commit()
    for job in created:
        db.refresh(job)
    notify_enqueued_job(created[0])
    return {"jobs": [serialize_job(j) for j in created]}


class JobPreview(BaseModel):
    tool_type: str
    target_source: str
    config: Optional[dict] = None


def _job_policy_targets(program_id: str, tool_type: str, target_source: str, config: dict, db: Session):
    if tool_type == _VARDRGATE:
        case = _validate_test_case_ref(program_id, config, db)
        try:
            yield from (request["url"] for request in target_budget.case_requests(case.spec))
        except (KeyError, TypeError, AttributeError):
            raise HTTPException(409, "Test case targets cannot be checked against scope") from None
        return
    # Runner's tool-specific filtering and ordering can differ from the preview.
    yield from _resolve_targets(program_id, target_source, {}, db)


def _resolve_targets(program_id: str, target_source: str, config: dict, db: Session) -> list[str]:
    """Resolve the target list a job would run against, server-side. This mirrors what
    VardrRunner fetches (in-scope items for 'scope'; recon rows for 'recon') so the UI
    can show a dry-run preview before queuing. It is an estimate — the runner applies
    final host normalization — but it catches "I'm about to scan 4,000 hosts" mistakes."""
    if target_source == "scope":
        rows = (
            db.query(ScopeItem.value)
            .filter(ScopeItem.program_id == program_id, ScopeItem.scope_type == "in")
            .all()
        )
        targets = [v for (v,) in rows if v]
    else:  # recon
        rows = (
            db.query(ReconItem.url, ReconItem.host)
            .filter(ReconItem.program_id == program_id)
            .all()
        )
        targets = [url or host for (url, host) in rows if (url or host)]
    # De-dup while preserving order.
    seen: set[str] = set()
    deduped = [t for t in targets if not (t in seen or seen.add(t))]
    if config and config.get("limit"):
        try:
            deduped = deduped[: int(config["limit"])]
        except (TypeError, ValueError):
            pass
    return deduped


@router.post("/engagements/{program_id}/jobs/preview")
def preview_job(
    program_id: str,
    body: JobPreview,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Dry-run: resolve the targets a job would run against without queuing anything.
    Returns the total count and a capped sample so the Composer can confirm intent."""
    get_engagement_or_404(program_id, current_user, db)
    if body.tool_type not in _VALID_TOOLS:
        raise HTTPException(status_code=400, detail=f"tool_type must be one of {sorted(_VALID_TOOLS)}")
    if body.target_source not in _VALID_SOURCES:
        raise HTTPException(status_code=400, detail="target_source must be scope or recon")
    if body.config:
        _validate_job_config(body.tool_type, body.config)
    targets = _resolve_targets(program_id, body.target_source, body.config or {}, db)
    return {
        "tool_type": body.tool_type,
        "target_source": body.target_source,
        "count": len(targets),
        "sample": targets[:20],
        "truncated": len(targets) > 20,
    }


def _active_contact_bindings(db, owner):
    contacts = db.query(ApiKey.installation_binding).filter(
        ApiKey.github_id == owner, ApiKey.scope == "contact", ApiKey.revoked_at.is_(None),
        ApiKey.installation_binding.isnot(None),
    ).distinct().order_by(ApiKey.installation_binding).all()
    return [binding for (binding,) in contacts if re.fullmatch(r"[0-9a-f]{64}", binding)]


def _local_job_status_enabled(request: Request) -> bool:
    return (
        getattr(request.app.state, "managed_worker_enabled", False)
        or os.environ.get("VARDRMAP_LOCAL_JOB_STATUS") == "1"
    )


def _desktop_context_installations(db, owner, expiry=ApiKey.contact_desktop_link_expires):
    observed = datetime.now(timezone.utc)
    rows = db.query(ApiKey.installation_binding, expiry).filter(
        ApiKey.github_id == owner, ApiKey.scope == "contact", ApiKey.revoked_at.is_(None),
        ApiKey.contact_operation.is_(None), ApiKey.installation_binding.isnot(None),
        expiry > observed,
    ).order_by(ApiKey.installation_binding)
    return [
        {"binding": binding, "observed_at": observed.isoformat(),
         "expires_at": expires.replace(tzinfo=timezone.utc).isoformat()}
        for binding, expires in rows if re.fullmatch(r"[0-9a-f]{64}", binding)
    ]


def _approval_observation(row, observed):
    if row.revoked:
        return "revoked"
    if row.consumed is not None or row.issued:
        if row.consumed is None or row.issued != row.ordinal:
            return "unavailable"
        return "consumed" if row.consumed else "issued"
    try:
        start = max(timestamp(row.not_before), timestamp(row.testing_start))
        end = min(timestamp(row.expires_at), timestamp(row.testing_end))
    except WireRefused:
        return "unavailable"
    if start >= end:
        return "unavailable"
    if observed >= end:
        return "expired"
    if observed < start:
        return "upcoming"
    return "registered"


def _observe_registered_approvals(db, owner, program_id, linked):
    observed = datetime.now(timezone.utc)
    states = {}
    for row in db.query(
        ManagedApproval.id, ManagedApproval.job_id, ManagedApproval.revoked, ManagedApproval.issued,
        ManagedApproval.context["not_before"].as_string().label("not_before"),
        ManagedApproval.context["expires_at"].as_string().label("expires_at"),
        ManagedApproval.context["testing_start"].as_string().label("testing_start"),
        ManagedApproval.context["testing_end"].as_string().label("testing_end"),
        ManagedContract.ordinal, ManagedContract.consumed,
    ).outerjoin(ManagedContract, (ManagedContract.approval_record_id == ManagedApproval.id)
                & (ManagedContract.job_id == ManagedApproval.job_id)).filter(
        ManagedApproval.owner == owner, ManagedApproval.engagement_id == program_id,
        ManagedApproval.id.in_([job.managed_approval_id for job, _ in linked]),
    ):
        states[(row.id, row.job_id)] = _approval_observation(row, observed)
    for job, item in linked:
        item["managed_approval"] = {"state": states.get((job.managed_approval_id, job.id), "unavailable"),
                                    "observed_at": observed.isoformat()}


# Recording a request has no execution side effects. Runner never consumes this audit record.
def _requestable_tool(job):
    if job.authorization_contract_required or job.managed_approval_id:
        return job.tool_type == _VARDRGATE
    return job.tool_type in _VALID_TOOLS and job.tool_type not in {"nmap", "nuclei"}


@router.post("/engagements/{program_id}/jobs/{job_id}/run-request")
def request_job_run(program_id: str, job_id: str, current_user: dict = Depends(require_full_scope),
                    db: Session = Depends(get_db)):
    owner = current_user["github_id"]
    engagement = get_engagement_or_404(program_id, current_user, db)
    require_engagement_owner(engagement, current_user)
    if current_user.get("auth_method") != "local":
        raise HTTPException(403, "Sign in as the installation owner to request a run")
    job = db.query(ScanJob).filter_by(id=job_id, program_id=program_id, owner_github_id=owner).with_for_update().first()
    if job is None:
        raise HTTPException(404, "Job unavailable")
    if not _requestable_tool(job):
        raise HTTPException(409, "This tool has no supported Full run profile")

    request_id = job_run_requests.request_id(job_id)
    # The pending check and insert are one statement on SQLite as well as PostgreSQL.
    # A stable primary key makes retrying a lost reply safe.
    db.execute(text("""
        INSERT INTO audit_logs (id, github_id, action, resource_type, resource_id, program_id, timestamp)
        SELECT :rid, owner_github_id, 'request_run', 'scan_job', id, program_id, :requested
        FROM scan_jobs WHERE id = :job AND program_id = :program AND owner_github_id = :owner AND status = 'pending'
        ON CONFLICT (id) DO NOTHING
    """), {"rid": request_id, "owner": owner, "program": program_id, "job": job_id,
           "requested": datetime.now(timezone.utc).replace(tzinfo=None)})
    record = db.query(AuditLog).filter(*job_run_requests.exact_request(job_id, program_id, owner)).one_or_none()
    if record is None:
        raise HTTPException(409, "Only a pending job can receive a new run request")
    receipt = {"job_id": job_id, "request_id": record.id,
               "requested_at": record.timestamp.replace(tzinfo=timezone.utc).isoformat()}
    db.commit()
    return receipt


@router.get("/engagements/{program_id}/jobs")
def list_jobs(
    program_id: str,
    request: Request,
    response: Response,
    status: Optional[Literal["pending", "running", "done", "failed"]] = None,
    limit: Optional[int] = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    control.no_store(response)
    engagement = get_engagement_or_404(program_id, current_user, db)
    query = db.query(ScanJob).filter(ScanJob.program_id == program_id)
    if status:
        query = query.filter(ScanJob.status == status)
    total = query.count()
    # Omitting limit preserves the existing job board's complete list.
    jobs = query.order_by(ScanJob.created_at.desc(), ScanJob.id).offset(offset).limit(limit).all()
    serialized = [serialize_job(j, omit_config=current_user.get("scope") == "runner") for j in jobs]
    owner = current_user["github_id"]
    if (current_user.get("auth_method") == "local" and current_user.get("scope") == "full"
            and engagement.owner_github_id == owner):
        owned = [(job, item) for job, item in zip(jobs, serialized) if job.owner_github_id == owner
                 and (_requestable_tool(job) or (dashboard_authority.enabled() and job.tool_type in dashboard_authority.TOOLS))]
        if owned:
            requested = {
                job_id: (record_id, timestamp)
                for record_id, job_id, timestamp in db.query(AuditLog.id, AuditLog.resource_id, AuditLog.timestamp).filter(
                    AuditLog.id.in_([job_run_requests.request_id(job.id) for job, _ in owned]), AuditLog.github_id == owner,
                    AuditLog.program_id == program_id, AuditLog.resource_type == "scan_job", AuditLog.action == "request_run",
                )
                if record_id == job_run_requests.request_id(job_id)
            }
            ordinary_installations = []
            if any(job.id in requested and _ordinary_reviewable(job) for job, _ in owned):
                ordinary_installations = _desktop_context_installations(db, owner, ApiKey.contact_ordinary_review_expires)
            dashboard_installations = (_desktop_context_installations(db, owner, ApiKey.contact_dashboard_dispatch_expires)
                                       if dashboard_authority.enabled() else [])
            for job, item in owned:
                if dashboard_authority.enabled():
                    grant = db.get(DashboardRunAuthority, job.id)
                    if grant is not None:
                        item["dashboard_run_state"] = (
                            "held" if grant.redeemed_at is not None and job.status == "pending" and grant.start_expires_at <= control.now()
                            else "dispatched" if grant.redeemed_at is not None
                            else "authorized" if grant.start_expires_at > control.now() else "expired"
                        )
                    elif dashboard_installations and (job.status == "pending" and job.started_at is None
                                                      and not job.authorization_contract_required
                                                      and not job.managed_approval_id):
                        try:
                            snapshot_hash, target = dashboard_authority.snapshot(db, job, engagement)
                        except HTTPException:
                            pass
                        else:
                            item["dashboard_run_installations"] = dashboard_installations
                            item["dashboard_run_digest"] = snapshot_hash
                            item["dashboard_run_target"] = (
                                f"{len(target)} selected target(s)" if isinstance(target, list) else target
                            )
                if job.id in requested:
                    item["run_request_id"], timestamp = requested[job.id]
                    item["run_requested_at"] = timestamp.replace(tzinfo=timezone.utc).isoformat()
                    if ordinary_installations and _ordinary_reviewable(job):
                        item["ordinary_review_installations"] = ordinary_installations
                elif job.status == "pending":
                    item["run_requested_at"] = None
        pending = [(job, item) for job, item in zip(jobs, serialized) if job.owner_github_id == owner
                   and job.status == "pending" and job.tool_type == _VARDRGATE
                   and (job.authorization_contract_required or job.managed_approval_id)]
        enabled = getattr(request.app.state, "managed_worker_enabled", False)
        linked = [(job, item) for job, item in pending if job.managed_approval_id]
        if linked:
            _observe_registered_approvals(db, owner, program_id, linked)
            if _local_job_status_enabled(request):
                installations = _desktop_context_installations(db, owner)
                if installations:
                    for _, item in linked:
                        if item["managed_approval"]["state"] != "unavailable":
                            item["local_context_installations"] = installations
        eligible = [item for job, item in pending if job.managed_approval_id is None]
        if eligible:
            bindings = _active_contact_bindings(db, owner) if enabled else []
            for item in eligible:
                item["local_review_installations"] = bindings
                if not enabled:
                    item["managed_review_disabled"] = True
    auto_installations = (_auto_dispatch_contacts(db, owner)
                          if dashboard_authority.auto_enabled() and current_user.get("auth_method") == "local"
                          and engagement.owner_github_id == owner else [])
    return {"jobs": serialized, "total": total, "limit": limit, "offset": offset,
            "auto_dispatch_available": len(auto_installations) == 1 and bool(re.fullmatch(
                r"[0-9a-f]{64}", auto_installations[0].installation_binding))}


_LOCAL_CONTEXT_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def _ordinary_reviewable(job):
    return (job.status == "pending" and job.started_at is None and not job.authorization_contract_required
            and not job.managed_approval_id and _requestable_tool(job))


@router.get("/engagements/{engagement_id}/jobs/{job_id}/ordinary-review/{binding}")
def ordinary_run_review(
    engagement_id: str,
    job_id: str,
    binding: str,
    response: Response,
    current_user: dict = Depends(require_full_scope),
    db: Session = Depends(get_db),
):
    """Read the exact Ordinary request for local review without granting execution."""
    control.no_store(response)
    unavailable = HTTPException(404, "Run request unavailable", headers={"Cache-Control": "no-store"})
    if (current_user.get("auth_method") != "local" or not _LOCAL_CONTEXT_UUID.fullmatch(job_id)
            or not _LOCAL_CONTEXT_UUID.fullmatch(engagement_id) or not re.fullmatch(r"[0-9a-f]{64}", binding)):
        raise unavailable
    owner = current_user["github_id"]
    contact = db.query(ApiKey.id).filter_by(
        github_id=owner, scope="contact", installation_binding=binding, revoked_at=None, contact_operation=None,
    ).filter(ApiKey.contact_ordinary_review_expires > control.now()).exists()
    selected = (
        db.query(ScanJob, AuditLog.timestamp)
        .join(Engagement, Engagement.id == ScanJob.program_id)
        .join(AuditLog, AuditLog.resource_id == ScanJob.id)
        .filter(
            ScanJob.id == job_id, ScanJob.program_id == engagement_id, ScanJob.owner_github_id == owner,
            Engagement.owner_github_id == owner, contact,
            *job_run_requests.exact_request(job_id, engagement_id, owner),
        ).one_or_none()
    )
    if selected is None:
        raise unavailable
    job, requested = selected
    if not _ordinary_reviewable(job):
        raise unavailable
    return {
        "job_id": job_id, "engagement_id": engagement_id, "binding": binding,
        "requested_at": requested.replace(tzinfo=timezone.utc).isoformat(),
        "tool": job.tool_type, "target_source": job.target_source,
    }


def _ordinary_launch_filters(engagement_id, job_id, binding, requested_at, current_user):
    unavailable = HTTPException(404, "Run request unavailable", headers={"Cache-Control": "no-store"})
    if (current_user.get("scope") != "runner" or not _LOCAL_CONTEXT_UUID.fullmatch(job_id)
            or not _LOCAL_CONTEXT_UUID.fullmatch(engagement_id) or not re.fullmatch(r"[0-9a-f]{64}", binding)
            or len(requested_at) > 32):
        raise unavailable
    try:
        timestamp = datetime.fromisoformat(requested_at)
    except ValueError:
        raise unavailable from None
    if timestamp.tzinfo is None or timestamp.astimezone(timezone.utc).isoformat() != requested_at:
        raise unavailable
    owner = current_user["github_id"]
    contact = exists().where(
        ApiKey.github_id == owner, ApiKey.scope == "contact", ApiKey.installation_binding == binding,
        ApiKey.revoked_at.is_(None), ApiKey.contact_operation.is_(None),
        *(() if current_user.get("dashboard_job_id") else (ApiKey.contact_ordinary_review_expires > control.now(),)),
    )
    requested = exists().where(
        *job_run_requests.exact_request(job_id, engagement_id, owner),
        AuditLog.timestamp == timestamp.replace(tzinfo=None),
    )
    owned_engagement = exists().where(Engagement.id == engagement_id, Engagement.owner_github_id == owner)
    return (
        ScanJob.id == job_id, ScanJob.program_id == engagement_id, ScanJob.owner_github_id == owner,
        ScanJob.status == "pending", ScanJob.started_at.is_(None),
        ScanJob.authorization_contract_required.is_(False), ScanJob.managed_approval_id.is_(None),
        contact, requested, owned_engagement,
    )


@router.get("/engagements/{program_id}/jobs/{job_id}/ordinary-launch/{binding}")
def ordinary_launch_preview(
    program_id: str, job_id: str, binding: str, requested_at: str, response: Response,
    current_user: dict = Depends(get_current_user), db: Session = Depends(get_db),
):
    """Return only the selected job, without using the general queue's repair path."""
    control.no_store(response)
    filters = _ordinary_launch_filters(program_id, job_id, binding, requested_at, current_user)
    job = db.query(ScanJob).filter(*filters).one_or_none()
    if job is None or not (_ordinary_reviewable(job) or current_user.get("dashboard_job_id") == job_id):
        raise HTTPException(404, "Run request unavailable", headers={"Cache-Control": "no-store"})
    if job.depends_on and not db.query(ScanJob.id).filter_by(
        id=job.depends_on, program_id=program_id, status="done",
    ).scalar():
        raise HTTPException(409, "Run request is waiting for its dependency", headers={"Cache-Control": "no-store"})
    specs = {}
    if job.tool_type == _VARDRGATE:
        case_id = str((job.config or {}).get("test_case_id") or "")
        case = db.query(AuthorizationTestCase).filter_by(id=case_id, program_id=program_id).one_or_none()
        if case is None:
            raise HTTPException(409, "Run request has no saved case", headers={"Cache-Control": "no-store"})
        specs[job.id] = case.spec
    result = {"request_id": job_run_requests.request_id(job_id), "job": _serialize_with_spec(job, specs)}
    if current_user.get("dashboard_job_id"):
        grant = db.get(DashboardRunAuthority, job_id)
        _, target = dashboard_authority.validate_start(db, grant)
        result["dashboard_authority"] = dashboard_authority.PROFILE
        if isinstance(target, list):
            result["dashboard_targets"] = target
        else:
            result["dashboard_target"] = target
    return result


@router.post("/engagements/{program_id}/jobs/{job_id}/ordinary-launch/{binding}")
def ordinary_launch_claim(
    program_id: str, job_id: str, binding: str, requested_at: str, request: Request, response: Response,
    current_user: dict = Depends(get_current_user), db: Session = Depends(get_db),
    body: ordinary_recovery.SelectedRunClaim | None = None,
):
    filters = _ordinary_launch_filters(program_id, job_id, binding, requested_at, current_user)
    if body is not None and body.origin != ordinary_claim_evidence.full_origin(request):
        raise HTTPException(404, "Run request unavailable", headers={"Cache-Control": "no-store"})
    selected_run = (binding, body.run_id) if body is not None else None
    return _claim_job(job_id, request, body, current_user, db, response,
                      authorize=_writable_engagement, exact_filters=filters, selected_run=selected_run)


@router.get("/engagements/{engagement_id}/jobs/{job_id}/local-context/{binding}")
def local_job_context(
    engagement_id: str,
    job_id: str,
    binding: str,
    request: Request,
    response: Response,
    current_user: dict = Depends(require_full_scope),
    db: Session = Depends(get_db),
):
    control.no_store(response)
    unavailable = HTTPException(404, "Job unavailable", headers={"Cache-Control": "no-store"})
    if (current_user.get("auth_method") != "local"
            or not _local_job_status_enabled(request)
            or not _LOCAL_CONTEXT_UUID.fullmatch(job_id) or not _LOCAL_CONTEXT_UUID.fullmatch(engagement_id)
            or not re.fullmatch(r"[0-9a-f]{64}", binding)):
        raise unavailable
    owner = current_user["github_id"]
    contact = db.query(ApiKey.id).filter_by(
        github_id=owner, scope="contact", installation_binding=binding, revoked_at=None,
    ).exists()
    job = (
        db.query(ScanJob)
        .join(Engagement, Engagement.id == ScanJob.program_id)
        .filter(
            ScanJob.id == job_id, ScanJob.program_id == engagement_id, ScanJob.owner_github_id == owner,
            Engagement.owner_github_id == owner, ScanJob.status == "pending", ScanJob.tool_type == _VARDRGATE,
            contact,
        )
        .first()
    )
    if not job or not job.managed_approval_id:
        raise unavailable
    observation = {}
    _observe_registered_approvals(db, owner, engagement_id, [(job, observation)])
    return {"job_id": job_id, "engagement_id": engagement_id, "binding": binding,
            "approval_state": observation["managed_approval"]["state"]}


@router.get("/jobs/pending")
def get_pending_jobs(
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Pending jobs the runner may execute now, oldest first. Read by `vardrrunner jobs run`.

    Pipeline stages with an unmet dependency are held back: a job waits until its
    parent is "done", and is auto-failed if its parent failed (or vanished) so it
    never hangs the queue forever.

    A `vardrgate_api_test` job stores only `test_case_id`; the stored spec is
    inlined here so the runner receives the `test_case` object its config parser
    expects. See `_inline_test_cases`.
    """
    pending = (
        db.query(ScanJob)
        .filter(
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
            ScanJob.status == "pending",
            ~ScanJob.id.in_(db.query(DashboardRunAuthority.job_id).filter(
                DashboardRunAuthority.queued.is_(True))),
        )
        .order_by(ScanJob.created_at.asc())
        .all()
    )
    eligible = _filter_by_dependencies(pending, db)
    eligible, specs = _resolve_test_cases(eligible, db)
    return {"jobs": [_serialize_with_spec(j, specs) for j in eligible]}


def _resolve_test_cases(
    jobs: list[ScanJob], db: Session
) -> tuple[list[ScanJob], dict[str, dict]]:
    """Look up the stored spec for each vardrgate job. Returns (eligible, job_id -> spec).

    A vardrgate job stores only `test_case_id`, which keeps `ScanJob.config` flat
    for validation and lets one stored case back many runs. VardrRunner's
    `VardrGateConfig.from_dict` requires `test_case` as an object, so the spec is
    inlined at hand-off — which is what lets this integration land without a
    VardrRunner release.

    The spec is returned alongside rather than written onto the job, so the
    expansion exists only in the response and can never be flushed back into
    `scan_jobs.config`.

    A job whose case has been deleted is auto-failed rather than handed over: it
    can never succeed, and leaving it pending would hang the queue the same way a
    dangling dependency does.
    """
    targets = [j for j in jobs if j.tool_type == _VARDRGATE]
    if not targets:
        return jobs, {}

    wanted = {str((j.config or {}).get("test_case_id") or "") for j in targets}
    wanted.discard("")
    # Keyed by (case id, engagement) so a case can never be pulled across engagements.
    stored: dict[tuple[str, str], dict] = {}
    if wanted:
        for row in (
            db.query(AuthorizationTestCase)
            .filter(AuthorizationTestCase.id.in_(wanted))
            .all()
        ):
            stored[(row.id, row.program_id)] = row.spec or {}

    eligible: list[ScanJob] = []
    specs: dict[str, dict] = {}
    failed = False
    now = datetime.now(timezone.utc)
    for job in jobs:
        if job.tool_type != _VARDRGATE:
            eligible.append(job)
            continue
        tc_id = str((job.config or {}).get("test_case_id") or "")
        spec = stored.get((tc_id, job.program_id))
        if not spec:
            job.status = "failed"
            job.completed_at = now
            job.error_message = (
                f"authorization test case {tc_id or '(unset)'} no longer exists"
            )
            failed = True
            continue
        eligible.append(job)
        specs[job.id] = spec

    if failed:
        db.commit()
    return eligible, specs


def _serialize_with_spec(job: ScanJob, specs: dict[str, dict]) -> dict:
    data = serialize_job(job)
    spec = specs.get(job.id)
    if spec is not None:
        data["config"] = {**data["config"], "test_case": spec}
    return data


def _filter_by_dependencies(pending: list[ScanJob], db: Session) -> list[ScanJob]:
    """Return only jobs whose dependency is satisfied. Auto-fail jobs whose parent
    failed or no longer exists so they don't wait forever."""
    eligible: list[ScanJob] = []
    now = datetime.now(timezone.utc)
    changed = False
    # Resolve parent statuses in one query rather than per-job.
    parent_ids = {j.depends_on for j in pending if j.depends_on}
    parent_status: dict[str, str] = {}
    if parent_ids:
        for pid, status in db.query(ScanJob.id, ScanJob.status).filter(ScanJob.id.in_(parent_ids)).all():
            parent_status[pid] = status
    for job in pending:
        if not job.depends_on:
            eligible.append(job)
            continue
        status = parent_status.get(job.depends_on)
        if status == "done":
            eligible.append(job)
        elif status in (None, "failed"):
            job.status = "failed"
            job.completed_at = now
            job.error_message = "upstream pipeline stage failed" if status == "failed" else "upstream pipeline stage not found"
            changed = True
        # parent still pending/running -> hold this stage, don't surface it
    if changed:
        db.commit()
    return eligible


@router.patch("/jobs/{job_id}")
def update_job(
    job_id: str,
    body: JobStatusUpdate,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
    upload_token: str | None = Header(default=None, alias="X-Job-Upload-Token"),
):
    """Release, complete, fail or cancel a job (see _PATCH_TRANSITIONS).

    Claiming is POST /jobs/{id}/claim. Repeating a job's current status is a
    no-op that returns it unchanged, so a retried completion is safe; any other
    transition outside the table is a 409 and changes nothing.
    """
    control.lock_job(db, job_id, current_user)
    job = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
        )
        .with_for_update()
        .first()
    )
    if not job:
        raise HTTPException(status_code=404)

    valid = ("pending", "running", "done", "failed")
    if body.status not in valid:
        raise HTTPException(status_code=400, detail=f"status must be one of {valid}")

    _writable_engagement(job, current_user, db)

    execution = db.query(JobExecution).filter_by(job_id=job_id).first()
    if execution is not None:
        require_full_scope(current_user)
        if body.status == "failed" and job.status == "running":
            if execution.state == "active":
                execution.state = "cancel_requested"
                db.commit()
            return {**serialize_job(job, omit_config=current_user.get("scope") == "runner"), "warnings": [], "execution_state": control.observed_state(execution)}
        raise HTTPException(409, "controlled execution requires owned finalization")

    if body.status == job.status and body.status != "running":
        return {**serialize_job(job, omit_config=current_user.get("scope") == "runner"), "warnings": []}
    if body.status not in _PATCH_TRANSITIONS[job.status]:
        hint = "; claim it with POST /jobs/{id}/claim" if body.status == "running" else ""
        raise HTTPException(
            status_code=409,
            detail=f"job is {job.status}; it cannot be set to {body.status}{hint}",
        )

    if job.status == "pending" and body.status == "done" and current_user.get("scope") == "runner":
        raise HTTPException(status_code=409, detail="Runner must claim the job before completion")
    if job.status == "running" and (body.status == "pending" or current_user.get("scope") == "runner"):
        provenance.require_claim_token(job, upload_token)

    completed_at = datetime.now(timezone.utc) if body.status in ("done", "failed") else None
    ordinary_claim_evidence.record_transition(db, job, body.status, upload_token, completed_at)
    job.status = body.status
    job.upload_token_hash = None
    if completed_at is not None:
        job.completed_at = completed_at
    if body.error_message is not None:
        job.error_message = body.error_message

    db.commit()
    db.refresh(job)

    # Notify on failure — but not for operator-initiated cancels (the user
    # clicked the button themselves; a webhook ping would just be noise)
    is_cancel = "cancelled" in (job.error_message or "").lower()
    if body.status == "failed" and not is_cancel:
        user = db.query(User).filter(User.github_id == current_user["github_id"]).first()
        if user and user.webhook_url:
            program_name = job.engagement.name if job.engagement else job.program_id
            message = (
                f"❌ VardrMap: {job.tool_type} job failed for {program_name}"
                + (f" — {job.error_message[:300]}" if job.error_message else "")
            )
            background_tasks.add_task(send_webhook, user.webhook_url, message)

    return {**serialize_job(job, omit_config=current_user.get("scope") == "runner"), "warnings": []}


@router.post("/jobs/{job_id}/claim")
def claim_job(
    job_id: str,
    request: Request,
    body: control.ClaimControl | None = None,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
    response: Response = None,
):
    return _claim_job(job_id, request, body, current_user, db, response, authorize=_writable_engagement)


def _claim_job(job_id, request, body, current_user, db, response, *, authorize, exact_filters=(), selected_run=None):
    """Atomically claim a pending job whose dependency, if any, is done in this
    engagement. An unmet dependency or non-pending status returns 409.

    The transition is a single conditional UPDATE (... WHERE status = 'pending'),
    so when two runners race for the same job exactly one wins — the database,
    not application-level read-then-write, enforces it. The affected row count
    tells us whether this caller made the transition.
    """
    managed_authority.begin_write(db)
    now = datetime.now(timezone.utc)

    # Re-evaluate before handing work to a runner. A job queued while the testing
    # window was open may be claimed after it closed, or after stop-work was
    # engaged. All three gates can refuse the claim.
    # This read does not weaken the claim race below: the conditional UPDATE is
    # still what arbitrates between two runners.
    warnings: list[dict] = []
    pending = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
        )
        .first()
    )
    if current_user.get("dashboard_job_id"):
        if body is None or selected_run is None or pending is None or job_id != current_user["dashboard_job_id"]:
            raise dashboard_authority.unavailable()
        dashboard_authority.validate_start(db, db.get(DashboardRunAuthority, job_id), lock=True)
    elif pending is not None:
        grant = db.get(DashboardRunAuthority, job_id)
        if grant is not None and grant.queued:
            raise HTTPException(409, "Pipeline job is reserved for its installation dispatcher")
    if exact_filters and (pending is None or not (_ordinary_reviewable(pending)
                          or current_user.get("dashboard_job_id") == job_id)
                          or db.query(ScanJob.id).filter(*exact_filters).scalar() is None):
        raise HTTPException(404, "Run request unavailable", headers={"Cache-Control": "no-store"})
    if pending is not None:
        authorize(pending, current_user, db)
        if pending.authorization_contract_required or pending.managed_approval_id:
            raise HTTPException(409, "managed authorization required; legacy claim refused")
    if pending is not None and pending.status == "pending":
        engagement = db.query(Engagement).filter_by(id=pending.program_id).with_for_update().populate_existing().one()
        concurrency_budget.before_claim(db, engagement, body)
        warnings = enforcement.as_warnings(
            enforcement.check(
                db,
                engagement,
                capability=pending.tool_type,
                targets=_job_policy_targets(
                    pending.program_id, pending.tool_type, pending.target_source, pending.config or {}, db
                ),
                now=now,
            )
        )

    snapshot = None
    if pending is not None and pending.status == "pending" and pending.tool_type == _VARDRGATE:
        case = db.query(AuthorizationTestCase).filter(
            AuthorizationTestCase.id == str((pending.config or {}).get("test_case_id") or ""),
            AuthorizationTestCase.program_id == pending.program_id,
        ).first()
        if not case:
            raise HTTPException(status_code=404, detail="Test case not found")
        snapshot = case.spec

    parent = aliased(ScanJob)
    dependency_ready = or_(
        ScanJob.depends_on.is_(None),
        exists().where(
            parent.id == ScanJob.depends_on,
            parent.program_id == ScanJob.program_id,
            parent.status == "done",
        ).correlate(ScanJob),
    )
    upload_token = secrets.token_urlsafe(32)
    upload_token_hash = hashlib.sha256(upload_token.encode()).hexdigest()
    claimed = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
            ScanJob.status == "pending",
            dependency_ready,
            *exact_filters,
            ScanJob.authorization_contract_required.is_(False),
            ScanJob.managed_approval_id.is_(None),
            ~ScanJob.program_id.in_(db.query(Engagement.id).filter(Engagement.stop_work_at.is_not(None))),
        )
        .update(
            {
                ScanJob.status: "running", ScanJob.started_at: now,
                ScanJob.case_snapshot: snapshot,
                ScanJob.upload_token_hash: upload_token_hash,
            },
            synchronize_session=False,
        )
    )
    if claimed == 0:
        # Diagnose the refusal before releasing the engagement lock.
        job = (
            db.query(ScanJob.status, dependency_ready.label("dependency_ready"))
            .filter(
                ScanJob.id == job_id,
                ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
            )
            .first()
        )
        db.rollback()
        if not job:
            raise HTTPException(status_code=404)
        if job.status == "pending" and not job.dependency_ready:
            raise HTTPException(409, "job dependency must be done in this engagement before claim")
        raise HTTPException(status_code=409, detail=f"job is already {job.status}")

    target_receipt = target_budget.charge(engagement, pending, snapshot, body)
    duration_receipt = duration_budget.allocate(engagement, body)
    execution = None
    claim_evidence = None
    ordinary_execution = None
    if body is not None:
        execution = control.issue(db, job_id, current_user, request, body, target_receipt, duration_receipt)
        if selected_run is not None:
            ordinary_execution = ordinary_recovery.bind_selected_run(
                db, pending, current_user["github_id"], *selected_run,
            )
    elif pending is not None and pending.tool_type != _VARDRGATE and _ordinary_reviewable(pending):
        claim_evidence = ordinary_claim_evidence.record(
            db, pending, current_user["github_id"], request, now, upload_token_hash,
        )
    if response is not None:
        control.no_store(response)
    db.commit()

    job = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
        )
        .first()
    )
    data = serialize_job(job)
    if job.case_snapshot is not None:
        data["config"] = {**data["config"], "test_case": job.case_snapshot}
    return {**data, "warnings": warnings, "upload_token": upload_token,
            **({"execution_control": execution} if execution else {}),
            **({"ordinary_execution": ordinary_execution} if ordinary_execution else {}),
            **({"ordinary_claim_evidence": claim_evidence} if claim_evidence else {})}


def _retained_failed_stop(db: Session, job: ScanJob, execution: JobExecution, contract: ManagedContract):
    if (
        job.tool_type != _VARDRGATE or job.status != "failed" or job.completed_at is None
        or execution.state != "failed" or execution.capacity_reserved is not False
        or contract.consumed is not True or type(contract.fence) is not int or contract.fence < 1
    ):
        return None

    stop = (
        db.query(ManagedStop)
        .filter_by(contract_id=contract.id, job_id=job.id, attempt_id=contract.attempt_id,
                   fence=contract.fence, outcome="failed", finished_at=job.completed_at)
        .filter(~exists().where(ManagedResult.contract_id == contract.id))
        .one_or_none()
    )
    if stop is None or stop.cause not in FAIL_CAUSES | {"observed_exit"}:
        return None
    try:
        if stop.contract_sha256 != managed_digest(contract.envelope):
            return None
    except WireRefused:
        return None
    binding = {
        **control.binding(execution),
        "contract_id": contract.id,
        "attempt_id": contract.attempt_id,
        "fence": contract.fence,
        "contract_sha256": stop.contract_sha256,
    }
    if stop.receipt_sha256 != stop_hash(binding, stop.outcome, stop.cause):
        return None
    return {
        "job_id": job.id, "engagement_id": job.program_id, "attempt_id": stop.attempt_id,
        "outcome": stop.outcome, "termination_confirmed": True,
    }


@router.get("/jobs/{job_id}/execution")
def execution_status(job_id: str, request: Request, current_user: dict = Depends(get_current_user),
                     db: Session = Depends(get_db), response: Response = None):
    control.no_store(response)
    job = db.query(ScanJob).filter(ScanJob.id == job_id,
        ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db))).first()
    if not job:
        raise HTTPException(404)
    execution = db.query(JobExecution).filter_by(job_id=job_id).first()
    if not execution:
        ordinary_claim = ordinary_claim_evidence.observe(db, job, current_user)
        if ordinary_claim is None:
            raise HTTPException(404)
        return ordinary_claim
    state = control.observed_state(execution)
    receipt = {**control.binding(execution), "state": state, "status": job.status,
               "termination_confirmed": execution.state == "cancelled"}
    ordinary = ordinary_recovery.observe(db, job, execution, current_user, request)
    if ordinary is not None:
        receipt.update(ordinary)
    if (job.authorization_contract_required and job.managed_approval_id
            and current_user.get("scope") == "full" and current_user["github_id"] == execution.owner):
        # Read the retained claim, including after enrollment revocation. This
        # identifier can correlate evidence but cannot authorize another attempt.
        contract = (db.query(ManagedContract)
            .options(load_only(ManagedContract.attempt_id, ManagedContract.consumed, ManagedContract.fence))
            .join(ManagedApproval, ManagedApproval.id == ManagedContract.approval_record_id)
            .join(ManagedEnrollment, ManagedEnrollment.id == ManagedApproval.enrollment_id)
            .filter(ManagedContract.job_id == job.id, ManagedApproval.id == job.managed_approval_id,
                    ManagedApproval.job_id == job.id, ManagedApproval.engagement_id == job.program_id,
                    ManagedApproval.owner == execution.owner, ManagedEnrollment.owner == execution.owner,
                    ManagedEnrollment.runner_id == execution.runner_id, ManagedEnrollment.origin == execution.origin,
                    ManagedEnrollment.principal_hash == execution.principal_hash)
            .one_or_none())
        if contract and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", contract.attempt_id):
            receipt["managed_attempt_id"] = contract.attempt_id
            stop = _retained_failed_stop(db, job, execution, contract)
            if stop is not None:
                receipt["managed_stop"] = stop
            installations = _active_contact_bindings(db, execution.owner)
            if installations:
                receipt["journal_recovery"] = {
                    "installations": installations, "engagement_id": job.program_id,
                    "association_sha256": managed_digest({"origin": execution.origin, "runner_id": execution.runner_id,
                                                         "principal_sha256": execution.principal_hash}),
                }
    return receipt


@router.post("/jobs/{job_id}/ordinary-recovery")
def associate_ordinary_recovery(
    job_id: str,
    body: ordinary_recovery.RecoveryRequest,
    request: Request,
    response: Response,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    control.no_store(response)
    execution = control.owned(db, job_id, current_user, request, body)
    job = db.query(ScanJob).filter_by(id=job_id).one()
    _writable_engagement(job, current_user, db)
    return ordinary_recovery.associate(db, job, execution, body, request.headers.getlist("X-Vardr-Ordinary-Request"))


@router.post("/jobs/{job_id}/control")
def refresh_execution(job_id: str, body: control.ControlRequest, request: Request,
                      current_user: dict = Depends(get_current_user), db: Session = Depends(get_db), response: Response = None):
    control.no_store(response)
    execution = control.owned(db, job_id, current_user, request, body)
    job = db.query(ScanJob).filter_by(id=job_id).one()
    _writable_engagement(job, current_user, db)
    if job.authorization_contract_required or job.managed_approval_id:
        raise HTTPException(409, "managed live control unsupported by legacy adapter")
    if current_user.get("dashboard_job_id") and execution.state == "active":
        grant = db.get(DashboardRunAuthority, job_id)
        if not dashboard_authority.still_current(db, grant, job):
            execution.state = "cancel_requested"
    if job.engagement.stop_work_at is not None and execution.state == "active":
        execution.state = "cancel_requested"
    if execution.expires_at <= control.now() and execution.state == "active":
        execution.state = "uncertain"
    action = "continue" if execution.state == "active" and job.status == "running" else "cancel"
    if action == "continue":
        execution.expires_at = control.now() + control.timedelta(seconds=control.LEASE_SECONDS)
    db.commit()
    return {**control.binding(execution), "action": action, "lease_seconds": control.LEASE_SECONDS}


@router.post("/jobs/{job_id}/execution-finish")
def finish_execution(job_id: str, body: control.FinishControl, request: Request,
                     current_user: dict = Depends(get_current_user), db: Session = Depends(get_db), response: Response = None):
    control.no_store(response)
    execution = control.owned(db, job_id, current_user, request, body)
    job = db.query(ScanJob).filter_by(id=job_id).one()
    _writable_engagement(job, current_user, db)
    if job.authorization_contract_required or job.managed_approval_id:
        raise HTTPException(409, "managed finalization unsupported by legacy adapter")
    stop = ordinary_recovery.finish_stop(db, job, execution, body)
    acknowledgement = {"state": body.outcome, **({"stop": stop} if stop is not None else {})}
    if execution.state in control.TERMINAL_STATES:
        if execution.state != body.outcome:
            raise HTTPException(409, "execution already finalized")
        return acknowledgement
    if body.outcome == "completed" and current_user.get("dashboard_job_id"):
        if not dashboard_authority.still_current(db, db.get(DashboardRunAuthority, job_id), job):
            execution.state = "cancel_requested"
            db.commit()
            raise HTTPException(409, "Dashboard authorization changed before completion")
    if body.outcome == "completed" and (execution.state != "active" or execution.expires_at <= control.now()
                                        or job.engagement.stop_work_at is not None):
        execution.state = "cancel_requested"
        db.commit()
        raise HTTPException(409, "stop or expired lease prevents successful completion")
    execution.state = body.outcome
    if body.outcome != "uncertain":
        execution.capacity_reserved = False
        job.status = "done" if body.outcome == "completed" else "failed"
        job.upload_token_hash = None
        job.completed_at = datetime.now(timezone.utc)
        job.error_message = "" if body.outcome == "completed" else body.outcome
    db.commit()
    return acknowledgement


def serialize_event(e: JobEvent) -> dict:
    return {
        "id":             e.id,
        "job_id":         e.job_id,
        "kind":           e.kind,
        "text":           e.text,
        "created_at":     e.created_at.isoformat() if e.created_at else None,
    }


@router.post("/jobs/{job_id}/events", status_code=201)
@limiter.limit("600/minute")
def create_job_event(
    request: Request,
    job_id: str,
    body: EventCreate,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """VardrRunner posts lifecycle events here while executing a job."""
    job = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
        )
        .first()
    )
    if not job:
        raise HTTPException(status_code=404)
    _writable_engagement(job, current_user, db)

    event = JobEvent(
        job_id=job_id,
        owner_github_id=current_user["github_id"],
        kind=body.kind,
        text=body.text,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    if body.kind in ("done", "failed"):
        _sse.notify(job.program_id, {"type": "job_update", "job_id": job_id, "status": body.kind})
    return serialize_event(event)


@router.delete("/jobs/{job_id}")
def delete_job(
    job_id: str,
    current_user: dict = Depends(require_full_scope),
    db: Session = Depends(get_db),
):
    """Permanently delete a job and its events. Useful for removing stuck jobs.

    Operator-only: a runner-scoped key executes and reports jobs, it never
    removes their records."""
    job = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
        )
        .first()
    )
    if not job:
        raise HTTPException(status_code=404)
    job = control.lock_job(db, job_id, current_user)
    _writable_engagement(job, current_user, db)
    execution = db.get(JobExecution, job_id)
    if execution is not None:
        if execution.capacity_reserved:
            raise HTTPException(409, "unresolved execution capacity cannot be deleted")
        if execution.state not in control.TERMINAL_STATES:
            raise HTTPException(409, "execution must reach a confirmed terminal state before deletion")
    log_action(db, current_user["github_id"], "delete", "scan_job", job_id, job.program_id)
    db.delete(job)
    db.commit()
    return {"message": "Job deleted"}


@router.get("/jobs/{job_id}/events")
def get_job_events(
    job_id: str,
    limit: Optional[int] = Query(default=None, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Frontend polls this to stream job lifecycle events into the Terminal."""
    job = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
        )
        .first()
    )
    if not job:
        raise HTTPException(status_code=404)

    query = db.query(JobEvent).filter(JobEvent.job_id == job_id)
    total = query.count()
    events = query.order_by(JobEvent.created_at.asc(), JobEvent.id).offset(offset).limit(limit).all()
    return {"events": [serialize_event(e) for e in events], "total": total, "limit": limit, "offset": offset}


# -----------------------------------------------------------------------------
# VardrGate result upload
# -----------------------------------------------------------------------------

# VardrGate's model.Severity — identical to the set used everywhere else here, so
# no translation is needed, only validation.
_VG_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_MAX_RESULT_BYTES = 512_000


class IdentityPreflightResult(BaseModel):
    identity_id: str = Field(min_length=1, max_length=200)
    status: Literal["passed", "failed"]
    reason: Literal[
        "identity_verified", "credential_rejected", "identity_mismatch",
        "unexpected_status", "execution_error",
    ]
    status_code: int = Field(ge=0, le=599, strict=True)


class ToolEvidenceProvenance(BaseModel):
    hash_basis: Literal["unknown", "verified_runtime_binary", "qualified_managed_binary", "approved_plan_not_observed"] = "unknown"
    sha256: str = Field(default="unknown", pattern=r"^([a-f0-9]{64}|unknown)$")
    version: str = Field(default="unknown", min_length=1, max_length=80)


class RunnerEvidenceProvenance(BaseModel):
    runner_version: str = Field(default="unknown", min_length=1, max_length=80)
    tools: dict[Literal["vardrgate_api_test", "dnsx", "httpx"], ToolEvidenceProvenance] = Field(default_factory=dict)


class VardrGateUpload(BaseModel):
    """One `engine.Result` from VardrGate.

    Fields mirror the Go struct. `executions[].body` and every credential value
    carry `json:"-"` upstream, so a well-behaved runner never sends them — but
    everything stored here is redacted regardless, because the guarantee should
    not rest on the sender.
    """

    provenance: RunnerEvidenceProvenance | None = None
    case_hash: str = Field(default="", pattern=r"^([a-f0-9]{64})?$")
    test_case_id: str = Field(default="", max_length=200)
    executions: list[dict] = Field(default_factory=list, max_length=100)
    findings: list[dict] = Field(default_factory=list, max_length=500)
    preflight: list[IdentityPreflightResult] = Field(default_factory=list, max_length=100)
    assessments: list[dict] = Field(default_factory=list, max_length=100)

    @field_validator("findings", mode="before")
    @classmethod
    def legacy_empty_findings(cls, value):
        # Older Gate binaries encode a nil slice as null. Other malformed
        # shapes still fail validation; execution errors remain in executions.
        return [] if value is None else value


def _finding_description(finding: dict) -> str:
    """Readable detail: which identity, how confident, and the evidence lines."""
    parts: list[str] = []
    identity = str(finding.get("identity_id") or "").strip()
    if identity:
        parts.append(f"identity: {identity}")
    confidence = str(finding.get("confidence") or "").strip()
    if confidence:
        parts.append(f"confidence: {confidence}")
    evidence = finding.get("evidence")
    if isinstance(evidence, list):
        for line in evidence[:20]:
            if str(line).strip():
                parts.append(str(line))
    return redaction.redact_text("\n".join(parts))


@router.post("/jobs/{job_id}/upload")
def upload_job_result(
    job_id: str,
    body: VardrGateUpload,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
    upload_token: str | None = Header(default=None, alias="X-Job-Upload-Token"),
):
    """Receive a VardrGate result and file it against the engagement.

    Findings become `scan_items` with `source="vardrgate"`, which puts them
    through the triage and promote-to-finding flow nuclei results already use
    rather than inventing a parallel one. `template_id` carries the VardrGate test
    case id, the same role a nuclei template id plays.

    Executions become `evidence` — the request/response record backing each
    finding, with the content hash and retention handling that entity already
    provides.

    Everything is redacted on write. VardrGate excludes credential values and
    response bodies from its own JSON, but a control that depends on the sender
    behaving is not a control.
    """
    job = (
        db.query(ScanJob)
        .filter(
            ScanJob.id == job_id,
            ScanJob.program_id.in_(accessible_engagement_ids(current_user["github_id"], db)),
        )
        .with_for_update()
        .first()
    )
    if not job:
        raise HTTPException(status_code=404)
    _writable_engagement(job, current_user, db)

    if job.authorization_contract_required or job.managed_approval_id:
        raise HTTPException(409, "managed result adapter required")
    if job.tool_type != _VARDRGATE:
        raise HTTPException(
            status_code=400,
            detail=f"job {job_id} is a '{job.tool_type}' job; /upload accepts {_VARDRGATE} results",
        )

    provenance.verify_upload(job, upload_token, {_VARDRGATE})

    result = store_gate_result(db, job, body, current_user)
    if result["already_processed"]:
        return result
    db.commit()
    _sse.notify(job.program_id, {"type": "job_update", "job_id": job.id, "status": job.status})
    return result


def store_gate_result(db, job, body, current_user):
    """Shared redacted evidence projection; caller owns authorization/transaction.

    Never register this helper as a route or use it to bypass the legacy managed
    guard. The managed adapter supplies its stronger owned-attempt validation.
    """
    receipt_payload = body.model_dump()
    if body.provenance is None:
        receipt_payload.pop("provenance")  # Keep historical upload receipt hashes unchanged.
    # Preserve hashes of legacy receipts created before case_hash existed.
    if not body.case_hash:
        receipt_payload.pop("case_hash")
    if not body.preflight:
        receipt_payload.pop("preflight")
    if not body.assessments:
        receipt_payload.pop("assessments")
    else:
        receipt_payload["assessments"] = [assessments.safe_semantic_row(a) for a in body.assessments]
    canonical_payload = json.dumps(
        receipt_payload, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    if len(canonical_payload) > _MAX_RESULT_BYTES:
        raise HTTPException(status_code=413, detail="result payload is too large")
    payload_hash = hashlib.sha256(canonical_payload).hexdigest()

    receipt = db.query(JobResultReceipt).filter(JobResultReceipt.job_id == job.id).first()
    if receipt:
        if receipt.payload_hash != payload_hash:
            # Historical receivers ignored Gate's assessments. Accept identical
            # legacy execution receipts as a no-op; never rewrite their evidence.
            legacy_payload = {k: v for k, v in receipt_payload.items() if k != "assessments"}
            legacy_hash = hashlib.sha256(json.dumps(legacy_payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")).hexdigest()
            if receipt.payload_hash == legacy_hash:
                return {"job_id": job.id, "scan_items_created": receipt.scan_items_created, "evidence_created": receipt.evidence_created, "already_processed": True}
            raise HTTPException(
                status_code=409,
                detail="this job already has a different uploaded result",
            )
        return {
            "job_id": job.id,
            "scan_items_created": receipt.scan_items_created,
            "evidence_created": receipt.evidence_created,
            "already_processed": True,
        }

    # The test case id on the job is authoritative: it is what was queued. A
    # mismatched id in the payload means the runner ran something else.
    queued_case = str((job.config or {}).get("test_case_id") or "")
    template_id = str(body.test_case_id or "")[:200]

    target = ""
    case = (
        db.query(AuthorizationTestCase)
        .filter(
            AuthorizationTestCase.id == queued_case,
            AuthorizationTestCase.program_id == job.program_id,
        )
        .first()
    )
    spec = job.case_snapshot
    authoritative_spec = spec or (case.spec if case else {})
    if spec and body.case_hash and body.case_hash != assessments.case_hash(spec):
        raise HTTPException(status_code=400, detail="Result case_hash does not match the claimed case snapshot")
    if authoritative_spec:
        target = str((authoritative_spec.get("request") or {}).get("url") or "")[:2000]
        authoritative_id = str(authoritative_spec.get("id") or "")
        if template_id and template_id != authoritative_id:
            raise HTTPException(
                status_code=400,
                detail="result test_case_id does not match the test case queued for this job",
            )
        template_id = authoritative_id

    created_items = 0
    for finding in body.findings:
        if not isinstance(finding, dict):
            continue
        severity = str(finding.get("severity") or "info").lower().strip()
        if severity not in _VG_SEVERITIES:
            # Unknown severity ranks below info upstream; mirror that rather than
            # guessing, so an added level never silently reads as critical.
            severity = "info"
        message = redaction.redact_text(str(finding.get("message") or ""))
        db.add(
            ScanItem(
                program_id=job.program_id,
                source="vardrgate",
                template_id=template_id,
                title=message[:200] or str(finding.get("category") or "authorization finding"),
                severity=severity,
                asset=target,
                matched_at=target,
                type=str(finding.get("category") or "")[:50],
                description=_finding_description(finding),
                status="new",
                job_id=job.id,
            )
        )
        created_items += 1

    verified = bool(spec and body.case_hash == assessments.case_hash(spec))
    job.assessment = {
        **assessments.assess(
            spec, body.executions, created_items, case_verified=verified,
            preflight=[p.model_dump() for p in body.preflight],
            semantic=[assessments.safe_semantic_row(a) for a in body.assessments],
        ),
        "case_id": queued_case or None,
        "case_ref": template_id or None,
    }
    decisions = {
        i["identity_id"]: i["expected_decision"] for i in job.assessment["identities"]
    } if verified else {}
    created_evidence = 0
    records = [(e, False) for e in body.executions] + [
        (p.model_dump(), True) for p in body.preflight
    ]
    for execution, is_preflight in records:
        if not isinstance(execution, dict):
            continue
        identity = redaction.redact_text(str(execution.get("identity_id") or "unknown"))
        outcome = execution.get("observed_outcome")
        if not isinstance(outcome, str) or outcome not in {
            "allow", "deny", "not_found", "redirect", "server_error", "client_error", "error",
        }:
            outcome = "unknown"
        detail: dict[str, Any] = {
            "case_hash": body.case_hash or None,
            "case_snapshot_verified": verified,
            "identity_id": identity,
            "status_code": execution.get("status_code"),
            "observed_outcome": execution.get("observed_outcome"),
            "duration_ms": execution.get("duration_ms"),
            "headers": execution.get("headers") or {},
        }
        if is_preflight:
            detail = {
                "phase": "identity_preflight", "case_hash": body.case_hash or None,
                "case_snapshot_verified": verified, **execution,
            }
        if execution.get("error"):
            detail["error"] = execution.get("error")
            detail["error_kind"] = execution.get("error_kind")
        if isinstance(execution.get("response_profile"), dict):
            # Newer VardrGate versions emit a body-free structural profile.
            # Preserve it as evidence without coupling this endpoint to that
            # independently versioned schema.
            detail["response_profile"] = execution["response_profile"]
        if not is_preflight:
            semantic_rows = [assessments.safe_semantic_row(a) for a in body.assessments if a.get("identity_id") == execution.get("identity_id")]
            if semantic_rows:
                detail["scanner_assessments"] = semantic_rows
        detail["provenance"] = {
            **(body.provenance.model_dump() if body.provenance else {"runner_version": "unknown", "tools": {}}),
            "basis": "runner_reported_not_server_attested",
        }
        text = json.dumps(redaction.redact_mapping(detail), indent=2, sort_keys=True, default=str)
        db.add(
            Evidence(
                program_id=job.program_id,
                job_id=job.id,
                case_id=case.id if case else None,
                case_ref=template_id or None,
                # Never turn an overlong identifier into a different identity.
                # The redacted body retains it; nullable metadata stays unknown.
                identity_id=identity if len(identity) <= 200 else None,
                observed_outcome=outcome,
                expected_decision="unknown" if is_preflight else decisions.get(identity, "unknown"),
                kind="tool_result",
                title=f"vardrgate · {'session preflight · ' if is_preflight else ''}{identity} → {execution.get('status_code', '?')}"[:200],
                body=text,
                content_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
                collector="vardrrunner",
                source="vardrgate",
                sensitivity="confidential",
                retention="engagement",
                redacted=True,
                collected_at=datetime.now(timezone.utc),
            )
        )
        created_evidence += 1

    log_action(db, current_user["github_id"], "create", "vardrgate_result", job.id, job.program_id)
    db.add(JobResultReceipt(
        job_id=job.id,
        payload_hash=payload_hash,
        scan_items_created=created_items,
        evidence_created=created_evidence,
    ))

    return {
        "job_id": job.id,
        "scan_items_created": created_items,
        "evidence_created": created_evidence,
        "already_processed": False,
    }
