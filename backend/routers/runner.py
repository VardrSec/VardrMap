"""
Runner heartbeat — VardrRunner posts its status; frontend polls to display
real connectivity, hostname, version, and tool availability in the Bridge.
"""
import asyncio
import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

import sse as _sse
from db import SessionLocal, get_db
from deps import get_current_user, get_engagement_or_404
from limiter import limiter
from models import RunnerHeartbeat, ScopeItem
from security import strip_html
from serializers import serialize_engagement

router = APIRouter(tags=["runner"])

# Runner is considered "online" if a heartbeat was received within this window.
_ONLINE_TIMEOUT_SECONDS = 300  # 5 minutes


def _age_seconds(last_seen: datetime, now: datetime | None = None) -> float:
    """Return seconds since last_seen. Handles both naive (SQLite) and aware datetimes."""
    now = now or datetime.now(timezone.utc)
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    return (now - last_seen).total_seconds()


def _serialize(hb: RunnerHeartbeat, now: datetime) -> dict:
    age = _age_seconds(hb.last_seen, now)
    last_seen = hb.last_seen.replace(tzinfo=timezone.utc) if hb.last_seen.tzinfo is None else hb.last_seen.astimezone(timezone.utc)
    freshness = "unknown" if age < 0 else "recent" if age < _ONLINE_TIMEOUT_SECONDS else "stale"
    return {
        "online":    freshness == "recent",
        "freshness": freshness,
        "last_seen": last_seen.isoformat(),
        "hostname":  hb.hostname  or "",
        "version":   hb.version   or "",
        "os":        hb.os_info   or "",
        "tools":     hb.tools     or {},
    }


class HeartbeatPayload(BaseModel):
    hostname: str = Field(default="", max_length=200)
    version:  str = Field(default="", max_length=100)
    os:       str = Field(default="", max_length=200)
    tools:    dict[str, dict] = Field(default_factory=dict)  # {"httpx": {"ok": true, "version": "v1.6.9"}, ...}

    @field_validator("hostname", "version", "os", mode="before")
    @classmethod
    def sanitize(cls, v): return strip_html(v) if v else ""


@router.get("/engagements/{program_id}")
def get_program_for_runner(
    program_id: str,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Read-only engagement fetch — registered here (outside require_full_scope) so
    runner-scoped keys can resolve scope/targets when executing jobs."""
    engagement = get_engagement_or_404(program_id, current_user, db)
    return serialize_engagement(engagement, db, github_id=current_user["github_id"])


@router.get("/engagements/{program_id}/scope")
def get_program_scope(
    program_id: str,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Scope-only fetch for runners that only need the target list."""
    get_engagement_or_404(program_id, current_user, db)
    items = db.query(ScopeItem).filter(ScopeItem.program_id == program_id).all()
    in_scope  = [{"id": i.id, "value": i.value, "kind": i.kind, "notes": i.notes} for i in items if i.scope_type == "in"]
    out_scope = [{"id": i.id, "value": i.value, "kind": i.kind, "notes": i.notes} for i in items if i.scope_type == "out"]
    return {"in": in_scope, "out": out_scope}


@router.get("/runner/engagements/{program_id}/recon")
def get_program_recon(
    program_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    status_code: int | None = None,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Runner-readable recon selection; delegated tokens are query-bound in resolve()."""
    from routers.recon import get_recon

    return get_recon(program_id, limit=limit, offset=offset, search=None,
                     status_code=status_code, job_id=None, source=None,
                     current_user=current_user, db=db)


@router.post("/runner/heartbeat")
@limiter.limit("60/minute")
def post_heartbeat(
    request: Request,
    body: HeartbeatPayload,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """VardrRunner posts its status here at the start of `jobs run` and on `vardrrunner heartbeat`.

    Upserted per (user, hostname) so multiple machines — e.g. a laptop and a
    VPS — each keep their own status row.
    """
    hb = (
        db.query(RunnerHeartbeat)
        .filter(
            RunnerHeartbeat.owner_github_id == current_user["github_id"],
            RunnerHeartbeat.hostname == body.hostname,
        )
        .first()
    )
    now = datetime.now(timezone.utc)
    if hb:
        hb.version   = body.version
        hb.os_info   = body.os
        hb.tools     = body.tools
        hb.last_seen = now
    else:
        hb = RunnerHeartbeat(
            owner_github_id = current_user["github_id"],
            hostname  = body.hostname,
            version   = body.version,
            os_info   = body.os,
            tools     = body.tools,
            last_seen = now,
        )
        db.add(hb)
    db.commit()
    db.refresh(hb)
    return {"ok": True, "last_seen": hb.last_seen.isoformat()}


@router.get("/engagements/{program_id}/jobs/stream")
async def stream_job_events(
    program_id: str,
    current_user: dict = Depends(get_current_user),
):
    """SSE endpoint — streams job status changes to the frontend.
    Auth check uses a transient session to avoid holding a connection for the stream lifetime."""
    db = SessionLocal()
    try:
        get_engagement_or_404(program_id, current_user, db)
    finally:
        db.close()

    async def generate():
        q = _sse.subscribe(program_id)
        try:
            yield f"data: {json.dumps({'connected': True})}\n\n"
            while True:
                try:
                    event = await asyncio.wait_for(q.get(), timeout=20.0)
                    yield f"data: {json.dumps(event)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            _sse.unsubscribe(program_id, q)

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.get("/runner/status")
def get_runner_status(
    response: Response,
    current_user: dict = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Frontend polls this to check connected runners.

    `runners` lists every machine that has ever sent a heartbeat (newest first).
    The top-level fields mirror the most recently seen runner for backward
    compatibility; `online` is true if ANY runner is online.
    """
    response.headers["Cache-Control"] = "no-store"
    now = datetime.now(timezone.utc)
    observation = {
        "schema_version": 1,
        "checked_at": now.isoformat(),
        "stale_after_seconds": _ONLINE_TIMEOUT_SECONDS,
    }
    rows = (
        db.query(RunnerHeartbeat)
        .filter(RunnerHeartbeat.owner_github_id == current_user["github_id"])
        .order_by(RunnerHeartbeat.last_seen.desc())
        .all()
    )
    if not rows:
        return {
            **observation,
            "freshness": "unknown",
            "online":    False,
            "last_seen": None,
            "hostname":  None,
            "version":   None,
            "os":        None,
            "tools":     {},
            "runners":   [],
        }
    runners = [_serialize(hb, now) for hb in rows]
    most_recent = runners[0]
    return {
        **observation,
        "freshness": "recent" if any(r["online"] for r in runners) else most_recent["freshness"],
        "online":    any(r["online"] for r in runners),
        "last_seen": most_recent["last_seen"],
        "hostname":  most_recent["hostname"],
        "version":   most_recent["version"],
        "os":        most_recent["os"],
        "tools":     most_recent["tools"],
        "runners":   runners,
    }
