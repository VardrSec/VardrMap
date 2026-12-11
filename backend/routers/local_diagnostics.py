"""Owner requests and contact observations for the fixed local diagnostic."""

import re
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator
from sqlalchemy import DateTime, String, bindparam, text
from sqlalchemy.orm import Session

from db import get_db
from deps import require_full_scope
from execution_control import no_store
from models import ApiKey, Engagement, LocalDiagnostic
from routers.apikeys import _contact

router = APIRouter(prefix="/engagements/{engagement_id}/local-diagnostics")
_TERMINAL = frozenset({"completed", "stopped", "failed"})
_STALE_AFTER = timedelta(seconds=12)
_TRANSITIONS = {
    "pending": {"starting", "stopped"},
    "starting": {"running", "stopping", "uncertain"} | _TERMINAL,
    "running": {"running", "stopping", "uncertain"} | _TERMINAL,
    "stopping": {"stopping", "uncertain"} | _TERMINAL,
    "uncertain": {"uncertain"} | _TERMINAL,
}


class DiagnosticRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: UUID
    binding: str = Field(pattern=r"^[0-9a-f]{64}$")


class DiagnosticResult(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    checks_completed: int = Field(ge=0, le=1)
    child_processes_started: int = Field(ge=0, le=1)
    child_processes_reaped: int = Field(ge=0, le=1)


class DiagnosticObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state: Literal["starting", "running", "stopping", "uncertain", "completed", "stopped", "failed"]
    result: DiagnosticResult | None = None

    @model_validator(mode="after")
    def validate_result(self):
        if (self.result is not None) != (self.state in _TERMINAL):
            raise ValueError("A terminal observation requires a diagnostic result")
        result = self.result
        if result is not None:
            if not result.checks_completed <= result.child_processes_started == result.child_processes_reaped:
                raise ValueError("A terminal result requires confirmed descendant termination")
            if self.state == "completed" and result.checks_completed != 1:
                raise ValueError("A completed result requires the fixed diagnostic check")
        return self


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _stamp(value):
    return value.replace(tzinfo=timezone.utc).isoformat() if value is not None else None


def _unavailable():
    return HTTPException(404, "Local diagnostic unavailable", headers={"Cache-Control": "no-store"})


def _owner(
    engagement_id: UUID,
    user: dict = Depends(require_full_scope),
    db: Session = Depends(get_db),
):
    if user.get("auth_method") != "local":
        raise _unavailable()
    owner = user["github_id"]
    if db.query(Engagement.id).filter_by(id=str(engagement_id), owner_github_id=owner).first() is None:
        raise _unavailable()
    return owner


def _host_contact(
    key: ApiKey = Depends(_contact),
    identity: str | None = Header(default=None, alias="X-Contact-Identity"),
):
    if key.contact_operation is not None or identity != f"{key.id}:{key.installation_binding}":
        raise _unavailable()
    return key


def _host_active(db, key):
    return db.query(ApiKey.id).filter_by(
        id=key.id, key_hash=key.key_hash, scope="contact", github_id=key.github_id,
        installation_binding=key.installation_binding, revoked_at=None, contact_operation=None,
    )


def _rows(db, engagement_id, owner, request_id):
    return db.query(LocalDiagnostic).filter_by(
        request_id=str(request_id), engagement_id=str(engagement_id), owner_id=owner,
    )


def _get(rows):
    row = rows.populate_existing().one_or_none()
    if row is None:
        raise _unavailable()
    return row


def _projection(row, now):
    state = row.state
    if state in ("starting", "running", "stopping"):
        if row.observed_at is None or not timedelta(0) <= now - row.observed_at < _STALE_AFTER:
            state = "uncertain"
        elif row.stop_requested_at is not None:
            state = "stopping"
    return {
        "request_id": row.request_id,
        "engagement_id": row.engagement_id,
        "owner": row.owner_id,
        "binding": row.installation_binding,
        "state": state,
        "stop_requested": row.stop_requested_at is not None,
        "result": row.result,
        "requested_at": _stamp(row.requested_at),
        "observed_at": _stamp(row.observed_at),
        "stop_requested_at": _stamp(row.stop_requested_at),
    }


@router.get("")
def list_diagnostics(
    engagement_id: UUID, response: Response, owner: str = Depends(_owner),
    db: Session = Depends(get_db),
):
    no_store(response)
    now = _now()
    keys = db.query(
        ApiKey.installation_binding, ApiKey.contact_local_diagnostic_expires, ApiKey.contact_desktop_link_expires,
    ).filter_by(
        scope="contact", github_id=owner, revoked_at=None, contact_operation=None,
    ).filter(ApiKey.installation_binding.is_not(None)).order_by(ApiKey.installation_binding).all()
    keys = [(binding, expires, desktop) for binding, expires, desktop in keys
            if re.fullmatch(r"[0-9a-f]{64}", binding)]
    requests = db.query(LocalDiagnostic).filter_by(
        engagement_id=str(engagement_id), owner_id=owner,
    ).order_by(LocalDiagnostic.requested_at.desc(), LocalDiagnostic.request_id).all()
    return {
        "requests": [_projection(row, now) for row in requests],
        "installations": [
            {"binding": binding, "observed_at": _stamp(now), "expires_at": _stamp(expires)}
            for binding, expires, _ in keys if expires is not None and expires > now
        ],
        "contacts": [binding for binding, _, desktop in keys if desktop is not None],
    }


@router.post("")
def request_diagnostic(
    engagement_id: UUID, payload: DiagnosticRequest, response: Response,
    owner: str = Depends(_owner), db: Session = Depends(get_db),
):
    """Establish inert intent once, even if the response was lost."""
    no_store(response)
    now = _now()
    db.execute(text("""
        INSERT INTO local_diagnostics
            (request_id, engagement_id, owner_id, installation_binding, state, requested_at)
        SELECT :request_id, :engagement_id, :owner, :binding, 'pending', :now
        WHERE EXISTS (
            SELECT 1 FROM api_keys
            WHERE github_id = :owner AND scope = 'contact' AND installation_binding = :binding
              AND revoked_at IS NULL AND contact_operation IS NULL AND contact_local_diagnostic_expires > :now
        ) AND EXISTS (
            SELECT 1 FROM programs WHERE id = :engagement_id AND owner_github_id = :owner
        )
        ON CONFLICT (request_id) DO NOTHING
    """).bindparams(
        bindparam("request_id", type_=String()),
        bindparam("engagement_id", type_=String()),
        bindparam("owner", type_=String()),
        bindparam("binding", type_=String()),
        bindparam("now", type_=DateTime()),
    ), {
        "request_id": str(payload.request_id), "engagement_id": str(engagement_id),
        "owner": owner, "binding": payload.binding, "now": now,
    })
    row = _get(_rows(db, engagement_id, owner, payload.request_id))
    if row.installation_binding != payload.binding:
        raise HTTPException(409, "Diagnostic request binding changed")
    result = _projection(row, now)
    db.commit()
    return result


@router.get("/{request_id}")
def get_diagnostic(
    engagement_id: UUID, request_id: UUID, response: Response,
    owner: str = Depends(_owner), db: Session = Depends(get_db),
):
    no_store(response)
    return _projection(_get(_rows(db, engagement_id, owner, request_id)), _now())


@router.post("/{request_id}/stop")
def stop_diagnostic(
    engagement_id: UUID, request_id: UUID, response: Response,
    owner: str = Depends(_owner), db: Session = Depends(get_db),
):
    no_store(response)
    now = _now()
    rows = _rows(db, engagement_id, owner, request_id)
    rows.filter(
        LocalDiagnostic.state.not_in(_TERMINAL), LocalDiagnostic.stop_requested_at.is_(None),
    ).update({LocalDiagnostic.stop_requested_at: now}, synchronize_session=False)
    result = _projection(_get(rows), now)
    db.commit()
    return result


def _host_rows(db, engagement_id, request_id, key):
    return _rows(db, engagement_id, key.github_id, request_id).filter(
        LocalDiagnostic.installation_binding == key.installation_binding,
        _host_active(db, key).exists(),
    )


@router.get("/{request_id}/host")
def get_host_diagnostic(
    engagement_id: UUID, request_id: UUID, response: Response,
    key: ApiKey = Depends(_host_contact), db: Session = Depends(get_db),
):
    no_store(response)
    return _projection(_get(_host_rows(db, engagement_id, request_id, key)), _now())


@router.post("/{request_id}/observation")
def record_observation(
    engagement_id: UUID, request_id: UUID, payload: DiagnosticObservation, response: Response,
    key: ApiKey = Depends(_host_contact), db: Session = Depends(get_db),
):
    """Record observations only. This route never creates execution permission."""
    no_store(response)
    now = _now()
    rows = _host_rows(db, engagement_id, request_id, key)
    result = payload.result.model_dump() if payload.result is not None else None
    row = _get(rows)
    if payload.state in _TRANSITIONS.get(row.state, ()):
        current = rows.filter_by(state=row.state)
        if row.state == "pending":
            if payload.state == "starting":
                current = current.filter(
                    LocalDiagnostic.stop_requested_at.is_(None),
                    _host_active(db, key).filter(ApiKey.contact_local_diagnostic_expires > now).exists(),
                )
            elif result != {"checks_completed": 0, "child_processes_started": 0, "child_processes_reaped": 0}:
                raise HTTPException(409, "Diagnostic has no accepted start")
            else:
                current = current.filter(LocalDiagnostic.stop_requested_at.is_not(None))
        changed = current.update({
            LocalDiagnostic.state: payload.state, LocalDiagnostic.result: result, LocalDiagnostic.observed_at: now,
        }, synchronize_session=False)
        if changed == 1:
            projection = _projection(_get(rows), now)
            db.commit()
            return projection
        row = _get(rows)
    if row.state in _TERMINAL and row.state == payload.state and row.result == result:
        return _projection(row, now)
    raise HTTPException(409, "Diagnostic observation conflicts with the retained state")
