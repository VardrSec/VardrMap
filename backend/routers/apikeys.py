import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Header, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from db import get_db
from deps import get_current_user, log_action
from models import ApiKey, LocalSession, User
from local_auth import COOKIE_NAME, digest
from schemas import ApiKeyCreate

router = APIRouter()
contact_router = APIRouter()

_PREFIX = "vmap_"
_MAX_KEYS_PER_USER = 10
_DESKTOP_LINK_LIFETIME = timedelta(minutes=5)


class ContactRegistration(BaseModel):
    key_id: UUID
    binding: str = Field(pattern=r"^[0-9a-f]{64}$")
    verifier: str = Field(pattern=r"^[0-9a-f]{64}$")
    predecessor: UUID | None = None


class ContactStep(BaseModel):
    verifier: str = Field(pattern=r"^[0-9a-f]{64}$")
    proof: str = Field(pattern=r"^[0-9a-f]{64}$")


def _operation(key):
    if not key.contact_operation:
        return None
    return {"id": key.contact_operation, "stage": key.contact_stage, "key_id": key.id,
            "owner": key.github_id, "binding": key.installation_binding,
            "action": key.contact_action, "expires_at": key.contact_expires.replace(tzinfo=timezone.utc).isoformat()}


def _local_owner(current_user):
    if current_user.get("auth_method") != "local":
        raise HTTPException(403, "Sign in as the installation owner")
    return current_user["github_id"]


def _clear_operation():
    return dict(contact_operation=None, contact_stage=None, contact_action=None,
                contact_expires=None, contact_verifier=None, contact_desktop_link_expires=None,
                contact_ordinary_review_expires=None, contact_local_diagnostic_expires=None, contact_dashboard_dispatch_expires=None)


@router.post("/auth/apikeys/contact/{key_id}/operations/{action}")
def request_contact_operation(key_id: UUID, action: Literal["rotate", "reconnect", "cleanup"],
                              current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    owner = _local_owner(current_user)
    rows = db.query(ApiKey).filter_by(id=str(key_id), github_id=owner, scope="contact")
    key = rows.with_for_update().first()
    if key is None:
        raise HTTPException(404, "Installation unavailable")
    now = datetime.now(timezone.utc)
    if (action != "rotate") != (key.revoked_at is not None):
        raise HTTPException(409, "Refresh installation status")
    if key.contact_operation and (key.contact_stage == "activated" or key.contact_expires.replace(tzinfo=timezone.utc) > now):
        if key.contact_action != action:
            raise HTTPException(409, "Finish or cancel the pending contact operation first")
        return _operation(key)
    changed = rows.filter_by(contact_operation=key.contact_operation, revoked_at=key.revoked_at).update(
        dict(contact_operation=str(uuid4()), contact_action=action, contact_stage="requested",
             contact_expires=now + timedelta(minutes=15), contact_verifier=None,
             contact_desktop_link_expires=None, contact_ordinary_review_expires=None, contact_dashboard_dispatch_expires=None,
             contact_local_diagnostic_expires=None), synchronize_session=False)
    if changed != 1:
        raise HTTPException(409, "Installation changed; refresh status")
    db.commit()
    return _operation(key)


@router.delete("/auth/apikeys/contact/{binding}/{key_id}")
def revoke_installation(binding: str, key_id: UUID, current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    owner = _local_owner(current_user)
    rows = db.query(ApiKey).filter_by(github_id=owner, scope="contact", installation_binding=binding, id=str(key_id))
    # A stale confirmation must never revoke a different key.
    if rows.update({**_clear_operation(), "revoked_at": datetime.now(timezone.utc)},
                   synchronize_session=False) != 1:
        raise HTTPException(404, "Installation unavailable")
    log_action(db, owner, "revoke", "installation", binding)
    db.commit()
    return {"revoked": True}


@router.get("/auth/apikeys/contact-operations/{operation}")
def get_contact_operation(operation: UUID, current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    key = db.query(ApiKey).filter_by(github_id=_local_owner(current_user), scope="contact",
                                     contact_operation=str(operation)).first()
    if key is None:
        raise HTTPException(404, "Contact operation unavailable")
    return _operation(key)


def _recent_host_sign_in(request, key, db, *, since=None):
    session = db.get(LocalSession, digest(request.cookies.get(COOKIE_NAME, "")))
    now = datetime.now(timezone.utc)
    started = since if since is not None else key.contact_expires - timedelta(minutes=15)
    started = started.replace(tzinfo=timezone.utc)
    if (session is None or session.user_id != key.github_id or
            session.created_at.replace(tzinfo=timezone.utc) <= max(started, now - timedelta(minutes=15))):
        raise HTTPException(403, "Sign in again on the installation host")


class ContactCleanup(BaseModel):
    binding: str = Field(pattern=r"^[0-9a-f]{64}$")
    key_id: UUID


@router.post("/auth/apikeys/contact-operations/{operation}/removed")
def confirm_contact_removal(operation: UUID, payload: ContactCleanup, request: Request,
                            current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    rows = db.query(ApiKey).filter_by(github_id=_local_owner(current_user), scope="contact",
        contact_operation=str(operation), contact_action="cleanup", id=str(payload.key_id),
        installation_binding=payload.binding).filter(ApiKey.revoked_at.is_not(None))
    key = rows.with_for_update().first()
    if key is None or key.contact_expires.replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc):
        raise HTTPException(409, "Current cleanup request required")
    _recent_host_sign_in(request, key, db)
    if rows.update({**_clear_operation(), "contact_stage": "removed"}, synchronize_session=False) != 1:
        raise HTTPException(409, "Contact operation changed")
    db.commit()
    return {"id": str(operation), "removed": True}


@router.post("/auth/apikeys/contact-operations/{operation}/{step}")
def advance_contact_operation(operation: UUID, step: Literal["stage", "activate", "finish"], payload: ContactStep, request: Request,
                              current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    owner, op_id = _local_owner(current_user), str(operation)
    rows = db.query(ApiKey).filter_by(github_id=owner, scope="contact", contact_operation=op_id)
    key = rows.with_for_update().first()
    if key is None:
        raise HTTPException(404, "Contact operation unavailable")
    _recent_host_sign_in(request, key, db)
    if key.contact_action == "cleanup":
        raise HTTPException(409, "This operation only removes a revoked credential")
    # Rotation proves predecessor custody. Reconnect can follow confirmed deletion
    # of that secret and uses fresh owner authentication with candidate proof.
    stage = key.contact_stage
    if stage != "activated" and key.contact_expires.replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc):
        raise HTTPException(409, "Contact operation expired")
    verifier = key.key_hash if step == "stage" or stage == "activated" else key.contact_verifier
    if step == "stage" and key.contact_action == "reconnect":
        verifier = payload.verifier
    message = f"{op_id}:{key.installation_binding}:{step}:{payload.verifier}".encode("ascii")
    if not verifier or not hmac.compare_digest(hmac.digest(bytes.fromhex(verifier), message, "sha256").hex(), payload.proof):
        raise HTTPException(403, "Protected host confirmation required")
    rows = rows.filter_by(id=key.id, contact_stage=stage, revoked_at=key.revoked_at)
    if step == "stage" and stage in ("requested", "staged", "verified"):
        if payload.verifier == key.key_hash or (key.contact_verifier and key.contact_verifier != payload.verifier):
            raise HTTPException(409, "A distinct, matching replacement is required")
        if stage == "verified":
            return _operation(key)
        values = dict(contact_stage="staged", contact_verifier=payload.verifier)
    elif step == "activate" and stage == "verified" and payload.verifier == key.contact_verifier:
        values = dict(id=op_id, key_hash=payload.verifier, contact_verifier=None, revoked_at=None,
                      created_at=datetime.now(timezone.utc), last_used_at=None, contact_stage="activated",
                      contact_desktop_link_expires=None, contact_ordinary_review_expires=None, contact_dashboard_dispatch_expires=None,
                      contact_local_diagnostic_expires=None)
    elif step == "activate" and stage == "activated" and payload.verifier == key.key_hash:
        return _operation(key)
    elif step == "finish" and stage == "activated" and payload.verifier == key.key_hash:
        values = _clear_operation()
    else:
        raise HTTPException(409, "Contact operation changed")
    try:
        if rows.update(values, synchronize_session=False) != 1:
            raise HTTPException(409, "Contact operation changed")
        if step == "activate":
            log_action(db, owner, key.contact_action, "apikey", op_id)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Conflicting installation credential") from None
    if step == "finish":
        return {"id": op_id, "finished": True}
    return get_contact_operation(operation, current_user, db)


def _identity(key):
    return {"id": key.id, "owner": key.github_id, "scope": key.scope, "binding": key.installation_binding}


@router.get("/auth/apikeys/contact/{binding}")
def owned_contact(binding: str, current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    key = db.query(ApiKey).filter_by(scope="contact", github_id=current_user["github_id"], installation_binding=binding).first()
    if current_user.get("auth_method") != "local" or key is None:
        raise HTTPException(404, "Installation unavailable")
    return {**_identity(key), "revoked": key.revoked_at is not None}


@router.post("/auth/apikeys/contact")
def register_contact(payload: ContactRegistration, request: Request, current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.get("auth_method") != "local":
        raise HTTPException(403, "Sign in as the installation owner")
    owner = current_user["github_id"]
    key_id = str(payload.key_id)
    key = db.query(ApiKey).filter_by(installation_binding=payload.binding).with_for_update().first()
    if payload.predecessor and key is not None and key.id != key_id:
        if key.github_id != owner or key.scope != "contact" or key.id != str(payload.predecessor) or key.revoked_at is None:
            raise HTTPException(409, "Reconnect requires the exact revoked predecessor and a fresh credential")
        _recent_host_sign_in(request, key, db, since=key.revoked_at)
        revoked = db.query(ApiKey).filter(
            ApiKey.id == str(payload.predecessor), ApiKey.scope == "contact",
            ApiKey.github_id == owner, ApiKey.installation_binding == payload.binding,
            ApiKey.revoked_at == key.revoked_at, ApiKey.key_hash != payload.verifier,
        )
        try:
            changed = revoked.update({**_clear_operation(), "id": key_id, "key_hash": payload.verifier, "revoked_at": None,
                                      "last_used_at": None, "created_at": datetime.now(timezone.utc)}, synchronize_session=False)
            if changed != 1:
                raise HTTPException(409, "Reconnect requires the exact revoked predecessor and a fresh credential")
            log_action(db, owner, "reconnect", "apikey", key_id)
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "Conflicting installation registration") from None
        key = db.get(ApiKey, key_id)
    if key is None:
        if payload.predecessor:
            raise HTTPException(409, "Revoked predecessor is missing")
        if db.query(ApiKey).filter_by(github_id=owner, revoked_at=None).count() >= _MAX_KEYS_PER_USER:
            raise HTTPException(400, "API key limit reached")
        key = ApiKey(id=key_id, github_id=owner, scope="contact", label="Bundled installation",
                     installation_binding=payload.binding, key_hash=payload.verifier)
        db.add(key)
        log_action(db, owner, "create", "apikey", key_id)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409, "Conflicting installation registration") from None
    if (key.revoked_at or key.scope != "contact" or key.id != key_id or key.github_id != owner
            or not secrets.compare_digest(key.key_hash, payload.verifier)):
        raise HTTPException(409, "Conflicting or revoked installation registration")
    return _identity(key)


def _contact_verifier(authorization: str = Header(default="")):
    if not re.fullmatch(r"Bearer vmct_[A-Za-z0-9_-]{43}", authorization):
        raise HTTPException(403, "Installation credential required")
    return hashlib.sha256(authorization[7:].encode("ascii")).hexdigest()


def _contact(verifier=Depends(_contact_verifier), db: Session = Depends(get_db),
             identity: str | None = Header(default=None, alias="X-Contact-Identity")):
    key = db.query(ApiKey).filter_by(key_hash=verifier, scope="contact").first()
    if key and key.revoked_at and identity == f"{key.id}:{key.installation_binding}":
        raise HTTPException(410, "Installation contact revoked")
    if key is None or key.revoked_at or not key.installation_binding:
        raise HTTPException(401, "Installation credential unavailable")
    return key


@contact_router.get("/installation/contact")
def contact_identity(key=Depends(_contact)):
    return _identity(key)


@contact_router.post("/installation/contact")
def record_contact(verifier=Depends(_contact_verifier), db: Session = Depends(get_db),
                   operation: UUID | None = Header(default=None, alias="X-Contact-Operation"),
                   identity_hint: str | None = Header(default=None, alias="X-Contact-Identity"),
                   desktop_link: list[str] | None = Header(default=None, alias="X-Contact-Desktop-Link"),
                   ordinary_review: list[str] | None = Header(default=None, alias="X-Contact-Ordinary-Review"),
                   local_diagnostic: list[str] | None = Header(default=None, alias="X-Contact-Local-Diagnostic")):
    now = datetime.now(timezone.utc)
    if operation is not None:
        # Prove that the host can use the staged bearer over the contact transport.
        # Only a fresh owner session may subsequently activate it.
        rows = db.query(ApiKey).filter_by(scope="contact", contact_operation=str(operation),
                                          contact_verifier=verifier).filter(
            ApiKey.contact_stage.in_(("staged", "verified")), ApiKey.contact_expires > now)
        key = rows.with_for_update().first()
        if key is None:
            raise HTTPException(401, "Pending installation credential unavailable")
        identity = {**_identity(key), "id": str(operation)}
        if rows.update({"contact_stage": "verified"}, synchronize_session=False) != 1:
            raise HTTPException(401, "Pending installation credential unavailable")
        db.commit()
        return identity
    key = _contact(verifier, db, identity_hint)
    rows = db.query(ApiKey).filter_by(id=key.id, key_hash=verifier, github_id=key.github_id,
        scope="contact", installation_binding=key.installation_binding, revoked_at=None)
    current_report = or_(ApiKey.last_used_at.is_(None), ApiKey.last_used_at <= now)
    exact_identity = identity_hint == f"{key.id}:{key.installation_binding}"

    def expires_if_supported(supported, previous):
        if not supported or not exact_identity:
            return None
        # Recheck the row after a concurrent report or contact lifecycle change.
        return case(
            (ApiKey.contact_operation.is_not(None), None),
            (current_report, now + _DESKTOP_LINK_LIFETIME),
            else_=previous,
        )

    changed = rows.update({
        "last_used_at": case((current_report, now), else_=ApiKey.last_used_at),
        "contact_desktop_link_expires": expires_if_supported(
            desktop_link == ["job-context-v1"], ApiKey.contact_desktop_link_expires,
        ),
        "contact_ordinary_review_expires": expires_if_supported(
            ordinary_review == ["ordinary-review-v1"], ApiKey.contact_ordinary_review_expires,
        ),
        "contact_local_diagnostic_expires": expires_if_supported(
            desktop_link == ["job-context-v1"] and local_diagnostic == ["local-diagnostic-v1"],
            ApiKey.contact_local_diagnostic_expires,
        ),
    }, synchronize_session=False)
    if changed != 1:
        raise HTTPException(401, "Installation credential unavailable")
    identity = _identity(key)
    db.commit()
    return identity


@router.post("/auth/apikeys")
def create_api_key(
    payload: ApiKeyCreate,
    current_user: dict[str, str] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # Ensure user row exists before inserting the API key (FK safety, same
    # pattern as create_engagement â€” JWT auth gives us the user's info directly).
    user = db.query(User).filter(User.github_id == current_user["github_id"]).first()
    if not user:
        user = User(
            github_id=current_user["github_id"],
            username=current_user["username"],
            email=current_user["email"],
        )
        db.add(user)
        db.flush()

    existing = db.query(ApiKey).filter_by(github_id=current_user["github_id"], revoked_at=None).count()
    if existing >= _MAX_KEYS_PER_USER:
        raise HTTPException(status_code=400, detail=f"Maximum {_MAX_KEYS_PER_USER} API keys allowed")

    raw = _PREFIX + secrets.token_urlsafe(32)
    key_hash = hashlib.sha256(raw.encode()).hexdigest()

    key = ApiKey(
        github_id=current_user["github_id"],
        key_hash=key_hash,
        label=payload.label or "",
        scope=payload.scope or "full",
    )
    db.add(key)
    db.flush()  # populate key.id before audit-logging its creation
    log_action(db, current_user["github_id"], "create", "apikey", key.id)
    db.commit()
    db.refresh(key)

    return {
        "id":         key.id,
        "label":      key.label,
        "scope":      key.scope,
        "created_at": key.created_at.isoformat() if key.created_at else None,
        "token":      raw,  # plaintext shown once â€” not stored, only the hash is
    }


@router.get("/auth/apikeys")
def list_api_keys(
    current_user: dict[str, str] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    keys = (
        db.query(ApiKey)
        .filter(ApiKey.github_id == current_user["github_id"])
        .order_by(ApiKey.created_at.desc())
        .all()
    )
    active, revoked = [], []
    for key in keys:
        item = {"id": key.id, "label": key.label, "scope": key.scope or "full"}
        for field in ("created_at", "last_used_at"):
            value = getattr(key, field)
            if value and key.scope == "contact" and value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            item[field] = value.isoformat() if value else None
        if key.scope == "contact":
            revoked_at = key.revoked_at
            if revoked_at and revoked_at.tzinfo is None:
                revoked_at = revoked_at.replace(tzinfo=timezone.utc)
            item.update(host_cleanup_confirmed=key.contact_stage == "removed", operation=_operation(key), installation_binding=key.installation_binding, owner=key.github_id,
                        revoked_at=revoked_at.isoformat() if revoked_at else None)
        if key.revoked_at is None:
            active.append(item)
        elif key.scope == "contact":
            revoked.append(item)
    return {"keys": active, "revoked_contacts": revoked}


@router.delete("/auth/apikeys/{key_id}")
def revoke_api_key(
    key_id: str,
    current_user: dict[str, str] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    key = db.query(ApiKey).filter(
        ApiKey.id == key_id,
        ApiKey.github_id == current_user["github_id"],
    ).first()
    if not key:
        raise HTTPException(status_code=404, detail="API key not found")
    if key.scope == "contact":
        _local_owner(current_user)
        changed = db.query(ApiKey).filter_by(id=key_id, github_id=current_user["github_id"], scope="contact").update(
            {**_clear_operation(), "revoked_at": datetime.now(timezone.utc)}, synchronize_session=False)
        if changed != 1:
            raise HTTPException(409, "Installation changed; refresh status")
    else:
        db.delete(key)
    log_action(db, current_user["github_id"], "revoke", "apikey", key.id)
    db.commit()
    return {"message": "API key revoked"}
