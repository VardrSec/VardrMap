import hashlib
import re
import secrets
from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Header
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from db import get_db
from deps import get_current_user, log_action
from models import ApiKey, User
from schemas import ApiKeyCreate

router = APIRouter()
contact_router = APIRouter()

_PREFIX = "vmap_"
_MAX_KEYS_PER_USER = 10


class ContactRegistration(BaseModel):
    key_id: UUID
    binding: str = Field(pattern=r"^[0-9a-f]{64}$")
    verifier: str = Field(pattern=r"^[0-9a-f]{64}$")
    predecessor: UUID | None = None


def _identity(key):
    return {"id": key.id, "owner": key.github_id, "scope": key.scope, "binding": key.installation_binding}


@router.get("/auth/apikeys/contact/{binding}")
def owned_contact(binding: str, current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    key = db.query(ApiKey).filter_by(scope="contact", github_id=current_user["github_id"], installation_binding=binding).first()
    if current_user.get("auth_method") != "local" or key is None:
        raise HTTPException(404, "Installation unavailable")
    return {**_identity(key), "revoked": key.revoked_at is not None}


@router.post("/auth/apikeys/contact")
def register_contact(payload: ContactRegistration, current_user=Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.get("auth_method") != "local":
        raise HTTPException(403, "Sign in as the installation owner")
    owner = current_user["github_id"]
    key_id = str(payload.key_id)
    key = db.query(ApiKey).filter_by(installation_binding=payload.binding).with_for_update().first()
    if payload.predecessor and key is not None and key.id != key_id:
        revoked = db.query(ApiKey).filter(
            ApiKey.id == str(payload.predecessor), ApiKey.scope == "contact",
            ApiKey.github_id == owner, ApiKey.installation_binding == payload.binding,
            ApiKey.revoked_at.is_not(None), ApiKey.key_hash != payload.verifier,
        )
        try:
            changed = revoked.update({"id": key_id, "key_hash": payload.verifier, "revoked_at": None,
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


def _contact(authorization: str = Header(default=""), db: Session = Depends(get_db)):
    if not re.fullmatch(r"Bearer vmct_[A-Za-z0-9_-]{43}", authorization):
        raise HTTPException(403, "Installation credential required")
    verifier = hashlib.sha256(authorization[7:].encode("ascii")).hexdigest()
    key = db.query(ApiKey).filter_by(key_hash=verifier, scope="contact", revoked_at=None).first()
    if key is None or not key.installation_binding:
        raise HTTPException(401, "Installation credential unavailable")
    return key


@contact_router.get("/installation/contact")
def contact_identity(key=Depends(_contact)):
    return _identity(key)


@contact_router.post("/installation/contact")
def record_contact(key=Depends(_contact), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    if db.query(ApiKey).filter_by(id=key.id, revoked_at=None).update({"last_used_at": now}) != 1:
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
    # pattern as create_engagement — JWT auth gives us the user's info directly).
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
        "token":      raw,  # plaintext shown once — not stored, only the hash is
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
    return {
        "keys": [
            {
                "id":           k.id,
                "label":        k.label,
                "scope":        k.scope or "full",
                **({"installation_binding": k.installation_binding, "owner": k.github_id,
                    "revoked_at": k.revoked_at.isoformat() if k.revoked_at else None} if k.scope == "contact" else {}),
                "created_at":   k.created_at.isoformat()   if k.created_at   else None,
                "last_used_at": (k.last_used_at.replace(tzinfo=timezone.utc).isoformat() if k.scope == "contact"
                                 else k.last_used_at.isoformat()) if k.last_used_at else None,
            }
            for k in keys if k.revoked_at is None
        ],
        "revoked_contacts": [
            {"id": k.id, "owner": k.github_id, "installation_binding": k.installation_binding,
             "scope": "contact", "label": k.label, "created_at": k.created_at.isoformat(),
             "last_used_at": k.last_used_at.replace(tzinfo=timezone.utc).isoformat() if k.last_used_at else None,
             "revoked_at": k.revoked_at.replace(tzinfo=timezone.utc).isoformat()}
            for k in keys if k.scope == "contact" and k.revoked_at is not None
        ],
    }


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
    log_action(db, current_user["github_id"], "revoke", "apikey", key.id)
    if key.scope == "contact":
        key.revoked_at = key.revoked_at or datetime.now(timezone.utc)
    else:
        db.delete(key)
    db.commit()
    return {"message": "API key revoked"}
