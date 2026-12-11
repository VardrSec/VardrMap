"""Exercise the inert request insert against migrated PostgreSQL."""

import os
import subprocess
import sys

from test_migrations import BACKEND, database, migrate  # noqa: F401


def test_diagnostic_request_insert_is_idempotent_on_migrated_postgres(database):
    _, url = database
    migrate(url, "upgrade", "head")
    code = """
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from fastapi import HTTPException, Response

from db import SessionLocal
from models import ApiKey, Engagement, LocalDiagnostic, User
from routers.local_diagnostics import DiagnosticRequest, request_diagnostic

owner = "local:diagnostic-fixture"
engagement_id = uuid4()
payload = DiagnosticRequest(request_id=uuid4(), binding="a" * 64)
with SessionLocal() as db:
    db.add(User(github_id=owner))
    db.flush()
    db.add(Engagement(id=str(engagement_id), owner_github_id=owner, name="Diagnostic fixture"))
    db.commit()
    try:
        request_diagnostic(engagement_id, payload, Response(), owner, db)
    except HTTPException as exc:
        assert exc.status_code == 404
        db.rollback()
    else:
        raise AssertionError("Accepted an unavailable installation")
    db.add(ApiKey(id=str(uuid4()), github_id=owner, key_hash="b" * 64, scope="contact",
                  installation_binding=payload.binding,
                  contact_local_diagnostic_expires=datetime.now(timezone.utc) + timedelta(minutes=1)))
    db.commit()
    request = request_diagnostic(engagement_id, payload, Response(), owner, db)
    assert request["request_id"] == str(payload.request_id)
    assert request["binding"] == payload.binding and request["state"] == "pending"
    assert request_diagnostic(engagement_id, payload, Response(), owner, db) == request
    assert db.query(LocalDiagnostic).count() == 1
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=BACKEND,
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "DATABASE_URL": url, "ENV": "staging"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
