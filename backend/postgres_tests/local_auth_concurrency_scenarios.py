"""Subprocess scenarios isolated from the SQLite suite's global app fixtures."""

import hashlib
import hmac
import sys
from uuid import uuid4
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier, Event
from time import monotonic
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from fastapi import HTTPException, Request, Response
from fastapi.testclient import TestClient
from sqlalchemy import event, text

from db import SessionLocal, engine
from local_auth import (
    COOKIE_NAME,
    bootstrap,
    csrf_token,
    digest,
    issue_session,
    now,
    resolve_session,
    verify_login,
)
from models import ApiKey, LocalCredential, LocalSession
import local_accounts

PASSWORD = "concurrency fixture password 937!"
REPLACEMENT = "replacement fixture password 482!"


def reset_password():
    with (
        patch.object(
            sys, "argv", ["local_accounts", "reset-password", "--username", "operator"]
        ),
        patch.object(local_accounts.getpass, "getpass", return_value=REPLACEMENT),
    ):
        local_accounts.main()


def request(raw):
    return Request(
        {
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "server": ("api.example", 443),
            "path": "/me",
            "query_string": b"",
            "headers": [(b"cookie", (COOKIE_NAME + "=" + raw).encode())],
        }
    )


def assert_revoked(raw):
    with SessionLocal() as db:
        try:
            resolve_session(request(raw), db)
        except HTTPException as error:
            assert error.status_code == 401
        else:
            raise AssertionError("Revoked session still authorizes a request")


def failed_logins(user_id):
    start = Barrier(8)

    def attempt(_):
        start.wait(timeout=10)
        with SessionLocal() as db:
            try:
                verify_login(db, "operator", "incorrect fixture password")
            except HTTPException as error:
                return error.status_code
            raise AssertionError("Wrong password accepted")

    began = monotonic()
    with ThreadPoolExecutor(max_workers=8) as pool:
        assert list(pool.map(attempt, range(8))) == [401] * 8
    elapsed = monotonic() - began
    with SessionLocal() as db:
        credential = db.get(LocalCredential, user_id)
        assert credential.failed_attempts == 5
        assert credential.locked_until > now()
        assert db.query(LocalSession).count() == 0
        try:
            verify_login(db, "operator", PASSWORD)
        except HTTPException as error:
            assert error.status_code == 401
        else:
            raise AssertionError("Locked account accepted a password")
    print(
        f"Eight simultaneous failures serialized without lost counts in {elapsed:.3f}s"
    )


def login_recovery(user_id):
    verified, release = Event(), Event()

    def held_login():
        with SessionLocal() as db:
            credential = verify_login(db, "operator", PASSWORD)
            verified.set()
            assert release.wait(timeout=15)
            return issue_session(db, credential.user_id, Response())

    with ThreadPoolExecutor(max_workers=2) as pool:
        login = pool.submit(held_login)
        assert verified.wait(timeout=10)
        recovery = pool.submit(reset_password)
        try:
            # Prove recovery is waiting on the credential lock, not just scheduled.
            deadline = monotonic() + 10
            waiting = False
            while monotonic() < deadline:
                with engine.connect() as conn:
                    waiting = (
                        conn.scalar(
                            text(
                                "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%local_credentials%FOR UPDATE%'"
                            )
                        )
                        > 0
                    )
                if waiting:
                    break
                Event().wait(0.02)
            assert waiting, "Recovery did not contend on the credential lock"
        finally:
            release.set()
        raw = login.result(timeout=10)
        recovery.result(timeout=10)
    assert_revoked(raw)
    with SessionLocal() as db:
        assert verify_login(db, "operator", REPLACEMENT).user_id == user_id
    print("Recovery waited for login issuance and revoked the resulting session")


def password_changes(user_id):
    from main import app

    with SessionLocal() as db:
        tokens = [issue_session(db, user_id, Response()) for _ in range(2)]
    start = Barrier(2)

    def change(index):
        with TestClient(app, base_url="https://api.example") as client:
            start.wait(timeout=10)
            response = client.post(
                "/auth/local/password",
                headers={
                    "Cookie": COOKIE_NAME + "=" + tokens[index],
                    "Origin": "https://workspace.example",
                    "X-CSRF-Token": csrf_token(tokens[index]),
                },
                json={
                    "current_password": PASSWORD,
                    "new_password": REPLACEMENT + str(index),
                },
            )
            return response.status_code, client.cookies.get(COOKIE_NAME), index

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(change, range(2)))
    assert sorted(row[0] for row in results) == [200, 401], results
    winner = next(row for row in results if row[0] == 200)
    for raw in tokens:
        assert_revoked(raw)
    with SessionLocal() as db:
        assert db.query(LocalSession).count() == 1
        assert resolve_session(request(winner[1]), db)["github_id"] == user_id
        assert (
            verify_login(db, "operator", REPLACEMENT + str(winner[2])).user_id
            == user_id
        )
    print(
        "Concurrent password changes produced one winner and revoked both old cookies"
    )


def active_request(user_id):
    with SessionLocal() as db:
        raw = issue_session(db, user_id, Response())
        db.query(LocalSession).filter_by(token_hash=digest(raw)).update(
            {"last_seen_at": now() - timedelta(minutes=2)}
        )
        db.commit()
    with SessionLocal() as active:
        event.listen(active, "before_flush", lambda *_: reset_password(), once=True)
        try:
            resolve_session(request(raw), active)
        except HTTPException as error:
            assert error.status_code == 401
        else:
            raise AssertionError("Concurrent revocation was not rejected")
    assert_revoked(raw)
    with SessionLocal() as db:
        assert db.query(LocalSession).count() == 0
    print(
        "Revocation during activity refresh returned unauthorized without recreating a session"
    )


def contact_rotation(user_id):
    from routers.apikeys import ContactStep, advance_contact_operation, request_contact_operation

    key_id = uuid4()
    binding, predecessor = "b" * 64, hashlib.sha256(b"fixture predecessor").hexdigest()
    owner = {"auth_method": "local", "github_id": user_id}
    with SessionLocal() as db:
        db.add(ApiKey(id=str(key_id), github_id=user_id, key_hash=predecessor, scope="contact", installation_binding=binding))
        db.commit()
    barrier = Barrier(2)

    def begin(_):
        with SessionLocal() as db:
            barrier.wait(timeout=10)
            return request_contact_operation(key_id, "rotate", owner, db)["id"]

    with ThreadPoolExecutor(2) as pool:
        first, second = pool.map(begin, range(2))
    assert first == second
    with SessionLocal() as db:
        raw = issue_session(db, user_id, Response())

    def stage(index):
        candidate = hashlib.sha256(f"fixture {index}".encode()).hexdigest()
        proof = hmac.digest(bytes.fromhex(predecessor), f"{first}:{binding}:stage:{candidate}".encode(), "sha256").hex()
        with SessionLocal() as db:
            barrier.wait(timeout=10)
            try:
                advance_contact_operation(first, "stage", ContactStep(verifier=candidate, proof=proof), request(raw), owner, db)
            except HTTPException as error:
                assert error.status_code == 409
                return None
            return candidate

    with ThreadPoolExecutor(2) as pool:
        winners = [result for result in pool.map(stage, range(2)) if result is not None]
    with SessionLocal() as db:
        key = db.get(ApiKey, str(key_id))
        assert winners == [key.contact_verifier] and key.key_hash == predecessor


def ordinary_claim_evidence(user_id):
    import json
    import secrets

    from main import app
    from models import Engagement, JobExecution, OrdinaryClaimEvidence, ScanJob

    browser_origin = "https://workspace.example"
    runner_origin = "https://vardrsec.localhost:41473"
    engagement, job_id, dependency = (str(uuid4()) for _ in range(3))
    key = "vmap_" + secrets.token_urlsafe(32)
    binding = "a" * 64
    contact_id = str(uuid4())
    verifier = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
    with SessionLocal() as db:
        db.add(Engagement(id=engagement, name="Synthetic claim evidence", owner_github_id=user_id))
        db.commit()
        db.add_all([
            ApiKey(github_id=user_id, scope="runner", key_hash=hashlib.sha256(key.encode()).hexdigest()),
            ScanJob(id=dependency, program_id=engagement, owner_github_id=user_id,
                    tool_type="httpx", target_source="scope", status="pending"),
            ScanJob(id=job_id, program_id=engagement, owner_github_id=user_id,
                    tool_type="httpx", target_source="scope", status="pending", depends_on=dependency),
        ])
        db.commit()

    def enroll_matching_contact():
        with SessionLocal() as db:
            db.add(ApiKey(id=contact_id, github_id=user_id, scope="contact", installation_binding=binding,
                          key_hash=verifier, contact_ordinary_review_expires=now() + timedelta(minutes=2)))
            db.commit()

    def browser_login(client):
        response = client.post("/auth/local/login", json={"username": "operator", "password": PASSWORD},
                               headers={"Origin": browser_origin})
        assert response.status_code == 200, response.text
        result = client.get("/auth/local/session")
        assert result.status_code == 200, result.text
        return {"Origin": browser_origin, "X-CSRF-Token": result.json()["csrfToken"]}

    with TestClient(app, base_url="https://api.example") as browser:
        request_headers = browser_login(browser)
        requested = browser.post(f"/engagements/{engagement}/jobs/{job_id}/run-request", headers=request_headers)
        assert requested.status_code == 200, requested.text
        request_id = requested.json()["request_id"]

    path = f"/jobs/{job_id}"
    barrier = Barrier(2)

    def claim(run_id, simultaneous=True):
        header = json.dumps({"request_id": request_id, "run_id": run_id, "engagement_id": engagement,
                             "installation_hint": binding}, separators=(",", ":"))
        with TestClient(app, base_url=runner_origin) as runner:
            if simultaneous:
                barrier.wait(timeout=10)
            return runner.post(path + "/claim", headers={
                "Authorization": "Bearer " + key,
                "X-Vardr-Ordinary-Evidence": header,
            })

    blocked = claim("0" * 32, simultaneous=False)
    assert blocked.status_code == 409 and "dependency" in blocked.json()["detail"]
    with SessionLocal() as db:
        assert db.get(ScanJob, job_id).started_at is None
        assert db.query(OrdinaryClaimEvidence).count() == 0
        db.get(ScanJob, dependency).status = "done"
        db.commit()

    run_ids = ["1" * 32, "2" * 32]
    with ThreadPoolExecutor(2) as pool:
        attempts = list(pool.map(claim, run_ids))
    assert sorted(item.status_code for item in attempts) == [200, 409], [item.text for item in attempts]
    winner = next(item for item in attempts if item.is_success).json()
    chosen = winner["ordinary_claim_evidence"]
    assert chosen["request_id"] == request_id
    assert chosen["run_id"] == run_ids[next(i for i, item in enumerate(attempts) if item.is_success)]
    duplicate = claim(chosen["run_id"], simultaneous=False)
    assert duplicate.status_code == 409 and "claim_nonce" not in duplicate.text
    nonce = chosen["claim_nonce"]
    assert nonce not in duplicate.text
    digest = hashlib.sha256(json.dumps([
        "vardrsec-ordinary-claim-evidence-v1", request_id, job_id, engagement, runner_origin + "/backend",
        binding, chosen["run_id"], nonce,
    ], ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest()
    assert chosen["association_sha256"] == digest
    engine.dispose()

    with TestClient(app, base_url=runner_origin) as runner:
        terminal = runner.patch(path, json={"status": "done"}, headers={
            "Authorization": "Bearer " + key,
            "X-Job-Upload-Token": winner["upload_token"],
        })
        assert terminal.status_code == 200, terminal.text
    engine.dispose()

    with TestClient(app, base_url="https://api.example") as browser:
        browser_login(browser)
        response = browser.get(path + "/execution")
        assert response.status_code == 200, response.text
        assert nonce not in response.text
        assert "ordinary_journal_recovery" not in response.json()
        enroll_matching_contact()
        response = browser.get(path + "/execution")
        assert response.status_code == 200 and nonce not in response.text
        receipt = response.json()
        assert receipt["state"] == "completed" and not receipt["termination_confirmed"]
        assert receipt["ordinary_evidence_verification"] == "local-journal-v1"
        assert receipt["ordinary_claim_observed"] is True and receipt["ordinary_request_id"] == request_id
        assert receipt["ordinary_run_id"] == chosen["run_id"]
        recovery = receipt["ordinary_journal_recovery"]
        assert {field: recovery[field] for field in chosen if field not in {"request_id", "claim_nonce"}} == {
            field: value for field, value in chosen.items() if field not in {"request_id", "claim_nonce"}
        }
    with SessionLocal() as db:
        assert db.query(OrdinaryClaimEvidence).count() == 1
        assert db.get(OrdinaryClaimEvidence, job_id).run_id == chosen["run_id"]
        assert db.query(JobExecution).count() == 0


if __name__ == "__main__":
    try:
        with SessionLocal() as db:
            user_id = bootstrap(db, "operator", PASSWORD)
        {
            "failed_logins": failed_logins,
            "login_recovery": login_recovery,
            "password_changes": password_changes,
            "active_request": active_request,
            "contact_rotation": contact_rotation,
            "ordinary_claim_evidence": ordinary_claim_evidence,
        }[sys.argv[1]](user_id)
    finally:
        engine.dispose()
