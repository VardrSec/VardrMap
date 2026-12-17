"""Local cookies preserve existing tenant checks, and never bypass CSRF/revocation."""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import local_auth
from auth_methods import auth_methods
from db import Base, get_db
from main import app
from models import (
    ApiKey,
    Engagement,
    ScanJob,
    ManagedApproval,
    ManagedContract,
    JobExecution,
    LocalBootstrap,
    LocalCredential,
    LocalSession,
    OrganizationMember,
    User,
)
from tests.conftest import mint_token

PASSWORD = "fixture local password 783!"
NEW_PASSWORD = "replacement local password 924!"
ORIGIN = "https://workspace.example"


@pytest.fixture
def local_setup(monkeypatch):
    monkeypatch.setenv("VARDRMAP_AUTH_METHODS", "github,local")
    monkeypatch.setenv("ALLOWED_ORIGINS", ORIGIN)
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine)
    previous = dict(app.dependency_overrides)

    def database():
        with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = database
    with TestClient(app, base_url="https://api.example") as client:
        yield client, sessions
    app.dependency_overrides.clear()
    app.dependency_overrides.update(previous)
    engine.dispose()


def initialize(sessions):
    with sessions() as db:
        return local_auth.bootstrap(db, "operator", PASSWORD)


def login(client, password=PASSWORD):
    return client.post(
        "/auth/local/login",
        json={"username": "Operator", "password": password},
        headers={"Origin": ORIGIN},
    )


def csrf_headers(client):
    result = client.get("/auth/local/session")
    assert result.status_code == 200
    return {"Origin": ORIGIN, "X-CSRF-Token": result.json()["csrfToken"]}


@pytest.mark.parametrize("tool,managed", [("httpx", False), ("vardrgate_api_test", True)])
def test_owner_run_request_is_idempotent_and_never_changes_execution(local_setup, tool, managed):
    from models import AuditLog

    client, sessions = local_setup
    owner = initialize(sessions)
    token = "vmap_" + secrets.token_urlsafe(32)
    with sessions() as db:
        db.add(ApiKey(id=str(uuid.uuid4()), github_id=owner, scope="full", key_hash=hashlib.sha256(token.encode()).hexdigest()))
        db.commit()
    bearer = {"Authorization": "Bearer " + token}
    assert login(client).status_code == 200
    headers = csrf_headers(client)
    eng, job_id = str(uuid.uuid4()), str(uuid.uuid4())
    with sessions() as db:
        db.add(Engagement(id=eng, owner_github_id=owner, name="Request fixture"))
        db.commit()
        job = ScanJob(id=job_id, program_id=eng, owner_github_id=owner, status="pending",
                      tool_type=tool, target_source="scope", authorization_contract_required=managed)
        db.add(job)
        db.commit()
        root = f"/engagements/{eng}/jobs"
        path = f"{root}/{job_id}/run-request"
        assert client.post(path, headers=bearer).status_code == 403
        assert client.get(root).json()["jobs"][0]["run_requested_at"] is None
        assert client.post(path).status_code == 403
        job.status = "done"
        db.commit()
        assert client.post(path, headers=headers).status_code == 409
        job.status, job.tool_type = "pending", "nmap"
        db.commit()
        assert client.post(path, headers=headers).status_code == 409
        job.tool_type, job.authorization_contract_required = "httpx", True
        db.commit()
        assert client.post(path, headers=headers).status_code == 409
        job.authorization_contract_required = managed
        job.tool_type, job.owner_github_id = tool, "other"
        db.commit()
        assert client.post(path, headers=headers).status_code == 404
        assert "run_requested_at" not in client.get(root).json()["jobs"][0]
        job.owner_github_id = owner
        db.commit()
        assert db.query(AuditLog).filter_by(action="request_run").count() == 0
        reply = client.post(path, headers=headers)
        assert reply.status_code == 200 and reply.json()["job_id"] == job_id
        assert client.post(path, headers=headers).json() == reply.json()
        listed = client.get(root).json()["jobs"][0]
        assert listed["run_requested_at"] == reply.json()["requested_at"]
        assert listed["run_request_id"] == reply.json()["request_id"]
        db.refresh(job)
        assert job.status == "pending" and job.managed_approval_id is None and job.upload_token_hash is None
        assert db.query(ManagedApproval).count() == db.query(ManagedContract).count() == db.query(JobExecution).count() == 0
        assert db.query(AuditLog).filter_by(action="request_run", github_id=owner, resource_id=job_id, program_id=eng).count() == 1


def test_pending_job_observes_only_its_owners_exact_retained_approval(local_setup):
    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).status_code == 200
    engagement, job_id = str(uuid.uuid4()), str(uuid.uuid4())
    times = {"not_before": "2000-01-01T00:00:00Z", "testing_start": "2000-01-01T00:00:00Z",
             "expires_at": "2099-01-01T00:00:00Z", "testing_end": "2099-01-01T00:00:00Z"}
    url = f"/engagements/{engagement}/jobs"
    with sessions() as db:
        db.add(Engagement(id=engagement, owner_github_id=owner, name="Approval observation"))
        db.commit()
        job = ScanJob(id=job_id, program_id=engagement, owner_github_id=owner,
                      tool_type="vardrgate_api_test", target_source="scope", status="pending",
                      authorization_contract_required=True, managed_approval_id="linked")
        db.add(job)
        db.commit()

        def item():
            response = client.get(url)
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
            return response.json()["jobs"][0]

        def state():
            result = item()
            assert "local_review_installations" not in result
            observation = result["managed_approval"]
            assert set(observation) == {"state", "observed_at"}
            assert datetime.fromisoformat(observation["observed_at"]).utcoffset() == timedelta(0)
            return observation["state"]

        assert state() == "unavailable"
        approval = ManagedApproval(id="linked", approval_id="fixture", issuer="fixture", owner=owner,
                                   job_id=job_id, engagement_id=engagement, enrollment_id="private",
                                   authorization_id="fixture", revision=1, envelope={}, plan={},
                                   context=times, authority_snapshot={}, issued=0, revoked=False)
        db.add(approval)
        db.commit()
        assert state() == "registered"
        for field, value, expected in (("owner", "different", "unavailable"), ("engagement_id", "other", "unavailable"),
                                       ("job_id", "other", "unavailable"), ("revoked", True, "revoked"),
                                       ("context", {**times, "testing_end": "2001-01-01T00:00:00Z"}, "expired"),
                                       ("context", {**times, "expires_at": "2001-01-01T00:00:00Z"}, "expired"),
                                       ("context", {**times, "not_before": "2098-01-01T00:00:00Z"}, "upcoming"),
                                       ("context", {}, "unavailable")):
            old = getattr(approval, field)
            setattr(approval, field, value)
            db.commit()
            assert state() == expected
            setattr(approval, field, old)
        approval.issued = 1
        db.commit()
        assert state() == "unavailable"
        contract = ManagedContract(id="contract", job_id=job_id, approval_record_id=approval.id,
                                   ordinal=1, attempt_id="attempt", fence=1, envelope={}, consumed=False)
        db.add(contract)
        db.commit()
        assert state() == "issued"
        contract.consumed = True
        db.commit()
        assert state() == "consumed"
        contract.approval_record_id = "other"
        db.commit()
        assert state() == "unavailable"
        assert db.get(ManagedApproval, "linked").issued == 1 and db.get(ManagedContract, "contract").consumed
        assert db.get(ScanJob, job_id).status == "pending" and db.query(JobExecution).count() == 0
        job.status = "running"
        db.commit()
        assert "managed_approval" not in item()


def test_unsigned_review_bindings_require_an_eligible_job_and_local_owner(local_setup, monkeypatch):
    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).status_code == 200
    binding = "c" * 64
    engagement, selected, other = [str(uuid.uuid4()) for _ in range(3)]
    with sessions() as db:
        db.add(User(github_id="other-owner", username="other-owner"))
        db.add(Engagement(id=engagement, owner_github_id=owner, name="Unsigned review"))
        db.commit()
        for job_id, principal in ((selected, owner), (other, "other-owner")):
            db.add(ScanJob(id=job_id, program_id=engagement, owner_github_id=principal,
                           tool_type="vardrgate_api_test", target_source="scope",
                           authorization_contract_required=True, config={}, status="pending"))
        contact = ApiKey(github_id=owner, scope="contact", key_hash="c"*64, installation_binding=binding)
        db.add(contact)
        db.commit()

        def jobs():
            response = client.get(f"/engagements/{engagement}/jobs")
            assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
            return {row["id"]: row for row in response.json()["jobs"]}

        disabled = jobs()[selected]
        assert disabled["managed_review_disabled"] and disabled["local_review_installations"] == []
        monkeypatch.setattr(app.state, "managed_worker_enabled", True, raising=False)
        rows = jobs()
        assert rows[selected]["local_review_installations"] == [binding]
        assert "local_review_installations" not in rows[other] and "managed_approval" not in rows[other]
        assert "managed_approval" not in rows[selected]
        contact.revoked_at = datetime.now(timezone.utc)
        db.commit()
        assert jobs()[selected]["local_review_installations"] == []
        job = db.get(ScanJob, selected)
        for field, value in (("status", "running"), ("tool_type", "httpx"),
                             ("authorization_contract_required", False), ("managed_approval_id", "existing")):
            prior = getattr(job, field)
            setattr(job, field, value)
            db.commit()
            assert "local_review_installations" not in jobs()[selected]
            setattr(job, field, prior)
        db.rollback()


@pytest.mark.parametrize("owned_claim", [False, True])
def test_ordinary_review_requires_exact_request_owner_and_current_desktop_contact(local_setup, monkeypatch, owned_claim):
    from models import AuditLog

    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).is_success
    csrf = csrf_headers(client)
    engagement, job_id, sibling = (str(uuid.uuid4()) for _ in range(3))
    binding = "a" * 64
    contact_token = "vmct_" + secrets.token_urlsafe(32)
    bearer_token = "vmap_" + secrets.token_urlsafe(32)
    runner_token = "vmap_" + secrets.token_urlsafe(32)
    root = f"/engagements/{engagement}/jobs"
    route = f"{root}/{job_id}/ordinary-review"
    path = f"{route}/{binding}"
    with sessions() as db:
        db.add(Engagement(id=engagement, name="Inert review", owner_github_id=owner))
        db.commit()
        contact = ApiKey(github_id=owner, scope="contact", installation_binding=binding,
                         key_hash=hashlib.sha256(contact_token.encode()).hexdigest())
        api_key = ApiKey(github_id=owner, scope="full", key_hash=hashlib.sha256(bearer_token.encode()).hexdigest())
        runner_key = ApiKey(github_id=owner, scope="runner", key_hash=hashlib.sha256(runner_token.encode()).hexdigest())
        db.add_all([contact, api_key, runner_key])
        for selected in (job_id, sibling):
            db.add(ScanJob(id=selected, program_id=engagement, owner_github_id=owner,
                           status="pending", tool_type="httpx", target_source="scope"))
        db.commit()
        report = {
            "Authorization": "Bearer " + contact_token,
            "X-Contact-Identity": f"{contact.id}:{binding}",
        }
        assert client.get(path).status_code == 404
        assert client.post("/installation/contact", headers=report).is_success
        receipt = client.post(f"{root}/{job_id}/run-request", headers=csrf).json()
        assert client.get(path).status_code == 404
        assert "ordinary_review_installations" not in next(
            job for job in client.get(root).json()["jobs"] if job["id"] == job_id
        )
        assert client.post("/installation/contact", headers={
            **report, "X-Contact-Ordinary-Review": "ordinary-review-v1",
        }).is_success
        response = client.get(path)
        assert response.is_success and response.headers["cache-control"] == "no-store"
        assert response.json() == {
            "job_id": receipt["job_id"], "requested_at": receipt["requested_at"],
            "engagement_id": engagement, "binding": binding, "target_source": "scope", "tool": "httpx",
        }
        rows = {row["id"]: row for row in client.get(root).json()["jobs"]}
        assert [lease["binding"] for lease in rows[job_id]["ordinary_review_installations"]] == [binding]
        assert "ordinary_review_installations" not in rows[sibling]
        for invalid in (f"{root}/{sibling}/ordinary-review/{binding}", f"{route}/" + "b" * 64):
            assert client.get(invalid).status_code == 404
        assert client.get(path, headers={"Authorization": "Bearer " + bearer_token}).status_code == 404
        launch = f"{root}/{job_id}/ordinary-launch/{binding}"
        runner = {"Authorization": "Bearer " + runner_token}
        params = {"requested_at": receipt["requested_at"]}
        preview = client.get(launch, headers=runner, params=params)
        assert preview.is_success and preview.headers["cache-control"] == "no-store"
        assert preview.json()["request_id"] == receipt["request_id"]
        assert preview.json()["job"]["id"] == job_id
        assert client.get(launch, headers={"Authorization": "Bearer " + bearer_token}, params=params).status_code == 404
        for method in (client.get, client.post):
            assert method(launch, headers={"Authorization": "Bearer " + contact_token}, params=params).status_code == 403
            assert method(launch.replace(binding, "b" * 64), headers=runner, params=params).status_code == 404
            assert method(launch, headers=runner, params={"requested_at": "2026-01-01T00:00:00+00:00"}).status_code == 404
            assert method(launch.replace(job_id, sibling), headers=runner, params=params).status_code == 404
        db.expire_all()
        assert {db.get(ScanJob, item).status for item in (job_id, sibling)} == {"pending"}
        assert db.get(ScanJob, job_id).started_at is None
        claim_options = {}
        launch_url = launch
        if owned_claim:
            monkeypatch.setenv("ALLOWED_ORIGINS", f"{ORIGIN},https://localhost:8443")
            launch_url = "https://vardrsec.localhost:8443" + launch
            claim_options = {"json": {"runner_id": str(uuid.uuid4()), "run_id": "1" * 32,
                                      "origin": "https://vardrsec.localhost:8443/backend"}}
            assert client.post(launch, headers=runner, params=params, **claim_options).status_code == 404
        claimed = client.post(launch_url, headers=runner, params=params, **claim_options)
        assert claimed.is_success and claimed.json()["status"] == "running"
        assert claimed.json()["id"] == job_id
        if owned_claim:
            association = claimed.json()["ordinary_execution"]
            assert association["binding"] == binding and association["run_id"] == "1" * 32
            assert association["request_id"] == receipt["request_id"]
            received = client.get(f"/jobs/{job_id}/execution").json()
            assert received["ordinary_execution"] == association
            assert not received["termination_confirmed"]
            assert "ordinary_journal_recovery" not in received
        assert client.post(launch, headers=runner, params=params).status_code == 404
        assert client.get(path).status_code == 404
        db.expire_all()
        selected = db.get(ScanJob, job_id)
        assert selected.started_at is not None
        selected.status = "pending"
        db.commit()
        assert client.get(path).status_code == 404
        assert client.get(launch, headers=runner, params=params).status_code == 404
        db.refresh(contact)
        contact.revoked_at = datetime.now(timezone.utc)
        db.commit()
        assert client.get(path).status_code == 404
        assert db.query(JobExecution).count() == int(owned_claim)
        assert db.query(ManagedApproval).count() == db.query(ManagedContract).count() == 0
        assert db.query(AuditLog).filter_by(action="request_run").count() == 1


@pytest.mark.parametrize("confirmed_stop", [False, True])
def test_ordinary_recovery_is_write_once_and_visible_only_for_exact_terminal_owner(local_setup, confirmed_stop):
    import json
    from models import AuditLog, OrdinaryRecoveryAssociation

    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).is_success
    runner_token = "vmap_" + secrets.token_urlsafe(32)
    contact_token = "vmct_" + secrets.token_urlsafe(32)
    headers = {"Authorization": "Bearer " + runner_token}
    job_id, engagement, runner_id = (str(uuid.uuid4()) for _ in range(3))
    binding, run = "a" * 64, "1" * 32
    origin = "https://fixture.invalid/backend"
    capability = secrets.token_urlsafe(32)
    with sessions() as db:
        db.add(Engagement(id=engagement, name="Inert recovery", owner_github_id=owner))
        db.commit()
        contact = ApiKey(github_id=owner, scope="contact", installation_binding=binding,
                         key_hash=hashlib.sha256(contact_token.encode()).hexdigest(),
                         contact_ordinary_review_expires=local_auth.now() + timedelta(minutes=1))
        runner_key = ApiKey(github_id=owner, scope="runner", key_hash=hashlib.sha256(runner_token.encode()).hexdigest())
        db.add_all([contact, runner_key, ScanJob(id=job_id, program_id=engagement, owner_github_id=owner,
                                                status="pending", tool_type="httpx", target_source="scope")])
        db.commit()
        requested = client.post(
            f"/engagements/{engagement}/jobs/{job_id}/run-request", headers=csrf_headers(client),
        )
        assert requested.is_success
        record = db.query(AuditLog).filter_by(action="request_run", resource_id=job_id).one()
        assert requested.json()["request_id"] == record.id
        job = db.get(ScanJob, job_id)
        job.status = "running"
        execution = JobExecution(job_id=job_id, runner_id=runner_id, origin=origin, owner=owner,
                                 principal_hash=hashlib.sha256(headers["Authorization"].encode()).hexdigest(),
                                 token_hash=hashlib.sha256(capability.encode()).hexdigest(),
                                 expires_at=local_auth.now() + timedelta(minutes=1), state="active",
                                 capacity_reserved=True)
        db.add(execution)
        db.commit()
        expires = int(datetime.now(timezone.utc).timestamp()) + 120
        message = json.dumps([
            "vardrsec-ordinary-recovery-v1", contact.id, binding, owner, origin, engagement, job_id, expires,
        ], separators=(",", ":")).encode("ascii")
        proof = {"key_id": contact.id, "binding": binding, "expires_at": expires,
                 "mac": hmac.digest(bytes.fromhex(contact.key_hash), message, "sha256").hex()}
        body = {"runner_id": runner_id, "origin": origin, "token": capability, "run_id": run, "installation": proof}
        path = f"/jobs/{job_id}/ordinary-recovery"
        receipt_path = f"/jobs/{job_id}/execution"
        assert client.post(path, json=body, headers={"Authorization": "Bearer " + contact_token}).status_code == 403
        assert client.post(path, json={**body, "runner_id": str(uuid.uuid4())}, headers=headers).status_code == 404
        assert client.post(path, json={**body, "token": "z" * 32}, headers=headers).status_code == 404
        assert client.post(path, json={**body, "installation": {**proof, "mac": "0" * 64}}, headers=headers).status_code == 404
        assert client.post(path, json={**body, "installation": {**proof, "binding": "b" * 64}}, headers=headers).status_code == 404
        opt_in = {**headers, "X-Vardr-Ordinary-Request": record.id}
        assert client.post(path, json=body, headers={**headers, "X-Vardr-Ordinary-Request": str(uuid.uuid4())}).status_code == 404
        assert client.post(path, json=body, headers=[*opt_in.items(), ("X-Vardr-Ordinary-Request", record.id)]).status_code == 404

        for field, invalid in {
            "id": str(uuid.uuid4()), "github_id": "different owner", "program_id": str(uuid.uuid4()),
            "resource_id": str(uuid.uuid4()), "action": "update", "resource_type": "engagement",
        }.items():
            original = getattr(record, field)
            setattr(record, field, invalid)
            db.commit()
            assert client.post(path, json=body, headers=headers).status_code == 404
            setattr(record, field, original)
            db.commit()
        assert db.query(OrdinaryRecoveryAssociation).count() == 0

        committed = client.post(path, json=body, headers=headers)
        assert committed.is_success and committed.headers["cache-control"] == "no-store"
        chosen = committed.json()
        assert chosen == {"job_id": job_id, "engagement_id": engagement, "binding": binding, "run_id": run,
                          "association_sha256": chosen["association_sha256"]}
        assert client.post(path, json=body, headers=headers).json() == chosen
        assert client.post(path, json=body, headers=opt_in).json() == {**chosen, "request_id": record.id}
        assert client.post(path, json={**body, "run_id": "2" * 32}, headers=headers).status_code == 409
        assert "ordinary_journal_recovery" not in client.get(receipt_path).json()

        db.refresh(execution)
        assert execution.state == "active" and execution.capacity_reserved
        if confirmed_stop:
            finish = f"/jobs/{job_id}/execution-finish"
            payload = {"runner_id": runner_id, "origin": origin, "token": capability, "outcome": "cancelled"}
            stop = {"run_id": run, "association_sha256": chosen["association_sha256"],
                    "outcome": "cancelled", "reason": "remote_stop_requested"}
            stopped = client.patch(f"/jobs/{job_id}", headers=csrf_headers(client),
                                   json={"status": "failed", "error_message": "cancelled by operator"})
            assert stopped.json()["execution_state"] == "cancel_requested"
            pending = client.get(receipt_path).json()
            assert pending["state"] == "cancel_requested" and not pending["termination_confirmed"]
            assert pending["ordinary_execution"] == {**chosen, "request_id": record.id}
            assert "stop" not in pending and "ordinary_journal_recovery" not in pending

            db.refresh(execution)
            execution.expires_at = local_auth.now() - timedelta(seconds=1)
            db.commit()
            for invalid in ({}, {"stop": {**stop, "run_id": "2" * 32}},
                            {"stop": {**stop, "association_sha256": "b" * 64}},
                            {"stop": {**stop, "outcome": "failed"}}):
                assert client.post(finish, json={**payload, **invalid}, headers=headers).status_code == 409
            assert client.post(finish, json={**payload, "token": "z" * 32, "stop": stop}, headers=headers).status_code == 404
            expired = client.get(receipt_path).json()
            assert expired["state"] == "uncertain" and not expired["termination_confirmed"]
            assert "stop" not in expired and "ordinary_journal_recovery" not in expired

            for _ in range(2):
                assert client.post(finish, json={**payload, "stop": stop}, headers=headers).json() == {
                    "state": "cancelled", "stop": stop,
                }
            different = {**payload, "stop": {**stop, "reason": "local_emergency_stop"}}
            assert client.post(finish, json=different, headers=headers).status_code == 409
            browser = client.get(receipt_path).json()
            assert browser["state"] == "cancelled" and browser["termination_confirmed"]
            assert browser["stop"] == stop
            assert browser["ordinary_execution"] == pending["ordinary_execution"]
            assert browser["ordinary_journal_recovery"]["run_id"] == run
            runner = client.get(receipt_path, headers=headers).json()
            assert runner["stop"] == stop and "ordinary_journal_recovery" not in runner
            assert db.query(OrdinaryRecoveryAssociation).count() == db.query(JobExecution).count() == 1
            return

        # Stand-in for an authenticated failed finalization with no uploaded evidence.
        execution.state = "failed"
        db.commit()
        terminal = client.get(receipt_path).json()
        shown = terminal["ordinary_journal_recovery"]
        assert {key: shown[key] for key in chosen} == chosen
        assert set(shown) == set(chosen) | {"observed_at", "expires_at"}
        assert terminal["ordinary_request_id"] == record.id
        assert client.post(path, json=body, headers=opt_in).json() == {**chosen, "request_id": record.id}

        original_action = record.action
        record.action = "update"
        db.commit()
        assert client.post(path, json=body, headers=opt_in).status_code == 404
        held = client.get(receipt_path).json()
        assert "ordinary_journal_recovery" not in held and "ordinary_request_id" not in held
        assert held["state"] == "failed" and held["termination_confirmed"] is False
        record.action = original_action
        db.commit()
        assert "ordinary_journal_recovery" not in client.get(receipt_path, headers=headers).json()
        db.refresh(contact)
        contact.revoked_at = local_auth.now()
        db.commit()
        assert "ordinary_journal_recovery" not in client.get(receipt_path).json()
        assert db.query(OrdinaryRecoveryAssociation).count() == db.query(JobExecution).count() == 1
        assert db.query(ManagedApproval).count() == db.query(ManagedContract).count() == 0


@pytest.mark.parametrize("case", ["done", "failed", "owner_cancel", "owner_wrong_token", "release",
                                  "missing_request", "wrong_request", "wrong_engagement", "unexpected_proof",
                                  "wrong_origin", "bad_header", "no_header", "prior_claim"])
def test_plain_claim_evidence_is_optional_and_bound_to_original_claim(local_setup, monkeypatch, case):
    import json

    from models import AuditLog, OrdinaryClaimEvidence

    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).is_success
    monkeypatch.setenv("ALLOWED_ORIGINS", ORIGIN + ",https://localhost:41473")
    runner_key = "vmap_" + secrets.token_urlsafe(32)
    headers = {"Authorization": "Bearer " + runner_key}
    engagement, job_id = str(uuid.uuid4()), str(uuid.uuid4())
    origin = "https://vardrsec.localhost:41473"
    path = f"/jobs/{job_id}"
    with sessions() as db:
        db.add(Engagement(id=engagement, name="Inert plain claim", owner_github_id=owner))
        db.commit()
        binding = "a" * 64
        contact = ApiKey(
            github_id=owner, scope="contact", installation_binding=binding,
            key_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
            contact_ordinary_review_expires=local_auth.now() + timedelta(minutes=1),
        )
        db.add_all([contact, ApiKey(github_id=owner, scope="runner",
                                   key_hash=hashlib.sha256(runner_key.encode()).hexdigest()),
                    ScanJob(id=job_id, program_id=engagement, owner_github_id=owner,
                            status="pending", tool_type="httpx", target_source="scope")])
        db.commit()
        if case != "missing_request":
            receipt = client.post(
                f"/engagements/{engagement}/jobs/{job_id}/run-request", headers=csrf_headers(client),
            )
            assert receipt.is_success
            request_id = receipt.json()["request_id"]
        else:
            request_id = str(uuid.uuid4())
        annotation = {"request_id": request_id, "run_id": "1" * 32,
                      "engagement_id": engagement, "installation_hint": binding}
        if case == "wrong_request":
            annotation["request_id"] = str(uuid.uuid4())
        if case == "wrong_engagement":
            annotation["engagement_id"] = str(uuid.uuid4())
        if case == "unexpected_proof":
            annotation["installation"] = {"binding": binding}
        if case == "prior_claim":
            job = db.get(ScanJob, job_id)
            job.started_at = local_auth.now() - timedelta(minutes=1)
            db.commit()

        claim_headers = dict(headers)
        if case != "no_header":
            claim_headers["X-Vardr-Ordinary-Evidence"] = "{" if case == "bad_header" else json.dumps(annotation)
        # Model the approved Full proxy request (HTTPS and the fixed Runner hostname).
        claim_origin = "https://vardrsec.localhost:41474" if case == "wrong_origin" else origin
        claimed = client.post(f"{claim_origin}{path}/claim", headers=claim_headers)
        assert claimed.is_success
        assert claimed.headers["cache-control"] == "no-store"
        assert "execution_control" not in claimed.json()
        upload = claimed.json()["upload_token"]
        assert db.query(JobExecution).count() == 0
        observation_path = path + "/execution"
        if case not in {"done", "failed", "owner_cancel", "owner_wrong_token", "release"}:
            assert "ordinary_claim_evidence" not in claimed.json()
            assert db.query(OrdinaryClaimEvidence).count() == 0
            assert client.get(observation_path).status_code == 404
            return

        chosen = claimed.json()["ordinary_claim_evidence"]
        assert set(chosen) == {"request_id", "job_id", "engagement_id", "binding", "run_id", "association_sha256", "claim_nonce"}
        assert (chosen["request_id"], chosen["job_id"], chosen["engagement_id"], chosen["binding"], chosen["run_id"]) == (
            request_id, job_id, engagement, binding, "1" * 32)
        assert client.post(f"{origin}{path}/claim", headers=claim_headers).status_code == 409
        assert client.get(observation_path, headers=headers).status_code == 404
        current = client.get(observation_path).json()
        assert current["state"] == "uncertain" and current["ordinary_claim_observed"] is True
        assert current["termination_confirmed"] is False and "runner_id" not in current
        assert current["ordinary_request_id"] == request_id and current["ordinary_run_id"] == chosen["run_id"]
        assert "ordinary_journal_recovery" not in current

        token_header = {**headers, "X-Job-Upload-Token": upload}
        if case in {"owner_cancel", "owner_wrong_token"}:
            owner_headers = csrf_headers(client)
            if case == "owner_wrong_token":
                owner_headers["X-Job-Upload-Token"] = "w" * 32
            terminal = client.patch(path, json={"status": "failed", "error_message": "Cancelled"}, headers=owner_headers)
            assert terminal.is_success
            assert client.get(observation_path).json() == {**current, "status": "failed"}
        elif case == "release":
            assert client.patch(path, json={"status": "pending"}, headers=token_header).is_success
            second = client.post(f"{origin}{path}/claim", headers=claim_headers)
            assert second.is_success and "ordinary_claim_evidence" not in second.json()
            assert client.patch(path, json={"status": "done"}, headers=token_header).status_code == 403
            second_token = {**headers, "X-Job-Upload-Token": second.json()["upload_token"]}
            assert client.patch(path, json={"status": "done"}, headers=second_token).is_success
            assert client.get(observation_path).status_code == 404
        else:
            assert client.patch(path, json={"status": case}, headers=token_header).is_success
            status = client.get(observation_path).json()
            assert status["state"] == {"done": "completed", "failed": "failed"}[case]
            assert status["termination_confirmed"] is False and status["ordinary_request_id"] == request_id
            nested = status["ordinary_journal_recovery"]
            assert {k: nested[k] for k in chosen if k not in {"request_id", "claim_nonce"}} == {
                k: v for k, v in chosen.items() if k not in {"request_id", "claim_nonce"}
            }
            record = db.get(AuditLog, request_id)
            record.action = "update"
            db.commit()
            assert client.get(observation_path).status_code == 404
            record.action = "request_run"
            db.refresh(contact)
            contact.revoked_at = local_auth.now()
            db.commit()
            assert "ordinary_journal_recovery" not in client.get(observation_path).json()

        assert db.query(OrdinaryClaimEvidence).count() == 1
        assert db.query(JobExecution).count() == 0


@pytest.mark.parametrize("case", ["reconnect", "lost_ack", "owner_stop", "mixed_header", "malformed_hint"])
def test_plain_claim_installation_hint_requires_later_private_journal_verification(local_setup, monkeypatch, case):
    import json

    from models import OrdinaryClaimEvidence

    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).is_success
    monkeypatch.setenv("ALLOWED_ORIGINS", ORIGIN + ",https://localhost:41473")
    runner_key = "vmap_" + secrets.token_urlsafe(32)
    bearer = {"Authorization": "Bearer " + runner_key}
    engagement, job_id = str(uuid.uuid4()), str(uuid.uuid4())
    origin = "https://vardrsec.localhost:41473"
    run_id, binding = "1" * 32, "a" * 64
    job_path = f"/jobs/{job_id}"
    observation = job_path + "/execution"
    with sessions() as db:
        db.add(Engagement(id=engagement, name="Inert delayed verification", owner_github_id=owner))
        db.commit()
        db.add_all([ApiKey(github_id=owner, scope="runner", key_hash=hashlib.sha256(runner_key.encode()).hexdigest()),
                    ScanJob(id=job_id, program_id=engagement, owner_github_id=owner,
                            status="pending", tool_type="httpx", target_source="scope")])
        db.commit()
        requested = client.post(
            f"/engagements/{engagement}/jobs/{job_id}/run-request", headers=csrf_headers(client),
        )
        assert requested.is_success
        request_id = requested.json()["request_id"]
        assert db.query(ApiKey).filter_by(scope="contact").count() == 0

        def annotation(**changes):
            return json.dumps({"request_id": request_id, "engagement_id": engagement, "run_id": run_id,
                               "installation_hint": binding, **changes})

        raw = annotation()
        if case == "mixed_header":
            raw = annotation(installation={"key_id": str(uuid.uuid4()), "binding": binding,
                                           "expires_at": 100, "mac": "e" * 64})
        if case == "malformed_hint":
            raw = annotation(installation_hint=binding.upper())
        claimed = client.post(
            f"{origin}{job_path}/claim", headers={**bearer, "X-Vardr-Ordinary-Evidence": raw},
        )
        assert claimed.is_success
        assert claimed.headers["cache-control"] == "no-store"
        assert "execution_control" not in claimed.json()
        if case in {"mixed_header", "malformed_hint"}:
            assert "ordinary_claim_evidence" not in claimed.json()
            assert db.query(OrdinaryClaimEvidence).count() == 0
            return

        chosen = claimed.json()["ordinary_claim_evidence"]
        assert set(chosen) == {
            "request_id", "job_id", "engagement_id", "binding", "run_id", "association_sha256", "claim_nonce",
        }
        nonce = chosen["claim_nonce"]
        assert len(nonce) == 64 and bytes.fromhex(nonce).hex() == nonce
        digest = hashlib.sha256(json.dumps(
            ["vardrsec-ordinary-claim-evidence-v1", request_id, job_id, engagement, origin + "/backend",
             binding, run_id, nonce],
            ensure_ascii=True, separators=(",", ":"),
        ).encode("ascii")).hexdigest()
        row = db.get(OrdinaryClaimEvidence, job_id)
        assert chosen["association_sha256"] == row.association_sha256 == digest
        assert all(getattr(row, column.name) != nonce for column in row.__table__.columns)
        assert db.query(OrdinaryClaimEvidence).count() == 1
        assert db.query(JobExecution).count() == 0

        # A lost acknowledgement can make only the optional local proof
        # unavailable. Neither replay form returns the nonce or a new claim.
        for replay in (raw, annotation(run_id="2" * 32)):
            repeated = client.post(f"{origin}{job_path}/claim",
                                   headers={**bearer, "X-Vardr-Ordinary-Evidence": replay})
            assert repeated.status_code == 409 and nonce not in repeated.text
        assert client.get(observation, headers=bearer).status_code == 404
        wait = client.get(observation)
        assert nonce not in wait.text
        assert wait.json()["ordinary_evidence_verification"] == "local-journal-v1"
        assert wait.json()["ordinary_claim_observed"] is True
        assert wait.json()["state"] == "uncertain" and wait.json()["termination_confirmed"] is False
        assert "ordinary_journal_recovery" not in wait.json()

        if case == "lost_ack":
            assert client.get(observation).json() == wait.json()
            assert db.query(OrdinaryClaimEvidence).count() == 1
            return
        if case == "owner_stop":
            closed = client.patch(job_path, json={"status": "failed", "error_message": "Cancelled"},
                                  headers=csrf_headers(client))
            assert closed.is_success
            assert client.get(observation).json() == {**wait.json(), "status": "failed"}
            return

        finished = client.patch(job_path, json={"status": "done"}, headers={
            **bearer, "X-Job-Upload-Token": claimed.json()["upload_token"],
        })
        assert finished.is_success
        assert "ordinary_journal_recovery" not in client.get(observation).json()

        def enroll(selected_binding):
            key = ApiKey(github_id=owner, scope="contact", installation_binding=selected_binding,
                         key_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
                         contact_ordinary_review_expires=local_auth.now() + timedelta(minutes=1))
            db.add(key)
            db.commit()
            return key

        enroll("b" * 64)
        assert "ordinary_journal_recovery" not in client.get(observation).json()
        matching = enroll(binding)
        terminal = client.get(observation)
        assert nonce not in terminal.text
        assert terminal.json()["state"] == "completed"
        assert terminal.json()["termination_confirmed"] is False
        assert terminal.json()["ordinary_evidence_verification"] == "local-journal-v1"
        assert terminal.json()["ordinary_request_id"] == request_id
        assert terminal.json()["ordinary_run_id"] == run_id
        candidate = terminal.json()["ordinary_journal_recovery"]
        assert candidate["binding"] == binding and candidate["association_sha256"] == digest
        assert "claim_nonce" not in candidate
        matching.revoked_at = local_auth.now()
        db.commit()
        assert "ordinary_journal_recovery" not in client.get(observation).json()


@pytest.mark.parametrize("status_only", [False, True], ids=["managed", "status-only"])
def test_local_job_context_is_fresh_and_bound_to_one_owned_pending_job(local_setup, monkeypatch, status_only):
    monkeypatch.delenv("VARDRMAP_LOCAL_JOB_STATUS", raising=False)
    assert not getattr(app.state, "managed_worker_enabled", False)
    mounted_routes = tuple(app.routes)
    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).status_code == 200
    engagement, job_id, sibling_id = (str(uuid.uuid4()) for _ in range(3))
    binding, other_binding = "a" * 64, "b" * 64
    token, other_token = ("vmct_" + secrets.token_urlsafe(32) for _ in range(2))
    params = {"engagement_id": engagement, "binding": binding}
    route = "/engagements/{engagement_id}/jobs/{job_id}/local-context/{binding}"
    path = route.format(job_id=job_id, **params)

    with sessions() as db:
        db.add(User(github_id="other-owner", username="other-owner"))
        db.add(Engagement(id=engagement, owner_github_id=owner, name="Local context"))
        db.commit()
        job = ScanJob(id=job_id, program_id=engagement, owner_github_id=owner, status="pending",
                      tool_type="vardrgate_api_test", target_source="scope", authorization_contract_required=True,
                      config={"test_case_id": "private-case"}, managed_approval_id="context-approval")
        sibling = ScanJob(id=sibling_id, program_id=engagement, owner_github_id=owner, status="pending",
                          tool_type="vardrgate_api_test", target_source="scope", authorization_contract_required=True)
        contact = ApiKey(github_id=owner, scope="contact", installation_binding=binding,
                         key_hash=hashlib.sha256(token.encode()).hexdigest())
        other_contact = ApiKey(github_id="other-owner", scope="contact", installation_binding=other_binding,
                               key_hash=hashlib.sha256(other_token.encode()).hexdigest())
        db.add_all([job, sibling, contact, other_contact])
        db.commit()
        approval = ManagedApproval(id="context-approval", approval_id="fixture", issuer="fixture", owner=owner,
                                   job_id=job_id, engagement_id=engagement, enrollment_id="private",
                                   authorization_id="fixture", revision=1, envelope={}, plan={}, context={
                                       "not_before": "2000-01-01T00:00:00Z", "testing_start": "2000-01-01T00:00:00Z",
                                       "expires_at": "2099-01-01T00:00:00Z", "testing_end": "2099-01-01T00:00:00Z",
                                   }, authority_snapshot={}, issued=0, revoked=False)
        db.add(approval)
        db.commit()

        def jobs():
            rows = client.get(f"/engagements/{engagement}/jobs").json()["jobs"]
            return {row["id"]: row for row in rows}

        bearer = {"Authorization": "Bearer " + token}
        marker = {"X-Contact-Desktop-Link": "job-context-v1"}
        contact_report = {**bearer, **marker, "X-Contact-Identity": f"{contact.id}:{binding}"}
        identity_body = {"id": contact.id, "owner": owner, "scope": "contact", "binding": binding}
        ordinary = "/installation/contact"

        assert client.get(path).status_code == 404
        assert client.post(ordinary, headers=contact_report).json() == identity_body
        assert "local_context_installations" not in jobs()[job_id]  # Map option is disabled
        assert client.post(ordinary, headers=bearer).json() == identity_body
        if status_only:
            monkeypatch.setenv("VARDRMAP_LOCAL_JOB_STATUS", "yes")
            assert client.get(path).status_code == 404
            assert not any(path.startswith("/managed/") for path in app.openapi()["paths"])
            monkeypatch.setenv("VARDRMAP_LOCAL_JOB_STATUS", "1")
        else:
            monkeypatch.setattr(app.state, "managed_worker_enabled", True, raising=False)
        rows = jobs()
        assert "local_context_installations" not in rows[job_id]
        assert "local_review_installations" not in rows[job_id]
        assert rows[sibling_id]["local_review_installations"] == ([] if status_only else [binding])
        assert rows[sibling_id].get("managed_review_disabled", False) == status_only
        assert client.get(ordinary, headers=contact_report).json() == identity_body
        assert client.post(ordinary, headers={**bearer, **marker}).json() == identity_body
        assert "local_context_installations" not in jobs()[job_id]
        assert client.post(ordinary, headers={**bearer, **marker,
            "X-Contact-Identity": f"{contact.id}:{other_binding}"}).json() == identity_body
        assert "local_context_installations" not in jobs()[job_id]

        assert client.post(ordinary, headers={**marker, "Authorization": "Bearer " + other_token,
            "X-Contact-Identity": f"{other_contact.id}:{other_binding}"}).is_success
        assert "local_context_installations" not in jobs()[job_id]  # another owner's lease
        for unsupported in (bearer, {**contact_report, "X-Contact-Desktop-Link": "job-context-v2"}):
            assert client.post(ordinary, headers=contact_report).json() == identity_body
            signed, unsigned = (jobs()[which] for which in (job_id, sibling_id))
            lease, = signed["local_context_installations"]
            assert set(lease) == {"binding", "observed_at", "expires_at"} and lease["binding"] == binding
            observed = datetime.fromisoformat(lease["observed_at"])
            expires = datetime.fromisoformat(lease["expires_at"])
            assert observed.utcoffset() == expires.utcoffset() == timedelta(0)
            assert timedelta(0) < expires - observed <= timedelta(minutes=5)
            assert "local_context_installations" not in unsigned
            assert client.post(ordinary, headers=unsupported).json() == identity_body
            assert "local_context_installations" not in jobs()[job_id]

        assert client.post(ordinary, headers=contact_report).json() == identity_body
        db.refresh(contact)
        contact.contact_desktop_link_expires = local_auth.now() - timedelta(seconds=1)
        db.commit()
        assert "local_context_installations" not in jobs()[job_id]
        response = client.get(path)
        assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
        assert response.json() == {**params, "job_id": job_id, "approval_state": "registered"}

        for wrong in ({**params, "engagement_id": str(uuid.uuid4())}, {**params, "binding": "b" * 64},
                      {**params, "binding": binding.upper()}, {**params, "engagement_id": "A" + engagement[1:]}):
            assert client.get(route.format(job_id=job_id, **wrong)).status_code == 404
        assert client.get(route.format(job_id=sibling_id, **params)).status_code == 404
        assert client.get(path, headers={"Authorization": f"Bearer {mint_token()}"}).status_code == 404

        engagement_row = db.get(Engagement, engagement)
        for row, field, value in ((engagement_row, "owner_github_id", "other-owner"),
                                  (job, "owner_github_id", "other-owner"), (job, "status", "running")):
            prior = getattr(row, field)
            setattr(row, field, value)
            db.commit()
            assert client.get(path).status_code == 404
            setattr(row, field, prior)
            db.commit()

        approval.revoked = True
        db.commit()
        assert client.get(path).json()["approval_state"] == "revoked"
        assert db.get(ScanJob, job_id).status == "pending"
        assert db.get(ManagedApproval, approval.id).issued == 0
        assert db.query(ManagedContract).count() == db.query(JobExecution).count() == 0
        if status_only:
            assert not getattr(app.state, "managed_worker_enabled", False)
            assert tuple(app.routes) == mounted_routes

        contact.revoked_at = datetime.now(timezone.utc)
        db.commit()
        response = client.get(path)
        assert response.status_code == 404 and response.headers["cache-control"] == "no-store"


def test_contact_registration_resume_contact_and_offline_revocation(local_setup):
    client, sessions = local_setup
    owner = initialize(sessions)
    login(client)
    headers = csrf_headers(client)
    token = "vmct_" + secrets.token_urlsafe(32)
    bearer = {"Authorization": "Bearer " + token}
    payload = {"key_id": str(uuid.uuid4()), "binding": "a" * 64,
               "verifier": hashlib.sha256(token.encode()).hexdigest()}
    path = "/auth/apikeys/contact"
    assert client.post(path, json=payload).status_code == 403
    for _ in range(2):
        response = client.post(path, json=payload, headers=headers)
        assert response.status_code == 200
        assert response.json() == {"owner": owner, "id": payload["key_id"], "binding": payload["binding"], "scope": "contact"}
    assert client.post(path, json={**payload, "key_id": str(uuid.uuid4())}, headers=headers).status_code == 409
    assert len(client.get("/auth/apikeys").json()["keys"]) == 1
    assert client.get("/installation/contact", headers=bearer).json() == response.json()
    assert client.post("/installation/contact", headers=bearer).json() == response.json()
    api_key = client.post("/auth/apikeys", json={"label": "owner key"}, headers=headers).json()["token"]
    assert client.delete("/auth/apikeys/" + payload["key_id"], headers={"Authorization": "Bearer " + api_key}).status_code == 403
    assert client.get("/installation/contact", headers=bearer).is_success
    marker = {"X-Contact-Desktop-Link": "job-context-v1"}
    assert client.post("/installation/contact", headers={**bearer, **marker,
        "X-Contact-Identity": f"{payload['key_id']}:{payload['binding']}"}).is_success
    with sessions() as db:
        assert db.get(ApiKey, payload["key_id"]).contact_desktop_link_expires is not None
    assert client.delete("/auth/apikeys/" + payload["key_id"], headers=headers).status_code == 200
    with sessions() as db:
        assert db.get(ApiKey, payload["key_id"]).contact_desktop_link_expires is None
    assert client.post("/installation/contact", headers=bearer).status_code == 401
    identity_hint = {"X-Contact-Identity": f"{payload['key_id']}:{payload['binding']}"}
    for method in (client.get, client.post):
        assert method("/installation/contact", headers={**bearer, **identity_hint}).status_code == 410
        assert method("/installation/contact", headers={**bearer, "X-Contact-Identity": "different"}).status_code == 401
    assert client.post(path, json=payload, headers=headers).status_code == 409
    new_token = "vmct_" + secrets.token_urlsafe(32)
    replacement = {**payload, "predecessor": payload["key_id"], "key_id": str(uuid.uuid4()),
                   "verifier": hashlib.sha256(new_token.encode()).hexdigest()}
    assert client.post(path, json={**replacement, "predecessor": str(uuid.uuid4())}, headers=headers).status_code == 409
    assert client.post(path, json=replacement, headers=headers).status_code == 403
    login(client)
    headers = csrf_headers(client)
    # A second offline revocation cancels a reconnect even after the host signed in.
    assert client.delete(f"{path}/{payload['binding']}/{payload['key_id']}", headers=headers).is_success
    assert client.post(path, json=replacement, headers=headers).status_code == 403
    assert client.get("/installation/contact", headers=bearer).status_code == 401
    login(client)
    headers = csrf_headers(client)
    assert client.post(path, json=replacement, headers=headers).status_code == 200
    assert client.post(path, json=replacement, headers=headers).status_code == 200
    assert client.get("/installation/contact", headers=bearer).status_code == 401
    assert client.get("/installation/contact", headers={"Authorization": "Bearer " + new_token}).json()["id"] == replacement["key_id"]
    with sessions() as db:
        assert db.get(ApiKey, replacement["key_id"]).contact_desktop_link_expires is None


def test_contact_rotation_activation_revocation_and_explicit_reconnect(local_setup):
    client, sessions = local_setup
    initialize(sessions)
    login(client)
    binding = "a" * 64
    current = str(uuid.uuid4())
    old = "vmct_" + secrets.token_urlsafe(32)
    new = "vmct_" + secrets.token_urlsafe(32)
    verifier = hashlib.sha256(new.encode()).hexdigest()
    headers = csrf_headers(client)
    assert client.post("/auth/apikeys/contact", headers=headers, json={
        "binding": binding, "key_id": current, "verifier": hashlib.sha256(old.encode()).hexdigest(),
    }).is_success

    def begin(key, action):
        return client.post(f"/auth/apikeys/contact/{key}/operations/{action}", headers=csrf_headers(client)).json()["id"]

    def step(operation, name, key):
        proof = hmac.digest(hashlib.sha256(key.encode()).digest(),
                            f"{operation}:{binding}:{name}:{verifier}".encode(), "sha256").hex()
        return client.post(f"/auth/apikeys/contact-operations/{operation}/{name}", headers=csrf_headers(client),
                           json={"verifier": verifier, "proof": proof})

    def identity(key):
        return client.get("/installation/contact", headers={"Authorization": "Bearer " + key})

    def report_candidate(operation, token):
        return client.post("/installation/contact", headers={"X-Contact-Operation": operation,
                           "Authorization": "Bearer " + token, "X-Contact-Desktop-Link": "job-context-v1",
                           "X-Contact-Identity": f"{operation}:{binding}"})

    def report_desktop(key_id, token):
        return client.post("/installation/contact", headers={"Authorization": "Bearer " + token,
                           "X-Contact-Desktop-Link": "job-context-v1", "X-Contact-Identity": f"{key_id}:{binding}"})

    def desktop_expiry(key_id):
        with sessions() as db:
            return db.get(ApiKey, key_id).contact_desktop_link_expires

    path = f"/auth/apikeys/contact/{binding}/{current}"
    assert report_desktop(current, old).is_success
    assert desktop_expiry(current) is not None
    op = begin(current, "rotate")
    assert desktop_expiry(current) is None
    assert report_desktop(current, old).is_success
    assert desktop_expiry(current) is None
    assert begin(current, "rotate") == op
    assert step(op, "stage", old).status_code == 403  # browser session precedes request
    login(client)
    assert step(op, "stage", new).status_code == 403
    assert step(op, "stage", old).json()["stage"] == "staged"
    assert identity(old).is_success and identity(new).status_code == 401
    assert step(op, "activate", new).status_code == 409
    assert report_candidate(str(uuid.uuid4()), new).status_code == 401
    assert report_candidate(op, old).status_code == 401
    with sessions() as db:
        db.get(ApiKey, current).contact_expires = local_auth.now() - timedelta(seconds=1)
        db.commit()
    assert report_candidate(op, new).status_code == 401
    assert step(op, "activate", new).status_code == 409
    assert identity(old).is_success

    expired, op = op, begin(current, "rotate")
    assert op != expired
    login(client)
    assert step(op, "stage", old).is_success
    assert report_candidate(op, new).json() == {
        "id": op, "binding": binding, "scope": "contact", "owner": identity(old).json()["owner"]}
    assert identity(old).is_success and identity(new).status_code == 401
    assert desktop_expiry(current) is None
    assert report_candidate(expired, new).status_code == 401
    assert client.delete(path, headers=csrf_headers(client)).is_success
    assert step(op, "activate", new).status_code == 404
    assert identity(old).status_code == identity(new).status_code == 401

    cleanup = begin(current, "cleanup")
    login(client)
    assert client.post(f"/auth/apikeys/contact-operations/{cleanup}/removed", headers=csrf_headers(client),
                       json={"binding": binding, "key_id": current}).is_success
    assert client.get("/auth/apikeys").json()["revoked_contacts"][0]["host_cleanup_confirmed"]
    op = begin(current, "reconnect")
    login(client)
    assert step(op, "stage", new).json()["stage"] == "staged"
    assert step(op, "activate", old).status_code == 403
    assert report_candidate(op, new).json()["id"] == op
    for _ in range(2):
        assert step(op, "activate", new).json()["key_id"] == op
    assert client.delete(path, headers=csrf_headers(client)).status_code == 404
    assert identity(old).status_code == 401 and identity(new).json()["id"] == op
    assert report_desktop(op, new).is_success
    assert desktop_expiry(op) is None
    assert report_desktop(current, old).status_code == 401
    assert step(op, "finish", new).json() == {"id": op, "finished": True}
    assert client.get("/auth/apikeys").json()["keys"][0]["operation"] is None
    assert report_desktop(op, new).is_success
    assert desktop_expiry(op) is not None

    previous, new = new, "vmct_" + secrets.token_urlsafe(32)
    verifier = hashlib.sha256(new.encode()).hexdigest()
    op = begin(op, "rotate")
    login(client)
    assert step(op, "stage", previous).is_success
    assert report_candidate(op, new).json()["id"] == op
    assert identity(previous).is_success
    assert step(op, "activate", new).is_success
    assert identity(previous).status_code == 401 and identity(new).json()["id"] == op
    assert step(op, "finish", new).is_success
    assert report_desktop(op, new).is_success
    assert desktop_expiry(op) is not None
    assert client.delete(f"/auth/apikeys/contact/{binding}/{op}", headers=csrf_headers(client)).is_success
    assert desktop_expiry(op) is None


def test_bootstrap_is_once_and_uses_existing_owner_membership(local_setup):
    client, sessions = local_setup
    user_id = initialize(sessions)
    assert user_id.startswith("local:")
    with sessions() as db:
        assert (
            db.query(OrganizationMember)
            .filter_by(github_id=user_id, role="owner")
            .count()
            == 1
        )
        encoded = db.get(LocalCredential, user_id).password_hash
        assert encoded.startswith("$argon2id$") and PASSWORD not in encoded
        with pytest.raises(ValueError, match="already complete"):
            local_auth.bootstrap(db, "second-owner", NEW_PASSWORD)
        assert (
            db.query(LocalBootstrap).count() == db.query(LocalCredential).count() == 1
        )
        assert db.query(User).count() == 1
    assert (
        client.post("/auth/local/bootstrap", json={"username": "attacker"}).status_code
        == 404
    )


@pytest.mark.parametrize("password", ["short", " " * 16, "x" * 129])
def test_bootstrap_rejects_weak_length_before_claiming_singleton(local_setup, password):
    _, sessions = local_setup
    with sessions() as db:
        with pytest.raises(ValueError):
            local_auth.bootstrap(db, "operator", password)
        assert db.query(LocalBootstrap).count() == db.query(User).count() == 0


def test_secure_cookie_contains_the_only_session_secret(local_setup):
    client, sessions = local_setup
    user_id = initialize(sessions)
    response = login(client)
    assert response.status_code == 200
    cookie = response.headers["set-cookie"]
    assert "Secure" in cookie and "HttpOnly" in cookie and "SameSite=lax" in cookie
    assert "Max-Age=28800" in cookie and "Path=/" in cookie and "Domain=" not in cookie
    raw = client.cookies.get(local_auth.COOKIE_NAME)
    assert raw and raw not in response.text and PASSWORD not in response.text
    with sessions() as db:
        record = db.get(LocalSession, local_auth.digest(raw))
        assert record.user_id == user_id and raw != record.token_hash
    session = client.get("/auth/local/session")
    assert session.status_code == 200 and session.json()["authMethod"] == "local"
    assert "backendToken" not in session.json() and raw not in session.text
    assert session.headers["cache-control"] == "no-store"
    assert client.get("/me").json()["github_id"] == user_id


def test_local_mode_does_not_bypass_ownership_or_runner_scopes(local_setup):
    client, sessions = local_setup
    initialize(sessions)
    foreign_headers = {"Authorization": "Bearer " + mint_token("other-user")}
    foreign = client.post(
        "/engagements", json={"name": "Other workspace"}, headers=foreign_headers
    ).json()["id"]
    assert login(client).status_code == 200
    headers = csrf_headers(client)
    own = client.post("/engagements", json={"name": "Local workspace"}, headers=headers)
    assert own.status_code == 200
    assert client.get("/engagements/" + foreign).status_code == 404
    assert (
        client.patch(
            "/engagements/" + foreign, json={"name": "changed"}, headers=headers
        ).status_code
        == 404
    )
    key = client.post(
        "/auth/apikeys", json={"scope": "runner"}, headers=headers
    ).json()["token"]
    assert (
        client.get("/me", headers={"Authorization": "Bearer " + key}).status_code == 200
    )
    assert (
        client.get(
            "/engagements/" + own.json()["id"] + "/evidence",
            headers={"Authorization": "Bearer " + key},
        ).status_code
        == 403
    )


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Origin": ORIGIN},
        {"Origin": "https://evil.example", "X-CSRF-Token": "wrong"},
    ],
)
def test_cookie_authenticated_writes_require_origin_and_csrf(local_setup, headers):
    client, sessions = local_setup
    initialize(sessions)
    assert login(client).status_code == 200
    assert (
        client.post(
            "/engagements", json={"name": "forged"}, headers=headers
        ).status_code
        == 403
    )
    assert client.post("/auth/local/logout", headers=headers).status_code == 403
    assert client.post("/radar/seen", headers=headers).status_code == 403
    assert client.get("/me").status_code == 200


def test_wrong_origin_cannot_reuse_a_valid_csrf_token(local_setup):
    client, sessions = local_setup
    initialize(sessions)
    login(client)
    headers = csrf_headers(client)
    headers["Origin"] = "null"
    assert (
        client.post(
            "/engagements", json={"name": "forged"}, headers=headers
        ).status_code
        == 403
    )


def test_logout_revokes_server_session_and_clears_cookie(local_setup):
    client, sessions = local_setup
    initialize(sessions)
    login(client)
    raw = client.cookies.get(local_auth.COOKIE_NAME)
    headers = csrf_headers(client)
    assert client.post("/auth/local/logout", headers=headers).status_code == 200
    assert client.get("/me").status_code == 401
    assert (
        client.get(
            "/me", headers={"Cookie": local_auth.COOKIE_NAME + "=" + raw}
        ).status_code
        == 401
    )


@pytest.mark.parametrize(
    "field,delta",
    [("created_at", timedelta(hours=9)), ("last_seen_at", timedelta(minutes=31))],
)
def test_idle_and_absolute_expiration(local_setup, field, delta):
    client, sessions = local_setup
    initialize(sessions)
    login(client)
    with sessions() as db:
        record = db.query(LocalSession).one()
        if field == "created_at":
            record.expires_at = local_auth.now() - timedelta(seconds=1)
        else:
            record.last_seen_at = local_auth.now() - delta
        db.commit()
    assert client.get("/me").status_code == 401


def test_password_change_revokes_other_sessions_and_replaces_current_cookie(
    local_setup,
):
    client, sessions = local_setup
    initialize(sessions)
    login(client)
    first = client.cookies.get(local_auth.COOKIE_NAME)
    client.cookies.clear()
    login(client)
    second = client.cookies.get(local_auth.COOKIE_NAME)
    assert second != first
    changed = client.post(
        "/auth/local/password",
        headers=csrf_headers(client),
        json={"current_password": PASSWORD, "new_password": NEW_PASSWORD},
    )
    assert changed.status_code == 200
    assert client.cookies.get(local_auth.COOKIE_NAME) not in {first, second}
    assert (
        client.get(
            "/me", headers={"Cookie": local_auth.COOKIE_NAME + "=" + first}
        ).status_code
        == 401
    )
    assert client.get("/me").status_code == 200
    assert login(client, PASSWORD).status_code == 401
    assert login(client, NEW_PASSWORD).status_code == 200


def test_session_fixation_and_login_failures_are_generic(local_setup):
    client, sessions = local_setup
    initialize(sessions)
    assert (
        client.get(
            "/me", headers={"Cookie": local_auth.COOKIE_NAME + "=fixed"}
        ).status_code
        == 401
    )
    assert login(client, "incorrect").json() == {"detail": "Sign-in failed"}
    unknown = client.post(
        "/auth/local/login",
        headers={"Origin": ORIGIN},
        json={"username": "missing", "password": PASSWORD},
    )
    assert unknown.status_code == 401 and unknown.json() == {"detail": "Sign-in failed"}


def test_persistent_account_throttle_survives_separate_requests(local_setup):
    client, sessions = local_setup
    user_id = initialize(sessions)
    for _ in range(5):
        assert login(client, "incorrect").status_code == 401
    assert login(client).status_code == 401
    with sessions() as db:
        credential = db.get(LocalCredential, user_id)
        assert credential.failed_attempts == 5 and credential.locked_until is not None
        credential.locked_until = local_auth.now() - timedelta(seconds=1)
        db.commit()
    assert login(client).status_code == 200


def test_local_disabled_and_github_coexists_explicitly(local_setup, monkeypatch):
    client, sessions = local_setup
    initialize(sessions)
    assert login(client).status_code == 200
    monkeypatch.setenv("VARDRMAP_AUTH_METHODS", "github")
    assert login(client).status_code == 404
    assert client.get("/me").status_code in (401, 404)
    token = mint_token("github-user")
    assert (
        client.get("/me", headers={"Authorization": "Bearer " + token}).status_code
        == 200
    )
    monkeypatch.setenv("VARDRMAP_AUTH_METHODS", "local")
    assert (
        client.get("/me", headers={"Authorization": "Bearer " + token}).status_code
        == 401
    )


def test_github_jwt_cannot_impersonate_reserved_local_identity(local_setup):
    client, sessions = local_setup
    user_id = initialize(sessions)
    assert (
        client.get(
            "/me", headers={"Authorization": "Bearer " + mint_token(user_id)}
        ).status_code
        == 401
    )


def test_local_credentials_require_https_and_allowed_login_origin(local_setup):
    client, sessions = local_setup
    initialize(sessions)
    assert (
        client.post(
            "http://api.example/auth/local/login",
            headers={"Origin": ORIGIN},
            json={"username": "operator", "password": PASSWORD},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/auth/local/login", json={"username": "operator", "password": PASSWORD}
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/auth/local/login",
            headers={"Origin": "https://evil.example"},
            json={"username": "operator", "password": PASSWORD},
        ).status_code
        == 403
    )


def test_validation_error_never_echoes_password(local_setup):
    client, _ = local_setup
    secret = "private-request-value" * 10
    response = client.post(
        "/auth/local/login",
        headers={"Origin": ORIGIN},
        json={"username": "operator", "password": secret},
    )
    assert response.status_code == 422 and secret not in response.text


@pytest.mark.parametrize("setting", ["", "github,", "local,unknown"])
def test_invalid_provider_settings_fail_closed(monkeypatch, setting):
    monkeypatch.setenv("VARDRMAP_AUTH_METHODS", setting)
    with pytest.raises(RuntimeError):
        auth_methods()


def test_local_recovery_revokes_browser_sessions_without_reassigning_ownership(
    local_setup, monkeypatch, capsys
):
    import local_accounts

    client, sessions = local_setup
    user_id = initialize(sessions)
    login(client)
    monkeypatch.setattr(local_accounts, "SessionLocal", sessions)
    monkeypatch.setattr(local_accounts.getpass, "getpass", lambda prompt: NEW_PASSWORD)
    monkeypatch.setattr(
        "sys.argv", ["local_accounts", "reset-password", "--username", "operator"]
    )
    local_accounts.main()
    assert PASSWORD not in capsys.readouterr().out
    assert client.get("/me").status_code == 401
    assert login(client, NEW_PASSWORD).status_code == 200
    assert client.get("/me").json()["github_id"] == user_id


def test_bootstrap_cli_retries_invalid_password_in_same_session(
    local_setup, monkeypatch, capsys
):
    import local_accounts

    client, sessions = local_setup
    short = "tiny-secret"
    answers = iter([short, PASSWORD, NEW_PASSWORD, NEW_PASSWORD, NEW_PASSWORD])
    prompts = []

    def enter_password(prompt):
        prompts.append(prompt)
        return next(answers)

    monkeypatch.setattr("sys.argv", ["local_accounts", "init", "--username", "operator"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(local_accounts, "SessionLocal", sessions)
    monkeypatch.setattr(local_accounts.getpass, "getpass", enter_password)
    local_accounts.main()

    assert [prompt.split()[0] for prompt in prompts] == [
        "Password", "Password", "Confirm", "Password", "Confirm"
    ]
    output = capsys.readouterr()
    assert "15 to 128" in output.err
    assert "Passwords do not match" in output.err
    assert "Local account initialized" in output.out
    for secret in (short, PASSWORD, NEW_PASSWORD):
        assert secret not in output.out + output.err
    assert login(client, NEW_PASSWORD).status_code == 200


def test_bootstrap_cli_does_not_retry_invalid_noninteractive_input(monkeypatch, capsys):
    import local_accounts

    short = "tiny-secret"
    answers = iter([short])
    monkeypatch.setenv("VARDRMAP_AUTH_METHODS", "local")
    monkeypatch.setattr("sys.argv", ["local_accounts", "init", "--username", "operator"])
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    monkeypatch.setattr(local_accounts.getpass, "getpass", lambda prompt: next(answers))
    with pytest.raises(SystemExit) as raised:
        local_accounts.main()

    assert raised.value.code == 2
    output = capsys.readouterr()
    assert "15 to 128" in output.err
    assert short not in output.out + output.err


def test_bootstrap_cli_never_accepts_password_arguments(local_setup, monkeypatch):
    import local_accounts

    monkeypatch.setattr(
        "sys.argv",
        ["local_accounts", "init", "--username", "operator", "--password", "not-used"],
    )
    with pytest.raises(SystemExit) as raised:
        local_accounts.main()
    assert raised.value.code == 2


def test_login_ip_rate_limit(local_setup, monkeypatch):
    from limiter import limiter

    client, _ = local_setup
    limiter._storage.reset()
    monkeypatch.setattr(limiter, "enabled", True)
    try:
        responses = [login(client, "incorrect") for _ in range(11)]
        assert responses[-1].status_code == 429
        assert all(result.status_code in (401, 429) for result in responses)
    finally:
        limiter._storage.reset()


def test_csrf_is_bound_to_rotated_session(local_setup):
    client, sessions = local_setup
    initialize(sessions)
    login(client)
    previous = csrf_headers(client)
    login(client)
    assert (
        client.post(
            "/engagements", headers=previous, json={"name": "stale csrf"}
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/engagements", headers=csrf_headers(client), json={"name": "current csrf"}
        ).status_code
        == 200
    )


def test_cookie_session_requires_existing_local_credential(local_setup):
    client, sessions = local_setup
    user_id = initialize(sessions)
    login(client)
    with sessions() as db:
        db.delete(db.get(LocalCredential, user_id))
        db.commit()
    assert client.get("/me").status_code == 401


def test_old_argon_parameters_are_upgraded_after_password_verification(local_setup):
    from argon2 import PasswordHasher

    client, sessions = local_setup
    user_id = initialize(sessions)
    with sessions() as db:
        credential = db.get(LocalCredential, user_id)
        credential.password_hash = PasswordHasher(
            memory_cost=8192, time_cost=1, parallelism=1
        ).hash(PASSWORD)
        db.commit()
    assert login(client).status_code == 200
    with sessions() as db:
        assert not local_auth.PASSWORD_HASHER.check_needs_rehash(
            db.get(LocalCredential, user_id).password_hash
        )


def test_local_routes_reject_github_bearer_as_local_session(local_setup):
    client, _ = local_setup
    headers = {"Authorization": "Bearer " + mint_token("github-user")}
    assert client.get("/auth/local/session", headers=headers).status_code == 401
    assert client.post("/auth/local/logout", headers=headers).status_code == 401


def test_malformed_unicode_credentials_are_generic_failures(local_setup):
    import json

    client, sessions = local_setup
    initialize(sessions)
    for payload in (
        {"username": "operator", "password": "\ud800"},
        {"username": "\ud800", "password": PASSWORD},
    ):
        response = client.post("/auth/local/login", headers={"Origin": ORIGIN, "Content-Type": "application/json"},
                               content=json.dumps(payload).encode())
        assert response.status_code in (401, 422)
        assert response.json()["detail"] in {"Sign-in failed", "Invalid authentication request"}
    with sessions() as db:
        with pytest.raises(ValueError):
            local_auth.bootstrap(db, "bad-input", "a passphrase with \ud800")


def test_malformed_csrf_is_rejected_without_an_exception(local_setup):
    client, sessions = local_setup
    initialize(sessions)
    login(client)
    assert (
        client.post(
            "/auth/local/logout",
            headers=[(b"Origin", ORIGIN.encode()), (b"X-CSRF-Token", b"\xe9")],
        ).status_code
        == 403
    )


def test_cookie_csrf_preflight_allows_only_configured_origins(local_setup):
    client, _ = local_setup
    # CORS is configured once at app import by the shared test fixture.
    from main import ALLOWED_ORIGINS

    headers = {
        "Origin": ALLOWED_ORIGINS[0],
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,x-csrf-token",
    }
    response = client.options("/engagements", headers=headers)
    assert response.status_code == 200
    assert "x-csrf-token" in response.headers["access-control-allow-headers"].lower()
    assert response.headers["access-control-allow-credentials"] == "true"
    assert response.headers["access-control-allow-origin"] == ALLOWED_ORIGINS[0]
    response = client.options("/engagements", headers={**headers, "Origin": "https://untrusted.example.test"})
    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


def test_single_queue_action_binds_operator_and_survives_logout_but_not_scope_change(local_setup, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from models import DashboardRunAuthority, ScopeItem

    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).is_success
    csrf = csrf_headers(client)
    engagement_id, binding = str(uuid.uuid4()), "a" * 64
    contact_token = "vmct_" + secrets.token_urlsafe(32)
    with sessions() as db:
        contact = ApiKey(github_id=owner, scope="contact", installation_binding=binding,
                         key_hash=hashlib.sha256(contact_token.encode()).hexdigest(),
                         contact_dashboard_dispatch_expires=datetime.now(timezone.utc) + timedelta(seconds=30))
        db.add_all([Engagement(id=engagement_id, name="One action", owner_github_id=owner),
                    ScopeItem(program_id=engagement_id, value="example.test", kind="domain", scope_type="in"), contact])
        db.commit()
        contact_id = contact.id
    endpoint = f"/engagements/{engagement_id}/jobs"
    payload = {"tool_type": "httpx", "target_source": "scope", "config": {}, "auto_run": True}
    assert client.post(endpoint, headers=csrf, json=payload).status_code == 404
    monkeypatch.setenv("VARDRMAP_DASHBOARD_RUN_AUTHORITY", "1")
    monkeypatch.setenv("VARDRMAP_AUTO_DISPATCH", "1")
    queued = client.post(endpoint, headers=csrf, json=payload)
    assert queued.is_success, queued.text
    job_id = queued.json()["id"]
    assert queued.json()["queued_by"] == owner
    with sessions() as db:
        grant = db.get(DashboardRunAuthority, job_id)
        assert grant.owner_id == owner and grant.binding == binding and grant.redeemed_at is None
    host = {"Authorization": "Bearer " + contact_token, "X-Contact-Identity": f"{contact_id}:{binding}"}
    launch = client.post("/installation/dashboard-run/next", headers=host).json()["launch"]
    assert launch["job_id"] == job_id and launch["target"] == "example.test"
    assert client.post("/installation/dashboard-run/next", headers=host).json() == {"launch": None}
    delegated = {"Authorization": "Bearer " + launch["key"]}
    path = f"{endpoint}/{job_id}/ordinary-launch/{binding}"
    assert client.get(path, headers=delegated, params={"requested_at": launch["requested_at"]}).is_success
    assert client.post("/auth/local/logout", headers=csrf).is_success
    assert client.get(path, headers=delegated, params={"requested_at": launch["requested_at"]}).is_success
    assert login(client).is_success
    csrf = csrf_headers(client)
    with sessions() as db:
        db.query(ApiKey).filter_by(id=contact_id).update({"contact_dashboard_dispatch_expires": datetime.now(timezone.utc) + timedelta(seconds=30)})
        db.commit()
    next_job = client.post(endpoint, headers=csrf, json=payload)
    assert next_job.is_success, next_job.text
    with sessions() as db:
        db.query(ScopeItem).filter_by(program_id=engagement_id).update({"scope_type": "out"})
        db.commit()
    assert client.post("/installation/dashboard-run/next", headers=host).json() == {"launch": None}
    with sessions() as db:
        assert db.get(DashboardRunAuthority, next_job.json()["id"]).redeemed_at is None


def test_signed_in_pipeline_runs_stages_without_another_operator_action(local_setup, monkeypatch):
    from models import DashboardRunAuthority, ReconItem, ScopeItem

    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).is_success
    monkeypatch.setenv("VARDRMAP_DASHBOARD_RUN_AUTHORITY", "1")
    monkeypatch.setenv("VARDRMAP_AUTO_DISPATCH", "1")
    engagement_id, binding = str(uuid.uuid4()), "a" * 64
    contact_token = "vmct_" + secrets.token_urlsafe(32)
    with sessions() as db:
        contact = ApiKey(github_id=owner, scope="contact", installation_binding=binding,
                         key_hash=hashlib.sha256(contact_token.encode()).hexdigest(),
                         contact_dashboard_dispatch_expires=datetime.now(timezone.utc) + timedelta(seconds=30))
        db.add_all([Engagement(id=engagement_id, name="Pipeline", owner_github_id=owner), contact,
                    ScopeItem(program_id=engagement_id, value="example.test", kind="domain", scope_type="in"),
                    ScopeItem(program_id=engagement_id, value="*.example.test", kind="domain", scope_type="in"),
                    ScopeItem(program_id=engagement_id, value="blocked.example.test", kind="domain", scope_type="out")])
        db.commit()
        contact_id = contact.id
    result = client.post(f"/engagements/{engagement_id}/pipelines", headers=csrf_headers(client), json={
        "auto_run": True, "stages": [
            {"tool_type": "subfinder", "target_source": "scope"},
            {"tool_type": "httpx", "target_source": "recon"},
            {"tool_type": "nuclei", "target_source": "recon"},
        ],
    })
    assert result.status_code == 201, result.text
    first, second, third = (item["id"] for item in result.json()["jobs"])
    host = {"Authorization": "Bearer " + contact_token, "X-Contact-Identity": f"{contact_id}:{binding}"}
    with sessions() as db:
        assert db.get(DashboardRunAuthority, first).queued
        assert db.get(DashboardRunAuthority, second).queued
        assert db.get(DashboardRunAuthority, third).queued
    initial = client.post("/installation/dashboard-run/next", headers=host)
    assert initial.is_success, initial.text
    assert initial.json()["launch"]["job_id"] == first
    assert initial.json()["launch"]["target"] == "example.test"
    assert client.post("/installation/dashboard-run/next", headers=host).json() == {"launch": None}
    assert client.post("/auth/local/logout", headers=csrf_headers(client)).is_success
    with sessions() as db:
        db.get(ScanJob, first).status = "done"
        db.add_all([ReconItem(program_id=engagement_id, url="https://ok.example.test/", status_code=200),
                    ReconItem(program_id=engagement_id, url="https://blocked.example.test/", status_code=200)])
        db.commit()
    following = client.post("/installation/dashboard-run/next", headers=host)
    assert following.is_success, following.text
    assert following.json()["launch"]["job_id"] == second
    assert following.json()["launch"]["target"] == ["https://ok.example.test/"]
    assert client.post("/installation/dashboard-run/next", headers=host).json() == {"launch": None}
    with sessions() as db:
        import dashboard_run_authority as authority
        db.add(ReconItem(program_id=engagement_id, url="https://new.example.test/", status_code=200,
                         created_at=datetime.now(timezone.utc) + timedelta(seconds=1)))
        db.commit()
        assert authority.still_current(db, db.get(DashboardRunAuthority, second), db.get(ScanJob, second))
        db.get(ScanJob, second).status = "done"
        db.query(ScopeItem).filter_by(program_id=engagement_id, scope_type="in").update(
            {"value": "*.changed.test"})
        db.commit()
    assert client.post("/installation/dashboard-run/next", headers=host).json() == {"launch": None}
    with sessions() as db:
        assert db.get(ScanJob, third).status == "failed"
        assert db.get(DashboardRunAuthority, third).redeemed_at is None


@pytest.mark.parametrize("tool,scope,kind,options,target", [
    ("httpx", "example.test", "domain", {}, "example.test"),
    ("subfinder", "*.example.test", "domain", {}, "example.test"),
    ("ffuf", "https://example.test", "url", {"wordlist": "common"}, "https://example.test"),
    ("nuclei", "example.test", "domain", {}, "example.test"),
    ("nmap", "example.test", "domain", {}, "example.test"),
])
def test_dashboard_authority_is_separate_single_use_and_job_scoped(
        local_setup, monkeypatch, tool, scope, kind, options, target):
    from models import DashboardRunAuthority, ScopeItem

    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).is_success
    csrf = csrf_headers(client)
    eng, job, sibling = (str(uuid.uuid4()) for _ in range(3))
    binding = "a" * 64
    contact_token = "vmct_" + secrets.token_urlsafe(32)
    with sessions() as db:
        contact = ApiKey(github_id=owner, scope="contact", installation_binding=binding,
                         key_hash=hashlib.sha256(contact_token.encode()).hexdigest())
        db.add_all([Engagement(id=eng, name="Dashboard fixture", owner_github_id=owner), contact])
        db.commit()
        contact_id = contact.id
        db.add(ScopeItem(program_id=eng, value=scope, kind=kind, scope_type="in"))
        for selected in (job, sibling):
            db.add(ScanJob(id=selected, program_id=eng, owner_github_id=owner,
                           status="pending", tool_type=tool, target_source="scope", config=options))
        db.commit()
    root = f"/engagements/{eng}/jobs/{job}"
    host = {"Authorization": "Bearer " + contact_token, "X-Contact-Identity": f"{contact_id}:{binding}"}
    dispatch = "/installation/dashboard-run/next"
    payload = {"binding": binding, "snapshot_hash": "0" * 64}
    assert client.post(root + "/dashboard-run", headers=csrf, json=payload).status_code == 404
    monkeypatch.setenv("VARDRMAP_DASHBOARD_RUN_AUTHORITY", "1")
    run_request = client.post(root + "/run-request", headers=csrf)
    assert run_request.status_code == (409 if tool in {"nuclei", "nmap"} else 200)
    assert client.post(dispatch, headers=host).json() == {"launch": None}
    rows = client.get(f"/engagements/{eng}/jobs").json()["jobs"]
    selected = next(row for row in rows if row["id"] == job)
    assert selected["dashboard_run_target"] == target
    assert client.post(root + "/dashboard-run", headers=csrf, json=payload).status_code == 409
    payload["snapshot_hash"] = selected["dashboard_run_digest"]
    assert client.post(root + "/dashboard-run", json=payload).status_code == 403
    assert client.post(root + "/dashboard-run", headers=csrf, json=payload).is_success
    assert client.post(root + "/dashboard-run", headers=csrf, json=payload).status_code == 409
    assert client.post(dispatch, headers={**host, "X-Contact-Identity": f"{contact_id}:" + "b" * 64}).status_code == 404
    response = client.post(dispatch, headers=host)
    assert response.is_success and response.headers["cache-control"] == "no-store"
    launch = response.json()["launch"]
    assert launch["job_id"] == job and launch["binding"] == binding and launch["target"] == target
    assert client.post(dispatch, headers=host).json() == {"launch": None}
    with sessions() as db:
        grant = db.get(DashboardRunAuthority, job)
        assert grant.token_hash == hashlib.sha256(launch["key"].encode()).hexdigest()
        assert db.get(ScanJob, job).status == "pending"
    delegated = {"Authorization": "Bearer " + launch["key"]}
    path = root + "/ordinary-launch/" + binding
    params = {"requested_at": launch["requested_at"]}
    preview = client.get(path, headers=delegated, params=params)
    assert preview.is_success and preview.json()["dashboard_authority"] == "dashboard-tools/2"
    assert preview.json()["dashboard_target"] == target
    assert client.get(f"/runner/engagements/{eng}/recon", headers=delegated,
                      params={"limit": 100, "offset": 0}).status_code == 404
    assert client.get("/jobs/pending", headers=delegated).status_code == 404
    assert client.post(f"/jobs/{sibling}/claim", headers=delegated).status_code == 404
    assert client.post(f"/jobs/{job}/claim", headers=delegated).status_code == 404
    assert client.post(path, headers=delegated, params=params).status_code == 404
    assert client.get(path.replace(job, sibling), headers=delegated, params=params).status_code == 404
    with sessions() as db:
        changed_scope = ("*.changed.test" if tool == "subfinder" else
                         "https://changed.test" if tool == "ffuf" else "changed.test")
        db.query(ScopeItem).filter_by(program_id=eng).update({"value": changed_scope})
        db.commit()
    assert client.get(path, headers=delegated, params=params).status_code == 404



    # A fresh explicitly reviewed sibling may claim only itself. The first
    # redeemed job remains pending and its authority cannot be replayed.
    assert client.post(dispatch, headers=host).json() == {"launch": None}
    rows = client.get(f"/engagements/{eng}/jobs").json()["jobs"]
    other = next(row for row in rows if row["id"] == sibling)
    sibling_root = f"/engagements/{eng}/jobs/{sibling}"
    assert client.post(sibling_root + "/dashboard-run", headers=csrf, json={
        "binding": binding, "snapshot_hash": other["dashboard_run_digest"],
    }).is_success
    launch2 = client.post(dispatch, headers=host).json()["launch"]
    assert launch2["job_id"] == sibling
    delegated2 = {"Authorization": "Bearer " + launch2["key"]}
    monkeypatch.setenv("ALLOWED_ORIGINS", f"{ORIGIN},https://localhost:8443")
    claim_path = "https://vardrsec.localhost:8443" + sibling_root + "/ordinary-launch/" + binding
    claim_body = {"runner_id": str(uuid.uuid4()), "run_id": "1" * 32,
                  "origin": "https://vardrsec.localhost:8443/backend"}
    reply = client.post(claim_path, headers=delegated2,
                        params={"requested_at": launch2["requested_at"]}, json=claim_body)
    assert reply.is_success and reply.json()["status"] == "running"
    assert reply.json()["ordinary_execution"]["job_id"] == sibling
    with sessions() as db:
        assert db.get(ScanJob, job).status == "pending"
        assert db.get(ScanJob, sibling).status == "running"


@pytest.mark.parametrize("tool,scope,kind,config,target", [
    ("httpx", "example.test", "domain", {"rate": 5}, "example.test"),
    ("nuclei", "example.test", "domain", {"severity": "low"}, "example.test"),
    ("nmap", "example.test", "domain", {"top_ports": 10}, "example.test"),
    ("dnsx", "example.test", "domain", {}, "example.test"),
    ("naabu", "example.test", "domain", {}, "example.test"),
    ("katana", "https://example.test/", "url", {"depth": 1}, "https://example.test/"),
    ("dalfox", "https://example.test/?id=1", "url", {}, "https://example.test/?id=1"),
    ("subfinder", "*.example.test", "domain", {}, "example.test"),
    ("gau", "*.example.test", "domain", {}, "example.test"),
    ("ffuf", "https://example.test", "url", {"wordlist": "common"}, "https://example.test"),
])
def test_dashboard_snapshot_binds_each_tool_and_config(local_setup, monkeypatch,
                                                      tool, scope, kind, config, target):
    from models import ScopeItem
    import dashboard_run_authority as authority

    _, sessions = local_setup
    owner = initialize(sessions)
    eng, job_id = str(uuid.uuid4()), str(uuid.uuid4())
    with sessions() as db:
        engagement = Engagement(id=eng, name="Selected tool", owner_github_id=owner)
        job = ScanJob(id=job_id, program_id=eng, owner_github_id=owner,
                      status="pending", tool_type=tool, target_source="scope", config=config)
        db.add_all([engagement, ScopeItem(program_id=eng, value=scope,
                                          kind=kind, scope_type="in"), job])
        db.commit()
        first, observed = authority.snapshot(db, job, engagement)
        assert observed == target
        job.config = {**config, "timeout": 30}
        db.commit()
        changed, _ = authority.snapshot(db, job, engagement)
        assert changed != first


def test_dashboard_gate_snapshot_binds_saved_case(local_setup):
    from models import AuthorizationTestCase, ScopeItem
    import dashboard_run_authority as authority

    _, sessions = local_setup
    owner = initialize(sessions)
    eng, job_id, case_id = (str(uuid.uuid4()) for _ in range(3))
    url = "https://api.example.test/objects/1"
    with sessions() as db:
        engagement = Engagement(id=eng, name="Gate selection", owner_github_id=owner)
        job = ScanJob(id=job_id, program_id=eng, owner_github_id=owner,
                      status="pending", tool_type="vardrgate_api_test", target_source="scope",
                      config={"test_case_id": case_id})
        case = AuthorizationTestCase(id=case_id, program_id=eng, owner_github_id=owner,
                                     name="Selected case", spec={"id": "case", "request": {"url": url},
                                                                   "setup": [{"request": {"url": "https://api.example.test/prep"}}]})
        db.add_all([engagement, job, case, ScopeItem(program_id=eng, value="api.example.test",
                                                    kind="domain", scope_type="in")])
        db.commit()
        digest, target = authority.snapshot(db, job, engagement)
        assert target == url
        case.spec = {"id": "revised", "request": {"url": url}}
        db.commit()
        assert authority.snapshot(db, job, engagement)[0] != digest


def test_dashboard_recon_selection_is_ordered_scoped_and_bound(local_setup):
    from models import ReconItem, ScopeItem
    import dashboard_run_authority as authority

    _, sessions = local_setup
    owner = initialize(sessions)
    eng, job_id = str(uuid.uuid4()), str(uuid.uuid4())
    with sessions() as db:
        engagement = Engagement(id=eng, name="Recon selection", owner_github_id=owner)
        job = ScanJob(id=job_id, program_id=eng, owner_github_id=owner,
                      status="pending", tool_type="nuclei", target_source="recon", config={})
        db.add_all([engagement, job, ScopeItem(program_id=eng, value="*.example.test",
                                              kind="domain", scope_type="in"),
                    ReconItem(id="b", program_id=eng, url="https://b.example.test/", status_code=200),
                    ReconItem(id="a", program_id=eng, url="https://a.example.test/", status_code=200)])
        db.commit()
        digest, targets = authority.snapshot(db, job, engagement)
        assert targets == ["https://a.example.test/", "https://b.example.test/"]
        db.get(ReconItem, "a").url = "https://changed.example.test/"
        db.commit()
        assert authority.snapshot(db, job, engagement)[0] != digest
        db.get(ReconItem, "a").url = "https://outside.test/"
        db.commit()
        revised, remaining = authority.snapshot(db, job, engagement)
        assert revised != digest
        assert remaining == ["https://b.example.test/"]


def test_dashboard_recon_grant_reads_only_selected_page(local_setup, monkeypatch):
    from models import ReconItem, ScopeItem

    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).is_success
    eng, job_id = str(uuid.uuid4()), str(uuid.uuid4())
    binding = "a" * 64
    token = "vmct_" + secrets.token_urlsafe(32)
    with sessions() as db:
        contact = ApiKey(github_id=owner, scope="contact", installation_binding=binding,
                         key_hash=hashlib.sha256(token.encode()).hexdigest())
        db.add_all([Engagement(id=eng, name="Recon launch", owner_github_id=owner), contact])
        db.commit()
        contact_id = contact.id
        db.add_all([ScopeItem(program_id=eng, value="*.example.test", kind="domain", scope_type="in"),
                    ReconItem(program_id=eng, url="https://a.example.test/", status_code=200),
                    ScanJob(id=job_id, program_id=eng, owner_github_id=owner,
                            status="pending", tool_type="nuclei", target_source="recon", config={})])
        db.commit()
    monkeypatch.setenv("VARDRMAP_DASHBOARD_RUN_AUTHORITY", "1")
    host = {"Authorization": "Bearer " + token, "X-Contact-Identity": f"{contact_id}:{binding}"}
    assert client.post("/installation/dashboard-run/next", headers=host).json() == {"launch": None}
    selected = client.get(f"/engagements/{eng}/jobs").json()["jobs"][0]
    assert selected["dashboard_run_target"] == "1 selected target(s)"
    root = f"/engagements/{eng}/jobs/{job_id}"
    assert client.post(root + "/dashboard-run", headers=csrf_headers(client), json={
        "binding": binding, "snapshot_hash": selected["dashboard_run_digest"],
    }).is_success
    launch = client.post("/installation/dashboard-run/next", headers=host).json()["launch"]
    delegated = {"Authorization": "Bearer " + launch["key"]}
    preview = client.get(root + "/ordinary-launch/" + binding, headers=delegated,
                         params={"requested_at": launch["requested_at"]})
    assert preview.json()["dashboard_targets"] == ["https://a.example.test/"]
    assert client.get(f"/engagements/{eng}/scope", headers=delegated).is_success
    assert client.get(f"/runner/engagements/{eng}/recon", headers=delegated,
                      params={"limit": 100, "offset": 0}).is_success
    assert client.get(f"/runner/engagements/{eng}/recon", headers=delegated,
                      params={"limit": 500, "offset": 0}).status_code == 404
    assert client.get(f"/engagements/{eng}/recon", headers=delegated).status_code == 404
    assert client.get(f"/engagements/{eng}", headers=delegated).status_code == 404


def test_dashboard_multiple_scope_targets_bind_exact_selection(local_setup):
    from models import ScopeItem
    import dashboard_run_authority as authority

    _, sessions = local_setup
    owner = initialize(sessions)
    eng, job_id = str(uuid.uuid4()), str(uuid.uuid4())
    with sessions() as db:
        engagement = Engagement(id=eng, name="Several hosts", owner_github_id=owner)
        job = ScanJob(id=job_id, program_id=eng, owner_github_id=owner,
                      status="pending", tool_type="httpx", target_source="scope", config={})
        db.add_all([engagement, job,
                    ScopeItem(program_id=eng, value="a.example.test", kind="domain", scope_type="in"),
                    ScopeItem(program_id=eng, value="b.example.test", kind="domain", scope_type="in")])
        db.commit()
        digest, targets = authority.snapshot(db, job, engagement)
        assert set(targets) == {"a.example.test", "b.example.test"}
        db.add(ScopeItem(program_id=eng, value="b.example.test", kind="domain", scope_type="out"))
        db.commit()
        revised, remaining = authority.snapshot(db, job, engagement)
        assert revised != digest
        assert remaining == "a.example.test"
