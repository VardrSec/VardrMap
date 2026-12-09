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
        assert client.get(root).json()["jobs"][0]["run_requested_at"] == reply.json()["requested_at"]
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
