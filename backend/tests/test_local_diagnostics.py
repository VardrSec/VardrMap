"""HTTP coverage for the fixed diagnostic's request and observation boundary."""

from datetime import timedelta
import hashlib
import secrets
from uuid import uuid4

from models import ApiKey, Engagement, JobExecution, ManagedContract, ScanJob
from routers import local_diagnostics
from tests.test_local_auth import csrf_headers, initialize, local_setup, login  # noqa: F401


def add_contact(db, owner, binding):
    token = "vmct_" + secrets.token_urlsafe(32)
    key_id = str(uuid4())
    db.add(ApiKey(id=key_id, github_id=owner, scope="contact",
                  key_hash=hashlib.sha256(token.encode()).hexdigest(), installation_binding=binding))
    return {"Authorization": f"Bearer {token}", "X-Contact-Identity": f"{key_id}:{binding}"}


def advertise(client, contact):
    response = client.post("/installation/contact", headers={
        **contact, "X-Contact-Desktop-Link": "job-context-v1",
        "X-Contact-Local-Diagnostic": "local-diagnostic-v1",
    })
    assert response.status_code == 200


def make_fixture(local_setup):
    client, sessions = local_setup
    owner = initialize(sessions)
    assert login(client).status_code == 200
    engagement = str(uuid4())
    binding, other_binding = "a" * 64, "b" * 64
    with sessions() as db:
        db.add(Engagement(id=engagement, owner_github_id=owner, name="Local diagnostic"))
        contact = add_contact(db, owner, binding)
        other_contact = add_contact(db, owner, other_binding)
        db.commit()
    path = f"/engagements/{engagement}/local-diagnostics"
    return client, sessions, owner, path, binding, other_binding, contact, other_contact, csrf_headers(client)


def test_request_is_inert_idempotent_and_pinned_to_one_installation(local_setup):
    client, sessions, owner, path, binding, other_binding, contact, other_contact, headers = make_fixture(local_setup)
    request_id = str(uuid4())
    body = {"request_id": request_id, "binding": binding}
    selected = f"{path}/{request_id}"
    assert client.get(path).json() == {"requests": [], "installations": [], "contacts": []}
    assert client.post(path, json=body, headers=headers).status_code == 404
    advertise(client, contact)
    advertise(client, other_contact)
    offered = client.get(path).json()
    assert [item["binding"] for item in offered["installations"]] == [binding, other_binding]
    assert offered["contacts"] == [binding, other_binding]
    assert client.post(path, json=body, headers=contact).status_code == 403
    assert client.post(path, json=body, headers=other_contact).status_code == 403
    reply = client.post(path, json=body, headers=headers)
    assert reply.status_code == 200, reply.text
    request = reply.json()
    assert (request["request_id"], request["owner"], request["binding"], request["state"]) == (
        request_id, owner, binding, "pending",
    )
    assert not request["stop_requested"] and request["result"] is None
    assert client.post(path, json=body, headers=headers).json() == request
    assert client.post(path, json={**body, "binding": other_binding}, headers=headers).status_code == 409
    assert client.get(selected, headers=contact).status_code == 403
    assert client.post(selected + "/stop", headers=contact).status_code == 403
    assert client.post(selected + "/stop", headers=other_contact).status_code == 403
    assert client.get(selected + "/host", headers=other_contact).status_code == 404
    assert client.get(selected + "/host", headers={"Authorization": contact["Authorization"]}).status_code == 404
    assert client.get(selected + "/host", headers=contact).json() == request
    assert client.post(selected + "/observation", headers=other_contact, json={"state": "starting"}).status_code == 404
    assert client.post(selected + "/observation", headers=headers, json={"state": "starting"}).status_code == 403
    assert client.get(selected).json() == request
    with sessions() as db:
        assert db.query(ScanJob).count() == db.query(JobExecution).count() == db.query(ManagedContract).count() == 0


def test_stop_fences_start_and_retains_the_exact_first_result(local_setup, monkeypatch):
    client, _, _, path, binding, _, contact, _, headers = make_fixture(local_setup)
    advertise(client, contact)
    request_id = str(uuid4())
    chosen = f"{path}/{request_id}"
    observe = chosen + "/observation"
    body = {"request_id": request_id, "binding": binding}
    assert client.post(path, headers=headers, json=body).status_code == 200
    assert client.post(observe, headers=contact, json={"state": "running"}).status_code == 409
    assert client.post(observe, headers=contact, json={"state": "starting"}).json()["state"] == "starting"
    assert client.post(observe, headers=contact, json={"state": "starting"}).status_code == 409
    assert client.post(observe, headers=contact, json={"state": "running"}).json()["state"] == "running"
    stopping = client.post(chosen + "/stop", headers=headers).json()
    assert stopping["state"] == "stopping" and stopping["stop_requested"]
    assert client.post(chosen + "/stop", headers=headers).json() == stopping
    assert client.get(chosen + "/host", headers=contact).json() == stopping
    later = local_diagnostics._now() + timedelta(seconds=20)
    monkeypatch.setattr(local_diagnostics, "_now", lambda: later)
    uncertain = client.get(chosen).json()
    assert uncertain["state"] == "uncertain" and uncertain["result"] is None
    bad = {"checks_completed": 0, "child_processes_started": 1, "child_processes_reaped": 0}
    assert client.post(observe, headers=contact, json={"state": "stopped", "result": bad}).status_code == 422
    result = {**bad, "child_processes_reaped": 1}
    assert client.post(observe, headers=contact, json={"state": "stopped", "result": result, "tool": "other"}).status_code == 422
    retained = client.post(observe, headers=contact, json={"state": "stopped", "result": result}).json()
    assert retained["state"] == "stopped" and retained["result"] == result
    assert client.post(observe, headers=contact, json={"state": "stopped", "result": result}).json() == retained
    assert client.post(observe, headers=contact, json={"state": "failed", "result": result}).status_code == 409
    assert client.post(observe, headers=contact, json={"state": "starting"}).status_code == 409
    assert client.post(path, headers=headers, json=body).json() == retained
    assert client.get(chosen).json() == retained
    assert client.get(chosen + "/host", headers=contact).json() == retained


def test_withdrawal_and_capability_expiry_prevent_the_first_start(local_setup, monkeypatch):
    client, _, _, path, binding, _, contact, _, headers = make_fixture(local_setup)
    advertise(client, contact)
    ids = [str(uuid4()), str(uuid4())]
    for request_id in ids:
        assert client.post(path, headers=headers, json={"request_id": request_id, "binding": binding}).status_code == 200
    stopped = f"{path}/{ids[0]}"
    assert client.post(stopped + "/stop", headers=headers).json()["stop_requested"]
    assert client.post(stopped + "/observation", headers=contact, json={"state": "starting"}).status_code == 409
    later = local_diagnostics._now() + timedelta(minutes=6)
    monkeypatch.setattr(local_diagnostics, "_now", lambda: later)
    active = f"{path}/{ids[1]}"
    listing = client.get(path).json()
    assert listing["installations"] == [] and listing["contacts"] == [binding]
    assert client.get(active + "/host", headers=contact).json()["state"] == "pending"
    assert client.post(active + "/observation", headers=contact, json={"state": "starting"}).status_code == 409
