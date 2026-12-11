"""Owned control against disposable database state; no scan auto-start."""

import hashlib
import uuid
from datetime import timedelta

import pytest

from tests.conftest import _SessionLocal
from execution_control import now
from models import ApiKey, EngagementMember, JobExecution, ManagedApproval, ManagedContract, ManagedEnrollment, ScanJob


@pytest.fixture
def runner_headers(client, auth_headers):
    token = "vmap_" + uuid.uuid4().hex
    with _SessionLocal() as db:
        db.add(
            ApiKey(
                id=str(uuid.uuid4()),
                github_id="gh_user1",
                label="disposable control fixture",
                scope="runner",
                key_hash=hashlib.sha256(token.encode()).hexdigest(),
            )
        )
        db.commit()
    yield {"Authorization": "Bearer " + token}
    with _SessionLocal() as db:
        db.query(ApiKey).filter_by(
            key_hash=hashlib.sha256(token.encode()).hexdigest()
        ).delete()
        db.commit()


def claimed(client, program_id, auth_headers, runner_headers):
    response = client.post(
        f"/engagements/{program_id}/jobs",
        headers=auth_headers,
        json={"tool_type": "httpx", "target_source": "scope"},
    )
    assert response.status_code == 200, response.text
    job = response.json()["id"]
    binding = {"runner_id": str(uuid.uuid4()), "origin": "http://localhost"}
    response = client.post(f"/jobs/{job}/claim", headers=runner_headers, json=binding)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    return job, {**binding, "token": response.json()["execution_control"]["token"]}


def test_owned_cancel_and_no_forged_completion(
    client, program_id, auth_headers, runner_headers
):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    assert (
        client.post(
            f"/jobs/{job}/control", headers=runner_headers, json=payload
        ).json()["action"]
        == "continue"
    )
    assert (
        client.patch(
            f"/jobs/{job}", headers=auth_headers, json={"status": "done"}
        ).status_code
        == 409
    )
    response = client.patch(
        f"/jobs/{job}",
        headers=auth_headers,
        json={"status": "failed", "error_message": "cancelled by operator"},
    )
    assert response.json()["status"] == "running"
    assert response.json()["execution_state"] == "cancel_requested"
    assert (
        client.post(
            f"/jobs/{job}/control", headers=runner_headers, json=payload
        ).json()["action"]
        == "cancel"
    )
    assert (
        client.post(
            f"/jobs/{job}/execution-finish",
            headers=runner_headers,
            json={**payload, "outcome": "completed"},
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/jobs/{job}/execution-finish",
            headers=runner_headers,
            json={**payload, "outcome": "cancelled"},
        ).json()["state"]
        == "cancelled"
    )
    with _SessionLocal() as db:
        assert db.get(ScanJob, job).status == "failed"
        assert db.get(ScanJob, job).upload_token_hash is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("token", "x" * 40),
        ("origin", "http://127.0.0.1"),
        ("runner_id", str(uuid.uuid4())),
    ],
)
def test_wrong_binding(client, program_id, auth_headers, runner_headers, field, value):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    assert (
        client.post(
            f"/jobs/{job}/control",
            headers=runner_headers,
            json={**payload, field: value},
        ).status_code
        == 404
    )


def test_other_principal_and_cross_job(
    client, program_id, auth_headers, other_headers, runner_headers
):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    for headers in [other_headers, auth_headers]:
        assert client.post(
            f"/jobs/{job}/control", headers=headers, json=payload
        ).status_code in {403, 404}
    other_job, _ = claimed(client, program_id, auth_headers, runner_headers)
    assert (
        client.post(
            f"/jobs/{other_job}/control", headers=runner_headers, json=payload
        ).status_code
        == 404
    )


def test_stop_sticky_after_release(client, program_id, auth_headers, runner_headers):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    # Queue before stop; claim after stop must be denied.
    pending = client.post(
        f"/engagements/{program_id}/jobs",
        headers=auth_headers,
        json={"tool_type": "httpx", "target_source": "scope"},
    ).json()["id"]
    assert (
        client.post(
            f"/engagements/{program_id}/stop-work",
            headers=auth_headers,
            json={"reason": "controlled stop"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/jobs/{pending}/claim",
            headers=runner_headers,
            json={"runner_id": str(uuid.uuid4()), "origin": "http://localhost"},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/engagements/{program_id}/stop-work", headers=auth_headers
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/jobs/{job}/control", headers=runner_headers, json=payload
        ).json()["action"]
        == "cancel"
    )


def test_expired_lease_never_resurrects(
    client, program_id, auth_headers, runner_headers
):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    with _SessionLocal() as db:
        db.get(JobExecution, job).expires_at = now() - timedelta(seconds=1)
        db.commit()
    assert (
        client.post(
            f"/jobs/{job}/control", headers=runner_headers, json=payload
        ).json()["action"]
        == "cancel"
    )
    assert (
        client.post(
            f"/jobs/{job}/execution-finish",
            headers=runner_headers,
            json={**payload, "outcome": "completed"},
        ).status_code
        == 409
    )
    assert (
        client.post(
            f"/jobs/{job}/execution-finish",
            headers=runner_headers,
            json={**payload, "outcome": "uncertain"},
        ).json()["state"]
        == "uncertain"
    )
    with _SessionLocal() as db:
        assert db.get(ScanJob, job).status == "running"
    assert client.post(f"/jobs/{job}/claim", headers=runner_headers).status_code == 409


def test_stale_cancel_is_uncertain_until_the_owner_confirms(client, program_id, auth_headers, runner_headers):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    path = f"/jobs/{job}"
    assert client.patch(path, json={"status": "failed"}, headers=auth_headers).json()["execution_state"] == "cancel_requested"
    with _SessionLocal() as db:
        db.get(JobExecution, job).expires_at = now() - timedelta(seconds=1)
        db.commit()
    receipt = client.get(path + "/execution", headers=auth_headers).json()
    assert receipt["state"] == "uncertain" and not receipt["termination_confirmed"]
    assert client.patch(path, json={"status": "failed"}, headers=auth_headers).json()["execution_state"] == "uncertain"
    assert client.post(path + "/control", json=payload, headers=runner_headers).json()["action"] == "cancel"
    with _SessionLocal() as db:
        assert db.get(JobExecution, job).state == "cancel_requested"
    assert client.post(path + "/execution-finish", json={**payload, "outcome": "cancelled"},
                       headers=runner_headers).json()["state"] == "cancelled"
    assert client.get(path + "/execution", headers=auth_headers).json()["termination_confirmed"]


def test_unreserved_attempt_survives_delete_until_terminal(client, program_id, auth_headers, runner_headers):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    path = f"/jobs/{job}"
    for state in ("active", "cancel_requested", "uncertain"):
        if state == "cancel_requested":
            client.patch(path, json={"status": "failed"}, headers=auth_headers).raise_for_status()
        elif state == "uncertain":
            client.post(path + "/execution-finish", json={**payload, "outcome": state}, headers=runner_headers).raise_for_status()
        assert client.delete(path, headers=auth_headers).status_code == 409
        with _SessionLocal() as db:
            receipt = db.get(JobExecution, job)
            assert receipt.state == state and not receipt.capacity_reserved
            assert db.get(ScanJob, job).status == "running"
    client.post(path + "/execution-finish", json={**payload, "outcome": "cancelled"}, headers=runner_headers).raise_for_status()
    assert client.delete(path, headers=auth_headers).status_code == 200


def test_duplicate_completion_and_revoked_key(
    client, program_id, auth_headers, runner_headers
):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    for _ in range(2):
        assert (
            client.post(
                f"/jobs/{job}/execution-finish",
                headers=runner_headers,
                json={**payload, "outcome": "completed"},
            ).status_code
            == 200
        )
    with _SessionLocal() as db:
        key_hash = hashlib.sha256(
            runner_headers["Authorization"][7:].encode()
        ).hexdigest()
        db.query(ApiKey).filter_by(key_hash=key_hash).delete()
        db.commit()
    assert (
        client.post(
            f"/jobs/{job}/control", headers=runner_headers, json=payload
        ).status_code
        == 401
    )


def test_control_capability_not_reflected_in_validation_error(
    client, program_id, auth_headers, runner_headers
):
    job, payload = claimed(client, program_id, auth_headers, runner_headers)
    for suffix in ["control", "execution-finish"]:
        response = client.post(
            f"/jobs/{job}/{suffix}",
            headers=runner_headers,
            json={**payload, "unexpected": payload["token"]},
        )
        assert response.status_code == 422
        assert payload["token"] not in response.text
        assert response.headers["cache-control"] == "no-store"


def test_read_retained_managed_attempt(client, program_id, auth_headers, other_headers, runner_headers):
    job_id, _ = claimed(client, program_id, auth_headers, runner_headers)
    url = f"/jobs/{job_id}/execution"
    ordinary = client.get(url, headers=auth_headers).json()
    assert "managed_attempt_id" not in ordinary
    with _SessionLocal() as db:
        job = db.get(ScanJob, job_id)
        execution = db.get(JobExecution, job_id)
        attempt = str(uuid.uuid4())
        enrollment = ManagedEnrollment(
            id=str(uuid.uuid4()), api_key_id="retired", owner=execution.owner, runner_id=execution.runner_id,
            origin=execution.origin, principal_hash=execution.principal_hash, revision=1, revoked=True,
        )
        approval = ManagedApproval(
            id=str(uuid.uuid4()), issuer="fixture", approval_id=str(uuid.uuid4()), job_id=job_id,
            engagement_id=program_id, enrollment_id=enrollment.id, authorization_id="retired",
            revision=1, owner=execution.owner, envelope={}, plan={}, context={}, authority_snapshot={},
            issued=1, revoked=True,
        )
        contract = ManagedContract(id=str(uuid.uuid4()), approval_record_id=approval.id, job_id=job_id,
                                   ordinal=1, attempt_id=attempt, fence=1, consumed=True, envelope={})
        db.add_all([enrollment, approval, contract])
        job.authorization_contract_required = True
        job.managed_approval_id = approval.id
        db.commit()
        response = client.get(url, headers=auth_headers)
        assert response.headers["cache-control"] == "no-store"
        assert response.json() == {**ordinary, "managed_attempt_id": attempt}
        from managed_wire import digest
        binding = hashlib.sha256(uuid.uuid4().bytes).hexdigest()
        contact = ApiKey(github_id=execution.owner, scope="contact", key_hash=hashlib.sha256(uuid.uuid4().bytes).hexdigest(),
                         installation_binding=binding)
        db.add(contact)
        db.commit()
        recovery = client.get(url, headers=auth_headers).json()["journal_recovery"]
        assert recovery == {"engagement_id": program_id, "installations": [binding],
                            "association_sha256": digest({"origin": execution.origin, "runner_id": execution.runner_id,
                                                         "principal_sha256": execution.principal_hash})}
        assert client.get(url, headers=other_headers).status_code == 404
        assert client.get(url, headers=runner_headers).json() == ordinary
        db.add(EngagementMember(program_id=program_id, owner_github_id=execution.owner,
                                member_github_id="gh_user2"))
        db.commit()
        assert client.get(url, headers=other_headers).json() == ordinary

        for row, field in ((approval, "engagement_id"), (enrollment, "principal_hash"),
                           (enrollment, "runner_id"), (approval, "owner"), (contract, "attempt_id")):
            original = getattr(row, field)
            setattr(row, field, "mismatch")
            db.commit()
            assert client.get(url, headers=auth_headers).json() == ordinary
            setattr(row, field, original)
            db.commit()
        contact.revoked_at = now()
        db.commit()
        assert "journal_recovery" not in client.get(url, headers=auth_headers).json()
        db.refresh(contract)
        assert contract.consumed and approval.issued == 1 and execution.state == ordinary["state"]


def test_managed_failed_stop_requires_exact_retained_proof(
    client, program_id, auth_headers, other_headers, runner_headers,
):
    from managed_stops import stop_hash
    from managed_wire import digest
    from models import ManagedStop

    job_id, _ = claimed(client, program_id, auth_headers, runner_headers)
    url = f"/jobs/{job_id}/execution"
    with _SessionLocal() as db:
        job = db.get(ScanJob, job_id)
        execution = db.get(JobExecution, job_id)
        job.tool_type = "vardrgate_api_test"
        job.status = "failed"
        job.completed_at = now()
        execution.state = "failed"
        execution.capacity_reserved = False
        enrollment = ManagedEnrollment(
            id=str(uuid.uuid4()), api_key_id="retired", owner=execution.owner, runner_id=execution.runner_id,
            origin=execution.origin, principal_hash=execution.principal_hash, revision=1, revoked=True,
        )
        approval = ManagedApproval(
            id=str(uuid.uuid4()), issuer="fixture", approval_id=str(uuid.uuid4()), job_id=job_id,
            engagement_id=program_id, enrollment_id=enrollment.id, authorization_id="retired",
            revision=1, owner=execution.owner, envelope={}, plan={}, context={}, authority_snapshot={},
            issued=1, revoked=True,
        )
        contract = ManagedContract(
            id=str(uuid.uuid4()), approval_record_id=approval.id, job_id=job_id,
            ordinal=1, attempt_id=str(uuid.uuid4()), fence=1, consumed=True, envelope={},
        )
        job.authorization_contract_required = True
        job.managed_approval_id = approval.id
        db.add_all([enrollment, approval, contract])
        db.commit()

        unconfirmed = client.get(url, headers=auth_headers).json()
        assert unconfirmed["state"] == "failed" and unconfirmed["termination_confirmed"] is False
        assert "managed_stop" not in unconfirmed

        binding = {
            "job_id": job_id, "runner_id": execution.runner_id, "origin": execution.origin,
            "contract_id": contract.id, "attempt_id": contract.attempt_id, "fence": contract.fence,
            "contract_sha256": digest(contract.envelope),
        }
        stop = ManagedStop(
            contract_id=binding["contract_id"], job_id=job_id, attempt_id=binding["attempt_id"],
            fence=binding["fence"], contract_sha256=binding["contract_sha256"],
            outcome="failed", cause="tool_timeout", finished_at=job.completed_at,
            receipt_sha256=stop_hash(binding, "failed", "tool_timeout"),
        )
        db.add(stop)
        db.commit()

        result = client.get(url, headers=auth_headers)
        assert result.headers["cache-control"] == "no-store"
        assert result.json() == {
            **unconfirmed,
            "managed_stop": {"job_id": job_id, "engagement_id": program_id, "attempt_id": contract.attempt_id,
                             "outcome": "failed", "termination_confirmed": True},
        }
        assert "managed_stop" not in client.get(url, headers=runner_headers).json()
        assert client.get(url, headers=other_headers).status_code == 404
        db.add(EngagementMember(program_id=program_id, owner_github_id=execution.owner,
                                member_github_id="gh_user2"))
        db.commit()
        assert "managed_stop" not in client.get(url, headers=other_headers).json()

        for record, field, value in (
            (stop, "contract_id", "foreign"), (stop, "job_id", "foreign"),
            (stop, "attempt_id", "foreign"), (stop, "fence", 2),
            (stop, "contract_sha256", "f" * 64), (stop, "receipt_sha256", "f" * 64),
            (stop, "finished_at", job.completed_at - timedelta(seconds=1)),
            (stop, "cause", "local_emergency_stop"), (stop, "outcome", "cancelled"),
            (contract, "consumed", False), (contract, "envelope", {"tampered": True}),
            (approval, "engagement_id", "foreign"), (enrollment, "principal_hash", "f" * 64),
            (execution, "capacity_reserved", True), (execution, "state", "uncertain"),
        ):
            original = getattr(record, field)
            setattr(record, field, value)
            db.commit()
            assert "managed_stop" not in client.get(url, headers=auth_headers).json(), field
            setattr(record, field, original)
            db.commit()
        db.refresh(execution)
        assert execution.state == "failed" and execution.capacity_reserved is False
