"""Job -> results provenance: imports stamp job_id, list endpoints filter by it."""
import io
import pytest

from models import ScanJob
from tests.conftest import _SessionLocal


def _job(client, headers, program_id, tool_type="nuclei"):
    """A real queued job. Imports validate job_id against the engagement's own jobs."""
    res = client.post(
        f"/programs/{program_id}/jobs",
        json={"tool_type": tool_type, "target_source": "scope"},
        headers=headers,
    )
    assert res.status_code == 200, res.text
    return res.json()["id"]


def _claim(client, headers, job_id):
    res = client.post(f"/jobs/{job_id}/claim", headers=headers)
    assert res.status_code == 200, res.text
    assert res.headers["cache-control"] == "no-store"
    return res.json()["upload_token"]


def _import_nuclei(client, headers, program_id, job_id=None, count=2, upload_token=None):
    lines = "\n".join(
        f'{{"template-id":"t-{i}","info":{{"name":"Finding {i}","severity":"high"}},"matched-at":"http://ex{i}.com/x"}}'
        for i in range(count)
    )
    data = {"tool_type": "nuclei"}
    if job_id:
        data["job_id"] = job_id
    res = client.post(
        f"/programs/{program_id}/imports",
        files={"file": ("nuclei.jsonl", io.BytesIO(lines.encode()), "application/json")},
        data=data,
        headers={**headers, **({"X-Job-Upload-Token": upload_token} if upload_token else {})},
    )
    assert res.status_code == 200, res.text


def test_scan_items_carry_job_id(client, auth_headers, program_id):
    job = _job(client, auth_headers, program_id)
    token = _claim(client, auth_headers, job)
    _import_nuclei(client, auth_headers, program_id, job_id=job, count=2, upload_token=token)
    scans = client.get(f"/programs/{program_id}/scans", headers=auth_headers).json()["scans"]
    assert scans and all(s["job_id"] == job for s in scans)


def test_scans_filter_by_job_id(client, auth_headers, program_id):
    job_a = _job(client, auth_headers, program_id)
    job_b = _job(client, auth_headers, program_id)
    token_a = _claim(client, auth_headers, job_a)
    token_b = _claim(client, auth_headers, job_b)
    _import_nuclei(client, auth_headers, program_id, job_id=job_a, count=2, upload_token=token_a)
    _import_nuclei(client, auth_headers, program_id, job_id=job_b, count=3, upload_token=token_b)
    only_a = client.get(f"/programs/{program_id}/scans?job_id={job_a}", headers=auth_headers).json()
    assert only_a["total"] == 2
    assert all(s["job_id"] == job_a for s in only_a["scans"])


def test_import_without_job_id_leaves_null(client, auth_headers, program_id):
    _import_nuclei(client, auth_headers, program_id, job_id=None, count=1)
    scans = client.get(f"/programs/{program_id}/scans", headers=auth_headers).json()["scans"]
    assert scans[-1]["job_id"] is None


def test_recon_filter_by_job_id(client, auth_headers, program_id):
    job = _job(client, auth_headers, program_id, tool_type="httpx")
    token = _claim(client, auth_headers, job)
    lines = '{"url":"https://a.example.com","host":"a.example.com","status-code":200}'
    res = client.post(
        f"/programs/{program_id}/imports",
        files={"file": ("httpx.jsonl", io.BytesIO(lines.encode()), "application/json")},
        data={"tool_type": "httpx", "job_id": job},
        headers={**auth_headers, "X-Job-Upload-Token": token},
    )
    assert res.status_code == 200, res.text
    res = client.get(f"/programs/{program_id}/recon?job_id={job}", headers=auth_headers).json()
    assert res["total"] == 1
    assert res["recon"][0]["job_id"] == job


def _nuclei_status(client, headers, program_id, job_id, token=None):
    return client.post(
        f"/programs/{program_id}/imports",
        files={"file": ("n.jsonl", io.BytesIO(b'{"template-id":"t","info":{"name":"n","severity":"low"},"matched-at":"http://x.test/"}'), "application/json")},
        data={"tool_type": "nuclei", "job_id": job_id},
        headers={**headers, **({"X-Job-Upload-Token": token} if token else {})},
    ).status_code


def test_import_with_an_unknown_job_id_is_rejected_and_stores_nothing(client, auth_headers, program_id):
    """job_id is a real foreign key now; an invented one must not be silently recorded."""
    assert _nuclei_status(client, auth_headers, program_id, "no-such-job") == 404
    assert client.get(f"/programs/{program_id}/scans", headers=auth_headers).json()["total"] == 0


def test_import_cannot_link_another_engagements_job(client, auth_headers, program_id):
    other = client.post("/programs", json={"name": "Second Engagement"}, headers=auth_headers).json()["id"]
    try:
        foreign_job = _job(client, auth_headers, other)
        foreign_token = _claim(client, auth_headers, foreign_job)
        assert _nuclei_status(client, auth_headers, program_id, foreign_job, foreign_token) == 404
        assert client.get(f"/programs/{program_id}/scans", headers=auth_headers).json()["total"] == 0
    finally:
        client.delete(f"/programs/{other}", headers=auth_headers)


def test_import_requires_the_active_job_claim(client, auth_headers, program_id):
    job = _job(client, auth_headers, program_id)
    assert _nuclei_status(client, auth_headers, program_id, job) == 409
    token = _claim(client, auth_headers, job)
    assert _nuclei_status(client, auth_headers, program_id, job) == 403
    assert _nuclei_status(client, auth_headers, program_id, job, "wrong-token") == 403
    assert _nuclei_status(client, auth_headers, program_id, job, token) == 200
    assert client.patch(f"/jobs/{job}", json={"status": "done"}, headers=auth_headers).status_code == 200
    assert _nuclei_status(client, auth_headers, program_id, job, token) == 409


def test_import_cannot_borrow_another_claim_or_tool(client, auth_headers, program_id):
    job_a = _job(client, auth_headers, program_id)
    job_b = _job(client, auth_headers, program_id)
    httpx_job = _job(client, auth_headers, program_id, tool_type="httpx")
    token_a = _claim(client, auth_headers, job_a)
    _claim(client, auth_headers, job_b)
    token_httpx = _claim(client, auth_headers, httpx_job)
    assert _nuclei_status(client, auth_headers, program_id, job_b, token_a) == 403
    assert _nuclei_status(client, auth_headers, program_id, httpx_job, token_httpx) == 409


def test_service_upload_requires_claim_and_matching_job(client, auth_headers, program_id):
    job = _job(client, auth_headers, program_id, tool_type="nmap")
    body = {"job_id": job, "services": [{"host": "svc.example.com", "port": 443}]}
    path = f"/programs/{program_id}/services"
    assert client.post(path, json=body, headers=auth_headers).status_code == 409
    token = _claim(client, auth_headers, job)
    assert client.post(path, json=body, headers=auth_headers).status_code == 403
    good = client.post(path, json=body, headers={**auth_headers, "X-Job-Upload-Token": token})
    assert good.status_code == 201, good.text
    assert client.get(f"{path}?job_id={job}", headers=auth_headers).json()["total"] == 1
    wrong_tool = _job(client, auth_headers, program_id)
    wrong_token = _claim(client, auth_headers, wrong_tool)
    assert client.post(
        path, json={**body, "job_id": wrong_tool},
        headers={**auth_headers, "X-Job-Upload-Token": wrong_token},
    ).status_code == 409


@pytest.mark.parametrize("queued_tool", ["subfinder", "dnsx"])
def test_recon_discovery_jobs_upload_as_httpx(client, auth_headers, program_id, queued_tool):
    job = _job(client, auth_headers, program_id, tool_type=queued_tool)
    token = _claim(client, auth_headers, job)
    result = client.post(
        f"/programs/{program_id}/imports",
        files={"file": ("hosts.jsonl", io.BytesIO(b'{"url":"https://host.example.com"}'), "application/json")},
        data={"tool_type": "httpx", "job_id": job},
        headers={**auth_headers, "X-Job-Upload-Token": token},
    )
    assert result.status_code == 200, result.text


def test_managed_job_cannot_use_legacy_import(client, auth_headers, program_id):
    job = _job(client, auth_headers, program_id)
    token = _claim(client, auth_headers, job)
    with _SessionLocal() as db:
        db.get(ScanJob, job).authorization_contract_required = True
        db.commit()
    assert _nuclei_status(client, auth_headers, program_id, job, token) == 409


def test_running_job_cannot_be_released_and_reclaimed_without_its_token(client, auth_headers, program_id):
    job = _job(client, auth_headers, program_id)
    token = _claim(client, auth_headers, job)
    attacker_key = client.post(
        "/auth/apikeys", json={"label": "other-runner", "scope": "runner"}, headers=auth_headers
    ).json()
    attacker = {"Authorization": f"Bearer {attacker_key['token']}"}
    try:
        assert client.patch(f"/jobs/{job}", json={"status": "pending"}, headers=attacker).status_code == 403
        assert client.post(f"/jobs/{job}/claim", headers=attacker).status_code == 409
        assert _nuclei_status(client, attacker, program_id, job) == 403
    finally:
        client.delete(f"/auth/apikeys/{attacker_key['id']}", headers=auth_headers)
    assert client.patch(f"/jobs/{job}", json={"status": "pending"}, headers=auth_headers).status_code == 403
    released = client.patch(
        f"/jobs/{job}", json={"status": "pending"},
        headers={**auth_headers, "X-Job-Upload-Token": token},
    )
    assert released.status_code == 200, released.text
    new_token = _claim(client, auth_headers, job)
    assert new_token != token
    assert _nuclei_status(client, auth_headers, program_id, job, token) == 403
    assert _nuclei_status(client, auth_headers, program_id, job, new_token) == 200
