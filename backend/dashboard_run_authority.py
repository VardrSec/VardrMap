"""Explicit, installation-bound dashboard launch authority (development candidate).

The existing request_run audit event is never an execution grant. This profile
remains disabled until the complete installed launch path is qualified.
"""
import hashlib
import json
import os
import re
from datetime import timedelta
from urllib.parse import urlparse

from fastapi import HTTPException

import enforcement
import execution_control as control
import policy
from models import ApiKey, AuthorizationTestCase, DashboardRunAuthority, Engagement, LocalSession, ReconItem, ScanJob
from target_budget import case_requests

PROFILE = "dashboard-tools/2"
START_SECONDS = 120
AUTO_START_SECONDS = 24 * 60 * 60  # bounded queue-time authorization; background work outlives a browser session
# Only tools with a selected-job handler and a deterministic target are eligible.
TOOLS = frozenset({"httpx", "nuclei", "nmap", "subfinder", "dnsx", "naabu", "katana", "gau", "ffuf", "dalfox", "vardrgate_api_test"})
HOST_TOOLS = frozenset({"dnsx", "naabu", "nmap"})
DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}")
TOKEN_PREFIX = "vmap_dashboard_"


def enabled():
    return os.getenv("VARDRMAP_DASHBOARD_RUN_AUTHORITY") == "1"


def auto_enabled():
    return enabled() and os.getenv("VARDRMAP_AUTO_DISPATCH") == "1"


def session_digest(request):
    import local_auth
    return local_auth.digest(request.cookies.get(local_auth.COOKIE_NAME, ""))


def unavailable():
    return HTTPException(404, "Dashboard execution authority unavailable", headers={"Cache-Control": "no-store"})


def active_contact(db, grant):
    return db.query(ApiKey).filter_by(
        id=grant.contact_id, github_id=grant.owner_id, scope="contact",
        installation_binding=grant.binding, revoked_at=None, contact_operation=None,
    )


def active_session(db, grant):
    import local_auth
    instant = control.now()
    return db.query(LocalSession).filter(
        LocalSession.token_hash == grant.session_hash,
        LocalSession.user_id == grant.owner_id,
        LocalSession.expires_at > instant,
        LocalSession.last_seen_at > instant - local_auth.IDLE_LIFETIME,
    )


def selected_targets(raw, job, candidate):
    """Mirror handler target normalization and refuse scope changes that broaden it."""
    if len(raw) > 500:
        raise HTTPException(409, "Dashboard selection exceeds the 500 target limit")
    targets = []
    for value in raw:
        if not isinstance(value, str) or not value or len(value) > 2048 or any(c.isspace() or ord(c) < 32 for c in value):
            raise HTTPException(409, "Recon target cannot be used for a dashboard run")
        if "://" in value:
            parsed_url = urlparse(value)
            if parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname or parsed_url.username or parsed_url.password:
                raise HTTPException(409, "Selected target is not a valid HTTP URL")
        if job.tool_type in HOST_TOOLS:
            stripped = value.strip()
            resolved = (urlparse(stripped).hostname or stripped) if "://" in stripped else stripped.split("/")[0].split(":")[0]
        elif job.tool_type == "ffuf":
            stripped = value.strip().rstrip("/")
            if not stripped or "*" in stripped:
                raise HTTPException(409, "Recon target cannot be used for ffuf")
            if "://" not in stripped:
                stripped = "https://" + stripped
            parsed = urlparse(stripped)
            try:
                port = parsed.port
            except ValueError:
                raise HTTPException(409, "Recon target has an invalid port") from None
            if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
                raise HTTPException(409, "Recon target cannot be used for ffuf")
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            resolved = f"{parsed.scheme}://{host}:{port}" if port else f"{parsed.scheme}://{host}"
        else:
            resolved = value.strip()
        if resolved and resolved not in targets:
            targets.append(resolved)
        if not policy.evaluate_scope(candidate, value).allowed or not policy.evaluate_scope(candidate, resolved).allowed:
            raise HTTPException(409, "Recon selection includes a target outside scope")
    if not targets:
        raise HTTPException(409, "No targets are available for this dashboard run")
    return targets


def recon_targets(db, job, candidate, *, before=None):
    """Resolve exactly the rows and order returned by the Runner recon endpoint."""
    config = job.config or {}
    limit = config.get("limit", 100)
    if type(limit) is not int or not 1 <= limit <= 500:
        raise HTTPException(409, "Dashboard recon selection exceeds the 500 target limit")
    rows = db.query(ReconItem).filter_by(program_id=job.program_id)
    if before is not None:
        # A running job may import new recon rows. They must not silently
        # enlarge (or reorder) the target selection that was handed to Runner.
        rows = rows.filter(ReconItem.created_at <= before)
    if config.get("status_code") is not None:
        rows = rows.filter(ReconItem.status_code == config["status_code"])
    rows = rows.order_by(ReconItem.status_code.is_(None), ReconItem.id).limit(limit).all()
    # Discovery may contain excluded hosts. Do not send them to an active
    # downstream stage, while retaining the remaining in-scope results.
    return selected_targets([value for row in rows if (value := row.url or row.host)
                             and policy.evaluate_scope(candidate, value).allowed], job, candidate)


def snapshot(db, job, engagement, *, queued=False, recon_before=None):
    """Bind the selected tool, its saved options, and its exact resolved target."""
    if (engagement.max_request_rate is not None or engagement.concurrency_limit is not None
            or engagement.target_limit is not None or engagement.duration_limit is not None
            or job.tool_type not in TOOLS or job.target_source not in {"scope", "recon"}
            or job.authorization_contract_required or job.managed_approval_id
            or (job.depends_on and not queued) or job.owner_github_id != engagement.owner_github_id):
        raise HTTPException(409, "Job is outside the dashboard execution profile")
    candidate = enforcement.build_input(engagement, job.tool_type, db)
    # The signed-in local owner authorizes this queued job. An optional legacy
    # authorization record is not a second prerequisite for Full dashboard work.
    # Stop-work, an inactive engagement and a configured testing window still
    # constrain execution.
    if candidate.stop_work or candidate.engagement_status != policy.ACTIVE_ENGAGEMENT_STATUS:
        raise HTTPException(403, "Engagement is not active for dashboard execution")
    if policy.evaluate_window(candidate) is not None:
        raise HTTPException(403, "Current testing window required")
    rules = candidate.scope_rules
    case_spec = None
    if job.tool_type in {"subfinder", "gau"}:
        included = [r for r in rules if not r.excluded]
        wildcards = [r for r in included if r.kind == "domain" and r.value.startswith("*.")]
        if (not wildcards or len(rules) > 500 or any(not DOMAIN.fullmatch(r.value[2:]) for r in wildcards)):
            raise HTTPException(409, "Tool requires wildcard domains in scope")
        seeds = list(dict.fromkeys(r.value[2:] for r in wildcards
                                   if policy.evaluate_scope(candidate, "probe." + r.value[2:]).allowed))
        if not seeds:
            raise HTTPException(409, "No wildcard domains remain in scope")
        target = seeds[0] if len(seeds) == 1 else seeds
    elif job.tool_type == "vardrgate_api_test":
        case = db.query(AuthorizationTestCase).filter_by(
            id=(job.config or {}).get("test_case_id"), program_id=engagement.id,
        ).first()
        if case is None:
            raise HTTPException(409, "Selected test case unavailable")
        case_spec = case.spec
        try:
            urls = [request["url"] for request in case_requests(case_spec)]
        except (KeyError, TypeError, AttributeError):
            raise HTTPException(409, "Selected test case has invalid targets") from None
        if (not urls or any(not isinstance(url, str) or not policy.evaluate_scope(candidate, url).allowed
                            for url in urls)):
            raise HTTPException(409, "Selected test case has targets outside scope")
        target = urls[0]
    else:
        if job.target_source == "recon":
            targets = recon_targets(db, job, candidate, before=recon_before)
        else:
            raw = [r.value for r in rules if not r.excluded and not r.value.startswith(("*.", "*"))
                   and policy.evaluate_scope(candidate, r.value).allowed]
            targets = selected_targets(raw, job, candidate)
        target = targets if job.target_source == "recon" or len(targets) != 1 else targets[0]
    auth = candidate.authorization
    payload = {
        "profile": PROFILE, "job": job.id, "engagement": engagement.id,
        "owner": job.owner_github_id, "tool": job.tool_type, "source": job.target_source, "config": job.config or {},
        "case_spec": case_spec, "target": target,
        "rules": sorted((r.value, r.kind, r.excluded) for r in candidate.scope_rules),
        "engagement_status": candidate.engagement_status,
        "engagement_type": candidate.engagement_type,
        "revision": engagement.managed_authority_revision,
        "max_request_rate": engagement.max_request_rate,
        "authorization": None if auth is None else [
            auth.status, str(auth.window_start), str(auth.window_end),
            sorted(auth.permitted_capabilities),
        ],
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest(), target


def validate_start(db, grant, *, lock=False):
    """Revalidate before redemption and again under the claim transaction."""
    if not enabled() or grant is None or grant.start_expires_at <= control.now():
        raise unavailable()
    contacts, sessions = active_contact(db, grant), active_session(db, grant)
    if lock:
        contacts, sessions = contacts.with_for_update(), sessions.with_for_update()
    if contacts.first() is None or (not grant.queued and sessions.first() is None):
        raise unavailable()
    rows = db.query(Engagement).filter_by(id=grant.engagement_id, owner_github_id=grant.owner_id)
    if lock:
        rows = rows.with_for_update()
    engagement = rows.populate_existing().first()
    job = db.query(ScanJob).filter_by(
        id=grant.job_id, program_id=grant.engagement_id, owner_github_id=grant.owner_id,
        status="pending", started_at=None,
    ).populate_existing().first()
    if engagement is None or job is None:
        raise unavailable()
    if job.queued_by is not None and job.queued_by != grant.owner_id:
        raise unavailable()
    if job.depends_on and (not grant.queued or db.query(ScanJob.id).filter_by(
            id=job.depends_on, program_id=job.program_id, status="done").scalar() is None):
        raise unavailable()
    try:
        digest, target = snapshot(db, job, engagement, queued=grant.queued, recon_before=grant.redeemed_at)
    except HTTPException:
        raise unavailable() from None
    if digest != grant.snapshot_hash:
        raise unavailable()
    return job, target


def route_allowed(method, route, params, grant):
    """Deny all non-enumerated routes, even if they accept legacy Runner keys."""
    job = params.get("job_id") == grant.job_id
    eng = params.get("program_id") == grant.engagement_id
    if route == "/engagements/{program_id}/jobs/{job_id}/ordinary-launch/{binding}":
        return method in {"GET", "POST"} and job and eng and params.get("binding") == grant.binding
    if route == "/engagements/{program_id}/scope":
        return method == "GET" and eng
    if route == "/runner/engagements/{program_id}/recon":
        return method == "GET" and eng
    if route == "/engagements/{program_id}/imports":
        return method == "POST" and eng
    if route == "/runner/heartbeat":
        return method == "POST"
    if route == "/jobs/{job_id}/execution":
        return method == "GET" and job
    return method == "POST" and job and route in {
        "/jobs/{job_id}/events", "/jobs/{job_id}/control", "/jobs/{job_id}/execution-finish",
    }


def resolve(token, request, db):
    if not enabled() or not re.fullmatch(r"vmap_dashboard_[a-zA-Z0-9_-]{43}", token):
        raise unavailable()
    grant = db.query(DashboardRunAuthority).filter_by(
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
    ).first()
    if (grant is None or grant.redeemed_at is None or grant.token_expires_at is None or grant.token_expires_at <= control.now()
            or active_contact(db, grant).first() is None
            or not route_allowed(request.method, getattr(request.scope.get("route"), "path", ""),
                                 request.path_params, grant)):
        raise unavailable()
    if getattr(request.scope.get("route"), "path", "") == "/runner/engagements/{program_id}/recon":
        job = db.get(ScanJob, grant.job_id)
        if job is None or job.target_source != "recon" or job.tool_type in {"subfinder", "gau", "vardrgate_api_test"}:
            raise unavailable()
        options = job.config or {}
        limit = options.get("limit", 100)
        expected = {"limit": str(limit), "offset": "0"}
        if options.get("status_code") is not None:
            expected["status_code"] = str(options["status_code"])
        if dict(request.query_params) != expected:
            raise unavailable()
    return {"github_id": grant.owner_id, "scope": "runner", "dashboard_job_id": grant.job_id}


def still_current(db, grant, job):
    """Do not renew or declare success after authorization or scope changed."""
    if (grant is None or (not grant.queued and active_session(db, grant).first() is None)
            or active_contact(db, grant).first() is None):
        return False
    try:
        return snapshot(db, job, job.engagement, queued=grant.queued,
                        recon_before=grant.redeemed_at)[0] == grant.snapshot_hash
    except HTTPException:
        return False
