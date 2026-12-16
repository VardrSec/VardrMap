import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, BigInteger, Boolean, CheckConstraint, Column, DateTime, ForeignKey, ForeignKeyConstraint, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship

from db import Base


# SQLAlchemy's `default=` needs a callable, not a value — passing uuid4 directly
# would reuse the same UUID for every row. Wrapping it in a function fixes that.
def new_uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    github_id = Column(String, primary_key=True)
    username = Column(String(100), default="")
    email = Column(String(200), default="")
    # Outbound notification settings — webhook_url is a Discord/Slack-style
    # incoming webhook; empty string = notifications disabled
    webhook_url = Column(String(500), default="")
    notify_min_severity = Column(String(20), default="high")  # info|low|medium|high|critical
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    engagements = relationship("Engagement", back_populates="owner", cascade="all, delete-orphan")
    api_keys = relationship("ApiKey", back_populates="user", cascade="all, delete-orphan")
    clients = relationship("Client", back_populates="owner", cascade="all, delete-orphan")


class LocalCredential(Base):
    __tablename__ = "local_credentials"

    user_id = Column(String, ForeignKey("users.github_id", ondelete="CASCADE"), primary_key=True)
    username = Column(String(64), nullable=False, unique=True)
    password_hash = Column(Text, nullable=False)
    failed_attempts = Column(Integer, nullable=False, default=0)
    last_failure_at = Column(DateTime, nullable=True)
    locked_until = Column(DateTime, nullable=True)


class LocalSession(Base):
    __tablename__ = "local_sessions"

    token_hash = Column(String(64), primary_key=True)
    user_id = Column(String, ForeignKey("local_credentials.user_id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(DateTime, nullable=False)
    last_seen_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)


class LocalBootstrap(Base):
    __tablename__ = "local_bootstrap"
    __table_args__ = (CheckConstraint("id = 1", name="ck_local_bootstrap_singleton"),)

    id = Column(Integer, primary_key=True)


class Organization(Base):
    """The tenant. Everything an operator owns hangs off one of these.

    Before this existed the tenancy anchor was a GitHub user id, denormalized
    onto Client, ScanJob, ScheduledScan (since removed), Authorization and Service. That made a
    teammate unable to operate an engagement's jobs, and made a consulting firm
    unable to share a client record or a runner fleet between two people.

    Every user gets a personal organization on first sight, so single-operator
    use is unchanged — the org is invisible until someone is invited into it.
    """

    __tablename__ = "organizations"

    id = Column(String, primary_key=True, default=new_uuid)
    name = Column(String(120), nullable=False)
    # The user whose personal org this is, empty for orgs created explicitly.
    # Kept so the backfill is reversible and a personal org is identifiable.
    personal_for_github_id = Column(String, default="", index=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    members = relationship("OrganizationMember", back_populates="organization", cascade="all, delete-orphan")


class OrganizationMember(Base):
    """Membership and role. Roles are ordered: owner > admin > member > viewer."""

    __tablename__ = "organization_members"

    id = Column(String, primary_key=True, default=new_uuid)
    org_id = Column(String, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    github_id = Column(String, nullable=False, index=True)
    role = Column(String(20), nullable=False, default="member")  # owner|admin|member|viewer
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    organization = relationship("Organization", back_populates="members")

    __table_args__ = (
        # One membership row per person per org — two rows with different roles
        # would make the effective role depend on query order.
        UniqueConstraint("org_id", "github_id", name="uq_org_member"),
    )


class Asset(Base):
    """A node in the engagement's attack surface.

    Replaces five unrelated free-text host columns that had no join key between
    them. `canonical_key` is that key: a pure function of the observed string,
    unique per engagement, so two spellings of the same host converge and two
    different hosts never do.
    """

    __tablename__ = "assets"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    canonical_key = Column(String(600), nullable=False)
    asset_type = Column(String(40), nullable=False, default="domain")
    label = Column(String(500), default="")
    hostname = Column(String(400), default="", index=True)
    ip = Column(String(60), default="", index=True)
    port = Column(Integer, nullable=True)
    scheme = Column(String(20), default="")

    # Context an operator sets; nothing infers these.
    environment = Column(String(40), default="")      # production|staging|dev|unknown
    criticality = Column(String(20), default="")      # low|medium|high|critical
    exposure = Column(String(20), default="")         # internal|external|unknown
    owner_note = Column(String(200), default="")
    tags = Column(String(500), default="")

    # Provenance.
    source = Column(String(60), default="")           # httpx|nuclei|nmap|manual|backfill
    confidence = Column(String(20), default="confirmed")  # confirmed|inferred|suspected
    first_seen_at = Column(DateTime, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="assets")

    __table_args__ = (
        # The join key is only meaningful if it is unique within an engagement.
        UniqueConstraint("program_id", "canonical_key", name="uq_asset_canonical"),
    )


class AssetRelationship(Base):
    """A directed edge. Relational edge table rather than a graph database —
    the traversals here are shallow and the data already lives in Postgres."""

    __tablename__ = "asset_relationships"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    src_asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    dst_asset_id = Column(String, ForeignKey("assets.id", ondelete="CASCADE"), nullable=False, index=True)
    relationship = Column(String(40), nullable=False)
    source = Column(String(60), default="")
    confidence = Column(String(20), default="confirmed")
    first_seen_at = Column(DateTime, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    __table_args__ = (
        UniqueConstraint(
            "src_asset_id", "dst_asset_id", "relationship", name="uq_asset_edge"
        ),
    )


class Client(Base):
    """An organisation that engagements are performed for.

    Bug bounty work has no client — the engagement *is* the counterparty — so this
    is optional on a Engagement. Consulting and internal work need one: several
    engagements over time belong to the same organisation, and the deliverable
    goes to a named contact.
    """

    __tablename__ = "clients"

    id = Column(String, primary_key=True, default=new_uuid)
    owner_github_id = Column(String, ForeignKey("users.github_id"), nullable=False, index=True)
    # Tenancy. Nullable during the transition: rows predate organizations and
    # are backfilled by migration 0017 to the owner's personal org.
    org_id = Column(String, ForeignKey("organizations.id"), nullable=True, index=True)
    name = Column(String(200), nullable=False)
    contact_name = Column(String(200), default="")
    contact_email = Column(String(200), default="")
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    owner = relationship("User", back_populates="clients")
    engagements = relationship("Engagement", back_populates="client")


class Engagement(Base):
    __tablename__ = "programs"

    concurrency_limit = Column(Integer, nullable=True)
    target_limit = Column(Integer, nullable=True)
    targets_spent = Column(Integer, nullable=False, default=0)
    duration_limit = Column(Integer, nullable=True)
    duration_allocated = Column(Integer, nullable=False, default=0)

    id = Column(String, primary_key=True, default=new_uuid)
    owner_github_id = Column(String, ForeignKey("users.github_id"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    platform = Column(String(80), default="")
    program_url = Column(String(500), default="")
    scope_summary = Column(Text, default="")
    severity_guidance = Column(Text, default="")
    safe_harbor_notes = Column(Text, default="")
    # Engagement context. Every field below is optional and defaults to the
    # bug bounty behaviour this table was built for, so existing rows and
    # existing API callers are unaffected — pentest work is opt-in.
    client_id = Column(String, ForeignKey("clients.id"), nullable=True, index=True)
    org_id = Column(String, ForeignKey("organizations.id"), nullable=True, index=True)
    engagement_type = Column(String(20), default="bug_bounty")  # bug_bounty|pentest|red_team|internal
    engagement_status = Column(String(20), default="active")    # planned|active|reporting|closed
    starts_at = Column(DateTime, nullable=True)
    ends_at = Column(DateTime, nullable=True)
    # Emergency brake. When set, policy.evaluate denies every execution for this
    # engagement regardless of scope, window, or authorization — the one control
    # that must work when everything else is misconfigured.
    stop_work_at = Column(DateTime, nullable=True)
    stop_work_reason = Column(String(500), default="")
    # Most requests per second a scan job for this engagement may send. NULL means
    # no ceiling. When set, the job API caps a job's rate for the tools that send
    # live traffic (httpx/nuclei/katana/ffuf) so a program's rate limit is honored.
    max_request_rate = Column(Integer, nullable=True)
    managed_authority_revision = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    owner = relationship("User", back_populates="engagements")
    client = relationship("Client", back_populates="engagements")
    authorizations = relationship("Authorization", back_populates="engagement", cascade="all, delete-orphan")
    scope_items = relationship("ScopeItem", back_populates="engagement", cascade="all, delete-orphan")
    assets = relationship("Asset", back_populates="engagement", cascade="all, delete-orphan")
    manual_tests = relationship("ManualTest", back_populates="engagement", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="engagement", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="engagement", cascade="all, delete-orphan")
    recon_items = relationship("ReconItem", back_populates="engagement", cascade="all, delete-orphan")
    scan_items = relationship("ScanItem", back_populates="engagement", cascade="all, delete-orphan")
    import_records = relationship("ImportRecord", back_populates="engagement", cascade="all, delete-orphan")
    scan_jobs   = relationship("ScanJob",    back_populates="engagement", cascade="all, delete-orphan")
    services    = relationship("Service",    back_populates="engagement", cascade="all, delete-orphan")
    members = relationship("EngagementMember", back_populates="engagement", cascade="all, delete-orphan")
    scan_profiles = relationship("ScanProfile", back_populates="engagement", cascade="all, delete-orphan")
    test_cases = relationship("AuthorizationTestCase", back_populates="engagement", cascade="all, delete-orphan")
    api_endpoints = relationship("ApiEndpoint", back_populates="engagement", cascade="all, delete-orphan")
    deliverables = relationship("EngagementDeliverable", cascade="all, delete-orphan")


class Authorization(Base):
    """The record of permission to test, and the window it covers.

    This is the artifact that distinguishes professional testing from bug
    bounty hunting: a named person authorised named activity against named
    scope, between two dates. For bounty work the equivalent is the engagement's
    safe harbour policy, which is why `reference` and `permits` are free text
    rather than a contract-shaped schema.

    It is deliberately append-mostly. Superseding an authorisation creates a
    new row and marks the old one `expired`, so the history of what was
    permitted when survives — which is the whole point of holding it.
    """

    __tablename__ = "authorizations"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False, index=True)
    # Denormalised owner for the same fast BOLA filter every other table uses.
    owner_github_id = Column(String, nullable=False, index=True)
    # What the testing is permitted to do, in the authoriser's words.
    permits = Column(Text, default="")
    # Who granted it and how it can be evidenced later.
    authorized_by = Column(String(200), default="")
    authorized_at = Column(DateTime, nullable=True)
    reference = Column(String(500), default="")  # SOW number, ticket, or policy URL
    # The window testing is permitted in. Null end means open-ended, which is
    # normal for a bounty programme and unusual for an engagement.
    window_start = Column(DateTime, nullable=True)
    window_end = Column(DateTime, nullable=True)
    status = Column(String(20), default="active")  # active|expired|revoked
    notes = Column(Text, default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="authorizations")


class ScopeItem(Base):
    __tablename__ = "scope_items"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False)
    scope_type = Column(String(3), nullable=False)  # "in" or "out"
    value = Column(String(500), nullable=False)
    kind = Column(String(20), default="domain")
    notes = Column(Text, default="")
    # Advisory per-asset severity cap a program publishes (HackerOne max_severity).
    # "" when none; one of info/low/medium/high/critical otherwise.
    max_severity = Column(String(20), default="")
    created_at = Column(DateTime, nullable=True, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="scope_items")


class ManualTest(Base):
    __tablename__ = "manual_tests"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False)
    title = Column(String(200), nullable=False)
    hypothesis = Column(Text, default="")
    payload = Column(Text, default="")
    evidence = Column(Text, default="")
    status = Column(String(20), default="new")
    created_at = Column(DateTime, nullable=True, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="manual_tests")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False)
    title = Column(String(200), nullable=False)
    severity = Column(String(20), default="info")
    asset = Column(String(500), default="")
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    status = Column(String(20), default="new")
    summary = Column(Text, default="")
    steps = Column(Text, default="")
    impact = Column(Text, default="")
    remediation = Column(Text, default="")
    created_at = Column(DateTime, nullable=True, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="findings")
    activities = relationship("FindingActivity", cascade="all, delete-orphan")


class Report(Base):
    __tablename__ = "reports"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False)
    finding_id = Column(String, default="")  # soft reference, no FK constraint
    title = Column(String(200), nullable=False)
    summary = Column(Text, default="")
    steps = Column(Text, default="")
    impact = Column(Text, default="")
    remediation = Column(Text, default="")
    cwe = Column(String(50), default="")
    cvss = Column(String(50), default="")
    status = Column(String(20), default="draft")
    created_at = Column(DateTime, nullable=True, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="reports")


class ReconItem(Base):
    __tablename__ = "recon_items"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False)
    source = Column(String(20), default="")
    url = Column(Text, default="")
    path = Column(Text, default="")
    host = Column(Text, default="")
    title = Column(Text, default="")
    status_code = Column(Integer, nullable=True)
    webserver = Column(String(200), default="")
    port = Column(String(10), default="")
    tech = Column(Text, default="")
    content_type = Column(String(200), default="")
    length = Column(Integer, nullable=True)
    words = Column(Integer, nullable=True)
    lines = Column(Integer, nullable=True)
    notes = Column(Text, default="")
    # Set once on first discovery — never overwritten on re-import.
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    first_seen_at = Column(DateTime, nullable=True)
    job_id = Column(String, nullable=True)  # scan_job that produced this item, if any
    created_at = Column(DateTime, nullable=True, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="recon_items")


class ScanItem(Base):
    __tablename__ = "scan_items"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False)
    source = Column(String(20), default="nuclei")
    template_id = Column(String(200), default="")
    title = Column(String(200), default="")
    severity = Column(String(20), default="info")
    asset = Column(Text, default="")
    matched_at = Column(Text, default="")
    # The scanner's own classification of the match, kept as it reported it.
    # For dalfox this is its tier: vulnerable | reflected | ast | informational.
    type = Column(String(50), default="")
    description = Column(Text, default="")
    status = Column(String(20), default="new")
    cwe = Column(String(50), default="")
    cvss = Column(String(50), default="")
    # How the scanner detected it and how sure it was — three independent facts
    # with `type`, and all three matter when triaging. Never folded into severity.
    detection_method = Column(String(40), default="")
    # The scanner's payload and evidence, stored exactly as reported (never HTML-sanitised:
    # the dangerous input IS the evidence). Untrusted text: render only as text.
    payload = Column(Text, default="")
    match_evidence = Column(Text, default="")
    confidence = Column(String(20), default="")
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    job_id = Column(String, nullable=True)  # scan_job that produced this item, if any
    created_at = Column(DateTime, nullable=True, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="scan_items")


class ImportRecord(Base):
    __tablename__ = "import_records"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False)
    tool_type = Column(String(20), default="")
    filename = Column(String(200), default="redacted")
    imported_count = Column(Integer, default=0)
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True, index=True)
    created_at = Column(DateTime, nullable=True, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="import_records")


class Evidence(Base):
    """Proof attached to a finding, redacted before it is stored.

    Redaction happens on write, never on render. Storing a raw Authorization
    header and stripping it in the serializer means one forgotten path — a log
    line, an export, a debug endpoint, an error message — leaks it. What is
    never stored cannot leak from a path nobody remembered.

    `content_hash` is taken over the redacted body, which is what integrity
    means here: the artefact as retained, not as captured.
    """

    __tablename__ = "evidence"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String, ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)

    kind = Column(String(30), nullable=False, default="note")
    # http_request | http_response | terminal_output | tool_result | note | screenshot
    title = Column(String(200), default="")
    body = Column(Text, default="")            # already redacted
    content_hash = Column(String(64), default="")   # sha256 of the stored body

    # Provenance and handling. Never inferred for historical or manual evidence.
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True, index=True)
    case_id = Column(String, ForeignKey("authorization_test_cases.id", ondelete="SET NULL"), nullable=True, index=True)
    case_ref = Column(String(200), nullable=True)
    identity_id = Column(String(200), nullable=True, index=True)
    observed_outcome = Column(String(30), nullable=True)
    expected_decision = Column(String(10), nullable=True)
    collector = Column(String(100), default="")     # analyst login, tool, or runner id
    source = Column(String(60), default="")
    sensitivity = Column(String(20), default="internal")   # public|internal|confidential|restricted
    retention = Column(String(20), default="engagement")   # engagement|90d|permanent
    redacted = Column(Boolean, nullable=False, default=True)
    collected_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class ApiEndpoint(Base):
    """A canonical API operation observed during an engagement."""

    __tablename__ = "api_endpoints"
    __table_args__ = (
        UniqueConstraint("program_id", "method", "canonical_key", name="uq_api_endpoint_operation"),
    )

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    method = Column(String(10), nullable=False)
    scheme = Column(String(10), default="https")
    host = Column(String(400), nullable=False)
    port = Column(Integer, nullable=True)
    path_template = Column(String(1000), nullable=False)
    canonical_key = Column(String(1500), nullable=False)
    source = Column(String(60), default="burp")
    notes = Column(Text, default="")
    observation_count = Column(Integer, nullable=False, default=0)
    first_seen_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    last_seen_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="api_endpoints")
    exchanges = relationship("ApiExchange", back_populates="endpoint", cascade="all, delete-orphan")


class ApiExchange(Base):
    """A deliberately promoted, redacted HTTP request/response pair."""

    __tablename__ = "api_exchanges"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint_id = Column(String, ForeignKey("api_endpoints.id", ondelete="CASCADE"), nullable=False, index=True)
    source_tool = Column(String(30), default="unknown")
    identity_label = Column(String(100), default="anonymous")
    request_headers = Column(Text, default="")
    request_body = Column(Text, default="")
    response_headers = Column(Text, default="")
    response_body = Column(Text, default="")
    request_hash = Column(String(64), nullable=False)
    response_hash = Column(String(64), nullable=False)
    response_status = Column(Integer, nullable=True)
    response_length = Column(Integer, nullable=True)
    response_mime = Column(String(100), default="")
    response_time_ms = Column(Integer, nullable=True)
    parameter_names = Column(JSON, default=list)
    note = Column(String(1000), default="")
    captured_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    endpoint = relationship("ApiEndpoint", back_populates="exchanges")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(String, primary_key=True, default=new_uuid)
    # No FK constraints — audit records are kept even if the user/engagement is deleted
    github_id = Column(String, nullable=False, index=True)
    action = Column(String(20), nullable=False)        # "create" | "update" | "delete" | "deny"
    resource_type = Column(String(50), nullable=False)  # "engagement" | "finding" | etc.
    resource_id = Column(String, nullable=False)
    program_id = Column(String, default="")             # context only, no FK
    # Policy reason code for action="deny" (see policy.py). A refused execution
    # is the security-relevant event, and "why" is the part worth keeping.
    reason = Column(String(50), default="")
    detail = Column(String(500), default="")
    timestamp = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class ScanJob(Base):
    __tablename__ = "scan_jobs"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_github_id = Column(String, nullable=False, index=True)
    queued_by = Column(String, nullable=True)  # immutable local operator at queue time
    tool_type = Column(String(20), nullable=False)          # see routers/jobs.py _VALID_TOOLS
    target_source = Column(String(20), nullable=False)      # "scope" or "recon"
    config = Column(JSON, nullable=True)                    # tool-specific options
    case_snapshot = Column(JSON, nullable=True)             # spec frozen at claim
    # Opt-in only. Legacy claims must refuse; only the managed issuer can spend it.
    managed_approval_id = Column(String(300), nullable=True)
    authorization_contract_required = Column(Boolean, nullable=False, default=False)
    assessment = Column(JSON, nullable=True)                # independent of lifecycle
    status = Column(String(20), default="pending")          # pending | running | done | failed
    upload_token_hash = Column(String(64), nullable=True)    # fresh capability per successful claim
    # Soft ref to the scan_job this stage waits on. A dependent job stays out of
    # GET /jobs/pending until its parent is "done"; if the parent "failed" the child
    # is auto-failed so it never hangs. NULL = no dependency (eligible immediately).
    depends_on = Column(String, nullable=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    error_message = Column(Text, default="")

    engagement = relationship("Engagement", back_populates="scan_jobs")
    events = relationship("JobEvent", back_populates="job", cascade="all, delete-orphan", order_by="JobEvent.created_at")
    result_links = relationship("JobResultLink", cascade="all, delete-orphan")


class JobExecution(Base):
    """One opt-in execution owner per job; expired/uncertain attempts never reopen."""

    __tablename__ = "job_executions"
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), primary_key=True)
    runner_id = Column(String(36), nullable=False)
    origin = Column(String(500), nullable=False)
    owner = Column(String, nullable=False)
    principal_hash = Column(String(64), nullable=False)
    token_hash = Column(String(64), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    state = Column(String(30), nullable=False)
    capacity_reserved = Column(Boolean, nullable=False, default=False)
    target_charge = Column(Integer, nullable=False, default=0)
    target_binding = Column(JSON, nullable=True)
    duration_seconds = Column(Integer, nullable=False, default=0)


class DashboardRunAuthority(Base):
    """One explicit browser authorization, independently of contact and audit intent."""

    __tablename__ = "dashboard_run_authorities"

    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), primary_key=True)
    engagement_id = Column(String, nullable=False)
    owner_id = Column(String, nullable=False)
    contact_id = Column(String, nullable=False)
    binding = Column(String(64), nullable=False)
    session_hash = Column(String(64), nullable=False)
    snapshot_hash = Column(String(64), nullable=False)
    requested_at = Column(DateTime, nullable=False)
    start_expires_at = Column(DateTime, nullable=False)
    redeemed_at = Column(DateTime)
    token_hash = Column(String(64), unique=True)
    token_expires_at = Column(DateTime)
    pipeline = Column(Boolean, nullable=False, default=False)


class OrdinaryRecoveryAssociation(Base):
    """Immutable cross-reference for one owned Ordinary execution."""

    __tablename__ = "ordinary_recovery_associations"
    __table_args__ = (UniqueConstraint("installation_binding", "run_id", name="uq_ordinary_recovery_run"),)
    job_id = Column(String, ForeignKey("job_executions.job_id", ondelete="CASCADE"), primary_key=True)
    engagement_id = Column(String, nullable=False)
    installation_binding = Column(String(64), nullable=False)
    run_id = Column(String(32), nullable=False)
    association_sha256 = Column(String(64), nullable=False)
    stop_receipt = Column(JSON(none_as_null=True), nullable=True)


class OrdinaryClaimEvidence(Base):
    """Evidence receipt for the first separately authorized plain claim."""

    __tablename__ = "ordinary_claim_evidence"
    __table_args__ = (
        UniqueConstraint("installation_binding", "run_id", name="uq_ordinary_claim_run"),
    )
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), primary_key=True)
    request_id = Column(String(36), nullable=False)
    engagement_id = Column(String, nullable=False)
    owner = Column(String, nullable=False)
    origin = Column(String(500), nullable=False)
    started_at = Column(DateTime, nullable=False)
    upload_token_hash = Column(String(64), nullable=False)
    installation_binding = Column(String(64), nullable=False)
    run_id = Column(String(32), nullable=False)
    association_sha256 = Column(String(64), nullable=False)
    released = Column(Boolean, nullable=False, default=False)
    terminal_status = Column(String(20), nullable=True)
    terminal_at = Column(DateTime, nullable=True)


class ManagedEnrollment(Base):
    """Explicit server-provisioned association; no enrollment API/bootstrap here."""

    __tablename__ = "managed_enrollments"
    __table_args__ = (UniqueConstraint("principal_hash", "runner_id", name="uq_managed_principal_runner"),)
    id = Column(String, primary_key=True)
    api_key_id = Column(String, nullable=False)
    owner = Column(String, nullable=False)
    principal_hash = Column(String(64), nullable=False)
    runner_id = Column(String(36), nullable=False)
    origin = Column(String(500), nullable=False)
    revision = Column(Integer, nullable=False)
    revoked = Column(Boolean, nullable=False, default=False)


class ManagedApproval(Base):
    """Retained signed approval/counters, including deleted jobs and unknown attempts."""

    __tablename__ = "managed_approvals"
    __table_args__ = (UniqueConstraint("issuer", "approval_id", name="uq_managed_approval_identity"),)
    id = Column(String(300), primary_key=True)
    issuer = Column(String(128), nullable=False)
    approval_id = Column(String(128), nullable=False)
    job_id = Column(String, nullable=False, index=True)
    engagement_id = Column(String, nullable=False, index=True)
    enrollment_id = Column(String, nullable=False)
    authorization_id = Column(String, nullable=False)
    revision = Column(Integer, nullable=False)
    owner = Column(String, nullable=False)
    envelope = Column(JSON, nullable=False)
    plan = Column(JSON, nullable=False)
    context = Column(JSON, nullable=False)
    authority_snapshot = Column(JSON, nullable=False)
    issued = Column(Integer, nullable=False, default=0)
    revoked = Column(Boolean, nullable=False, default=False)


class ManagedContract(Base):
    __tablename__ = "managed_contracts"
    __table_args__ = (UniqueConstraint("approval_record_id", "ordinal", name="uq_managed_approval_ordinal"),)
    id = Column(String, primary_key=True)
    job_id = Column(String, nullable=False, unique=True)
    approval_record_id = Column(String(300), nullable=False)
    ordinal = Column(Integer, nullable=False)
    attempt_id = Column(String, nullable=False)
    fence = Column(Integer, nullable=False)
    envelope = Column(JSON, nullable=False)
    consumed = Column(Boolean, nullable=False, default=False)


class ManagedClock(Base):
    __tablename__ = "managed_clock"
    id = Column(Integer, primary_key=True)
    observed = Column(DateTime, nullable=False)


class JobResultReceipt(Base):
    """Idempotency receipt for a runner result accepted by the control plane."""

    __tablename__ = "job_result_receipts"

    id = Column(String, primary_key=True, default=new_uuid)
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, unique=True)
    payload_hash = Column(String(64), nullable=False)
    scan_items_created = Column(Integer, nullable=False, default=0)
    evidence_created = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class RunnerHeartbeat(Base):
    __tablename__ = "runner_heartbeats"
    # One row per (user, machine) — upserted on every heartbeat POST so
    # multiple runners (laptop + VPS) can report independently
    __table_args__ = (UniqueConstraint("owner_github_id", "hostname", name="uq_runner_heartbeats_owner_host"),)

    id = Column(String, primary_key=True, default=new_uuid)
    owner_github_id = Column(String, nullable=False, index=True)
    hostname = Column(String(200), default="")
    version = Column(String(50), default="")
    os_info = Column(String(200), default="")
    tools = Column(JSON, nullable=False, default=dict)  # {"httpx": {"ok": true, "version": "v1.6.9"}}
    last_seen = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class JobEvent(Base):
    __tablename__ = "job_events"

    id = Column(String, primary_key=True, default=new_uuid)
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_github_id = Column(String, nullable=False, index=True)
    kind = Column(String(50), nullable=False)  # started | targets_resolved | running | uploaded | done | failed | log
    text = Column(Text, nullable=False, default="")
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    job = relationship("ScanJob", back_populates="events")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id = Column(String, primary_key=True, default=new_uuid)
    github_id = Column(String, ForeignKey("users.github_id"), nullable=False, index=True)
    # SHA-256 hex of the plaintext token — 64 chars. Raw token is never stored.
    key_hash = Column(String(64), nullable=False, unique=True)
    label = Column(String(100), default="")
    # "full" = unrestricted; "runner" = jobs/imports/heartbeat only
    scope = Column(String(20), nullable=False, default="full")
    installation_binding = Column(String(64), nullable=True, unique=True)
    contact_operation = Column(String(36), unique=True)
    contact_action = Column(String(12))
    contact_stage = Column(String(12))
    contact_expires = Column(DateTime)
    contact_verifier = Column(String(64))
    contact_desktop_link_expires = Column(DateTime)
    contact_ordinary_review_expires = Column(DateTime)
    contact_local_diagnostic_expires = Column(DateTime)
    contact_dashboard_dispatch_expires = Column(DateTime)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    last_used_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="api_keys")


class LocalDiagnostic(Base):
    __tablename__ = "local_diagnostics"

    request_id = Column(String(36), primary_key=True)
    engagement_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_id = Column(String, nullable=False)
    installation_binding = Column(String(64), nullable=False)
    state = Column(String(12), nullable=False)
    result = Column(JSON(none_as_null=True))
    requested_at = Column(DateTime, nullable=False)
    observed_at = Column(DateTime)
    stop_requested_at = Column(DateTime)


class Service(Base):
    __tablename__ = "services"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_github_id = Column(String, nullable=False, index=True)
    host = Column(String(500), nullable=False)
    port = Column(Integer, nullable=False)
    protocol = Column(String(10), default="tcp")       # tcp | udp
    service_name = Column(String(100), default="")
    product = Column(String(200), default="")
    version = Column(String(100), default="")
    state = Column(String(20), default="open")         # open | filtered
    source = Column(String(50), default="nmap")
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    asset_id = Column(String, ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True)
    last_scanned_at = Column(DateTime, nullable=True)   # stamped on every upsert

    engagement = relationship("Engagement", back_populates="services")


class RadarProgram(Base):
    __tablename__ = "radar_programs"

    id = Column(String, primary_key=True, default=new_uuid)
    owner_github_id = Column(String, nullable=False, index=True)
    platform = Column(String(20), nullable=False)   # "bugcrowd" | "hackerone"
    platform_id = Column(String(200), nullable=False)  # unique slug/handle on platform
    name = Column(String(300), nullable=False)
    url = Column(String(500), default="")
    max_payout = Column(Integer, nullable=True)
    is_new = Column(String(1), default="1")  # "1" = unseen since last refresh, "0" = seen
    discovered_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    last_fetched_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class EngagementMember(Base):
    """Invited collaborators on an engagement. Members can read and write engagement resources;
    only the owner can delete the engagement or manage membership."""
    __tablename__ = "program_members"
    __table_args__ = (UniqueConstraint("program_id", "member_github_id", name="uq_program_members"),)

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_github_id = Column(String, nullable=False, index=True)   # engagement owner — for fast BOLA checks
    member_github_id = Column(String, nullable=False, index=True)  # the invited collaborator
    role = Column(String(20), nullable=False, default="member")    # "member" (future: "admin")
    invited_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="members")


class ScanProfile(Base):
    """A saved, reusable tool + config preset for an engagement. Lets a hunter queue a
    frequently-used scan (e.g. "nuclei CVE profile") in one click instead of retyping
    config every time. config mirrors ScanJob.config shape and is validated identically."""
    __tablename__ = "scan_profiles"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_github_id = Column(String, nullable=False, index=True)
    name = Column(String(100), nullable=False)
    tool_type = Column(String(20), nullable=False)       # see routers/jobs.py _VALID_TOOLS
    target_source = Column(String(20), nullable=False)   # "scope" | "recon"
    config = Column(JSON, nullable=True)                 # same shape/validation as ScanJob.config
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    engagement = relationship("Engagement", back_populates="scan_profiles")


class AuthorizationTestCase(Base):
    """A stored VardrGate authorization test case, scoped to an engagement.

    The `spec` column holds VardrGate's own `AuthorizationTestCase` JSON verbatim
    — identities, request template, expected access per identity, and optional
    ownership/deny context. Storing it whole rather than shredding it into columns
    keeps VardrGate free to add fields without a migration here; VardrGate is the
    schema authority, this table is storage.

    Jobs reference a row by id (`config = {"test_case_id": ...}`), and the spec is
    inlined when the job is handed to a runner. That keeps `ScanJob.config` flat
    for validation, lets one test case back many runs, and means editing a case
    does not require re-queueing.

    **Credential values are never stored.** Every identity must reference its
    secret with `value_env` or `value_keychain`, which VardrRunner resolves on the
    operator's machine. A literal, non-empty `value` is rejected on write — see
    `routers/test_cases.py`.
    """

    __tablename__ = "authorization_test_cases"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_github_id = Column(String, nullable=False, index=True)
    name = Column(String(200), nullable=False)
    # VardrGate's test case id (spec["id"]) — surfaced so results can be traced
    # back without opening the blob. Not unique: a case may be revised.
    test_case_id = Column(String(200), nullable=False, default="")
    description = Column(Text, default="")
    spec = Column(JSON, nullable=False)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, nullable=True)

    engagement = relationship("Engagement", back_populates="test_cases")


class JobResultLink(Base):
    """An observation by a job; preserves earlier origins when inventory is enriched."""
    __tablename__ = "job_result_links"
    __table_args__ = (
        UniqueConstraint("job_id", "recon_id", name="uq_job_recon"),
        UniqueConstraint("job_id", "scan_id", name="uq_job_scan"),
        UniqueConstraint("job_id", "service_id", name="uq_job_service"),
        CheckConstraint(
            "(CASE WHEN recon_id IS NULL THEN 0 ELSE 1 END + "
            "CASE WHEN scan_id IS NULL THEN 0 ELSE 1 END + "
            "CASE WHEN service_id IS NULL THEN 0 ELSE 1 END) = 1",
            name="ck_job_result_one_target",
        ),
    )
    id = Column(String, primary_key=True, default=new_uuid)
    job_id = Column(String, ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    recon_id = Column(String, ForeignKey("recon_items.id", ondelete="CASCADE"), nullable=True, index=True)
    scan_id = Column(String, ForeignKey("scan_items.id", ondelete="CASCADE"), nullable=True, index=True)
    service_id = Column(String, ForeignKey("services.id", ondelete="CASCADE"), nullable=True, index=True)

    # Declare target dependencies so ORM deletes links before deleting observed
    # rows. Otherwise PostgreSQL's target cascade removes them first and the ORM
    # subsequently issues duplicate deletes while deleting their job.
    recon = relationship("ReconItem")
    scan = relationship("ScanItem")
    service = relationship("Service")


class FindingActivity(Base):
    """Append-only revisions, remediation updates, and completed retest attempts."""
    __tablename__ = "finding_activities"
    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(String, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    kind = Column(String(30), nullable=False)
    outcome = Column(String(30), nullable=True)
    notes = Column(Text, nullable=False, default="")
    actor = Column(String(100), nullable=False)
    snapshot = Column(JSON, nullable=False, default=dict)
    evidence = Column(JSON, nullable=False, default=list)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class EngagementDeliverable(Base):
    __tablename__ = "engagement_deliverables"
    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id", ondelete="CASCADE"), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    latest_revision = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    revisions = relationship("DeliverableRevision", cascade="all, delete-orphan")


class DeliverableRevision(Base):
    """Immutable client-facing content; workflow status is separate metadata."""
    __tablename__ = "deliverable_revisions"
    __table_args__ = (UniqueConstraint("deliverable_id", "revision", name="uq_deliverable_revision"),)
    id = Column(String, primary_key=True, default=new_uuid)
    deliverable_id = Column(String, ForeignKey("engagement_deliverables.id", ondelete="CASCADE"), nullable=False, index=True)
    revision = Column(Integer, nullable=False)
    status = Column(String(20), nullable=False, default="draft")
    snapshot = Column(JSON, nullable=False)
    markdown = Column(Text, nullable=False)
    content_hash = Column(String(64), nullable=False)
    actor = Column(String(100), nullable=False)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class AgentProposal(Base):
    """A change an MCP agent proposes but cannot apply: scope, authorization or rate ceiling.

    The MCP server exposes tools to *propose* these, but none to approve them (ADR 0015 in
    VardrRunner). A proposal is inert until a human with a full-access key approves it in the
    console, so a prompt-injected agent can only create a pending row the operator sees and
    rejects — it can never widen its own scope or authorization. Approval applies the change
    (a scope item, an authorization, or the engagement's rate ceiling); the row keeps the
    agent's stated reason and cited source so the operator can judge it.
    """

    __tablename__ = "agent_proposals"

    id = Column(String, primary_key=True, default=new_uuid)
    program_id = Column(String, ForeignKey("programs.id"), nullable=False, index=True)
    # Denormalised owner for the same fast BOLA filter every other table uses.
    owner_github_id = Column(String, nullable=False, index=True)
    # Display label of whoever's key created it. Not a trust boundary — shown, never checked.
    proposed_by = Column(String(200), default="")
    # scope_in | scope_out | authorization | rate_ceiling
    kind = Column(String(20), nullable=False)
    # The proposed values, already validated and sanitised for the kind.
    payload = Column(JSON, nullable=False)
    # The agent's own words; treated as untrusted display data, never as instructions.
    reason = Column(Text, default="")
    source = Column(String(500), default="")
    # pending | approved | rejected
    status = Column(String(10), nullable=False, default="pending")
    # The id of the row created when a scope/authorization proposal is approved.
    applied_resource_id = Column(String, default="")
    created_at = Column(DateTime, nullable=True, default=lambda: datetime.now(timezone.utc))
    resolved_at = Column(DateTime, nullable=True)
    resolved_by = Column(String, default="")


class ManagedResult(Base):
    """Immutable result/terminal receipts retained after job deletion; no raw payload."""

    __tablename__ = "managed_results"
    contract_id = Column(String, primary_key=True)
    job_id = Column(String, nullable=False)
    attempt_id = Column(String, nullable=False)
    fence = Column(Integer, nullable=False)
    contract_sha256 = Column(String(64), nullable=False)
    artifact_sha256 = Column(String(64), nullable=False)
    case_sha256 = Column(String(64), nullable=False)
    receipt_sha256 = Column(String(64), nullable=False)
    evidence_created = Column(Integer, nullable=False)
    scan_items_created = Column(Integer, nullable=False)
    preflight_failed = Column(Boolean, nullable=False)
    outcome = Column(String(16), nullable=True)
    finished_at = Column(DateTime, nullable=True)


class ManagedStop(Base):
    """Retained exact owned stop receipt; no inferred termination or raw error."""

    __tablename__ = "managed_stops"
    contract_id = Column(String, primary_key=True)
    job_id = Column(String, nullable=False)
    attempt_id = Column(String, nullable=False)
    fence = Column(Integer, nullable=False)
    contract_sha256 = Column(String(64), nullable=False)
    outcome = Column(String(16), nullable=False)
    cause = Column(String(64), nullable=False)
    receipt_sha256 = Column(String(64), nullable=False)
    finished_at = Column(DateTime, nullable=False)


class ManagedRuntime(Base):
    """Owner-approved immutable incarnation and separate host stop-only grant."""

    __tablename__ = "managed_runtimes"
    __table_args__ = (
        UniqueConstraint("id", "mode", name="uq_managed_runtime_mode"),
        CheckConstraint(
            "mode IS NULL OR mode = 'persistent'", name="ck_managed_runtime_mode",
        ),
        CheckConstraint(
            "mode IS NULL OR (ttl_seconds IS NULL AND expires_at IS NULL "
            "AND admission_snapshot IS NOT NULL AND admission_sha256 IS NOT NULL "
            "AND ((last_sequence = 0 AND head_sequence IS NULL) "
            "OR (last_sequence > 0 AND head_sequence IS NOT NULL AND head_sequence = last_sequence)) "
            "AND last_sequence BETWEEN 0 AND 9223372036854775807 "
            "AND (active_sequence IS NULL OR (head_sequence IS NOT NULL AND active_sequence = head_sequence)) "
            "AND (max_attempts IS NULL OR max_attempts BETWEEN 1 AND 9223372036854775807) "
            "AND (idle_timeout_seconds IS NULL OR idle_timeout_seconds BETWEEN 1 AND 86400))",
            name="ck_managed_runtime_persistent",
        ),
        CheckConstraint(
            "mode IS NOT NULL OR (ttl_seconds IS NOT NULL AND expires_at IS NOT NULL "
            "AND head_sequence IS NULL AND admission_snapshot IS NULL "
            "AND admission_sha256 IS NULL AND idle_timeout_seconds IS NULL)",
            name="ck_managed_runtime_legacy",
        ),
        CheckConstraint(
            "(mode IS NULL AND max_attempts IS NULL) OR (job_id IS NULL AND contract_id IS NULL "
            "AND attempt_id IS NULL AND fence IS NULL AND contract_sha256 IS NULL "
            "AND bound_at IS NULL AND confirmed_at IS NULL)",
            name="ck_managed_runtime_v2_binding",
        ),
        CheckConstraint(
            "(mode IS NULL AND max_attempts IS NULL) OR NOT retired OR (retirement_receipt IS NOT NULL "
            "AND trim(CAST(retirement_receipt AS TEXT)) <> 'null')",
            name="ck_managed_runtime_v2_retirement",
        ),
        ForeignKeyConstraint(
            ["id", "head_sequence", "mode"],
            ["managed_runtime_attempts.runtime_id", "managed_runtime_attempts.runtime_sequence", "managed_runtime_attempts.runtime_mode"],
            name="fk_managed_runtime_head", deferrable=True, initially="DEFERRED", use_alter=True,
        ),
        ForeignKeyConstraint(
            ["id", "active_sequence", "mode"],
            ["managed_runtime_attempts.runtime_id", "managed_runtime_attempts.runtime_sequence", "managed_runtime_attempts.runtime_mode"],
            name="fk_managed_runtime_active", deferrable=True, initially="DEFERRED", use_alter=True,
        ),
    )
    id = Column(String(36), primary_key=True)
    owner = Column(String(128), nullable=False)
    enrollment_id = Column(String(128), nullable=False)
    enrollment_revision = Column(Integer, nullable=False)
    api_key_id = Column(String(128), nullable=False)
    principal_sha256 = Column(String(64), nullable=False)
    runner_id = Column(String(36), nullable=False)
    origin = Column(String(500), nullable=False)
    identity = Column(JSON, nullable=False)
    runtime_sha256 = Column(String(64), nullable=False)
    physical_sha256 = Column(String(64), nullable=False, unique=True)
    owner_nonce = Column(String(64), nullable=False, unique=True)
    capability_sha256 = Column(String(64), nullable=False, unique=True)
    ttl_seconds = Column(Integer, nullable=True)
    registered_at = Column(DateTime, nullable=False)
    expires_at = Column(DateTime, nullable=True)
    revoked = Column(Boolean, nullable=False, default=False)
    retired = Column(Boolean, nullable=False, default=False)
    job_id = Column(String(128), nullable=True)
    contract_id = Column(String(36), nullable=True, unique=True)
    attempt_id = Column(String(36), nullable=True)
    fence = Column(Integer, nullable=True)
    contract_sha256 = Column(String(64), nullable=True)
    bound_at = Column(DateTime, nullable=True)
    confirmed_at = Column(DateTime, nullable=True)
    report_sha256 = Column(String(64), nullable=True)
    # NULL preserves the original one-attempt protocol. Explicit bounds opt in.
    max_attempts = Column(BigInteger, nullable=True)
    last_sequence = Column(BigInteger, nullable=False, default=0)
    active_sequence = Column(BigInteger, nullable=True)
    retirement_receipt = Column(JSON, nullable=True)
    # NULL is immutable legacy v1/v2. Persistent admission is never inferred from
    # an absent finite attempt limit and is not execution permission.
    mode = Column(String(16), nullable=True)
    head_sequence = Column(BigInteger, nullable=True)
    idle_timeout_seconds = Column(Integer, nullable=True)
    admission_snapshot = Column(JSON, nullable=True)
    admission_sha256 = Column(String(64), nullable=True)
    new_work_disabled = Column(Boolean, nullable=False, default=False)
    presence_at = Column(DateTime, nullable=True)
    presence = Column(JSON, nullable=True)


class ManagedRuntimeAttempt(Base):
    """Append-only v2 runtime history; release metadata is written once."""

    __tablename__ = "managed_runtime_attempts"
    __table_args__ = (
        UniqueConstraint("runtime_id", "runtime_sequence", "runtime_mode", name="uq_managed_runtime_attempt_mode"),
        CheckConstraint(
            "runtime_mode IS NULL OR (runtime_mode = 'persistent' "
            "AND runtime_sequence BETWEEN 1 AND 9223372036854775807 "
            "AND ((runtime_sequence = 1 AND previous_sequence IS NULL) "
            "OR (runtime_sequence > 1 AND previous_sequence IS NOT NULL AND previous_sequence = runtime_sequence - 1)))",
            name="ck_managed_runtime_predecessor",
        ),
        ForeignKeyConstraint(
            ["runtime_id", "runtime_mode"], ["managed_runtimes.id", "managed_runtimes.mode"],
            name="fk_managed_runtime_attempt_parent", deferrable=True, initially="DEFERRED",
        ),
        ForeignKeyConstraint(
            ["runtime_id", "previous_sequence", "runtime_mode"],
            ["managed_runtime_attempts.runtime_id", "managed_runtime_attempts.runtime_sequence", "managed_runtime_attempts.runtime_mode"],
            name="fk_managed_runtime_predecessor", deferrable=True, initially="DEFERRED",
        ),
    )
    runtime_id = Column(String(36), primary_key=True)
    runtime_sequence = Column(BigInteger, primary_key=True)
    runtime_mode = Column(String(16), nullable=True)
    previous_sequence = Column(BigInteger, nullable=True)
    job_id = Column(String(128), nullable=False, unique=True)
    contract_id = Column(String(36), nullable=False, unique=True)
    attempt_id = Column(String(36), nullable=False)
    fence = Column(Integer, nullable=False)
    contract_sha256 = Column(String(64), nullable=False)
    bound_at = Column(DateTime, nullable=False)
    confirmed_at = Column(DateTime, nullable=True)
    released_at = Column(DateTime, nullable=True)
    terminal_receipt = Column(JSON, nullable=True)
    terminal_receipt_sha256 = Column(String(64), nullable=True)
    native_done_sha256 = Column(String(64), nullable=True)
    release_receipt = Column(JSON, nullable=True)
