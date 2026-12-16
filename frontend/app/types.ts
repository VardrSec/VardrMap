import type { LocalContextInstallation } from "./lib/localContext";

export type ScopeItem = { id: string; value: string; kind: string; notes: string; max_severity?: string };
export type ImportRecord = { id: string; tool_type: string; filename: string; imported_count: number };
export type ReconItem = {
  id: string; source: string; url?: string; path?: string; host?: string;
  title?: string; status_code?: number; webserver?: string; port?: string | number;
  tech?: string | string[]; length?: number; words?: number; lines?: number;
  content_type?: string; notes?: string; job_id?: string | null;
};
export type ScanItem = {
  id: string; source: string; template_id: string; title: string;
  severity: string; asset: string; matched_at?: string; type?: string;
  description?: string; status: string; cwe?: string; cvss?: string;
  job_id?: string | null;
};
export type ScanProfile = {
  id: string; program_id: string; name: string; tool_type: string;
  target_source: string; config: Record<string, unknown>; created_at: string | null;
};
export type JobPreview = {
  tool_type: string; target_source: string; count: number;
  sample: string[]; truncated: boolean;
};
export type ScanTriageResult = {
  id: string; priority: string; false_positive: boolean; rationale: string;
};
export type ManualTest = { id: string; title: string; hypothesis: string; payload: string; evidence: string; status: string };
export type Finding = { id: string; title: string; severity: string; asset: string; status: string; summary: string; steps: string; impact: string; remediation: string; created_at?: string | null };
/**
 * A report is a client deliverable, so its lifecycle tracks the document's
 * journey to the client — not a bounty platform's verdict on a submission.
 * Mirrors `ReportStatus` in `backend/schemas.py`.
 */
export const REPORT_STATUSES = ["draft", "internal_review", "final", "delivered", "archived"] as const;
export type ReportStatus = (typeof REPORT_STATUSES)[number];

export type Report = { id: string; finding_id: string; title: string; summary: string; steps: string; impact: string; remediation: string; cwe: string; cvss: string; status: ReportStatus; created_at: string };
export type EngagementType = "bug_bounty" | "pentest" | "red_team" | "internal";
export type EngagementStatus = "planned" | "active" | "reporting" | "closed";

export type Client = {
  id: string; name: string; contact_name: string; contact_email: string;
  notes: string; created_at: string;
};

export type Authorization = {
  id: string; program_id: string; permits: string;
  authorized_by: string; authorized_at: string; reference: string;
  window_start: string; window_end: string;
  status: "active" | "expired" | "revoked";
  notes: string; created_at: string;
};

export type Engagement = {
  id: string; name: string; platform: string; program_url: string;
  scope_summary: string; severity_guidance: string; safe_harbor_notes: string;
  // Engagement context. Empty string / defaults for bug bounty work.
  client_id: string;
  engagement_type: EngagementType;
  engagement_status: EngagementStatus;
  starts_at: string;
  ends_at: string;
  /** Organisation the engagement belongs to. Serialized by the backend. */
  org_id?: string;
  /**
   * The operator's own halt switch. Serialized so a client can show the brake is
   * on without having to infer it from a refused request.
   */
  stop_work_at?: string;
  stop_work_reason?: string;
  /** Max requests/second a scan job may send; null means no ceiling. */
  max_request_rate?: number | null;
  scope: { in: ScopeItem[]; out: ScopeItem[] };
  imports: ImportRecord[];
  recon_count: number;
  scans_count: number;
  manual_tests_count: number;
  findings_count: number;
  findings_by_severity: Record<string, number>;
  findings_by_status: Record<string, number>;
  reports_count: number;
  services_count: number;
  my_role?: "owner" | "member" | "viewer";
};
export type ContactOperation = {
  id: string; binding: string; key_id: string; owner: string; action: "rotate" | "reconnect" | "cleanup";
  stage: "requested" | "staged" | "verified" | "activated"; expires_at: string;
};
export type ApiKey = { id: string; label: string; scope: "full" | "runner" | "contact"; created_at: string | null; last_used_at: string | null; installation_binding?: string; owner?: string; host_cleanup_confirmed?: boolean; operation?: ContactOperation | null; revoked_at?: string | null };
export type Service = {
  id: string; program_id: string; host: string; port: number; protocol: string;
  service_name: string; product: string; version: string; state: string; source: string;
  created_at: string | null; last_scanned_at: string | null;
};
export type ApiExchange = {
  id: string; endpoint_id: string; source_tool: string; identity_label: string;
  request_headers: string; request_body: string; response_headers: string; response_body: string;
  request_hash: string; response_hash: string; response_status: number | null;
  response_length: number | null; response_mime: string; response_time_ms: number | null;
  parameter_names: string[]; note: string; captured_at: string | null; created_at: string | null;
};
export type CoverageState =
  | "violation_candidate" | "inconclusive" | "partial" | "conclusive" | "reviewed_not_executed" | "stale" | "untested";
export type CoverageIdentity = {
  identity_id: string; state: string; reason: string; expected: string | null;
};
export type AuthorizationObservation = {
  expected: string; observed: string; reported_decision: string | null;
  source: string | null; write_verification: string | null;
};
export type WorkflowReview = {
  setup_count: number | null;
  preflight_identity_ids: string[];
  captures_declared: boolean;
  substitutions_observed: boolean;
  write_reset_declared: boolean;
  fixed_profile_blockers: string[];
  runner_validation_required: true;
};
export type CoverageOperation = {
  endpoint_id: string; method: string; scheme: string; host: string; port: number | null;
  path_template: string; observed_identities: string[]; state: CoverageState;
  priority_reasons: { code: string; detail: string }[];
  cases: {
    case_id: string; name: string; test_case_id: string; identities: string[];
    expected: Record<string, string>; queued_jobs: number; executed: boolean; stale_runs: number;
    latest_job_id: string | null; assessment_status: string | null; reasons: string[];
    baseline_valid: boolean | null;
    identity_results: Record<string, AuthorizationObservation & { state: string; reason: string }>;
    workflow_review?: WorkflowReview;
  }[];
  identity_coverage: CoverageIdentity[];
  candidates: { open: number; promoted: number; false_positive: number; backing_evidence: number };
  candidate_evidence: CoverageEvidenceRef[];
  historical_assessments: CoverageHistory[];
};
export type CoverageHistory = {
  job_id: string; case_id: string | null; case_name: string | null;
  reason: "case_modified" | "case_deleted" | "snapshot_unverified";
  assessment_status: string | null; completed_at: string | null;
  candidates: { open: number; promoted: number; false_positive: number };
};
export type CoverageEvidenceRef = AuthorizationObservation & {
  evidence_id: string; job_id: string; case_id: string | null; identity_id: string | null;
  content_hash: string;
};
export type AuthorizationCoverage = {
  operations: CoverageOperation[];
  summary: Record<CoverageState, number> & { total: number };
  identities: string[];
  unmatched_cases: { case_id: string; name: string; reason: string; request: string | null }[];
  unattributed_assessments?: { job_id: string; case_id: string | null; assessment_status: string | null; reason: string }[];
  filtered_total?: number;
};
export type RelationshipHypothesis = {
  id: string; endpoint_id: string; operation: string; boundary: string;
  status: "untested" | "owner_context_missing" | "reviewed_not_run" | "inconclusive";
  question: string; basis: string[];
};
export type AuthorizationRelationships = {
  boundary_matrix?: BoundaryCoverageCell[];
  matrix_total?: number;
  identities: { identity_id: string; role: string | null; tenant_id: string | null; anonymous: boolean; conflicts?: string[] }[];
  tenants: string[];
  askable_boundaries: Record<string, boolean>;
  identities_without_tenant: string[];
  identity_conflicts?: { identity_id: string; attribute: string; values: string[] }[];
  hypotheses: RelationshipHypothesis[];
  summary: Record<string, number>;
  filtered_total?: number;
};
export type BoundaryCoverageCell = {
  id: string; endpoint_id: string; operation: string; identity_id: string; boundary: string; state: string;
  scheme?: string; host?: string; port?: number | null;
  observations: (AuthorizationObservation & {
    case_id: string; case_name: string; job_id: string | null; state: string; reason: string;
    assessment_state: string | null; owner_identity: string | null; basis: string[];
  })[];
};
export type ApiEndpoint = {
  id: string; program_id: string; method: string; scheme: string; host: string;
  port: number | null; path_template: string; source: string; notes: string;
  observation_count: number; statuses: number[]; identities: string[];
  first_seen_at: string | null; last_seen_at: string | null; exchanges?: ApiExchange[];
  exchange_total?: number;
};
export type RadarProgram = {
  id: string; platform: string; platform_id: string; name: string; url: string;
  max_payout: number | null; is_new: boolean;
  discovered_at: string | null; last_fetched_at: string | null;
};
export type ManualTestFormState = {
  title: string; hypothesis: string; payload: string; evidence: string; status: string;
};
/** An advisory policy finding. The job runs regardless — see docs/security-model.md. */
export type PolicyWarning = { reason: string; message: string };

/** One stage of a chained pipeline. Posted as-is to `POST /engagements/{id}/pipelines`. */
export type PipelineStage = {
  tool_type: string;
  target_source: string;
  config: Record<string, unknown>;
};

/** A stored VardrGate authorization test case. Jobs reference one by `id`. */
export type AuthorizationTestCase = {
  id: string;
  program_id: string;
  name: string;
  /** VardrGate's own spec.id, surfaced for traceability. */
  test_case_id: string;
  description: string;
  spec: Record<string, unknown>;
  created_at: string | null;
  updated_at: string | null;
};

/** A named chain the Composer offers. Stages are individually includable. */
export type PipelineDef = {
  id: string;
  label: string;
  blurb: string;
  stages: PipelineStage[];
};

export type JobAssessment = {
  preflight?: { status: "passed" | "failed" | "inconclusive" | "not_configured"; unexpected: number; identities: { identity_id: string; status: string; reason: string; status_code: number | null }[] };
  status: "conclusive" | "partial" | "inconclusive";
  evaluated: number; inconclusive: number; missing: number; skipped: number; unexpected: number;
  baseline_valid: boolean; candidate_findings: number; reasons: string[];
  case_id: string | null; case_ref: string | null; case_hash: string | null;
  case_snapshot_verified: boolean;
  identities: { identity_id: string; expected_decision: string; observed_outcome: string; state: string; reason: string; reported_decision?: string; source?: string; credential_status?: string; write_verification?: string; matched_assertions?: number[]; verification?: { strategy: string; environment: string; reader_identity_id: string; reader_credential_status: string; before_statuses: number[]; after_status: number; reset_status: number } }[];
};

export type ManagedApprovalObservation = {
  state: "registered" | "revoked" | "expired" | "upcoming" | "issued" | "consumed" | "unavailable";
  observed_at: string;
};

export type ScanJob = {
  depends_on?: string | null;
  managed_approval?: ManagedApprovalObservation;
  run_requested_at?: string | null;
  run_request_id?: string;
  local_review_installations?: string[];
  local_context_installations?: { binding: string; observed_at: string; expires_at: string }[];
  ordinary_review_installations?: ScanJob["local_context_installations"];
  dashboard_run_installations?: ScanJob["local_context_installations"];
  dashboard_run_digest?: string;
  dashboard_run_target?: string;
  dashboard_run_state?: "authorized" | "dispatched" | "expired" | "held";
  managed_review_disabled?: boolean;
  authorization_contract_required?: boolean;
  id: string; program_id: string; tool_type: string; target_source: string;
  config: Record<string, unknown>; status: string;
  created_at: string | null; started_at: string | null; completed_at: string | null;
  error_message: string;
  assessment?: JobAssessment | null;
  /** Present on create/claim/PATCH-to-running responses; empty when nothing is flagged. */
  warnings?: PolicyWarning[];
};

export type LogLine = {
  kind: "sys" | "info" | "out" | "ok" | "warn" | "err" | "hit";
  text: string;
  sev?: string;
};

export type ConfigField = {
  key: string;
  label: string;
  type: "toggle" | "text" | "number";
  default?: boolean;
  placeholder?: string;
};

export type ToolDef = {
  id: string;
  label: string;
  glyph: string;
  blurb: string;
  yields: string;
  yieldsTo: string;
  sources: string[];
  config: ConfigField[];
};

export type ScanJobUI = {
  dependsOn?: string | null;
  localReview?: { engagementId: string; installations: string[]; disabled: boolean };
  localContext?: { engagementId: string; installations: LocalContextInstallation[] };
  ordinaryReview?: ScanJobUI["localContext"];
  dashboardRun?: ScanJobUI["localContext"];
  dashboardRunDigest?: string;
  dashboardRunTarget?: string;
  dashboardRunState?: ScanJob["dashboard_run_state"];
  requiresManagedAuthorization?: boolean;
  managedApproval?: ManagedApprovalObservation;
  runRequestedAt?: string | null;
  runRequestId?: string;
  id: string;
  tool: string;
  source: string;
  config: Record<string, unknown>;
  status: "pending" | "running" | "done" | "failed";
  targets: number | null;
  progress: number | null;
  yield: number | null;
  yieldKind: string;
  queuedAt: string;
  startedAt: string | null;
  endedAt: string | null;
  durationMs: number | null;
  assessment?: JobAssessment | null;
  error?: string;
  log: LogLine[];
  _full?: LogLine[];
};
export type JobEvent = {
  id: string;
  job_id: string;
  kind: string;
  text: string;
  created_at: string | null;
};

export type RunnerInfo = {
  online: boolean;
  freshness?: "recent" | "stale" | "unknown";
  last_seen: string | null;
  hostname: string | null;
  version: string | null;
  os: string | null;
  tools: Record<string, { ok: boolean; version: string | null }>;
};
// Top-level fields mirror the most recently seen runner (backward compat);
// `runners` lists every machine that has sent a heartbeat.
export type RunnerStatus = RunnerInfo & {
  runners?: RunnerInfo[];
  schema_version?: number;
  checked_at?: string;
  stale_after_seconds?: number;
};
export type Section = "dashboard" | "scope" | "overview" | "review" | "findings" | "reports" | "settings";
export type AppSession = {
  authMethod?: "local";
  csrfToken?: string;
  user?: { name?: string | null; email?: string | null; image?: string | null; githubId?: string; username?: string };
  backendToken?: string;
};
export type AuthFetch = (path: string, init?: RequestInit) => Promise<Response>;
export type FindingFormState = { title: string; severity: string; asset: string; status: string; summary: string; steps: string; impact: string; remediation: string };
export type ReportFormState = { finding_id: string; title: string; summary: string; steps: string; impact: string; remediation: string; cwe: string; cvss: string; status: string };
