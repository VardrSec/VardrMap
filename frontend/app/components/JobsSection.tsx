"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { AuthorizationTestCase, JobPreview, PipelineStage, PolicyWarning, RunnerStatus, ScanJob, ScanJobUI, ScanProfile } from "../types";
import { parseRunnerStatus, runnerFreshness, runnerRecentlySeen } from "../lib/platformStatus";
import { localContextInstallations, readClientClock } from "../lib/localContext";
import GateAssessmentPanel from "./jobs/GateAssessmentPanel";
import { useAppContext } from "../context/AppContext";
import { TOOLS } from "./jobs/mockData";
import Bridge from "./jobs/Bridge";
import Telemetry from "./jobs/Telemetry";
import Composer, { type QueueSpec } from "./jobs/Composer";
import { queueIssue, unconfirmed, type QueueIssue } from "./jobs/QueueFeedback";
import JobBoard from "./jobs/JobBoard";
import Terminal from "./jobs/Terminal";

const ACCENT = "#f59e0b";
const LS = "vardrmap:jobs:prefs";
const POLL_ACTIVE_MS = 5000;
const POLL_IDLE_MS   = 30000;

type Prefs = { view: "stream" | "pipeline" | "table"; collapsed: boolean; showTerminal: boolean; toolsOpen: boolean };

function loadPrefs(): Prefs {
  const defaults: Prefs = { view: "stream", collapsed: false, showTerminal: true, toolsOpen: false };
  if (typeof window === "undefined") return defaults;
  try {
    const stored = localStorage.getItem(LS);
    if (stored) return { ...defaults, ...JSON.parse(stored) };
  } catch { /* ignore */ }
  return defaults;
}

type Toast = { text: string; id: number };

function ToastBanner({ msg, accent }: { msg: Toast | null; accent: string }) {
  if (!msg) return null;
  const err = /fail|offline|error/i.test(msg.text);
  return (
    <div className="mb-5 flex items-center gap-2.5 rounded-lg border px-4 py-3 text-sm"
      style={err
        ? { borderColor: "#7f1d1d", backgroundColor: "rgba(127,29,29,0.18)", color: "#fca5a5" }
        : { borderColor: `${accent}33`, backgroundColor: `${accent}0d`, color: accent }}>
      <span className="h-1.5 w-1.5 flex-shrink-0 rounded-full"
        style={{ backgroundColor: err ? "#f87171" : accent }} />
      {msg.text}
    </div>
  );
}

function isRequestTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

type RequestReceipt = { requestedAt: string; requestId?: string };

function clearLocalContexts(jobs: ScanJobUI[]): ScanJobUI[] {
  return jobs.map(job => job.localContext || job.ordinaryReview || job.dashboardRun
    ? { ...job, localContext: undefined, ordinaryReview: undefined, dashboardRun: undefined }
    : job);
}

function mapToUI(job: ScanJob): ScanJobUI {
  const started    = job.started_at   ? new Date(job.started_at).getTime()   : null;
  const ended      = job.completed_at ? new Date(job.completed_at).getTime() : null;
  const durationMs = started && ended ? ended - started : null;
  // The job list has no measured percentage or target/result counts.
  const toolDef    = TOOLS[job.tool_type];
  return {
    id:        job.id,
    tool:      job.tool_type,
    source:    job.target_source,
    dependsOn: job.depends_on,
    config:    job.config,
    assessment: job.assessment,
    localReview: Array.isArray(job.local_review_installations)
      ? { engagementId: job.program_id, installations: job.local_review_installations, disabled: job.managed_review_disabled === true }
      : undefined,
    requiresManagedAuthorization: job.authorization_contract_required === true,
    managedApproval: job.managed_approval,
    dashboardRunState: job.dashboard_run_state,
    runRequestedAt: job.run_requested_at,
    runRequestId: isRequestTimestamp(job.run_requested_at) ? job.run_request_id : undefined,
    status:    job.status as ScanJobUI["status"],
    targets:   null,
    progress:  job.status === "done" ? 100 : null,
    yield:     null,
    yieldKind: toolDef?.yields ?? job.tool_type,
    queuedAt:  job.created_at   ?? new Date().toISOString(),
    startedAt: job.started_at,
    endedAt:   job.completed_at,
    durationMs,
    error:     job.error_message || undefined,
    log:       job.error_message ? [{ kind: "err" as const, text: job.error_message }] : [],
    _full:     [],
  };
}

type JobsProps = { engagementId: string; defaultTool?: string; prefillEpoch?: number; hideHeader?: boolean };

export default function JobsSection(props: JobsProps) {
  // An engagement change must discard the previous draft, jobs and pending responses.
  return <EngagementJobs key={props.engagementId} {...props} />;
}

function EngagementJobs({ engagementId, defaultTool, prefillEpoch, hideHeader }: JobsProps) {
  const { authFetch, selectedEngagement, navigate } = useAppContext();
  const scopeCount  = selectedEngagement?.scope.in.length ?? 0;
  const programName = selectedEngagement?.name            ?? "Active Engagement";

  const [prefs, setPrefs] = useState<Prefs>(loadPrefs);
  function pref<K extends keyof Prefs>(key: K, val: Prefs[K]) {
    setPrefs((p) => {
      const next = { ...p, [key]: val };
      try { localStorage.setItem(LS, JSON.stringify(next)); } catch { /* ignore */ }
      return next;
    });
  }

  const [jobs,          setJobs]          = useState<ScanJobUI[]>([]);
  const [profiles,      setProfiles]      = useState<ScanProfile[]>([]);
  const [testCases,     setTestCases]     = useState<AuthorizationTestCase[]>([]);
  const [loading,       setLoading]       = useState(true);
  const [runnerStatus,  setRunnerStatus]  = useState<RunnerStatus | null>(null);
  const [autoDispatch, setAutoDispatch] = useState(false);
  const [statusUnknown, setStatusUnknown] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [issue, setIssue] = useState<QueueIssue | null>(null);
  const [lastPoll,      setLastPoll]      = useState(() => new Date().toISOString());
  const [activeId,      setActiveId]      = useState<string | null>(null);
  const [pulseKey,      setPulseKey]      = useState(0);
  const [toast,         setToast]         = useState<Toast | null>(null);
  const [liveRecon,     setLiveRecon]     = useState<number | null>(null);

  const [statusClock, setStatusClock] = useState(readClientClock);
  const statusNow = statusClock.wall;
  useEffect(() => {
    const clock = setInterval(() => setStatusClock(readClientClock()), 1000);
    return () => clearInterval(clock);
  }, []);
  const runnerOnline = runnerRecentlySeen(runnerStatus, statusNow);
  const currentRunnerStatus = runnerStatus ? {
    ...runnerStatus,
    runners: runnerStatus.runners?.map(row => ({ ...row, online: runnerFreshness(row, statusNow, runnerStatus.stale_after_seconds) === "recent" })),
  } : null;
  // Live recon count for the Composer's queue card — refreshed every poll so it
  // reflects assets the runner just imported, not a stale engagement snapshot.
  const reconCount = liveRecon ?? selectedEngagement?.recon_count ?? 0;

  function flash(text: string) { setToast({ text, id: Date.now() }); }
  useEffect(() => {
    if (!toast) return;
    const id = setTimeout(() => setToast(null), 3200);
    return () => clearTimeout(id);
  }, [toast]);

  const [runRequestsInFlight, setRunRequestsInFlight] = useState<ReadonlySet<string>>(() => new Set());
  const jobsRef = useRef<ScanJobUI[]>([]);
  const jobsLoad = useRef<{
    engagementId: string;
    authFetch: typeof authFetch;
    request: number;
    applied: number;
    ancillaryApplied: number;
    submitting?: boolean;
    receipts: ReadonlyMap<string, RequestReceipt>;
  } | null>(null);
  useEffect(() => { jobsRef.current = jobs; }, [jobs]);

  const loadJobs = useCallback(async (receiptJobId?: string) => {
    const scope = jobsLoad.current;
    if (!scope || scope.engagementId !== engagementId || scope.authFetch !== authFetch) return;
    const request = ++scope.request;
    const started = readClientClock();
    const jobsResponse = authFetch(`/engagements/${engagementId}/jobs`);
    void Promise.allSettled([
      authFetch("/runner/status").then(async res => res.ok ? parseRunnerStatus(await res.json()) : null),
      authFetch(`/engagements/${engagementId}/recon?limit=1`).then(async res => res.ok ? (await res.json()).total ?? 0 : null),
    ]).then(([status, recon]) => {
      if (jobsLoad.current !== scope || request <= scope.ancillaryApplied) return;
      // Jobs and its ancillary data have independent completion order.
      scope.ancillaryApplied = request;
      setRunnerStatus(status.status === "fulfilled" ? status.value : null);
      if (recon.status === "fulfilled" && recon.value !== null) setLiveRecon(recon.value);
      setLastPoll(new Date().toISOString());
      setPulseKey((k) => k + 1);
    });
    let incoming: ScanJobUI[] | undefined;
    let available = false;
    const receipts = new Map<string, RequestReceipt>();
    try {
      const jobsRes = await jobsResponse;
      const data = jobsRes.ok ? await jobsRes.json() : null;
      if (Array.isArray(data?.jobs) && data.jobs.every((job: ScanJob) =>
        job && typeof job.id === "string" && (!job.program_id || job.program_id === engagementId))) {
        available = data.auto_dispatch_available === true;
        incoming = data.jobs.map((job: ScanJob) => {
          const ui = mapToUI(job);
          if (job.program_id !== engagementId) return ui;
          if (isRequestTimestamp(job.run_requested_at)) {
            receipts.set(job.id, { requestedAt: job.run_requested_at, requestId: ui.runRequestId });
          }
          const installations = localContextInstallations(job.local_context_installations, started);
          const ordinary = localContextInstallations(job.ordinary_review_installations, started);
          if (installations.length) ui.localContext = { engagementId, installations };
          if (ordinary.length) ui.ordinaryReview = { engagementId, installations: ordinary };
          const dashboard = localContextInstallations(job.dashboard_run_installations, started);
          if (dashboard.length && typeof job.dashboard_run_digest === "string" && /^[a-f0-9]{64}$/.test(job.dashboard_run_digest)
              && typeof job.dashboard_run_target === "string" && job.dashboard_run_target.length > 0) {
            ui.dashboardRun = { engagementId, installations: dashboard };
            ui.dashboardRunDigest = job.dashboard_run_digest;
            ui.dashboardRunTarget = job.dashboard_run_target;
          }
          return ui;
        });
      }
    } catch { /* auth errors surfaced by authFetch */ }

    if (jobsLoad.current !== scope) return;
    // Reconciliation can use an exact immutable receipt even after a newer
    // display result has made the rest of this snapshot stale.
    const receipt = receiptJobId ? receipts.get(receiptJobId) ?? scope.receipts.get(receiptJobId) : undefined;
    if (request < scope.applied) return receipt;
    // A newer in-flight request cannot starve this completion. A newer result
    // that already applied, including failure, cannot be replaced by it.
    scope.applied = request;
    setStatusUnknown(!incoming);
    if (incoming) {
      setAutoDispatch(available);
      scope.receipts = receipts;
      setJobs(previous => {
        const confirmed = new Map(previous.map(job => [job.id, job]));
        return incoming.map(job => {
          const prior = confirmed.get(job.id);
          // A poll may have read the job before the immutable audit receipt was recorded.
          return job.runRequestedAt === null && prior?.runRequestedAt
            ? { ...job, runRequestedAt: prior.runRequestedAt, runRequestId: prior.runRequestId } : job;
        });
      });
    } else {
      setAutoDispatch(false);
      setJobs(clearLocalContexts);
    }
    setLoading(false);

    return receipt;
  }, [authFetch, engagementId]);

  const loadProfiles = useCallback(async () => {
    try {
      const res = await authFetch(`/engagements/${engagementId}/scan-profiles`);
      if (!res.ok) return;
      const data = await res.json();
      setProfiles(Array.isArray(data?.profiles) ? data.profiles : []);
    } catch { /* profiles just stay empty */ }
  }, [authFetch, engagementId]);

  // Stored VardrGate cases — a vardrgate job references one by id, so the
  // Composer needs the list to offer a choice rather than a raw uuid field.
  const loadTestCases = useCallback(async () => {
    try {
      const res = await authFetch(`/engagements/${engagementId}/test-cases`);
      if (!res.ok) return;
      const data = await res.json();
      setTestCases(Array.isArray(data?.test_cases) ? data.test_cases : []);
    } catch { /* the picker just shows "none stored" */ }
  }, [authFetch, engagementId]);

  // Initial load
  useEffect(() => {
    jobsLoad.current = { engagementId, authFetch, request: 0, applied: 0, ancillaryApplied: 0, receipts: new Map() };
    void loadJobs();
    void loadProfiles();
    void loadTestCases();
    return () => { jobsLoad.current = null; };
  }, [authFetch, engagementId, loadJobs, loadProfiles, loadTestCases]);

  useEffect(() => {
    function handleOffline() {
      const scope = jobsLoad.current;
      if (scope) {
        scope.applied = ++scope.request;
        scope.ancillaryApplied = scope.applied;
      }
      setAutoDispatch(false);
      setStatusUnknown(true);
      setJobs(clearLocalContexts);
    }
    window.addEventListener("offline", handleOffline);
    return () => window.removeEventListener("offline", handleOffline);
  }, []);

  // SSE connection for real-time job updates
  useEffect(() => {
    if (!engagementId) return;
    let active = true;
    const ctrl = new AbortController();

    async function connectSSE() {
      try {
        const res = await authFetch(`/engagements/${engagementId}/jobs/stream`, {
          signal: ctrl.signal,
        });
        if (!res.ok || !res.body) return;
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        while (active) {
          const { done, value } = await reader.read();
          if (done) break;
          const text = decoder.decode(value);
          for (const line of text.split('\n')) {
            if (line.startsWith('data: ')) {
              try {
                const event = JSON.parse(line.slice(6));
                if (event.type === 'job_update') {
                  void loadJobs();
                }
              } catch { /* ignore malformed */ }
            }
          }
        }
      } catch {
        // Connection dropped — polling takes over
      }
      if (active) setTimeout(connectSSE, 3000);
    }

    void connectSSE();
    return () => { active = false; ctrl.abort(); };
  }, [engagementId, authFetch, loadJobs]);

  // Adaptive polling: 5s while any jobs are active, 30s when idle
  useEffect(() => {
    const hasActive = () =>
      jobsRef.current.some((j) => j.status === "pending" || j.status === "running");
    let timerId: ReturnType<typeof setTimeout>;
    function scheduleNext() {
      timerId = setTimeout(() => {
        void loadJobs();
        scheduleNext();
      }, hasActive() ? POLL_ACTIVE_MS : POLL_IDLE_MS);
    }
    scheduleNext();
    return () => clearTimeout(timerId);
  }, [loadJobs]);

  // A second click must not duplicate a request. A lost reply may follow a commit.
  async function submit(action: () => Promise<void>) {
    const scope = jobsLoad.current;
    if (!scope || scope.submitting || loading || statusUnknown) return;
    scope.submitting = true;
    setSubmitting(true);
    setIssue(null);
    try {
      await action();
    } catch {
      if (scope === jobsLoad.current) setIssue(unconfirmed);
    } finally {
      scope.submitting = false;
      if (scope === jobsLoad.current) setSubmitting(false);
    }
  }

  async function queueJob(spec: QueueSpec) {
    const contractRequired = spec.tool === "vardrgate_api_test" && spec.authorization_contract_required === true;
    const res = await authFetch(`/engagements/${engagementId}/jobs`, {
      method: "POST",
      body: JSON.stringify({
        tool_type:     spec.tool,
        target_source: spec.source,
        config:        spec.config,
        ...(autoDispatch && !contractRequired ? { auto_run: true } : {}),
        ...(contractRequired ? { authorization_contract_required: true } : {}),
      }),
    });
    if (!res.ok) {
      setIssue(await queueIssue(res));
      return;
    }
    const created: ScanJob & { warnings?: PolicyWarning[] } = await res.json();
    if (!created.id || (created.program_id && created.program_id !== engagementId)) {
      setIssue(unconfirmed);
      return;
    }
    const ui = mapToUI(created);
    // A stream refresh can arrive before this acknowledgement and already
    // contain a newer state, including a final outcome for the same job.
    setJobs(previous => previous.some(job => job.id === ui.id) ? previous : [ui, ...previous]);
    setActiveId(ui.id);
    flash(
      contractRequired
        ? `Managed job ${created.id} queued. Separate operator approval is required before execution.${created.warnings?.length ? ` Warnings: ${created.warnings.map((w) => w.message).join(" ")}` : ""}`
        : autoDispatch
          ? "Job queued for automatic execution by this installation."
        : created.warnings?.length
          ? `Job queued with warnings: ${created.warnings.map((w) => w.message).join(" ")}`
          : "Job queued. Waiting for a separate start.",
    );
  }

  // Recon pipeline, chained via depends_on. The Composer hands back the stages
  // the operator actually included, so what is shown is exactly what is queued.
  // The backend links depends_on sequentially, so a filtered list still chains.
  async function queuePipeline(stages: PipelineStage[]) {
    if (stages.length === 0) return;
    const res = await authFetch(`/engagements/${engagementId}/pipelines`, {
      method: "POST",
      body: JSON.stringify({ stages }),
    });
    if (!res.ok) {
      setIssue(await queueIssue(res, stages.map(stage => stage.tool_type)));
      return;
    }
    const receipt = await res.json();
    const rows: ScanJob[] = Array.isArray(receipt?.jobs) ? receipt.jobs : [];
    if (rows.length !== stages.length || rows.some((job, index) =>
      !job || typeof job.id !== "string" || !job.id || job.program_id !== engagementId ||
      job.tool_type !== stages[index].tool_type || job.target_source !== stages[index].target_source ||
      job.depends_on !== (index ? rows[index - 1].id : null)
    ) || new Set(rows.map(job => job.id)).size !== rows.length) {
      setIssue(unconfirmed);
      return;
    }
    await loadJobs();
    flash("Pipeline queued. Waiting for a separate start.");
  }

  async function previewJob(spec: { tool: string; source: string; config: Record<string, unknown> }): Promise<JobPreview | null> {
    try {
      const res = await authFetch(`/engagements/${engagementId}/jobs/preview`, {
        method: "POST",
        body: JSON.stringify({ tool_type: spec.tool, target_source: spec.source, config: spec.config }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null) as { detail?: string } | null;
        flash(`Preview failed${err?.detail ? `: ${err.detail}` : "."}`);
        return null;
      }
      return await res.json() as JobPreview;
    } catch { flash("Preview failed."); return null; }
  }

  async function saveProfile(spec: { tool: string; source: string; config: Record<string, unknown> }, name: string) {
    try {
      const res = await authFetch(`/engagements/${engagementId}/scan-profiles`, {
        method: "POST",
        body: JSON.stringify({ name, tool_type: spec.tool, target_source: spec.source, config: spec.config }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null) as { detail?: string } | null;
        flash(`Failed to save profile${err?.detail ? `: ${err.detail}` : "."}`);
        return;
      }
      await loadProfiles();
      flash(`Profile "${name}" saved.`);
    } catch { flash("Failed to save profile."); }
  }

  async function deleteProfile(id: string) {
    try {
      const res = await authFetch(`/engagements/${engagementId}/scan-profiles/${id}`, { method: "DELETE" });
      if (!res.ok) { flash("Failed to delete profile."); return; }
      setProfiles((p) => p.filter((x) => x.id !== id));
    } catch { flash("Failed to delete profile."); }
  }

  async function dashboardRun(id: string, binding: string, snapshotHash: string) {
    const scope = jobsLoad.current;
    if (!scope || runRequestsInFlight.has(id)) return;
    setRunRequestsInFlight(previous => new Set(previous).add(id));
    try {
      const response = await authFetch(`/engagements/${engagementId}/jobs/${id}/dashboard-run`, {
        method: "POST", body: JSON.stringify({ binding, snapshot_hash: snapshotHash }),
        headers: { "Content-Type": "application/json" },
      });
      if (jobsLoad.current !== scope) return;
      if (response.ok) {
        setJobs(previous => previous.map(job => job.id === id
          ? { ...job, dashboardRunState: "authorized", dashboardRun: undefined } : job));
      } else {
        flash("Dashboard run not authorized. Review the original job and installation.");
      }
    } catch {
      if (jobsLoad.current === scope) flash("Dashboard authorization unconfirmed. Refresh Jobs before taking further action.");
    } finally {
      if (jobsLoad.current === scope) {
        await loadJobs();
        setRunRequestsInFlight(previous => {
          const next = new Set(previous); next.delete(id); return next;
        });
      }
    }
  }

  async function requestRun(id: string) {
    const scope = jobsLoad.current;
    if (!scope || runRequestsInFlight.has(id)) return;
    function retainReceipt({ requestedAt, requestId }: RequestReceipt) {
      if (jobsLoad.current !== scope) return;
      setJobs(previous => previous.map(job =>
        job.id === id && (job.runRequestedAt === null || job.runRequestedAt === requestedAt)
          ? { ...job, runRequestedAt: requestedAt, runRequestId: job.runRequestId ?? requestId } : job));
    }
    setRunRequestsInFlight(previous => new Set(previous).add(id));
    try {
      let conflict = false;
      try {
        const response = await authFetch(`/engagements/${engagementId}/jobs/${id}/run-request`, { method: "POST" });
        conflict = response.status === 409;
        if (response.ok) {
          const receipt = await response.json();
          const requestedAt = receipt?.requested_at;
          if (receipt?.job_id === id && isRequestTimestamp(requestedAt)) {
            if (jobsLoad.current === scope) {
              retainReceipt({ requestedAt, requestId: receipt.request_id });
              void loadJobs();
            }
            return;
          }
        }
      } catch {
        // A lost reply can follow a successful audit write.
      }
      if (jobsLoad.current !== scope) return;
      const receipt = await loadJobs(id);
      if (jobsLoad.current !== scope) return;
      if (receipt) {
        retainReceipt(receipt);
      } else {
        flash(conflict ? "This job can no longer receive a run request." : "Run request unconfirmed. Refresh Jobs to check.");
      }
    } finally {
      setRunRequestsInFlight(previous => {
        const remaining = new Set(previous);
        remaining.delete(id);
        return remaining;
      });
    }
  }

  async function cancel(id: string) {
    try {
      const res = await authFetch(`/jobs/${id}`, {
        method: "PATCH",
        body: JSON.stringify({ status: "failed", error_message: "cancelled by operator" }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null) as { detail?: string } | null;
        flash(res.status >= 500 || res.status === 408
          ? "Cancellation outcome unknown for this job."
          : `Failed to cancel job${err?.detail ? `: ${err.detail}` : "."}`);
        return;
      }
      const updated: ScanJob & { execution_state?: string } = await res.json();
      if (updated.id !== id) {
        flash("Cancellation outcome unknown for this job.");
        return;
      }
      setJobs((p) => p.map((j) => (j.id === id
        ? { ...mapToUI(updated), runRequestedAt: j.runRequestedAt, runRequestId: j.runRequestId } : j)));
      if (updated.status === "running" && updated.execution_state === "cancel_requested") {
        flash("Stop requested. Awaiting Runner confirmation.");
      } else if (updated.status === "failed") {
        flash("Map reports the job as failed. Runner termination is unconfirmed.");
      } else {
        flash("Cancellation outcome unknown for this job.");
      }
    } catch { flash("Cancellation outcome unknown for this job."); }
  }

  async function retry(id: string) {
    const original = jobsRef.current.find((j) => j.id === id);
    if (!original) return;
    try {
      const res = await authFetch(`/engagements/${engagementId}/jobs`, {
        method: "POST",
        body: JSON.stringify({
          tool_type:     original.tool,
          target_source: original.source,
          config:        original.config,
          ...(original.requiresManagedAuthorization ? { authorization_contract_required: true } : {}),
          ...(autoDispatch && !original.requiresManagedAuthorization ? { auto_run: true } : {}),
        }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => null) as { detail?: string } | null;
        flash(`Failed to re-queue job${err?.detail ? `: ${err.detail}` : "."}`);
        return;
      }
      const created: ScanJob = await res.json();
      const ui = mapToUI(created);
      setJobs((p) => [ui, ...p]);
      setActiveId(ui.id);
      flash(original.requiresManagedAuthorization ? "New managed job queued. A fresh approval is required."
        : autoDispatch ? "New job queued for automatic execution." : "Job re-queued.");
    } catch { flash("Failed to re-queue job."); }
  }

  async function deleteJob(id: string) {
    try {
      const res = await authFetch(`/jobs/${id}`, { method: "DELETE" });
      if (!res.ok) {
        const err = await res.json().catch(() => null) as { detail?: string } | null;
        flash(`Failed to delete job${err?.detail ? `: ${err.detail}` : "."}`);
        return;
      }
      setJobs((p) => p.filter((j) => j.id !== id));
      if (activeId === id) setActiveId(null);
      flash("Job deleted.");
    } catch { flash("Failed to delete job."); }
  }

  async function copyLegacyRunCommand() {
    if (legacyPendingCount === 0) return;
    const summary = `${legacyPendingCount} legacy job${legacyPendingCount === 1 ? "" : "s"} pending.`;
    try {
      await navigator.clipboard.writeText("vardrrunner jobs run");
      flash(`${summary} Copied \`vardrrunner jobs run\` for your runner machine.`);
    } catch {
      flash(`${summary} Failed to copy the command. Copy \`vardrrunner jobs run\` manually.`);
    }
  }

  const sorted       = [...jobs].sort((a, b) => new Date(b.queuedAt).getTime() - new Date(a.queuedAt).getTime());
  const activeJob    = jobs.find((j) => j.id === activeId) ?? null;
  const pendingJobs = jobs.filter((j) => j.status === "pending");
  const legacyPendingCount = pendingJobs.filter((j) =>
    !j.requiresManagedAuthorization && !j.dashboardRunState && !j.runRequestedAt).length;
  const runningCount = jobs.filter((j) => j.status === "running").length;
  const busy         = runningCount > 0;

  return (
    <div className="space-y-5">
      {!hideHeader && (
        <div className="border-b border-[#2e2e2e] pb-5">
          <div className="flex items-center gap-2.5">
            <h2 className="text-2xl font-bold tracking-tight text-[#f1f5f9]">Scan Jobs</h2>
            <span className="rounded border border-[#2e2e2e] px-2 py-0.5 font-mono text-[10px] uppercase tracking-widest text-muted">
              orchestration
            </span>
          </div>
          <p className="mt-1.5 text-sm text-muted">
            Dispatch recon &amp; scan jobs to VardrRunner on your machine — results stream back into VardrMap.
          </p>
        </div>
      )}

      <ToastBanner msg={toast} accent={ACCENT} />

      <Bridge
        accent={ACCENT}
        runnerOnline={runnerOnline}
        runnerStatus={currentRunnerStatus}
        lastPoll={lastPoll}
        queueDepth={pendingJobs.length}
        runningCount={runningCount}
        busy={busy}
        pulseKey={pulseKey}
        collapsed={prefs.collapsed}
        onRefreshRunner={() => { void loadJobs(); }}
        onToggleCollapse={() => pref("collapsed", !prefs.collapsed)}
        onSetupRunner={() => navigate("settings")}
      />

      {statusUnknown ? (
        <div role="status" className="rounded-lg border border-amber-400/40 p-3 text-sm text-amber-200">
          Status unknown. The job board shows the last available records.
          <button className="ml-3 underline" onClick={() => void loadJobs()}>Refresh status</button>
        </div>
      ) : <Telemetry jobs={jobs} accent={ACCENT} />}

      <div className="grid gap-5 xl:grid-cols-[320px_1fr]">
        <div className="space-y-5">
          <Composer
            key={`${defaultTool ?? ""}:${prefillEpoch ?? 0}`}
            accent={ACCENT}
            autoDispatch={autoDispatch}
            submitting={submitting}
            issue={issue}
            dismissIssue={() => setIssue(null)}
            unavailable={loading ? "Checking job availability…"
              : statusUnknown ? "Refresh status before submitting."
              : selectedEngagement?.my_role === "viewer" ? "You have view-only access to this engagement."
              : selectedEngagement?.stop_work_at ? "Stop-work is active for this engagement."
              : selectedEngagement && !scopeCount ? "Add an in-scope asset in Scope before submitting."
              : null}
            onQueue={spec => void submit(() => queueJob(spec))}
            onPipeline={stages => void submit(() => queuePipeline(stages))}
            onPreview={previewJob}
            profiles={profiles}
            testCases={testCases}
            onSaveProfile={saveProfile}
            onDeleteProfile={deleteProfile}
            maxRequestRate={selectedEngagement?.max_request_rate ?? null}
            toolsOpen={prefs.toolsOpen}
            onToolsOpenChange={(open) => pref("toolsOpen", open)}
            scopeCount={scopeCount}
            reconCount={reconCount}
            programName={programName}
            initialTool={defaultTool}
          />
        </div>

        <div className="space-y-5">
          {loading ? (
            <div className="flex min-h-[160px] items-center gap-2 rounded-2xl border border-[#2e2e2e] bg-[#1a1a1a] px-6 font-mono text-sm text-muted">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full" style={{ backgroundColor: ACCENT }} />
              loading jobs…
            </div>
          ) : (
            <JobBoard
              jobs={sorted}
              accent={ACCENT}
              nowMs={statusNow}
              view={prefs.view}
              onViewChange={(v) => pref("view", v)}
              activeId={activeId}
              onSelect={(id) => { setActiveId(id); pref("showTerminal", true); }}
              onDelete={deleteJob}
              onCopyLegacyRunCommand={copyLegacyRunCommand}
              legacyPendingCount={statusUnknown ? 0 : legacyPendingCount}
            />
          )}

          {!loading && activeJob?.tool === "vardrgate_api_test" && <GateAssessmentPanel key={activeJob.id} engagementId={engagementId} job={activeJob} />}

          {!loading && (prefs.showTerminal ? (
            <Terminal
              job={activeJob}
              engagementId={engagementId}
              statusClock={statusClock}
              accent={ACCENT}
              onClose={() => pref("showTerminal", false)}
              onRetry={retry}
              onCancel={cancel}
              onRequestRun={requestRun}
              onDashboardRun={dashboardRun}
              runRequestInFlight={activeJob !== null && runRequestsInFlight.has(activeJob.id)}
              onDelete={deleteJob}
            />
          ) : (
            <button
              onClick={() => pref("showTerminal", true)}
              className="flex w-full items-center justify-center gap-2 rounded-2xl border border-dashed border-[#2e2e2e] py-3 font-mono text-[11px] text-muted transition hover:border-[#3a3a3a] hover:text-muted-hover">
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
                <polyline points="4 17 10 11 4 5" /><line x1="12" y1="19" x2="20" y2="19" />
              </svg>
              show terminal
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
