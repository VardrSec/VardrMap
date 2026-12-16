"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { JobEvent, ScanJobUI, LogLine } from "../../types";
import { SessionExpiredError, useAppContext } from "../../context/AppContext";
import { TOOLS, fmtClock, fmtDur } from "./mockData";
import { browserOffline, localContextInstallations, localContextIsCurrent, readClientClock, type ClientClock, type LocalContextInstallation } from "../../lib/localContext";
import ManagedApprovalStages from "./ManagedApprovalStages";

const LINE_COLOR: Record<string, string> = {
  sys:  "#7f849c",
  info: "#89b4fa",
  out:  "var(--color-muted)",
  ok:   "#a6e3a1",
  warn: "#f9e2af",
  err:  "#f87171",
};
const SEV_COLOR: Record<string, string> = {
  critical: "#f38ba8",
  high:     "#fab387",
  medium:   "#f9e2af",
  low:      "#89b4fa",
  info:     "#74c7ec",
};

const PREFIX: Record<string, string> = {
  sys: "›", hit: "✶", err: "✗", ok: "✓",
};

function eventToLogLine(e: JobEvent): LogLine {
  switch (e.kind) {
    case "started":          return { kind: "sys",  text: e.text || "runner claimed job" };
    case "targets_resolved": return { kind: "info", text: e.text };
    case "running":          return { kind: "info", text: e.text };
    case "uploaded":         return { kind: "ok",   text: e.text };
    case "done":             return { kind: "ok",   text: e.text || "job complete" };
    case "failed":           return { kind: "err",  text: e.text };
    default:                 return { kind: "out",  text: e.text };
  }
}

type TerminalLogLine = LogLine & { createdAt?: string | null };

function LogLineRow({ line }: { line: TerminalLogLine }) {
  const createdAt = line.createdAt;
  // Map stores job event times in UTC and may omit the offset when serializing them.
  const eventTime = createdAt
    ? new Date(/(?:Z|[+-]\d{2}:\d{2})$/i.test(createdAt) ? createdAt : `${createdAt}Z`)
    : null;
  const timestamp = eventTime && Number.isFinite(eventTime.getTime()) ? eventTime.toISOString() : null;
  const color = line.kind === "hit"
    ? (SEV_COLOR[line.sev ?? ""] || "#fab387")
    : LINE_COLOR[line.kind] || "var(--color-muted)";
  const prefix = PREFIX[line.kind] || "·";
  return (
    <div className="flex gap-2 leading-relaxed">
      {timestamp && (
        <time className="shrink-0 font-mono text-xs text-muted" dateTime={timestamp}>
          {timestamp.slice(0, 19).replace("T", " ")} UTC
        </time>
      )}
      <span className="select-none" style={{ color }}>{prefix}</span>
      <span style={{ color, whiteSpace: "pre-wrap", wordBreak: "break-word" }}>{line.text}</span>
    </div>
  );
}

function ToolGlyph({ tool, color }: { tool: string; color: string }) {
  return (
    <span className="font-mono text-base leading-none" style={{ color }}>
      {TOOLS[tool]?.glyph || "◆"}
    </span>
  );
}

const RECEIPT_UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;

function CopyJobId({ jobId }: { jobId: string }) {
  const [message, setMessage] = useState("");

  async function copy() {
    try {
      await navigator.clipboard.writeText(jobId);
      setMessage("Job ID copied.");
    } catch {
      setMessage("Could not copy the job ID. Select it to copy manually.");
    }
  }

  return (
    <div className="flex flex-wrap items-baseline gap-x-2">
      <code className="select-all break-all">{jobId}</code>
      <button className="underline" onClick={copy}>Copy job ID</button>
      <span role="status" className="text-muted">{message}</span>
    </div>
  );
}

const EXECUTION_REFRESH_MS = 3000;
const EXECUTION_TIMEOUT_MS = 5000;
const UNCONFIRMED = "Execution outcome uncertain. Runner termination is unconfirmed.";
const EXECUTION_STATUS = {
  active: "Runner holds an active execution lease.",
  cancel_requested: "Stop requested. Awaiting Runner confirmation.",
  cancelled: "Runner confirmed termination.",
  uncertain: UNCONFIRMED,
  completed: "Runner reported completion.",
  failed: "Runner reported failure.",
} as const;

type ExecutionState = keyof typeof EXECUTION_STATUS;
type ExecutionObservation = {
  state: ExecutionState;
  checkedAt: string;
  attemptId: string | null;
  installations: string[];
  ordinary: LocalContextInstallation | null;
  queueClaim: { requestId: string; runId: string } | null;
  ordinaryStopConfirmed: boolean;
  failedStopConfirmed: boolean;
  terminal: boolean;
};
type ExecutionView = {
  observation: ExecutionObservation | null;
  fault: { text: string; uncertain: boolean } | null;
};
type OrdinaryExecution = {
  binding: string;
  run_id: string;
  association_sha256: string;
};

function ExecutionStatus({ jobId, engagementId, requestId, ordinaryFullRequest, statusClock }: {
  jobId: string; engagementId: string; requestId?: string; ordinaryFullRequest: boolean; statusClock: ClientClock;
}) {
  const { authFetch } = useAppContext();
  const [checking, setChecking] = useState(false);
  const [{ observation, fault }, setView] = useState<ExecutionView>({ observation: null, fault: null });
  const pending = useRef<AbortController | null>(null);
  const originalExecution = useRef<OrdinaryExecution | null>(null);
  const checked = useRef(false);

  const reportFault = useCallback((text: string, uncertain = false) => {
    setView(previous => ({
      observation: uncertain && previous.observation?.terminal ? previous.observation : null,
      fault: { text, uncertain },
    }));
  }, []);

  const cancelCheck = useCallback(() => {
    const request = pending.current;
    pending.current = null;
    request?.abort();
  }, []);

  useEffect(() => {
    function offline() {
      cancelCheck();
      setChecking(false);
      reportFault("Browser connection lost.", true);
    }
    window.addEventListener("offline", offline);
    return () => {
      window.removeEventListener("offline", offline);
      cancelCheck();
    };
  }, [cancelCheck, reportFault]);

  const check = useCallback(async () => {
    if (pending.current) return;
    checked.current = true;
    if (browserOffline()) {
      reportFault("Browser connection unavailable.", true);
      return;
    }
    const request = new AbortController();
    pending.current = request;
    setChecking(true);
    const started = readClientClock();
    const timeout = setTimeout(() => {
      if (pending.current !== request) return;
      cancelCheck();
      setChecking(false);
      reportFault("Map did not confirm execution status before the check timed out.", true);
    }, EXECUTION_TIMEOUT_MS);
    request.signal.addEventListener("abort", () => clearTimeout(timeout), { once: true });

    try {
      const res = await authFetch(`/jobs/${jobId}/execution`, { cache: "no-store", signal: request.signal });
      if (pending.current !== request) return;
      if (!res.ok) {
        if (res.status === 403) reportFault("Access to the execution receipt was denied.");
        else if (res.status === 404) reportFault("No execution receipt available for this job.");
        else reportFault(`Map could not provide the execution receipt (HTTP ${res.status}).`, res.status >= 500);
        return;
      }
      const receipt = await res.json();
      if (pending.current !== request) return;
      if (receipt?.job_id !== jobId || typeof receipt.state !== "string" || !Object.hasOwn(EXECUTION_STATUS, receipt.state)
          || receipt.termination_confirmed !== (receipt.state === "cancelled")) {
        reportFault("Execution status unavailable. Map returned an invalid receipt.");
        return;
      }
      const state = receipt.state as ExecutionState;
      const terminal = state === "failed" || state === "completed" || state === "cancelled";
      const full = process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION === "full";
      const attemptId = typeof receipt.managed_attempt_id === "string" && RECEIPT_UUID.test(receipt.managed_attempt_id)
        ? receipt.managed_attempt_id : null;
      const execution = receipt.ordinary_execution;
      const stop = receipt.stop;
      const original = originalExecution.current;
      if ((execution !== undefined || stop !== undefined || original !== null)
          && (!ordinaryFullRequest || attemptId || receipt.ordinary_claim_observed === true
            || !requestId || !RECEIPT_UUID.test(requestId) || execution?.request_id !== requestId
            || execution.job_id !== jobId || execution.engagement_id !== engagementId
            || typeof execution.binding !== "string" || !/^[0-9a-f]{64}$/.test(execution.binding)
            || typeof execution.run_id !== "string" || !/^[0-9a-f]{32}$/.test(execution.run_id)
            || typeof execution.association_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(execution.association_sha256)
            || (original !== null && (execution.binding !== original.binding || execution.run_id !== original.run_id
              || execution.association_sha256 !== original.association_sha256)))) {
        reportFault("Map returned a different Ordinary execution receipt.", true);
        return;
      }
      const ordinaryStopConfirmed = execution !== undefined && stop?.run_id === execution.run_id
        && stop.association_sha256 === execution.association_sha256
        && stop.outcome === state && (state === "cancelled" || state === "failed")
        && typeof stop.reason === "string" && stop.reason.length > 0 && stop.reason.length <= 128;
      if ((ordinaryFullRequest && state === "cancelled" && !ordinaryStopConfirmed)
          || (stop !== undefined && !ordinaryStopConfirmed)) {
        reportFault("Map did not provide a matching Ordinary Stop receipt.", true);
        return;
      }
      if (execution !== undefined) {
        originalExecution.current = execution;
      }
      let queueClaim: ExecutionObservation["queueClaim"] = null;
      const verification = receipt.ordinary_evidence_verification;
      if ((receipt.ordinary_claim_observed === true && verification !== "local-journal-v1")
          || (verification !== undefined && receipt.ordinary_claim_observed !== true)) {
        reportFault("Execution status unavailable. Map returned an invalid queue claim receipt.");
        return;
      }
      if (receipt.ordinary_claim_observed === true) {
        if (attemptId || !["uncertain", "failed", "completed"].includes(state)
            || !requestId || receipt.ordinary_request_id !== requestId || !RECEIPT_UUID.test(requestId)
            || typeof receipt.ordinary_run_id !== "string" || !/^[0-9a-f]{32}$/.test(receipt.ordinary_run_id)) {
          reportFault("Execution status unavailable. Map returned an invalid queue claim receipt.");
          return;
        }
        queueClaim = { requestId: receipt.ordinary_request_id, runId: receipt.ordinary_run_id };
      } else if (execution !== undefined) {
        queueClaim = { requestId: execution.request_id, runId: execution.run_id };
      }
      let installations: string[] = [];
      let ordinary: LocalContextInstallation | null = null;
      if (full && RECEIPT_UUID.test(jobId)) {
        const recovery = receipt.journal_recovery;
        if (attemptId && recovery?.engagement_id === engagementId
            && typeof recovery.association_sha256 === "string" && /^[0-9a-f]{64}$/.test(recovery.association_sha256)
            && Array.isArray(recovery.installations)) {
          installations = recovery.installations.filter(
            (binding: unknown) => typeof binding === "string" && /^[0-9a-f]{64}$/.test(binding));
        } else if (!attemptId && terminal && RECEIPT_UUID.test(engagementId)) {
          const association = receipt.ordinary_journal_recovery;
          if (association?.job_id === jobId && association.engagement_id === engagementId
              && (receipt.ordinary_request_id === undefined || (requestId && receipt.ordinary_request_id === requestId))
              && (!queueClaim || association.run_id === queueClaim.runId)
              && (execution === undefined || (association.binding === execution.binding
                && association.association_sha256 === execution.association_sha256))
              && typeof association.run_id === "string" && /^[0-9a-f]{32}$/.test(association.run_id)
              && typeof association.association_sha256 === "string" && /^[0-9a-f]{64}$/.test(association.association_sha256)) {
            ordinary = localContextInstallations([association], started)[0] ?? null;
          }
        }
      }
      const managedStop = receipt.managed_stop;
      const failedStopConfirmed = state === "failed" && attemptId !== null
        && managedStop?.outcome === "failed" && managedStop.termination_confirmed === true
        && managedStop.job_id === jobId && managedStop.engagement_id === engagementId && managedStop.attempt_id === attemptId;
      setView({
        observation: { state, checkedAt: new Date().toLocaleString(), attemptId, installations, ordinary, queueClaim,
                       ordinaryStopConfirmed, failedStopConfirmed: failedStopConfirmed || (state === "failed" && ordinaryStopConfirmed),
                       terminal },
        fault: null,
      });
    } catch (error) {
      if (pending.current !== request) return;
      if (error instanceof SessionExpiredError) reportFault("Sign in again to check execution status.");
      else if (error instanceof TypeError) reportFault("Could not reach Map to check execution status.", true);
      else reportFault("Execution status unavailable.");
    } finally {
      clearTimeout(timeout);
      if (pending.current === request) {
        pending.current = null;
        setChecking(false);
      }
    }
  }, [authFetch, cancelCheck, engagementId, jobId, ordinaryFullRequest, requestId, reportFault]);

  useEffect(() => {
    if (!ordinaryFullRequest) return;
    function online() {
      if (checked.current) void check();
    }
    window.addEventListener("online", online);
    return () => window.removeEventListener("online", online);
  }, [check, ordinaryFullRequest]);

  useEffect(() => {
    if (observation?.terminal || browserOffline()) return;
    if (observation?.state === "uncertain" || !observation) {
      // A Runner-to-Map outage can resolve while the browser stays online.
      if (!originalExecution.current || (!observation && !fault?.uncertain)) return;
    }
    const next = setTimeout(() => void check(), EXECUTION_REFRESH_MS);
    return () => clearTimeout(next);
  }, [check, fault, observation]);

  const online = !browserOffline() && !fault;
  const ordinary = observation?.ordinary;
  const canRecover = ordinary && online && localContextIsCurrent(ordinary, statusClock);

  return (
    <div className="border-b border-[#2e2e2e] px-4 py-2 text-xs text-muted">
      <button className="underline" disabled={checking} onClick={() => void check()}>
        {checking ? "Checking execution status…" : "Check execution status"}
      </button>
      {(observation || fault) && <p role="status">
        {observation && <>{observation.state === "cancelled" && observation.ordinaryStopConfirmed
          ? "Stopped. Runner confirmed termination of the original run."
          : EXECUTION_STATUS[observation.state]} Checked {observation.checkedAt}.
          {observation.failedStopConfirmed && <span className="block">Termination confirmed.</span>}
          {observation.queueClaim && <span className="block break-all">
            Jobs request <code>{observation.queueClaim.requestId}</code>
            <span className="block">Reported run <code>{observation.queueClaim.runId}</code></span>
          </span>}
          {observation.attemptId && <span className="block break-all">Managed attempt <code>{observation.attemptId}</code></span>}
        </>}
        {fault && <span className="block">
          {fault.uncertain && !observation && `${UNCONFIRMED} `}{fault.text}
        </span>}
      </p>}
      {observation && online && process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION === "full"
        && observation.installations.length === 0 && !canRecover && (
        <p>Local evidence recovery is unavailable. Map has no recovery binding for this attempt.</p>
      )}
      {canRecover && <a className="block underline"
        href={`vardrsec-contact-${ordinary.binding}:ordinary-recover/${engagementId}/${jobId}`}
        onClick={event => {
          if (browserOffline() || !localContextIsCurrent(ordinary, readClientClock())) event.preventDefault();
        }}>
        {observation?.queueClaim ? "Check original evidence" : "Recover evidence"} on installation {ordinary.binding.slice(0, 12)}
      </a>}
      {observation && online && observation.installations.length > 0 && <>
        {!observation.terminal && <p>Map has no terminal receipt. Local evidence stays held until Runner records a terminal outcome.</p>}
        {observation.installations.map(binding => <a key={binding} className="block underline"
          href={`vardrsec-contact-${binding}:recover/${jobId}/${observation.attemptId}`}
          onClick={event => { if (browserOffline()) event.preventDefault(); }}>
          Check local evidence on installation {binding.slice(0, 12)}
        </a>)}
      </>}
    </div>
  );
}

const POLL_MS = 3000;

type TerminalProps = {
  job: ScanJobUI | null;
  engagementId: string;
  statusClock: ClientClock;
  accent: string;
  onClose: () => void;
  onRetry: (id: string) => void;
  onCancel: (id: string) => void;
  onRequestRun: (id: string) => void;
  onDashboardRun?: (id: string, binding: string, snapshotHash: string) => void;
  runRequestInFlight: boolean;
  onDelete: (id: string) => void;
};

const TOOL_TO_REVIEW_TAB: Record<string, string> = {
  subfinder: "recon",
  ffuf:      "recon",
  httpx:     "recon",
  nuclei:    "scans",
  dalfox:    "scans",
  naabu:     "services",
  nmap:      "services", // jobs queued before Nmap left the supported toolkit
};

export default function Terminal({
  job, engagementId, statusClock, accent, onClose, onRetry, onCancel, onRequestRun, onDashboardRun, runRequestInFlight, onDelete,
}: TerminalProps) {
  const { authFetch, navigate, dispatch } = useAppContext();
  // Cache tagged with jobId — stale cache from a previous job never renders
  const [eventsCache, setEventsCache] = useState<{ jobId: string; events: JobEvent[] } | null>(null);
  const scrollRef = useRef<HTMLDivElement>(null);

  const jobId     = job?.id     ?? null;
  const jobStatus = job?.status ?? null;

  const fetchEvents = useCallback(async () => {
    if (!jobId) return;
    try {
      const res = await authFetch(`/jobs/${jobId}/events`);
      if (res.ok) {
        const data = await res.json() as { events?: JobEvent[] };
        setEventsCache({ jobId, events: data.events ?? [] });
      }
    } catch { /* ignore */ }
  }, [jobId, authFetch]);

  useEffect(() => {
    // Use timers so fetchEvents (which calls setState) is never called
    // synchronously in the effect body — avoids react-hooks/set-state-in-effect
    const initTid = setTimeout(() => { void fetchEvents(); }, 0);
    const isActive = jobId && (jobStatus === "pending" || jobStatus === "running");
    const pollTid  = isActive ? setInterval(() => { void fetchEvents(); }, POLL_MS) : undefined;
    return () => {
      clearTimeout(initTid);
      if (pollTid !== undefined) clearInterval(pollTid);
    };
  }, [jobId, jobStatus, fetchEvents]);

  // Only use cached events when they belong to the currently selected job
  const events = eventsCache?.jobId === jobId ? eventsCache.events : [];
  const lines: TerminalLogLine[] = events.length > 0
    ? events.map(event => ({ ...eventToLogLine(event), createdAt: event.created_at }))
    : (job?.log ?? []);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [lines.length, jobId]);

  if (!job) {
    return (
      <div className="flex min-h-[420px] flex-col items-center justify-center rounded-2xl border border-dashed border-[#2e2e2e] bg-[#1a1a1a] p-8 text-center">
        <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#2e2e2e] bg-[#161616] font-mono text-lg text-[#3a3a3a]">
          ⌥
        </div>
        <p className="mt-3 text-sm text-muted">Select a job to inspect its live output</p>
        <p className="mt-1 font-mono text-[11px] text-[#3a3a3a]">running jobs stream here in real time</p>
      </div>
    );
  }

  const tool = TOOLS[job.tool];
  const localReview = job.localReview;
  const reviewInstallations = localReview?.installations.filter(
    binding => typeof binding === "string" && /^[0-9a-f]{64}$/.test(binding)) ?? [];
  const canOpenLocalLink = !browserOffline() && RECEIPT_UUID.test(job.id) && RECEIPT_UUID.test(engagementId);
  const contextInstallations = canOpenLocalLink && job.localContext?.engagementId === engagementId
    ? job.localContext.installations.filter(installation => localContextIsCurrent(installation, statusClock))
    : [];
  const ordinaryInstallations = canOpenLocalLink && job.ordinaryReview?.engagementId === engagementId
    ? job.ordinaryReview.installations.filter(installation => localContextIsCurrent(installation, statusClock))
    : [];
  const dashboardInstallations = canOpenLocalLink && job.dashboardRun?.engagementId === engagementId
    ? job.dashboardRun.installations.filter(installation => localContextIsCurrent(installation, statusClock))
    : [];
  const isFull = process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION === "full";
  const isManagedGate = isFull && job.tool === "vardrgate_api_test" && job.requiresManagedAuthorization;
  const statusColor =
    job.status === "running" ? accent :
    job.status === "done"    ? "#a6e3a1" :
    job.status === "failed"  ? "#f87171" : "#94a3b8";

  return (
    <div className="flex flex-col overflow-hidden rounded-2xl border border-[#2e2e2e] bg-[#0d0d0d]">
      {/* header */}
      <div className="flex items-center gap-3 border-b border-[#2e2e2e] bg-[#1a1a1a] px-4 py-3">
        <ToolGlyph tool={job.tool} color={statusColor} />
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <span className="font-mono text-sm font-semibold text-[#f1f5f9]">{tool?.label || job.tool}</span>
            {!isManagedGate && <span className="font-mono text-[11px] text-[#3a3a3a]">{job.id}</span>}
          </div>
          <div className="font-mono text-[10px] text-muted">{job.source}{job.targets !== null && ` · ${job.targets} targets`}</div>
        </div>
        <span className="ml-auto flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] uppercase tracking-widest"
          style={{ color: statusColor, borderColor: `${statusColor}55` }}>
          {job.status === "running" && (
            <span className="h-1.5 w-1.5 animate-pulse rounded-full" style={{ backgroundColor: statusColor }} />
          )}
          {job.status}
        </span>
        <button onClick={onClose}
          className="rounded p-1 text-muted transition hover:bg-[#2e2e2e] hover:text-[#f1f5f9]"
          title="Close">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
            <path d="M18 6 6 18M6 6l12 12" />
          </svg>
        </button>
      </div>
      {isManagedGate && (
        <div className="border-b border-[#2e2e2e] px-4 py-2 text-xs">
          <CopyJobId key={job.id} jobId={job.id} />
          {job.status === "pending" && !job.managedApproval && !localReview && (
            <p>The local owner can check approval and local authorization on the installation using this job ID.</p>
          )}
        </div>
      )}
      {isManagedGate && job.status === "pending" && (
        <ManagedApprovalStages
          approval={job.managedApproval}
          unsignedReview={localReview && !job.managedApproval && RECEIPT_UUID.test(job.id)
            && localReview.engagementId === engagementId && RECEIPT_UUID.test(engagementId) ? <>
              {localReview.disabled && <p>Managed review is disabled on this Map installation.</p>}
              {!localReview.disabled && reviewInstallations.length === 0 && <p>No active installation contact is recorded for this account.</p>}
              {!localReview.disabled && reviewInstallations.map(binding => <a key={binding} className="block underline"
                  href={`vardrsec-contact-${binding}:review/${engagementId}/${job.id}`}>
                  Open unsigned review on installation {binding.slice(0, 12)}
                </a>)}
            </> : undefined}
          approvalCheck={contextInstallations.map(installation => (
            <a key={installation.binding} className="block underline"
               href={`vardrsec-contact-${installation.binding}:context/${engagementId}/${job.id}`}
               onClick={event => {
                 if (browserOffline() || !localContextIsCurrent(installation, readClientClock())) event.preventDefault();
               }}>
              Check local job status on installation {installation.binding.slice(0, 12)}
            </a>
          ))}
        />
      )}
      {isFull && (dashboardInstallations.length > 0 || job.dashboardRunState) && (
        <div className="border-b border-[#2e2e2e] px-4 py-2 text-xs">
          {job.dashboardRunState ? (
            <p>{job.status !== "pending" ? "Dashboard-authorized run." :
                job.dashboardRunState === "expired" ? "Authorization expired. Inspect the original job; do not replay it." :
                job.dashboardRunState === "held" ? "Launch unconfirmed. Inspect the original job; do not replay it." :
                job.dashboardRunState === "dispatched" ? "Handed to installation. Waiting for confirmed execution." :
                "Authorized. Waiting for the installation to accept this job."}</p>
          ) : job.status === "pending" && <>
            <p>Selected target: {job.dashboardRunTarget}</p>
            {dashboardInstallations.map(installation => (
            <button key={installation.binding} className="mr-3 underline" disabled={runRequestInFlight}
              onClick={() => {
                if (!browserOffline() && localContextIsCurrent(installation, readClientClock())) {
                  if (job.dashboardRunDigest) onDashboardRun?.(job.id, installation.binding, job.dashboardRunDigest);
                }
              }}>
              {runRequestInFlight ? "Authorizing…" : dashboardInstallations.length === 1 ? "Run" : `Run on ${installation.binding.slice(0, 12)}`}
            </button>
          ))}</>}
        </div>
      )}
      {isFull && !job.dashboardRunState && dashboardInstallations.length === 0 && job.runRequestedAt !== undefined && (
        <div className="border-b border-[#2e2e2e] px-4 py-2 text-xs">
          {job.runRequestedAt ? <p>Run requested {new Date(job.runRequestedAt).toLocaleString()}.</p> :
            job.status === "pending" && (
              <button className="mr-3 underline" disabled={runRequestInFlight} onClick={() => onRequestRun(job.id)}>
                {runRequestInFlight ? "Recording run request…" : "Request run"}
              </button>
            )}
          <span>Map records this request for audit. Approval and launch take place on the installation.</span>
          {!job.requiresManagedAuthorization && job.status === "pending" && job.runRequestedAt && ordinaryInstallations.map(installation => (
            <a key={installation.binding} className="block underline"
               href={`vardrsec-contact-${installation.binding}:ordinary-review/${engagementId}/${job.id}`}
               onClick={event => {
                 if (browserOffline() || !localContextIsCurrent(installation, readClientClock())) event.preventDefault();
               }}>
              Review run request on installation {installation.binding.slice(0, 12)}
            </a>
          ))}
        </div>
      )}
      <ExecutionStatus key={`${engagementId}/${job.id}/${job.runRequestId ?? ""}`} jobId={job.id}
        engagementId={engagementId} requestId={job.runRequestId} statusClock={statusClock}
        ordinaryFullRequest={isFull && !isManagedGate && Boolean(job.runRequestId)} />

      {job.progress !== null && <div className="flex items-center gap-3 border-b border-[#2e2e2e] bg-[#161616] px-4 py-2">
        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#2e2e2e]">
          <div className="h-full rounded-full transition-all duration-300"
            style={{ width: `${job.progress}%`, backgroundColor: statusColor }} />
        </div>
        <span className="font-mono text-[11px] tabular-nums" style={{ color: statusColor }}>{job.progress}%</span>
        {job.status === "done" && (
          <span className="font-mono text-[11px] text-[#a6e3a1]">{job.yield !== null && `${job.yield} ${job.yieldKind} · `}{fmtDur(job.durationMs)}</span>
        )}
        {job.status === "running" && (
          <span className="font-mono text-[11px] text-muted">live</span>
        )}
      </div>}

      {/* console */}
      <div
        ref={scrollRef}
        className="jobs-scroll flex-1 overflow-auto px-4 py-3 font-mono text-[12px] leading-relaxed"
        style={{ maxHeight: 360, minHeight: 240 }}
      >
        {lines.length === 0 ? (
          <div className="flex items-center gap-2 text-muted">
            {isManagedGate || job.status !== "pending" ? "No Runner output has been recorded for this job." : (
              <>
                <span className="h-1.5 w-1.5 animate-pulse rounded-full" style={{ backgroundColor: accent }} />
                waiting for runner to claim job…
              </>
            )}
          </div>
        ) : (
          lines.map((l, i) => <LogLineRow key={i} line={l} />)
        )}
        {job.status === "running" && lines.length > 0 && (
          <div className="mt-0.5 flex items-center gap-1">
            <span className="text-muted">›</span>
            <span className="inline-block h-3.5 w-2 animate-pulse" style={{ backgroundColor: accent }} />
          </div>
        )}
      </div>

      {/* footer */}
      <div className="flex items-center gap-2 border-t border-[#2e2e2e] bg-[#1a1a1a] px-4 py-2.5">
        <span className="font-mono text-[10px] text-muted">queued {fmtClock(job.queuedAt)}</span>
        {job.error && (
          <span className="truncate font-mono text-[10px] text-[#f87171]">{job.error}</span>
        )}
        <div className="ml-auto flex gap-2">
          {job.status === "running" && (
            <button onClick={() => onCancel(job.id)}
              className="rounded-md border border-[#3a3a3a] px-3 py-1 font-mono text-[11px] text-[#94a3b8] transition hover:border-[#f87171]/50 hover:text-[#f87171]">
              cancel
            </button>
          )}
          {(job.status === "failed" || job.status === "done") && (
            <button onClick={() => onRetry(job.id)}
              className="rounded-md border px-3 py-1 font-mono text-[11px] transition"
              style={{ borderColor: `${accent}55`, color: accent }}>
              {job.requiresManagedAuthorization ? "Queue for fresh approval" : "re-queue"}
            </button>
          )}
          {job.status === "done" && TOOL_TO_REVIEW_TAB[job.tool] && (
            <button
              onClick={() => {
                const tab = TOOL_TO_REVIEW_TAB[job.tool] as "recon" | "scans" | "manual" | "services";
                dispatch({ type: "NAVIGATE_TO_REVIEW", tab, jobId: job.id });
                navigate("review");
              }}
              className="rounded-md border border-[#a6e3a1]/30 px-3 py-1 font-mono text-[11px] text-[#a6e3a1] transition hover:border-[#a6e3a1]/60"
              title="Show only the results this job produced">
              → View results
            </button>
          )}
          <button onClick={() => onDelete(job.id)}
            className="rounded-md border border-[#3a3a3a] px-3 py-1 font-mono text-[11px] text-muted transition hover:border-[#f87171]/50 hover:text-[#f87171]"
            title={job.status === "running" ? "Force-delete stuck job" : "Delete job"}>
            delete
          </button>
        </div>
      </div>
    </div>
  );
}
