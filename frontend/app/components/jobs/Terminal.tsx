"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { JobEvent, ScanJobUI, LogLine } from "../../types";
import { SessionExpiredError, useAppContext } from "../../context/AppContext";
import { TOOLS, fmtClock, fmtDur } from "./mockData";
import { browserOffline, localContextIsCurrent, readClientClock, type ClientClock } from "../../lib/localContext";

const APPROVAL_STATUS = {
  registered: "Map has a signed approval registered for this job.",
  revoked: "The signed approval for this job was revoked.",
  expired: "The signed approval window for this job has expired.",
  upcoming: "The signed approval window for this job has not opened.",
  issued: "Map already issued an execution contract for this job.",
  consumed: "The execution contract for this job has already been consumed.",
  unavailable: "Map could not verify the linked approval for this job.",
};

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

function LogLineRow({ line }: { line: LogLine }) {
  const color = line.kind === "hit"
    ? (SEV_COLOR[line.sev ?? ""] || "#fab387")
    : LINE_COLOR[line.kind] || "var(--color-muted)";
  const prefix = PREFIX[line.kind] || "·";
  return (
    <div className="flex gap-2 leading-relaxed">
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

function ExecutionStatus({ jobId }: { jobId: string }) {
  const { authFetch } = useAppContext();
  const [checking, setChecking] = useState(false);
  const [observation, setObservation] = useState<{ text: string; checkedAt: string; attemptId: string | null; installations: string[]; held: boolean } | null>(null);

  async function check() {
    setChecking(true);
    setObservation(null);
    let text = "Execution status unavailable.";
    let attemptId: string | null = null;
    let installations: string[] = [];
    let held = false;
    try {
      const res = await authFetch(`/jobs/${jobId}/execution`, { cache: "no-store" });
      if (res.ok) {
        text = "Execution status unavailable. Map returned an invalid receipt.";
        const receipt = await res.json();
        if (receipt?.job_id === jobId && typeof receipt.termination_confirmed === "boolean"
            && receipt.termination_confirmed === (receipt.state === "cancelled")) {
          switch (receipt.state) {
            case "active": text = "Runner holds an active execution lease."; break;
            case "cancel_requested": text = "Stop requested. Awaiting Runner confirmation."; break;
            case "cancelled": text = "Runner confirmed termination."; break;
            case "uncertain": text = "Execution outcome uncertain."; break;
            case "completed": text = "Runner reported completion."; break;
            case "failed": text = "Runner reported failure."; break;
            default: throw new Error("Unrecognized execution receipt");
          }
          if (typeof receipt.managed_attempt_id === "string"
              && RECEIPT_UUID.test(receipt.managed_attempt_id)) {
            attemptId = receipt.managed_attempt_id;
            if (process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION === "full" && RECEIPT_UUID.test(jobId)
                && Array.isArray(receipt.journal_recovery?.installations)) {
              installations = receipt.journal_recovery.installations.filter(
                (binding: unknown) => typeof binding === "string" && /^[0-9a-f]{64}$/.test(binding));
              held = !["failed", "completed", "cancelled"].includes(receipt.state);
            }
          }
        }
      } else if (res.status === 403) {
        text = "Access to the execution receipt was denied.";
      } else if (res.status === 404) {
        text = "No execution receipt available for this job.";
      } else {
        text = `Map could not provide the execution receipt (HTTP ${res.status}).`;
      }
    } catch (error) {
      if (error instanceof SessionExpiredError) {
        text = "Sign in again to check execution status.";
      } else if (error instanceof TypeError) {
        text = "Could not reach Map to check execution status.";
      }
    }
    setObservation({ text, attemptId, installations, held, checkedAt: new Date().toLocaleString() });
    setChecking(false);
  }

  return (
    <div className="border-b border-[#2e2e2e] px-4 py-2 text-xs text-muted">
      <button className="underline" disabled={checking} onClick={check}>
        {checking ? "Checking execution status…" : "Check execution status"}
      </button>
      {observation && <p role="status">{observation.text} Checked {observation.checkedAt}.
        {observation.attemptId && <span className="block break-all">Managed attempt <code>{observation.attemptId}</code></span>}
      </p>}
      {observation && observation.installations.length > 0 && <>
        {observation.held && <p>Map has no terminal receipt. Local evidence stays held until Runner records a terminal outcome.</p>}
        {observation.installations.map(binding => <a key={binding} className="block underline"
          href={`vardrsec-contact-${binding}:recover/${jobId}/${observation.attemptId}`}>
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
  job, engagementId, statusClock, accent, onClose, onRetry, onCancel, onRequestRun, runRequestInFlight, onDelete,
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
  const lines: LogLine[] = events.length > 0
    ? events.map(eventToLogLine)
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
  const contextInstallations = !browserOffline() && job.localContext?.engagementId === engagementId
    && RECEIPT_UUID.test(job.id) && RECEIPT_UUID.test(engagementId)
    ? job.localContext.installations.filter(installation => localContextIsCurrent(installation, statusClock))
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
          <div className="font-mono text-[10px] text-muted">{job.source} · {job.targets} targets</div>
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
      {isManagedGate && job.status === "pending" && localReview && !job.managedApproval
        && RECEIPT_UUID.test(job.id) && RECEIPT_UUID.test(localReview.engagementId) && (
        <div className="border-b border-[#2e2e2e] px-4 py-2 text-xs">
          <p>No signed approval is registered for this job. The local owner must review the unsigned job on the installation before signing an approval.</p>
          {localReview.disabled && <p>Managed review is disabled on this Map installation.</p>}
          {!localReview.disabled && reviewInstallations.length === 0 && <p>No active installation contact is recorded for this account.</p>}
          {!localReview.disabled && reviewInstallations.map(binding => <a key={binding} className="block underline"
              href={`vardrsec-contact-${binding}:review/${localReview.engagementId}/${job.id}`}>
              Open unsigned review on installation {binding.slice(0, 12)}
            </a>)}
        </div>
      )}
      {isManagedGate && job.status === "pending" && job.managedApproval && (
        <div className="border-b border-[#2e2e2e] px-4 py-2 text-xs">
          <p>{APPROVAL_STATUS[job.managedApproval.state] ?? APPROVAL_STATUS.unavailable}</p>
          <p>Checked {new Date(job.managedApproval.observed_at).toLocaleString()}.</p>
          {contextInstallations.map(installation => (
            <a key={installation.binding} className="block underline"
               href={`vardrsec-contact-${installation.binding}:context/${engagementId}/${job.id}`}
               onClick={event => {
                 if (browserOffline() || !localContextIsCurrent(installation, readClientClock())) event.preventDefault();
               }}>
              Check local job status on installation {installation.binding.slice(0, 12)}
            </a>
          ))}
          {job.managedApproval.state === "registered" && (
            <p>Use this job ID in the local owner workflow on the installation. Launch still requires current local authorization and successful worker checks.</p>
          )}
        </div>
      )}
      {isFull && job.runRequestedAt !== undefined && (
        <div className="border-b border-[#2e2e2e] px-4 py-2 text-xs">
          {job.runRequestedAt ? <p>Run requested {new Date(job.runRequestedAt).toLocaleString()}.</p> :
            job.status === "pending" && (
              <button className="mr-3 underline" disabled={runRequestInFlight} onClick={() => onRequestRun(job.id)}>
                {runRequestInFlight ? "Recording run request…" : "Request run"}
              </button>
            )}
          <span>Map records this request for audit. Approval and launch take place on the installation.</span>
        </div>
      )}
      <ExecutionStatus key={job.id} jobId={job.id} />

      {/* progress strip */}
      <div className="flex items-center gap-3 border-b border-[#2e2e2e] bg-[#161616] px-4 py-2">
        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[#2e2e2e]">
          <div className="h-full rounded-full transition-all duration-300"
            style={{ width: `${job.progress}%`, backgroundColor: statusColor }} />
        </div>
        <span className="font-mono text-[11px] tabular-nums" style={{ color: statusColor }}>{job.progress}%</span>
        {job.status === "done" && (
          <span className="font-mono text-[11px] text-[#a6e3a1]">{job.yield} {job.yieldKind} · {fmtDur(job.durationMs)}</span>
        )}
        {job.status === "running" && (
          <span className="font-mono text-[11px] text-muted">live</span>
        )}
      </div>

      {/* console */}
      <div
        ref={scrollRef}
        className="jobs-scroll flex-1 overflow-auto px-4 py-3 font-mono text-[12px] leading-relaxed"
        style={{ maxHeight: 360, minHeight: 240 }}
      >
        {lines.length === 0 ? (
          <div className="flex items-center gap-2 text-muted">
            {isManagedGate && job.status === "pending" ? "No Runner output has been recorded for this job." : (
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
