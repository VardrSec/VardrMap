"use client";

import type { RunnerInfo, RunnerStatus } from "../../types";
import { fmtAgo } from "./mockData";

function RunnerRow({ runner }: { runner: RunnerInfo }) {
  return (
    <div className="rounded-lg border border-[#2e2e2e] bg-[#1a1a1a] px-3 py-2">
      <div className="flex items-center gap-2 font-mono text-[11px]">
        <span className="h-1.5 w-1.5 flex-shrink-0 rounded-full"
          style={{ backgroundColor: runner.online ? "#a6e3a1" : "#52525b", boxShadow: runner.online ? "0 0 5px #a6e3a1" : "none" }} />
        <span className="truncate font-semibold text-[#f1f5f9]">{runner.hostname || "unknown"}</span>
        {runner.os && <span className="hidden truncate text-muted sm:inline">{runner.os}</span>}
        <span className="ml-auto flex-shrink-0 text-[10px] text-muted">
          {runner.last_seen ? `seen ${fmtAgo(runner.last_seen)}` : "never"}
        </span>
      </div>
    </div>
  );
}

function LinkWire({ online, dispatchAvailable, accent, busy, pulseKey }: {
  online: boolean; dispatchAvailable: boolean; accent: string; busy: boolean; pulseKey: number;
}) {
  const connected = online || dispatchAvailable;
  return (
    <div className="relative flex h-full min-h-[96px] flex-col items-center justify-center px-2">
      <div className="relative h-[2px] w-full overflow-hidden rounded-full" style={{ backgroundColor: "#242424" }}>
        {connected && (
          <div
            className="wire-flow-anim absolute inset-y-0 left-0 w-full"
            style={{
              backgroundImage: `repeating-linear-gradient(90deg, ${accent} 0, ${accent} 6px, transparent 6px, transparent 14px)`,
              opacity: busy ? 0.95 : 0.5,
              animation: `wireFlow ${busy ? "0.6s" : "1.4s"} linear infinite`,
            }}
          />
        )}
      </div>
      {online && (
        <div
          key={pulseKey}
          className="packet-run-anim absolute top-1/2 h-2.5 w-2.5 -translate-y-1/2 rounded-full"
          style={{
            backgroundColor: accent,
            boxShadow: `0 0 10px 2px ${accent}`,
            animation: "packetRun 1.1s ease-in-out",
          }}
        />
      )}
      <div className="absolute -bottom-1 flex items-center gap-1.5">
        <span className="h-1 w-1 rounded-full" style={{ backgroundColor: connected ? accent : "#3a3a3a" }} />
        <span className="font-mono text-[9px] uppercase tracking-widest"
          style={{ color: connected ? accent : "var(--color-muted)" }}>
          {online ? (busy ? "streaming" : "linked") : dispatchAvailable ? "ready" : "offline"}
        </span>
      </div>
    </div>
  );
}

function Node({ label, version, sub, glyph, glyphColor, active, children }: {
  label: string; version?: string | null; sub: string; glyph: string; glyphColor: string;
  active: boolean; children?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col rounded-xl border border-[#2e2e2e] bg-[#161616] p-4">
      <div className="flex items-center gap-2.5">
        <div className="flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-lg border border-[#2e2e2e] bg-[#1a1a1a] font-mono text-base"
          style={{ color: glyphColor }}>{glyph}</div>
        <div className="min-w-0">
          <div className="truncate text-sm font-semibold text-[#f1f5f9]">
            {label}
            {version && <span className="ml-1.5 font-mono text-[10px] font-normal text-muted">v{version}</span>}
          </div>
          <div className="truncate font-mono text-[10px] text-muted">{sub}</div>
        </div>
        <span className="ml-auto h-1.5 w-1.5 flex-shrink-0 rounded-full"
          style={{ backgroundColor: active ? "#a6e3a1" : "#52525b", boxShadow: active ? "0 0 6px #a6e3a1" : "none" }} />
      </div>
      {children}
    </div>
  );
}

function ToolChip({ name, ok, version }: { name: string; ok: boolean; version: string | null }) {
  return (
    <span
      className="rounded border px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wide"
      style={{
        borderColor: ok ? "#a6e3a180" : "#3a3a3a",
        color:       ok ? "#a6e3a1"   : "var(--color-muted)",
        backgroundColor: ok ? "#a6e3a10d" : "transparent",
      }}>
      {name}{ok && version ? ` ${version}` : ok ? " ✓" : " ✗"}
    </span>
  );
}

function BridgeStrip({ accent, runnerOnline, dispatchAvailable, runnerVersion, queueDepth, runningCount, busy, onExpand }: {
  accent: string; runnerOnline: boolean; dispatchAvailable: boolean; runnerVersion: string | null; queueDepth: number;
  runningCount: number; busy: boolean; onExpand: () => void;
}) {
  const connected = runnerOnline || dispatchAvailable;
  const linkColor = connected ? (busy ? accent : "#a6e3a1") : "#52525b";
  return (
    <button onClick={onExpand}
      className="group flex w-full items-center gap-3 rounded-2xl border border-[#2e2e2e] bg-[#1a1a1a] px-4 py-2.5 text-left transition hover:border-[#3a3a3a]">
      <span className="text-[10px] font-semibold uppercase tracking-widest text-muted">Execution Link</span>
      <span className="flex items-center gap-1.5">
        <span className="font-mono text-xs" style={{ color: accent }}>⬡</span>
        <span className="hidden font-mono text-[11px] text-[#94a3b8] sm:inline">VardrMap</span>
      </span>
      <span className="flex items-center gap-1">
        <span className="h-[2px] w-5 rounded-full" style={{ backgroundColor: linkColor, opacity: 0.6 }} />
        <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: linkColor, boxShadow: connected ? `0 0 6px ${linkColor}` : "none" }} />
        <span className="h-[2px] w-5 rounded-full" style={{ backgroundColor: linkColor, opacity: 0.6 }} />
      </span>
      <span className="flex items-center gap-1.5">
        <span className="font-mono text-xs" style={{ color: connected ? "#a6e3a1" : "var(--color-muted)" }}>▣</span>
        <span className="hidden font-mono text-[11px] text-[#94a3b8] sm:inline">
          VardrRunner{runnerVersion && <span className="ml-1 text-[9px] text-muted">v{runnerVersion}</span>}
        </span>
      </span>
      <span className="font-mono text-[10px] uppercase tracking-widest" style={{ color: linkColor }}>
        {runnerOnline ? (busy ? "streaming" : "linked") : dispatchAvailable ? "ready" : "offline"}
      </span>
      <span className="ml-auto flex items-center gap-3">
        <span className="hidden font-mono text-[10px] text-muted md:inline">{queueDepth} queued · {runningCount} running</span>
        <span className="flex items-center gap-1 font-mono text-[10px] uppercase tracking-wider text-muted transition group-hover:text-muted-hover">
          expand
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
            <polyline points="6 9 12 15 18 9" />
          </svg>
        </span>
      </span>
    </button>
  );
}

export type BridgeProps = {
  accent: string;
  runnerOnline: boolean;
  dispatchAvailable: boolean;
  runnerStatus: RunnerStatus | null;
  lastPoll: string;
  queueDepth: number;
  runningCount: number;
  busy: boolean;
  pulseKey: number;
  collapsed: boolean;
  onRefreshRunner: () => void;
  onToggleCollapse: () => void;
  onSetupRunner: () => void;
};

export default function Bridge({
  accent, runnerOnline, dispatchAvailable, runnerStatus, lastPoll, queueDepth, runningCount,
  busy, pulseKey, collapsed, onRefreshRunner, onToggleCollapse, onSetupRunner,
}: BridgeProps) {
  if (collapsed) {
    return (
      <BridgeStrip
        accent={accent} runnerOnline={runnerOnline} dispatchAvailable={dispatchAvailable} runnerVersion={runnerStatus?.version ?? null}
        queueDepth={queueDepth} runningCount={runningCount} busy={busy}
        onExpand={onToggleCollapse}
      />
    );
  }

  const toolEntries = runnerStatus ? Object.entries(runnerStatus.tools) : [];
  const seenAgo = runnerStatus?.last_seen ? fmtAgo(runnerStatus.last_seen) : fmtAgo(lastPoll);
  const allRunners = runnerStatus?.runners ?? [];
  const multiRunner = allRunners.length > 1;
  const runnerSub = dispatchAvailable && !runnerOnline ? "starts on Run" : multiRunner
    ? `${allRunners.length} machines · ${allRunners.filter((r) => r.online).length} online`
    : runnerStatus?.hostname
      ? `${runnerStatus.hostname}${runnerStatus.os ? ` · ${runnerStatus.os}` : ""}`
      : "local machine";

  return (
    <div className="rounded-2xl border border-[#2e2e2e] bg-[#1a1a1a] p-5">
      <div className="mb-4 flex items-center justify-between">
        <span className="text-[10px] font-semibold uppercase tracking-widest text-muted">Execution Link</span>
        <div className="flex items-center gap-2">
          <button onClick={onRefreshRunner}
            className="flex items-center gap-1.5 rounded-md border border-[#2e2e2e] px-2.5 py-1 font-mono text-[10px] uppercase tracking-wider text-[#94a3b8] transition hover:border-[#3a3a3a] hover:text-[#f1f5f9]">
            <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <path d="M21 2v6h-6M3 12a9 9 0 0 1 15-6.7L21 8M3 22v-6h6M21 12a9 9 0 0 1-15 6.7L3 16" />
            </svg>
            sync
          </button>
          <button onClick={onToggleCollapse}
            className="flex items-center gap-1 rounded-md border border-[#2e2e2e] px-2 py-1 font-mono text-[10px] uppercase tracking-wider text-muted transition hover:border-[#3a3a3a] hover:text-muted-hover">
            hide
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
              <polyline points="18 15 12 9 6 15" />
            </svg>
          </button>
        </div>
      </div>

      <div className="grid items-stretch gap-3 lg:grid-cols-[1fr_minmax(120px,0.7fr)_1.25fr]">
        {/* Cloud node */}
        <Node label="VardrMap" sub="workspace · command center" glyph="⬡" glyphColor={accent} active={true}>
          <div className="mt-3 grid grid-cols-2 gap-2">
            <div className="rounded-lg border border-[#2e2e2e] bg-[#1a1a1a] px-2.5 py-1.5">
              <div className="font-mono text-lg font-bold leading-none" style={{ color: accent }}>{queueDepth}</div>
              <div className="mt-1 text-[9px] uppercase tracking-widest text-muted">queued</div>
            </div>
            <div className="rounded-lg border border-[#2e2e2e] bg-[#1a1a1a] px-2.5 py-1.5">
              <div className="font-mono text-lg font-bold leading-none text-[#f1f5f9]">{runningCount}</div>
              <div className="mt-1 text-[9px] uppercase tracking-widest text-muted">dispatched</div>
            </div>
          </div>
        </Node>

        {/* Link wire */}
        <LinkWire online={runnerOnline} dispatchAvailable={dispatchAvailable} accent={accent} busy={busy} pulseKey={pulseKey} />

        {/* Runner node */}
        <Node
          label="VardrRunner"
          version={runnerStatus?.version}
          sub={runnerSub}
          glyph="▣"
          glyphColor={runnerOnline || dispatchAvailable ? "#a6e3a1" : "#52525b"}
          active={runnerOnline || dispatchAvailable}
        >
          {runnerOnline ? (
            <div className="mt-3 space-y-2">
              <div className="flex items-center justify-between font-mono text-[10px]">
                <span className="ml-auto flex items-center gap-1.5 text-muted">
                  <span className="h-1 w-1 animate-pulse rounded-full bg-[#a6e3a1]" />
                  seen {seenAgo}
                </span>
              </div>
              {toolEntries.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {toolEntries.map(([name, info]) => (
                    <ToolChip key={name} name={name} ok={info.ok} version={info.version} />
                  ))}
                </div>
              )}
              {multiRunner && (
                <div className="space-y-1.5">
                  {allRunners.map((r) => (
                    <RunnerRow key={r.hostname ?? "?"} runner={r} />
                  ))}
                </div>
              )}
            </div>
          ) : dispatchAvailable ? (
            <div className="mt-3 rounded-lg border border-[#2e2e2e] bg-[#1a1a1a] px-3 py-3 text-center">
              <p className="font-mono text-[11px] text-muted">Full installation contact active</p>
              <p className="mt-1 text-[10px] text-muted">Runner starts when you click Run.</p>
            </div>
          ) : (
            <div className="mt-3 space-y-2">
              <div className="rounded-lg border border-dashed border-[#2e2e2e] bg-[#1a1a1a] px-3 py-3 text-center">
                <p className="font-mono text-[11px] text-muted">{runnerStatus ? "no recent Runner report" : "Runner status unknown"}</p>
                <button
                  onClick={onSetupRunner}
                  className="mt-2 rounded-md border border-[#2e2e2e] px-3 py-1.5 font-mono text-[10px] uppercase tracking-wider text-[#94a3b8] transition hover:border-[#3a3a3a] hover:text-[#f1f5f9]"
                >
                  set up runner →
                </button>
              </div>
              {runnerStatus?.last_seen && (
                <p className="text-center font-mono text-[10px] text-[#3a3a3a]">
                  last seen {seenAgo}
                </p>
              )}
            </div>
          )}
        </Node>
      </div>
    </div>
  );
}
