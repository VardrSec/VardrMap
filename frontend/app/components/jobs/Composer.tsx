"use client";

import { useState } from "react";
import QueueFeedback, { type QueueIssue } from "./QueueFeedback";
import { PIPELINES, TOOLS } from "./mockData";
import type {
  AuthorizationTestCase, JobPreview, PipelineStage, ScanProfile, ToolDef,
} from "../../types";
import {
  HEADER_TOOLS, RATE_MAX, RATE_MIN, RATE_TOOLS, formatHeaders, parseHeaders, rateError, withRequestControls,
  type RequestControls,
} from "../../lib/requestControls";

// Self-contained: the request under test lives in the stored case, so this tool
// resolves no scope/recon targets and needs a case reference instead of config.
const VARDRGATE = "vardrgate_api_test";

export type QueueSpec = {
  tool: string;
  source: string;
  config: Record<string, unknown>;
  targets: number;
  yieldKind: string;
  authorization_contract_required?: boolean;
};

type ComposerProps = {
  accent: string;
  autoDispatch: boolean;
  submitting: boolean;
  issue: QueueIssue | null;
  dismissIssue: () => void;
  unavailable: string | null;
  onQueue: (spec: QueueSpec) => void;
  onPipeline: (stages: PipelineStage[]) => void;
  onPreview: (spec: { tool: string; source: string; config: Record<string, unknown> }) => Promise<JobPreview | null>;
  profiles: ScanProfile[];
  testCases: AuthorizationTestCase[];
  onSaveProfile: (spec: { tool: string; source: string; config: Record<string, unknown> }, name: string) => void;
  onDeleteProfile: (id: string) => void;
  /** The engagement's request-rate ceiling, or null for none. */
  maxRequestRate: number | null;
  /** Whether the full tool list is shown; collapsed, only the chosen tool is. */
  toolsOpen: boolean;
  onToolsOpenChange: (open: boolean) => void;
  scopeCount: number;
  reconCount: number;
  programName: string;
};

function ToolPick({ tool, selected, accent, onClick }: {
  tool: ToolDef; selected: boolean; accent: string; onClick: () => void;
}) {
  return (
    <button onClick={onClick}
      aria-pressed={selected}
      aria-label={`Select ${tool.label}`}
      className="flex items-start gap-2.5 rounded-lg border px-3 py-2.5 text-left transition"
      style={{
        borderColor: selected ? `${accent}80` : "#2e2e2e",
        backgroundColor: selected ? `${accent}12` : "#161616",
      }}>
      <span className="mt-0.5 font-mono text-base leading-none" style={{ color: selected ? accent : "var(--color-muted)" }}>{tool.glyph}</span>
      <span className="min-w-0">
        <span className="block font-mono text-[13px] font-semibold" style={{ color: selected ? "#f1f5f9" : "#cbd5e1" }}>{tool.label}</span>
        <span className="mt-0.5 block text-[10px] leading-tight text-muted">{tool.blurb}</span>
      </span>
    </button>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-widest text-muted">{label}</label>
      {children}
    </div>
  );
}

const inputCls =
  "w-full rounded-md border border-[#2e2e2e] bg-[#161616] px-2.5 py-2 text-sm text-[#f1f5f9] placeholder-[#3a3a3a] transition focus:outline-none";

/** Pick which stored VardrGate case a vardrgate job runs. */
function TestCasePicker({ cases, value, onChange, accent }: {
  cases: AuthorizationTestCase[]; value: string; onChange: (v: string) => void; accent: string;
}) {
  return (
    <Field label="Authorization Test Case">
      {cases.length === 0 ? (
        <p className="font-mono text-[10px] leading-relaxed text-[#f59e0b]">
          no test cases stored for this engagement — add one before running vardrgate
        </p>
      ) : (
        <select
          className={inputCls}
          aria-label="Authorization test case"
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onFocus={(e) => { e.target.style.borderColor = accent; }}
          onBlur={(e) => { e.target.style.borderColor = "#2e2e2e"; }}>
          <option value="">select a case…</option>
          {cases.map((c) => (
            <option key={c.id} value={c.id}>
              {c.name}{c.test_case_id ? ` · ${c.test_case_id}` : ""}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}

type ComposerPropsWithTool = ComposerProps & { initialTool?: string };

export default function Composer({ accent, autoDispatch, submitting, issue, dismissIssue, unavailable, onQueue, onPipeline, onPreview, profiles, testCases, onSaveProfile, onDeleteProfile, maxRequestRate, toolsOpen, onToolsOpenChange, scopeCount, reconCount, programName, initialTool }: ComposerPropsWithTool) {
  // Which stored case a vardrgate job runs. Shared by the standalone tool and
  // the API Assessment pipeline, since both queue the same job type.
  const [caseId, setCaseId] = useState("");
  const [requireManagedAuthorization, setRequireManagedAuthorization] = useState(false);
  // Pipelines and tools share one mutually-exclusive selection — picking either
  // clears the other. `toolId` is kept across the toggle so returning to a tool
  // restores the config that was already typed into it.
  // null = a tool is selected. Otherwise the id of the chosen pipeline.
  const [pipelineId, setPipelineId] = useState<string | null>(null);
  // Stage inclusion, keyed pipeline → tool_type. Scoped per pipeline because
  // httpx appears in more than one — excluding it from one must not touch the other.
  const [stageOn, setStageOn] = useState<Record<string, Record<string, boolean>>>(
    () => Object.fromEntries(
      PIPELINES.map((p) => [p.id, Object.fromEntries(p.stages.map((s) => [s.tool_type, true]))]),
    ),
  );
  const [toolId, setToolId] = useState(initialTool && initialTool in TOOLS ? initialTool : "nuclei");
  const [source, setSource] = useState(() => {
    const t = TOOLS[initialTool && initialTool in TOOLS ? initialTool : "nuclei"];
    return t.sources[0];
  });
  const [cfg, setCfg] = useState<Record<string, unknown>>({ severity: "high,critical", templates: "cves,exposures" });
  // Kept across tool and pipeline changes: a program's rate limit and identification
  // header apply to every job, not to one tool.
  const [controls, setControls] = useState<RequestControls>({ rate: "", headers: "" });
  const [preview, setPreview] = useState<JobPreview | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [savingProfile, setSavingProfile] = useState(false);
  const [profileName, setProfileName] = useState("");

  const tool = TOOLS[toolId];

  function chooseCase(id: string) {
    setCaseId(id);
    setRequireManagedAuthorization(false);
  }

  function pick(id: string) {
    // Choosing is what the open list is for, so close it and bring the tool's
    // settings back into view.
    onToolsOpenChange(false);
    setPipelineId(null);
    setRequireManagedAuthorization(false);
    setToolId(id);
    const t = TOOLS[id];
    setSource(t.sources[0]);
    const init: Record<string, unknown> = {};
    t.config.forEach((c) => { if (c.type === "toggle") init[c.key] = c.default ?? false; });
    setCfg(init);
    setPreview(null);
  }

  function pickPipeline(id: string) {
    setRequireManagedAuthorization(false);
    setPipelineId(id);
    setPreview(null);
  }

  const sourceCount = source === "scope" ? scopeCount : reconCount;

  const pipeline = pipelineId ? PIPELINES.find((p) => p.id === pipelineId) ?? null : null;

  // Order is preserved from the pipeline definition; the backend relinks
  // depends_on sequentially over whatever it receives, so dropping a middle
  // stage chains the survivors rather than leaving a dangling wait.
  const activeStages = pipeline
    ? pipeline.stages.filter((s) => stageOn[pipeline.id]?.[s.tool_type])
    : [];

  function toggleStage(toolType: string) {
    if (!pipeline) return;
    setStageOn((prev) => ({
      ...prev,
      [pipeline.id]: { ...prev[pipeline.id], [toolType]: !prev[pipeline.id]?.[toolType] },
    }));
  }

  // A vardrgate job is unrunnable without a case, and the API refuses it, so
  // block here rather than letting the operator queue a guaranteed 400.
  const needsCase =
    (pipeline ? activeStages.some((s) => s.tool_type === VARDRGATE) : toolId === VARDRGATE);
  const caseMissing = needsCase && !caseId;

  const toolTypes = pipeline ? activeStages.map((s) => s.tool_type) : [toolId];
  const takesRate = toolTypes.some((t) => RATE_TOOLS.includes(t));
  const takesHeaders = toolTypes.some((t) => HEADER_TOOLS.includes(t));
  const rateProblem = takesRate ? rateError(controls.rate, maxRequestRate) : null;
  const headerProblem = takesHeaders ? parseHeaders(controls.headers).error : null;
  const controlsInvalid = !!rateProblem || !!headerProblem;
  const configFor = (toolType: string, config: Record<string, unknown>) =>
    withRequestControls(toolType, config, controls);

  /** Stages as posted: the vardrgate stage carries the chosen case reference, and every
   *  stage that sends traffic carries the request controls. */
  const stagesToQueue = (): PipelineStage[] =>
    activeStages.map((s) =>
      s.tool_type === VARDRGATE
        ? { ...s, config: { ...s.config, test_case_id: caseId } }
        : { ...s, config: configFor(s.tool_type, s.config) },
    );

  const managed = !pipeline && toolId === VARDRGATE && requireManagedAuthorization;
  const automatic = autoDispatch && !pipeline && !managed && !unavailable;
  const disabled = submitting || !!unavailable || (!!pipeline && !activeStages.length) || caseMissing || controlsInvalid;

  function submit() {
    if (disabled) return;
    if (pipeline) {
      if (activeStages.length === 0) return;
      const stages = stagesToQueue();
      const list = stages.map((s) => `  ${s.tool_type} (${s.target_source})`).join("\n");
      const tail = stages.length > 1 ? ", each waiting on the one before it" : "";
      if (!confirm(`Queue ${pipeline.label}?\n\n${list}\n\n${stages.length} job${stages.length === 1 ? "" : "s"} will be queued${tail}.`)) return;
      onPipeline(stages);
      return;
    }
    const config = toolId === VARDRGATE ? { test_case_id: caseId } : configFor(toolId, cfg);
    onQueue({
      tool: toolId, source, config, targets: sourceCount, yieldKind: tool.yields,
      ...(toolId === VARDRGATE && requireManagedAuthorization ? { authorization_contract_required: true } : {}),
    });
  }

  async function runPreview() {
    setPreviewing(true);
    try {
      const result = await onPreview({ tool: toolId, source, config: configFor(toolId, cfg) });
      setPreview(result);
    } finally {
      setPreviewing(false);
    }
  }

  function loadProfile(p: ScanProfile) {
    if (p.tool_type in TOOLS) {
      setRequireManagedAuthorization(false);
      setPipelineId(null);
      setToolId(p.tool_type);
      setSource(p.target_source);
      const { rate, headers, ...rest } = p.config;
      setCfg(rest);
      // A profile's own rate/headers win; one saved without them keeps what is typed.
      if (rate != null || headers != null) {
        setControls({ rate: rate != null ? String(rate) : "", headers: formatHeaders(headers) });
      }
      setPreview(null);
    }
  }

  function saveProfile() {
    const name = profileName.trim();
    if (!name) return;
    onSaveProfile({ tool: toolId, source, config: configFor(toolId, cfg) }, name);
    setProfileName("");
    setSavingProfile(false);
  }

  const toolProfiles = profiles.filter((p) => p.tool_type === toolId);

  return (
    <div className="rounded-2xl border border-[#2e2e2e] bg-[#1a1a1a] p-5">
      <div className="mb-4 flex items-center justify-between">
        <h3 className="text-[10px] font-semibold uppercase tracking-widest text-muted">Queue a Job</h3>
        <span className="font-mono text-[10px] text-muted">{programName}</span>
      </div>

      {/* Pipelines are selections like any tool, not actions. Selecting one
          clears the tool highlight so only one thing is ever chosen. */}
      <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-widest text-muted">Pipelines</label>
      <div className="mb-3 grid gap-2">
        {PIPELINES.map((p) => {
          const on = pipelineId === p.id;
          // The selected card's subtitle reflects the current stage selection so
          // it never advertises a chain the operator has edited away.
          const chain = on
            ? (activeStages.length === 0
                ? "no stages selected"
                : activeStages.map((s) => s.tool_type).join(" → "))
            : p.stages.map((s) => s.tool_type).join(" → ");
          return (
            <button
              key={p.id}
              onClick={() => pickPipeline(p.id)}
              aria-pressed={on}
              aria-label={`Select ${p.label}`}
              className="flex w-full items-start gap-2.5 rounded-lg border px-3 py-2.5 text-left transition"
              style={{
                borderColor: on ? `${accent}80` : "#2e2e2e",
                backgroundColor: on ? `${accent}12` : "#161616",
              }}>
              <span className="mt-0.5 font-mono text-base leading-none" style={{ color: on ? accent : "var(--color-muted)" }}>⚡</span>
              <span className="min-w-0 flex-1">
                <span className="block font-mono text-[13px] font-semibold" style={{ color: on ? "#f1f5f9" : "#cbd5e1" }}>{p.label}</span>
                <span className="mt-0.5 block text-[10px] leading-tight text-muted">{chain}</span>
                {!on && <span className="mt-0.5 block text-[10px] leading-tight text-[#3a3a3a]">{p.blurb}</span>}
              </span>
              <span className="mt-0.5 font-mono text-[10px] leading-none" style={{ color: on ? accent : "var(--color-muted)" }}>
                {on ? "▾" : "▸"}
              </span>
            </button>
          );
        })}
      </div>

      <button
        onClick={() => onToolsOpenChange(!toolsOpen)}
        aria-expanded={toolsOpen}
        className="mb-1.5 flex w-full items-center justify-between text-[10px] font-semibold uppercase tracking-widest text-muted transition hover:text-muted-hover">
        <span>Tools <span className="font-mono font-normal">· {Object.keys(TOOLS).length}</span></span>
        <span className="font-mono font-normal normal-case tracking-normal">{toolsOpen ? "hide ▾" : "show all ▸"}</span>
      </button>
      <div className="grid gap-2">
        {toolsOpen
          ? Object.values(TOOLS).map((t) => (
              <ToolPick key={t.id} tool={t} selected={!pipeline && toolId === t.id} accent={accent} onClick={() => pick(t.id)} />
            ))
          : !pipeline && (
              // Collapsed: just the chosen tool. Clicking it reopens the list rather
              // than re-picking it, which would reset its config.
              <ToolPick tool={tool} selected accent={accent} onClick={() => onToolsOpenChange(true)} />
            )}
      </div>

      <div className="mt-4 space-y-3">
        {pipeline ? (
          /* Include/exclude stages. Each carries its own source and config, so
             there is nothing else to configure here. */
          <Field label="Stages">
            <ol className="space-y-1.5">
              {pipeline.stages.map((s) => {
                const on = !!stageOn[pipeline.id]?.[s.tool_type];
                // "waits on" names the previous *included* stage — dropping a
                // middle stage relinks the chain rather than dangling.
                const idx = activeStages.findIndex((a) => a.tool_type === s.tool_type);
                const waitsOn = idx > 0 ? activeStages[idx - 1].tool_type : null;
                return (
                  <li key={s.tool_type}>
                    <button
                      onClick={() => toggleStage(s.tool_type)}
                      aria-pressed={on}
                      aria-label={`${on ? "Exclude" : "Include"} ${s.tool_type}`}
                      className="flex w-full items-center gap-2 rounded-md border px-2.5 py-1.5 text-left transition"
                      style={{
                        borderColor: on ? `${accent}80` : "#2e2e2e",
                        backgroundColor: on ? `${accent}12` : "#161616",
                        opacity: on ? 1 : 0.55,
                      }}>
                      <span className="font-mono text-[10px] leading-none" style={{ color: on ? accent : "var(--color-muted)" }}>
                        {on ? "✓" : "○"}
                      </span>
                      <span className="font-mono text-base leading-none" style={{ color: on ? accent : "var(--color-muted)" }}>{TOOLS[s.tool_type]?.glyph}</span>
                      <span className="font-mono text-[11px]" style={{ color: on ? "#cbd5e1" : "var(--color-muted)" }}>{s.tool_type}</span>
                      <span className="font-mono text-[10px] text-muted">
                        {s.target_source} · {s.target_source === "scope" ? scopeCount : reconCount}
                      </span>
                      {waitsOn && <span className="ml-auto font-mono text-[10px] text-muted">waits on {waitsOn}</span>}
                    </button>
                  </li>
                );
              })}
            </ol>
            {activeStages.length === 0 && (
              <p className="mt-1.5 font-mono text-[10px] text-[#f59e0b]">include at least one stage to queue</p>
            )}
            {needsCase && (
              <div className="mt-3">
                <TestCasePicker cases={testCases} value={caseId} onChange={chooseCase} accent={accent} />
              </div>
            )}
          </Field>
        ) : (
        <Field label="Target Source">
          <div className="flex gap-1.5">
            {tool.sources.map((s) => (
              <button key={s} onClick={() => setSource(s)}
                className="flex-1 rounded-md border px-2 py-1.5 font-mono text-[11px] transition"
                style={{
                  borderColor: source === s ? `${accent}80` : "#2e2e2e",
                  color: source === s ? accent : "#94a3b8",
                  backgroundColor: source === s ? `${accent}12` : "#161616",
                }}>
                {s} · {s === "scope" ? scopeCount : reconCount}
              </button>
            ))}
          </div>
        </Field>
        )}

        {/* vardrgate takes a stored case, not typed config — offer the same
            picker the pipeline uses rather than a raw uuid field. */}
        {!pipeline && toolId === VARDRGATE && (
          <div className="space-y-3">
            <TestCasePicker cases={testCases} value={caseId} onChange={chooseCase} accent={accent} />
            <div>
              <label className="flex items-center gap-2 text-sm text-[#cbd5e1]">
                <input type="checkbox" checked={requireManagedAuthorization}
                  onChange={(event) => setRequireManagedAuthorization(event.target.checked)}
                  aria-describedby="managed-authorization-help" />
                Require managed authorization
              </label>
              <p id="managed-authorization-help" className="mt-1 text-xs text-muted">
                Requires separate operator approval before execution
              </p>
            </div>
          </div>
        )}

        {!pipeline && toolId !== VARDRGATE && (
        <div className="grid grid-cols-2 gap-3">
          {tool.config.map((c) =>
            c.type === "toggle" ? (
              <Field key={c.key} label={c.label}>
                <button
                  onClick={() => setCfg({ ...cfg, [c.key]: !cfg[c.key] })}
                  className="flex w-full items-center justify-between rounded-md border border-[#2e2e2e] bg-[#161616] px-2.5 py-2">
                  <span className="font-mono text-xs text-[#94a3b8]">{cfg[c.key] ? "enabled" : "disabled"}</span>
                  <span className="relative h-4 w-7 rounded-full transition" style={{ backgroundColor: cfg[c.key] ? accent : "#2e2e2e" }}>
                    <span className="absolute top-0.5 h-3 w-3 rounded-full bg-[#0d0d0d] transition-all"
                      style={{ left: cfg[c.key] ? "14px" : "2px" }} />
                  </span>
                </button>
              </Field>
            ) : (
              <Field key={c.key} label={c.label}>
                <input
                  className={inputCls}
                  placeholder={c.placeholder}
                  type={c.type === "number" ? "number" : "text"}
                  value={(cfg[c.key] as string) ?? ""}
                  onChange={(e) => setCfg({ ...cfg, [c.key]: e.target.value })}
                  onFocus={(e) => { e.target.style.borderColor = accent; }}
                  onBlur={(e) => { e.target.style.borderColor = "#2e2e2e"; }}
                />
              </Field>
            )
          )}
        </div>
        )}

        {(takesRate || takesHeaders) && (
          <Field label="Request Controls">
            <div className="space-y-2">
              {takesRate && (
                <div>
                  <input
                    className={inputCls}
                    aria-label="Requests per second"
                    type="number" min={RATE_MIN} max={maxRequestRate ?? RATE_MAX}
                    placeholder={maxRequestRate != null ? `requests/sec (engagement max ${maxRequestRate})` : "requests/sec (tool default)"}
                    value={controls.rate}
                    onChange={(e) => setControls({ ...controls, rate: e.target.value })}
                    onFocus={(e) => { e.target.style.borderColor = accent; }}
                    onBlur={(e) => { e.target.style.borderColor = "#2e2e2e"; }}
                  />
                  {rateProblem && <p className="mt-1 font-mono text-[10px] text-[#f87171]">{rateProblem}</p>}
                </div>
              )}
              {takesHeaders && (
                <div>
                  <textarea
                    className={`${inputCls} min-h-[64px] font-mono text-xs`}
                    aria-label="Custom headers"
                    placeholder={"X-Bug-Bounty: your-handle\nX-Request-Purpose: pentest"}
                    value={controls.headers}
                    onChange={(e) => setControls({ ...controls, headers: e.target.value })}
                    onFocus={(e) => { e.target.style.borderColor = accent; }}
                    onBlur={(e) => { e.target.style.borderColor = "#2e2e2e"; }}
                  />
                  {headerProblem
                    ? <p className="mt-1 font-mono text-[10px] text-[#f87171]">{headerProblem}</p>
                    : <p className="mt-1 text-[10px] text-muted">One <span className="font-mono">Name: value</span> per line, sent with every request.</p>}
                </div>
              )}
              {pipeline && (
                <p className="text-[10px] text-muted">Applied to each stage that supports it.</p>
              )}
            </div>
          </Field>
        )}

        {/* Saved profiles: load config in one click, or save the current config.
            Profiles are per-tool, so they don't apply to a pipeline. */}
        {!pipeline && (
        <Field label="Saved Profiles">
          <div className="space-y-1.5">
            {toolProfiles.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {toolProfiles.map((p) => (
                  <span key={p.id}
                    className="group flex items-center gap-1 rounded-md border border-[#2e2e2e] bg-[#161616] px-2 py-1 font-mono text-[11px] text-[#94a3b8]">
                    <button onClick={() => loadProfile(p)} className="hover:text-[#f1f5f9]" title="Load this profile">{p.name}</button>
                    <button onClick={() => onDeleteProfile(p.id)} className="text-muted hover:text-[#f87171]" title="Delete profile">×</button>
                  </span>
                ))}
              </div>
            ) : (
              <p className="font-mono text-[10px] text-[#3a3a3a]">no saved {tool.label} profiles yet</p>
            )}
            {savingProfile ? (
              <div className="flex gap-1.5">
                <input autoFocus className={inputCls} placeholder="profile name"
                  value={profileName}
                  onChange={(e) => setProfileName(e.target.value)}
                  onKeyDown={(e) => { if (e.key === "Enter") saveProfile(); if (e.key === "Escape") setSavingProfile(false); }} />
                <button onClick={saveProfile}
                  className="rounded-md px-3 py-1.5 font-mono text-[11px] font-semibold text-[#161616]"
                  style={{ backgroundColor: accent }}>save</button>
              </div>
            ) : (
              <button onClick={() => setSavingProfile(true)}
                className="font-mono text-[10px] text-muted transition hover:text-muted-hover">
                + save current config as profile
              </button>
            )}
          </div>
        </Field>
        )}

        <div className="flex items-center gap-2 rounded-lg border border-[#2e2e2e] bg-[#0d0d0d] px-3 py-2">
          <span className="font-mono text-base leading-none" style={{ color: accent }}>{pipeline ? "⚡" : tool.glyph}</span>
          {pipeline ? (
            activeStages.length === 0 ? (
              <p className="font-mono text-[11px] leading-tight text-muted">no stages selected</p>
            ) : (
              <p className="font-mono text-[11px] leading-tight text-muted">
                <span className="text-[#94a3b8]">
                  {activeStages.length} {activeStages.length === 1 ? "job" : "chained jobs"}
                </span>
                {" starting from "}
                <span className="text-[#94a3b8]">
                  {activeStages[0].target_source === "scope" ? scopeCount : reconCount}
                </span>
                {` ${activeStages[0].target_source} targets → yields `}
                <span style={{ color: accent }}>{TOOLS[activeStages[activeStages.length - 1].tool_type]?.yields}</span>
              </p>
            )
          ) : (
            <p className="font-mono text-[11px] leading-tight text-muted">
              <span className="text-[#94a3b8]">{tool.label}</span>{" on "}
              <span className="text-[#94a3b8]">{sourceCount}</span>{" "}{source} targets → yields{" "}
              <span style={{ color: accent }}>{tool.yields}</span>
            </p>
          )}
        </div>

        {/* Dry-run preview of resolved targets */}
        {preview && (
          <div className="rounded-lg border border-[#2e2e2e] bg-[#0d0d0d] px-3 py-2">
            <p className="font-mono text-[11px] text-[#94a3b8]">
              <span style={{ color: accent }}>{preview.count}</span> target{preview.count === 1 ? "" : "s"} resolved from {preview.target_source}
            </p>
            {preview.sample.length > 0 && (
              <p className="mt-1 break-all font-mono text-[10px] leading-relaxed text-muted">
                {preview.sample.join("  ·  ")}{preview.truncated && " …"}
              </p>
            )}
          </div>
        )}

        <div className="flex gap-2">
          {/* Preview resolves one tool against one source; a pipeline's later
              stages consume targets that don't exist until earlier ones run. */}
          <button onClick={runPreview} disabled={previewing || !!pipeline}
            title={pipeline ? "Preview applies to a single tool, not a chain" : undefined}
            className="rounded-md border px-4 py-2.5 text-sm font-semibold transition active:scale-[0.98] disabled:opacity-50"
            style={{ borderColor: "#2e2e2e", color: "#94a3b8" }}>
            {previewing ? "…" : "Preview"}
          </button>
          <button onClick={submit} aria-describedby="submission-mode"
            disabled={disabled} aria-busy={submitting}
            title={caseMissing ? "Select an authorization test case first" : controlsInvalid ? "Fix the request controls first" : undefined}
            className="flex-1 rounded-md px-4 py-2.5 text-sm font-semibold text-[#161616] transition active:scale-[0.98] disabled:opacity-50"
            style={{ backgroundColor: accent }}>
            {submitting ? "Submitting…" : pipeline ? "Queue Pipeline" : automatic ? "Run Job" : "Queue Job"}
          </button>
        </div>

        <p id="submission-mode" className="text-xs leading-relaxed text-muted">
          {unavailable ?? (pipeline
            ? "Pipelines are queue only. This installation requires a separate start, even for one stage."
            : managed ? "This job will wait for managed approval."
            : automatic ? "Map will request an automatic start. Check the job board for confirmation."
            : "Queue only. This job requires a separate start.")}
        </p>
        {issue && <QueueFeedback issue={issue} dismiss={dismissIssue} />}
      </div>
    </div>
  );
}
