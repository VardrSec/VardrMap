"use client";

import LocalPasswordForm from "./LocalPasswordForm";
import LocalDiagnostic from "./jobs/LocalDiagnostic";
import PlatformStatusPanel from "./PlatformStatusPanel";
import SourceCodeLink from "./SourceCodeLink";

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { timestamp } from "../lib/platformStatus";
import { ApiKey, type ContactOperation } from "../types";
import { useAppContext } from "../context/AppContext";
import { Panel, Input, PrimaryButton, DangerButton, SectionHeader } from "./ui";
import { VARDRGATE_VERSION, vardrgateUnixInstallCommand, vardrgateWindowsInstallCommand } from "../lib/vardrgateInstall";

const API_URL = process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";
const VARDRUNNER_INSTALL_COMMAND = "pipx install vardrrunner";
// VardrRunner 0.50.0+ updates itself; older copies need one pipx upgrade to get there.
const VARDRUNNER_UPDATE_COMMAND = "vardrrunner update";
const VARDRUNNER_UPGRADE_COMMAND = "pipx upgrade vardrrunner";
const VARDRGATE_RELEASES_URL = "https://github.com/VardrSec/VardrGate/releases/latest";

const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;

const VARDRUNNER_TOOLS_COMMAND = "vardrrunner tools install --all";
const VARDRUNNER_HEARTBEAT_COMMAND = "vardrrunner heartbeat";
const VARDRUNNER_JOBS_COMMAND = "vardrrunner jobs run";

type RunnerKeyState =
  | { status: "idle" | "revoked" }
  | { status: "generated"; id: string; token: string };

// The key is deliberately not part of the command: `init` reads it from a hidden prompt, so it
// never lands in shell history, and stores it in the OS keychain. Tools are their own step.
// No startup service: VardrRunner runs only when invoked; `--install-service` no longer exists
// (removed in Runner 0.51.0). The tests keep guarding that it is never shown.
export function runnerInitCommand(apiUrl: string = API_URL): string {
  return `vardrrunner init --url ${apiUrl} --no-install-tools`;
}

export function engagementCommands(engagementId: string | null): string[] {
  const id = engagementId ?? "<engagement-id>";
  const commands = [`vardrrunner scope ${id}`, `vardrrunner run httpx --engagement ${id} --scope`];
  return engagementId ? commands : ["vardrrunner engagements", ...commands];
}

export default function SettingsSection() {
  const { authFetch, navigate, setMessage, selectedEngagement, state } = useAppContext();
  const fullInstallation = process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION === "full";
  const diagnosticOwner = state?.session?.authMethod === "local" ? state.session.user?.githubId : undefined;
  const [keys,       setKeys]       = useState<ApiKey[] | "loading" | "unavailable">("loading");
  const keyRequest = useRef(0);
  const [checkedAt, setCheckedAt] = useState(0);
  const [confirmContact, setConfirmContact] = useState<string | null>(null);
  const [label,      setLabel]      = useState("");
  const [keyScope,   setKeyScope]   = useState<"full" | "runner">("full");
  const [newToken,   setNewToken]   = useState<string | null>(null);
  const [webhookUrl,  setWebhookUrl]  = useState("");

  // Connect Runner
  const [runnerKey, setRunnerKey] = useState<RunnerKeyState>({ status: "idle" });
  const runnerToken = runnerKey.status === "generated" ? runnerKey.token : null;
  const [verifyState,    setVerifyState]    = useState<"idle" | "checking" | "online" | "offline">("idle");
  const [minSeverity, setMinSeverity] = useState("high");

  const loadKeys = useCallback(async () => {
    const request = ++keyRequest.current;
    try {
      const res = await authFetch("/auth/apikeys", { cache: "no-store" });
      if (!res.ok) throw new Error();
      const data = await res.json();
      if (!Array.isArray(data?.keys)) throw new Error();
      if (request !== keyRequest.current) return;
      setKeys([...data.keys, ...(data.revoked_contacts ?? [])]);
      setCheckedAt(Date.now());
    } catch { if (request === keyRequest.current) setKeys("unavailable"); }
  }, [authFetch]);

  useEffect(() => { void loadKeys(); }, [loadKeys]);

  // Notification settings
  useEffect(() => {
    void (async () => {
      try {
        const res = await authFetch("/settings");
        if (!res.ok) return;
        const data = await res.json();
        setWebhookUrl(data.webhook_url ?? "");
        setMinSeverity(data.notify_min_severity ?? "high");
      } catch { /* defaults are fine */ }
    })();
  }, [authFetch]);

  async function saveNotifications() {
    try {
      const res = await authFetch("/settings", {
        method: "PATCH",
        body: JSON.stringify({ webhook_url: webhookUrl, notify_min_severity: minSeverity }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setMessage((err as { detail?: string }).detail || "Failed to save notification settings.");
        return;
      }
      setMessage(webhookUrl ? "Notification settings saved." : "Notifications disabled.");
    } catch { setMessage("Failed to save notification settings."); }
  }

  async function generate() {
    try {
      const res = await authFetch("/auth/apikeys", {
        method: "POST",
        body: JSON.stringify({ label, scope: keyScope }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setMessage((err as { detail?: string }).detail || "Failed to generate API key.");
        return;
      }
      const data = await res.json();
      setNewToken(data.token as string);
      setLabel("");
      setKeyScope("full");
      await loadKeys();
    } catch { setMessage("Failed to generate API key."); }
  }

  async function revoke(keyId: string, installationBinding?: string) {
    try {
      const res = await authFetch(installationBinding ? `/auth/apikeys/contact/${installationBinding}/${keyId}` : `/auth/apikeys/${keyId}`, { method: "DELETE" });
      if (!res.ok) {
        if (res.status >= 500 || res.status === 404) throw new Error();
        setMessage("Failed to revoke API key.");
        return;
      }
      if (!installationBinding && newToken) setNewToken(null);
      setRunnerKey(current => current.status === "generated" && current.id === keyId
        ? { status: "revoked" } : current);
      if (!installationBinding) setVerifyState("idle");
      await loadKeys();
      setMessage(installationBinding ? "Installation contact revoked in Map." : "API key revoked.");
    } catch {
      await loadKeys();
      setMessage(installationBinding
        ? "Revocation could not be confirmed. Refresh installation status before retrying."
        : "Revocation could not be confirmed. Check Active Keys before retrying.");
    }
  }

  async function requestContactChange(key: ApiKey, action = key.revoked_at ? "reconnect" : "rotate") {
    try {
      const response = await authFetch(`/auth/apikeys/contact/${key.id}/operations/${action}`, { method: "POST" });
      if (!response.ok) throw new Error();
    } catch {
      setMessage("The contact request could not be confirmed. Check installation status before retrying.");
    }
    await loadKeys();
  }

  async function generateRunnerKey() {
    // Existing keys may already serve a working connection. Keep them active
    // until the operator verifies the replacement and explicitly revokes them.
    try {
      const res = await authFetch("/auth/apikeys", {
        method: "POST",
        body: JSON.stringify({ label: "VardrRunner (connect)", scope: "runner" }),
      });
      if (!res.ok) {
        const err = await res.json().catch(() => ({}));
        setMessage((err as { detail?: string }).detail || "Failed to generate runner key.");
        return;
      }
      const data = await res.json();
      if (typeof data?.token !== "string" || !data.token || typeof data?.id !== "string" || !data.id) {
        throw new Error();
      }
      setRunnerKey({ status: "generated", id: data.id, token: data.token });
      setVerifyState("idle");
      await loadKeys();
    } catch { setMessage("Failed to generate runner key."); }
  }

  async function verifyRunner() {
    setVerifyState("checking");
    try {
      const res = await authFetch("/runner/status");
      if (res.ok) {
        const data = await res.json();
        setVerifyState((data as { online?: boolean }).online ? "online" : "offline");
      } else {
        setVerifyState("offline");
      }
    } catch { setVerifyState("offline"); }
  }

  function copyCmd(text: string) {
    void navigator.clipboard.writeText(text);
    setMessage("Copied.");
  }

  const runnerKeyControl = runnerToken ? (
    <>
      <p role="status" className="text-xs text-muted">Runner key generated. Complete the connection on your computer.</p>
      <CopyLine text={runnerToken} onCopy={copyCmd} />
      <Hint>
        Copy this key now. It is shown once.{" "}
        <button onClick={generateRunnerKey} className="underline transition hover:text-[#94a3b8]">
          Generate a new one
        </button>
      </Hint>
      <Hint>Existing keys stay active when you generate another. Revoke the old key below after its replacement works.</Hint>
    </>
  ) : <>
    {runnerKey.status === "revoked" && <p role="status" className="text-xs text-muted">Runner key revoked. Generate a new key to reconnect.</p>}
    <PrimaryButton onClick={generateRunnerKey} label="Generate Runner Key" />
  </>;

  const contacts = Array.isArray(keys) ? keys.filter(key => key.scope === "contact") : [];
  const activeKeys = Array.isArray(keys) ? keys.filter(key => !key.revoked_at && !(fullInstallation && key.scope === "contact")) : [];

  return (
    <div className="space-y-7">
      <SectionHeader title="Settings" description="Manage personal API keys for external tools like Burp Suite." />
      {state.session?.authMethod === "local" && <LocalPasswordForm />}
      <PlatformStatusPanel />
      {diagnosticOwner && selectedEngagement && <LocalDiagnostic
        key={`${selectedEngagement.id}:${diagnosticOwner}`}
        engagement={selectedEngagement.id} owner={diagnosticOwner} authFetch={authFetch} />}
      <p className="text-xs text-muted">VardrMap · AGPL-3.0 · <SourceCodeLink /></p>

      {newToken && (
        <div className="rounded-xl border border-[#a6e3a1]/30 bg-[#a6e3a1]/5 p-5 space-y-3">
          <p className="text-xs font-semibold uppercase tracking-widest text-[#a6e3a1]">
            Copy this token now — it will not be shown again
          </p>
          <div className="flex items-center gap-2">
            <code className="flex-1 break-all rounded-md border border-[#2e2e2e] bg-[#161616] px-3 py-2 font-mono text-xs text-[#f1f5f9]">
              {newToken}
            </code>
            <button
              onClick={() => { void navigator.clipboard.writeText(newToken); setMessage("Copied."); }}
              className="flex-shrink-0 rounded-md border border-[#2e2e2e] px-3 py-2 text-xs text-muted transition hover:border-[#3a3a3a] hover:text-muted-hover"
            >
              Copy
            </button>
          </div>
          <button onClick={() => setNewToken(null)} className="text-xs text-muted transition hover:text-muted-hover">
            Dismiss
          </button>
        </div>
      )}

      {fullInstallation ? (
        <Panel title="Connect Runner">
          <p className="mb-3 text-sm">VardrSec Full includes VardrRunner.</p>
          <p className="mb-3 text-xs text-muted">
            Full setup saves a contact-only credential on your computer. Execution requires separate owner authorization.
            Resume interrupted enrollment with <code>vardrsec finish-setup</code>.
          </p>
          <button className="mb-2 text-xs underline" onClick={loadKeys}>Refresh installation status</button>
          {Array.isArray(keys) && <p className="mb-2 text-xs text-muted">Checked {new Date(checkedAt).toLocaleString()}</p>}
          {keys === "unavailable" ? <p role="status">Installation contact status unavailable.</p>
            : keys === "loading" ? <p role="status">Checking installation contact…</p>
            : !contacts.length ? <p>No automatic enrollment recorded for this account.</p>
            : contacts.map(key => <div key={key.id} className="mb-3 text-sm">
                <p className="font-semibold">Installation {key.installation_binding?.slice(0, 12)}</p>
                <p>{contactStatus(key, checkedAt)}</p>
                {key.revoked_at && <p>For manual recovery, sign in through <code>vardrsec finish-setup --reconnect</code> on its host.</p>}
                {key.revoked_at && <p>Revoked in Map {new Date(key.revoked_at).toLocaleString()}. {key.host_cleanup_confirmed ? "Host confirmed credential removal." : "Host credential removal is unconfirmed."}</p>}
                {key.last_used_at && Number.isFinite(timestamp(key.last_used_at)) && <p>Last confirmed contact {new Date(key.last_used_at).toLocaleString()}</p>}
                <details className="text-xs text-muted"><summary>Installation details</summary>
                  {key.created_at && <p>Credential created {new Date(key.created_at).toLocaleString()}</p>}
                  <p>Label {key.label}</p><p>Owner {key.owner}</p><p>Installation {key.installation_binding}</p><p>Key {key.id}</p>
                </details>
                {key.operation && <p>{contactOperationStatus(key.operation, checkedAt)}</p>}
                {key.operation && key.operation.binding === key.installation_binding
                  && /^[0-9a-f]{64}$/.test(key.operation.binding)
                  && /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(key.operation.id)
                  && (key.operation.stage === "activated" || timestamp(key.operation.expires_at) > checkedAt)
                  ? <a className="mr-3 underline" href={`vardrsec-contact-${key.operation.binding}:${key.operation.id}`}>Continue on installation host</a>
                  : <button className="mr-3 underline" onClick={() => requestContactChange(key)}>
                      {key.revoked_at ? "Reconnect installation" : "Rotate contact credential"}
                    </button>}
                {key.revoked_at && !key.host_cleanup_confirmed && (!key.operation || timestamp(key.operation.expires_at) <= checkedAt) &&
                  <button className="mr-3 underline" onClick={() => requestContactChange(key, "cleanup")}>Remove revoked credential from host</button>}
                {(!key.revoked_at || key.operation) && (confirmContact === key.id ? <div className="mt-2 space-y-1">
                  <p>Map will revoke this credential and cancel its pending requests, even while the host is offline.</p>
                  <DangerButton label="Confirm revocation" small onClick={() => {
                    setConfirmContact(null);
                    void revoke(key.id, key.installation_binding);
                  }} />
                  <button className="ml-3 text-xs underline" onClick={() => setConfirmContact(null)}>Cancel</button>
                </div> : <DangerButton label="Revoke installation contact" small onClick={() => setConfirmContact(key.id)} />)}
              </div>)}
          {selectedEngagement && <PrimaryButton label="Open Scope" onClick={() => navigate("scope")} />}
          <details className="mt-4 space-y-5">
            <summary className="cursor-pointer text-sm">Advanced manual connection and recovery</summary>
            <Step n={1} title="Generate a Runner key">
              {runnerKeyControl}
              <Hint>Generating a key does not configure your computer.</Hint>
            </Step>
            <Step n={2} title="Connect the bundled Runner">
              <CopyLine text="vardrsec connect" onCopy={copyCmd} />
              <Hint>Run this in the terminal on your VardrSec computer. Paste the key at the hidden prompt. Follow the result to confirm that your connection was saved.</Hint>
              <Hint>To replace a saved key, run <code>vardrsec connect --replace</code>. Revoke the old key after confirming the replacement works.</Hint>
            </Step>
            <Step n={3} title="Verify setup">
              <CopyLine text="vardrsec doctor" onCopy={copyCmd} />
              <Hint>Resolve any remaining setup steps, then continue in VardrMap. The status panel above shows Runner contact with observation times; those reports do not identify which key is saved on this computer.</Hint>
            </Step>
            <div className="space-y-1.5">
              <Hint>To remove this computer’s saved connection:</Hint>
              <CopyLine text="vardrsec disconnect" onCopy={copyCmd} />
              <Hint>Disconnect removes the local connection. Revoke the key under Active Keys below to prevent further API access with it.</Hint>
            </div>
          </details>
        </Panel>
      ) : <Panel title="Connect Runner">
        <p className="mb-5 text-xs text-muted">
          Run these on the computer that will run your scans. Each step has a Copy button.
        </p>

        <div className="space-y-5">
          <Step n={1} title="Install VardrRunner">
            <CopyLine text={VARDRUNNER_INSTALL_COMMAND} onCopy={copyCmd} />
            <Hint>Needs Python 3.10+ and pipx. Already installed? Update it instead:</Hint>
            <CopyLine text={VARDRUNNER_UPDATE_COMMAND} onCopy={copyCmd} />
            <Hint>On VardrRunner 0.49 or older, <span className="font-mono">vardrrunner update</span> doesn&apos;t exist yet. Run this once instead:</Hint>
            <CopyLine text={VARDRUNNER_UPGRADE_COMMAND} onCopy={copyCmd} />
          </Step>

          <Step n={2} title="Get your runner key">
            {runnerKeyControl}
          </Step>

          <Step n={3} title="Connect this computer">
            <CopyLine text={runnerInitCommand()} onCopy={copyCmd} />
            <Hint>Paste your key when it asks. Nothing starts in the background or at sign-in: the runner only runs when you run it.</Hint>
          </Step>

          <Step n={4} title="Install or check your tools">
            <CopyLine text={VARDRUNNER_TOOLS_COMMAND} onCopy={copyCmd} />
            <Hint>
              Safe to run any time: installs missing tools, updates old ones, repairs broken ones and skips the ones that are
              fine. It also tells you if VardrGate is missing. VardrGate has its own step below.
            </Hint>
          </Step>

          <Step n={5} title="Install VardrGate (API assessments only)">
            <Hint>
              Skip this unless you run API assessments. Each command downloads VardrGate v{VARDRGATE_VERSION}, checks it
              against the release&apos;s checksums, refuses it if they don&apos;t match, and puts it on your PATH.
            </Hint>
            <Hint>Windows (PowerShell):</Hint>
            <CopyLine text={vardrgateWindowsInstallCommand()} onCopy={copyCmd} />
            <Hint>macOS or Linux (installs to ~/.local/bin; add that to your PATH if it isn&apos;t already):</Hint>
            <CopyLine text={vardrgateUnixInstallCommand()} onCopy={copyCmd} />
            <Hint>
              Both finish by printing the version. Prefer to do it by hand?{" "}
              <a href={VARDRGATE_RELEASES_URL} target="_blank" rel="noopener noreferrer" className="underline hover:text-[#94a3b8]">
                Download it here
              </a>.
            </Hint>
          </Step>

          <Step n={6} title="Check it's connected">
            <Hint>Report in once, then click Verify within five minutes:</Hint>
            <CopyLine text={VARDRUNNER_HEARTBEAT_COMMAND} onCopy={copyCmd} />
            <button
              onClick={verifyRunner}
              disabled={verifyState === "checking"}
              className="rounded-md border border-[#2e2e2e] px-3 py-1.5 font-mono text-[10px] uppercase tracking-wider transition"
              style={{
                borderColor: verifyState === "online" ? "#a6e3a180" : verifyState === "offline" ? "#f8717180" : "#2e2e2e",
                color: verifyState === "online" ? "#a6e3a1" : verifyState === "offline" ? "#f87171" : "#94a3b8",
              }}
            >
              {verifyState === "checking" ? "checking…" : verifyState === "online" ? "online ✓" : verifyState === "offline" ? "offline ✗" : "Verify connection"}
            </button>
            <Hint>Showing offline? This tells you what is wrong and how to fix it:</Hint>
            <CopyLine text="vardrrunner doctor" onCopy={copyCmd} />
          </Step>

          <Step n={7} title="Start on an engagement">
            <Hint>
              {selectedEngagement
                ? `Ready for ${selectedEngagement.name}. Check its scope, then see which in-scope hosts are live:`
                : "List your engagements to get an ID (or open one here to fill it in), check its scope, then see which in-scope hosts are live:"}
            </Hint>
            {engagementCommands(selectedEngagement?.id ?? null).map((cmd) => (
              <CopyLine key={cmd} text={cmd} onCopy={copyCmd} />
            ))}
            <Hint>After that, queue scans from the Jobs tab. They wait until you run them on this computer:</Hint>
            <CopyLine text={VARDRUNNER_JOBS_COMMAND} onCopy={copyCmd} />
          </Step>
        </div>
      </Panel>}

      <Panel title="Generate API Key">
        <div className="space-y-3">
          <Input label="Label (optional, e.g. Burp Suite)" value={label} onChange={setLabel} />
          <div>
            <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-widest text-muted">
              Scope
            </label>
            <div className="flex gap-2">
              {(["full", "runner"] as const).map((s) => (
                <button key={s} onClick={() => setKeyScope(s)}
                  className="flex-1 rounded-md border px-3 py-2 text-xs font-semibold uppercase tracking-widest transition"
                  style={{
                    borderColor: keyScope === s ? "#f59e0b80" : "#2e2e2e",
                    color: keyScope === s ? "#f59e0b" : "var(--color-muted)",
                    backgroundColor: keyScope === s ? "#f59e0b12" : "#161616",
                  }}>
                  {s === "full" ? "Full access" : "Runner only"}
                </button>
              ))}
            </div>
            <p className="mt-1.5 text-[10px] text-muted">
              {keyScope === "runner"
                ? "Runner keys can report contact, create and claim jobs, and submit results within the account’s permissions."
                : "Full-access keys can call any endpoint."}
            </p>
          </div>
          <PrimaryButton onClick={generate} label="Generate Key" />
        </div>
        <p className="mt-3 text-xs text-muted">
          Send as{" "}
          <code className="rounded bg-[#2e2e2e] px-1.5 py-0.5 font-mono text-[#94a3b8]">
            Authorization: Bearer vmap_…
          </code>
          {" "}to authenticate any API request.
        </p>
      </Panel>

      <Panel title="Notifications">
        <div className="space-y-3">
          <Input
            label="Webhook URL (Discord or Slack incoming webhook — leave empty to disable)"
            value={webhookUrl}
            onChange={setWebhookUrl}
          />
          <div>
            <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-widest text-muted">
              Notify on findings at or above
            </label>
            <div className="flex gap-1.5">
              {SEVERITIES.map((s) => (
                <button key={s} onClick={() => setMinSeverity(s)}
                  className="flex-1 rounded-md border px-2 py-1.5 font-mono text-[11px] uppercase transition"
                  style={{
                    borderColor: minSeverity === s ? "#f59e0b80" : "#2e2e2e",
                    color: minSeverity === s ? "#f59e0b" : "#94a3b8",
                    backgroundColor: minSeverity === s ? "#f59e0b12" : "#161616",
                  }}>
                  {s}
                </button>
              ))}
            </div>
          </div>
          <PrimaryButton onClick={saveNotifications} label="Save Notifications" />
        </div>
        <p className="mt-3 text-xs text-muted">
          Sends a message when a scan job fails or a nuclei import contains findings at or above the threshold.
          Must be an HTTPS URL.
        </p>
      </Panel>

      <Panel title="Active Keys">
        {keys === "loading" ? <p>Loading API keys…</p> : keys === "unavailable" ? (
          <p role="status">Active key list unavailable. <button className="underline" onClick={loadKeys}>Retry loading keys</button></p>
        ) : activeKeys.length === 0 ? (
          <p className="text-sm text-[#3a3a3a]">No API keys yet.</p>
        ) : (
          <div className="space-y-2">
            {activeKeys.map((key) => (
              <div key={key.id} className="flex items-center justify-between rounded-lg border border-[#2e2e2e] bg-[#161616] px-4 py-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm text-[#f1f5f9]">
                      {key.label || <span className="italic text-muted">unlabeled</span>}
                    </span>
                    <span className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-widest ${
                      key.scope === "runner"
                        ? "bg-[#f59e0b12] text-[#f59e0b]"
                        : "bg-[#6b7280]/10 text-[#6b7280]"
                    }`}>
                      {key.scope ?? "full"}
                    </span>
                  </div>
                  <div className="mt-0.5 font-mono text-xs text-muted">
                    Created {key.created_at ? new Date(key.created_at).toLocaleDateString() : "—"}
                    {key.last_used_at && (
                      <span className="ml-3">
                        {key.scope === "contact" ? "Last contact" : "Last used"} {new Date(key.last_used_at).toLocaleString()}
                      </span>
                    )}
                  </div>
                </div>
                <DangerButton onClick={() => revoke(key.id)} label="Revoke" small />
              </div>
            ))}
          </div>
        )}
      </Panel>
    </div>
  );
}

function contactOperationStatus(operation: ContactOperation, checkedAt: number) {
  if (operation.stage === "activated") return "Replacement active. Host cleanup awaits confirmation.";
  const expires = timestamp(operation.expires_at);
  if (!Number.isFinite(expires)) return "Contact request expiration unknown.";
  if (expires <= checkedAt) return "Contact request expired. Start a new request to continue.";
  switch (operation.stage) {
    case "verified": return "Replacement contact verified. Awaiting host activation.";
    case "staged": return "Replacement staged. Awaiting authenticated contact.";
    case "requested": return "Awaiting owner sign-in on the installation host.";
    default: return "Contact request status unknown.";
  }
}

function contactStatus(key: ApiKey, checkedAt: number) {
  if (key.revoked_at) return "Access revoked";
  if (!key.last_used_at) return "Awaiting host confirmation";
  const age = checkedAt - timestamp(key.last_used_at);
  if (!Number.isFinite(age) || age < -5000) return "Contact time unknown";
  return age < 300_000 ? "Host reported contact within five minutes" : "No contact reported in the last five minutes";
}

function CopyLine({ text, onCopy }: { text: string; onCopy: (text: string) => void }) {
  return (
    <div className="flex items-center gap-2">
      <code className="flex-1 overflow-x-auto rounded-md border border-[#2e2e2e] bg-[#161616] px-3 py-2 font-mono text-xs text-[#f1f5f9] whitespace-nowrap">
        {text}
      </code>
      <button
        onClick={() => onCopy(text)}
        className="flex-shrink-0 rounded-md border border-[#2e2e2e] px-3 py-2 text-xs text-muted transition hover:border-[#3a3a3a] hover:text-muted-hover"
      >
        Copy
      </button>
    </div>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1.5 font-mono text-[10px] uppercase tracking-widest text-muted">
        {n} · {title}
      </div>
      <div className="space-y-1.5">{children}</div>
    </div>
  );
}

function Hint({ children }: { children: ReactNode }) {
  return <p className="text-[10px] text-muted">{children}</p>;
}
