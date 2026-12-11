"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import type { AuthFetch } from "../../types";
import { browserOffline, localContextInstallations, localContextIsCurrent, readClientClock,
  type LocalContextInstallation } from "../../lib/localContext";

const uuid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const bindingPattern = /^[0-9a-f]{64}$/;
const states = ["pending", "starting", "running", "stopping", "uncertain", "completed", "stopped", "failed"];
const active = ["starting", "running", "stopping", "uncertain"];
type Receipt = {
  request_id: string; engagement_id: string; owner: string; binding: string; state: string; stop_requested: boolean;
  observed_at: string | null; result: {checks_completed: number; child_processes_reaped: number;
    child_processes_started: number} | null;
};

function validReceipt(row: Receipt, engagement: string, owner: string) {
  return row && uuid.test(row.request_id) && row.engagement_id === engagement && row.owner === owner
    && bindingPattern.test(row.binding) && states.includes(row.state)
    && typeof row.stop_requested === "boolean";
}

function href(binding: string, action: string, engagement: string, requestId: string) {
  return `vardrsec-contact-${binding}:${action}/${engagement}/${requestId}`;
}

function intentKey(owner: string, engagement: string, binding: string) {
  return `vardrmap:local-diagnostic:${owner}:${engagement}:${binding}`;
}

export default function LocalDiagnostic({engagement, owner, authFetch}: {
  engagement: string; owner: string; authFetch: AuthFetch;
}) {
  const [requests, setRequests] = useState<Receipt[]>([]);
  const [leases, setLeases] = useState<LocalContextInstallation[]>([]);
  const [contacts, setContacts] = useState<string[]>([]);
  const [selected, setSelected] = useState("");
  const [available, setAvailable] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const inFlight = useRef(false);
  const poll = useRef<AbortController | null>(null);
  const generation = useRef(0);
  const path = `/engagements/${engagement}/local-diagnostics`;

  const refresh = useCallback(async () => {
    if (!uuid.test(engagement) || poll.current) return;
    const controller = new AbortController();
    poll.current = controller;
    const token = ++generation.current;
    const clock = readClientClock();
    const deadline = setTimeout(() => {
      if (token === generation.current) { setAvailable(false); setLeases([]); }
      controller.abort();
    }, 9000);
    try {
      const res = await authFetch(path, {signal: controller.signal});
      if (!res.ok) {
        if ([401, 403, 404].includes(res.status) && token === generation.current) {
          setRequests([]); setContacts([]);
        }
        throw new Error();
      }
      const data = await res.json();
      if (token !== generation.current || controller.signal.aborted) return;
      if (!Array.isArray(data.requests) || !Array.isArray(data.contacts)) throw new Error();
      const rows = data.requests.filter((row: Receipt) => validReceipt(row, engagement, owner));
      setRequests(rows);
      for (const row of rows) {
        const key = intentKey(owner, engagement, row.binding);
        if (sessionStorage.getItem(key) === row.request_id) sessionStorage.removeItem(key);
      }
      setContacts(data.contacts.filter((b: unknown) => typeof b === "string" && bindingPattern.test(b)));
      setLeases(localContextInstallations(data.installations, clock));
      setAvailable(true);
    } catch {
      if (token === generation.current) { setAvailable(false); setLeases([]); }
    } finally {
      clearTimeout(deadline);
      if (poll.current === controller) poll.current = null;
    }
  }, [authFetch, engagement, owner, path]);

  useEffect(() => {
    const initial = setTimeout(() => { void refresh(); }, 0);
    const timer = setInterval(() => { void refresh(); }, 3000);
    const offline = () => { ++generation.current; poll.current?.abort(); setAvailable(false); setLeases([]); };
    window.addEventListener("offline", offline);
    window.addEventListener("online", refresh);
    return () => {
      poll.current?.abort();
      poll.current = null;
      clearTimeout(initial);
      clearInterval(timer);
      window.removeEventListener("offline", offline);
      window.removeEventListener("online", refresh);
    };
  }, [refresh]);

  if (!contacts.length && !requests.length) return null;
  const fresh = (binding: string) => !browserOffline() && available &&
    leases.some(lease => lease.binding === binding && localContextIsCurrent(lease, readClientClock()));
  const binding = contacts.includes(selected) ? selected : contacts.length === 1 ? contacts[0] : "";
  const open = requests.some(row => row.binding === binding && !row.stop_requested
    && (row.state === "pending" || active.includes(row.state)));

  async function act(stopId?: string) {
    if (inFlight.current || !available || browserOffline() || (!stopId && (!fresh(binding) || open))) return;
    inFlight.current = true;
    setBusy(true);
    try {
      const key = intentKey(owner, engagement, binding);
      let id = "";
      if (!stopId) {
        id = sessionStorage.getItem(key) || crypto.randomUUID();
        if (!uuid.test(id)) throw new Error();
        sessionStorage.setItem(key, id);
      }
      const res = await authFetch(stopId ? `${path}/${stopId}/stop` : path, {
        method: "POST", signal: AbortSignal.timeout(10000),
        ...(stopId ? {} : {body: JSON.stringify({binding, request_id: id})}),
      });
      if (!res.ok) throw new Error();
      const row = await res.json();
      if (!validReceipt(row, engagement, owner) || (stopId ? row.request_id !== stopId :
        row.request_id !== id || row.binding !== binding)) throw new Error();
      if (!stopId && sessionStorage.getItem(key) === id) sessionStorage.removeItem(key);
      ++generation.current;
      poll.current?.abort();
      poll.current = null;
      setRequests(items => [row, ...items.filter(item => item.request_id !== row.request_id)]);
      setMessage("");
    } catch {
      setMessage("Confirmation unavailable. Refresh the original request before trying again.");
    } finally {
      await refresh();
      inFlight.current = false;
      setBusy(false);
    }
  }

  return <section aria-label="Local diagnostic" className="space-y-3 rounded-lg border border-[#333] p-4 text-sm">
    <h3 className="font-semibold">Local diagnostic</h3>
    <p className="text-muted">Check one local process and its child on a prepared installation.</p>
    {contacts.length > 1 && <label>Installation <select value={binding} onChange={e => setSelected(e.target.value)}>
      <option value="">Select an installation</option>
      {contacts.map(b => <option key={b} value={b}>{b}</option>)}
    </select></label>}
    {binding && <div className="flex flex-wrap items-center gap-3">
      <span title={binding}>Installation {binding.slice(0, 12)}</span>
      {fresh(binding) ? <button disabled={busy || open} onClick={() => { void act(); }}
        className="rounded border px-3 py-1 disabled:opacity-50">Request local diagnostic</button>
        : available && <a className="underline" href={href(binding, "diagnostic-check", engagement, engagement)}>
          Check installation availability</a>}
    </div>}
    {requests.map(row => {
      const state = (!available || browserOffline()) && active.includes(row.state) ? "uncertain" : row.state;
      return <div key={row.request_id} className="space-y-1 border-t border-[#333] pt-2">
        <p><code>{row.request_id}</code> · {state === "pending" && row.stop_requested ? "Withdrawn" : state}</p>
        {row.observed_at && <p className="text-muted">Last observed {new Date(row.observed_at).toLocaleString()}</p>}
        {row.result && <p>Checks completed {row.result.checks_completed}. Children accounted for{" "}
          {row.result.child_processes_reaped} of {row.result.child_processes_started}.</p>}
        <div className="flex flex-wrap gap-3">
          {fresh(row.binding) && row.state === "pending" && !row.stop_requested &&
            <a className="underline" href={href(row.binding, "diagnostic", engagement, row.request_id)}>Approve on installation</a>}
          {fresh(row.binding) && active.includes(state) &&
            <a className="underline" href={href(row.binding, "diagnostic-recover", engagement, row.request_id)}>Recover original result</a>}
          {available && !row.stop_requested && (active.includes(state) || state === "pending") &&
            <button className="underline" disabled={busy} onClick={() => { void act(row.request_id); }}>
              {state === "pending" ? "Withdraw request" : "Stop diagnostic"}</button>}
        </div>
      </div>;
    })}
    {message && <p role="status">{message}</p>}
  </section>;
}
