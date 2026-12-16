import "@testing-library/jest-dom";
import { act, fireEvent, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

jest.mock("react-markdown", () => ({ __esModule: true, default: ({ children }: { children: string }) => children }));
jest.mock("remark-gfm", () => ({ __esModule: true, default: () => {} }));
// Bridge calls Object.entries on runnerStatus.tools before the first fetch resolves.
// Mock it to a stable stub so tests focus on JobsSection's data / queue logic.
jest.mock("../jobs/Bridge", () => ({ __esModule: true, default: ({runnerOnline, runnerStatus}:{runnerOnline:boolean; runnerStatus:unknown}) => <div data-testid="bridge-stub" data-online={String(runnerOnline)} data-has-report={String(runnerStatus !== null)} /> }));

import { makeAuthFetch, mockResponse, renderWithApp } from "../../../test-utils/renderWithApp";
import JobsSection from "../JobsSection";
import { SessionExpiredError } from "../../context/AppContext";

const PROGRAM_ID = "prog-1";

const BASE_ROUTES = {
  [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [] } },
  "GET /runner/status": { body: { online: false } },
  [`GET /engagements/${PROGRAM_ID}/recon?limit=1`]: { body: { total: 0 } },
  [`GET /engagements/${PROGRAM_ID}/scan-profiles`]: { body: { profiles: [] } },
  [`GET /engagements/${PROGRAM_ID}/test-cases`]: { body: { test_cases: [] } },
};

const STORED_CASE = {
  id: "tc-1", program_id: PROGRAM_ID, name: "BOLA — user profile",
  test_case_id: "bola-check", description: "", spec: {},
  created_at: null, updated_at: null,
};

/** Routes with one stored VardrGate case, for the API Assessment flows. */
const ROUTES_WITH_CASE = {
  ...BASE_ROUTES,
  [`GET /engagements/${PROGRAM_ID}/test-cases`]: { body: { test_cases: [STORED_CASE] } },
  [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } },
  [`POST /engagements/${PROGRAM_ID}/jobs`]: { body: { id: "job-vg", tool_type: "vardrgate_api_test", target_source: "scope", config: {}, status: "pending", created_at: new Date().toISOString(), started_at: null, completed_at: null, error_message: null } },
};

/** Open the collapsed tool list, if it is not already open (prefs persist between tests). */
async function openTools() {
  const toggle = await screen.findByRole("button", { name: /^Tools/ });
  if (toggle.getAttribute("aria-expanded") !== "true") await userEvent.click(toggle);
}

const NEW_JOB = {
  id: "job-1", tool_type: "nuclei", target_source: "scope",
  config: {}, status: "pending", created_at: new Date().toISOString(),
  started_at: null, completed_at: null, error_message: null,
};

const STATUS_JOB = {
  ...NEW_JOB,
  id: "e27e983a-4bb4-45b5-9df2-e4a22d115a33",
  program_id: "7ebecb1d-3b94-4c56-8076-106f010481d0",
  tool_type: "vardrgate_api_test",
  authorization_contract_required: true,
  managed_approval: { state: "registered", observed_at: "2026-12-07T10:00:00+00:00" },
};
const STATUS_BINDING = "a".repeat(64);

describe("JobsSection", () => {
  it("authorizes only the reviewed dashboard job and installation on Run", async () => {
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    try {
      const id = STATUS_JOB.id, engagement = STATUS_JOB.program_id;
      const root = `/engagements/${engagement}/jobs`;
      const now = Date.now(), digest = "d".repeat(64);
      const job = { ...NEW_JOB, id, program_id: engagement, tool_type: "httpx", run_requested_at: null,
        dashboard_run_digest: digest, dashboard_run_target: "example.test",
        dashboard_run_installations: [{ binding: STATUS_BINDING, observed_at: new Date(now).toISOString(),
          expires_at: new Date(now + 30000).toISOString() }] };
      let authorized = false;
      const authFetch = jest.fn(async (path: string, init?: RequestInit) => {
        if (path === root && !init?.method) return mockResponse({ body: { jobs: [
          authorized ? { ...job, dashboard_run_state: "authorized", dashboard_run_installations: [] } : job,
        ] } });
        if (path === `${root}/${id}/dashboard-run` && init?.method === "POST") {
          authorized = true;
          return mockResponse({ body: { job_id: id, state: "authorized" } });
        }
        return mockResponse({ body: {} });
      });
      renderWithApp(<JobsSection engagementId={engagement}/>, { overrides: { authFetch } });
      await userEvent.click(await screen.findByRole("row", { name: /httpx/i }));
      expect(await screen.findByText("Selected target: example.test")).toBeVisible();
      expect(screen.queryByRole("button", { name: "Request run" })).toBeNull();
      await userEvent.click(await screen.findByRole("button", { name: "Run" }));
      expect(await screen.findByText("Authorized. Waiting for the installation to accept this job.")).toBeVisible();
      const writes = authFetch.mock.calls.filter(([, init]) => init?.method === "POST");
      expect(writes).toHaveLength(1);
      expect(writes[0][0]).toBe(`${root}/${id}/dashboard-run`);
      expect(JSON.parse(writes[0][1]?.body as string)).toEqual({ binding: STATUS_BINDING, snapshot_hash: digest });
    } finally {
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it.each([true, false])("preserves the managed authorization requirement (%s) when re-queueing", async managed => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const original = { ...NEW_JOB, tool_type: "vardrgate_api_test", status: "failed",
      config: { test_case_id: "case-1" }, managed_approval_id: "old-approval", managed_attempt_id: "old-attempt",
      ...(managed ? { authorization_contract_required: true } : {}) };
    const path = `/engagements/${PROGRAM_ID}/jobs`;
    const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
      ...BASE_ROUTES, [`GET ${path}`]: { body: { jobs: [original] } },
      [`POST ${path}`]: { body: { ...original, id: "new-job", status: "pending" } },
    } });
    await userEvent.click(await screen.findByRole("row", { name: /api assessment|vardrgate/i }));
    await userEvent.click(await screen.findByRole("button", { name: managed ? "Queue for fresh approval" : "re-queue" }));
    expect(await screen.findByText(managed ? "New managed job queued. A fresh approval is required." : "Job re-queued.")).toBeVisible();
    const writes = authFetch.mock.calls.filter(([, init]) => init?.method === "POST");
    expect(writes).toHaveLength(1);
    expect(writes[0][0]).toBe(path);
    expect(JSON.parse(writes[0][1]?.body as string)).toEqual({
      tool_type: original.tool_type, target_source: original.target_source, config: original.config,
      ...(managed ? { authorization_contract_required: true } : {}),
    });
    localStorage.removeItem("vardrmap:jobs:prefs");
  });

  it.each([
    ["running", "cancel_requested", "Stop requested. Awaiting Runner confirmation."],
    ["running", "uncertain", "Cancellation outcome unknown for this job."],
    ["failed", undefined, "Map reports the job as failed. Runner termination is unconfirmed."],
  ])("reports cancellation accurately for a %s response", async (status, execution_state, message) => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const running = { ...NEW_JOB, status: "running", started_at: new Date().toISOString() };
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
      routes: {
        ...BASE_ROUTES,
        [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [running] } },
        "PATCH /jobs/job-1": { body: { ...running, status, execution_state } },
      },
    });
    await userEvent.click(await screen.findByRole("row", { name: /nuclei/i }));
    await userEvent.click(await screen.findByRole("button", { name: "cancel" }));
    expect(await screen.findByText(message!)).toBeInTheDocument();
    if (status === "running") {
      expect(screen.queryByText("Job cancelled.")).not.toBeInTheDocument();
      expect(screen.getByRole("button", { name: "cancel" })).toBeInTheDocument();
    }
    localStorage.removeItem("vardrmap:jobs:prefs");
  });

  it.each([false, true])("offers bulk copy only with pending legacy jobs (mixed=%s)", async mixed => {
    const user = userEvent.setup();
    const writeText = jest.spyOn(navigator.clipboard, "writeText");
    const managed = { ...NEW_JOB, tool_type: "vardrgate_api_test", authorization_contract_required: true };
    const legacyGate = { ...managed, id: "legacy-gate", authorization_contract_required: undefined };
    const runningLegacy = { ...NEW_JOB, id: "running-job", status: "running" };
    const jobs = mixed ? [managed, legacyGate, runningLegacy] : [managed, runningLegacy];
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
        ...BASE_ROUTES, [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs } },
      } });
      await screen.findByRole("heading", { name: "Job Board" });
      if (mixed) {
        const shortcut = screen.getByRole("button", { name: "vardrrunner jobs run · 1 legacy pending" });
        await user.click(shortcut);
        expect(writeText).toHaveBeenCalledTimes(1);
        expect(writeText).toHaveBeenCalledWith("vardrrunner jobs run");
        expect(await screen.findByText(/1 legacy job pending\. Copied/)).toBeVisible();
      } else {
        expect(screen.queryByRole("button", { name: /vardrrunner jobs run/ })).toBeNull();
      }
      expect(authFetch.mock.calls.some(([, init]) => init?.method && init.method !== "GET")).toBe(false);
    } finally {
      writeText.mockRestore();
    }
  });

  it("copies only the selected managed job ID and clears feedback when selection changes", async () => {
    const user = userEvent.setup();
    const writeText = jest.spyOn(navigator.clipboard, "writeText");
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const first = { ...NEW_JOB, id: "e27e983a-4bb4-45b5-9df2-e4a22d115a33", tool_type: "vardrgate_api_test",
      authorization_contract_required: true };
    const second = { ...first, id: "ce494273-20da-42d8-955c-191ba36ee0a0", target_source: "manual" };
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
        ...BASE_ROUTES, [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [first, second] } },
      } });
      await user.click(await screen.findByRole("row", { name: /vardrgate.*scope/i }));
      await user.click(screen.getByRole("button", { name: "Copy job ID" }));
      expect(writeText.mock.calls).toEqual([[first.id]]);
      expect(await screen.findByText("Job ID copied.")).toBeVisible();

      await user.click(screen.getByRole("row", { name: /vardrgate.*manual/i }));
      expect(screen.queryByText("Job ID copied.")).toBeNull();
      writeText.mockRejectedValueOnce(new Error("Clipboard denied"));
      await user.click(screen.getByRole("button", { name: "Copy job ID" }));
      expect(writeText.mock.calls).toEqual([[first.id], [second.id]]);
      expect(await screen.findByText("Could not copy the job ID. Select it to copy manually.")).toBeVisible();
      expect(screen.getByText(second.id)).toBeVisible();
      expect(authFetch.mock.calls.some(([, init]) => init?.method && init.method !== "GET")).toBe(false);
    } finally {
      writeText.mockRestore();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it.each([false, true])("records an explicit request only for the selected job (managed=%s)", async managed => {
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    try {
      const id = "e27e983a-4bb4-45b5-9df2-e4a22d115a33";
      const path = `/engagements/${PROGRAM_ID}/jobs/${id}/run-request`;
      const job = { ...NEW_JOB, id, tool_type: managed ? "vardrgate_api_test" : "httpx",
        authorization_contract_required: managed, run_requested_at: null };
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
        ...BASE_ROUTES, [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [job] } },
        [`POST ${path}`]: { body: { job_id: id, requested_at: "2026-12-07T10:00:00+00:00" } },
      } });
      await userEvent.click(await screen.findByRole("row", { name: managed ? /gate|api assessment/i : /httpx/i }));
      expect(authFetch.mock.calls.some(([, init]) => init?.method === "POST")).toBe(false);
      await userEvent.click(await screen.findByRole("button", { name: "Request run" }));
      expect(await screen.findByText(/^Run requested /)).toBeVisible();
      expect(screen.queryByRole("button", {name: "Request run"})).toBeNull();
      expect(authFetch.mock.calls.filter(([, init]) => init?.method && init.method !== "GET")).toEqual([[path, {method: "POST"}]]);
    } finally {
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });


  it("loads the verified Ordinary review link after the request receipt without waiting for a poll", async () => {
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    jest.useFakeTimers();
    const job = { ...NEW_JOB, id: STATUS_JOB.id, program_id: STATUS_JOB.program_id, tool_type: "httpx",
      run_requested_at: null };
    const list = `/engagements/${job.program_id}/jobs`;
    const request = `${list}/${job.id}/run-request`;
    const requestedAt = "2026-12-09T12:00:00Z";
    const routes = makeAuthFetch(BASE_ROUTES);
    let saved = false;
    const authFetch = jest.fn(async (path: string, init?: RequestInit) => {
      if (path === request) {
        saved = true;
        return mockResponse({ body: { job_id: job.id, requested_at: requestedAt } });
      }
      if (path === list) return mockResponse({ body: { jobs: saved ? [{
        ...job, run_requested_at: requestedAt, ordinary_review_installations: [{
          binding: STATUS_BINDING, observed_at: requestedAt, expires_at: "2026-12-09T12:05:00Z",
        }],
      }] : [job] } });
      return routes(path, init);
    });
    try {
      const { unmount } = renderWithApp(<JobsSection engagementId={job.program_id} />, { overrides: { authFetch } });
      await act(async () => {});
      fireEvent.click(screen.getByRole("row", { name: /httpx/i }));
      expect(screen.queryByRole("link", { name: /Review run request/ })).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "Request run" }));
      await act(async () => {});
      expect(screen.getByRole("link", { name: /Review run request/ })).toHaveAttribute(
        "href", `vardrsec-contact-${STATUS_BINDING}:ordinary-review/${job.program_id}/${job.id}`,
      );
      expect(authFetch.mock.calls.filter(([path]) => path === list)).toHaveLength(2);
      expect(authFetch.mock.calls.filter(([, init]) => init?.method === "POST")).toEqual([[request, { method: "POST" }]]);
      unmount();
    } finally {
      jest.useRealTimers();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("keeps a confirmed request when an earlier Jobs poll returns", async () => {
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    jest.useFakeTimers();
    try {
      const list = `/engagements/${PROGRAM_ID}/jobs`;
      const request = `${list}/${NEW_JOB.id}/run-request`;
      const job = { ...NEW_JOB, tool_type: "httpx", run_requested_at: null };
      const snapshot = mockResponse({ body: { jobs: [job] } });
      const requestId = "70b1ada5-e8ba-5347-8ecd-cc1bfef3b0a4";
      const routes = makeAuthFetch({ ...BASE_ROUTES, [`GET ${list}`]: { body: { jobs: [job] } },
        [`GET /jobs/${job.id}/execution`]: { body: { job_id: job.id, state: "uncertain", termination_confirmed: false,
          ordinary_claim_observed: true, ordinary_evidence_verification: "local-journal-v1", ordinary_request_id: requestId, ordinary_run_id: "f".repeat(32) } } });
      let resolvePoll!: (response: Response) => void;
      const poll = new Promise<Response>(resolve => { resolvePoll = resolve; });
      let resolveRequest!: (response: Response) => void;
      const receipt = new Promise<Response>(resolve => { resolveRequest = resolve; });
      let holdPoll = false;
      const authFetch = jest.fn((path: string, init?: RequestInit) => {
        if (path === request) return receipt;
        if (path === list && holdPoll) return poll;
        return routes(path, init);
      });
      renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { overrides: { authFetch } });
      await act(async () => {});
      fireEvent.click(screen.getByRole("row", { name: /httpx/i }));

      holdPoll = true;
      await act(async () => { jest.advanceTimersByTime(30000); });
      expect(authFetch.mock.calls.filter(([path]) => path === list)).toHaveLength(2);

      fireEvent.click(screen.getByRole("button", { name: "Request run" }));
      const recording = screen.getByRole("button", { name: /Recording run request/ });
      expect(recording).toBeDisabled();
      fireEvent.click(recording);
      expect(authFetch.mock.calls.filter(([path]) => path === request)).toEqual([[request, { method: "POST" }]]);

      await act(async () => { resolveRequest(mockResponse({ body: { job_id: job.id, requested_at: "2026-12-07T10:00:00+00:00", request_id: requestId } })); });
      expect(screen.getByText(/^Run requested /)).toBeVisible();
      await act(async () => { resolvePoll(snapshot); });
      expect(screen.getByText(/^Run requested /)).toBeVisible();
      expect(screen.queryByRole("button", { name: "Request run" })).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "Check execution status" }));
      await act(async () => {});
      expect(screen.getByText(requestId)).toBeVisible();
    } finally {
      jest.useRealTimers();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it.each([true, false])("checks for a stored run request after a lost reply (stored=%s)", async stored => {
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    try {
      const list = `/engagements/${PROGRAM_ID}/jobs`;
      const request = `${list}/${NEW_JOB.id}/run-request`;
      const job = { ...NEW_JOB, program_id: PROGRAM_ID, tool_type: "vardrgate_api_test", authorization_contract_required: true,
        managed_approval: { state: "consumed", observed_at: "2026-12-07T10:00:00+00:00" }, run_requested_at: null };
      const routes = makeAuthFetch(BASE_ROUTES);
      let recorded = false;
      const authFetch = jest.fn(async (path: string, init?: RequestInit) => {
        if (path === request) {
          recorded = stored;
          throw new TypeError("Failed to fetch");
        }
        if (path === list) return mockResponse({ body: { jobs: [{
          ...job, run_requested_at: recorded ? "2026-12-07T10:00:01+00:00" : null,
        }] } });
        return routes(path, init);
      });
      renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { overrides: { authFetch } });
      await userEvent.click(await screen.findByRole("row", { name: /gate|api assessment/i }));
      await userEvent.click(screen.getByRole("button", { name: "Request run" }));

      if (stored) {
        expect(await screen.findByText(/^Run requested /)).toBeVisible();
        expect(screen.queryByText(/Run request unconfirmed/)).toBeNull();
      } else {
        expect(await screen.findByText(/Run request unconfirmed/)).toBeVisible();
        expect(screen.queryByText(/^Run requested /)).toBeNull();
      }
      expect(screen.getByText("The execution contract for this job has already been consumed.")).toBeVisible();
      expect(authFetch.mock.calls.filter(([, init]) => init?.method && init.method !== "GET")).toEqual([[request, { method: "POST" }]]);
    } finally {
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("offers only an installation-bound unsigned review for the selected pending managed job", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    const id = "e27e983a-4bb4-45b5-9df2-e4a22d115a33";
    const eng = "7ebecb1d-3b94-4c56-8076-106f010481d0";
    const binding = "a".repeat(64);
    try {
      const job = { ...NEW_JOB, id, program_id: eng, tool_type: "vardrgate_api_test",
        authorization_contract_required: true, local_review_installations: [binding, "invalid"] };
      const { authFetch } = renderWithApp(<JobsSection engagementId={eng} />, { routes: {
        ...BASE_ROUTES, [`GET /engagements/${eng}/jobs`]: { body: { jobs: [job] } },
      } });
      await userEvent.click(await screen.findByRole("row", { name: /gate|api assessment/i }));
      const links = screen.getAllByRole("link", { name: /Open unsigned review/ });
      expect(links).toHaveLength(1);
      expect(links[0]).toHaveAttribute("href", `vardrsec-contact-${binding}:review/${eng}/${id}`);
      expect(screen.getByText(/local owner must review the unsigned job/)).toBeVisible();
      expect(authFetch.mock.calls.some(([, init]) => init?.method && init.method !== "GET")).toBe(false);
    } finally {
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("retains an exact run-request receipt after a newer Jobs failure without reviving the stale snapshot", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    jest.useFakeTimers();
    const job = { ...STATUS_JOB, run_requested_at: null, local_context_installations: [{
      binding: STATUS_BINDING, observed_at: "2026-12-07T10:00:00Z", expires_at: "2026-12-07T10:04:00Z",
    }] };
    const list = `/engagements/${job.program_id}/jobs`;
    const requestRun = `${list}/${job.id}/run-request`;
    const routes = makeAuthFetch(BASE_ROUTES);
    let resolveReconciliation!: (res: Response) => void;
    const reconciliation = new Promise<Response>(resolve => { resolveReconciliation = resolve; });
    let polls = 0;
    const authFetch = jest.fn((path: string, init?: RequestInit) => {
      if (path === requestRun) return Promise.reject(new TypeError("Failed to fetch"));
      if (path !== list) return routes(path, init);
      polls++;
      if (polls === 1) return Promise.resolve(mockResponse({ body: { jobs: [job] } }));
      if (polls === 2) return reconciliation;
      return Promise.resolve(mockResponse({ ok: false, status: 503 }));
    });
    try {
      const { unmount } = renderWithApp(<JobsSection engagementId={job.program_id} />, { overrides: { authFetch } });
      await act(async () => {});
      fireEvent.click(screen.getByRole("row", { name: /gate|api assessment/i }));
      expect(screen.getByRole("link", { name: /Check local job status/ })).toBeVisible();
      fireEvent.click(screen.getByRole("button", { name: "Request run" }));
      await act(async () => {});
      expect(polls).toBe(2);

      await act(async () => { jest.advanceTimersByTime(30000); });
      expect(polls).toBe(3);
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      const stale = { ...job, run_requested_at: "2026-12-07T10:00:01Z",
        managed_approval: { ...job.managed_approval, state: "revoked" } };
      await act(async () => { resolveReconciliation(mockResponse({ body: { jobs: [stale] } })); });
      expect(screen.getByText(/^Run requested /)).toBeVisible();
      expect(screen.queryByText(/Run request unconfirmed/)).toBeNull();
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      expect(screen.getByText("Map has a signed approval registered for this job.")).toBeVisible();
      unmount();
    } finally {
      jest.useRealTimers();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("shows the exact Ordinary handoffs and refuses stale desktop dispatch", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    jest.useFakeTimers({ now: new Date("2030-04-01T00:00:00Z") });
    const lease = { binding: STATUS_BINDING, observed_at: "2026-12-09T10:00:00Z", expires_at: "2026-12-09T10:00:02.500Z" };
    const { id, program_id } = STATUS_JOB;
    const job = { ...NEW_JOB, id, program_id, tool_type: "httpx", run_requested_at: lease.observed_at,
      ordinary_review_installations: [lease] };
    const receipt = { job_id: id, state: "failed", termination_confirmed: false,
      ordinary_journal_recovery: { ...lease, job_id: id, engagement_id: program_id,
        run_id: "1".repeat(32), association_sha256: "2".repeat(64) } };
    try {
      const { unmount, authFetch } = renderWithApp(<JobsSection engagementId={program_id} />, { routes: {
        ...BASE_ROUTES,
        [`GET /engagements/${program_id}/jobs`]: { body: { jobs: [job] } },
        [`GET /jobs/${id}/execution`]: { body: receipt },
      } });
      await act(async () => {});
      fireEvent.click(screen.getByRole("row", { name: /httpx/i }));
      const review = screen.getByRole("link", { name: /Review run request/ });
      expect(review).toHaveAttribute("href", `vardrsec-contact-${STATUS_BINDING}:ordinary-review/${program_id}/${id}`);
      expect(screen.queryByRole("link", { name: /Prepare evidence recovery/ })).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: /Check execution status/ }));
      await act(async () => {});
      const recover = screen.getByRole("link", { name: /Recover evidence/ });
      expect(recover).toHaveAttribute("href", `vardrsec-contact-${STATUS_BINDING}:ordinary-recover/${program_id}/${id}`);
      const onLine = jest.spyOn(window.navigator, "onLine", "get").mockReturnValue(false);
      try {
        expect(fireEvent.click(review)).toBe(false);
        expect(fireEvent.click(recover)).toBe(false);
      } finally {
        onLine.mockRestore();
      }
      await act(async () => { jest.advanceTimersByTime(2500); });
      expect(fireEvent.click(recover)).toBe(false);
      await act(async () => { jest.advanceTimersByTime(500); });
      expect(screen.queryByRole("link", { name: /Review run request|Recover evidence/ })).toBeNull();
      expect(authFetch.mock.calls.some(([, init]) => init?.method && init.method !== "GET")).toBe(false);
      unmount();
    } finally {
      jest.useRealTimers();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it.each(["uncertain", "matching", "missing", "unknown", "sibling", "invalid"])(
    "shows an observed queue claim and offers only its matching terminal record (%s)", async (scenario) => {
      localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
      const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
      const { id, program_id } = STATUS_JOB;
      const requestId = "70b1ada5-e8ba-5347-8ecd-cc1bfef3b0a4";
      const runId = "f".repeat(32);
      const receipt = {
        job_id: id, state: scenario === "uncertain" ? "uncertain" : "failed", termination_confirmed: false,
        ordinary_claim_observed: true, ordinary_request_id: scenario === "invalid" ? null : requestId,
        ordinary_run_id: runId,
        ordinary_evidence_verification: scenario === "missing" ? undefined : scenario === "unknown" ? "unknown" : "local-journal-v1",
        ordinary_journal_recovery: {
          job_id: id, engagement_id: program_id, run_id: scenario === "sibling" ? "a".repeat(32) : runId,
          binding: STATUS_BINDING, association_sha256: "2".repeat(64),
          observed_at: "2026-12-09T10:00:00Z", expires_at: "2026-12-09T10:00:25Z",
        },
      };
      try {
        const job = { ...NEW_JOB, id, program_id, tool_type: "httpx", status: "running",
          run_requested_at: "2026-12-09T10:00:00Z", run_request_id: requestId };
        const { authFetch } = renderWithApp(<JobsSection engagementId={program_id} />, { routes: {
          ...BASE_ROUTES, [`GET /engagements/${program_id}/jobs`]: { body: { jobs: [job] } },
          [`GET /jobs/${id}/execution`]: { body: receipt },
        } });
        await userEvent.click(await screen.findByRole("row", { name: /httpx/i }));
        await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
        if (["invalid", "missing", "unknown"].includes(scenario)) {
          expect(await screen.findByText(/invalid queue claim receipt/)).toBeVisible();
        } else {
          expect(await screen.findByText(runId)).toBeVisible();
          expect(screen.getByText(requestId)).toBeVisible();
        }
        expect(screen.queryByRole("link", { name: /Recover evidence/ })).toBeNull();
        if (scenario === "matching") {
          expect(screen.getByText(/Reported run/)).toBeVisible();
          expect(screen.getByRole("link", { name: /Check original evidence on installation/ })).toBeVisible();
        } else expect(screen.queryByRole("link", { name: /Check original evidence/ })).toBeNull();
        expect(screen.queryByText("Termination confirmed.")).toBeNull();
        expect(authFetch.mock.calls.some(([, init]) => init?.method && init.method !== "GET")).toBe(false);
      } finally {
        env.restore();
        localStorage.removeItem("vardrmap:jobs:prefs");
      }
    },
  );

  it("requires a fresh Stop receipt for the original Ordinary execution after reconnect", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    const online = jest.spyOn(window.navigator, "onLine", "get").mockReturnValue(true);
    const { id, program_id } = STATUS_JOB;
    const requestId = "70b1ada5-e8ba-5347-8ecd-cc1bfef3b0a4";
    const job = { ...NEW_JOB, id, program_id, tool_type: "httpx", status: "running", run_request_id: requestId,
      run_requested_at: "2026-12-09T10:00:00Z" };
    const execution = { job_id: id, engagement_id: program_id, request_id: requestId, binding: STATUS_BINDING,
      run_id: "f".repeat(32), association_sha256: "2".repeat(64) };
    const pending = { job_id: id, state: "cancel_requested", termination_confirmed: false, ordinary_execution: execution };
    const confirmed = { ...pending, state: "cancelled", termination_confirmed: true, ordinary_request_id: requestId,
      stop: { run_id: execution.run_id, association_sha256: execution.association_sha256, outcome: "cancelled",
        reason: "remote_stop_requested" },
      ordinary_journal_recovery: { ...execution,
        observed_at: "2026-12-09T10:00:00Z", expires_at: "2026-12-09T10:00:25Z" } };
    const routes = makeAuthFetch({
      ...BASE_ROUTES, [`GET /engagements/${program_id}/jobs`]: { body: { jobs: [job] } },
    });
    let resolveLate!: (response: Response) => void;
    const late = new Promise<Response>(resolve => { resolveLate = resolve; });
    let reply: Response | Promise<Response> = mockResponse({ body: pending });
    const authFetch = jest.fn((path: string, init?: RequestInit) =>
      path === `/jobs/${id}/execution` ? Promise.resolve(reply) : routes(path, init));
    try {
      renderWithApp(<JobsSection engagementId={program_id} />, { overrides: { authFetch } });
      await userEvent.click(await screen.findByRole("row", { name: /httpx/i }));
      await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
      expect(await screen.findByText(/Stop requested\. Awaiting Runner confirmation/)).toBeVisible();
      expect(screen.queryByRole("link", { name: /Check original evidence/ })).toBeNull();
      reply = late;
      await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
      online.mockReturnValue(false);
      act(() => window.dispatchEvent(new Event("offline")));
      await act(async () => resolveLate(mockResponse({ body: confirmed })));
      expect(screen.getByText(/Execution outcome uncertain.*Browser connection lost/)).toBeVisible();
      expect(screen.queryByText(/Runner confirmed termination/)).toBeNull();

      reply = mockResponse({ body: { ...confirmed, ordinary_execution: { ...execution, binding: "b".repeat(64) } } });
      online.mockReturnValue(true);
      act(() => window.dispatchEvent(new Event("online")));
      expect(await screen.findByText(/different Ordinary execution receipt/)).toBeVisible();
      expect(screen.queryByRole("link", { name: /Check original evidence/ })).toBeNull();
      reply = mockResponse({ body: { ...confirmed, stop: { ...confirmed.stop, run_id: "e".repeat(32) } } });
      await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
      expect(await screen.findByText(/did not provide a matching Ordinary Stop receipt/)).toBeVisible();
      expect(screen.queryByText(/Runner confirmed termination/)).toBeNull();
      expect(screen.queryByRole("link", { name: /Check original evidence/ })).toBeNull();

      reply = mockResponse({ body: confirmed });
      await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
      expect(await screen.findByText(/Runner confirmed termination/)).toBeVisible();
      expect(screen.getByText(execution.run_id)).toBeVisible();
      expect(screen.getByRole("link", { name: /Check original evidence/ })).toHaveAttribute(
        "href", `vardrsec-contact-${execution.binding}:ordinary-recover/${program_id}/${id}`);
    } finally {
      online.mockRestore();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("checks an installation's server-relative lease at selection, click, and expiry", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    jest.useFakeTimers({ now: new Date("2030-04-01T00:00:00Z") });
    const lease = { binding: STATUS_BINDING, observed_at: "2026-12-07T10:00:00.000000+00:00",
      expires_at: "2026-12-07T10:00:04.500000+00:00" };
    const job = { ...STATUS_JOB, local_context_installations: [
      lease, "b".repeat(64),
      { ...lease, binding: "c".repeat(64), expires_at: "2026-12-07T10:05:01Z" },
      { ...lease, binding: "d".repeat(64), observed_at: "2026-02-31T10:00:00Z" },
      { ...lease, binding: "e".repeat(64), expires_at: "2026-12-07T09:59:59Z" },
      { ...lease, binding: "invalid" },
    ] };
    try {
      const { unmount } = renderWithApp(<JobsSection engagementId={job.program_id} />, { routes: {
        ...BASE_ROUTES, [`GET /engagements/${job.program_id}/jobs`]: { body: { jobs: [job] } },
      } });
      await act(async () => {});
      fireEvent.click(screen.getByRole("row", { name: /gate|api assessment/i }));
      const links = screen.getAllByRole("link", { name: /Check local job status/ });
      expect(links).toHaveLength(1);
      expect(links[0]).toHaveAttribute("href", `vardrsec-contact-${STATUS_BINDING}:context/${job.program_id}/${job.id}`);

      await act(async () => { jest.advanceTimersByTime(4500); });
      // The next one-second render has not run yet. The expired action is already blocked.
      expect(fireEvent.click(links[0])).toBe(false);
      await act(async () => { jest.advanceTimersByTime(500); });
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      expect(screen.getByRole("button", { name: "Copy job ID" })).toBeVisible();
      unmount();
    } finally {
      jest.useRealTimers();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("clears desktop links on a failed Jobs refresh and ignores an earlier successful response", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    jest.useFakeTimers();
    const job = { ...STATUS_JOB, local_context_installations: [{
      binding: STATUS_BINDING, observed_at: "2026-12-07T10:00:00Z", expires_at: "2026-12-07T10:04:00Z",
    }] };
    const list = `/engagements/${job.program_id}/jobs`;
    const body = { jobs: [job] };
    const routes = makeAuthFetch(BASE_ROUTES);
    let resolveEarlier!: (response: Response) => void;
    const earlier = new Promise<Response>(resolve => { resolveEarlier = resolve; });
    let polls = 0;
    const authFetch = jest.fn((path: string, init?: RequestInit) => {
      if (path !== list) return routes(path, init);
      polls++;
      if (polls === 1) return Promise.resolve(mockResponse({ body }));
      if (polls === 2) return earlier;
      return Promise.resolve(mockResponse({ ok: false, status: 503 }));
    });
    try {
      const { unmount } = renderWithApp(<JobsSection engagementId={job.program_id} />, { overrides: { authFetch } });
      await act(async () => {});
      fireEvent.click(screen.getByRole("row", { name: /gate|api assessment/i }));
      expect(screen.getByRole("link", { name: /Check local job status/ })).toBeVisible();

      await act(async () => { jest.advanceTimersByTime(35000); });
      expect(polls).toBe(3);
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      expect(screen.getByRole("button", { name: "Copy job ID" })).toBeVisible();
      await act(async () => { resolveEarlier(mockResponse({ body })); });
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      expect(screen.getByRole("row", { name: /gate|api assessment/i })).toBeVisible();
      unmount();
    } finally {
      jest.useRealTimers();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("applies a completed Jobs snapshot while a newer refresh and runner status are still pending", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    jest.useFakeTimers();
    const list = `/engagements/${STATUS_JOB.program_id}/jobs`;
    const body = { jobs: [{ ...STATUS_JOB, local_context_installations: [{
      binding: STATUS_BINDING, observed_at: "2026-12-07T10:00:00Z", expires_at: "2026-12-07T10:04:00Z",
    }] }] };
    const routes = makeAuthFetch(BASE_ROUTES);
    let resolveEarlier!: (response: Response) => void;
    let resolveLater!: (response: Response) => void;
    const earlier = new Promise<Response>(resolve => { resolveEarlier = resolve; });
    const later = new Promise<Response>(resolve => { resolveLater = resolve; });
    const pendingRunnerStatus = new Promise<Response>(() => {});
    let polls = 0;
    const authFetch = jest.fn((path: string, init?: RequestInit) => {
      if (path === "/runner/status" && polls > 1) return pendingRunnerStatus;
      if (path !== list) return routes(path, init);
      polls++;
      if (polls === 1) return Promise.resolve(mockResponse({ body: { jobs: [STATUS_JOB] } }));
      return polls === 2 ? earlier : later;
    });
    try {
      const { unmount } = renderWithApp(<JobsSection engagementId={STATUS_JOB.program_id} />, { overrides: { authFetch } });
      await act(async () => {});
      fireEvent.click(screen.getByRole("row", { name: /gate|api assessment/i }));
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      await act(async () => { jest.advanceTimersByTime(35000); });
      expect(polls).toBe(3);
      await act(async () => { resolveEarlier(mockResponse({ body })); });
      expect(screen.getByRole("link", { name: /Check local job status/ })).toBeVisible();
      await act(async () => { resolveLater(mockResponse({ ok: false, status: 503 })); });
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      expect(screen.getByRole("button", { name: "Copy job ID" })).toBeVisible();
      unmount();
    } finally {
      jest.useRealTimers();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("clears and fences desktop links when the browser goes offline", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    const online = jest.spyOn(navigator, "onLine", "get").mockReturnValue(true);
    jest.useFakeTimers();
    const list = `/engagements/${STATUS_JOB.program_id}/jobs`;
    const body = { jobs: [{ ...STATUS_JOB, local_context_installations: [{
      binding: STATUS_BINDING, observed_at: "2026-12-07T10:00:00Z", expires_at: "2026-12-07T10:04:00Z",
    }] }] };
    const routes = makeAuthFetch(BASE_ROUTES);
    let resolveEarlier!: (response: Response) => void;
    const earlier = new Promise<Response>(resolve => { resolveEarlier = resolve; });
    let polls = 0;
    const authFetch = jest.fn((path: string, init?: RequestInit) => {
      if (path !== list) return routes(path, init);
      polls++;
      return polls === 2 ? earlier : Promise.resolve(mockResponse({ body }));
    });
    try {
      const { unmount } = renderWithApp(<JobsSection engagementId={STATUS_JOB.program_id} />, { overrides: { authFetch } });
      await act(async () => {});
      fireEvent.click(screen.getByRole("row", { name: /gate|api assessment/i }));
      await act(async () => { jest.advanceTimersByTime(30000); });
      expect(polls).toBe(2);
      online.mockReturnValue(false);
      expect(fireEvent.click(screen.getByRole("link", { name: /Check local job status/ }))).toBe(false);
      fireEvent(window, new Event("offline"));
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      expect(screen.getByRole("button", { name: "Copy job ID" })).toBeVisible();

      online.mockReturnValue(true);
      await act(async () => { resolveEarlier(mockResponse({ body })); });
      expect(screen.queryByRole("link", { name: /Check local job status/ })).toBeNull();
      await act(async () => { jest.advanceTimersByTime(5000); });
      expect(polls).toBe(3);
      expect(screen.getByRole("link", { name: /Check local job status/ })).toBeVisible();
      unmount();
    } finally {
      jest.useRealTimers();
      online.mockRestore();
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it.each([
    ["registered", "Map has a signed approval registered for this job."],
    ["expired", "The signed approval window for this job has expired."],
    ["revoked", "The signed approval for this job was revoked."],
    ["upcoming", "The signed approval window for this job has not opened."],
    ["issued", "Map already issued an execution contract for this job."],
    ["consumed", "The execution contract for this job has already been consumed."],
    ["unavailable", "Map could not verify the linked approval for this job."],
  ])("shows the observed %s approval without a review or launch action", async (state, message) => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    try {
      const job = { ...NEW_JOB, id: "e27e983a-4bb4-45b5-9df2-e4a22d115a33", program_id: PROGRAM_ID,
        tool_type: "vardrgate_api_test", authorization_contract_required: true,
        local_review_installations: ["c".repeat(64)],
        managed_approval: { state, observed_at: "2026-12-07T10:00:00+00:00" },
        run_requested_at: "2026-12-07T10:00:01+00:00" };
      const executionPath = `/jobs/${job.id}/execution`;
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
        ...BASE_ROUTES, [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [job] } },
        [`GET ${executionPath}`]: { ok: false, status: 404 },
      } });
      await userEvent.click(await screen.findByRole("row", { name: /gate|api assessment/i }));
      expect(await screen.findByText(message)).toBeVisible();
      expect(screen.queryByRole("link", { name: /open unsigned review/i })).toBeNull();
      const guidance = /Use this job ID in the local owner workflow.*Launch still requires current local authorization and successful worker checks/;
      if (state === "registered") {
        expect(screen.getByText(guidance)).toBeVisible();
        expect(screen.getByText(/^Run requested /)).toBeVisible();
        expect(screen.getByText(/Map records this request for audit/)).toBeVisible();
        expect(authFetch.mock.calls.some(([path]) => path === executionPath)).toBe(false);
        await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
        expect(await screen.findByText(/^No execution receipt available for this job\./)).toBeVisible();
        expect(authFetch).toHaveBeenCalledWith(executionPath, { cache: "no-store", signal: expect.any(AbortSignal) });
      } else {
        expect(screen.queryByText(guidance)).toBeNull();
      }
      expect(authFetch.mock.calls.some(([, init]) => init?.method && init.method !== "GET")).toBe(false);
    } finally {
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("shows server event times in UTC without inventing times for undated events", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const job = { ...NEW_JOB, status: "failed" };
    const event = { job_id: job.id };
    try {
      renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
        ...BASE_ROUTES,
        [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [job] } },
        [`GET /jobs/${job.id}/events`]: { body: { events: [
          { ...event, id: "claim", kind: "started", text: "Synthetic claim observed", created_at: "2026-12-07T10:11:12" },
          { ...event, id: "running", kind: "running", text: "Synthetic progress observed", created_at: "2026-12-07T12:11:14+02:00" },
          { ...event, id: "missing", kind: "log", text: "Synthetic undated event", created_at: null },
          { ...event, id: "invalid", kind: "failed", text: "Synthetic event with invalid time", created_at: "invalid" },
        ] } },
      } });
      await userEvent.click(await screen.findByRole("row", { name: /nuclei/i }));
      expect(await screen.findByText("2026-12-07 10:11:12 UTC")).toHaveAttribute("datetime", "2026-12-07T10:11:12.000Z");
      expect(screen.getByText("2026-12-07 10:11:14 UTC")).toHaveAttribute("datetime", "2026-12-07T10:11:14.000Z");
      expect(screen.getByText("Synthetic undated event").parentElement?.querySelector("time")).toBeNull();
      expect(screen.getByText("Synthetic event with invalid time").parentElement?.querySelector("time")).toBeNull();
    } finally {
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("holds Full evidence recovery when a terminal receipt has no recovery binding", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    try {
      const job = { ...NEW_JOB, status: "done" };
      renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
        ...BASE_ROUTES,
        [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [job] } },
        [`GET /jobs/${job.id}/execution`]: { body: {
          job_id: job.id, state: "completed", termination_confirmed: false,
        } },
      } });
      await userEvent.click(await screen.findByRole("row", { name: /nuclei/i }));
      await userEvent.click(await screen.findByRole("button", { name: "Check execution status" }));
      expect(await screen.findByText("Local evidence recovery is unavailable. Map has no recovery binding for this attempt.")).toBeVisible();
      expect(screen.queryByRole("link", { name: /Check local evidence/ })).toBeNull();
    } finally {
      env.restore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("reads the selected job receipt and requires Runner confirmation before reporting termination", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const env = jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "full" });
    const running = { ...NEW_JOB, id: "ce494273-20da-42d8-955c-191ba36ee0a0", status: "running" };
    const path = `/jobs/${running.id}/execution`;
    const binding = "b".repeat(64);
    const attempt = "f124ebdc-38ea-452b-a231-59e43d739d48";
    const receipt = { job_id: running.id, state: "cancel_requested", termination_confirmed: false, managed_attempt_id: attempt,
      journal_recovery: { engagement_id: PROGRAM_ID, association_sha256: "a".repeat(64), installations: [binding, "invalid"] } };
    const routes = {
      ...BASE_ROUTES,
      [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [running] } },
      [`GET ${path}`]: { body: receipt },
    };
    const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes });
    await userEvent.click(await screen.findByRole("row", { name: /nuclei/i }));
    const check = await screen.findByRole("button", { name: "Check execution status" });
    await userEvent.click(check);
    expect(await screen.findByText(/Stop requested\. Awaiting Runner confirmation/)).toBeInTheDocument();
    expect(screen.getByText(attempt)).toBeVisible();
    expect(screen.getByRole("link", { name: /Check local evidence/ })).toHaveAttribute("href",
      `vardrsec-contact-${binding}:recover/${running.id}/${attempt}`);
    expect(screen.getByText(/Local evidence stays held/)).toBeVisible();
    receipt.journal_recovery.engagement_id = "wrong-engagement";
    await userEvent.click(check);
    expect(await screen.findByText(/Stop requested\. Awaiting Runner confirmation/)).toBeVisible();
    expect(screen.queryByRole("link", { name: /Check local evidence/ })).toBeNull();
    env.restore();
    Object.assign(receipt, { state: "cancelled", termination_confirmed: true, job_id: "different-job" });
    await userEvent.click(check);
    expect(await screen.findByText(/Execution status unavailable/)).toBeInTheDocument();
    expect(screen.queryByText(attempt)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Check local evidence/ })).toBeNull();
    receipt.job_id = running.id;
    receipt.managed_attempt_id = "malformed";
    await userEvent.click(check);
    expect(await screen.findByText(/Runner confirmed termination/)).toBeInTheDocument();
    expect(screen.queryByText("malformed")).not.toBeInTheDocument();
    expect(authFetch).toHaveBeenCalledWith(path, { cache: "no-store", signal: expect.any(AbortSignal) });
    expect(authFetch.mock.calls.some(([, init]) => init?.method && init.method !== "GET")).toBe(false);
    localStorage.removeItem("vardrmap:jobs:prefs");
  });

  it.each([
    ["active", "Runner holds an active execution lease."],
    ["cancel_requested", "Stop requested. Awaiting Runner confirmation."],
  ])("marks a previously observed %s outcome uncertain on disconnect", async (state, message) => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const online = jest.spyOn(window.navigator, "onLine", "get").mockReturnValue(true);
    const job = { ...NEW_JOB, status: "running" };
    try {
      renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
        ...BASE_ROUTES,
        [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [job] } },
        [`GET /jobs/${job.id}/execution`]: { body: { job_id: job.id, state, termination_confirmed: false } },
      } });
      await userEvent.click(await screen.findByRole("row", { name: /nuclei/i }));
      await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
      expect(await screen.findByText(new RegExp(message))).toBeVisible();
      online.mockReturnValue(false);
      act(() => window.dispatchEvent(new Event("offline")));
      expect(screen.getByText(/Execution outcome uncertain\. Runner termination is unconfirmed/)).toBeVisible();
      expect(screen.queryByText(new RegExp(message))).toBeNull();
    } finally {
      online.mockRestore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("does not adopt an in-flight receipt after an offline event", async () => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const online = jest.spyOn(window.navigator, "onLine", "get").mockReturnValue(true);
    const job = { ...NEW_JOB, status: "running" };
    const routes = makeAuthFetch({
      ...BASE_ROUTES,
      [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [job] } },
    });
    let finish!: (response: Response) => void;
    const response = new Promise<Response>(resolve => { finish = resolve; });
    const authFetch = jest.fn((path: string, init?: RequestInit) =>
      path === `/jobs/${job.id}/execution` ? response : routes(path, init));
    try {
      renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { overrides: { authFetch } });
      await userEvent.click(await screen.findByRole("row", { name: /nuclei/i }));
      await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
      online.mockReturnValue(false);
      act(() => window.dispatchEvent(new Event("offline")));
      await act(async () => finish(mockResponse({ body: {
        job_id: job.id, state: "cancelled", termination_confirmed: true,
      } })));
      expect(screen.getByText(/Execution outcome uncertain\. Runner termination is unconfirmed/)).toBeVisible();
      expect(screen.queryByText(/Runner confirmed termination/)).toBeNull();
      const call = authFetch.mock.calls.find(([path]) => path === `/jobs/${job.id}/execution`);
      expect(call?.[1]?.signal?.aborted).toBe(true);
    } finally {
      online.mockRestore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it("bounds refresh of a live lease and ignores a reply received after the deadline", async () => {
    jest.useFakeTimers();
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const job = { ...NEW_JOB, status: "running" };
    const path = `/jobs/${job.id}/execution`;
    const routes = makeAuthFetch({
      ...BASE_ROUTES,
      [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [job] } },
    });
    const initial = mockResponse({ body: { job_id: job.id, state: "active", termination_confirmed: false } });
    let finish!: (response: Response) => void;
    const delayed = new Promise<Response>(resolve => { finish = resolve; });
    const signals: (AbortSignal | null | undefined)[] = [];
    const authFetch = jest.fn((request: string, init?: RequestInit) => {
      if (request !== path) return routes(request, init);
      signals.push(init?.signal);
      return signals.length === 1 ? Promise.resolve(initial) : delayed;
    });
    try {
      const user = userEvent.setup({ advanceTimers: jest.advanceTimersByTime });
      renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { overrides: { authFetch } });
      await user.click(await screen.findByRole("row", { name: /nuclei/i }));
      await user.click(screen.getByRole("button", { name: "Check execution status" }));
      expect(await screen.findByText(/Runner holds an active execution lease/)).toBeVisible();
      await act(async () => { jest.advanceTimersByTime(3000); });
      expect(signals).toHaveLength(2);
      await act(async () => { jest.advanceTimersByTime(5000); });
      expect(signals[1]?.aborted).toBe(true);
      expect(screen.getByText(/Execution outcome uncertain\. Runner termination is unconfirmed/)).toBeVisible();
      expect(screen.queryByText(/Runner holds an active execution lease/)).toBeNull();
      expect(screen.getByRole("button", { name: "Check execution status" })).toBeEnabled();
      await act(async () => finish(mockResponse({ body: { job_id: job.id, state: "cancelled", termination_confirmed: true } })));
      expect(screen.queryByText(/Runner confirmed termination/)).toBeNull();
      await act(async () => { jest.advanceTimersByTime(10000); });
      expect(signals).toHaveLength(2);
    } finally {
      jest.useRealTimers();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it.each([true, false])("only shows failed-terminal proof for the exact selected attempt (%s)", async matches => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const online = jest.spyOn(window.navigator, "onLine", "get").mockReturnValue(true);
    const job = { ...STATUS_JOB, status: "failed" };
    const engagement = job.program_id;
    const attempt = "f124ebdc-38ea-452b-a231-59e43d739d48";
    try {
      renderWithApp(<JobsSection engagementId={engagement} />, { routes: {
        ...BASE_ROUTES,
        [`GET /engagements/${engagement}/jobs`]: { body: { jobs: [job] } },
        [`GET /jobs/${job.id}/execution`]: { body: {
          job_id: job.id, state: "failed", termination_confirmed: false, managed_attempt_id: attempt,
          managed_stop: {
            job_id: job.id, engagement_id: engagement,
            attempt_id: matches ? attempt : "22222222-0000-4000-8000-000000000001",
            outcome: "failed", termination_confirmed: true,
          },
        } },
      } });
      await userEvent.click(await screen.findByRole("row", { name: /api assessment|vardrgate/i }));
      await userEvent.click(screen.getByRole("button", { name: "Check execution status" }));
      expect(await screen.findByText(/Runner reported failure/)).toBeVisible();
      if (matches) {
        expect(screen.getByText("Termination confirmed.")).toBeVisible();
        online.mockReturnValue(false);
        act(() => window.dispatchEvent(new Event("offline")));
        expect(screen.getByText("Termination confirmed.")).toBeVisible();
        expect(screen.getByText(/Runner reported failure/)).toBeVisible();
      } else {
        expect(screen.queryByText("Termination confirmed.")).toBeNull();
      }
    } finally {
      online.mockRestore();
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it.each([
    [new SessionExpiredError(), "Sign in again to check execution status."],
    [new TypeError("Failed to fetch"), "Could not reach Map to check execution status."],
    [403, "Access to the execution receipt was denied."],
    [404, "No execution receipt available for this job."],
    [503, "Map could not provide the execution receipt (HTTP 503)."],
  ] as const)("reports a receipt lookup fault independently of Runner for %s", async (fault, message) => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const routes = makeAuthFetch({
      ...BASE_ROUTES,
      [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [NEW_JOB] } },
    });
    const authFetch = async (path: string, init?: RequestInit) => {
      if (path !== `/jobs/${NEW_JOB.id}/execution`) return routes(path, init);
      if (typeof fault === "number") return mockResponse({ ok: false, status: fault });
      throw fault;
    };
    try {
      renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { overrides: { authFetch } });
      await userEvent.click(await screen.findByRole("row", { name: /nuclei/i }));
      await userEvent.click(await screen.findByRole("button", { name: "Check execution status" }));
      expect(await screen.findByRole("status")).toHaveTextContent(message);
      expect(screen.queryByRole("link", { name: /Check local evidence/ })).toBeNull();
    } finally {
      localStorage.removeItem("vardrmap:jobs:prefs");
    }
  });

  it.each([false, true])("orders ancillary results independently of Jobs when newer response wins first (%s)", async newerFirst => {
    jest.useFakeTimers();
    const checked = new Date().toISOString();
    const routes = makeAuthFetch({ ...BASE_ROUTES, [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [NEW_JOB] } } });
    const online = mockResponse({ body: {
      schema_version: 1, checked_at: checked, stale_after_seconds: 300,
      runners: [{ online: true, freshness: "recent", last_seen: checked, hostname: "fixture", version: "1.0", os: "Linux", tools: {} }],
    } });
    const unavailable = mockResponse({ ok: false, status: 503 });
    let resolveOlder!: (response: Response) => void;
    let resolveNewer!: (response: Response) => void;
    const older = new Promise<Response>(resolve => { resolveOlder = resolve; });
    const newer = new Promise<Response>(resolve => { resolveNewer = resolve; });
    let statusRequests = 0;
    const authFetch = jest.fn((path: string, init?: RequestInit) => {
      if (path !== "/runner/status") return routes(path, init);
      statusRequests++;
      if (statusRequests === 1) return Promise.resolve(unavailable);
      return statusRequests === 2 ? older : newer;
    });
    try {
      const { unmount } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { overrides: { authFetch } });
      await act(async () => {});
      await act(async () => { jest.advanceTimersByTime(35000); });
      expect(statusRequests).toBe(3);
      const bridge = screen.getByTestId("bridge-stub");
      expect(bridge).toHaveAttribute("data-online", "false");
      if (newerFirst) {
        await act(async () => { resolveNewer(unavailable); });
        await act(async () => { resolveOlder(online); });
      } else {
        await act(async () => { resolveOlder(online); });
        expect(bridge).toHaveAttribute("data-online", "true");
        await act(async () => { resolveNewer(unavailable); });
      }
      expect(bridge).toHaveAttribute("data-online", "false");
      expect(bridge).toHaveAttribute("data-has-report", "false");
      unmount();
    } finally {
      jest.useRealTimers();
    }
  });

  it("clears previous Runner contact when a later poll fails", async () => {
    jest.useFakeTimers();
    const checked = new Date().toISOString();
    const routes = makeAuthFetch({...BASE_ROUTES, "GET /runner/status": {body:{
      schema_version:1, checked_at:checked, stale_after_seconds:300, runners:[{
        online:true, freshness:"recent", last_seen:checked, hostname:"fixture", version:"1.0", os:"Linux", tools:{},
      }],
    }}});
    let failed = false;
    const authFetch = jest.fn((path: string, init?: RequestInit) => path === "/runner/status" && failed ?
      Promise.resolve(mockResponse({ok:false, status:503})) : routes(path, init));
    try {
      const view = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {overrides:{authFetch}});
      await act(async () => { await Promise.resolve(); });
      expect(screen.getByTestId("bridge-stub")).toHaveAttribute("data-online", "true");
      failed = true;
      await act(async () => { jest.advanceTimersByTime(30000); });
      expect(screen.getByTestId("bridge-stub")).toHaveAttribute("data-online", "false");
      expect(screen.getByTestId("bridge-stub")).toHaveAttribute("data-has-report", "false");
      view.unmount();
    } finally { jest.useRealTimers(); }
  });

  it("fetches jobs, runner status and recon count on mount, and no schedules", async () => {
    const { authFetch } = renderWithApp(
      <JobsSection engagementId={PROGRAM_ID} />,
      { routes: BASE_ROUTES },
    );

    await waitFor(() => {
      expect(authFetch).toHaveBeenCalledWith(`/engagements/${PROGRAM_ID}/jobs`);
      expect(authFetch).toHaveBeenCalledWith("/runner/status");
      expect(authFetch).toHaveBeenCalledWith(`/engagements/${PROGRAM_ID}/recon?limit=1`);
    });
    expect(authFetch).not.toHaveBeenCalledWith(`/engagements/${PROGRAM_ID}/schedules`);
  });

  it("renders the Composer panel", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: BASE_ROUTES });
    expect(await screen.findByText("Queue a Job")).toBeInTheDocument();
  });

  it("selecting a pipeline does not queue anything on its own", async () => {
    const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
      routes: {
        ...BASE_ROUTES,
        [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } },
      },
    });

    await screen.findByText("Queue a Job");
    await userEvent.click(await screen.findByRole("button", { name: "Select Attack Surface" }));

    expect(authFetch).not.toHaveBeenCalledWith(
      `/engagements/${PROGRAM_ID}/pipelines`,
      expect.objectContaining({ method: "POST" }),
    );
  });

  it("starts a Full pipeline with one Run click and no confirmation dialog", async () => {
    const confirmSpy = jest.spyOn(window, "confirm").mockReturnValue(false);
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
        routes: {
          ...BASE_ROUTES,
          [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [], auto_dispatch_available: true } },
          [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } },
        },
      });
      await screen.findByText("Run a Job or Pipeline");
      await userEvent.click(screen.getByRole("button", { name: "Select Attack Surface" }));
      await userEvent.click(screen.getByRole("button", { name: /^Run$/ }));

      await waitFor(() => expect(authFetch).toHaveBeenCalledWith(
        `/engagements/${PROGRAM_ID}/pipelines`, expect.objectContaining({ method: "POST" }),
      ));
      expect(confirmSpy).not.toHaveBeenCalled();
      const call = authFetch.mock.calls.find((c: unknown[]) => c[0] === `/engagements/${PROGRAM_ID}/pipelines`);
      expect(JSON.parse((call![1] as { body: string }).body)).toMatchObject({ auto_run: true });
    } finally {
      confirmSpy.mockRestore();
    }
  });

  it("queues the Attack Surface chain via POST /pipelines once confirmed", async () => {
    const confirmSpy = jest.spyOn(window, "confirm").mockReturnValue(true);
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
        routes: {
          ...BASE_ROUTES,
          [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } },
        },
      });

      await screen.findByText("Queue a Job");
      await userEvent.click(await screen.findByRole("button", { name: "Select Attack Surface" }));
      await userEvent.click(await screen.findByRole("button", { name: "Queue Pipeline" }));

      await waitFor(() =>
        expect(authFetch).toHaveBeenCalledWith(
          `/engagements/${PROGRAM_ID}/pipelines`,
          expect.objectContaining({ method: "POST" }),
        ),
      );
      const call = authFetch.mock.calls.find((c: unknown[]) => c[0] === `/engagements/${PROGRAM_ID}/pipelines`);
      const stages = JSON.parse((call![1] as { body: string }).body).stages;
      expect(stages.map((s: { tool_type: string }) => s.tool_type)).toEqual(["subfinder", "dnsx", "httpx", "nuclei"]);
    } finally {
      confirmSpy.mockRestore();
    }
  });

  it("cancelling the confirm queues nothing", async () => {
    const confirmSpy = jest.spyOn(window, "confirm").mockReturnValue(false);
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
        routes: {
          ...BASE_ROUTES,
          [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } },
        },
      });

      await screen.findByText("Queue a Job");
      await userEvent.click(await screen.findByRole("button", { name: "Select Attack Surface" }));
      await userEvent.click(await screen.findByRole("button", { name: "Queue Pipeline" }));

      expect(confirmSpy).toHaveBeenCalled();
      expect(authFetch).not.toHaveBeenCalledWith(
        `/engagements/${PROGRAM_ID}/pipelines`,
        expect.objectContaining({ method: "POST" }),
      );
    } finally {
      confirmSpy.mockRestore();
    }
  });

  it("excluding a stage posts only the included ones, still chained", async () => {
    const confirmSpy = jest.spyOn(window, "confirm").mockReturnValue(true);
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
        routes: {
          ...BASE_ROUTES,
          [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } },
        },
      });

      await screen.findByText("Queue a Job");
      await userEvent.click(await screen.findByRole("button", { name: "Select Attack Surface" }));
      // Drop the middle stage — the survivors must still be posted in order.
      await userEvent.click(screen.getByRole("button", { name: "Exclude httpx" }));
      await userEvent.click(screen.getByRole("button", { name: "Queue Pipeline" }));

      await waitFor(() =>
        expect(authFetch).toHaveBeenCalledWith(
          `/engagements/${PROGRAM_ID}/pipelines`,
          expect.objectContaining({ method: "POST" }),
        ),
      );
      const call = authFetch.mock.calls.find((c: unknown[]) => c[0] === `/engagements/${PROGRAM_ID}/pipelines`);
      const stages = JSON.parse((call![1] as { body: string }).body).stages;
      expect(stages.map((s: { tool_type: string }) => s.tool_type)).toEqual(["subfinder", "dnsx", "nuclei"]);
    } finally {
      confirmSpy.mockRestore();
    }
  });

  it("excluding every stage disables Queue Pipeline", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: BASE_ROUTES });

    await screen.findByText("Queue a Job");
    await userEvent.click(await screen.findByRole("button", { name: "Select Attack Surface" }));
    for (const tool of ["subfinder", "dnsx", "httpx", "nuclei"]) {
      await userEvent.click(screen.getByRole("button", { name: `Exclude ${tool}` }));
    }

    expect(screen.getByRole("button", { name: "Queue Pipeline" })).toBeDisabled();
    expect(screen.getByText("include at least one stage to queue")).toBeInTheDocument();
  });

  it("re-including a stage restores it to its original position", async () => {
    const confirmSpy = jest.spyOn(window, "confirm").mockReturnValue(true);
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
        routes: {
          ...BASE_ROUTES,
          [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } },
        },
      });

      await screen.findByText("Queue a Job");
      await userEvent.click(await screen.findByRole("button", { name: "Select Attack Surface" }));
      await userEvent.click(screen.getByRole("button", { name: "Exclude subfinder" }));
      await userEvent.click(screen.getByRole("button", { name: "Include subfinder" }));
      await userEvent.click(screen.getByRole("button", { name: "Queue Pipeline" }));

      await waitFor(() =>
        expect(authFetch).toHaveBeenCalledWith(
          `/engagements/${PROGRAM_ID}/pipelines`,
          expect.objectContaining({ method: "POST" }),
        ),
      );
      const call = authFetch.mock.calls.find((c: unknown[]) => c[0] === `/engagements/${PROGRAM_ID}/pipelines`);
      const stages = JSON.parse((call![1] as { body: string }).body).stages;
      expect(stages.map((s: { tool_type: string }) => s.tool_type)).toEqual(["subfinder", "dnsx", "httpx", "nuclei"]);
    } finally {
      confirmSpy.mockRestore();
    }
  });

  it("stage exclusions are scoped per pipeline", async () => {
    const confirmSpy = jest.spyOn(window, "confirm").mockReturnValue(true);
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
        routes: {
          ...BASE_ROUTES,
          [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } },
        },
      });

      await screen.findByText("Queue a Job");
      // httpx appears in both chains — excluding it from one must not touch the other.
      await userEvent.click(await screen.findByRole("button", { name: "Select Attack Surface" }));
      await userEvent.click(screen.getByRole("button", { name: "Exclude httpx" }));

      await userEvent.click(screen.getByRole("button", { name: "Select Host Enumeration" }));
      await userEvent.click(screen.getByRole("button", { name: "Queue Pipeline" }));

      await waitFor(() =>
        expect(authFetch).toHaveBeenCalledWith(
          `/engagements/${PROGRAM_ID}/pipelines`,
          expect.objectContaining({ method: "POST" }),
        ),
      );
      const call = authFetch.mock.calls.find((c: unknown[]) => c[0] === `/engagements/${PROGRAM_ID}/pipelines`);
      const stages = JSON.parse((call![1] as { body: string }).body).stages;
      expect(stages.map((s: { tool_type: string }) => s.tool_type)).toEqual(["naabu", "httpx"]);
    } finally {
      confirmSpy.mockRestore();
    }
  });

  it("API Assessment cannot be queued until a test case is chosen", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: ROUTES_WITH_CASE });

    await screen.findByText("Queue a Job");
    await userEvent.click(await screen.findByRole("button", { name: "Select API Assessment" }));

    // A vardrgate job without a case is a guaranteed 400 — block it here.
    expect(screen.getByRole("button", { name: "Queue Pipeline" })).toBeDisabled();

    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Authorization test case" }), "tc-1",
    );
    expect(screen.getByRole("button", { name: "Queue Pipeline" })).toBeEnabled();
  });

  it("API Assessment posts the chosen case on the vardrgate stage", async () => {
    const confirmSpy = jest.spyOn(window, "confirm").mockReturnValue(true);
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
        routes: ROUTES_WITH_CASE,
      });

      await screen.findByText("Queue a Job");
      await userEvent.click(await screen.findByRole("button", { name: "Select API Assessment" }));
      await userEvent.selectOptions(
        await screen.findByRole("combobox", { name: "Authorization test case" }), "tc-1",
      );
      await userEvent.click(screen.getByRole("button", { name: "Queue Pipeline" }));

      await waitFor(() =>
        expect(authFetch).toHaveBeenCalledWith(
          `/engagements/${PROGRAM_ID}/pipelines`,
          expect.objectContaining({ method: "POST" }),
        ),
      );
      const call = authFetch.mock.calls.find((c: unknown[]) => c[0] === `/engagements/${PROGRAM_ID}/pipelines`);
      const stages = JSON.parse((call![1] as { body: string }).body).stages;
      expect(stages.map((s: { tool_type: string }) => s.tool_type)).toEqual(["httpx", "vardrgate_api_test"]);
      // The reference must ride on the vardrgate stage, not the httpx one.
      expect(stages[1].config.test_case_id).toBe("tc-1");
      expect(stages[0].config.test_case_id).toBeUndefined();
    } finally {
      confirmSpy.mockRestore();
    }
  });

  it("excluding the vardrgate stage drops the test case requirement", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: ROUTES_WITH_CASE });

    await screen.findByText("Queue a Job");
    await userEvent.click(await screen.findByRole("button", { name: "Select API Assessment" }));
    expect(screen.getByRole("button", { name: "Queue Pipeline" })).toBeDisabled();

    await userEvent.click(screen.getByRole("button", { name: "Exclude vardrgate_api_test" }));
    // httpx alone needs no case.
    expect(screen.getByRole("button", { name: "Queue Pipeline" })).toBeEnabled();
  });

  it.each([false, true])("the standalone vardrgate tool posts its case with managed authorization %s", async (managed) => {
    const managedJobId = "01234567-89ab-cdef-0123-456789abcdef";
    const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
      routes: {
        ...ROUTES_WITH_CASE,
        ...(managed ? { [`POST /engagements/${PROGRAM_ID}/jobs`]: { body: {
          ...ROUTES_WITH_CASE[`POST /engagements/${PROGRAM_ID}/jobs`].body,
          id: managedJobId,
          warnings: [{ reason: "scope", message: "Review configured scope." }],
        } } } : {}),
      },
    });

    await screen.findByText("Queue a Job");
    await openTools();
    await userEvent.click(await screen.findByRole("button", { name: "Select vardrgate" }));
    expect(screen.getByRole("button", { name: "Queue Job" })).toBeDisabled();

    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Authorization test case" }), "tc-1",
    );
    const managedOption = screen.getByRole("checkbox", { name: "Require managed authorization" });
    expect(managedOption).not.toBeChecked();
    if (managed) await userEvent.click(managedOption);
    await userEvent.click(screen.getByRole("button", { name: "Queue Job" }));

    await waitFor(() =>
      expect(authFetch).toHaveBeenCalledWith(
        `/engagements/${PROGRAM_ID}/jobs`,
        expect.objectContaining({ method: "POST" }),
      ),
    );
    // /jobs is also fetched on mount, so match the POST specifically.
    const call = authFetch.mock.calls.find(
      (c: unknown[]) =>
        c[0] === `/engagements/${PROGRAM_ID}/jobs` &&
        (c[1] as { method?: string } | undefined)?.method === "POST",
    );
    const sent = JSON.parse((call![1] as { body: string }).body);
    expect(sent.tool_type).toBe("vardrgate_api_test");
    expect(sent.config).toEqual({ test_case_id: "tc-1" });
    if (managed) {
      expect(sent.authorization_contract_required).toBe(true);
      expect(await screen.findByText(`Managed job ${managedJobId} queued. Separate operator approval is required before execution. Warnings: Review configured scope.`)).toBeInTheDocument();
      await userEvent.selectOptions(screen.getByRole("combobox", { name: "Authorization test case" }), "");
      expect(managedOption).not.toBeChecked();
      await userEvent.click(managedOption);
      await openTools();
      await userEvent.click(screen.getByRole("button", { name: "Select nuclei" }));
      expect(screen.queryByRole("checkbox", { name: "Require managed authorization" })).not.toBeInTheDocument();
      await openTools();
      await userEvent.click(screen.getByRole("button", { name: "Select vardrgate" }));
      expect(screen.getByRole("checkbox", { name: "Require managed authorization" })).not.toBeChecked();
    } else {
      expect(sent).not.toHaveProperty("authorization_contract_required");
    }
  });

  it("with no stored cases the picker explains why vardrgate cannot run", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: BASE_ROUTES });

    await screen.findByText("Queue a Job");
    await openTools();
    await userEvent.click(await screen.findByRole("button", { name: "Select vardrgate" }));

    expect(screen.getByText(/no test cases stored/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Queue Job" })).toBeDisabled();
  });

  it("selecting a tool clears the pipeline selection", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: BASE_ROUTES });

    await screen.findByText("Queue a Job");
    const pipeline = await screen.findByRole("button", { name: "Select Attack Surface" });
    await userEvent.click(pipeline);
    expect(pipeline).toHaveAttribute("aria-pressed", "true");

    await openTools();
    const subfinder = screen.getByRole("button", { name: "Select subfinder" });
    await userEvent.click(subfinder);
    expect(pipeline).toHaveAttribute("aria-pressed", "false");
    // Picking closes the list; the chosen tool is what remains.
    expect(screen.getByRole("button", { name: "Select subfinder" })).toHaveAttribute("aria-pressed", "true");
    // Back to a single-tool queue, not a pipeline queue.
    expect(screen.getByRole("button", { name: "Queue Job" })).toBeInTheDocument();
  });

  it("queues a one-time job via POST /jobs when Queue Job is clicked", async () => {
    const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
      routes: {
        ...BASE_ROUTES,
        [`POST /engagements/${PROGRAM_ID}/jobs`]: { body: NEW_JOB },
      },
    });

    await screen.findByText("Queue a Job");
    await userEvent.click(await screen.findByRole("button", { name: "Queue Job" }));

    await waitFor(() =>
      expect(authFetch).toHaveBeenCalledWith(
        `/engagements/${PROGRAM_ID}/jobs`,
        expect.objectContaining({ method: "POST" }),
      ),
    );
  });

  it("offers no recurrence: jobs run once, when the operator runs them", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: BASE_ROUTES });
    await screen.findByText("Queue a Job");
    expect(screen.queryByRole("button", { name: "daily" })).not.toBeInTheDocument();
    expect(screen.queryByText("Recurrence")).not.toBeInTheDocument();
    expect(screen.getByText(/Queued jobs run when you run/)).toBeInTheDocument();
  });

  it("sends the request rate and custom headers with a queued job", async () => {
    const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
      routes: { ...BASE_ROUTES, [`POST /engagements/${PROGRAM_ID}/jobs`]: { body: NEW_JOB } },
    });
    await screen.findByText("Queue a Job");
    await userEvent.type(screen.getByLabelText("Requests per second"), "25");
    await userEvent.type(screen.getByLabelText("Custom headers"), "X-Bug-Bounty: me{enter}X-Test: 1");
    await userEvent.click(screen.getByRole("button", { name: "Queue Job" }));

    await waitFor(() =>
      expect(authFetch).toHaveBeenCalledWith(`/engagements/${PROGRAM_ID}/jobs`, expect.objectContaining({ method: "POST" })),
    );
    const call = authFetch.mock.calls.find(
      (c: unknown[]) => c[0] === `/engagements/${PROGRAM_ID}/jobs` && (c[1] as { method?: string })?.method === "POST",
    );
    const { config } = JSON.parse((call![1] as { body: string }).body);
    expect(config.rate).toBe(25);
    expect(config.headers).toEqual({ "X-Bug-Bounty": "me", "X-Test": "1" });
  });

  it("will not queue an invalid header or a rate above the engagement ceiling", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
      routes: BASE_ROUTES,
      overrides: {
        selectedEngagement: { id: PROGRAM_ID, name: "Acme", max_request_rate: 10, scope: { in: [], out: [] } } as never,
      },
    });
    await screen.findByText("Queue a Job");
    const rate = screen.getByLabelText("Requests per second");
    expect(rate).toHaveAttribute("placeholder", "requests/sec (engagement max 10)");

    await userEvent.type(rate, "50");
    expect(screen.getByText("rate exceeds this engagement's ceiling of 10/s")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Queue Job" })).toBeDisabled();

    await userEvent.clear(rate);
    await userEvent.type(screen.getByLabelText("Custom headers"), "no colon here");
    expect(screen.getByText('"no colon here" must be Name: value')).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Queue Job" })).toBeDisabled();
  });

  it("applies headers only to the pipeline stages that accept them", async () => {
    const confirmSpy = jest.spyOn(window, "confirm").mockReturnValue(true);
    try {
      const { authFetch } = renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, {
        routes: { ...BASE_ROUTES, [`POST /engagements/${PROGRAM_ID}/pipelines`]: { body: { jobs: [] } } },
      });
      await screen.findByText("Queue a Job");
      await userEvent.click(await screen.findByRole("button", { name: "Select Attack Surface" }));
      await userEvent.type(screen.getByLabelText("Custom headers"), "X-Bug-Bounty: me");
      await userEvent.click(screen.getByRole("button", { name: "Queue Pipeline" }));

      await waitFor(() =>
        expect(authFetch).toHaveBeenCalledWith(`/engagements/${PROGRAM_ID}/pipelines`, expect.objectContaining({ method: "POST" })),
      );
      const call = authFetch.mock.calls.find((c: unknown[]) => c[0] === `/engagements/${PROGRAM_ID}/pipelines`);
      const stages: { tool_type: string; config: Record<string, unknown> }[] =
        JSON.parse((call![1] as { body: string }).body).stages;
      const withHeaders = stages.filter((st) => st.config.headers).map((st) => st.tool_type);
      expect(withHeaders).toEqual(["httpx", "nuclei"]);
    } finally {
      confirmSpy.mockRestore();
    }
  });
  it("collapses the tool list to the chosen tool, and picking from it closes it again", async () => {
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: BASE_ROUTES });
    await screen.findByText("Queue a Job");
    const toggle = screen.getByRole("button", { name: /^Tools/ });
    if (toggle.getAttribute("aria-expanded") === "true") await userEvent.click(toggle);

    // Collapsed: only the selected tool, so its settings are in view.
    expect(screen.getByRole("button", { name: "Select nuclei" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Select httpx" })).not.toBeInTheDocument();

    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    await userEvent.click(screen.getByRole("button", { name: "Select httpx" }));

    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.getByRole("button", { name: "Select httpx" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.queryByRole("button", { name: "Select nuclei" })).not.toBeInTheDocument();
    // Pipelines are untouched by the collapse.
    expect(screen.getByRole("button", { name: "Select Content Discovery" })).toBeInTheDocument();
  });

  it.each([
    { ok: false, status: 503 },
    { body: { ...NEW_JOB, id: "another-job", status: "failed" } },
  ])("leaves cancellation uncertain after an unavailable or mismatched reply", async reply => {
    localStorage.setItem("vardrmap:jobs:prefs", JSON.stringify({ view: "table" }));
    const running = { ...NEW_JOB, status: "running" };
    renderWithApp(<JobsSection engagementId={PROGRAM_ID} />, { routes: {
      ...BASE_ROUTES,
      [`GET /engagements/${PROGRAM_ID}/jobs`]: { body: { jobs: [running] } },
      "PATCH /jobs/job-1": reply,
    } });
    await userEvent.click(await screen.findByRole("row", { name: /nuclei/i }));
    await userEvent.click(await screen.findByRole("button", { name: "cancel" }));
    expect(await screen.findByText("Cancellation outcome unknown for this job.")).toBeVisible();
    expect(screen.getByRole("button", { name: "cancel" })).toBeVisible();
    localStorage.removeItem("vardrmap:jobs:prefs");
  });
});
