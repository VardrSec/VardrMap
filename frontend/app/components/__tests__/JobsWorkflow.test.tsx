import "@testing-library/jest-dom";
import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { makeAuthFetch, mockResponse, renderWithApp } from "../../../test-utils/renderWithApp";
import type { Engagement } from "../../types";
import JobsSection from "../JobsSection";

jest.mock("react-markdown", () => ({ __esModule: true, default: () => null }));
jest.mock("remark-gfm", () => ({ __esModule: true, default: () => null }));
jest.mock("../jobs/Bridge", () => ({
  __esModule: true, default: ({ onRefreshRunner }: { onRefreshRunner: () => void }) =>
    <button onClick={onRefreshRunner}>Refresh fixture</button>,
}));

const root = "/engagements/fixture";
const jobs = root + "/jobs";
const engagement: Engagement = {
  id: "fixture", name: "Fixture",
  scope: { in: [{ id: "a", value: "https://user:private@allowed.test?key=private", kind: "url", notes: "" }], out: [] },
  platform: "", program_url: "", scope_summary: "", severity_guidance: "", safe_harbor_notes: "",
  client_id: "", engagement_type: "internal", engagement_status: "active", starts_at: "", ends_at: "",
  imports: [], recon_count: 0, scans_count: 0, manual_tests_count: 0, findings_count: 0,
  findings_by_severity: {}, findings_by_status: {}, reports_count: 0, services_count: 0,
};
const job = {
  id: "first", program_id: engagement.id, tool_type: "fixture", status: "pending",
  config: {}, target_source: "scope", created_at: "2026-01-01T00:00:00Z",
};
const automatic = { body: { jobs: [], auto_dispatch_available: true } };

function mount(authFetch = makeAuthFetch({ [jobs]: automatic }), selectedEngagement = engagement) {
  return renderWithApp(<JobsSection engagementId="fixture" defaultTool="httpx" />, {
    overrides: { authFetch, selectedEngagement },
  });
}
afterEach(() => {
  jest.restoreAllMocks();
  localStorage.clear();
});

it("distinguishes an eligible job, a queue-only pipeline and a managed request", async () => {
  const fetch = makeAuthFetch({ [jobs]: automatic });
  mount(fetch);
  expect(await screen.findByRole("button", { name: "Run Job" })).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Select Host Enumeration" }));
  expect(screen.getByText(/Pipelines are queue only/)).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: "Exclude naabu" }));
  expect(screen.getByRole("button", { name: "Queue Pipeline" })).toBeVisible();
  fireEvent.click(screen.getByRole("button", { name: /^Tools/ }));
  fireEvent.click(screen.getByRole("button", { name: "Select vardrgate" }));
  fireEvent.click(screen.getByRole("checkbox", { name: "Require managed authorization" }));
  expect(screen.getByRole("button", { name: "Queue Job" })).toBeDisabled();
  expect(screen.queryByText(/starts automatically/)).toBeNull();
  expect(fetch.mock.calls.some(([, init]) => init?.method === "POST")).toBe(false);
});

it.each([
  [{ scope: { in: [], out: [] } }, /Add an in-scope asset/],
  [{ my_role: "viewer" }, /view-only access/],
  [{ stop_work_at: "2026-01-01" }, /Stop-work is active/],
] as const)("explains why submission is unavailable for %j", async (changes, message) => {
  mount(undefined, { ...engagement, ...changes } as Engagement);
  expect(await screen.findByText(message)).toBeVisible();
  expect(screen.getByRole("button", { name: "Queue Job" })).toBeDisabled();
});

it.each([0, 1, 2])("keeps a refusal and the current draft visible for %i stages", async count => {
  jest.spyOn(window, "confirm").mockReturnValue(true);
  const endpoint = count ? root + "/pipelines" : jobs;
  const fetch = makeAuthFetch({
    [jobs]: { body: { jobs: [] } },
    ["POST " + endpoint]: { ok: false, status: 403, body: { detail: {
      reason: "target_out_of_scope", host: "outside.test", stage: count || undefined,
    } } },
  });
  mount(fetch);
  await screen.findByText("Job Board");
  if (count) fireEvent.click(screen.getByRole("button", { name: "Select Host Enumeration" }));
  if (count === 1) fireEvent.click(screen.getByRole("button", { name: "Exclude naabu" }));
  const rate = screen.getByLabelText("Requests per second");
  fireEvent.change(rate, { target: { value: "5" } });
  fireEvent.click(screen.getByRole("button", { name: count ? "Queue Pipeline" : "Queue Job" }));
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("outside.test");
  if (count) expect(alert).toHaveTextContent("Stage " + count);
  fireEvent.click(screen.getByText("Review saved scope"));
  expect(screen.getByText("allowed.test")).toBeVisible();
  expect(screen.queryByText(/private/)).toBeNull();
  expect(rate).toHaveDisplayValue("5");
  expect(fetch.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
});

it("does not repeat a submission when the reply is lost", async () => {
  let finish!: (response: Response) => void;
  const response = new Promise<Response>(resolve => { finish = resolve; });
  const fetch = jest.fn(async (path: string, init?: RequestInit) =>
    init?.method === "POST" ? response : mockResponse(path === jobs ? automatic : {}));
  mount(fetch);
  const submit = await screen.findByRole("button", { name: "Run Job" });
  fireEvent.click(submit);
  expect(submit).toBeDisabled();
  fireEvent.click(submit);
  await act(async () => finish(mockResponse({ ok: false, status: 504 })));
  expect(await screen.findByRole("alert")).toHaveTextContent("Submission unconfirmed");
  fireEvent.click(screen.getByRole("button", { name: "Refresh fixture" }));
  await waitFor(() => expect(fetch.mock.calls.filter(([p]) => p === jobs).length).toBeGreaterThan(2));
  expect(fetch.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
});

it("drops stale readiness on disconnect and ignores a late refresh", async () => {
  const fetch = makeAuthFetch({ [jobs]: automatic });
  mount(fetch);
  expect(await screen.findByRole("button", { name: "Run Job" })).toBeVisible();
  let finish!: (response: Response) => void;
  fetch.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  fireEvent.click(screen.getByRole("button", { name: "Refresh fixture" }));
  fireEvent(window, new Event("offline"));
  await act(async () => finish(mockResponse(automatic)));
  expect(screen.getByText(/Status unknown/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Run Job" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Refresh fixture" }));
  expect(await screen.findByRole("button", { name: "Run Job" })).toBeVisible();
  expect(screen.queryByText(/Status unknown/)).toBeNull();
});

it("reconstructs stage order from dependencies on reload and shows a blocked successor", async () => {
  const fetch = makeAuthFetch({ [jobs]: { body: { jobs: [
    { ...job, id: "second", tool_type: "report", depends_on: "first" },
    { ...job, status: "failed", tool_type: "fixture" },
    { ...job, id: "unrelated", tool_type: "other" },
  ] } } });
  mount(fetch);
  const summary = await screen.findByText(/Pipeline · 2 stages/);
  fireEvent.click(summary);
  const group = within(summary.closest("details")!);
  expect(group.getAllByRole("listitem").map(row => row.textContent)).toEqual([
    expect.stringMatching(/fixture.*Failed/), expect.stringMatching(/report.*Blocked/),
  ]);
  expect(fetch.mock.calls.some(([, init]) => init?.method === "POST")).toBe(false);
});

it("never presents an invented progress percentage or a zero result count", async () => {
  mount(makeAuthFetch({ [jobs]: { body: { jobs: [
    { ...job, status: "running" },
    { ...job, id: "finished", status: "done" },
  ] } } }));
  await screen.findByText("Job Board");
  expect(screen.queryByText("50%")).toBeNull();
  expect(screen.getByText("Count unavailable")).toBeVisible();
  expect(screen.queryByText(/0 fixture/)).toBeNull();
});

it("keeps partial or cyclic records separate and does not invent a pipeline", async () => {
  mount(makeAuthFetch({ [jobs]: { body: { jobs: [
    { ...job, id: "orphan", tool_type: "orphan", depends_on: "missing" },
    { ...job, id: "a", tool_type: "cycle-a", depends_on: "b" },
    { ...job, id: "b", tool_type: "cycle-b", depends_on: "a" },
  ] } } }));
  await screen.findByText("Job Board");
  expect(screen.queryByText(/Pipeline ·/)).toBeNull();
  expect(screen.getAllByText("Dependency status unavailable")).toHaveLength(3);
});

it("does not present another engagement's snapshot or offer to start a job from it", async () => {
  mount(makeAuthFetch({ [jobs]: { body: { jobs: [
    { ...job, tool_type: "foreign-fixture", program_id: "other" },
  ], auto_dispatch_available: true } } }));
  expect(await screen.findByText(/Status unknown/)).toBeVisible();
  expect(screen.queryByText("foreign-fixture")).toBeNull();
  expect(screen.getByRole("button", { name: "Queue Job" })).toBeDisabled();
});

it.each([
  ["target_excluded", "matches an out-of-scope entry."],
  ["outside_testing_window", "The testing window has closed."],
] as const)("identifies %s without clearing the job", async (reason, message) => {
  const fetch = makeAuthFetch({
    [jobs]: { body: { jobs: [] } },
    ["POST " + jobs]: { ok: false, status: 403, body: { detail: { reason, message, host: "fixture.test" } } },
  });
  mount(fetch);
  await screen.findByText("Job Board");
  fireEvent.click(screen.getByRole("button", { name: "Queue Job" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(message);
  fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
  expect(screen.queryByRole("alert")).toBeNull();
  expect(fetch.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
});

it("keeps a newer job observation when a delayed queue response arrives", async () => {
  let finish!: (response: Response) => void;
  const reply = new Promise<Response>(resolve => { finish = resolve; });
  let reported = false;
  const fetch = jest.fn(async (path: string, init?: RequestInit) => {
    if (init?.method === "POST") return reply;
    if (path === jobs) return mockResponse({ body: { jobs: reported ? [{ ...job, status: "done" }] : [] } });
    return mockResponse();
  });
  mount(fetch);
  await screen.findByText("Job Board");
  fireEvent.click(screen.getByRole("button", { name: "Queue Job" }));
  reported = true;
  fireEvent.click(screen.getByRole("button", { name: "Refresh fixture" }));
  expect(await screen.findByText("Done")).toBeVisible();
  await act(async () => finish(mockResponse({ body: job })));
  expect(screen.getByText("Done")).toBeVisible();
  expect(screen.queryByText("Pending")).toBeNull();
  expect(fetch.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
});

it("treats an incomplete pipeline acknowledgement as uncertain without repeating it", async () => {
  jest.spyOn(window, "confirm").mockReturnValue(true);
  const fetch = makeAuthFetch({
    [jobs]: { body: { jobs: [] } },
    ["POST " + root + "/pipelines"]: { body: { jobs: [job] } },
  });
  mount(fetch);
  await screen.findByText("Job Board");
  fireEvent.click(screen.getByRole("button", { name: "Select Host Enumeration" }));
  fireEvent.click(screen.getByRole("button", { name: "Queue Pipeline" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Submission unconfirmed");
  expect(screen.queryByText(/Pipeline queued/)).toBeNull();
  expect(fetch.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
});

it.each([1, 2])("keeps a verified %i-stage queue acknowledgement distinct from a start", async count => {
  jest.spyOn(window, "confirm").mockReturnValue(true);
  const rows = [
    { ...job, tool_type: "naabu", depends_on: null },
    { ...job, tool_type: "httpx", id: "second", depends_on: "first" },
  ].slice(0, count);
  const fetch = makeAuthFetch({
    [jobs]: { body: { jobs: [] } },
    ["POST " + root + "/pipelines"]: { body: { jobs: rows } },
  });
  mount(fetch);
  await screen.findByText("Job Board");
  fireEvent.click(screen.getByRole("button", { name: "Select Host Enumeration" }));
  if (count === 1) fireEvent.click(screen.getByRole("button", { name: "Exclude httpx" }));
  fireEvent.click(screen.getByRole("button", { name: "Queue Pipeline" }));
  expect(await screen.findByText("Pipeline queued. Waiting for a separate start.")).toBeVisible();
  expect(fetch.mock.calls.filter(([, init]) => init?.method === "POST")).toHaveLength(1);
});
