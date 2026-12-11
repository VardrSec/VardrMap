import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import LocalDiagnostic from "../LocalDiagnostic";
import type { AuthFetch } from "../../../types";

const engagement = "e27e983a-4bb4-45b5-9df2-e4a22d115a33";
const binding = "a".repeat(64);
const requestId = "8762348b-02c5-493b-b578-ee697f751ac1";
const owner = "local-owner";
const path = `/engagements/${engagement}/local-diagnostics`;
const reply = (data: unknown) => ({ ok: true, json: async () => data }) as Response;
const receipt = {
  request_id: requestId, engagement_id: engagement, owner, binding, state: "running",
  stop_requested: false, observed_at: new Date().toISOString(), result: null,
};
function list(requests: unknown[] = []) {
  const now = Date.now();
  return reply({ requests, contacts: [binding], installations: [{
    binding, observed_at: new Date(now).toISOString(), expires_at: new Date(now + 60000).toISOString(),
  }] });
}

afterEach(() => {
  sessionStorage.clear();
  jest.useRealTimers();
});

it("retains the exact submission identity after an unknown response and remount", async () => {
  const sent: string[] = [];
  const api: AuthFetch = async (url, init) => {
    expect(url).toBe(path);
    if (init?.method !== "POST") return list();
    sent.push(JSON.parse(String(init.body)).request_id);
    throw new TypeError("Lost reply");
  };
  const props = {engagement, owner, authFetch: api};
  const first = render(<LocalDiagnostic {...props} />);
  fireEvent.click(await screen.findByText("Request local diagnostic"));
  await waitFor(() => expect(sent).toHaveLength(1));
  first.unmount();
  render(<LocalDiagnostic {...props} />);
  fireEvent.click(await screen.findByText("Request local diagnostic"));
  await waitFor(() => expect(sent).toHaveLength(2));
  expect(sent[0]).toBe(sent[1]);
});

it("marks a silent connection uncertain and withholds foreign-owner results", async () => {
  jest.useFakeTimers();
  let calls = 0;
  const api: AuthFetch = () => ++calls === 1 ? Promise.resolve(list([
    receipt, {...receipt, request_id: "717dbabb-b34b-4d5d-a4da-b65042105e02", owner: "someone-else"},
  ])) : new Promise<Response>(() => {});
  render(<LocalDiagnostic engagement={engagement} owner={owner} authFetch={api} />);
  await act(async () => { jest.advanceTimersByTime(0); });
  expect(screen.getByText("· running", {exact: false})).toBeTruthy();
  expect(screen.queryByText("717dbabb-b34b-4d5d-a4da-b65042105e02")).toBeNull();
  await act(async () => { jest.advanceTimersByTime(12500); });
  expect(screen.getByText("· uncertain", {exact: false})).toBeTruthy();
  expect(screen.queryByText("Recover original result")).toBeNull();
});
