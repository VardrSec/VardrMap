import "@testing-library/jest-dom";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { AppProvider, useAppContext } from "../AppContext";
import { getFrontendSession } from "../../auth-client";

jest.mock("../../auth-client", () => ({
  API_URL: "https://synthetic.invalid",
  getFrontendSession: jest.fn(),
  hasWorkspaceSession: (session: { backendToken?: string } | null) => Boolean(session?.backendToken),
  authenticatedOptions: (_session: unknown, init: RequestInit) => init,
}));

const fetchMock = jest.fn();
const expired = "Session expired. Please sign in again.";

function Probe() {
  const { state, setMessage } = useAppContext();
  return <><output data-testid="message">{state.message}</output><button onClick={() => setMessage("Saved.")}>Toast</button></>;
}

function SelectionProbe() {
  const { selectedEngagement, selectEngagement } = useAppContext();
  return <>
    <output data-testid="selected-status">{selectedEngagement?.engagement_status}</output>
    <button onClick={() => selectEngagement("closed-1")}>Select closed</button>
  </>;
}

async function mount() {
  await act(async () => { render(<AppProvider><Probe /></AppProvider>); });
}

beforeEach(() => {
  jest.useFakeTimers();
  global.fetch = fetchMock;
  fetchMock.mockReset();
  jest.mocked(getFrontendSession).mockResolvedValue({ backendToken: "synthetic-session" });
});
afterEach(() => { jest.useRealTimers(); });

test("concurrent unauthorized bootstrap requests preserve the session-expiry notice", async () => {
  fetchMock.mockResolvedValue({ status: 401, ok: false });
  await mount();
  expect(fetchMock).toHaveBeenCalledTimes(2);
  expect(screen.getByTestId("message")).toHaveTextContent(expired);
});

test("session expiry remains visible after the ordinary toast timeout", async () => {
  fetchMock.mockImplementation(async (path: string) => path.endsWith("/auth/sync")
    ? { status: 401, ok: false }
    : { status: 200, ok: true, json: async () => ({ engagements: [] }) });
  await mount();
  expect(screen.getByTestId("message")).toHaveTextContent(expired);
  act(() => { jest.advanceTimersByTime(5000); });
  expect(screen.getByTestId("message")).toHaveTextContent(expired);
});

test("ordinary success toasts still clear after four seconds", async () => {
  fetchMock.mockResolvedValue({ status: 200, ok: true, json: async () => ({ engagements: [] }) });
  await mount();
  fireEvent.click(screen.getByRole("button", { name: "Toast" }));
  expect(screen.getByTestId("message")).toHaveTextContent("Saved.");
  act(() => { jest.advanceTimersByTime(4000); });
  expect(screen.getByTestId("message")).toBeEmptyDOMElement();
});

test("a network failure retains its ordinary load error", async () => {
  fetchMock.mockRejectedValue(new Error("synthetic offline"));
  await mount();
  expect(screen.getByTestId("message")).toHaveTextContent("Failed to load engagements.");
});

test("selecting a planned owner engagement activates it without reopening a closed one", async () => {
  fetchMock.mockImplementation(async (url: string, init: RequestInit = {}) => {
    if (url.endsWith("/engagements") && init.method !== "PATCH") return {
      status: 200, ok: true, json: async () => ({ engagements: [
        { id: "planned-1", name: "Test", engagement_status: "planned", my_role: "owner" },
        { id: "closed-1", name: "Closed", engagement_status: "closed", my_role: "owner" },
      ] }),
    };
    if (url.endsWith("/engagements/planned-1") && init.method === "PATCH") return {
      status: 200, ok: true, json: async () => ({
        id: "planned-1", name: "Test", engagement_status: "active", my_role: "owner",
      }),
    };
    return { status: 200, ok: true, json: async () => ({}) };
  });

  await act(async () => { render(<AppProvider><SelectionProbe /></AppProvider>); });
  await waitFor(() => expect(screen.getByTestId("selected-status")).toHaveTextContent("active"));
  const patch = fetchMock.mock.calls.find(([url, init]) =>
    String(url).endsWith("/engagements/planned-1") && init?.method === "PATCH");
  expect(JSON.parse(patch?.[1].body)).toEqual({ engagement_status: "active" });

  fireEvent.click(screen.getByRole("button", { name: "Select closed" }));
  expect(screen.getByTestId("selected-status")).toHaveTextContent("closed");
  expect(fetchMock.mock.calls.some(([url, init]) =>
    String(url).endsWith("/engagements/closed-1") && init?.method === "PATCH")).toBe(false);
});
