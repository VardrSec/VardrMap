import "@testing-library/jest-dom";
import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

// SettingsSection -> ui.tsx -> react-markdown/remark-gfm (ESM); mock so the
// CommonJS jest runtime can import the component.
jest.mock("react-markdown", () => ({ __esModule: true, default: ({ children }: { children: string }) => children }));
jest.mock("remark-gfm", () => ({ __esModule: true, default: () => {} }));

import { makeAuthFetch, mockResponse, renderWithApp, type Route } from "../../../test-utils/renderWithApp";
import SettingsSection, { engagementCommands, runnerInitCommand } from "../SettingsSection";
import { vardrgateUnixInstallCommand, vardrgateWindowsInstallCommand } from "../../lib/vardrgateInstall";

const BASE_ROUTES = {
  "GET /auth/apikeys": { body: { keys: [] } },
  "GET /settings": { body: { webhook_url: "", notify_min_severity: "high" } },
};

describe("SettingsSection workflows", () => {
  beforeEach(() => {
    jest.replaceProperty(process, "env", { ...process.env, NEXT_PUBLIC_VARDRSEC_INSTALLATION: "" });
  });
  afterEach(() => jest.restoreAllMocks());

  it("opens scope directly in Full and only generates a runner key on request", async () => {
    process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = "full";
    const navigate = jest.fn();
    const { authFetch } = renderWithApp(<SettingsSection />, {
      routes: { ...BASE_ROUTES, "POST /auth/apikeys": { body: { id: "key-1", token: "fixture-only" } } },
      overrides: { navigate, selectedEngagement: { id: "e-9", name: "Scope practice" } as never },
    });
    expect(await screen.findByText("VardrSec Full includes VardrRunner.")).toBeInTheDocument();
    await userEvent.click(screen.getByText("Advanced manual connection and recovery"));
    expect(screen.queryByText("pipx install vardrrunner")).not.toBeInTheDocument();
    expect(screen.queryByText(/^vardrrunner init/)).not.toBeInTheDocument();
    for (const command of ["vardrsec connect", "vardrsec doctor", "vardrsec disconnect"]) {
      expect(screen.getByText(command, { selector: "code" })).toBeInTheDocument();
    }
    expect(screen.queryByText(vardrgateWindowsInstallCommand())).not.toBeInTheDocument();
    expect(screen.queryByText(vardrgateUnixInstallCommand())).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Open Scope" }));
    expect(navigate).toHaveBeenCalledWith("scope");
    expect(authFetch).not.toHaveBeenCalledWith("/auth/apikeys", expect.objectContaining({ method: "POST" }));
    await userEvent.click(screen.getByRole("button", { name: "Generate Runner Key" }));
    expect(await screen.findByText("fixture-only")).toBeInTheDocument();
    expect(screen.getByText("Runner key generated. Complete the connection on your computer.")).toBeInTheDocument();
    for (const code of document.querySelectorAll("code")) {
      if (code.textContent?.startsWith("vardrsec")) expect(code.textContent).not.toContain("fixture-only");
    }
  });

  it("keeps generated Full keys separate from recent account-wide Runner reports", async () => {
    process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = "full";
    const checked = new Date().toISOString();
    renderWithApp(<SettingsSection />, { routes: {
      ...BASE_ROUTES,
      "POST /auth/apikeys": { body: { id: "new-key", token: "vmap_new_secret" } },
      "GET /runner/status": { body: {
        schema_version: 1, checked_at: checked, stale_after_seconds: 300,
        runners: [{ online: true, freshness: "recent", last_seen: checked, hostname: "other-runner", version: "0.55.0", os: "Linux", tools: {} }],
      } },
    } });
    expect(await screen.findByText("Recent report")).toBeInTheDocument();
    await userEvent.click(screen.getByText("Advanced manual connection and recovery"));
    await userEvent.click(screen.getByRole("button", { name: "Generate Runner Key" }));
    expect(await screen.findByText("vmap_new_secret")).toBeInTheDocument();
    expect(screen.getByText("Runner key generated. Complete the connection on your computer.")).toBeInTheDocument();
    expect(screen.getByText(/those reports do not identify which key is saved/)).toBeInTheDocument();
    expect(screen.queryByText(/Runner connected|Connection verified/i)).not.toBeInTheDocument();
  });

  it("shows revoked installation contact separately from active keys and execution", async () => {
    process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = "full";
    renderWithApp(<SettingsSection />, { routes: {
      ...BASE_ROUTES,
      "GET /auth/apikeys": { body: { keys: [], revoked_contacts: [{
        id: "contact-id", owner: "local:owner", scope: "contact", installation_binding: "bound-installation",
        revoked_at: new Date().toISOString(), last_used_at: new Date().toISOString(),
      }] } },
    } });
    expect(await screen.findByText("Access revoked")).toBeInTheDocument();
    expect(screen.getByText("vardrsec finish-setup --reconnect")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Revoke" })).not.toBeInTheDocument();
    expect(screen.getByText(/Execution requires separate owner authorization/)).toBeInTheDocument();
  });

  it("shows an expired rotation without offering its host link", async () => {
    process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = "full";
    const binding = "a".repeat(64);
    const operation = { id: "00000000-0000-4000-8000-000000000001", binding,
      stage: "verified", expires_at: "2020-01-01T00:00:00Z" };
    renderWithApp(<SettingsSection />, { routes: { ...BASE_ROUTES,
      "GET /auth/apikeys": { body: { keys: [{ id: "first", scope: "contact", installation_binding: binding, operation }] } },
    } });
    expect(await screen.findByText(/Contact request expired/)).toBeInTheDocument();
    expect(screen.queryByText(/Awaiting host activation/)).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Continue on installation host" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Rotate contact credential" })).toBeInTheDocument();
  });

  it("revokes only the confirmed installation and shows the server's refreshed record", async () => {
    process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = "full";
    const selected = { id: "second", scope: "contact", installation_binding: "b".repeat(64),
      owner: "local:owner", label: "Bundled installation", last_used_at: "2020-01-01T00:00:00Z" };
    const other = { ...selected, id: "first", installation_binding: "a".repeat(64) };
    const routes: Record<string, Route> = { ...BASE_ROUTES, "GET /auth/apikeys": { body: { keys: [other, selected] } } };
    const { authFetch } = renderWithApp(<SettingsSection />, { routes });
    const row = (await screen.findByText("Installation bbbbbbbbbbbb")).parentElement!;
    expect(within(row).getByText(/No contact reported in the last five minutes/)).toBeInTheDocument();
    await userEvent.click(within(row).getByRole("button", { name: "Revoke installation contact" }));
    expect(authFetch.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(false);
    routes["GET /auth/apikeys"].body = { keys: [other], revoked_contacts: [{ ...selected, revoked_at: new Date().toISOString() }] };
    await userEvent.click(within(row).getByRole("button", { name: "Confirm revocation" }));
    expect(await within(row).findByText("Access revoked")).toBeInTheDocument();
    expect(authFetch).toHaveBeenCalledWith(`/auth/apikeys/contact/${selected.installation_binding}/second`, { method: "DELETE" });
    expect(within(row).getByRole("button", { name: "Reconnect installation" })).toBeInTheDocument();
  });

  it("preserves the existing Runner key when replacement generation fails", async () => {
    const routes: Record<string, Route> = {
      ...BASE_ROUTES,
      "POST /auth/apikeys": { body: { id: "r1", token: "vmap_working_secret" } },
    };
    const { authFetch, setMessage } = renderWithApp(<SettingsSection />, { routes });
    await userEvent.click(screen.getByRole("button", { name: "Generate Runner Key" }));
    expect(await screen.findByText("vmap_working_secret")).toBeInTheDocument();
    routes["POST /auth/apikeys"] = { ok: false, status: 503 };
    await userEvent.click(screen.getByRole("button", { name: "Generate a new one" }));
    await waitFor(() => expect(setMessage).toHaveBeenCalledWith("Failed to generate runner key."));
    expect(screen.getByText("vmap_working_secret")).toBeInTheDocument();
    expect(authFetch.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(false);
  });

  it("leaves the previous Runner key active after generating a replacement", async () => {
    const routes: Record<string, Route> = {
      ...BASE_ROUTES,
      "POST /auth/apikeys": { body: { id: "r1", token: "vmap_working_secret" } },
    };
    const { authFetch } = renderWithApp(<SettingsSection />, { routes });
    await userEvent.click(screen.getByRole("button", { name: "Generate Runner Key" }));
    expect(await screen.findByText("vmap_working_secret")).toBeInTheDocument();
    routes["POST /auth/apikeys"] = { body: { id: "r2", token: "vmap_replacement_secret" } };
    await userEvent.click(screen.getByRole("button", { name: "Generate a new one" }));
    expect(await screen.findByText("vmap_replacement_secret")).toBeInTheDocument();
    expect(screen.queryByText("vmap_working_secret")).not.toBeInTheDocument();
    expect(screen.getByText(/Revoke the old key below after its replacement works/)).toBeInTheDocument();
    expect(authFetch.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(false);
  });

  it("retains a generated key and reports failure when revocation is rejected", async () => {
    const routes: Record<string, Route> = {
      ...BASE_ROUTES,
      "POST /auth/apikeys": { body: { id: "r1", token: "vmap_working_secret" } },
      "GET /auth/apikeys": { body: { keys: [{ id: "r1", label: "Runner", scope: "runner", created_at: null }] } },
      "DELETE /auth/apikeys/r1": { ok: false, status: 403 },
    };
    const { setMessage } = renderWithApp(<SettingsSection />, { routes });
    await userEvent.click(screen.getByRole("button", { name: "Generate Runner Key" }));
    expect(await screen.findByText("vmap_working_secret")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(setMessage).toHaveBeenCalledWith("Failed to revoke API key."));
    expect(setMessage).not.toHaveBeenCalledWith("API key revoked.");
    expect(screen.getByText("vmap_working_secret")).toBeInTheDocument();
    expect(screen.queryByText(/Runner key revoked/)).not.toBeInTheDocument();
  });

  it("clears the generated Runner key only after successful revocation", async () => {
    process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = "full";
    const routes: Record<string, Route> = {
      ...BASE_ROUTES,
      "POST /auth/apikeys": { body: { id: "r1", token: "vmap_working_secret" } },
      "GET /auth/apikeys": { body: { keys: [{ id: "r1", label: "Runner", scope: "runner", created_at: null }] } },
      "DELETE /auth/apikeys/r1": { status: 204 },
    };
    const { setMessage } = renderWithApp(<SettingsSection />, { routes });
    await userEvent.click(screen.getByText("Advanced manual connection and recovery"));
    await userEvent.click(screen.getByRole("button", { name: "Generate Runner Key" }));
    expect(await screen.findByText("vmap_working_secret")).toBeInTheDocument();
    routes["GET /auth/apikeys"] = { body: { keys: [] } };
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("Runner key revoked. Generate a new key to reconnect.")).toBeInTheDocument();
    expect(screen.queryByText("vmap_working_secret")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Generate Runner Key" })).toBeInTheDocument();
    expect(setMessage).toHaveBeenCalledWith("API key revoked.");
  });

  it("does not clear a replacement key when an older revocation finishes later", async () => {
    const routes: Record<string, Route> = {
      ...BASE_ROUTES,
      "POST /auth/apikeys": { body: { id: "r1", token: "vmap_old_secret" } },
      "GET /auth/apikeys": { body: { keys: [{ id: "r1", label: "Runner", scope: "runner", created_at: null }] } },
    };
    const routeFetch = makeAuthFetch(routes);
    let finishRevoke: (value: Response) => void = () => {};
    const authFetch = jest.fn((path: string, init?: RequestInit) => init?.method === "DELETE"
      ? new Promise<Response>(resolve => { finishRevoke = resolve; }) : routeFetch(path, init));
    renderWithApp(<SettingsSection />, { overrides: { authFetch } });
    await userEvent.click(screen.getByRole("button", { name: "Generate Runner Key" }));
    expect(await screen.findByText("vmap_old_secret")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    routes["POST /auth/apikeys"] = { body: { id: "r2", token: "vmap_new_secret" } };
    await userEvent.click(screen.getByRole("button", { name: "Generate a new one" }));
    expect(await screen.findByText("vmap_new_secret")).toBeInTheDocument();
    await act(async () => { finishRevoke(mockResponse({ status: 204 })); });
    expect(screen.getByText("vmap_new_secret")).toBeInTheDocument();
    expect(screen.queryByText(/Runner key revoked/)).not.toBeInTheDocument();
  });

  it("sets up the runner with the guided init command and no key on the command line", () => {
    const cmd = runnerInitCommand("https://api.example.test");
    expect(cmd).toBe("vardrrunner init --url https://api.example.test --no-install-tools");
    expect(cmd).not.toContain("--install-service");
    expect(cmd).not.toContain("--key");
  });

  it("fills engagement commands with the open engagement, or lists engagements first", () => {
    expect(engagementCommands("e-123")).toEqual([
      "vardrrunner scope e-123",
      "vardrrunner run httpx --engagement e-123 --scope",
    ]);
    expect(engagementCommands(null)[0]).toBe("vardrrunner engagements");
  });

  it("shows every setup step with a copy button before a key exists", async () => {
    renderWithApp(<SettingsSection />, {
      routes: BASE_ROUTES,
      overrides: { selectedEngagement: { id: "e-9", name: "Acme API" } as never },
    });
    for (const cmd of [
      "pipx install vardrrunner",
      "vardrrunner tools install --all",
      "vardrrunner heartbeat",
      "vardrrunner doctor",
      "vardrrunner scope e-9",
      "vardrrunner jobs run",
    ]) {
      expect(await screen.findByText(cmd)).toBeInTheDocument();
    }
    expect(screen.getByText(/Ready for Acme API/)).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "Copy" }).length).toBeGreaterThanOrEqual(9);
  });

  it("offers a verified VardrGate install command for Windows and for macOS/Linux", async () => {
    renderWithApp(<SettingsSection />, { routes: BASE_ROUTES });
    expect(await screen.findByText("5 · Install VardrGate (API assessments only)")).toBeInTheDocument();
    expect(screen.getByText(vardrgateWindowsInstallCommand())).toBeInTheDocument();
    expect(screen.getByText(vardrgateUnixInstallCommand())).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Download it here" })).toHaveAttribute(
      "href",
      "https://github.com/VardrSec/VardrGate/releases/latest",
    );
  });

  it("shows the key once and keeps it out of every setup command", async () => {
    renderWithApp(<SettingsSection />, {
      routes: { ...BASE_ROUTES, "POST /auth/apikeys": { body: { id: "r1", token: "vmap_runner_secret", label: "" } } },
    });
    await userEvent.click(screen.getByRole("button", { name: "Generate Runner Key" }));
    expect(await screen.findByText("vmap_runner_secret")).toBeInTheDocument();
    const commands = Array.from(document.querySelectorAll("code")).map((el) => el.textContent ?? "");
    const init = commands.find((text) => text.startsWith("vardrrunner init"));
    expect(init).toBeDefined();
    expect(init).not.toContain("--install-service");
    for (const text of commands.filter((t) => t.startsWith("vardrrunner"))) {
      expect(text).not.toContain("vmap_runner_secret");
    }
    expect(document.body.textContent).not.toContain("daemon install");
    expect(document.body.textContent).not.toContain("daemon start");
    expect(document.body.textContent).not.toMatch(/whenever you log in|picks them up on its own/);
    expect(screen.queryByRole("button", { name: "Download .ps1" })).not.toBeInTheDocument();
  });

  it("shows the PyPI install command before a runner key is generated", async () => {
    renderWithApp(<SettingsSection />, { routes: BASE_ROUTES });
    expect(await screen.findByText("pipx install vardrrunner")).toBeInTheDocument();
  });

  it("offers `vardrrunner update`, with the one-time pipx upgrade for older runners", async () => {
    renderWithApp(<SettingsSection />, { routes: BASE_ROUTES });
    const update = await screen.findByText("vardrrunner update", { selector: "code" });
    const pipx = screen.getByText("pipx upgrade vardrrunner");
    // The self-update command comes first; pipx is the fallback for 0.49 and older.
    expect(update.compareDocumentPosition(pipx) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(screen.getByText(/On VardrRunner 0.49 or older/)).toBeInTheDocument();
  });

  it("recovers the key list after an uncertain revocation without sending another delete", async () => {
    const routes: Record<string, Route> = {
      ...BASE_ROUTES,
      "GET /auth/apikeys": { body: { keys: [{ id: "k1", label: "Existing key" }] } },
      "DELETE /auth/apikeys/k1": { ok: false, status: 503 },
    };
    const { authFetch, setMessage } = renderWithApp(<SettingsSection />, { routes });
    await screen.findByText("Existing key");
    routes["GET /auth/apikeys"].body = {};
    await userEvent.click(screen.getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText(/Active key list unavailable/)).toBeInTheDocument();
    expect(setMessage).toHaveBeenCalledWith(expect.stringContaining("Revocation could not be confirmed"));
    expect(screen.queryByText("No API keys yet.")).not.toBeInTheDocument();
    routes["GET /auth/apikeys"].body = { keys: [] };
    await userEvent.click(screen.getByRole("button", { name: "Retry loading keys" }));
    expect(await screen.findByText("No API keys yet.")).toBeInTheDocument();
    expect(authFetch.mock.calls.filter(([, init]) => init?.method === "DELETE")).toHaveLength(1);
  });

  it("loads and renders existing API keys on mount", async () => {
    renderWithApp(<SettingsSection />, {
      routes: {
        ...BASE_ROUTES,
        "GET /auth/apikeys": { body: { keys: [{ id: "k1", label: "Burp Suite", created_at: null }] } },
      },
    });
    expect(await screen.findByText("Burp Suite")).toBeInTheDocument();
  });

  it("generates a key (POST /auth/apikeys) and shows the one-time token", async () => {
    const { authFetch } = renderWithApp(<SettingsSection />, {
      routes: { ...BASE_ROUTES, "POST /auth/apikeys": { body: { id: "k2", token: "vmap_secret", label: "" } } },
    });
    await userEvent.click(screen.getByRole("button", { name: "Generate Key" }));
    expect(await screen.findByText("vmap_secret")).toBeInTheDocument();
    expect(authFetch).toHaveBeenCalledWith("/auth/apikeys", expect.objectContaining({ method: "POST" }));
  });

  it("revokes a key (DELETE /auth/apikeys/:id) and reports it", async () => {
    const { authFetch, setMessage } = renderWithApp(<SettingsSection />, {
      routes: {
        ...BASE_ROUTES,
        "GET /auth/apikeys": { body: { keys: [{ id: "k1", label: "Old", created_at: null }] } },
      },
    });
    await userEvent.click(await screen.findByRole("button", { name: "Revoke" }));
    await waitFor(() =>
      expect(authFetch).toHaveBeenCalledWith("/auth/apikeys/k1", expect.objectContaining({ method: "DELETE" })),
    );
    expect(setMessage).toHaveBeenCalledWith("API key revoked.");
  });

  it("saves notification settings via PATCH /settings", async () => {
    const { authFetch } = renderWithApp(<SettingsSection />, { routes: BASE_ROUTES });
    await userEvent.click(screen.getByRole("button", { name: "Save Notifications" }));
    await waitFor(() =>
      expect(authFetch).toHaveBeenCalledWith("/settings", expect.objectContaining({ method: "PATCH" })),
    );
  });
});
