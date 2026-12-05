import "@testing-library/jest-dom";
import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

jest.mock("next-auth/react", () => ({ signIn: jest.fn(), signOut: jest.fn() }));
jest.mock("../components/DashboardSection", () => function DashboardSection() { return <div>Dashboard content</div>; });
jest.mock("../components/ScopeSection", () => function ScopeSection() { return null; });
jest.mock("../components/OverviewSection", () => function OverviewSection() { return null; });
jest.mock("../components/ReviewSection", () => function ReviewSection() { return null; });
jest.mock("../components/FindingsSection", () => function FindingsSection() { return null; });
jest.mock("../components/ReportsSection", () => function ReportsSection() { return null; });
jest.mock("../components/SettingsSection", () => function SettingsSection() { return null; });

import { renderWithApp } from "../../test-utils/renderWithApp";
import { Engagement } from "../types";
import { AppShell } from "../page";

const engagement = {
  id: "eng-1",
  name: "Acme API assessment",
  scope: { in: [], out: [] },
} as unknown as Engagement;

const authenticatedState = {
  authLoading: false,
  session: { backendToken: "test-token", user: { username: "operator" } },
  engagements: [engagement],
  activeSection: "dashboard" as const,
};

describe("engagement selection shell", () => {
  it("hides new-engagement controls while an engagement is active", () => {
    renderWithApp(<AppShell />, {
      state: { ...authenticatedState, selectedEngagementId: engagement.id },
      overrides: { selectedEngagement: engagement },
    });

    expect(screen.getByRole("combobox", { name: "Active Engagement" })).toHaveValue(engagement.id);
    expect(screen.queryByText("New Engagement")).not.toBeInTheDocument();
  });

  it("shows new-engagement controls after choosing no active engagement", async () => {
    renderWithApp(<AppShell />, {
      state: { ...authenticatedState, selectedEngagementId: "" },
      overrides: { selectedEngagement: null },
    });

    expect(screen.getByRole("combobox", { name: "Active Engagement" })).toHaveValue("");
    expect(await screen.findByText("New Engagement")).toBeInTheDocument();
  });
});

describe("first engagement in a Full installation", () => {
  const originalMode = process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION;
  afterEach(() => {
    if (originalMode === undefined) delete process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION;
    else process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = originalMode;
  });

  it.each([
    ["full", true, "bug_bounty", true],
    ["full", true, "pentest", false],
    ["full", false, "bug_bounty", false],
    [undefined, true, "bug_bounty", false],
  ] as const)("handles mode %s, empty workspace %s, new %s", async (mode, empty, type, opensScope) => {
    if (mode) process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = mode;
    else delete process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION;
    const existing = empty ? [] : [engagement];
    const created: Engagement = { ...engagement, id: "eng-2", engagement_type: type };
    const { value } = renderWithApp(<AppShell />, {
      state: { ...authenticatedState, engagements: existing, selectedEngagementId: "", engagementListStatus: "ready" },
      routes: { "POST /engagements": { body: created } },
      overrides: { loadEngagements: jest.fn(async () => [...existing, created]) },
    });

    expect(screen.queryByRole("heading", { name: "Create your first engagement" }) !== null).toBe(mode === "full" && empty);
    expect(screen.getAllByLabelText("Engagement name")).toHaveLength(1);
    await userEvent.type(screen.getByLabelText("Engagement name"), "Example program");
    await userEvent.selectOptions(screen.getByLabelText("Engagement type"), type);
    await userEvent.click(screen.getByRole("button", { name: "Create Engagement" }));
    await waitFor(() => expect(value.selectEngagement).toHaveBeenCalledWith(created.id));
    if (opensScope) expect(value.navigate).toHaveBeenCalledWith("scope");
    else expect(value.navigate).not.toHaveBeenCalled();
  });

  it.each(["loading", "failed"])("waits for a confirmed empty list when list status is %s", async (status) => {
    process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION = "full";
    const { value } = renderWithApp(<AppShell />, {
      state: { ...authenticatedState, engagements: [], selectedEngagementId: "", engagementListStatus: status },
    });
    expect(screen.queryByLabelText("Engagement name")).not.toBeInTheDocument();
    if (status === "failed") {
      await userEvent.click(screen.getByRole("button", { name: "Retry loading engagements" }));
      expect(value.loadEngagements).toHaveBeenCalledTimes(1);
    } else {
      expect(screen.getByRole("status")).toHaveTextContent("Loading engagements");
    }
  });
});
