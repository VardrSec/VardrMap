"use client";

import { useState } from "react";
import { signOut } from "next-auth/react";
import LoginPanel from "./components/LoginPanel";
import { hasWorkspaceSession, selectAuthMethod } from "./auth-client";
import { Section } from "./types";
import { AppProvider, useAppContext } from "./context/AppContext";
import DashboardSection  from "./components/DashboardSection";
import ScopeSection      from "./components/ScopeSection";
import OverviewSection   from "./components/OverviewSection";
import ReviewSection     from "./components/ReviewSection";
import FindingsSection   from "./components/FindingsSection";
import ReportsSection      from "./components/ReportsSection";
import SettingsSection     from "./components/SettingsSection";
import NewEngagementForm   from "./components/NewEngagementForm";

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const NAV_ITEMS: { section: Section; label: string; icon: string }[] = [
  { section: "dashboard", label: "Dashboard", icon: "▣" },
  { section: "scope",     label: "Scope",     icon: "◎" },
  { section: "review",    label: "Review",    icon: "⊹" },
  { section: "findings",  label: "Findings",  icon: "⚑" },
  { section: "overview",  label: "Overview",  icon: "⬡" },
  { section: "reports",      label: "Reports",      icon: "◧" },
  { section: "settings",     label: "Settings",     icon: "◆" },
];

// ---------------------------------------------------------------------------
// App shell — rendered inside AppProvider so it can call useAppContext
// ---------------------------------------------------------------------------

export function AppShell() {
  const {
    state, selectedEngagement, setMessage,
    selectEngagement, navigate, loadEngagements,
    authFetch, dispatch,
  } = useAppContext();
  const { session, authLoading, engagements, selectedEngagementId, activeSection, message } = state;

  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  async function logout() {
    if (session?.authMethod !== "local") { selectAuthMethod("signed-out"); await signOut({ callbackUrl: "/" }); return; }
    try {
      const response = await authFetch("/auth/local/logout", { method: "POST" });
      if (!response.ok) throw new Error();
      selectAuthMethod("signed-out");
      dispatch({ type: "AUTH_LOADED", session: null });
      window.location.reload();
    } catch { setMessage("Unable to sign out. Try again."); }
  }

  const isError = message.toLowerCase().includes("fail") ||
                  message.toLowerCase().includes("error") ||
                  message.toLowerCase().includes("expired");

  // ---------------------------------------------------------------------------
  // Loading / login screens
  // ---------------------------------------------------------------------------

  if (authLoading) {
    return (
      <main className="min-h-screen bg-[#161616] text-[#f1f5f9] flex items-center justify-center">
        <div className="flex items-center gap-3 text-muted">
          <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-[#7f849c]" />
          <span className="text-sm tracking-wide font-mono">initializing…</span>
        </div>
      </main>
    );
  }

  if (!hasWorkspaceSession(session)) return <LoginPanel />;

  const emptyFullWorkspace = process.env.NEXT_PUBLIC_VARDRSEC_INSTALLATION === "full" && engagements.length === 0;
  const firstEngagement = emptyFullWorkspace && state.engagementListStatus === "ready";
  const showFirstEngagementForm = firstEngagement && activeSection !== "settings";
  const newEngagementForm = (
    <NewEngagementForm
      onCreated={async (id) => {
        const updated = await loadEngagements();
        selectEngagement(id);
        if (firstEngagement && updated?.length === 1 && updated[0].id === id && updated[0].engagement_type === "bug_bounty") {
          navigate("scope");
        }
      }}
      onMessage={setMessage}
    />
  );

  // ---------------------------------------------------------------------------
  // App shell
  // ---------------------------------------------------------------------------

  return (
    <main className="min-h-screen bg-[#161616] text-[#f1f5f9]">
      <div className={`grid min-h-screen transition-all duration-200 ${sidebarCollapsed ? "grid-cols-1 lg:grid-cols-[52px_1fr]" : "grid-cols-1 lg:grid-cols-[240px_1fr]"}`}>

        {/* Sidebar */}
        <aside className="flex flex-col border-r border-[#2e2e2e] bg-[#1a1a1a] overflow-hidden">

          {/* Brand */}
          <div className="flex items-center justify-between gap-2 border-b border-[#2e2e2e] px-3 py-4">
            {!sidebarCollapsed && (
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-base font-bold tracking-tight text-suite-blue">VardrMap</span>
                  <span className="rounded bg-[#2e2e2e] px-1.5 py-0.5 font-mono text-[9px] text-muted">BETA</span>
                </div>
                <p className="mt-0.5 truncate text-[10px] text-muted">
                  {session?.user?.username || session?.user?.email || "Signed-in user"}
                </p>
              </div>
            )}
            <button onClick={() => setSidebarCollapsed(!sidebarCollapsed)}
              className="flex-shrink-0 rounded-md p-1.5 text-muted transition hover:bg-[#2e2e2e] hover:text-[#f1f5f9]"
              title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                {sidebarCollapsed ? <polyline points="9 18 15 12 9 6" /> : <polyline points="15 18 9 12 15 6" />}
              </svg>
            </button>
          </div>

          {/* Engagement selector */}
          {!sidebarCollapsed && (
            <div className="border-b border-[#2e2e2e] px-3 py-3">
              <label className="mb-1.5 block text-[9px] font-semibold uppercase tracking-widest text-muted">Active Engagement</label>
              <select aria-label="Active Engagement" className="w-full rounded-md border border-[#2e2e2e] bg-[#161616] px-2.5 py-1.5 text-xs text-[#f1f5f9] transition focus:border-suite-amber focus:outline-none"
                value={selectedEngagementId} onChange={(e) => selectEngagement(e.target.value)}>
                <option value="">Choose an engagement</option>
                {engagements.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            </div>
          )}

          {/* Nav */}
          <nav className="flex-1 space-y-0.5 px-2 py-3">
            {NAV_ITEMS.map(({ section, label, icon }) => (
              <button key={section} onClick={() => navigate(section)}
                className={`group relative flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-sm transition-all duration-150 ${activeSection === section ? "bg-suite-amber/10 text-suite-amber font-semibold" : "text-muted hover:bg-[#242424] hover:text-muted-hover"}`}
                title={sidebarCollapsed ? label : undefined}>
                {activeSection === section && <span className="absolute left-0 top-1/2 h-4 w-0.5 -translate-y-1/2 rounded-full bg-suite-amber" />}
                <span className="flex-shrink-0 font-mono text-xs text-suite-amber">{icon}</span>
                {!sidebarCollapsed && <span className="text-xs font-medium">{label}</span>}
              </button>
            ))}
          </nav>

          {/* Create engagement + sign out */}
          {!sidebarCollapsed && (
            <div className="border-t border-[#2e2e2e] px-3 py-4 space-y-2">
              {!selectedEngagement && (!emptyFullWorkspace || (firstEngagement && !showFirstEngagementForm)) && (
                <>
                  <p className="text-[9px] font-semibold uppercase tracking-widest text-muted">New Engagement</p>
                  {newEngagementForm}
                </>
              )}
              <button onClick={() => void logout()}
                className="w-full rounded-md border border-[#2e2e2e] px-3 py-1.5 text-xs text-muted transition hover:border-[#3a3a3a] hover:text-muted-hover">
                Sign out
              </button>
            </div>
          )}
        </aside>

        {/* Main content */}
        <section className="min-w-0 overflow-auto p-6 lg:p-8">

          {message && (
            <div className={`mb-5 flex items-center gap-2.5 rounded-lg border px-4 py-3 text-sm ${isError ? "border-red-900 bg-red-950/30 text-suite-offline" : "border-suite-ready/20 bg-suite-ready/5 text-suite-ready"}`}>
              <span className={`h-1.5 w-1.5 flex-shrink-0 rounded-full ${isError ? "bg-suite-offline" : "bg-suite-ready"}`} />
              {message}
            </div>
          )}

          {activeSection === "settings" ? (
            <SettingsSection />
          ) : showFirstEngagementForm ? (
            <div className="max-w-lg space-y-4 rounded-xl border border-[#2e2e2e] bg-[#1a1a1a] p-6">
              <h1 className="text-xl font-semibold">Create your first engagement</h1>
              <p className="text-sm text-muted">For a HackerOne program, choose Bug Bounty and enter the program name. After you create it, Scope opens so you can paste the program’s scope CSV.</p>
              {newEngagementForm}
            </div>
          ) : emptyFullWorkspace ? (
            state.engagementListStatus === "failed"
              ? <button type="button" className="text-sm text-suite-amber hover:underline" onClick={() => void loadEngagements()}>Retry loading engagements</button>
              : <p role="status" className="text-sm text-muted">Loading engagements…</p>
          ) : !selectedEngagement ? (
            <div className="rounded-2xl border border-dashed border-[#2e2e2e] p-14 text-center">
              <p className="text-sm text-[#3a3a3a]">Create or select an engagement to begin.</p>
            </div>
          ) : (
            <>
              {activeSection === "dashboard" && <DashboardSection engagement={selectedEngagement} />}
              {activeSection === "scope"     && <ScopeSection     engagement={selectedEngagement} />}
              {activeSection === "review"    && <ReviewSection    engagement={selectedEngagement} />}
              {activeSection === "findings"  && <FindingsSection  engagement={selectedEngagement} />}
              {activeSection === "overview"  && <OverviewSection  engagement={selectedEngagement} />}
              {activeSection === "reports"      && <ReportsSection      engagement={selectedEngagement} />}
            </>
          )}
        </section>
      </div>
    </main>
  );
}

// ---------------------------------------------------------------------------
// Root — wraps AppShell in the context provider
// ---------------------------------------------------------------------------

export default function Home() {
  return <AppProvider><AppShell /></AppProvider>;
}
