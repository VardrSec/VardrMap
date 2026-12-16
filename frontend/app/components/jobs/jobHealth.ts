import type { ScanJobUI } from "../../types";

// Elapsed time is a reason to inspect, not proof that a Runner is offline or a
// scan has stopped. No job status, backend state, or execution policy is changed.
export const RUNNING_REVIEW_AFTER_MS = 60 * 60 * 1000;

export function runningJobNeedsReview(
  job: Pick<ScanJobUI, "status" | "startedAt">,
  nowMs: number,
): boolean {
  if (job.status !== "running" || !job.startedAt) return false;
  // Python's naive UTC isoformat timestamps lack Z; browsers otherwise parse
  // them in local time. Explicit offsets and Z remain authoritative.
  const timestamp = job.startedAt.trim();
  if (!timestamp) return false;
  const withZone = /(Z|[+-]\d{2}:?\d{2})$/i.test(timestamp) ? timestamp : `${timestamp}Z`;
  const startedMs = Date.parse(withZone);
  return Number.isFinite(startedMs) && Number.isFinite(nowMs)
    && nowMs - startedMs >= RUNNING_REVIEW_AFTER_MS;
}

// Only group complete, unambiguous linear chains. Never infer order from names
// or timestamps. A partial page, missing predecessor or cycle stays inspectable.
export function jobGroups(jobs: ScanJobUI[]): ScanJobUI[][] {
  const successor = new Map<string, ScanJobUI | null>();
  for (const job of jobs) {
    if (job.dependsOn) successor.set(job.dependsOn, successor.has(job.dependsOn) ? null : job);
  }
  const groups = new Map<string, ScanJobUI[]>();
  for (const root of jobs) {
    if (root.dependsOn || !successor.has(root.id)) continue;
    const chain = [root];
    const seen = new Set([root.id]);
    let next = successor.get(root.id);
    while (next && !seen.has(next.id)) {
      chain.push(next);
      seen.add(next.id);
      next = successor.get(next.id);
    }
    if (next === undefined) for (const stage of chain) groups.set(stage.id, chain);
  }
  const emitted = new Set<ScanJobUI[]>();
  const rows: ScanJobUI[][] = [];
  for (const job of jobs) {
    const group = groups.get(job.id);
    if (!group) rows.push([job]);
    else if (!emitted.has(group)) {
      emitted.add(group);
      rows.push(group);
    }
  }
  return rows;
}

export function waitingReason(job: ScanJobUI, previous?: ScanJobUI): string {
  if (job.dashboardRunState === "held") return "On hold. Check the original run.";
  if (job.dashboardRunState === "expired") return "Run authorization expired";
  if (job.dashboardRunState === "authorized") return "Waiting for installation";
  if (job.dashboardRunState === "dispatched") return "Dispatched. Start unconfirmed.";
  if (job.requiresManagedAuthorization) return "Managed job. Check approval status.";
  if (job.dependsOn && !previous) return "Dependency status unavailable";
  if (previous?.status === "failed") return "Blocked by a failed stage";
  if (previous && previous.status !== "done") return "Waiting for the previous stage";
  return "Queued. Start unconfirmed.";
}
