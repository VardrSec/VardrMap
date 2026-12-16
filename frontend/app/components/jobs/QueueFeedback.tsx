"use client";

import { useAppContext } from "../../context/AppContext";

export type QueueIssue = { message: string; scope?: boolean };
export const unconfirmed: QueueIssue = {
  message: "Submission unconfirmed. Check the job board before submitting again.",
};

export async function queueIssue(response: Response, stages: string[] = []): Promise<QueueIssue> {
  if (response.status === 408 || response.status >= 500) return unconfirmed;
  const body = await response.json().catch(() => null);
  const detail = body?.detail;
  const stage = detail?.stage;
  const prefix = Number.isInteger(stage) && stage > 0 && stage <= stages.length
    ? `Stage ${stage} (${stages[stage - 1]}). ` : "";
  const host = typeof detail?.host === "string" && /^[a-z0-9._:-]{1,253}$/i.test(detail.host)
    ? detail.host : "This target";
  switch (detail?.reason) {
    case "target_out_of_scope":
      return { scope: true, message: prefix + host + " is outside the saved scope for this engagement." };
    case "target_excluded":
      return { scope: true, message: prefix + host + " matches an out-of-scope entry." };
    case "scope_ambiguous":
      return { scope: true, message: prefix + "Map could not identify the target host." };
    case "stop_work_active":
      return { message: prefix + "Stop-work is active for this engagement." };
    default: {
      const message = typeof detail === "string" ? detail : detail?.message;
      return { message: prefix + (typeof message === "string" && message.trim()
        ? message : "Map declined this submission. Review the selection and your engagement access.") };
    }
  }
}

function scopeLabel(value: string) {
  // A saved URL may contain user info or a query. Keep this view read-only and compact.
  if (typeof value !== "string") return "Unknown entry";
  return value.split(/[?#]/, 1)[0].replace(/^(?:[^/@]+:\/\/)?[^/]*@/, "");
}

export default function QueueFeedback({ issue, dismiss }: { issue: QueueIssue; dismiss: () => void }) {
  const { selectedEngagement } = useAppContext();
  const scope = selectedEngagement?.scope;
  return (
    <div className="rounded-lg border border-red-400/30 bg-red-400/5 p-3 text-xs leading-relaxed">
      <p role="alert" className="break-words text-red-200">{issue.message}</p>
      {issue.scope && scope && (
        <details className="mt-2 text-slate-300">
          <summary className="cursor-pointer text-amber-300">Review saved scope</summary>
          <p className="my-1 text-muted">Edit entries in Scope. Exclusions take priority.</p>
          <ul className="max-h-40 overflow-auto break-all font-mono">
            {(["in", "out"] as const).map(side => scope[side].map(item => (
              <li key={item.id}>{side === "in" ? "In" : "Out"} · <span>{scopeLabel(item.value)}</span></li>
            )))}
          </ul>
        </details>
      )}
      <button type="button" className="mt-2 underline" onClick={dismiss}>Dismiss</button>
    </div>
  );
}
