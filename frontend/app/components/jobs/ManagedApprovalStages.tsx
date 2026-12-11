import type { ReactNode } from "react";
import type { ManagedApprovalObservation } from "../../types";

const APPROVAL_STATUS = {
  registered: "Map has a signed approval registered for this job.",
  revoked: "The signed approval for this job was revoked.",
  expired: "The signed approval window for this job has expired.",
  upcoming: "The signed approval window for this job has not opened.",
  issued: "Map already issued an execution contract for this job.",
  consumed: "The execution contract for this job has already been consumed.",
  unavailable: "Map could not verify the linked approval for this job.",
} satisfies Record<ManagedApprovalObservation["state"], string>;

type Props = {
  approval?: ManagedApprovalObservation;
  unsignedReview?: ReactNode;
  approvalCheck?: ReactNode;
};

export default function ManagedApprovalStages({ approval, unsignedReview, approvalCheck }: Props) {
  const observed = approval ? new Date(approval.observed_at) : null;

  return (
    <dl aria-label="Managed Full authorization stages" className="space-y-2 border-b border-[#2e2e2e] px-4 py-2 text-xs">
      <div>
        <dt className="font-medium">Unsigned review</dt>
        <dd>
          {!approval && unsignedReview ? (
            <>
              <p>The local owner must review the unsigned job on the installation before signing an approval.</p>
              {unsignedReview}
            </>
          ) : (
            <p>Review takes place on the installation. Map cannot observe whether local review is complete.</p>
          )}
        </dd>
      </div>
      <div>
        <dt className="font-medium">Local signing</dt>
        <dd>The local signer uses the installation&apos;s signing controls. Map cannot observe an unregistered signature.</dd>
      </div>
      <div>
        <dt className="font-medium">Registration</dt>
        <dd>
          <p>{approval ? APPROVAL_STATUS[approval.state] ?? APPROVAL_STATUS.unavailable
            : unsignedReview ? "No signed approval is registered for this job." : "Registration status is unavailable."}</p>
          {observed && Number.isFinite(observed.getTime()) && (
            <p>Checked <time dateTime={observed.toISOString()}>{observed.toLocaleString()}</time>.</p>
          )}
          {approval && approvalCheck}
        </dd>
      </div>
      <div>
        <dt className="font-medium">Deliberate worker action</dt>
        <dd>
          {approval?.state === "registered"
            ? "Use this job ID in the local owner workflow on the installation. Launch still requires current local authorization and successful worker checks."
            : "Worker action requires a separate decision on the installation, with current local authorization and successful worker checks."}
        </dd>
      </div>
    </dl>
  );
}
