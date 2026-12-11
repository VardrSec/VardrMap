import "@testing-library/jest-dom";
import { render, screen } from "@testing-library/react";
import ManagedApprovalStages from "../jobs/ManagedApprovalStages";

describe("Managed Full authorization stages", () => {
  it("presents four distinct stages and preserves an unsigned-review action", () => {
    render(<ManagedApprovalStages unsignedReview={<a href="#fixture">Open unsigned review</a>} />);

    expect(screen.getAllByRole("term").map(term => term.textContent)).toEqual([
      "Unsigned review", "Local signing", "Registration", "Deliberate worker action",
    ]);
    expect(screen.getByRole("link", { name: "Open unsigned review" })).toBeVisible();
    expect(screen.getByText("No signed approval is registered for this job.")).toBeVisible();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("keeps registration unknown when there is no authoritative observation", () => {
    render(<ManagedApprovalStages />);

    expect(screen.getByText("Registration status is unavailable.")).toBeVisible();
    expect(screen.queryByText("No signed approval is registered for this job.")).toBeNull();
    expect(screen.queryByRole("link")).toBeNull();
  });

  it("keeps a registered receipt distinct from local signing and worker readiness", () => {
    render(
      <ManagedApprovalStages
        approval={{ state: "registered", observed_at: "2026-12-07T10:00:00Z" }}
        unsignedReview={<a href="#fixture">Open unsigned review</a>}
        approvalCheck={<a href="#status">Check local job status</a>}
      />,
    );

    expect(screen.getByText("Map has a signed approval registered for this job.")).toBeVisible();
    expect(screen.getByText(/cannot observe an unregistered signature/)).toBeVisible();
    expect(screen.getByText(/launch still requires current local authorization/i)).toBeVisible();
    expect(screen.getByRole("link", { name: "Check local job status" })).toBeVisible();
    expect(screen.queryByRole("link", { name: "Open unsigned review" })).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
  });
});
