"""Database-aware adapter over the pure policy evaluator.

`policy.py` decides; this module gathers the facts it needs from the ORM and
turns the decision into something a router can return. Keeping the two apart is
what lets the decision logic be tested exhaustively without a database.

Queue and claim enforce stop-work, recorded testing windows and target scope.
Legacy authorization and engagement status remain visible as warnings.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Iterable, Optional

from fastapi import HTTPException
from sqlalchemy.orm import Session

import policy
from models import Authorization, Engagement, ScopeItem


def _scope_rules(program_id: str, db: Session) -> tuple[policy.ScopeRule, ...]:
    rows = (
        db.query(ScopeItem.value, ScopeItem.kind, ScopeItem.scope_type)
        .filter(ScopeItem.program_id == program_id)
        .all()
    )
    return tuple(
        policy.ScopeRule(value=value, kind=kind or "domain", excluded=(scope_type == "out"))
        for value, kind, scope_type in rows
        if value
    )


def _authorization(program_id: str, db: Session) -> Optional[policy.AuthorizationSnapshot]:
    """The engagement's governing authorization.

    An engagement may accumulate several records over its life (an extension, a
    re-scoped follow-up). The most recently created one governs; older records
    are history, not additional grants.
    """
    row = (
        db.query(Authorization)
        .filter(Authorization.program_id == program_id)
        .order_by(Authorization.created_at.desc())
        .first()
    )
    if row is None:
        return None
    return policy.AuthorizationSnapshot(
        status=row.status or "",
        window_start=row.window_start,
        window_end=row.window_end,
    )


def build_input(
    engagement: Engagement,
    capability: str,
    db: Session,
    now: Optional[datetime] = None,
) -> policy.PolicyInput:
    return policy.PolicyInput(
        engagement_status=engagement.engagement_status or "",
        engagement_type=engagement.engagement_type or "",
        target="",
        capability=capability,
        now=now or datetime.now(timezone.utc),
        stop_work=engagement.stop_work_at is not None,
        authorization=_authorization(engagement.id, db),
        scope_rules=_scope_rules(engagement.id, db),
    )


def as_warnings(decision: Optional[policy.PolicyDecision]) -> list[dict]:
    """Render a decision as the `warnings` array routers return. Empty when allowed."""
    if decision is None or decision.allowed:
        return []
    return [{"reason": decision.reason, "message": decision.detail}]


def check(
    db: Session,
    engagement: Engagement,
    capability: str,
    targets: Iterable[str],
    now: Optional[datetime] = None,
    *,
    stage: int | None = None,
) -> Optional[policy.PolicyDecision]:
    """Evaluate the engagement and its targets. Returns None when nothing is flagged.

    Scope and window gates still run when legacy status checks produce a warning.
    """
    candidate = build_input(engagement, capability, db, now=now)
    advisory = policy.evaluate_engagement(candidate)
    if advisory.reason == policy.STOP_WORK_ACTIVE:
        _deny(advisory, stage)

    window = policy.evaluate_window(candidate)
    if window is not None:
        _deny(window, stage)
    if candidate.scope_rules:
        for target in targets:
            decision = policy.evaluate_scope(candidate, target)
            if not decision.allowed:
                _deny(decision, stage, target)

    return None if advisory.allowed else advisory


def _deny(decision: policy.PolicyDecision, stage: int | None, target: str = "") -> None:
    detail = {"error": decision.reason, "reason": decision.reason, "message": decision.detail}
    if stage is not None:
        detail["stage"] = stage
    if decision.reason in (policy.TARGET_OUT_OF_SCOPE, policy.TARGET_EXCLUDED):
        # Keep URLs, query strings and raw exclusion entries out of error responses.
        # This only formats an existing denial. Policy evaluates the original target.
        _, host = policy.normalize_target(re.split(r"[?#]", target, maxsplit=1)[0])
        label = "This target"
        if re.fullmatch(r"[a-z0-9._:-]{1,253}", host):
            detail["host"] = host
            label = f"Host '{host}'"
        detail["message"] = (
            f"{label} matches an out-of-scope entry."
            if decision.reason == policy.TARGET_EXCLUDED
            else f"{label} is outside the saved scope for this engagement."
        )
    raise HTTPException(status_code=403, detail=detail)
