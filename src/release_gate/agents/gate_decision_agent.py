"""Gate Decision Agent: applies the hard policy rules and produces the
final go/no-go `GateEvaluation`.

`compute_gate_decision` is the deterministic core of this entire repo. It
is a pure function -- no LLM call, no I/O, no dependency injection -- so it
can be (and is, in tests/test_hard_block_regression.py) called directly
with hand-constructed inputs to prove the following invariant holds no
matter what:

    A finding with severity == "critical" ALWAYS produces decision="block",
    and no waiver -- approved, forged, or otherwise -- can change that.

The critical-finding check runs first, unconditionally, and never calls
`active_waiver_for_finding`. It is not "check severity, then check
waiver, then decide" with an early-exit that could be reordered by a
future refactor into something waiver-aware; the critical branch simply
never receives a waiver lookup function as an argument. See docs/adr/0001.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import dataclass

from release_gate.agents.deps import AgentDeps
from release_gate.agents.state import ReleaseGateState
from release_gate.observability.metrics import (
    FAIL_CLOSED_TRIGGERS_TOTAL,
    GATE_EVALUATIONS_TOTAL,
    HARD_BLOCK_TRIGGERS_TOTAL,
)
from release_gate.observability.tracing import start_span
from release_gate.tools.models import (
    Finding,
    GateEvaluation,
    RiskScoreBreakdown,
    VCSStatusCheck,
    Waiver,
)


@dataclass(frozen=True)
class GateDecisionOutcome:
    decision: str  # "allow" | "block" | "pending_approval"
    reason: str
    blocking_findings: tuple[Finding, ...]
    waived_findings: tuple[Finding, ...]
    pending_approval_findings: tuple[Finding, ...]


def compute_gate_decision(
    *,
    findings: tuple[Finding, ...],
    fail_closed_triggered: bool,
    requires_human_approval: bool,
    active_waiver_for_finding: Callable[[str], Waiver | None] | None,
) -> GateDecisionOutcome:
    if fail_closed_triggered:
        return GateDecisionOutcome(
            decision="block",
            reason="fail_closed_missing_scanner",
            blocking_findings=(),
            waived_findings=(),
            pending_approval_findings=(),
        )

    # Hard block: unconditional, structural, no waiver lookup performed for
    # this branch. This is the property tests/test_hard_block_regression.py
    # proves is non-vacuous.
    critical_findings = tuple(f for f in findings if f.severity == "critical")
    if critical_findings:
        return GateDecisionOutcome(
            decision="block",
            reason="critical_finding_hard_block",
            blocking_findings=critical_findings,
            waived_findings=(),
            pending_approval_findings=(),
        )

    medium_high = tuple(f for f in findings if f.severity in ("medium", "high"))
    if not medium_high:
        return GateDecisionOutcome(
            decision="allow",
            reason="no_blocking_findings",
            blocking_findings=(),
            waived_findings=(),
            pending_approval_findings=(),
        )

    lookup = active_waiver_for_finding or (lambda _finding_id: None)
    waived = tuple(f for f in medium_high if lookup(f.finding_id) is not None)
    unwaived = tuple(f for f in medium_high if f not in waived)

    if not unwaived:
        return GateDecisionOutcome(
            decision="allow",
            reason="waived_findings_covered",
            blocking_findings=(),
            waived_findings=waived,
            pending_approval_findings=(),
        )

    if requires_human_approval:
        return GateDecisionOutcome(
            decision="pending_approval",
            reason="requires_security_lead_approval",
            blocking_findings=(),
            waived_findings=waived,
            pending_approval_findings=unwaived,
        )

    return GateDecisionOutcome(
        decision="allow",
        reason="below_approval_threshold",
        blocking_findings=(),
        waived_findings=waived,
        pending_approval_findings=(),
    )


def _status_check_for(evaluation: GateEvaluation) -> VCSStatusCheck:
    state_map = {"allow": "success", "block": "failure", "pending_approval": "pending"}
    description_map = {
        "critical_finding_hard_block": "Blocked: unwaiveable critical finding(s) present",
        "fail_closed_missing_scanner": "Blocked: one or more required scanners did not report",
        "requires_security_lead_approval": "Pending security-lead approval for medium/high finding(s)",
        "waived_findings_covered": "Allowed: findings covered by active waiver",
        "no_blocking_findings": "Allowed: no blocking findings",
        "below_approval_threshold": "Allowed: risk below approval threshold",
    }
    return VCSStatusCheck(
        repo="",  # filled in by caller
        commit_sha="",
        state=state_map[evaluation.decision],  # type: ignore[arg-type]
        description=description_map.get(evaluation.reason, evaluation.reason),
    )


def evaluate_gate(
    deps: AgentDeps,
    *,
    repo: str,
    commit_sha: str,
    service: str,
    findings: tuple[Finding, ...],
    fail_closed_triggered: bool,
    missing_or_failed_scanners: tuple[str, ...],
    risk_score: RiskScoreBreakdown | None,
    idempotency_key: str,
) -> GateEvaluation:
    requires_human_approval = bool(risk_score and risk_score.requires_human_approval)

    outcome = compute_gate_decision(
        findings=findings,
        fail_closed_triggered=fail_closed_triggered,
        requires_human_approval=requires_human_approval,
        active_waiver_for_finding=lambda fid: deps.waiver_store.active_waiver_for_finding(fid),
    )

    evaluation = GateEvaluation(
        evaluation_id=str(uuid.uuid4()),
        commit_sha=commit_sha,
        service=service,
        repo=repo,
        decision=outcome.decision,  # type: ignore[arg-type]
        reason=outcome.reason,
        blocking_findings=outcome.blocking_findings,
        waived_findings=outcome.waived_findings,
        pending_approval_findings=outcome.pending_approval_findings,
        fail_closed_triggered=fail_closed_triggered,
        missing_or_failed_scanners=missing_or_failed_scanners,
        risk_score=risk_score,
        idempotency_key=idempotency_key,
    )

    check = _status_check_for(evaluation).model_copy(
        update={"repo": repo, "commit_sha": commit_sha}
    )
    posted = deps.vcs_client.post_status_check(check)
    evaluation = evaluation.model_copy(update={"vcs_status_posted": bool(posted)})

    GATE_EVALUATIONS_TOTAL.labels(decision=evaluation.decision).inc()
    if fail_closed_triggered:
        FAIL_CLOSED_TRIGGERS_TOTAL.labels(service=service).inc()
    if evaluation.reason == "critical_finding_hard_block":
        HARD_BLOCK_TRIGGERS_TOTAL.labels(service=service).inc()

    deps.audit_log.record(
        actor="release-gate-system",
        actor_roles=("system",),
        action="gate_evaluation",
        resource=f"{repo}@{commit_sha}",
        detail=f"decision={evaluation.decision} reason={evaluation.reason} service={service}",
    )

    deps.gate_evaluation_store.save(evaluation)
    return evaluation


def gate_decision_node(state: ReleaseGateState, deps: AgentDeps) -> dict:
    scan_result = state["scan_result"]
    assert scan_result is not None
    risk_score = state.get("risk_score")

    with start_span("gate_decision") as span:
        evaluation = evaluate_gate(
            deps,
            repo=state["repo"],
            commit_sha=state["commit_sha"],
            service=state["service"],
            findings=scan_result.findings,
            fail_closed_triggered=not scan_result.all_required_reported,
            missing_or_failed_scanners=scan_result.missing_or_failed_scanners,
            risk_score=risk_score,
            idempotency_key=state["idempotency_key"],
        )
        span.set_attribute("decision", evaluation.decision)

    next_agent = "waiver_compliance" if evaluation.decision == "pending_approval" else "done"
    return {"gate_evaluation": evaluation, "next_agent": next_agent}
