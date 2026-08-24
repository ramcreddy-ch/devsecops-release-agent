"""Waiver/Compliance Agent: two responsibilities wired as one graph node
depending on `task_type`.

1. `gate_evaluation` task, reached only when the Gate Decision Agent
   produced `pending_approval`: creates a `pending` waiver request per
   unwaived medium/high finding and notifies the security-lead Slack
   channel. It never approves anything -- approval is a separate,
   RBAC-gated action (api/routes/waivers.py, `security-lead` role only).

2. `waiver_expiry_sweep` task: sweeps the waiver store for waivers whose
   `expires_at` has passed, transitions them to `expired`, and
   re-evaluates the gate for every affected (repo, commit_sha) using the
   same deterministic `compute_gate_decision` core the main pipeline
   uses -- an expired waiver reverts its finding to blocking exactly as if
   the waiver had never existed (docs/adr/0003).

Also exposes `generate_compliance_report`, called directly from the
compliance-report API endpoint (not a graph node -- report generation is a
read-only aggregation over the audit log / evaluation store / waiver
store, with no branching decision to make, so routing it through the
graph would add checkpoint overhead for no benefit).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from release_gate.agents.deps import AgentDeps
from release_gate.agents.gate_decision_agent import compute_gate_decision
from release_gate.agents.risk_scoring_agent import score_risk
from release_gate.agents.state import ReleaseGateState
from release_gate.observability.metrics import (
    ACTIVE_WAIVERS,
    GATE_EVALUATIONS_TOTAL,
    WAIVER_ACTIONS_TOTAL,
    WAIVERS_EXPIRING_SOON,
)
from release_gate.observability.tracing import start_span
from release_gate.tools.models import ComplianceReport, GateEvaluation, VCSStatusCheck, Waiver


def request_waivers_for_pending(
    deps: AgentDeps, evaluation: GateEvaluation, requested_by: str
) -> list[Waiver]:
    created: list[Waiver] = []
    for finding in evaluation.pending_approval_findings:
        waiver = deps.waiver_store.request_waiver(
            finding=finding,
            requested_by=requested_by,
            justification=(
                f"Auto-generated waiver request: {finding.severity} finding "
                f"{finding.cve_id or finding.rule_id} pending security-lead review."
            ),
            expiry_days=deps.settings.waiver_default_expiry_days,
        )
        created.append(waiver)
        WAIVER_ACTIONS_TOTAL.labels(action="requested").inc()
        deps.audit_log.record(
            actor=requested_by,
            actor_roles=("system",),
            action="request_waiver",
            resource=waiver.waiver_id,
            detail=f"finding={finding.finding_id} service={finding.service}",
        )
        deps.slack_client.notify_approval_needed(
            channel=deps.settings.slack_approval_channel,
            waiver_id=waiver.waiver_id,
            service=evaluation.service,
            commit_sha=evaluation.commit_sha,
            summary=f"{finding.severity} {finding.cve_id or finding.rule_id} in {finding.service}",
        )
    _refresh_waiver_gauges(deps)
    return created


def sweep_and_reevaluate(deps: AgentDeps, at: datetime | None = None) -> list[GateEvaluation]:
    expired = deps.waiver_store.sweep_expired(at)
    reevaluated: list[GateEvaluation] = []

    for waiver in expired:
        WAIVER_ACTIONS_TOTAL.labels(action="expired").inc()
        deps.audit_log.record(
            actor="release-gate-system",
            actor_roles=("system",),
            action="waiver_expired",
            resource=waiver.waiver_id,
            detail=f"finding={waiver.finding_id} service={waiver.service} commit={waiver.commit_sha}",
        )

        prior = deps.gate_evaluation_store.get_by_commit(waiver.repo, waiver.commit_sha)
        if prior is None:
            continue

        all_findings = (
            prior.blocking_findings + prior.waived_findings + prior.pending_approval_findings
        )
        # Recompute risk fresh against current policy rather than trusting
        # the prior evaluation's cached flag -- a waiver reverting must
        # reflect what the gate would decide right now, not what it decided
        # (possibly under different policy) when the waiver was granted.
        risk_score = score_risk(deps, all_findings, waiver.service, waiver.commit_sha)
        outcome = compute_gate_decision(
            findings=all_findings,
            fail_closed_triggered=False,
            requires_human_approval=risk_score.requires_human_approval,
            active_waiver_for_finding=lambda fid: deps.waiver_store.active_waiver_for_finding(
                fid, at
            ),
        )

        updated = prior.model_copy(
            update={
                "evaluation_id": str(uuid.uuid4()),
                "decision": outcome.decision,
                "reason": f"waiver_expired:{outcome.reason}",
                "blocking_findings": outcome.blocking_findings,
                "waived_findings": outcome.waived_findings,
                "pending_approval_findings": outcome.pending_approval_findings,
                "risk_score": risk_score,
            }
        )
        deps.gate_evaluation_store.save(updated)
        GATE_EVALUATIONS_TOTAL.labels(decision=updated.decision).inc()

        state_map = {"allow": "success", "block": "failure", "pending_approval": "pending"}
        deps.vcs_client.post_status_check(
            VCSStatusCheck(
                repo=updated.repo,
                commit_sha=updated.commit_sha,
                state=state_map[updated.decision],  # type: ignore[arg-type]
                description=f"Waiver {waiver.waiver_id} expired without remediation; gate re-evaluated",
            )
        )
        deps.audit_log.record(
            actor="release-gate-system",
            actor_roles=("system",),
            action="gate_reevaluation_after_expiry",
            resource=f"{updated.repo}@{updated.commit_sha}",
            detail=f"decision={updated.decision}",
        )
        reevaluated.append(updated)

    _refresh_waiver_gauges(deps)
    return reevaluated


def _refresh_waiver_gauges(deps: AgentDeps) -> None:
    all_waivers = deps.waiver_store.all_waivers()
    active = sum(1 for w in all_waivers if w.is_active())
    expiring = len(deps.waiver_store.expiring_within(deps.settings.waiver_expiry_approaching_days))
    ACTIVE_WAIVERS.set(active)
    WAIVERS_EXPIRING_SOON.set(expiring)


def generate_compliance_report(
    deps: AgentDeps, period_start: datetime, period_end: datetime
) -> ComplianceReport:
    evaluations = deps.gate_evaluation_store.all_in_range(period_start, period_end)
    waivers = deps.waiver_store.all_waivers()
    waivers_in_period = [w for w in waivers if period_start <= w.created_at <= period_end]

    facts = {
        "total_evaluations": len(evaluations),
        "blocked_count": sum(1 for e in evaluations if e.decision == "block"),
        "allowed_count": sum(1 for e in evaluations if e.decision == "allow"),
        "pending_approval_count": sum(1 for e in evaluations if e.decision == "pending_approval"),
        "fail_closed_count": sum(1 for e in evaluations if e.fail_closed_triggered),
        "waivers_requested": len(waivers_in_period),
        "waivers_approved": sum(1 for w in waivers_in_period if w.status == "approved"),
        "waivers_expired": sum(1 for w in waivers if w.status == "expired"),
    }
    narrative = deps.llm_client.draft_audit_report_narrative(facts)

    return ComplianceReport(
        report_id=str(uuid.uuid4()),
        period_start=period_start,
        period_end=period_end,
        total_evaluations=facts["total_evaluations"],
        blocked_count=facts["blocked_count"],
        allowed_count=facts["allowed_count"],
        pending_approval_count=facts["pending_approval_count"],
        fail_closed_count=facts["fail_closed_count"],
        waivers_requested=facts["waivers_requested"],
        waivers_approved=facts["waivers_approved"],
        waivers_expired=facts["waivers_expired"],
        narrative=narrative,
    )


def waiver_compliance_node(state: ReleaseGateState, deps: AgentDeps) -> dict:
    with start_span("waiver_compliance") as span:
        if state["task_type"] == "waiver_expiry_sweep":
            reevaluated = sweep_and_reevaluate(deps)
            span.set_attribute("reevaluated_count", len(reevaluated))
            return {
                "reevaluated_commits": [f"{e.repo}@{e.commit_sha}" for e in reevaluated],
                "next_agent": "done",
            }

        evaluation = state["gate_evaluation"]
        assert evaluation is not None
        created = request_waivers_for_pending(deps, evaluation, requested_by=state["triggered_by"])
        span.set_attribute("waivers_requested", len(created))
        return {"next_agent": "done"}
