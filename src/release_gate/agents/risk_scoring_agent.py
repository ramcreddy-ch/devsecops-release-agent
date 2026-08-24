"""Risk Scoring Agent: computes a composite risk score from normalized
findings against policy-configured severity weights and the affected
service's business-criticality multiplier, and retrieves precedent from
past waivers via RAG ("have we waived this exact CVE before, and why").

Cheap-model-first: the fast/cheap model always produces the pass/fail
narrative first (haiku). The stronger model is only invoked -- and only if
token budget remains -- when there is more than one non-critical
finding to weigh together, i.e. genuine multi-finding synthesis, not a
single straightforward line item. This is advisory narrative attached to
`RiskScoreBreakdown.narrative`; `requires_human_approval` and
`composite_score` are computed by deterministic arithmetic below and are
never derived from LLM output (see docs/adr/0001 and
tests/test_hard_block_regression.py).
"""

from __future__ import annotations

from typing import cast

from release_gate.agents.deps import AgentDeps
from release_gate.agents.state import ReleaseGateState
from release_gate.observability.cost import TokenBudget, estimate_tokens
from release_gate.observability.tracing import start_span
from release_gate.rag.precedent_search import search_precedents
from release_gate.tools.models import (
    SEVERITY_RANK,
    Finding,
    PrecedentMatch,
    RiskScoreBreakdown,
    Severity,
)

_SYNTHESIS_ESCALATION_MIN_FINDINGS = 2


def score_risk(
    deps: AgentDeps, findings: tuple[Finding, ...], service: str, commit_sha: str
) -> RiskScoreBreakdown:
    policy = deps.policy_engine.resolve_for_service(service)

    severity_counts: dict[str, int] = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    weighted_subtotal = sum(
        policy.severity_weights.get(cast(Severity, sev), 0.0) * count
        for sev, count in severity_counts.items()
    )
    composite_score = round(weighted_subtotal * policy.criticality_multiplier, 4)

    non_critical_medium_high = [f for f in findings if f.severity in ("medium", "high")]
    requires_human_approval = (
        bool(non_critical_medium_high)
        and composite_score >= policy.require_approval_score_threshold
    )

    precedents: tuple[PrecedentMatch, ...] = ()
    most_severe = _most_severe_non_critical(findings)
    if most_severe is not None:
        precedents = search_precedents(deps.rag_store, most_severe.cve_id or most_severe.rule_id)

    budget = TokenBudget(deps.settings.llm_token_budget_per_evaluation)
    narrative = deps.llm_client.score_composite_pass_fail(findings)
    budget.record("fast_scoring", estimate_tokens(narrative))

    if len(non_critical_medium_high) >= _SYNTHESIS_ESCALATION_MIN_FINDINGS:
        estimated = estimate_tokens(str(findings)) + 300
        if budget.has_budget_for(estimated):
            synthesis = deps.llm_client.synthesize_risk_narrative(findings, precedents)
            budget.record("risk_synthesis", estimate_tokens(synthesis))
            narrative = f"{narrative} {synthesis}"

    return RiskScoreBreakdown(
        commit_sha=commit_sha,
        service=service,
        business_criticality=policy.business_criticality,
        criticality_multiplier=policy.criticality_multiplier,
        severity_counts=severity_counts,
        weighted_subtotal=round(weighted_subtotal, 4),
        composite_score=composite_score,
        requires_human_approval=requires_human_approval,
        precedents=precedents,
        narrative=narrative,
    )


def _most_severe_non_critical(findings: tuple[Finding, ...]) -> Finding | None:
    candidates = [f for f in findings if f.severity != "critical"]
    if not candidates:
        return None
    return max(candidates, key=lambda f: SEVERITY_RANK[f.severity])


def risk_scoring_node(state: ReleaseGateState, deps: AgentDeps) -> dict:
    scan_result = state["scan_result"]
    assert scan_result is not None

    with start_span("risk_scoring") as span:
        breakdown = score_risk(deps, scan_result.findings, state["service"], state["commit_sha"])
        span.set_attribute("composite_score", breakdown.composite_score)
        span.set_attribute("requires_human_approval", breakdown.requires_human_approval)

    return {"risk_score": breakdown, "next_agent": "gate_decision"}
