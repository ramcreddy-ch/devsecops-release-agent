from __future__ import annotations

from datetime import timedelta

from release_gate.agents.deps import AgentDeps
from release_gate.agents.gate_decision_agent import evaluate_gate
from release_gate.agents.waiver_compliance_agent import (
    generate_compliance_report,
    sweep_and_reevaluate,
)
from release_gate.tools.models import utcnow
from release_gate.tools.sca_client import make_finding as sca_finding


def test_sweep_reevaluates_and_reblocks_expired_waiver(deps: AgentDeps):
    medium = sca_finding(
        commit_sha="w1",
        service="payments-api",
        repo="org/svc",
        severity="medium",
        cve_id="CVE-2024-7777",
        package_name="lib",
        package_version="1.0",
        fixed_version="1.1",
    )
    evaluate_gate(
        deps,
        repo="org/svc",
        commit_sha="w1",
        service="payments-api",
        findings=(medium,),
        fail_closed_triggered=False,
        missing_or_failed_scanners=(),
        risk_score=None,
        idempotency_key="org/svc:w1",
    )
    waiver = deps.waiver_store.request_waiver(
        finding=medium, requested_by="dev1", justification="staging-only exposure", expiry_days=1
    )
    deps.waiver_store.decide(
        waiver_id=waiver.waiver_id,
        approve=True,
        decided_by="lead1",
        decision_justification="ok for now",
        expiry_days=1,
    )
    # Re-run gate decision now that the waiver is active -- allow.
    evaluate_gate(
        deps,
        repo="org/svc",
        commit_sha="w1",
        service="payments-api",
        findings=(medium,),
        fail_closed_triggered=False,
        missing_or_failed_scanners=(),
        risk_score=None,
        idempotency_key="org/svc:w1",
    )
    allowed = deps.gate_evaluation_store.get_by_commit("org/svc", "w1")
    assert allowed is not None

    future = utcnow() + timedelta(days=2)
    reevaluated = sweep_and_reevaluate(deps, at=future)
    assert len(reevaluated) == 1
    assert reevaluated[0].decision != "allow"

    final = deps.gate_evaluation_store.get_by_commit("org/svc", "w1")
    assert final is not None
    assert final.decision != "allow"


def test_compliance_report_counts_evaluations_and_waivers(deps: AgentDeps):
    medium = sca_finding(
        commit_sha="w2",
        service="checkout-web",
        repo="org/svc",
        severity="medium",
        cve_id="CVE-2024-6666",
        package_name="lib",
        package_version="1.0",
        fixed_version="1.1",
    )
    evaluate_gate(
        deps,
        repo="org/svc",
        commit_sha="w2",
        service="checkout-web",
        findings=(medium,),
        fail_closed_triggered=False,
        missing_or_failed_scanners=(),
        risk_score=None,
        idempotency_key="org/svc:w2",
    )
    deps.waiver_store.request_waiver(
        finding=medium, requested_by="dev1", justification="reason", expiry_days=30
    )

    start = utcnow() - timedelta(days=1)
    end = utcnow() + timedelta(days=1)
    report = generate_compliance_report(deps, start, end)
    assert report.total_evaluations == 1
    assert report.waivers_requested == 1
    assert report.narrative != ""
