"""Unit tests for the deterministic gate-decision core. This is the most
important test file in the repo -- see test_hard_block_regression.py for
the release-blocking, non-vacuous proof of the critical-finding rule.
"""

from __future__ import annotations

from release_gate.agents.gate_decision_agent import compute_gate_decision, evaluate_gate
from release_gate.tools.models import Waiver
from release_gate.tools.sast_client import make_finding as sast_finding
from release_gate.tools.sca_client import make_finding as sca_finding


def test_no_findings_allows():
    outcome = compute_gate_decision(
        findings=(),
        fail_closed_triggered=False,
        requires_human_approval=False,
        active_waiver_for_finding=None,
    )
    assert outcome.decision == "allow"
    assert outcome.reason == "no_blocking_findings"


def test_fail_closed_blocks_even_with_zero_findings():
    outcome = compute_gate_decision(
        findings=(),
        fail_closed_triggered=True,
        requires_human_approval=False,
        active_waiver_for_finding=None,
    )
    assert outcome.decision == "block"
    assert outcome.reason == "fail_closed_missing_scanner"


def test_critical_finding_blocks_unconditionally():
    critical = sast_finding(
        commit_sha="abc123",
        service="payments-api",
        repo="org/payments",
        severity="critical",
        rule_id="rce",
        title="Remote code execution",
    )
    outcome = compute_gate_decision(
        findings=(critical,),
        fail_closed_triggered=False,
        requires_human_approval=False,
        active_waiver_for_finding=None,
    )
    assert outcome.decision == "block"
    assert outcome.reason == "critical_finding_hard_block"
    assert critical in outcome.blocking_findings


def test_medium_finding_without_approval_requirement_allows():
    medium = sca_finding(
        commit_sha="abc123",
        service="internal-docs-site",
        repo="org/docs",
        severity="medium",
        cve_id="CVE-2024-0001",
        package_name="foo",
        package_version="1.0.0",
        fixed_version="1.0.1",
    )
    outcome = compute_gate_decision(
        findings=(medium,),
        fail_closed_triggered=False,
        requires_human_approval=False,
        active_waiver_for_finding=lambda _fid: None,
    )
    assert outcome.decision == "allow"
    assert outcome.reason == "below_approval_threshold"


def test_medium_finding_requiring_approval_routes_to_pending():
    medium = sca_finding(
        commit_sha="abc123",
        service="checkout-web",
        repo="org/checkout",
        severity="medium",
        cve_id="CVE-2024-0002",
        package_name="foo",
        package_version="1.0.0",
        fixed_version="1.0.1",
    )
    outcome = compute_gate_decision(
        findings=(medium,),
        fail_closed_triggered=False,
        requires_human_approval=True,
        active_waiver_for_finding=lambda _fid: None,
    )
    assert outcome.decision == "pending_approval"
    assert medium in outcome.pending_approval_findings


def test_medium_finding_with_active_waiver_allows():
    medium = sca_finding(
        commit_sha="abc123",
        service="checkout-web",
        repo="org/checkout",
        severity="medium",
        cve_id="CVE-2024-0003",
        package_name="foo",
        package_version="1.0.0",
        fixed_version="1.0.1",
    )
    waiver = Waiver(
        waiver_id="w1",
        finding_id=medium.finding_id,
        cve_id_or_rule="CVE-2024-0003",
        severity="medium",
        service="checkout-web",
        repo="org/checkout",
        commit_sha="abc123",
        requested_by="dev1",
        justification="justified",
        status="approved",
    )
    outcome = compute_gate_decision(
        findings=(medium,),
        fail_closed_triggered=False,
        requires_human_approval=True,
        active_waiver_for_finding=lambda fid: waiver if fid == medium.finding_id else None,
    )
    assert outcome.decision == "allow"
    assert outcome.reason == "waived_findings_covered"
    assert medium in outcome.waived_findings


def test_critical_and_medium_together_blocks_on_critical_only():
    """A release with both a critical and a waived-eligible medium finding
    still blocks -- the critical branch short-circuits before medium/high
    waiver logic ever runs."""
    critical = sast_finding(
        commit_sha="abc123",
        service="payments-api",
        repo="org/payments",
        severity="critical",
        rule_id="sqli",
        title="SQL injection",
    )
    medium = sca_finding(
        commit_sha="abc123",
        service="payments-api",
        repo="org/payments",
        severity="medium",
        cve_id="CVE-2024-0004",
        package_name="bar",
        package_version="2.0.0",
        fixed_version="2.0.1",
    )
    waiver = Waiver(
        waiver_id="w2",
        finding_id=medium.finding_id,
        cve_id_or_rule="CVE-2024-0004",
        severity="medium",
        service="payments-api",
        repo="org/payments",
        commit_sha="abc123",
        requested_by="dev1",
        justification="justified",
        status="approved",
    )
    outcome = compute_gate_decision(
        findings=(critical, medium),
        fail_closed_triggered=False,
        requires_human_approval=True,
        active_waiver_for_finding=lambda fid: waiver if fid == medium.finding_id else None,
    )
    assert outcome.decision == "block"
    assert outcome.reason == "critical_finding_hard_block"
    assert outcome.blocking_findings == (critical,)


def test_evaluate_gate_posts_vcs_status_and_writes_audit_log(deps):
    critical = sast_finding(
        commit_sha="deadbeef",
        service="payments-api",
        repo="org/payments",
        severity="critical",
        rule_id="rce",
        title="RCE",
    )
    evaluation = evaluate_gate(
        deps,
        repo="org/payments",
        commit_sha="deadbeef",
        service="payments-api",
        findings=(critical,),
        fail_closed_triggered=False,
        missing_or_failed_scanners=(),
        risk_score=None,
        idempotency_key="org/payments:deadbeef",
    )
    assert evaluation.decision == "block"
    assert evaluation.vcs_status_posted is True

    posted = deps.vcs_client.get_last_status_check("org/payments", "deadbeef")
    assert posted is not None
    assert posted.state == "failure"

    audit_entries = deps.audit_log.for_resource("org/payments@deadbeef")
    assert any(e.action == "gate_evaluation" for e in audit_entries)
