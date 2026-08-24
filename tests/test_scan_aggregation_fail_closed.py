"""Fail-closed behavior is the central failure-handling design point of
this repo: a missing, failed, timed-out, or stale required scanner report
must never be treated as "no findings means safe." See docs/adr/0002.
"""

from __future__ import annotations

from release_gate.agents.gate_decision_agent import evaluate_gate
from release_gate.agents.scan_aggregation_agent import aggregate_scans


def test_all_scanners_reporting_clean_allows_downstream(deps):
    result = aggregate_scans(deps, repo="org/svc", commit_sha="c1", service="checkout-web")
    assert result.all_required_reported is True
    assert result.missing_or_failed_scanners == ()
    assert result.findings == ()


def test_one_scanner_unavailable_triggers_fail_closed(deps):
    deps.sca_client.mark_unavailable("c2")
    result = aggregate_scans(deps, repo="org/svc", commit_sha="c2", service="checkout-web")
    assert result.all_required_reported is False
    assert "sca" in result.missing_or_failed_scanners


def test_stale_scanner_report_triggers_fail_closed(deps):
    deps.container_scanner_client.mark_stale("c3")
    result = aggregate_scans(deps, repo="org/svc", commit_sha="c3", service="checkout-web")
    assert result.all_required_reported is False
    assert "container_scan" in result.missing_or_failed_scanners


def test_fail_closed_blocks_even_when_other_scanners_are_clean(deps):
    deps.secret_scanner_client.mark_unavailable("c4")
    result = aggregate_scans(deps, repo="org/svc", commit_sha="c4", service="checkout-web")
    evaluation = evaluate_gate(
        deps,
        repo="org/svc",
        commit_sha="c4",
        service="checkout-web",
        findings=result.findings,
        fail_closed_triggered=not result.all_required_reported,
        missing_or_failed_scanners=result.missing_or_failed_scanners,
        risk_score=None,
        idempotency_key="org/svc:c4",
    )
    assert evaluation.decision == "block"
    assert evaluation.reason == "fail_closed_missing_scanner"
    assert evaluation.fail_closed_triggered is True


def test_all_four_scanners_unavailable_lists_all_missing(deps):
    for client in (
        deps.sast_client,
        deps.sca_client,
        deps.secret_scanner_client,
        deps.container_scanner_client,
    ):
        client.mark_unavailable("c5")
    result = aggregate_scans(deps, repo="org/svc", commit_sha="c5", service="checkout-web")
    assert set(result.missing_or_failed_scanners) == {
        "sast",
        "sca",
        "secret_scan",
        "container_scan",
    }
    assert result.all_required_reported is False
