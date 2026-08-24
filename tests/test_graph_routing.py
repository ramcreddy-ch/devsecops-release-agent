"""End-to-end graph routing tests through the compiled LangGraph, using
the in-memory checkpointer so no Postgres is required."""

from __future__ import annotations

import pytest

from release_gate.agents.deps import AgentDeps
from release_gate.agents.graph import build_release_gate_graph
from release_gate.agents.state import new_gate_evaluation_state, new_waiver_expiry_sweep_state
from release_gate.persistence.checkpointer import (
    gate_thread_config,
    in_memory_checkpointer,
    sweep_thread_config,
)
from release_gate.tools.sast_client import make_finding as sast_finding
from release_gate.tools.sca_client import make_finding as sca_finding


@pytest.fixture
def graph(deps: AgentDeps):
    return build_release_gate_graph(deps, in_memory_checkpointer())


def test_clean_commit_routes_scan_risk_gate_and_allows(graph, deps: AgentDeps):
    state = new_gate_evaluation_state(
        repo="org/svc",
        commit_sha="g1",
        service="checkout-web",
        idempotency_key="k1",
        triggered_by="ci",
    )
    result = graph.invoke(state, config=gate_thread_config("org/svc", "g1"))
    assert result["gate_evaluation"].decision == "allow"
    assert result["scan_result"] is not None
    assert result["risk_score"] is not None


def test_missing_scanner_skips_risk_scoring_and_blocks(graph, deps: AgentDeps):
    deps.sca_client.mark_unavailable("g2")
    state = new_gate_evaluation_state(
        repo="org/svc",
        commit_sha="g2",
        service="checkout-web",
        idempotency_key="k2",
        triggered_by="ci",
    )
    result = graph.invoke(state, config=gate_thread_config("org/svc", "g2"))
    assert result["gate_evaluation"].decision == "block"
    assert result["gate_evaluation"].reason == "fail_closed_missing_scanner"
    assert result["risk_score"] is None  # risk_scoring node never ran


def test_critical_finding_routes_straight_to_block_no_waiver_step(graph, deps: AgentDeps):
    critical = sast_finding(
        commit_sha="g3",
        service="payments-api",
        repo="org/svc",
        severity="critical",
        rule_id="rce",
        title="RCE",
    )
    deps.sast_client.seed_findings("g3", [critical])
    state = new_gate_evaluation_state(
        repo="org/svc",
        commit_sha="g3",
        service="payments-api",
        idempotency_key="k3",
        triggered_by="ci",
    )
    result = graph.invoke(state, config=gate_thread_config("org/svc", "g3"))
    assert result["gate_evaluation"].decision == "block"
    assert len(deps.waiver_store.all_waivers()) == 0


def test_medium_finding_requiring_approval_creates_waiver_request(graph, deps: AgentDeps):
    medium = sca_finding(
        commit_sha="g4",
        service="payments-api",
        repo="org/svc",
        severity="medium",
        cve_id="CVE-2024-9999",
        package_name="lib",
        package_version="1.0",
        fixed_version="1.1",
    )
    deps.sca_client.seed_findings("g4", [medium])
    state = new_gate_evaluation_state(
        repo="org/svc",
        commit_sha="g4",
        service="payments-api",
        idempotency_key="k4",
        triggered_by="dev1",
    )
    result = graph.invoke(state, config=gate_thread_config("org/svc", "g4"))
    assert result["gate_evaluation"].decision == "pending_approval"
    waivers = deps.waiver_store.all_waivers()
    assert len(waivers) == 1
    assert waivers[0].status == "pending"
    assert len(deps.slack_client.sent_messages) == 1


def test_waiver_expiry_sweep_task_type_routes_to_waiver_compliance_only(graph, deps: AgentDeps):
    state = new_waiver_expiry_sweep_state("sweep-1")
    result = graph.invoke(state, config=sweep_thread_config("sweep-1"))
    assert result["reevaluated_commits"] == []
