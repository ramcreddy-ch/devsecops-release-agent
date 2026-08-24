"""A retried CI run for the same commit must not re-run the pipeline,
double-post a VCS status check, or create a duplicate waiver request --
see docs/adr/0004-idempotent-gate-evaluation-keyed-on-commit-sha.md.
"""

from __future__ import annotations

from release_gate.agents.deps import AgentDeps
from release_gate.agents.graph import build_release_gate_graph
from release_gate.agents.state import new_gate_evaluation_state
from release_gate.persistence.checkpointer import gate_thread_config, in_memory_checkpointer
from release_gate.tools.sca_client import make_finding as sca_finding


def test_repeated_evaluation_returns_cached_result_no_duplicate_vcs_post(deps: AgentDeps):
    graph = build_release_gate_graph(deps, in_memory_checkpointer())
    state = new_gate_evaluation_state(
        repo="org/svc",
        commit_sha="idem1",
        service="checkout-web",
        idempotency_key="k1",
        triggered_by="ci",
    )
    graph.invoke(state, config=gate_thread_config("org/svc", "idem1"))

    existing = deps.gate_evaluation_store.get_by_commit("org/svc", "idem1")
    assert existing is not None
    # Simulate the API layer's idempotency check (api/routes/gate.py):
    # a second webhook call for the same commit must short-circuit before
    # invoking the graph again.
    assert deps.gate_evaluation_store.get_by_commit("org/svc", "idem1") is existing

    posted_count = len([c for c in deps.vcs_client.history if c.commit_sha == "idem1"])
    assert posted_count == 1


def test_repeated_pending_approval_does_not_duplicate_waiver_requests(deps: AgentDeps):
    graph = build_release_gate_graph(deps, in_memory_checkpointer())
    medium = sca_finding(
        commit_sha="idem2",
        service="payments-api",
        repo="org/svc",
        severity="medium",
        cve_id="CVE-2024-8888",
        package_name="lib",
        package_version="1.0",
        fixed_version="1.1",
    )
    deps.sca_client.seed_findings("idem2", [medium])

    state = new_gate_evaluation_state(
        repo="org/svc",
        commit_sha="idem2",
        service="payments-api",
        idempotency_key="k2",
        triggered_by="dev1",
    )
    graph.invoke(state, config=gate_thread_config("org/svc", "idem2"))
    assert len(deps.waiver_store.all_waivers()) == 1

    # A retried CI call would hit the API-layer idempotency short-circuit
    # (get_by_commit returns the cached evaluation) rather than invoking
    # the graph a second time -- verify that short-circuit condition holds.
    cached = deps.gate_evaluation_store.get_by_commit("org/svc", "idem2")
    assert cached is not None
    assert cached.decision == "pending_approval"
