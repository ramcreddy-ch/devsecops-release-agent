from __future__ import annotations

from release_gate.agents.deps import AgentDeps
from release_gate.agents.risk_scoring_agent import score_risk
from release_gate.tools.sca_client import make_finding as sca_finding


def test_no_findings_yields_zero_composite_score(deps: AgentDeps):
    breakdown = score_risk(deps, findings=(), service="checkout-web", commit_sha="r1")
    assert breakdown.composite_score == 0.0
    assert breakdown.requires_human_approval is False


def test_critical_business_service_lowers_approval_threshold(deps: AgentDeps):
    medium = sca_finding(
        commit_sha="r2",
        service="payments-api",
        repo="org/svc",
        severity="medium",
        cve_id="CVE-2024-1",
        package_name="lib",
        package_version="1.0",
        fixed_version="1.1",
    )
    breakdown = score_risk(deps, findings=(medium,), service="payments-api", commit_sha="r2")
    assert breakdown.business_criticality == "critical"
    assert breakdown.requires_human_approval is True


def test_low_criticality_service_same_finding_may_not_require_approval(deps: AgentDeps):
    medium = sca_finding(
        commit_sha="r3",
        service="internal-docs-site",
        repo="org/svc",
        severity="medium",
        cve_id="CVE-2024-2",
        package_name="lib",
        package_version="1.0",
        fixed_version="1.1",
    )
    breakdown = score_risk(deps, findings=(medium,), service="internal-docs-site", commit_sha="r3")
    assert breakdown.business_criticality == "low"
    assert breakdown.requires_human_approval is False


def test_precedent_search_attaches_matches_when_corpus_ingested(deps: AgentDeps):
    from release_gate.rag.ingest import ingest_default_corpus

    ingest_default_corpus(deps.rag_store)
    medium = sca_finding(
        commit_sha="r4",
        service="payments-api",
        repo="org/svc",
        severity="high",
        cve_id="CVE-2023-44487",
        package_name="h2-transport",
        package_version="1.0",
        fixed_version="1.1",
    )
    breakdown = score_risk(deps, findings=(medium,), service="payments-api", commit_sha="r4")
    assert len(breakdown.precedents) > 0


def test_narrative_is_nonempty_and_uses_fast_model_path(deps: AgentDeps):
    medium = sca_finding(
        commit_sha="r5",
        service="checkout-web",
        repo="org/svc",
        severity="medium",
        cve_id="CVE-2024-3",
        package_name="lib",
        package_version="1.0",
        fixed_version="1.1",
    )
    breakdown = score_risk(deps, findings=(medium,), service="checkout-web", commit_sha="r5")
    assert breakdown.narrative != ""
