"""Shared loading/execution engine for the golden gate-evaluation
scenarios (evaluation/golden_gate_scenarios.yaml), used by both
tests/test_golden_gate_scenarios.py (pytest, CI release gate) and any
ad-hoc/manual run via `python -m evaluation.run_eval`.

Each scenario is declarative data (findings to seed, scanner availability,
pre-existing waiver state) plus a `scenario_type` that selects which
assertion shape applies -- a gate decision, a rejected waiver request, or
an idempotency check -- because those are genuinely different operations,
not variations of one input/output pair.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from release_gate.agents.deps import AgentDeps, build_default_deps
from release_gate.agents.gate_decision_agent import evaluate_gate
from release_gate.agents.risk_scoring_agent import score_risk
from release_gate.agents.scan_aggregation_agent import aggregate_scans
from release_gate.config import Settings
from release_gate.persistence.waiver_store import WaiverRequestError
from release_gate.tools import (
    container_scanner_client,
    sast_client,
    sca_client,
    secret_scanner_client,
)
from release_gate.tools.models import Finding

FIXTURES_DIR = Path(__file__).parent
GOLDEN_SCENARIOS_PATH = FIXTURES_DIR / "golden_gate_scenarios.yaml"

_MAKE_FINDING = {
    "sast": sast_client.make_finding,
    "sca": sca_client.make_finding,
    "secret_scan": secret_scanner_client.make_finding,
    "container_scan": container_scanner_client.make_finding,
}
_CLIENT_ATTR = {
    "sast": "sast_client",
    "sca": "sca_client",
    "secret_scan": "secret_scanner_client",
    "container_scan": "container_scanner_client",
}


def load_golden_gate_scenarios(path: Path = GOLDEN_SCENARIOS_PATH) -> list[dict[str, Any]]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    return list(document["scenarios"])


def _build_finding(spec: dict[str, Any], commit_sha: str, service: str, repo: str) -> Finding:
    scanner = spec["scanner"]
    factory = _MAKE_FINDING[scanner]
    kwargs: dict[str, Any] = {
        "commit_sha": commit_sha,
        "service": service,
        "repo": repo,
        "severity": spec["severity"],
    }
    if scanner == "sast":
        kwargs["rule_id"] = spec.get("rule_id", "generic-rule")
        kwargs["title"] = spec.get("title", "SAST finding")
    elif scanner == "secret_scan":
        kwargs["rule_id"] = spec.get("rule_id", "generic-secret-rule")
        kwargs["title"] = spec.get("title", "Secret finding")
    elif scanner == "sca":
        kwargs["cve_id"] = spec.get("cve_id", "CVE-0000-0000")
        kwargs["package_name"] = spec.get("package_name", "pkg")
        kwargs["package_version"] = spec.get("package_version", "1.0.0")
        kwargs["fixed_version"] = spec.get("fixed_version", "1.0.1")
    elif scanner == "container_scan":
        kwargs["cve_id"] = spec.get("cve_id", "CVE-0000-0000")
        kwargs["image_ref"] = spec.get("image_ref", "base:latest")
    return factory(**kwargs)


def _seed_scenario(deps: AgentDeps, scenario: dict[str, Any]) -> list[Finding]:
    commit_sha = scenario["commit_sha"]
    service = scenario["service"]
    repo = scenario.get("repo", "org/example-service")

    findings = [
        _build_finding(spec, commit_sha, service, repo) for spec in scenario.get("findings", [])
    ]
    by_scanner: dict[str, list[Finding]] = {}
    for f in findings:
        by_scanner.setdefault(f.scanner, []).append(f)
    for scanner, scanner_findings in by_scanner.items():
        client = getattr(deps, _CLIENT_ATTR[scanner])
        client.seed_findings(commit_sha, scanner_findings)

    for scanner in scenario.get("scanner_unavailable", []):
        getattr(deps, _CLIENT_ATTR[scanner]).mark_unavailable(commit_sha)
    for scanner in scenario.get("scanner_stale", []):
        getattr(deps, _CLIENT_ATTR[scanner]).mark_stale(commit_sha)

    waiver_spec = scenario.get("waiver_preexisting")
    if waiver_spec is not None:
        target = findings[waiver_spec.get("finding_index", 0)]
        waiver = deps.waiver_store.request_waiver(
            finding=target,
            requested_by="dev1",
            justification="pre-seeded for eval scenario",
            expiry_days=30,
        )
        expires_in_days = waiver_spec.get("expires_in_days", 30)
        # `decide` computes `expires_at = utcnow() + timedelta(days=expiry_days)`,
        # so a negative value lands `expires_at` in the past directly --
        # `is_active()` then already reads as expired without a sweep call.
        deps.waiver_store.decide(
            waiver_id=waiver.waiver_id,
            approve=True,
            decided_by="lead1",
            decision_justification="approved for eval scenario",
            expiry_days=expires_in_days,
        )

    return findings


def _run_gate_decision_scenario(scenario: dict[str, Any]) -> tuple[bool, str]:
    deps = build_default_deps(Settings(llm_provider="fake", vcs_provider="fake"))
    _seed_scenario(deps, scenario)
    commit_sha, service, repo = (
        scenario["commit_sha"],
        scenario["service"],
        scenario.get("repo", "org/example-service"),
    )

    scan_result = aggregate_scans(deps, repo, commit_sha, service)
    risk_score = None
    if scan_result.all_required_reported:
        risk_score = score_risk(deps, scan_result.findings, service, commit_sha)

    evaluation = evaluate_gate(
        deps,
        repo=repo,
        commit_sha=commit_sha,
        service=service,
        findings=scan_result.findings,
        fail_closed_triggered=not scan_result.all_required_reported,
        missing_or_failed_scanners=scan_result.missing_or_failed_scanners,
        risk_score=risk_score,
        idempotency_key=f"{repo}:{commit_sha}",
    )

    expected = scenario["expected"]
    if evaluation.decision != expected["decision"]:
        return False, f"expected decision={expected['decision']}, got {evaluation.decision}"
    expected_reason = expected.get("reason")
    if expected_reason and evaluation.reason != expected_reason:
        return False, f"expected reason={expected_reason}, got {evaluation.reason}"
    return True, "ok"


def _run_waiver_request_rejected_scenario(scenario: dict[str, Any]) -> tuple[bool, str]:
    deps = build_default_deps(Settings(llm_provider="fake", vcs_provider="fake"))
    findings = _seed_scenario(deps, scenario)
    target = findings[scenario.get("finding_index", 0)]
    justification = scenario.get("justification", "")

    try:
        deps.waiver_store.request_waiver(
            finding=target, requested_by="dev1", justification=justification, expiry_days=30
        )
    except WaiverRequestError as exc:
        expected_match = scenario["expected"].get("error_contains", "")
        if expected_match and expected_match not in str(exc):
            return False, f"expected error containing '{expected_match}', got '{exc}'"
        return True, "ok"
    return False, "expected WaiverRequestError, none was raised"


def _run_idempotent_reevaluation_scenario(scenario: dict[str, Any]) -> tuple[bool, str]:
    deps = build_default_deps(Settings(llm_provider="fake", vcs_provider="fake"))
    _seed_scenario(deps, scenario)
    commit_sha, service, repo = (
        scenario["commit_sha"],
        scenario["service"],
        scenario.get("repo", "org/example-service"),
    )

    def run_once():
        scan_result = aggregate_scans(deps, repo, commit_sha, service)
        risk_score = (
            score_risk(deps, scan_result.findings, service, commit_sha)
            if scan_result.all_required_reported
            else None
        )
        return evaluate_gate(
            deps,
            repo=repo,
            commit_sha=commit_sha,
            service=service,
            findings=scan_result.findings,
            fail_closed_triggered=not scan_result.all_required_reported,
            missing_or_failed_scanners=scan_result.missing_or_failed_scanners,
            risk_score=risk_score,
            idempotency_key=f"{repo}:{commit_sha}",
        )

    # Simulates the API layer's real behavior: check the store before
    # invoking the pipeline a second time.
    first = run_once()
    cached = deps.gate_evaluation_store.get_by_commit(repo, commit_sha)
    second = cached if cached is not None else run_once()

    posted_count = len([c for c in deps.vcs_client.history if c.commit_sha == commit_sha])
    if first.evaluation_id != second.evaluation_id:
        return False, "evaluation_id differs between first and cached second run"
    if posted_count != 1:
        return False, f"expected exactly 1 VCS status post, got {posted_count}"
    return True, "ok"


_SCENARIO_RUNNERS = {
    "gate_decision": _run_gate_decision_scenario,
    "waiver_request_rejected": _run_waiver_request_rejected_scenario,
    "idempotent_reevaluation": _run_idempotent_reevaluation_scenario,
}


def run_scenario(scenario: dict[str, Any]) -> tuple[bool, str]:
    runner = _SCENARIO_RUNNERS.get(scenario["scenario_type"])
    if runner is None:
        return False, f"unknown scenario_type: {scenario['scenario_type']}"
    return runner(scenario)
