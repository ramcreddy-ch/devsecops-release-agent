"""Scan Aggregation Agent: pulls findings from the four required scanner
categories and normalizes them to `Finding`. The single most important
property of this agent is what it does NOT do: it never infers "no
findings" from a scanner that did not actually complete. A scanner call
that raises, times out, or returns a stale report counts against
`missing_or_failed_scanners`, and `all_required_reported` goes False --
which the Gate Decision Agent treats as an unconditional block (see
agents/gate_decision_agent.py and docs/adr/0002).
"""

from __future__ import annotations

from release_gate.agents.deps import AgentDeps
from release_gate.agents.state import ReleaseGateState
from release_gate.observability.tracing import start_span
from release_gate.tools.models import Finding, ScanAggregationResult, ScannerReport, utcnow
from release_gate.tools.resilient_call import call_with_resilience

_SCANNER_ATTR = {
    "sast": "sast_client",
    "sca": "sca_client",
    "secret_scan": "secret_scanner_client",
    "container_scan": "container_scanner_client",
}


def aggregate_scans(
    deps: AgentDeps, repo: str, commit_sha: str, service: str
) -> ScanAggregationResult:
    required = deps.settings.required_scanners_set
    max_staleness = deps.settings.scanner_max_staleness_seconds

    reports: list[ScannerReport] = []
    missing_or_failed: list[str] = []
    all_findings: list[Finding] = []

    for scanner_name in sorted(required):
        client = getattr(deps, _SCANNER_ATTR[scanner_name], None)
        breaker = deps.scanner_breakers.get(scanner_name)
        if client is None or breaker is None:
            missing_or_failed.append(scanner_name)
            continue

        def _call(client: object = client) -> ScannerReport:
            return client.get_report(repo, commit_sha, service)  # type: ignore[attr-defined]

        report = call_with_resilience(_call, breaker)

        if report is None:
            missing_or_failed.append(scanner_name)
            continue

        if report.status != "completed":
            missing_or_failed.append(scanner_name)
            reports.append(report)
            continue

        if report.reported_at is not None:
            age_seconds = (utcnow() - report.reported_at).total_seconds()
            if age_seconds > max_staleness:
                stale_report = report.model_copy(update={"status": "stale"})
                missing_or_failed.append(scanner_name)
                reports.append(stale_report)
                continue

        reports.append(report)
        all_findings.extend(report.findings)

    return ScanAggregationResult(
        commit_sha=commit_sha,
        service=service,
        repo=repo,
        reports=tuple(reports),
        missing_or_failed_scanners=tuple(missing_or_failed),
        all_required_reported=len(missing_or_failed) == 0,
        findings=tuple(all_findings),
    )


def scan_aggregation_node(state: ReleaseGateState, deps: AgentDeps) -> dict:
    with start_span("scan_aggregation") as span:
        result = aggregate_scans(deps, state["repo"], state["commit_sha"], state["service"])
        span.set_attribute("all_required_reported", result.all_required_reported)
        span.set_attribute("finding_count", len(result.findings))

    next_agent = "gate_decision" if not result.all_required_reported else "risk_scoring"
    return {"scan_result": result, "next_agent": next_agent}
