"""SAST (static application security testing) scanner client, abstracted
behind a Protocol so the graph never depends on a specific vendor (e.g.
Semgrep, CodeQL, Checkmarx). Normalizes native findings to `Finding`.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Protocol

from release_gate.tools.models import Finding, ScannerReport, Severity, utcnow


class SASTClient(Protocol):
    def get_report(self, repo: str, commit_sha: str, service: str) -> ScannerReport: ...


class FakeSASTClient:
    """Deterministic in-memory stand-in. Seed findings are registered per
    commit_sha by tests/fixtures; unregistered commits return a clean
    `completed` report with zero findings (a real "nothing found" signal,
    distinct from "did not report" -- see docs/adr/0002).
    """

    def __init__(self) -> None:
        self._seeded: dict[str, list[Finding]] = {}
        self._unavailable_commits: set[str] = set()
        self._stale_commits: set[str] = set()

    def seed_findings(self, commit_sha: str, findings: list[Finding]) -> None:
        self._seeded[commit_sha] = findings

    def mark_unavailable(self, commit_sha: str) -> None:
        self._unavailable_commits.add(commit_sha)

    def mark_stale(self, commit_sha: str) -> None:
        self._stale_commits.add(commit_sha)

    def get_report(self, repo: str, commit_sha: str, service: str) -> ScannerReport:
        if commit_sha in self._unavailable_commits:
            raise ConnectionError(f"SAST scanner unavailable for {commit_sha}")

        reported_at = utcnow()
        if commit_sha in self._stale_commits:
            reported_at = reported_at - timedelta(days=2)

        return ScannerReport(
            scanner="sast",
            status="completed",
            service=service,
            repo=repo,
            commit_sha=commit_sha,
            findings=tuple(self._seeded.get(commit_sha, [])),
            reported_at=reported_at,
        )


def make_finding(
    *,
    commit_sha: str,
    service: str,
    repo: str,
    severity: Severity,
    rule_id: str,
    title: str,
    file_path: str = "src/app.py",
    description: str = "",
) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        scanner="sast",
        severity=severity,
        rule_id=rule_id,
        title=title,
        description=description,
        service=service,
        repo=repo,
        commit_sha=commit_sha,
        file_path=file_path,
    )
