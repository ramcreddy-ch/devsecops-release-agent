"""Secret-scanning client, abstracted behind a Protocol (e.g. Gitleaks,
TruffleHog, GitHub secret scanning). Secret findings are almost always
`critical` in the default policy -- see docs/adr/0001 for why that
severity assignment, once made, cannot be waived away.
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Protocol

from release_gate.tools.models import Finding, ScannerReport, Severity, utcnow


class SecretScannerClient(Protocol):
    def get_report(self, repo: str, commit_sha: str, service: str) -> ScannerReport: ...


class FakeSecretScannerClient:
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
            raise ConnectionError(f"secret scanner unavailable for {commit_sha}")

        reported_at = utcnow()
        if commit_sha in self._stale_commits:
            reported_at = reported_at - timedelta(days=2)

        return ScannerReport(
            scanner="secret_scan",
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
    severity: Severity = "critical",
    rule_id: str,
    title: str,
    file_path: str = ".env",
) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        scanner="secret_scan",
        severity=severity,
        rule_id=rule_id,
        title=title,
        description="Hardcoded secret detected in source",
        service=service,
        repo=repo,
        commit_sha=commit_sha,
        file_path=file_path,
    )
