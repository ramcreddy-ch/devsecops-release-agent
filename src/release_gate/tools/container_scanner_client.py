"""Container-image scanner client, abstracted behind a Protocol (e.g.
Trivy, Grype, ECR image scanning).
"""

from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Protocol

from release_gate.tools.models import Finding, ScannerReport, Severity, utcnow


class ContainerScannerClient(Protocol):
    def get_report(self, repo: str, commit_sha: str, service: str) -> ScannerReport: ...


class FakeContainerScannerClient:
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
            raise ConnectionError(f"container scanner unavailable for {commit_sha}")

        reported_at = utcnow()
        if commit_sha in self._stale_commits:
            reported_at = reported_at - timedelta(days=2)

        return ScannerReport(
            scanner="container_scan",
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
    cve_id: str,
    image_ref: str,
    package_name: str | None = None,
    title: str | None = None,
) -> Finding:
    return Finding(
        finding_id=str(uuid.uuid4()),
        scanner="container_scan",
        severity=severity,
        rule_id=cve_id,
        cve_id=cve_id,
        title=title or f"{cve_id} in base image {image_ref}",
        description=f"Known vulnerability {cve_id} in container image layer",
        service=service,
        repo=repo,
        commit_sha=commit_sha,
        image_ref=image_ref,
        package_name=package_name,
    )
