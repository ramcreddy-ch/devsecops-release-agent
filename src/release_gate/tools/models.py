"""Shared typed (pydantic) models passed between tools, agents, and the API
layer. Kept in one module so every scanner/VCS/waiver tool speaks the same
vocabulary instead of each agent inventing its own request/response shapes.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
ScannerCategory = Literal["sast", "sca", "secret_scan", "container_scan"]
ScannerStatus = Literal["completed", "failed", "timeout", "stale", "unavailable"]
GateDecision = Literal["allow", "block", "pending_approval"]
WaiverStatus = Literal["pending", "approved", "rejected", "expired", "revoked"]
BusinessCriticality = Literal["low", "standard", "high", "critical"]

SEVERITY_RANK: dict[Severity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def utcnow() -> datetime:
    return datetime.now(UTC)


class Finding(BaseModel):
    """One normalized finding, regardless of which underlying scanner
    produced it. Every scanner client (tools/sast_client.py,
    tools/sca_client.py, tools/secret_scanner_client.py,
    tools/container_scanner_client.py) maps its native output into this
    schema, which is the only shape the Risk Scoring and Gate Decision
    agents ever see.
    """

    finding_id: str
    scanner: ScannerCategory
    severity: Severity
    rule_id: str
    title: str
    description: str = ""
    service: str
    repo: str
    commit_sha: str
    file_path: str | None = None
    package_name: str | None = None
    package_version: str | None = None
    fixed_version: str | None = None
    cve_id: str | None = None
    image_ref: str | None = None
    detected_at: datetime = Field(default_factory=utcnow)


class ScannerReport(BaseModel):
    """One scanner's report for one commit/service. `status` is the fact
    the fail-closed gate cares about most: a `completed` report with zero
    findings is a real "clean" signal, but `failed` / `timeout` / `stale` /
    `unavailable` must never be treated as "no findings means safe" -- see
    agents/scan_aggregation_agent.py and docs/adr/0002.
    """

    scanner: ScannerCategory
    status: ScannerStatus
    service: str
    repo: str
    commit_sha: str
    findings: tuple[Finding, ...] = ()
    reported_at: datetime | None = None
    error: str | None = None


class ScanAggregationResult(BaseModel):
    commit_sha: str
    service: str
    repo: str
    reports: tuple[ScannerReport, ...]
    missing_or_failed_scanners: tuple[str, ...]
    all_required_reported: bool
    findings: tuple[Finding, ...]
    aggregated_at: datetime = Field(default_factory=utcnow)


class PrecedentMatch(BaseModel):
    """One retrieval hit from the waiver-precedent RAG store, surfaced to
    the Risk Scoring Agent as "have we waived this exact CVE/rule before,
    and why" context. Informs the narrative only -- never the deterministic
    decision boundary (see agents/risk_scoring_agent.py, docs/adr/0001).
    """

    waiver_id: str
    cve_id_or_rule: str
    justification: str
    outcome: str
    similarity: float = 0.0


class RiskScoreBreakdown(BaseModel):
    commit_sha: str
    service: str
    business_criticality: BusinessCriticality
    criticality_multiplier: float
    severity_counts: dict[str, int]
    weighted_subtotal: float
    composite_score: float
    requires_human_approval: bool
    precedents: tuple[PrecedentMatch, ...] = ()
    narrative: str = ""


class Waiver(BaseModel):
    """A time-bounded exception for a medium/high finding. Critical
    findings can never be the subject of a valid Waiver -- see
    persistence/waiver_store.py `request_waiver`, which raises before one
    can be constructed for a critical-severity finding, and
    agents/gate_decision_agent.py, which does not consult the waiver map at
    all when deciding on critical findings.
    """

    waiver_id: str
    finding_id: str
    cve_id_or_rule: str
    severity: Severity
    service: str
    repo: str
    commit_sha: str
    requested_by: str
    justification: str
    status: WaiverStatus = "pending"
    approved_by: str | None = None
    approved_justification: str | None = None
    approved_at: datetime | None = None
    expires_at: datetime | None = None
    created_at: datetime = Field(default_factory=utcnow)
    revoked_reason: str | None = None

    def is_active(self, at: datetime | None = None) -> bool:
        at = at or utcnow()
        if self.status != "approved":
            return False
        return not (self.expires_at is not None and at >= self.expires_at)


class GateEvaluation(BaseModel):
    evaluation_id: str
    commit_sha: str
    service: str
    repo: str
    decision: GateDecision
    reason: str
    blocking_findings: tuple[Finding, ...] = ()
    waived_findings: tuple[Finding, ...] = ()
    pending_approval_findings: tuple[Finding, ...] = ()
    fail_closed_triggered: bool = False
    missing_or_failed_scanners: tuple[str, ...] = ()
    risk_score: RiskScoreBreakdown | None = None
    vcs_status_posted: bool = False
    idempotency_key: str = ""
    created_at: datetime = Field(default_factory=utcnow)


class VCSStatusCheck(BaseModel):
    repo: str
    commit_sha: str
    state: Literal["pending", "success", "failure", "error"]
    context: str = "devsecops/release-gate"
    description: str = ""
    target_url: str | None = None


class AuditLogEntry(BaseModel):
    entry_id: str
    actor: str
    actor_roles: tuple[str, ...]
    action: str
    resource: str
    detail: str = ""
    justification: str | None = None
    created_at: datetime = Field(default_factory=utcnow)


class ComplianceReport(BaseModel):
    report_id: str
    period_start: datetime
    period_end: datetime
    total_evaluations: int
    blocked_count: int
    allowed_count: int
    pending_approval_count: int
    fail_closed_count: int
    waivers_requested: int
    waivers_approved: int
    waivers_expired: int
    narrative: str = ""
    generated_at: datetime = Field(default_factory=utcnow)
