"""Waiver lifecycle store: request -> approve/reject -> expiry ->
auto-revert-to-block.

`request_waiver` is the single chokepoint through which a Waiver object
can be created, and it structurally refuses a critical-severity finding --
this is belt-and-suspenders with agents/gate_decision_agent.py's hard-block
rule, which never even looks up a waiver for a critical finding. Either
guard alone would be sufficient; both exist because a single point of
failure in security-critical logic is a design smell (see docs/adr/0001
and tests/test_hard_block_regression.py, which constructs a Waiver
bypassing this store entirely to prove the gate-decision guard, not this
one, is what makes the property hold).
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Protocol

from release_gate.tools.models import Finding, Waiver, WaiverStatus, utcnow


class WaiverRequestError(ValueError):
    pass


class WaiverStore(Protocol):
    def request_waiver(
        self,
        *,
        finding: Finding,
        requested_by: str,
        justification: str,
        expiry_days: int,
    ) -> Waiver: ...

    def decide(
        self,
        *,
        waiver_id: str,
        approve: bool,
        decided_by: str,
        decision_justification: str,
        expiry_days: int = 30,
    ) -> Waiver: ...

    def get(self, waiver_id: str) -> Waiver | None: ...

    def active_waiver_for_finding(
        self, finding_id: str, at: datetime | None = None
    ) -> Waiver | None: ...

    def sweep_expired(self, at: datetime | None = None) -> list[Waiver]: ...

    def expiring_within(self, days: int, at: datetime | None = None) -> list[Waiver]: ...

    def all_waivers(self) -> list[Waiver]: ...

    def revoke(self, waiver_id: str, reason: str) -> Waiver: ...


class InMemoryWaiverStore:
    def __init__(self) -> None:
        self._waivers: dict[str, Waiver] = {}

    def request_waiver(
        self,
        *,
        finding: Finding,
        requested_by: str,
        justification: str,
        expiry_days: int,
    ) -> Waiver:
        if finding.severity == "critical":
            raise WaiverRequestError(
                f"cannot request a waiver for critical finding {finding.finding_id}: "
                "critical findings have no override path (see docs/adr/0001)"
            )
        if not justification or not justification.strip():
            raise WaiverRequestError("waiver justification must be a non-empty string")

        waiver = Waiver(
            waiver_id=str(uuid.uuid4()),
            finding_id=finding.finding_id,
            cve_id_or_rule=finding.cve_id or finding.rule_id,
            severity=finding.severity,
            service=finding.service,
            repo=finding.repo,
            commit_sha=finding.commit_sha,
            requested_by=requested_by,
            justification=justification,
            status="pending",
        )
        self._waivers[waiver.waiver_id] = waiver
        return waiver

    def decide(
        self,
        *,
        waiver_id: str,
        approve: bool,
        decided_by: str,
        decision_justification: str,
        expiry_days: int = 30,
    ) -> Waiver:
        waiver = self._require(waiver_id)
        if waiver.status != "pending":
            raise WaiverRequestError(f"waiver {waiver_id} is not pending (status={waiver.status})")
        if not decision_justification or not decision_justification.strip():
            raise WaiverRequestError("waiver decision requires a non-empty justification")

        new_status: WaiverStatus = "approved" if approve else "rejected"
        updated = waiver.model_copy(
            update={
                "status": new_status,
                "approved_by": decided_by,
                "approved_justification": decision_justification,
                "approved_at": utcnow(),
                "expires_at": (utcnow() + timedelta(days=expiry_days)) if approve else None,
            }
        )
        self._waivers[waiver_id] = updated
        return updated

    def get(self, waiver_id: str) -> Waiver | None:
        return self._waivers.get(waiver_id)

    def active_waiver_for_finding(
        self, finding_id: str, at: datetime | None = None
    ) -> Waiver | None:
        at = at or utcnow()
        for waiver in self._waivers.values():
            if waiver.finding_id == finding_id and waiver.is_active(at):
                return waiver
        return None

    def sweep_expired(self, at: datetime | None = None) -> list[Waiver]:
        at = at or utcnow()
        newly_expired: list[Waiver] = []
        for waiver_id, waiver in list(self._waivers.items()):
            if (
                waiver.status == "approved"
                and waiver.expires_at is not None
                and at >= waiver.expires_at
            ):
                updated = waiver.model_copy(update={"status": "expired"})
                self._waivers[waiver_id] = updated
                newly_expired.append(updated)
        return newly_expired

    def expiring_within(self, days: int, at: datetime | None = None) -> list[Waiver]:
        at = at or utcnow()
        horizon = at + timedelta(days=days)
        return [
            w
            for w in self._waivers.values()
            if w.status == "approved" and w.expires_at is not None and at <= w.expires_at <= horizon
        ]

    def all_waivers(self) -> list[Waiver]:
        return list(self._waivers.values())

    def revoke(self, waiver_id: str, reason: str) -> Waiver:
        waiver = self._require(waiver_id)
        updated = waiver.model_copy(update={"status": "revoked", "revoked_reason": reason})
        self._waivers[waiver_id] = updated
        return updated

    def _require(self, waiver_id: str) -> Waiver:
        waiver = self._waivers.get(waiver_id)
        if waiver is None:
            raise WaiverRequestError(f"unknown waiver_id {waiver_id}")
        return waiver
