from __future__ import annotations

from datetime import timedelta

import pytest

from release_gate.persistence.waiver_store import InMemoryWaiverStore, WaiverRequestError
from release_gate.tools.models import utcnow
from release_gate.tools.sca_client import make_finding


@pytest.fixture
def store() -> InMemoryWaiverStore:
    return InMemoryWaiverStore()


def _medium_finding(commit_sha="c1", service="checkout-web"):
    return make_finding(
        commit_sha=commit_sha,
        service=service,
        repo="org/checkout",
        severity="medium",
        cve_id="CVE-2024-1000",
        package_name="lib",
        package_version="1.0",
        fixed_version="1.1",
    )


def test_request_waiver_succeeds_for_medium(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="staging-only exposure", expiry_days=30
    )
    assert waiver.status == "pending"
    assert waiver.severity == "medium"


def test_request_waiver_rejects_empty_justification(store: InMemoryWaiverStore):
    finding = _medium_finding()
    with pytest.raises(WaiverRequestError, match="justification"):
        store.request_waiver(
            finding=finding, requested_by="dev1", justification="   ", expiry_days=30
        )


def test_decide_rejects_empty_justification(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="reason", expiry_days=30
    )
    with pytest.raises(WaiverRequestError, match="justification"):
        store.decide(
            waiver_id=waiver.waiver_id, approve=True, decided_by="lead1", decision_justification=""
        )


def test_approve_sets_expiry_and_active(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="reason", expiry_days=30
    )
    approved = store.decide(
        waiver_id=waiver.waiver_id,
        approve=True,
        decided_by="lead1",
        decision_justification="acceptable risk, patch scheduled",
        expiry_days=30,
    )
    assert approved.status == "approved"
    assert approved.expires_at is not None
    assert approved.is_active()


def test_reject_leaves_waiver_inactive(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="reason", expiry_days=30
    )
    rejected = store.decide(
        waiver_id=waiver.waiver_id,
        approve=False,
        decided_by="lead1",
        decision_justification="not acceptable risk",
    )
    assert rejected.status == "rejected"
    assert not rejected.is_active()


def test_expired_waiver_reverts_to_block_on_sweep(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="reason", expiry_days=1
    )
    store.decide(
        waiver_id=waiver.waiver_id,
        approve=True,
        decided_by="lead1",
        decision_justification="ok for now",
        expiry_days=1,
    )
    assert store.active_waiver_for_finding(finding.finding_id) is not None

    future = utcnow() + timedelta(days=2)
    expired = store.sweep_expired(at=future)
    assert len(expired) == 1
    assert expired[0].status == "expired"
    assert store.active_waiver_for_finding(finding.finding_id, at=future) is None


def test_sweep_is_idempotent_second_call_finds_nothing_new(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="reason", expiry_days=1
    )
    store.decide(
        waiver_id=waiver.waiver_id,
        approve=True,
        decided_by="lead1",
        decision_justification="ok",
        expiry_days=1,
    )
    future = utcnow() + timedelta(days=2)
    first_sweep = store.sweep_expired(at=future)
    second_sweep = store.sweep_expired(at=future)
    assert len(first_sweep) == 1
    assert len(second_sweep) == 0


def test_expiring_within_window(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="reason", expiry_days=3
    )
    store.decide(
        waiver_id=waiver.waiver_id,
        approve=True,
        decided_by="lead1",
        decision_justification="ok",
        expiry_days=3,
    )
    soon = store.expiring_within(5)
    far = store.expiring_within(1)
    assert len(soon) == 1
    assert len(far) == 0


def test_revoke_deactivates_waiver(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="reason", expiry_days=30
    )
    store.decide(
        waiver_id=waiver.waiver_id,
        approve=True,
        decided_by="lead1",
        decision_justification="ok",
        expiry_days=30,
    )
    revoked = store.revoke(waiver.waiver_id, "root cause resolved, no longer needed")
    assert revoked.status == "revoked"
    assert not revoked.is_active()


def test_double_decide_raises(store: InMemoryWaiverStore):
    finding = _medium_finding()
    waiver = store.request_waiver(
        finding=finding, requested_by="dev1", justification="reason", expiry_days=30
    )
    store.decide(
        waiver_id=waiver.waiver_id, approve=True, decided_by="lead1", decision_justification="ok"
    )
    with pytest.raises(WaiverRequestError, match="not pending"):
        store.decide(
            waiver_id=waiver.waiver_id,
            approve=True,
            decided_by="lead2",
            decision_justification="ok again",
        )
