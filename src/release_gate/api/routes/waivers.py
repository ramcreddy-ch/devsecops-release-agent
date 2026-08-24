"""Waiver request, approval, rejection, revocation, and expiry-sweep
trigger. Approval/rejection is restricted to `security-lead`/`admin` (see
security/rbac.py `WAIVER_APPROVAL_ROLES`) and requires a non-empty
decision justification -- a forged or empty justification is rejected at
the store layer (persistence/waiver_store.py), which is what
tests/test_waiver_lifecycle.py exercises directly.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from release_gate.api.app_state import get_app_state
from release_gate.observability.metrics import WAIVER_ACTIONS_TOTAL
from release_gate.persistence.waiver_store import WaiverRequestError
from release_gate.security.rbac import WAIVER_APPROVAL_ROLES, Principal, require_any_role
from release_gate.tools.models import Waiver

router = APIRouter(prefix="/v1/waivers", tags=["waivers"])


class RequestWaiverBody(BaseModel):
    repo: str
    commit_sha: str
    finding_id: str
    justification: str = Field(min_length=1)


class DecideWaiverBody(BaseModel):
    justification: str = Field(min_length=1)


class RevokeWaiverBody(BaseModel):
    reason: str = Field(min_length=1)


@router.post("", response_model=Waiver, status_code=status.HTTP_201_CREATED)
def request_waiver(
    body: RequestWaiverBody,
    principal: Principal = Depends(require_any_role({"developer", "security-lead", "admin"})),
) -> Waiver:
    deps = get_app_state().deps
    evaluation = deps.gate_evaluation_store.get_by_commit(body.repo, body.commit_sha)
    if evaluation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="no gate evaluation for commit"
        )

    finding = next(
        (f for f in evaluation.pending_approval_findings if f.finding_id == body.finding_id), None
    )
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="finding is not in this evaluation's pending_approval_findings "
            "(critical findings can never have a waiver requested for them)",
        )

    try:
        waiver = deps.waiver_store.request_waiver(
            finding=finding,
            requested_by=principal.subject,
            justification=body.justification,
            expiry_days=deps.settings.waiver_default_expiry_days,
        )
    except WaiverRequestError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    WAIVER_ACTIONS_TOTAL.labels(action="requested").inc()
    deps.audit_log.record(
        actor=principal.subject,
        actor_roles=principal.roles,
        action="request_waiver",
        resource=waiver.waiver_id,
        detail=f"finding={finding.finding_id}",
        justification=body.justification,
    )
    return waiver


@router.get("/{waiver_id}", response_model=Waiver)
def get_waiver(waiver_id: str) -> Waiver:
    deps = get_app_state().deps
    waiver = deps.waiver_store.get(waiver_id)
    if waiver is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="waiver not found")
    return waiver


@router.get("", response_model=list[Waiver])
def list_waivers() -> list[Waiver]:
    deps = get_app_state().deps
    return deps.waiver_store.all_waivers()


@router.post("/{waiver_id}/approve", response_model=Waiver)
def approve_waiver(
    waiver_id: str,
    body: DecideWaiverBody,
    principal: Principal = Depends(require_any_role(WAIVER_APPROVAL_ROLES)),
) -> Waiver:
    return _decide(waiver_id, approve=True, body=body, principal=principal)


@router.post("/{waiver_id}/reject", response_model=Waiver)
def reject_waiver(
    waiver_id: str,
    body: DecideWaiverBody,
    principal: Principal = Depends(require_any_role(WAIVER_APPROVAL_ROLES)),
) -> Waiver:
    return _decide(waiver_id, approve=False, body=body, principal=principal)


def _decide(
    waiver_id: str, *, approve: bool, body: DecideWaiverBody, principal: Principal
) -> Waiver:
    deps = get_app_state().deps
    try:
        waiver = deps.waiver_store.decide(
            waiver_id=waiver_id,
            approve=approve,
            decided_by=principal.subject,
            decision_justification=body.justification,
            expiry_days=deps.settings.waiver_default_expiry_days,
        )
    except WaiverRequestError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    WAIVER_ACTIONS_TOTAL.labels(action="approved" if approve else "rejected").inc()
    deps.audit_log.record(
        actor=principal.subject,
        actor_roles=principal.roles,
        action="approve_waiver" if approve else "reject_waiver",
        resource=waiver_id,
        justification=body.justification,
    )
    deps.slack_client.notify_decision(
        channel=deps.settings.slack_approval_channel,
        waiver_id=waiver_id,
        decision=waiver.status,
        actor=principal.subject,
    )
    return waiver


@router.post("/{waiver_id}/revoke", response_model=Waiver)
def revoke_waiver(
    waiver_id: str,
    body: RevokeWaiverBody,
    principal: Principal = Depends(require_any_role(WAIVER_APPROVAL_ROLES)),
) -> Waiver:
    deps = get_app_state().deps
    try:
        waiver = deps.waiver_store.revoke(waiver_id, body.reason)
    except WaiverRequestError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    WAIVER_ACTIONS_TOTAL.labels(action="revoked").inc()
    deps.audit_log.record(
        actor=principal.subject,
        actor_roles=principal.roles,
        action="revoke_waiver",
        resource=waiver_id,
        justification=body.reason,
    )
    return waiver


@router.post("/sweep-expired", response_model=list[str])
def sweep_expired(principal: Principal = Depends(require_any_role({"admin"}))) -> list[str]:
    """Triggers the Waiver/Compliance Agent's expiry sweep through the
    checkpointed graph. Production runs this on a schedule (see
    infrastructure/helm CronJob); exposed here for manual/on-demand
    invocation and for tests."""
    import uuid

    from release_gate.agents.state import new_waiver_expiry_sweep_state
    from release_gate.persistence.checkpointer import sweep_thread_config

    state = get_app_state()
    sweep_id = str(uuid.uuid4())
    result = state.graph.invoke(
        new_waiver_expiry_sweep_state(sweep_id), config=sweep_thread_config(sweep_id)
    )
    state.deps.audit_log.record(
        actor=principal.subject,
        actor_roles=principal.roles,
        action="trigger_waiver_sweep",
        resource=sweep_id,
    )
    return result.get("reevaluated_commits", [])
