"""LangGraph state schema for the two checkpointed workflows: a gate
evaluation (scan aggregation -> risk scoring -> gate decision -> waiver
request-and-notify) and a waiver-expiry sweep (waiver compliance ->
re-evaluate any commit whose waiver just expired).

TypedDict (not pydantic BaseModel) to match LangGraph's node-return-
partial-dict convention: a node returns only the keys it changed, and
LangGraph merges them into state.
"""

from __future__ import annotations

import operator
from typing import Annotated, Literal

from typing_extensions import TypedDict

from release_gate.tools.models import GateEvaluation, RiskScoreBreakdown, ScanAggregationResult

TaskType = Literal["gate_evaluation", "waiver_expiry_sweep"]
NodeName = Literal["scan_aggregation", "risk_scoring", "gate_decision", "waiver_compliance", "done"]


class ReleaseGateState(TypedDict, total=False):
    task_type: TaskType
    next_agent: NodeName

    # gate_evaluation inputs
    repo: str
    commit_sha: str
    service: str
    idempotency_key: str
    triggered_by: str

    # pipeline outputs, accumulated left to right through the graph
    scan_result: ScanAggregationResult | None
    risk_score: RiskScoreBreakdown | None
    gate_evaluation: GateEvaluation | None

    # waiver_expiry_sweep inputs/outputs
    sweep_id: str
    reevaluated_commits: Annotated[list[str], operator.add]

    error: str | None


def new_gate_evaluation_state(
    repo: str, commit_sha: str, service: str, idempotency_key: str, triggered_by: str
) -> ReleaseGateState:
    return ReleaseGateState(
        task_type="gate_evaluation",
        next_agent="scan_aggregation",
        repo=repo,
        commit_sha=commit_sha,
        service=service,
        idempotency_key=idempotency_key,
        triggered_by=triggered_by,
        scan_result=None,
        risk_score=None,
        gate_evaluation=None,
        reevaluated_commits=[],
        error=None,
    )


def new_waiver_expiry_sweep_state(sweep_id: str) -> ReleaseGateState:
    return ReleaseGateState(
        task_type="waiver_expiry_sweep",
        next_agent="waiver_compliance",
        sweep_id=sweep_id,
        scan_result=None,
        risk_score=None,
        gate_evaluation=None,
        reevaluated_commits=[],
        error=None,
    )
