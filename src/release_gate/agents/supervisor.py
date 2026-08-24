"""Supervisor routing.

    entry --(task_type)--> scan_aggregation | waiver_compliance
    scan_aggregation --(missing/failed/stale required scanner)--> gate_decision
    scan_aggregation --(all required scanners reported)--------> risk_scoring
    risk_scoring --------------------------------------------> gate_decision
    gate_decision --(decision == pending_approval)-------------> waiver_compliance --> END
    gate_decision --(decision in allow, block)------------------------------------> END
    waiver_compliance (sweep task) ------------------------------------------------> END

Each specialist node writes `state.next_agent`; `route` below is the only
place that reads it to pick the outgoing edge, so adding a fifth workflow
later means adding one node plus one branch here, not touching the other
specialists. See agents/graph.py for the compiled StateGraph.
"""

from __future__ import annotations

from release_gate.agents.state import ReleaseGateState

SCAN_AGGREGATION = "scan_aggregation"
RISK_SCORING = "risk_scoring"
GATE_DECISION = "gate_decision"
WAIVER_COMPLIANCE = "waiver_compliance"
DONE = "done"


def entry_route(state: ReleaseGateState) -> str:
    return SCAN_AGGREGATION if state["task_type"] == "gate_evaluation" else WAIVER_COMPLIANCE


def route(state: ReleaseGateState) -> str:
    return state["next_agent"]
