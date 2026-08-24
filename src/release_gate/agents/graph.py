"""Assembles the supervisor + 4-specialist LangGraph.

entry --(task_type)--> scan_aggregation | waiver_compliance
scan_aggregation --(fail-closed)--> gate_decision
scan_aggregation --(complete)-----> risk_scoring --> gate_decision
gate_decision --(pending_approval)--> waiver_compliance --> END
gate_decision --(allow | block)-----------------------> END
waiver_compliance (expiry sweep) ----------------------> END
"""

from __future__ import annotations

from functools import partial

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, StateGraph

from release_gate.agents.deps import AgentDeps
from release_gate.agents.gate_decision_agent import gate_decision_node
from release_gate.agents.risk_scoring_agent import risk_scoring_node
from release_gate.agents.scan_aggregation_agent import scan_aggregation_node
from release_gate.agents.state import ReleaseGateState
from release_gate.agents.supervisor import (
    DONE,
    GATE_DECISION,
    RISK_SCORING,
    SCAN_AGGREGATION,
    WAIVER_COMPLIANCE,
    entry_route,
    route,
)
from release_gate.agents.waiver_compliance_agent import waiver_compliance_node


def build_release_gate_graph(deps: AgentDeps, checkpointer: BaseCheckpointSaver | None = None):
    graph = StateGraph(ReleaseGateState)

    graph.add_node(SCAN_AGGREGATION, partial(scan_aggregation_node, deps=deps))
    graph.add_node(RISK_SCORING, partial(risk_scoring_node, deps=deps))
    graph.add_node(GATE_DECISION, partial(gate_decision_node, deps=deps))
    graph.add_node(WAIVER_COMPLIANCE, partial(waiver_compliance_node, deps=deps))

    graph.set_conditional_entry_point(
        entry_route, {SCAN_AGGREGATION: SCAN_AGGREGATION, WAIVER_COMPLIANCE: WAIVER_COMPLIANCE}
    )

    graph.add_conditional_edges(
        SCAN_AGGREGATION, route, {RISK_SCORING: RISK_SCORING, GATE_DECISION: GATE_DECISION}
    )
    graph.add_edge(RISK_SCORING, GATE_DECISION)
    graph.add_conditional_edges(
        GATE_DECISION, route, {WAIVER_COMPLIANCE: WAIVER_COMPLIANCE, DONE: END}
    )
    graph.add_conditional_edges(WAIVER_COMPLIANCE, route, {DONE: END})

    return graph.compile(checkpointer=checkpointer)
