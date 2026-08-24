"""Process-global application state (deps + compiled graph), set once by
the FastAPI lifespan and read by every route handler. A module-level
singleton rather than FastAPI dependency injection for the graph itself,
because the compiled graph is expensive to build (registers all nodes)
and must share one checkpointer instance across requests.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from release_gate.agents.deps import AgentDeps

_state: AppState | None = None


@dataclass
class AppState:
    deps: AgentDeps
    graph: Any


def set_app_state(state: AppState | None) -> None:
    global _state
    _state = state


def get_app_state() -> AppState:
    if _state is None:
        raise RuntimeError("application state not initialized; is the FastAPI lifespan running?")
    return _state
