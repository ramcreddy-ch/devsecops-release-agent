"""Durable LangGraph checkpointer backed by Postgres.

Waivers can stay open for weeks (30-day default expiry) and gate
evaluations for high-traffic services happen many times a day; both the
gate-evaluation workflow and the waiver-expiry-sweep workflow are
checkpointed under `thread_id = f"{repo}:{commit_sha}"` /
`thread_id = f"waiver-sweep:{sweep_id}"` respectively so an in-flight
approval or a sweep interrupted by a deploy resumes correctly rather than
silently restarting from scratch (which could re-post a VCS status check
or re-notify Slack -- see the idempotency design in
docs/adr/0004).
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from langgraph.checkpoint.base import BaseCheckpointSaver

from release_gate.config import Settings, get_settings


@contextmanager
def postgres_checkpointer(settings: Settings | None = None) -> Iterator[BaseCheckpointSaver]:
    from langgraph.checkpoint.postgres import PostgresSaver

    settings = settings or get_settings()
    with PostgresSaver.from_conn_string(settings.postgres_dsn) as saver:
        saver.setup()
        yield saver


def in_memory_checkpointer() -> BaseCheckpointSaver:
    """Used by tests and local/offline runs -- same BaseCheckpointSaver
    interface, no Postgres required."""
    from langgraph.checkpoint.memory import MemorySaver

    return MemorySaver()


def gate_thread_config(repo: str, commit_sha: str) -> dict:
    return {"configurable": {"thread_id": f"{repo}:{commit_sha}"}}


def sweep_thread_config(sweep_id: str) -> dict:
    return {"configurable": {"thread_id": f"waiver-sweep:{sweep_id}"}}
