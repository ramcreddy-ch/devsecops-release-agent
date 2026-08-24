"""Gate-evaluation result store, keyed by (repo, commit_sha) for
idempotency: a CI job retried after a network blip must not re-run the
full scan-aggregation/risk-scoring pipeline, post a second VCS status
check, or open a duplicate waiver request for the same commit -- see
docs/adr/0004-idempotent-gate-evaluation-keyed-on-commit-sha.md.
"""

from __future__ import annotations

from datetime import datetime
from typing import Protocol

from release_gate.tools.models import GateEvaluation


class GateEvaluationStore(Protocol):
    def get_by_commit(self, repo: str, commit_sha: str) -> GateEvaluation | None: ...

    def save(self, evaluation: GateEvaluation) -> None: ...

    def all_in_range(self, start: datetime, end: datetime) -> list[GateEvaluation]: ...


class InMemoryGateEvaluationStore:
    def __init__(self) -> None:
        self._by_commit: dict[tuple[str, str], GateEvaluation] = {}
        self._all: list[GateEvaluation] = []

    def get_by_commit(self, repo: str, commit_sha: str) -> GateEvaluation | None:
        return self._by_commit.get((repo, commit_sha))

    def save(self, evaluation: GateEvaluation) -> None:
        self._by_commit[(evaluation.repo, evaluation.commit_sha)] = evaluation
        self._all.append(evaluation)

    def all_in_range(self, start: datetime, end: datetime) -> list[GateEvaluation]:
        return [e for e in self._all if start <= e.created_at <= end]
