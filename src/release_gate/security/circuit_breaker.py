"""Circuit breaker for scanner/VCS dependency calls.

States: closed (normal) -> open (short-circuit, fail fast) -> half_open
(single trial call) -> closed | open.

Distinct from the sibling ai-security-evals-guardrails repo's breaker
semantics: there, a low-risk category is allowed to FAIL OPEN while the
breaker is open. Here, an open breaker on ANY required scanner or the VCS
status-check client always resolves to a scanner-unavailable /
fail-closed outcome -- see agents/scan_aggregation_agent.py and
docs/adr/0002-fail-closed-on-missing-scanner-data.md, which documents this
contrast explicitly. A release pipeline has no safe "allow anyway" default;
a chat guardrail sometimes does.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum


class CircuitState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


@dataclass
class CircuitBreaker:
    failure_threshold: int
    reset_seconds: int
    _state: CircuitState = field(default=CircuitState.CLOSED, init=False)
    _consecutive_failures: int = field(default=0, init=False)
    _opened_at: float | None = field(default=None, init=False)

    @property
    def state(self) -> CircuitState:
        if (
            self._state == CircuitState.OPEN
            and self._opened_at is not None
            and time.monotonic() - self._opened_at >= self.reset_seconds
        ):
            self._state = CircuitState.HALF_OPEN
        return self._state

    def allow_request(self) -> bool:
        return self.state in (CircuitState.CLOSED, CircuitState.HALF_OPEN)

    def record_success(self) -> None:
        self._consecutive_failures = 0
        self._state = CircuitState.CLOSED
        self._opened_at = None

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self.state == CircuitState.HALF_OPEN:
            self._state = CircuitState.OPEN
            self._opened_at = time.monotonic()
            return
        if self._consecutive_failures >= self.failure_threshold:
            self._state = CircuitState.OPEN
            self._opened_at = time.monotonic()
