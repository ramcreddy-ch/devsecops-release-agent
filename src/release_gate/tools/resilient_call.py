"""Shared retry/timeout/circuit-breaker wrapper for scanner and VCS client
calls.

`call_with_resilience` retries transient failures with exponential
backoff, but a breaker that is OPEN short-circuits immediately (no retry
storm against a dependency that is already down) and any exhausted-retry
or open-breaker outcome is surfaced as `None` -- callers (scan aggregation,
VCS status posting) must treat `None` as "did not report", which is what
drives fail-closed behavior. This module never decides fail-open vs
fail-closed itself; it only reports whether the call succeeded.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import TypeVar

from tenacity import (
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

from release_gate.security.circuit_breaker import CircuitBreaker

logger = logging.getLogger(__name__)
T = TypeVar("T")


class ScannerUnavailableError(Exception):
    pass


def call_with_resilience(
    fn: Callable[[], T],
    breaker: CircuitBreaker,
    *,
    max_attempts: int = 3,
    retryable_exceptions: tuple[type[Exception], ...] = (Exception,),
) -> T | None:
    if not breaker.allow_request():
        logger.warning("circuit breaker open, short-circuiting call to %s", fn)
        return None

    @retry(
        stop=stop_after_attempt(max_attempts),
        wait=wait_exponential(multiplier=0.05, max=1.0),
        retry=retry_if_exception_type(retryable_exceptions),
        reraise=True,
    )
    def _attempt() -> T:
        return fn()

    try:
        result = _attempt()
    except Exception:
        breaker.record_failure()
        logger.exception("call failed after retries, treating as unavailable")
        return None

    breaker.record_success()
    return result
