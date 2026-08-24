from __future__ import annotations

import time

from release_gate.security.circuit_breaker import CircuitBreaker, CircuitState
from release_gate.tools.resilient_call import call_with_resilience


def test_breaker_opens_after_threshold_failures():
    breaker = CircuitBreaker(failure_threshold=3, reset_seconds=60)
    for _ in range(3):
        breaker.record_failure()
    assert breaker.state == CircuitState.OPEN
    assert not breaker.allow_request()


def test_breaker_half_opens_after_reset_window():
    breaker = CircuitBreaker(failure_threshold=1, reset_seconds=60)
    breaker.record_failure()
    assert breaker.state == CircuitState.OPEN
    breaker.reset_seconds = 0
    time.sleep(0.01)
    assert breaker.state == CircuitState.HALF_OPEN
    assert breaker.allow_request()


def test_breaker_closes_on_success():
    breaker = CircuitBreaker(failure_threshold=2, reset_seconds=60)
    breaker.record_failure()
    breaker.record_success()
    assert breaker.state == CircuitState.CLOSED


def test_call_with_resilience_returns_none_when_breaker_open():
    breaker = CircuitBreaker(failure_threshold=1, reset_seconds=999)
    breaker.record_failure()
    result = call_with_resilience(lambda: 42, breaker)
    assert result is None


def test_call_with_resilience_retries_then_succeeds():
    attempts = {"count": 0}

    def flaky() -> int:
        attempts["count"] += 1
        if attempts["count"] < 2:
            raise ConnectionError("transient")
        return 7

    breaker = CircuitBreaker(failure_threshold=5, reset_seconds=60)
    result = call_with_resilience(flaky, breaker, max_attempts=3)
    assert result == 7
    assert breaker.state == CircuitState.CLOSED


def test_call_with_resilience_records_failure_and_returns_none_after_exhausting_retries():
    breaker = CircuitBreaker(failure_threshold=5, reset_seconds=60)

    def always_fails() -> int:
        raise TimeoutError("down")

    result = call_with_resilience(always_fails, breaker, max_attempts=2)
    assert result is None
    assert breaker.state == CircuitState.CLOSED  # 1 failure, below threshold of 5
