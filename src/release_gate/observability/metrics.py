"""Prometheus metrics exposed at /metrics.

- gate pass/fail/block rate
- active waiver count
- waiver-expiry-approaching count
- scan-aggregation latency
- fail-closed-trigger count
"""

from __future__ import annotations

from prometheus_client import Counter, Gauge, Histogram

GATE_EVALUATIONS_TOTAL = Counter(
    "release_gate_evaluations_total",
    "Gate evaluations by decision",
    ["decision"],
)

FAIL_CLOSED_TRIGGERS_TOTAL = Counter(
    "release_gate_fail_closed_triggers_total",
    "Evaluations that hit the fail-closed missing-scanner path",
    ["service"],
)

HARD_BLOCK_TRIGGERS_TOTAL = Counter(
    "release_gate_hard_block_triggers_total",
    "Evaluations blocked by an unwaiveable critical finding",
    ["service"],
)

ACTIVE_WAIVERS = Gauge(
    "release_gate_active_waivers",
    "Currently active (approved, not expired) waivers",
)

WAIVERS_EXPIRING_SOON = Gauge(
    "release_gate_waivers_expiring_soon",
    "Approved waivers expiring within the configured warning window",
)

SCAN_AGGREGATION_LATENCY_SECONDS = Histogram(
    "release_gate_scan_aggregation_latency_seconds",
    "Latency of the scan-aggregation pipeline stage",
    ["service"],
)

WAIVER_ACTIONS_TOTAL = Counter(
    "release_gate_waiver_actions_total",
    "Waiver lifecycle actions",
    ["action"],  # requested | approved | rejected | expired | revoked
)
