# ADR-0003: Waivers expire by default; there is no permanent waiver

## Status
Accepted

## Context

A medium/high finding that clears the approval bar gets a `Waiver` — a
recorded, justified, security-lead-approved exception that lets the release
proceed with the finding still present. The question this ADR answers: once
approved, does a waiver stay valid indefinitely (until someone remembers to
revoke it), or does it have a built-in expiry that reverts the gate to
blocking unless someone actively re-approves?

A permanent waiver is operationally convenient — nobody has to think about
it again — and that convenience is exactly the problem. A waiver granted for
a specific, time-bound reason ("we'll patch this in the next sprint") tends
to silently outlive that reason once the underlying finding stops being
top-of-mind, and there's no natural trigger that brings it back into
anyone's attention. The vulnerability doesn't become less real because
nobody's looking at it.

## Decision

`Waiver.expires_at` is set at approval time
(`persistence/waiver_store.py::decide`, `expiry_days` default 30, from
`WAIVER_DEFAULT_EXPIRY_DAYS` / the resolved policy's
`waiver_default_expiry_days`), and `is_active()` returns `False` once
`utcnow() >= expires_at`, regardless of whether anything else changed.
`sweep_and_reevaluate` (`agents/waiver_compliance_agent.py`), run on a
schedule, transitions expired `approved` waivers to `expired` and
re-evaluates the gate for every affected `(repo, commit_sha)` using the same
`compute_gate_decision` function the original evaluation used — the finding
reverts to blocking exactly as if the waiver had never existed, and a fresh
VCS status check is posted so the PR reflects current, not historical,
state.

Re-evaluation recomputes risk fresh against the *current* policy rather than
trusting the prior evaluation's cached decision — a waiver reverting must
reflect what the gate would decide right now, not what it decided (possibly
under different policy) when the waiver was originally granted.

`WAIVERS_EXPIRING_SOON` (Prometheus gauge, default warning window
`WAIVER_EXPIRY_APPROACHING_DAYS=5`) surfaces waivers approaching expiry
before they lapse, so remediation or re-approval is a planned action, not a
surprise re-block discovered when a release fails.

## Rationale

An expiring waiver forces periodic re-justification: either the underlying
finding got remediated (the common, desired outcome) or someone has to
actively look at it again and decide whether the original justification
still holds. A permanent waiver forces neither — it's a one-time decision
that, absent an unrelated audit, never gets revisited. The expiry is the
mechanism that turns "accepted risk" back into "an open question" on a
predictable cadence, rather than relying on institutional memory or a
separate compliance process to catch waivers that have overstayed their
justification.

## Consequences

- A remediation that slips past the waiver window causes a real, visible
  re-block — this is treated as the system working correctly, not as an
  incident on its own (see
  `docs/runbooks/on-call-runbook.md#alert-waiver-expired-reblock`), though a
  spike in expiry-driven re-blocks across many commits at once is worth
  investigating as a remediation-tracking gap.
- The expiry sweep must run reliably on a schedule (see
  `infrastructure/helm/release-gate/templates/cronjob.yaml`) — a sweep that
  silently stops running has the same effect as a permanent waiver by
  accident, which is exactly the failure mode this ADR exists to prevent.
  `docs/runbooks/on-call-runbook.md` covers detecting a stalled sweep.
- A finding can be re-waived after expiry through the normal request/approve
  flow — expiry is not a one-way door, but each re-approval is a fresh,
  separately justified and separately audit-logged decision, not an
  automatic renewal.
