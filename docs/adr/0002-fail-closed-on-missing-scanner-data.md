# ADR-0002: Fail closed when a required scanner doesn't report

## Status
Accepted

## Context

`aggregate_scans` (`agents/scan_aggregation_agent.py`) calls four required
scanner clients — SAST, SCA, secret scan, container scan — for every gate
evaluation. Any of these calls can fail to produce a usable result: a
connection error, a timeout, an open circuit breaker, or a report whose
`reported_at` is older than `SCANNER_MAX_STALENESS_SECONDS` (the scanner
technically responded, but with data too old to trust for this commit). The
system has to decide what a missing result means for the gate decision.

There are exactly two options. Fail open: treat a missing result as "no
findings from that scanner," fold whatever findings did come back from the
other scanners into the decision, and let the release proceed if nothing
else blocks it. Fail closed: treat a missing result as "we don't know," and
block until it's resolved.

This is a different question from the sibling `ai-security-evals-guardrails`
repo's per-category fail-open/fail-closed split (that repo's ADR-0001),
which is about what a guardrail should do when its LLM classifier is
degraded but a second, independent detector (rule-based scanning) is still
producing a real signal. Here, a missing scanner produces *no* signal about
the commit at all — there's no second detector for "is there a critical SCA
vulnerability in this dependency" that could stand in for a scanner that
didn't run.

## Decision

`ScanAggregationResult.all_required_reported` is `False` whenever any
required scanner is in `missing_or_failed_scanners`, and
`gate_decision_agent.py` checks `fail_closed_triggered` as the *first*
condition in `compute_gate_decision` — before even the critical-finding
check. A commit with zero actual findings but one non-reporting scanner
blocks with `fail_closed_missing_scanner`, the same as a commit with a
confirmed critical finding.

"No findings" and "we don't know" are represented as genuinely different
states throughout the pipeline, never collapsed into one. `ScannerReport`
has a `status` field (`completed | failed | timeout | stale | unavailable`);
only a `completed` report's `findings` tuple is a real "clean" signal.
`Finding`-shaped output is never synthesized for a missing scanner, and
`missing_or_failed_scanners` is carried all the way into the final
`GateEvaluation` so a block for this reason is visibly distinguishable from
a block for an actual finding.

## Rationale

A release gate has no equivalent of a guardrail's "bounded blast radius, low
risk category" reasoning that justifies failing open. Every one of the four
scanner categories here can, on its own, be the only signal standing between
a shippable commit and a critical vulnerability reaching production — there
is no low-stakes scanner category to fail open on. And unlike a guardrail
check, which a client can simply retry on a fresh request, a release
decision that's wrong is materially harder to undo: the commit is already
merged, the image is already built, sometimes it's already deployed.
Blocking on missing data costs availability during a scanner outage; failing
open on missing data costs a false sense of security that the gate did its
job when it didn't do half of it.

## Consequences

- A scanner integration going down blocks every release for every service
  that requires it, not just the ones with actual findings — a wider
  availability blast radius than a per-service or per-severity degradation
  would have, accepted deliberately.
- `FAIL_CLOSED_TRIGGERS_TOTAL` (Prometheus counter, labeled by service) and
  the `ReleaseGateFailClosedSustained` alert exist specifically so a
  fail-closed streak is visible to on-call within minutes, not discovered by
  a developer complaining their PR won't merge — see
  `docs/incidents/2026-05-container-scanner-silent-outage.md` for a
  real-shaped case where alerting on this specific signal was missing and a
  three-day outage went unnoticed instead of being caught in minutes.
- `SCANNER_MAX_STALENESS_SECONDS` (default 3600) means a scanner that is
  technically up but stuck processing an old report also triggers fail
  closed — staleness is treated the same as unavailability, not as a lesser
  degree of trust.
- Changing which scanners are required (`REQUIRED_SCANNERS`) is a deploy-time
  configuration change, not something a policy document or an API caller can
  adjust per-evaluation.
