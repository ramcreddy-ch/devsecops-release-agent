# Incident: A CI retry storm produced duplicate waiver requests for the same finding

**Date**: 2026-03-14
**Severity**: SEV3 (no incorrect release decision; five duplicate waiver-approval tasks reached a security-lead's queue)
**Duration**: ~20 minutes of duplicate requests; fully resolved same day
**Status**: Resolved. Root cause fixed with commit_sha-keyed idempotency (ADR-0004); regression coverage added.

## Summary

A CI provider outage caused one team's pipeline to interpret several
`POST /v1/gate/evaluate` calls as timed out (the request had actually
succeeded server-side; the response just didn't make it back before the
CI-side HTTP client's timeout) and retried each one 3-4 times over roughly
twenty minutes, each retry generating a fresh `Idempotency-Key` header value
(the pipeline's retry wrapper treated idempotency keys as per-attempt, not
per-logical-request — a bug in the CI-side tooling, not this service). At
the time, `api/routes/gate.py::evaluate` checked the *idempotency key*, not
`(repo, commit_sha)`, against the evaluation store before invoking the
graph. Every retry, carrying a new key, was treated as a genuinely new
evaluation request.

## Impact

One commit on `payments-api` with a medium-severity finding was evaluated
five times in twenty minutes. Each `pending_approval` outcome triggered
`request_waivers_for_pending`, which created a new `Waiver` and sent a new
Slack notification to `#release-security-approvals` — five separate,
functionally-duplicate waiver requests for the same underlying finding,
five separate approval decisions required of the on-call security-lead
before any one of them would actually be honored (since
`active_waiver_for_finding` only needs one active waiver, approving any one
would have sufficed, but nothing indicated to the approver that the other
four were redundant). No incorrect gate decision was made — every individual
evaluation was internally correct — but the duplicate approval burden was a
real toil cost and a real risk of an approver hastily rejecting four
requests without reading them carefully, potentially including the one that
mattered.

## Root cause

Idempotency was keyed on the caller-supplied header value, which put
correctness in the hands of the calling CI tooling's retry semantics — a
reasonable-sounding design that broke the moment a caller's retry logic
didn't treat the key the way this service assumed it would. The header was
functioning as "this attempt is a duplicate of that other attempt," which
depends entirely on the caller generating it consistently; there was no
domain-level fallback that didn't depend on caller behavior.

## Detection

The on-call security-lead noticed five nearly-identical Slack messages
within a short window and flagged it as unusual, rather than any automated
signal — `WAIVER_ACTIONS_TOTAL{action="requested"}` was incrementing
correctly but nothing alerted on an unusual rate for a single
`(service, finding)` pair.

## Resolution

- Idempotency was redesigned to key on `(repo, commit_sha)` — a domain
  identity the CI caller cannot get wrong regardless of its own retry
  implementation — rather than the caller-supplied header. See
  [`docs/adr/0004`](../adr/0004-idempotent-gate-evaluation-keyed-on-commit-sha.md).
  The header is still accepted and recorded for correlation, but is no
  longer the source of truth for "has this already run."
- `tests/test_idempotency.py::test_repeated_pending_approval_does_not_duplicate_waiver_requests`
  added, asserting exactly one `Waiver` exists after simulating a retried
  call for the same commit with a different idempotency-key header value
  each time.

## Follow-ups

- [x] `(repo, commit_sha)`-keyed idempotency shipped (ADR-0004).
- [x] Regression test for duplicate waiver requests under a simulated retry.
- [ ] (Tracked separately, not implemented in this reference repo) A rate /
      anomaly alert on `WAIVER_ACTIONS_TOTAL{action="requested"}` for a
      single `(service, finding_id)` pair within a short window would have
      caught this independently of the on-call lead noticing manually, and
      would catch a genuinely different future failure mode (e.g., a bug
      that bypasses the idempotency check entirely) that the fix above does
      not structurally rule out.
