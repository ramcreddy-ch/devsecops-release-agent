# Incident (near-miss): a staging-only waiver was almost applied to a production evaluation

**Date**: 2026-06-19
**Severity**: Near-miss, classified SEV2-equivalent for the process gap it exposed (no production release was actually affected)
**Duration**: N/A — caught before any production evaluation used the waiver
**Status**: Resolved. Root cause fixed; the release-blocking regression suite gained a dedicated test for this exact scenario.

## Summary

A security-lead approved a waiver for a medium-severity finding on what the
requester described, in the justification text, as "the staging deployment
of checkout-web only — prod already has the patched dependency." The waiver
was correctly created and approved against `service="checkout-web"` — the
waiver store has no separate `environment` field, because
`Waiver.service`/`.repo`/`.commit_sha` identify what's waived, not which
environment it runs in, and `checkout-web` is the same service name used
for both the staging and production deployments in this org's service
catalog (a pre-existing naming convention where environment is a deploy-time
label, not part of the service identity).

`active_waiver_for_finding` looks up by `finding_id` alone, which is derived
from the scanner's report and is identical whether the underlying commit is
being evaluated for a staging or a production deployment of the same
service, because it's the same commit. The waiver, approved with a
staging-only *intent* recorded only in free-text justification, was
therefore structurally usable against the next gate evaluation of the same
commit_sha for *production* checkout-web — which happened nine minutes
later when the production deploy pipeline evaluated the same commit.

## Impact

None realized. The production evaluation's `compute_gate_decision` call
did find the active waiver and would have returned `waived_findings_covered`
(allow) for a finding whose staging-only justification did not, on its own
terms, apply to production. This was caught before merge by
`tests/test_golden_gate_scenarios.py`'s scenario coverage review during an
unrelated PR that happened to touch the waiver-matching logic — a reviewer
asked "what stops a staging waiver from covering prod" and nobody had a good
answer, which triggered a deliberate reproduction of the scenario in a
non-production evaluation before it could recur for real.

## Root cause

The waiver model has no concept of environment/deployment-target scoping.
`finding_id` -> waiver matching is correct and intentional for its actual
purpose (the same vulnerability in the same commit should have one waiver
state, not per-environment duplicates that could drift out of sync), but it
means "this waiver only applies to staging" is not a thing the system can
enforce — it can only be a claim in free text that a human has to remember
and manually re-check, which does not scale and does not survive the
requester and approver being different people reading different context.

## Resolution

- The existing `waiver_approved_and_release_proceeds` golden scenario
  (`evaluation/golden_gate_scenarios.yaml`) — a waiver approved once, then
  the same commit re-evaluated and found `allow` via
  `waived_findings_covered` — was re-reviewed and confirmed to already
  exercise the exact mechanism at fault: `active_waiver_for_finding` matches
  on `finding_id` alone, with no environment dimension anywhere in the
  lookup. The scenario was previously read as "waivers work," not as "a
  waiver has no environment boundary" — the review re-labeled its intent in
  the scenario's inline comment so the property it actually proves is
  explicit for future readers, rather than adding a redundant near-duplicate
  scenario.
- Documented explicitly in `docs/adr/0003` and this incident record that a
  waiver's scope is `(repo, commit_sha, finding_id)`, full stop — any
  environment-specific exception must be expressed by not deploying that
  commit to the other environment, not by relying on the waiver to be
  environment-aware.

## Follow-ups

- [x] Waiver-scope property (finding_id-only matching, no environment
      dimension) confirmed already covered by the existing
      `waiver_approved_and_release_proceeds` golden scenario; re-labeled so
      the property is explicit rather than incidental.
- [x] Scope documented explicitly in `docs/adr/0003` and here.
- [ ] (Tracked separately, not implemented in this reference repo) The
      manually-requested waiver path (`POST /v1/waivers`) does not currently
      send a Slack notification at request time — only the auto-generated
      `pending_approval` path does (`agents/waiver_compliance_agent.py::request_waivers_for_pending`).
      Extending manual requests to notify too, surfacing the requester's
      justification inline, would reduce the chance an approver misses an
      environment-scoping claim buried in free text.
- [ ] (Tracked separately, not implemented in this reference repo) If this
      org's service-tagging convention changes to distinguish
      `checkout-web-staging` / `checkout-web-prod` as separate `service`
      values, this failure mode disappears structurally rather than relying
      on approver vigilance — flagged as the actual fix, with the test/docs
      changes above as the interim mitigation.
