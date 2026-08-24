# Incident: Container scanner stopped reporting for 3 days; fail-closed worked, alerting didn't

**Date**: 2026-05-11 (discovered), regression window began 2026-05-08
**Severity**: SEV2 (no unsafe release occurred; three days of blocked releases for services requiring container-scan, discovered late)
**Duration**: ~72 hours from first missed scan to detection
**Status**: Resolved. Root cause fixed; alerting gap closed with `ReleaseGateFailClosedSustained`.

## Summary

A credential rotation for the container-scan vendor's API updated the
service's stored token but missed updating the token cached by this
service's scanner-client sidecar configuration. Every container-scan call
from that point forward returned `401 Unauthorized`, which
`tools/resilient_call.py` correctly treated as a failed call after
exhausting retries, correctly marked `container_scan` as missing in
`missing_or_failed_scanners`, and correctly triggered
`fail_closed_missing_scanner` for every service requiring it — exactly the
designed behavior (ADR-0002). The gate did its job. Nobody noticed for three
days.

## Impact

Every gate evaluation for a service listing `container_scan` as required
blocked with `fail_closed_missing_scanner` for 72 hours. No unsafe release
occurred — the opposite problem happened: legitimate, safe releases were
blocked because the gate correctly refused to guess. Several teams' CI
pipelines showed persistent red checks; two teams worked around it by
temporarily removing `container_scan` from their service's required-scanner
override (a deploy-time configuration change, not something the API
exposed), which itself briefly weakened their coverage until the real fix
landed.

## Root cause

`FAIL_CLOSED_TRIGGERS_TOTAL` (Prometheus counter, labeled by service) was
being recorded correctly the entire time, but no alerting rule existed on
it. The only visibility into a fail-closed streak was a developer noticing
their own PR wouldn't merge and escalating manually — which happened, but
not until day three, because the first two days' worth of blocked PRs were
individually assumed to be "my commit has a real finding" by the developers
who saw them, not "the gate itself can't get a scan."

## Detection

Not caught by automated monitoring. Caught when a developer on a
particularly time-sensitive release manually inspected the blocked
evaluation's `missing_or_failed_scanners` field (previously not a field
anyone routinely looked at) and noticed `container_scan` was the cause
across multiple unrelated commits, not a real finding.

## Resolution

- `ReleaseGateFailClosedSustained` alert added
  (`infrastructure/monitoring/prometheus-rules.yaml`): fires when
  `release_gate_fail_closed_triggers_total` for any service increases for
  more than 15 minutes continuously, well before a human would organically
  notice via blocked PRs.
- The container-scan client's credential now comes from the same
  Secrets-Manager-synced source as every other credential
  (`infrastructure/terraform/modules/secrets`), removing the separate
  cached-token path that caused the rotation to miss it.
- `docs/runbooks/on-call-runbook.md` gained a dedicated section for
  triaging a fail-closed spike, including the specific query to distinguish
  "one service, real findings" from "one scanner, systemic outage."

## Follow-ups

- [x] `ReleaseGateFailClosedSustained` alert shipped.
- [x] Credential path unified with the standard secrets-sync mechanism.
- [x] Runbook section added.
- [ ] (Tracked separately, not implemented in this reference repo) A
      synthetic canary evaluation against a known-clean fixture commit, run
      independently of real traffic, so a scanner outage on a service with
      naturally low release volume is caught by the canary instead of
      waiting for the next real evaluation to surface it.
