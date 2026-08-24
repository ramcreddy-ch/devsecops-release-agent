# On-Call Runbook: DevSecOps Release Gate Agent

General triage entry point. For the gate service itself being unavailable,
see
[`gate-service-down-break-glass.md`](gate-service-down-break-glass.md). For
a stalled waiver-expiry sweep, see
[`waiver-expiry-sweep-stalled.md`](waiver-expiry-sweep-stalled.md).

## Health checks

- `GET /healthz` — process is up.
- `GET /readyz` — startup completed (deps built, graph compiled, RAG corpus
  ingested). A `readyz` failure with a healthy `healthz` means the lifespan
  startup hook is stuck or failed — check logs for Postgres connectivity
  errors during `build_default_deps` / `postgres_checkpointer`.
- `GET /metrics` — Prometheus scrape target; absence of expected metric
  names after a deploy usually means an import-time exception in
  `observability/metrics.py` or a route module, not a scrape config issue.

## Alert: Fail-closed streak sustained (`ReleaseGateFailClosedSustained`)

`release_gate_fail_closed_triggers_total` for one or more services
increasing continuously for more than 15 minutes.

1. Query `release_gate_fail_closed_triggers_total` broken down by `service`.
   A single service means a service-specific policy/config issue (check
   `REQUIRED_SCANNERS` and any per-service scanner-availability override); a
   broad spread across services means one shared scanner or the VCS client
   itself is degraded.
2. Check `GET /v1/gate/evaluations/{repo}/{commit_sha}` for a recent blocked
   evaluation's `missing_or_failed_scanners` field — this names the specific
   scanner(s) failing to report, which is the fastest way to scope the
   outage without reading application logs.
3. Check each scanner's circuit-breaker state
   (`release_gate_scanner_circuit_breaker_open` if instrumented, or the
   scanner vendor's own status page) — an open breaker means this service
   is correctly refusing to hammer an already-degraded dependency
   (`security/circuit_breaker.py`); the fix is upstream, not here.
4. This is not automatically a false-positive incident — the gate blocking
   because it genuinely cannot get a scan is the system working as
   designed (ADR-0002). The incident is the *outage causing the missing
   scan*, and separately, whether this alert fired promptly — see
   `docs/incidents/2026-05-container-scanner-silent-outage.md` for the
   real-shaped case where the equivalent of this alert did not yet exist
   and the outage ran three days before anyone noticed.
5. Check scanner API credentials specifically if the outage started right
   after a scheduled credential rotation — a token update that misses one
   of this service's cached credential paths is a documented recurring
   cause (see the incident above).

## Alert: Hard-block rate spike (`ReleaseGateHardBlockRateSpike`)

`release_gate_hard_block_triggers_total` elevated across multiple services
in a short window.

1. Break down by `service` and cross-reference with recent scanner rule
   updates — a spike concentrated right after a SAST/SCA ruleset update is
   usually the ruleset correctly catching something it previously missed
   (a true positive at scale), not a malfunction.
2. A spike isolated to one service with no corresponding scanner-rule change
   suggests either a genuinely bad commit (working as intended — escalate
   to that service's team, not to release-gate on-call) or a scanner
   misclassifying severity (check the specific findings via
   `GET /v1/gate/evaluations/{repo}/{commit_sha}`).
3. There is no override path for a hard block (ADR-0001) — this runbook
   does not grant authority to bypass one, even under pressure. Remediation
   is: fix the finding, get a corrected scan, or (if it's a scanner
   misclassification) escalate to the scanner vendor/rule-tuning process —
   never a code or config change to this service's decision logic.

## Alert: Waiver expiring soon / Alert: waiver-expired re-block

`release_gate_waivers_expiring_soon` — waivers within
`WAIVER_EXPIRY_APPROACHING_DAYS` (default 5) of expiry.

1. This is an informational signal for the owning team, not an
   on-call action — forward the list (`GET /v1/waivers`, filter
   `status=approved` and `expires_at` within the window) to the service
   owner so remediation or re-approval can be planned.

#### alert-waiver-expired-reblock

A finding re-blocking because its waiver expired
(`GateEvaluation.reason` starting with `waiver_expired:`) is expected
behavior (ADR-0003), not an incident on its own. Investigate only if:

- A large number of commits re-block simultaneously — likely means the
  waiver-expiry sweep itself was stalled and just caught up on a backlog
  (see `waiver-expiry-sweep-stalled.md`), not that many waivers coincidentally
  expired at once.
- The same finding keeps getting re-waived on a short cadence with no
  remediation progress — a process gap worth escalating to the service
  owner and their security-lead, since the waiver mechanism is being used
  as a permanent exception in practice, which ADR-0003 explicitly designed
  against.

## Suspected webhook secret leak

#### suspected-webhook-secret-leak

If `VCS_WEBHOOK_SECRET` is suspected compromised (leaked in a log, exposed
in a misconfigured CI variable, etc.):

1. Rotate `VCS_WEBHOOK_SECRET` immediately via the Secrets Manager entry
   (`infrastructure/terraform/modules/secrets`) and redeploy — the pod
   picks up the new value on next credential sync.
2. Audit recent `gate_evaluation` audit-log entries
   (`GET /v1/compliance/reports` or direct query against the audit log
   table) for any evaluation whose outcome looks inconsistent with what the
   actual scan results would have produced — a forged webhook call could
   only ever *trigger* an evaluation (this service still fetches real scan
   results itself; see `docs/THREAT_MODEL.md` §1 and §3), so the blast
   radius of a leaked secret is "attacker can make this service evaluate an
   arbitrary commit_sha," not "attacker can force an arbitrary decision."
3. Coordinate with the consuming repos' CI admins to rotate the secret in
   their pipeline configuration in the same change window.

## Escalation contacts

Not populated in this reference repository — production deployments should
replace this section with the org's actual on-call rotation and paging
policy for the `release-gate` service and, separately, for
`team: security`-labeled alerts (see
`infrastructure/monitoring/prometheus-rules.yaml`).
