# Runbook: Waiver-expiry sweep stalled or not running

The waiver-expiry sweep (`POST /v1/waivers/sweep-expired`, triggered on a
schedule by `infrastructure/helm/release-gate/templates/cronjob.yaml`) is
what turns an expired-on-paper waiver into an actual re-blocked gate
evaluation (ADR-0003). A sweep that silently stops running has the same
practical effect as a permanent waiver by accident — the exact failure mode
ADR-0003 exists to prevent — so a stalled sweep is a meaningful finding, not
routine noise.

## Symptoms

- `release_gate_active_waivers` (Gauge) staying flat or only increasing,
  never decreasing, over a period where waivers are known to have passed
  their `expires_at`.
- The scheduled CronJob showing failed or missed runs
  (`kubectl get cronjob release-gate-waiver-sweep -n release-gate`,
  `kubectl get jobs -n release-gate --sort-by=.metadata.creationTimestamp`).
- A sudden large batch of commits re-blocking simultaneously after a long
  quiet period — this usually means the sweep just caught up on a backlog
  after being stalled, not that many waivers coincidentally expired at the
  same moment (see `on-call-runbook.md#alert-waiver-expired-reblock`).

## Triage

1. Check the CronJob's recent job history for failures. A failed sweep job
   most commonly means the `admin`-role JWT used by the CronJob's service
   account expired or was rotated without updating the CronJob's secret
   reference — check `kubectl logs` on the most recent failed job for a
   `401`/`403` from `POST /v1/waivers/sweep-expired`.
2. If the CronJob itself hasn't run at all (no recent Job objects), check
   `kubectl get cronjob` for `suspend: true` — sometimes set deliberately
   during a maintenance window and not un-set afterward.
3. If the sweep is running and returning `200` but
   `release_gate_active_waivers` still isn't decreasing, check
   `GET /v1/waivers` for approved waivers with `expires_at` in the past —
   if any exist, this is a real bug in `sweep_and_reevaluate`
   (`agents/waiver_compliance_agent.py`), not an infrastructure issue;
   escalate to the service owner with the specific waiver IDs.

## Manual recovery

`POST /v1/waivers/sweep-expired` (requires `admin` role) can be invoked
directly — it is idempotent (a second call finds nothing new to expire if
the first one already processed everything, per
`tests/test_waiver_lifecycle.py::test_sweep_is_idempotent_second_call_finds_nothing_new`)
— to catch up on a backlog immediately rather than waiting for the next
scheduled run, once the underlying cause (auth, suspension, or a code bug)
is understood and, if necessary, fixed.

## Prevention

- The CronJob's service-account token is sourced from the same
  Secrets-Manager-synced credential path as the rest of this service's
  secrets (`infrastructure/terraform/modules/secrets`), not a separately
  managed long-lived token, specifically to avoid the credential-drift
  failure mode described in
  `docs/incidents/2026-05-container-scanner-silent-outage.md` recurring for
  the sweep's own credentials.
- Consider alerting directly on CronJob failure count
  (`kube_job_status_failed` for the `release-gate-waiver-sweep` job) rather
  than relying solely on the downstream `release_gate_active_waivers` signal
  — the downstream signal is real but slower to distinguish from normal
  variation.
