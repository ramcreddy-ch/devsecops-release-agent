# Runbook: The gate service itself is down

## The decision: hard-block CI by default; a narrow, logged, out-of-band break-glass path exists only for a declared production incident

Two options exist when this service is unreachable (deployment down,
database unreachable, all replicas crash-looping): let consuming
pipelines' required status check fail open (merge/deploy proceeds without a
gate decision), or let it fail closed (merge/deploy blocks until the gate
is reachable again, with no automated bypass).

**This service hard-blocks by default.** The gate-evaluation status check
configured in a consuming repo (see
`.github/workflows/release-gate-example.yml`) is a required check with no
automatic pass-on-timeout behavior — if `POST /v1/gate/evaluate` cannot be
reached or does not return within the CI step's timeout, the required check
stays red and the PR cannot merge. This is a direct consequence of the same
reasoning as ADR-0002: the gate being unreachable is exactly as much "we
don't know" as a scanner being unreachable, and this service does not treat
"we don't know" as safe to proceed on for its own scanner dependencies, so
it would be inconsistent to treat "the gate itself is unreachable" any more
leniently for the thing gating merge/deploy.

### Why not fail open on gate-service downtime

A gate that fails open when *it itself* is down has an availability
incentive problem baked in: the mechanism whose entire job is blocking
unsafe releases would be silently disabled by the exact condition (its own
outage) that also makes it hardest to notice anything is wrong. Every
consuming team's releases would proceed with zero scanning, indistinguishable
from a genuinely clean release, for the full duration of the outage — the
worst possible failure mode for a control whose value is entirely in never
being silently bypassed.

### Why not build an in-service override instead

An in-service "override this specific evaluation" endpoint, even one gated
behind `admin` RBAC, would be a code path that returns `allow` without a
real evaluation ever having run — structurally the same category of risk
ADR-0001 rejects for critical findings, just moved from "override a known
finding" to "override the absence of any finding data at all," which is
strictly worse (a hard-blocked critical finding is at least *known*; a
skipped evaluation is unknown risk). Building that path into this service
means the emergency case and the routine case share a mechanism, and
mechanisms built for emergencies tend to get used for merely inconvenient
ones (the same argument as ADR-0001).

## The break-glass path (outside this service)

For a declared production incident (SEV1/SEV2, active incident commander)
where a fix genuinely cannot wait for the gate service to recover:

1. **The incident commander**, not an individual engineer, authorizes the
   break-glass merge/deploy, through the org's standard incident-command
   process — this is a decision made at incident-response authority, not
   release-engineering authority.
2. **Bypass happens in the CI/deployment tooling itself**, not in this
   service — e.g., a repo admin temporarily removes the release-gate
   required-status-check for the specific PR being merged (GitHub branch
   protection admin override), or the deploy pipeline's break-glass
   deployment path (a separate, already-audited emergency-deploy mechanism
   most orgs maintain independently of this gate) is used instead of the
   normal path this service gates.
3. **Mandatory post-hoc audit, same business day**: the incident commander
   or a designated security-lead runs the equivalent evaluation manually
   once the gate service (or a substitute — e.g., running the scanners
   directly) is available, and records the result — including a genuine
   critical or fail-closed finding, if one exists — as an incident
   follow-up item, not silently. A break-glass release that turns out to
   have shipped a critical finding is not retroactively "fine because it
   was an emergency" — it is a required-remediation item exactly as if the
   gate had caught it in real time, just discovered a few hours later.
4. The break-glass event itself (who authorized it, which PR/commit, why)
   is recorded in the incident record, not in this service's audit log —
   this service was, by definition, not involved in the decision.

## Why this split and not a documented-but-unenforced manual process for everything

Routine releases get zero flexibility because routine releases can simply
wait for the gate service to recover — release cadence is not an emergency.
Reserving the break-glass path for declared incidents, gated by
incident-command authority rather than release-engineering convenience,
keeps the exception genuinely exceptional: it requires invoking the org's
incident process (with its own overhead and its own audit trail), not
clicking a button in this service.

## Detecting gate-service downtime

- `GET /healthz` / `GET /readyz` failing from an external monitor (not
  self-reported — a fully down service can't alert on itself).
- Consuming repos' required-status-check timeouts spiking — visible from
  the CI platform's own metrics, since this service has no visibility into
  requests that never reached it.
- `infrastructure/helm/release-gate/templates/deployment.yaml`'s
  PodDisruptionBudget and readiness probes are tuned so a rolling deploy or
  a single-AZ failure does not, on its own, take every replica down
  simultaneously — total outage should require a genuine multi-replica
  failure, not routine deploy churn.
