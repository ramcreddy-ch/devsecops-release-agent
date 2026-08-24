# Threat Model

STRIDE-style catalog of threats against this service. This service *is* a
release gate — the threats that matter most here are the ones that would let
an unsafe commit reach production despite the gate, or that would corrupt
the gate's own evidence trail.

## 1. Spoofed / forged scanner results (Spoofing)

**Threat**: A party without legitimate scanner access submits fabricated
"clean" scan results for a commit, or a compromised scanner integration
reports false negatives.

**Mitigation**: Scanner clients are called directly by
`agents/scan_aggregation_agent.py` using credentials this service controls
(`tools/*_client.py`, authenticated against the scanner's own API) — there
is no code path where an external party can submit findings or a report
directly into a `ScannerReport`. The gate-evaluation webhook
(`POST /v1/gate/evaluate`) accepts `repo`/`commit_sha`/`service`, never
findings themselves; scan results are always fetched by this service, not
supplied by the caller.

**Residual risk**: A compromised scanner credential or a compromised scanner
vendor could return false-negative results that this service has no way to
independently verify — cross-scanner correlation (does the SCA scanner's
dependency list match what the container-scan actually shipped) is a
tracked, not-yet-implemented improvement.

## 2. Forged waiver approval (Spoofing / Tampering)

**Threat**: An attacker or an over-privileged insider attempts to approve a
waiver for a finding they should not be able to waive, or forges an
approval record directly.

**Mitigation**: `POST /v1/waivers/{id}/approve` requires the `security-lead`
or `admin` role via JWT-based RBAC (`security/rbac.py`), checked on every
request, and every approval is audit-logged with the actor identity and a
mandatory non-empty justification (`persistence/audit_log.py`). For
critical-severity findings specifically, there is no approval path to forge
in the first place — `WaiverStore.request_waiver` refuses to construct a
`Waiver` for `severity == "critical"` regardless of role, and even a
directly-inserted forged `Waiver` object is never consulted by
`compute_gate_decision`'s critical branch (ADR-0001).

**Residual risk**: A compromised `security-lead` or `admin` credential can
still approve a medium/high-severity waiver within the bounds of what that
role is legitimately permitted to do — the audit log makes this
attributable and detectable after the fact, not preventable in the moment.
This is the accepted trade-off of any RBAC-gated approval flow; the audit
trail plus the mandatory expiry (ADR-0003) bound the damage window.

## 3. VCS webhook forgery (Spoofing / Tampering)

**Threat**: A party without write access to a repo submits a fabricated
`POST /v1/gate/evaluate` request for a commit_sha it doesn't control,
attempting to get a favorable `allow` decision cached for that commit before
the legitimate CI pipeline evaluates it.

**Mitigation**: `security/webhook_verification.py` verifies an
HMAC-SHA256 signature over the raw request body against
`VCS_WEBHOOK_SECRET`, using `hmac.compare_digest` for constant-time
comparison, required for any non-`development` environment. A request
without a valid signature is rejected with `401` before the graph is ever
invoked.

**Residual risk**: The signature only proves possession of the shared
secret, not that the specific caller is the legitimate CI pipeline for that
specific repo — a leaked `VCS_WEBHOOK_SECRET` (shared across repos in the
current design) could forge a request for any repo. Per-repo webhook
secrets are a tracked improvement; see
`docs/runbooks/on-call-runbook.md#suspected-webhook-secret-leak`.

## 4. Gate-bypass via race condition (Tampering / Elevation of Privilege)

**Threat**: Two evaluation requests for the same commit racing each other —
or a retry racing an in-flight first attempt — produce inconsistent state:
duplicate VCS status posts, a duplicate waiver request, or (worst case) a
second evaluation completing with a different, more favorable outcome after
a first `block` was already posted.

**Mitigation**: `(repo, commit_sha)` idempotency (ADR-0004) means a second
call for an already-evaluated commit is answered from the store, not by
re-running the pipeline. Each gate-evaluation workflow is checkpointed under
a `thread_id` derived from `(repo, commit_sha)`
(`persistence/checkpointer.py`), so LangGraph's own execution model
serializes concurrent runs against the same thread rather than interleaving
them.

**Residual risk**: The idempotency check-then-invoke sequence in
`api/routes/gate.py::evaluate` (check the store, then invoke the graph) is
not atomic against two truly concurrent first-time requests for the same
new commit arriving within the same instant — both could observe "no
existing evaluation" and both proceed to invoke the graph. The LangGraph
checkpointer's thread-level isolation bounds the damage (both runs converge
on the same deterministic inputs and should produce the same decision), but
a database-level unique constraint on `(repo, commit_sha)` in the evaluation
store, rejecting the second insert, is the tracked hardening for full
atomicity — see the near-miss pattern documented in
`docs/incidents/2026-06-staging-waiver-tag-bug.md` for why this class of
race deserves a real fix rather than "the checkpointer probably handles it."

## 5. Missing/degraded scanner data misread as "clean" (Repudiation)

**Threat**: A scanner integration silently stops reporting, and the gate
(or a human reviewing its output) misreads the absence of findings as "this
commit is clean" rather than "we don't know."

**Mitigation**: Fail-closed on missing scanner data (ADR-0002) — a
non-reporting scanner blocks the release, and `missing_or_failed_scanners`
is carried into the final `GateEvaluation` so the reason is always visible,
never silently absorbed into an `allow`.

**Residual risk**: The alerting gap that lets a fail-closed streak run for
days before a human notices is a real, previously-realized failure mode —
see `docs/incidents/2026-05-container-scanner-silent-outage.md`.

## 6. Compliance report / audit log tampering (Repudiation)

**Threat**: An actor with database access modifies or deletes past gate
evaluations, waiver decisions, or audit log entries to conceal a decision
that was made.

**Mitigation**: `persistence/audit_log.py`'s production implementation
grants the application's database role no `UPDATE`/`DELETE` privilege on
the audit table — the log is append-only at the database layer, not just by
application convention. Every gate evaluation and waiver action writes both
a durable record (`gate_evaluation_store` / `waiver_store`) and an audit log
entry, so the compliance report (`GET /v1/compliance/reports`) reflects an
independently-recorded trail, not a single mutable source of truth.

**Residual risk**: A party with direct database superuser access could
still bypass application-layer grants entirely — database-level access
control and change auditing are an operational responsibility outside this
application's code.

## 7. Denial of service against scanner/VCS dependencies (Denial of Service)

**Threat**: A dependency (scanner API, VCS API, Slack webhook) becomes slow
or unresponsive, and unbounded retries against it either amplify the outage
or exhaust this service's own resources, blocking unrelated evaluations.

**Mitigation**: Every scanner and VCS call goes through
`tools/resilient_call.py` — bounded retries (`max_attempts=3`, exponential
backoff) plus a per-dependency `CircuitBreaker`
(`security/circuit_breaker.py`) that short-circuits immediately once open,
rather than retrying into an already-degraded dependency.

**Residual risk**: A circuit breaker open on a required scanner means every
evaluation for services requiring it fails closed (ADR-0002) — this is
correct from a safety standpoint but is itself an availability impact that
scales with how many services share that scanner requirement.

## 8. Policy-configuration weakening (Elevation of Privilege)

**Threat**: An edit to `policy/default_policy.yaml` (or a future
policy-management API) weakens `require_approval_score_threshold` or
severity weights enough to route findings that should require approval
straight to `allow`.

**Mitigation**: `tools/policy_engine.py::PolicyEngine.validate()`
structurally checks that every required severity has a valid weight and
that the approval threshold is present and non-negative. Critically, this
surface has no ability to affect the critical-finding hard block at all
(ADR-0001) — the worst a weakened policy can do is under-route medium/high
findings to auto-pass instead of `pending_approval`, never allow a critical
finding through.

**Residual risk**: `validate()` checks structural completeness, not whether
a specific threshold change is *appropriate* for a service's actual risk
profile — a legitimate-looking policy change that happens to be a bad
security decision is a review-process concern, not something this code can
detect.

## 9. Information disclosure via finding detail (Information Disclosure)

**Threat**: `Finding` objects (file paths, package names, CVE identifiers,
descriptions) returned by `GET /v1/gate/evaluations/{repo}/{commit_sha}`
could leak sensitive detail about an organization's internal codebase or
unpatched vulnerabilities to a party who shouldn't see it.

**Mitigation**: This endpoint is internal-service-to-service by design
(no public exposure in the reference Helm chart's NetworkPolicy/Ingress
configuration) rather than RBAC-gated per-finding, on the assumption that
anyone who can reach the internal API is already inside the trust boundary
that has visibility into the codebase itself.

**Residual risk**: If this service is ever exposed beyond a trusted internal
network, finding-detail endpoints need RBAC equivalent to the waiver
endpoints, not the current none-required internal-only posture — tracked as
a prerequisite for any future public-facing deployment.

## 10. Supply chain / dependency risk (Tampering)

**Threat**: A compromised or vulnerable dependency (FastAPI, LangGraph,
Anthropic SDK, PyJWT, etc.) introduces a vulnerability into this service —
notably ironic for a service whose job is catching exactly this class of
issue in other repos.

**Mitigation**: Out of scope for this reference implementation's runtime
code; addressed operationally via `.github/workflows/ci.yml`'s pinned
dependency installation from `pyproject.toml` and the org's standard
dependency-scanning tooling. In a real deployment, this service's own
releases would go through an equivalent gate (itself or a peer instance),
which is the intended dogfooding posture.
