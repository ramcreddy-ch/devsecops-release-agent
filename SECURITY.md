# Security

This document covers this service's own security posture — RBAC, secrets
handling, and webhook verification. For the full catalog of threats against
this service itself (spoofed scanners, forged waivers, webhook forgery,
gate-bypass races), see [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Reporting a vulnerability

This is a reference/portfolio implementation, not a production service with
a live disclosure program. If you find an issue in the design or code, open
an issue in this repository describing it.

## RBAC model

Four roles, least to most privileged (`security/rbac.py`):

| Role | Can do |
|---|---|
| `viewer` | Read gate evaluations, waivers, compliance reports |
| `developer` | Everything `viewer` can, plus request a waiver (with justification), trigger a gate re-evaluation |
| `security-lead` | Everything `developer` can, plus approve/reject/revoke a waiver |
| `admin` | Everything `security-lead` can, plus trigger the waiver-expiry sweep and manage policy |

Waiver **approval** specifically requires `security-lead` or `admin` — not
merely "any authenticated role." This is deliberately a narrower gate than
a typical release-management override, because approving a waiver means
accepting live, unremediated vulnerability risk into production, not making
a release-timing call. See
[`docs/adr/0001`](docs/adr/0001-critical-findings-no-override-path.md).

No role, at any privilege level, can approve a waiver for a critical-severity
finding — `POST /v1/waivers` rejects the request before it ever reaches an
approver, because `WaiverStore.request_waiver` structurally refuses to
construct a `Waiver` for `severity == "critical"`. There is no
`admin`-only escape hatch; there is no field in the request body that
changes this outcome. This is enforced by code, not by policy convention.

Tokens are JWTs (`PyJWT`, HS256), decoded and role-checked on every request
via FastAPI dependencies (`require_any_role`). `issue_dev_token` exists only
for local dev/tests and is never imported by `api/app.py` — production
issues tokens via the org's real identity provider.

Every RBAC-gated write (waiver request, approval, rejection, revocation,
sweep trigger) and every gate evaluation is recorded in an append-only audit
log (`persistence/audit_log.py`), attributable to a specific actor,
role set, and (for waiver decisions) justification.

## Webhook signature verification

`POST /v1/gate/evaluate` — the primary integration point a consuming repo's
CI pipeline calls — verifies an HMAC-SHA256 signature
(`security/webhook_verification.py`, GitHub-style `X-Signature-256` header)
against `VCS_WEBHOOK_SECRET` for any non-`development` environment, using
`hmac.compare_digest` for constant-time comparison. Without this check,
anyone who could reach the endpoint could submit an arbitrary "clean scan"
result for a commit they don't control and push it through as `allow`. See
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) §3.

## Fail-closed design

Unlike `ai-security-evals-guardrails`, which fails open for low-risk
guardrail categories under dependency degradation (bounded blast radius,
availability matters), this service has no fail-open path anywhere in the
gate decision. A required scanner that doesn't report, times out, or
returns a stale result is a blocking condition
(`fail_closed_missing_scanner`), checked before the critical-finding rule
itself. A release pipeline has no safe default that means "probably fine" —
see [`docs/adr/0002`](docs/adr/0002-fail-closed-on-missing-scanner-data.md).

## Secrets handling

- No secret (scanner API tokens, VCS token, Slack webhook URL, JWT signing
  secret, Postgres DSN) is ever logged or returned in an API response.
- `.env.example` contains only placeholder/changeme values; the real `.env`
  is gitignored.
- Production secrets are provisioned via AWS Secrets Manager
  (`infrastructure/terraform/modules/secrets`) and synced into the pod via
  the External Secrets Operator pattern
  (`infrastructure/helm/release-gate/templates/secret.yaml`'s placeholder
  Secret is for local/dev `helm install --set` only).
- The pod's ServiceAccount assumes AWS permissions via IRSA
  (`infrastructure/terraform/modules/iam`) — no long-lived AWS credentials
  are ever mounted into the pod, and the IAM policy is scoped to exactly the
  secrets this app needs (`secretsmanager:GetSecretValue` on a named list of
  ARNs, nothing broader).

## Circuit breakers and dependency isolation

Every scanner client and the VCS client run behind a per-dependency
`CircuitBreaker` (`security/circuit_breaker.py`). Unlike the sibling
`ai-security-evals-guardrails` repo, where an open breaker on a low-risk
guardrail category fails open, an open breaker here on *any* required
scanner or the VCS status-check client always resolves to a
scanner-unavailable / fail-closed outcome — a release pipeline has no safe
"allow anyway" default the way a chat guardrail sometimes does.

## Slack is a notification surface, not an approval channel

`tools/slack_client.py` notifies `#release-security-approvals` when a
waiver needs review, but the actual approval decision is always made
through the RBAC-protected `POST /v1/waivers/{id}/approve` endpoint, never
inferred from a Slack reply, reaction, or thread reply. A spoofed or replayed
Slack message can never itself approve a waiver.

## Dependencies and network egress

- The FastAPI service's NetworkPolicy
  (`infrastructure/helm/release-gate/templates/networkpolicy.yaml`)
  restricts egress to DNS, RDS, and the scanner/VCS/Slack/LLM provider
  endpoints — tightened to specific CIDRs/security groups per environment.
- `GitHubVCSClient` and `WebhookSlackApprovalClient` are retried only on
  transport-level failures (via `tools/resilient_call.py`'s
  `retry_if_exception_type`), never on 4xx/5xx application responses — an
  application-level rejection is a completed, meaningful interaction, not a
  transient fault to paper over with a retry.

## Testing posture

- No test hits a real network endpoint or LLM provider by default — every
  external collaborator (scanner clients, `VCSClient`, `SlackApprovalClient`,
  `LLMClient`) is a `Protocol` with a deterministic fake implementation used
  in `LLM_PROVIDER=fake` mode (the test/CI default).
- The hard-block regression suite (`tests/test_hard_block_regression.py`,
  plus the golden gate-evaluation corpus in
  `evaluation/golden_gate_scenarios.yaml`) is a release-blocking CI gate
  (`.github/workflows/ci.yml`, job `hard-block-regression`). Its
  non-vacuousness was proven directly: the critical-finding hard-block
  branch in `compute_gate_decision` was temporarily disabled, the suite was
  confirmed to fail (8 tests, across both the regression suite and the
  golden-scenario corpus), and the original code was restored and confirmed
  to pass again.
