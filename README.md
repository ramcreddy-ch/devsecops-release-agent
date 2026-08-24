# DevSecOps Release Gate Agent

A release-gate service that sits between a CI pipeline and merge/deploy: it
aggregates SAST, SCA, secret-scan, and container-scan findings for a commit,
computes a composite risk score, and returns a deterministic go/no-go
decision — with a time-bounded human-approval waiver path for medium/high
findings and an unconditional, structurally unwaiveable block for critical
findings. Built with FastAPI, LangGraph, a Postgres checkpointer, and
pgvector, as a security-focused sibling to `ai-security-evals-guardrails`,
`sre-incident-agent`, `mlops-agentic-platform`, `llmops-inference-agent`,
`enterprise-rag-agent-platform`, and `finops-agent-platform`.

This is not the same problem `ai-security-evals-guardrails` solves. That
platform secures an LLM/agent application's *runtime* — the requests and
responses flowing through it right now. This one secures the *software
delivery pipeline* — whether a specific commit is safe to ship at all,
before it ever reaches production.

## Why this exists

Most release gates are either advisory (a Slack notification a team can
ignore), soft-blocking (a CI check anyone with merge rights can override),
or built on the unstated assumption that a scanner that didn't respond means
"nothing to report." All three failure modes let a genuinely dangerous
release through. This service is built around a different premise: some
findings should never be overridable by anyone — human, LLM, or config flag
— and a missing scan result is a blocking event, not silence to interpret as
"clean."

## The core decision logic

Every gate evaluation resolves to exactly one of three outcomes, checked in
this order and never re-orderable by policy configuration:

1. **A required scanner didn't report** (missing, timed out, or its report
   is older than `SCANNER_MAX_STALENESS_SECONDS`) → **block**,
   `fail_closed_missing_scanner`. Checked first: an incomplete picture of
   the commit is never treated as a clean one.
2. **Any finding is `critical` severity** → **block**,
   `critical_finding_hard_block`. This check is unconditional, structural
   code with no waiver lookup performed in this branch at all — not a
   policy default that could be configured away. See
   [`docs/adr/0001`](docs/adr/0001-critical-findings-no-override-path.md).
3. **Medium/high findings with no active waiver, above the
   service's risk threshold** → **pending_approval**, routed to a
   security-lead for a time-bounded waiver. Everything else → **allow**.

## Four concrete use cases

**1. A critical SCA vulnerability auto-blocks a PR, no override exists.**
A dependency scan reports a critical-severity CVE in a payments-service
commit. The gate posts a `failure` status check
(`critical_finding_hard_block`) directly to the PR. There is no "override"
button anywhere in the API surface for a critical finding — not for a
developer, not for an admin, not for an LLM-drafted justification. The only
way the release proceeds is remediation: fix the dependency, re-run the
scan, get a clean result.

**2. A medium-risk finding routes to security-lead approval with a 30-day
waiver.** A medium-severity finding on a business-critical service crosses
that service's approval threshold. The gate returns `pending_approval` and
automatically opens a waiver request, notifying `#release-security-approvals`
in Slack. A `security-lead` (never a `developer`) reviews the finding and its
RAG-retrieved precedent (has this exact CVE been waived before, and why),
then calls `POST /v1/waivers/{id}/approve` with a justification. The waiver
is active for 30 days by default; the release proceeds immediately on
approval.

**3. A waiver expires without remediation and the finding re-blocks.**
Thirty days later, nobody remediated the underlying dependency. The waiver
sweep (`POST /v1/waivers/sweep-expired`, run on a schedule) transitions the
waiver to `expired` and re-evaluates the gate for that commit using the
exact same deterministic decision function the original evaluation used. The
finding reverts to blocking exactly as if the waiver had never existed — see
[`docs/adr/0003`](docs/adr/0003-waivers-expire-not-permanent.md). A new VCS
status check is posted so the PR reflects the current, not the historical,
state.

**4. A scanner integration silently stops reporting and the gate fails
closed.** The container-scan client starts timing out. The Scan Aggregation
Agent doesn't treat this as "no findings" — it adds `container_scan` to
`missing_or_failed_scanners`, `all_required_reported` goes `False`, and every
subsequent evaluation for that service blocks with
`fail_closed_missing_scanner` until the scanner recovers. See
[`docs/adr/0002`](docs/adr/0002-fail-closed-on-missing-scanner-data.md) and
[`docs/incidents/2026-05-container-scanner-silent-outage.md`](docs/incidents/2026-05-container-scanner-silent-outage.md)
for a real-shaped incident this exact behavior caused (correctly) and the
alerting gap that let it run three days before anyone noticed.

## Quickstart

```bash
pip install -e ".[dev]"
cp .env.example .env   # defaults to LLM_PROVIDER=fake -- no API key needed

make run           # uvicorn dev server on :8080
make test           # pytest, full suite
make test-hard-block   # release-blocking hard-block regression only
make eval           # standalone golden gate-evaluation harness
make lint typecheck
```

No Postgres or Redis is required for local dev/tests — `LLM_PROVIDER=fake`
runs the entire system, including the LangGraph checkpointer, fully
in-memory (`MemorySaver`). Set `RELEASE_GATE_USE_POSTGRES_CHECKPOINTER=1`
plus `POSTGRES_DSN` for durable checkpointed workflow state (needed in
production so an in-flight approval or expiry sweep survives a pod
restart).

## API surface

| Endpoint | Purpose | Auth |
|---|---|---|
| `POST /v1/gate/evaluate` | CI-triggered gate evaluation webhook | HMAC-SHA256 signature (non-dev environments) |
| `GET /v1/gate/evaluations/{repo}/{commit_sha}` | Read a past evaluation | none (internal) |
| `POST /v1/waivers` | Request a waiver for a pending-approval finding | `developer`+ |
| `GET /v1/waivers` / `GET /v1/waivers/{id}` | List/read waivers | none (internal) |
| `POST /v1/waivers/{id}/approve` / `/reject` | Approve or reject a waiver | `security-lead`+ |
| `POST /v1/waivers/{id}/revoke` | Revoke an active waiver | `security-lead`+ |
| `POST /v1/waivers/sweep-expired` | Trigger the expiry sweep | `admin` |
| `GET /v1/compliance/reports` | Audit/compliance report for a period | any authenticated |
| `GET /healthz` `/readyz` `/metrics` | Health and Prometheus metrics | none |

An MCP server (`src/release_gate/mcp_server/server.py`, `make mcp`) exposes
`aggregate_scans` and `score_risk` as read-only tools, so an external
agent/IDE assistant can ask "what would the gate say about this commit"
without going through the webhook flow. It deliberately does not expose the
gate decision's side effects (VCS status posting, waiver creation) or the
RBAC-gated waiver-approval action — those stay behind the HTTP API with its
RBAC and audit trail.

## Repository layout

```
src/release_gate/
  agents/          Scan Aggregation, Risk Scoring, Gate Decision, Waiver/Compliance agents + LangGraph wiring
  tools/           Scanner/VCS/Slack clients, policy engine, LLM client, shared models
  rag/             Policy + waiver-precedent corpus ingestion into the vector store
  persistence/     Postgres checkpointer, waiver/evaluation stores, append-only audit log
  security/        Circuit breaker, RBAC, webhook signature verification
  api/             FastAPI app and routes
  mcp_server/      MCP tool server
  observability/   OpenTelemetry tracing + Prometheus metrics
  policy/          Default risk-scoring policy YAML
evaluation/        Golden gate-evaluation scenarios, runnable harness
tests/             Unit + regression tests (pytest)
docs/              ARCHITECTURE, SECURITY, THREAT_MODEL, ADRs, incidents, runbooks
infrastructure/    Terraform (EKS/RDS/Secrets/IAM), Helm chart, ArgoCD app, Grafana/Prometheus
```

## Further reading

- [`ARCHITECTURE.md`](ARCHITECTURE.md) — component diagram, the four-agent
  LangGraph pipeline, hard-block vs. waiver vs. auto-pass decision logic,
  fail-closed design.
- [`SECURITY.md`](SECURITY.md) — RBAC model, secrets handling, webhook
  verification, threat-model pointer.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — STRIDE-style threat
  catalog: spoofed scanner results, forged waiver approval, webhook forgery,
  gate-bypass races.
- [`docs/adr/`](docs/adr/) — five architecture decision records.
- [`docs/incidents/`](docs/incidents/) — three real-shaped incident
  post-mortems that drove hardening still present in the code.
- [`docs/runbooks/`](docs/runbooks/) — on-call triage, including what
  happens to in-flight releases if the gate service itself is down.
- [`docs/INTERVIEW_QA.md`](docs/INTERVIEW_QA.md) — fifteen design-decision
  Q&A pairs.
