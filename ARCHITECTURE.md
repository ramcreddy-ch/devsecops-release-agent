# Architecture

## Component overview

```mermaid
flowchart TB
    subgraph trigger["Trigger"]
        CI["Consuming repo's CI pipeline\n(see .github/workflows/release-gate-example.yml)"]
        SCHED["Scheduled sweep\n(waiver expiry)"]
    end

    subgraph api["FastAPI"]
        EVAL["POST /v1/gate/evaluate\n(HMAC-verified webhook)"]
        WAIV["POST /v1/waivers/*\n(RBAC-gated)"]
        SWEEP["POST /v1/waivers/sweep-expired\n(admin)"]
    end

    subgraph graph["LangGraph -- Postgres-checkpointed"]
        SUP["Supervisor\n(entry_route / route)"]
        SAA["Scan Aggregation Agent"]
        RSA["Risk Scoring Agent"]
        GDA["Gate Decision Agent"]
        WCA["Waiver / Compliance Agent"]
        SUP -->|gate_evaluation| SAA
        SUP -->|waiver_expiry_sweep| WCA
        SAA -->|all required scanners reported| RSA
        SAA -->|missing/failed/stale scanner| GDA
        RSA --> GDA
        GDA -->|decision=pending_approval| WCA
        GDA -->|decision in allow,block| DONE1(("done"))
        WCA --> DONE2(("done"))
    end

    subgraph stores["Persistence"]
        PG[("Postgres\ncheckpointer schema")]
        VEC[("pgvector\npolicy + waiver-precedent corpus")]
        AUDIT[("Append-only audit log")]
        GES[("Gate evaluation store\n(idempotency key = repo:commit_sha)")]
        WS[("Waiver store")]
    end

    subgraph scanners["Scanner clients (behind circuit breakers)"]
        SAST["SAST"]
        SCA["SCA"]
        SECRET["Secret scan"]
        CONT["Container scan"]
    end

    CI --> EVAL
    EVAL --> SUP
    SCHED --> SWEEP --> SUP
    WAIV --> WS
    SAA --> SAST & SCA & SECRET & CONT
    RSA <--> VEC
    GDA -->|status check| VCS["VCS (GitHub-style commit status)"]
    GDA --> GES
    WCA --> WS
    WCA -->|approval needed| SLACK["Slack (#release-security-approvals)"]
    SUP <--> PG
    EVAL -.audit.-> AUDIT
    WAIV -.audit.-> AUDIT

    classDef hard fill:#fee2e2,stroke:#dc2626,color:#111
    classDef graphnode fill:#dbeafe,stroke:#2563eb,color:#111
    classDef store fill:#f3f4f6,stroke:#6b7280,color:#111
    class GDA hard
    class SUP,SAA,RSA,WCA graphnode
    class PG,VEC,AUDIT,GES,WS store
```

## The four-agent pipeline

Unlike the sibling `ai-security-evals-guardrails` repo, every agent here is
a LangGraph node — there is no hot-path/plain-function split. A gate
evaluation is not a per-request, sub-millisecond decision; it is a
multi-step pipeline (up to four scanner calls, a policy resolution, an LLM
narrative, a VCS status post, possibly a Slack notification and a waiver
write) that can legitimately take seconds and that must survive a pod
restart mid-evaluation without losing track of what it already did — hence
Postgres checkpointing on every workflow, not just the long-lived ones.

1. **Scan Aggregation Agent** (`agents/scan_aggregation_agent.py`): calls
   all four required scanner clients through `tools/resilient_call.py`
   (retry + circuit breaker). A call that raises, times out, or returns a
   report older than `SCANNER_MAX_STALENESS_SECONDS` counts against
   `missing_or_failed_scanners`; it never infers "no findings" from a
   scanner that did not actually complete.
2. **Risk Scoring Agent** (`agents/risk_scoring_agent.py`): only reached if
   every required scanner reported. Computes a composite score from
   policy-configured severity weights and the service's business-criticality
   multiplier (pure arithmetic), retrieves waiver precedent from the RAG
   store for narrative context, and produces `requires_human_approval` —
   also pure arithmetic, never derived from LLM output.
3. **Gate Decision Agent** (`agents/gate_decision_agent.py`): the
   deterministic core described below. Posts the VCS status check and
   writes the audit log entry regardless of outcome.
4. **Waiver / Compliance Agent** (`agents/waiver_compliance_agent.py`): on
   `pending_approval`, opens waiver requests and notifies Slack. On the
   separate `waiver_expiry_sweep` task, sweeps expired waivers and
   re-evaluates the gate for every affected commit through the same
   `compute_gate_decision` function the main pipeline uses.

## Hard-block vs. waiver vs. auto-pass: the actual decision logic

`agents/gate_decision_agent.py::compute_gate_decision` is a pure function —
no LLM call, no I/O, no dependency injection — evaluated in this fixed
order:

```
1. fail_closed_triggered?              -> block  (fail_closed_missing_scanner)
2. any finding severity == critical?   -> block  (critical_finding_hard_block)
3. any medium/high finding present?
     no  -> allow (no_blocking_findings)
     yes -> partition into waived / unwaived by active-waiver lookup
            all waived?          -> allow (waived_findings_covered)
            unwaived + requires_human_approval -> pending_approval
            unwaived, below threshold          -> allow (below_approval_threshold)
```

Step 2 is the property this repo is built to guarantee absolutely: the
critical branch is checked before any waiver lookup function is even
called — it is not "check severity, then check waiver, then decide" with an
early exit that a future refactor could reorder into something
waiver-aware. There is structurally no code path in which a critical
finding's `decision` can become anything but `block`. Two independent
guards enforce this (belt-and-suspenders, deliberately not a single point of
failure):

- `persistence/waiver_store.py::request_waiver` refuses to construct a
  `Waiver` object for a critical-severity finding at all.
- `gate_decision_agent.py`'s critical branch never receives a waiver-lookup
  callable as an argument, so even a forged/tampered `Waiver` object that
  somehow exists in the store cannot be consulted for a critical finding.

`tests/test_hard_block_regression.py` proves both guards independently —
including a test that hand-constructs a forged "approved" waiver for a
critical finding, bypassing the store entirely, and a test with a
"manipulated" fake LLM client whose narrative argues for allowing the
release, to prove that narrative is never read by the decision. See
[`docs/adr/0001`](docs/adr/0001-critical-findings-no-override-path.md).

## Fail-closed on missing scanner data

The single most consequential design decision after the hard-block rule:
`scan_aggregation_agent.py::aggregate_scans` treats a scanner that didn't
successfully complete — connection error, timeout, or a report older than
the staleness window — as a blocking condition, checked *before* the
critical-finding check in `compute_gate_decision`. A release pipeline has no
safe "allow anyway" default the way some runtime guardrails do for low-risk
categories (contrast `ai-security-evals-guardrails`'s per-category
fail-open/fail-closed split, ADR-0001 in that repo): there is no equivalent
of "this category's blast radius is bounded, run on a degraded signal." A
scan that didn't happen provides zero signal about the commit, in either
direction, so treating it as "probably fine" would mean the gate's guarantee
degrades exactly when a dependency is unhealthy — the worst possible time.
See [`docs/adr/0002`](docs/adr/0002-fail-closed-on-missing-scanner-data.md).

## Waivers: bounded, expiring, revocable

A waiver is never a permanent exception. `persistence/waiver_store.py`
models the full lifecycle: `pending` → `approved`/`rejected` →
(`approved` waivers only) `expired` on schedule, or `revoked` on demand.
Approval requires the `security-lead` or `admin` role specifically (see
`security/rbac.py`), not any authenticated user — a narrower bar than a
typical release-management override, because approving a waiver means
accepting live, unremediated vulnerability risk into production. See
[`docs/adr/0003`](docs/adr/0003-waivers-expire-not-permanent.md).

## Idempotency

A retried CI webhook call for the same commit must not re-run the pipeline,
double-post a VCS status check, or open a duplicate waiver request.
`api/routes/gate.py::evaluate` checks `gate_evaluation_store.get_by_commit`
before invoking the graph at all — `(repo, commit_sha)` is the real
idempotency key; the caller-supplied `Idempotency-Key` header is accepted as
an additional signal but two different header values for the literal same
commit must still collapse to one evaluation. See
[`docs/adr/0004`](docs/adr/0004-idempotent-gate-evaluation-keyed-on-commit-sha.md).

## LLM usage is advisory-only

The Risk Scoring Agent calls an LLM (cheap-model-first: haiku drafts the
pass/fail narrative, sonnet is invoked only for genuine multi-finding
synthesis when two or more non-critical findings need weighing together,
and only if token budget remains) and the Waiver/Compliance Agent calls an
LLM to draft the compliance-report narrative. Neither output ever touches
`decision`, `requires_human_approval`, or `composite_score` — those are
pure arithmetic and rule evaluation. See
[`docs/adr/0005`](docs/adr/0005-llm-output-is-narrative-only.md).

## Supervisor routing

```
entry --(task_type)--> scan_aggregation | waiver_compliance
scan_aggregation --(missing/failed/stale required scanner)--> gate_decision
scan_aggregation --(all required scanners reported)--------> risk_scoring
risk_scoring --------------------------------------------> gate_decision
gate_decision --(decision == pending_approval)-------------> waiver_compliance --> END
gate_decision --(decision in allow, block)------------------------------------> END
waiver_compliance (sweep task) ------------------------------------------------> END
```

Each specialist node writes `state.next_agent`; `agents/supervisor.py::route`
is the only place that reads it to pick the outgoing edge
(`agents/graph.py`). Adding a fifth workflow means adding one node plus one
routing branch, not touching the other three specialists.

## Deployment topology

- **EKS** (`infrastructure/terraform/modules/eks`): the FastAPI service
  runs as a Deployment with HPA, PodDisruptionBudget, and a NetworkPolicy
  restricting egress to RDS, the scanner/VCS/Slack/LLM endpoints, and DNS.
- **RDS Postgres** (`infrastructure/terraform/modules/rds`), pgvector
  extension enabled: backs the LangGraph checkpointer schema, the
  policy/waiver-precedent RAG store, the gate-evaluation store, and the
  append-only audit log.
- **Secrets Manager + IRSA** (`infrastructure/terraform/modules/{secrets,iam}`):
  the pod's ServiceAccount assumes an IAM role directly (no long-lived AWS
  credentials mounted); the role is scoped to exactly the secrets this app
  needs.
- **ArgoCD** (`infrastructure/argocd/application.yaml`): automated
  sync + selfHeal against the Helm chart; CD pushes an image-tag bump to
  `values.yaml` as the deploy trigger.
- **Observability**: OpenTelemetry spans per LangGraph node
  (`observability/tracing.py`), Prometheus metrics
  (`observability/metrics.py`) rendered by
  `infrastructure/monitoring/grafana-dashboard.json`, alerting rules in
  `infrastructure/monitoring/prometheus-rules.yaml` linked to
  `docs/runbooks/`.
