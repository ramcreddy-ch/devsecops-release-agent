# Interview Q&A

Design-decision questions this service's architecture is likely to prompt,
answered with pointers into the actual code/docs rather than generically.

---

**Q1. How do you guarantee a critical vulnerability can never be released, regardless of what an LLM or a human tries?**

Structurally, not by policy: `compute_gate_decision`
(`agents/gate_decision_agent.py`) checks for any critical-severity finding
before it ever calls the waiver-lookup function — the critical branch simply
doesn't receive a waiver-lookup callable as an argument, so there is no code
path where a waiver, forged or legitimate, could be consulted for a critical
finding. This is backed by a second, independent guard:
`WaiverStore.request_waiver` refuses to even construct a `Waiver` object for
a critical-severity finding. `tests/test_hard_block_regression.py` proves
both guards directly, including a test that hand-constructs a forged
"approved" waiver bypassing the store entirely, and a test with a
manipulated fake LLM client whose narrative explicitly argues to override
the block — both confirm the decision is unaffected, because the code
computing `decision` never reads either input in the first place. See
ADR-0001.

---

**Q2. How would you support emergency break-glass releases during an active incident, and what compensating controls exist?**

Not inside this service — see
`docs/runbooks/gate-service-down-break-glass.md`. Routine releases hard-block
on gate unavailability (no fail-open, consistent with ADR-0002's reasoning
extended to the gate itself). A genuine production incident's break-glass
path lives in the CI/deployment tooling (a repo admin's branch-protection
override, or a separately-audited emergency-deploy mechanism), authorized by
incident-command authority rather than release-engineering convenience, with
a mandatory same-day post-hoc audit that treats any finding the gate would
have caught as a required-remediation item, not a forgiven exception. This
keeps the emergency path genuinely exceptional and outside this service's
own trust boundary.

---

**Q3. What's your defense against a spoofed or forged scanner feed?**

Scanner clients are called directly by this service using credentials it
controls (`tools/*_client.py`); there is no code path where an external
party submits findings into a `ScannerReport`. The gate-evaluation webhook
accepts only `repo`/`commit_sha`/`service`, never findings themselves — this
service always fetches its own scan data. See `docs/THREAT_MODEL.md` §1. The
residual risk (a compromised scanner credential returning false negatives)
is out of this service's ability to independently verify without
cross-scanner correlation, tracked as a future improvement.

---

**Q4. Why does the gate fail closed on a missing scanner instead of just evaluating whatever findings did come back?**

Because a missing scanner provides zero signal about the commit in either
direction — unlike the sibling `ai-security-evals-guardrails` repo's
per-category fail-open, where a degraded LLM classifier still leaves an
independent rule-based scanner producing a real (if less nuanced) signal.
There's no equivalent second detector here for "does this commit have a
critical SCA vulnerability" that could stand in for a scanner that simply
didn't run. `all_required_reported=False` is checked before even the
critical-finding rule in `compute_gate_decision`, specifically so an
incomplete picture is never treated as a clean one. See ADR-0002.

---

**Q5. Why are waivers time-bounded instead of permanent once approved?**

Because a permanent waiver is a one-time decision that, absent a separate
compliance audit, never gets revisited — the vulnerability doesn't become
less real just because nobody's looking at it anymore. `Waiver.expires_at`
forces periodic re-justification: either the finding got remediated (the
common, desired path) or a human has to actively decide the original
justification still holds. `sweep_and_reevaluate`
(`agents/waiver_compliance_agent.py`) re-runs the exact same
`compute_gate_decision` function the original evaluation used, so an expired
waiver reverts its finding to blocking exactly as if the waiver had never
existed, not through some parallel "expiry" code path that could drift out
of sync with the primary decision logic. See ADR-0003.

---

**Q6. Why is waiver approval restricted to `security-lead`/`admin` specifically, not any authenticated role?**

Because approving a waiver means accepting live, unremediated vulnerability
risk into production — a materially higher-stakes decision than, say,
requesting one (which any `developer` can do, since a request is just a
proposal). This mirrors the RBAC design philosophy in
`ai-security-evals-guardrails` (its `ai-security-lead`-only accepted-risk
override), scoped even tighter here because there's no `admin`-level
escape hatch for critical findings at all — the role hierarchy has nothing
above `security-lead`/`admin` to escalate to for waiver approval because the
capability structurally doesn't extend to critical findings regardless of
role. See `SECURITY.md` "RBAC model."

---

**Q7. How is a retried CI webhook call protected against duplicate side effects?**

`(repo, commit_sha)` idempotency, not the caller-supplied `Idempotency-Key`
header — `api/routes/gate.py::evaluate` checks the evaluation store before
invoking the graph at all. This was a deliberate correction after a real
incident (`docs/incidents/2026-03-ci-retry-storm-duplicate-waiver-requests.md`):
header-based idempotency put correctness in the caller's retry-wrapper
behavior, and a CI tool that generated a fresh key per retry attempt (rather
than per logical request) produced five duplicate waiver requests for one
finding during a CI provider outage. Keying on the commit itself removes the
dependency on caller behavior entirely. See ADR-0004.

---

**Q8. Why does the LLM never influence `decision` or `requires_human_approval`, even indirectly?**

Because the text an LLM narrates over (finding titles, CVE descriptions,
package changelogs) is ultimately derived from external, sometimes
attacker-adjacent sources, and a decision boundary that reads LLM output
inherits every failure mode of the model producing it — prompt injection via
finding metadata being the sharpest example. `composite_score` and
`requires_human_approval` are computed by deterministic arithmetic in
`score_risk` before the LLM is ever called; the LLM call afterward populates
only a free-text `.narrative` field that nothing downstream reads as input.
`test_manipulative_llm_narrative_cannot_flip_the_decision` proves this with
a fake LLM client whose narrative explicitly argues to override a block. See
ADR-0005.

---

**Q9. How do you know the hard-block regression suite is actually catching regressions, not just passing vacuously?**

By direct construction: the critical-finding branch in
`compute_gate_decision` was temporarily disabled (short-circuited to never
fire), the hard-block regression suite was confirmed to fail — 8 tests
failed, spanning both `tests/test_hard_block_regression.py` and four golden
gate-evaluation scenarios in `evaluation/golden_gate_scenarios.yaml` that
exercise the same property from a different angle — and the original code
was restored and confirmed to pass again. The suite also asserts the
*specific* `reason == "critical_finding_hard_block"` value, not merely
`decision == "block"`, so a differently-broken implementation that happened
to block for the wrong reason (e.g., accidentally triggering
`fail_closed_missing_scanner`) wouldn't pass by accident.

---

**Q10. Why is `(repo, commit_sha)` the idempotency key instead of the PR number or CI run ID?**

Because `commit_sha` is the one identifier that is immutable, always present,
and already what the VCS status-check API itself keys on — a PR number
identifies an ever-changing sequence of commits, and a CI run ID identifies
one CI attempt, not one release-relevant artifact. This also gives the
system a natural answer for "the same commit reopened on a different PR": it
correctly reuses the existing evaluation, because it's evaluating the same
artifact, not the same PR.

---

**Q11. What stops a waiver approved for one context from silently covering a context it wasn't meant for?**

Nothing at the data-model level distinguishes environments — a `Waiver` is
scoped to `(repo, commit_sha, finding_id)`, full stop, which is correct for
its intended purpose (one waiver state per vulnerability-in-commit, not
duplicated per environment) but means an environment-specific exception
(e.g., "staging only") is only ever a claim in free-text justification, not
something the system enforces. This was a real near-miss
(`docs/incidents/2026-06-staging-waiver-tag-bug.md`) caught before any
production impact. The tracked structural fix is environment-qualified
service naming (`checkout-web-staging` vs. `checkout-web-prod`) rather than
relying on approver vigilance to catch an unenforceable claim.

---

**Q12. Why does the Risk Scoring Agent escalate to a stronger LLM model only sometimes?**

Cheap-model-first: the fast/cheap model always drafts the pass/fail
narrative first. The stronger model is only invoked, and only if token
budget remains (`observability/cost.py::TokenBudget`), when there are two or
more non-critical findings that genuinely need weighing together — a single
straightforward finding doesn't need multi-finding synthesis. This bounds
the extra cost/latency to the minority of evaluations that actually benefit,
and because neither model's output touches the decision (ADR-0005), the
escalation policy can be tuned purely for narrative quality/cost trade-offs
without any correctness risk.

---

**Q13. Why is the compliance-report endpoint not a LangGraph node?**

`generate_compliance_report` (`agents/waiver_compliance_agent.py`) is a
read-only aggregation over durable stores (the gate-evaluation store, the
waiver store) with no branching decision to make and no side effect to
checkpoint — routing it through the graph would add checkpoint-write
overhead for a query that has nothing to resume if interrupted (a failed
report generation is simply retried by the caller, same as any read
endpoint). This mirrors the general principle applied throughout this
system: checkpointing exists for genuinely multi-step, must-survive-restart
workflows, not for every operation that happens to touch the same stores.

---

**Q14. How would you extend this system with a fifth scanner category (e.g., IaC/Terraform scanning)?**

Add it to `REQUIRED_SCANNERS`, implement a client following the existing
`Protocol` pattern (`tools/sast_client.py` et al. as the template — a
`get_report(repo, commit_sha, service) -> ScannerReport` method, a `Fake*`
in-memory implementation for tests), and register it in
`scan_aggregation_agent.py::_SCANNER_ATTR` and `agents/deps.py`'s
`scanner_breakers`/`build_default_deps`. Nothing in `gate_decision_agent.py`
needs to change — it operates on the normalized `Finding` type regardless of
which scanner produced it, and the fail-closed/hard-block logic is scanner-
agnostic by construction.

---

**Q15. What's the actual difference between this repo's fail-closed posture and `ai-security-evals-guardrails`'s fail-open-for-low-risk posture — isn't inconsistency across a portfolio a problem?**

No — the difference tracks a real difference in the underlying decision.
That repo's guardrail check is a per-request, retryable, single-shot
decision where some categories (toxicity, mild PII) have a bounded,
correctable blast radius if missed once, which justifies availability
during a classifier outage for those categories specifically. A release
decision here has no equivalent low-stakes category — every one of the four
required scanner categories can independently be the only signal standing
between a shippable commit and a critical vulnerability reaching production,
and a wrong release decision is materially harder to undo than a single
missed chat turn (the commit is already merged, sometimes already deployed).
The two repos apply the same underlying principle — match the fail mode to
the actual cost of being wrong — to genuinely different risk profiles, which
is why they land on different defaults rather than a portfolio-wide
one-size-fits-all rule.
