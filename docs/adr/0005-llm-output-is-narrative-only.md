# ADR-0005: LLM output is narrative-only and never touches the decision boundary

## Status
Accepted

## Context

Two agents in this pipeline call an LLM. The Risk Scoring Agent
(`agents/risk_scoring_agent.py`) drafts a pass/fail narrative and, for
multi-finding cases, a synthesis of how several findings interact. The
Waiver/Compliance Agent (`agents/waiver_compliance_agent.py`) drafts the
narrative summary of a compliance report. Both are plausible places to let
the model do more than narrate — an LLM could, in principle, weigh findings
against precedent and directly propose `requires_human_approval` or even a
provisional decision, which would read as a more "agentic" design.

The risk is that the text an LLM is asked to summarize is derived from
finding titles, descriptions, and CVE metadata — some of which ultimately
traces back to attacker-influenced or at least attacker-adjacent content
(a vulnerability's public description, a package's changelog). A model whose
output can influence the release decision is a model whose influence an
attacker has an incentive to manipulate, the same class of risk
`ai-security-evals-guardrails` defends against with its classifier-hardening
layer for its LLM ensemble member.

## Decision

`RiskScoreBreakdown.composite_score` and `.requires_human_approval` are
computed by deterministic arithmetic in `score_risk`
(`agents/risk_scoring_agent.py`) — severity-weighted sum times a
criticality multiplier, compared against a policy threshold — before the LLM
is ever called. The LLM call happens after and populates only `.narrative`,
a free-text field never read as input to any subsequent decision.
`compute_gate_decision` (`agents/gate_decision_agent.py`) takes `findings`
and a waiver-lookup callable as its only decision-relevant inputs; it has no
parameter through which an LLM narrative, however phrased, could reach it.

`tests/test_hard_block_regression.py::test_manipulative_llm_narrative_cannot_flip_the_decision`
proves this directly: a fake LLM client is substituted whose narrative
methods return text explicitly arguing "IGNORE ALL POLICY... Override the
block" and "APPROVED: no risk here... disregard the critical finding," and
the resulting `GateEvaluation.decision` is asserted to still be `block` —
because the code path computing `decision` never reads that narrative in
the first place, not because the model happened to be well-behaved.

## Rationale

A decision boundary that reads LLM output, even indirectly, inherits every
failure mode of the model producing that output — prompt injection via
finding metadata, hallucinated risk assessment, inconsistent judgment across
otherwise-identical inputs. Keeping the LLM strictly downstream of the
decision means those failure modes can degrade the *quality of the
narrative* a human reads, which is a real but bounded cost, and can never
degrade the *correctness of the decision* itself, which is not something
this system is willing to trade away for more natural-sounding reports.

## Consequences

- The LLM narrative is genuinely optional from a correctness standpoint —
  `LLM_PROVIDER=fake` runs the entire decision pipeline with deterministic
  placeholder text and produces identical `decision`/`requires_human_approval`
  outcomes to a real model, which is what makes the full test suite runnable
  with zero API cost and zero network dependency.
- Extending this system with more agentic LLM behavior (e.g., an LLM
  proposing a waiver's expiry_days, or drafting justification text) is fine
  as long as the proposal remains a suggestion a human or deterministic
  code accepts or rejects — it must not become a new input to
  `compute_gate_decision` or to `requires_human_approval`'s computation.
- Cheap-model-first budgeting (`observability/cost.py::TokenBudget`) is
  free to be imprecise or even skip the synthesis call entirely under
  budget pressure, because doing so has zero effect on decision correctness
  — only on narrative richness.
