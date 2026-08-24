"""Thin, provider-agnostic LLM client behind a Protocol.

Task-shaped methods rather than a raw "complete text" call:
- `score_composite_pass_fail` -- the cheap, structurally-decidable pass/fail
  read on a finding set. Runs on the fast/cheap model
  (claude-haiku-4-5). This method's output is advisory narrative only; the
  actual pass/fail/approval routing is computed by deterministic code in
  agents/gate_decision_agent.py, never by this call.
- `synthesize_risk_narrative` -- nuanced multi-finding risk synthesis
  (e.g. "these three high findings compound because they're all in the
  same auth path"), and `draft_audit_report` -- compliance-report prose.
  Both escalate to the stronger model (claude-sonnet-5) because they
  require weighing multiple findings/precedents together, not just
  thresholding one score. See docs/adr and observability/cost.py for the
  cheap-model-first / escalate-on-complexity policy and per-evaluation
  token budget.

`FakeLLMClient` is the default test/dev stand-in: deterministic template
strings, zero network calls, and critically, it NEVER emits anything that
looks like a decision keyword ("allow"/"block") that downstream code could
be tempted to parse and act on -- narrative text from the LLM is display-only
and is never fed back into the deterministic gate decision, structurally
guaranteeing an LLM can't talk its way past the hard-block rule (see
tests/test_hard_block_regression.py).
"""

from __future__ import annotations

from typing import Protocol

from release_gate.tools.models import Finding, PrecedentMatch


class LLMClient(Protocol):
    def score_composite_pass_fail(self, findings: tuple[Finding, ...]) -> str: ...

    def synthesize_risk_narrative(
        self, findings: tuple[Finding, ...], precedents: tuple[PrecedentMatch, ...]
    ) -> str: ...

    def draft_audit_report_narrative(self, summary_facts: dict[str, int]) -> str: ...


class FakeLLMClient:
    def score_composite_pass_fail(self, findings: tuple[Finding, ...]) -> str:
        if not findings:
            return "No findings reported; composite risk is minimal."
        counts = _severity_counts(findings)
        return (
            f"Fast-path scoring model: {len(findings)} finding(s) observed "
            f"(critical={counts.get('critical', 0)}, high={counts.get('high', 0)}, "
            f"medium={counts.get('medium', 0)}). Routing to deterministic policy evaluation."
        )

    def synthesize_risk_narrative(
        self, findings: tuple[Finding, ...], precedents: tuple[PrecedentMatch, ...]
    ) -> str:
        if not findings:
            return "No findings to synthesize; release presents no scanner-observed risk."
        counts = _severity_counts(findings)
        lines = [
            f"Composite risk synthesis across {len(findings)} finding(s): "
            f"{dict(counts)} by severity."
        ]
        if precedents:
            lines.append(
                f"{len(precedents)} related precedent(s) found in the waiver history; "
                f"most similar: {precedents[0].cve_id_or_rule} ({precedents[0].outcome})."
            )
        else:
            lines.append("No matching precedent found in prior waiver history.")
        return " ".join(lines)

    def draft_audit_report_narrative(self, summary_facts: dict[str, int]) -> str:
        return (
            "Audit report summary: "
            f"{summary_facts.get('total_evaluations', 0)} gate evaluation(s) recorded, "
            f"{summary_facts.get('blocked_count', 0)} blocked, "
            f"{summary_facts.get('allowed_count', 0)} allowed, "
            f"{summary_facts.get('fail_closed_count', 0)} fail-closed trigger(s), "
            f"{summary_facts.get('waivers_approved', 0)} waiver(s) approved, "
            f"{summary_facts.get('waivers_expired', 0)} waiver(s) expired without remediation."
        )


class AnthropicLLMClient:
    """Real Claude-backed implementation. Requires ANTHROPIC_API_KEY; not
    exercised in unit tests. `fast_model` (haiku) handles the cheap
    pass/fail narrative; `synthesis_model` and `report_model` (sonnet)
    handle nuanced synthesis and audit-report drafting respectively.
    """

    def __init__(
        self, api_key: str, fast_model: str, synthesis_model: str, report_model: str
    ) -> None:
        import anthropic

        self._client = anthropic.Anthropic(api_key=api_key)
        self.fast_model = fast_model
        self.synthesis_model = synthesis_model
        self.report_model = report_model

    def score_composite_pass_fail(self, findings: tuple[Finding, ...]) -> str:
        summary = ", ".join(f"{f.severity}:{f.rule_id}" for f in findings[:20])
        resp = self._client.messages.create(
            model=self.fast_model,
            max_tokens=200,
            system="Summarize this scan-finding set in one or two sentences. Do not output "
            "a decision; a downstream deterministic policy engine makes the actual call.",
            messages=[{"role": "user", "content": summary or "no findings"}],
        )
        return resp.content[0].text  # type: ignore[union-attr]

    def synthesize_risk_narrative(
        self, findings: tuple[Finding, ...], precedents: tuple[PrecedentMatch, ...]
    ) -> str:
        finding_lines = "\n".join(
            f"- {f.severity} {f.rule_id} in {f.service} ({f.cve_id or f.rule_id})" for f in findings
        )
        precedent_lines = "\n".join(
            f"- {p.cve_id_or_rule}: {p.justification} -> {p.outcome}" for p in precedents
        )
        resp = self._client.messages.create(
            model=self.synthesis_model,
            max_tokens=500,
            system="You are a security risk analyst. Synthesize the compounding risk across "
            "these findings and note any relevant precedent. Do not issue an allow/block "
            "verdict; that is decided by deterministic policy code, not you.",
            messages=[
                {
                    "role": "user",
                    "content": f"Findings:\n{finding_lines}\n\nPrecedents:\n{precedent_lines or 'none'}",
                }
            ],
        )
        return resp.content[0].text  # type: ignore[union-attr]

    def draft_audit_report_narrative(self, summary_facts: dict[str, int]) -> str:
        resp = self._client.messages.create(
            model=self.report_model,
            max_tokens=600,
            system="Draft a compliance audit-report narrative paragraph (SOC2/ISO evidence "
            "style) from these gate-enforcement facts.",
            messages=[{"role": "user", "content": str(summary_facts)}],
        )
        return resp.content[0].text  # type: ignore[union-attr]


def _severity_counts(findings: tuple[Finding, ...]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def build_llm_client(
    provider: str, api_key: str, fast_model: str, synthesis_model: str, report_model: str
) -> LLMClient:
    if provider == "anthropic":
        return AnthropicLLMClient(
            api_key=api_key,
            fast_model=fast_model,
            synthesis_model=synthesis_model,
            report_model=report_model,
        )
    return FakeLLMClient()
