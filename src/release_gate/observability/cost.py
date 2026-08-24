"""Per-evaluation token budget tracking. Cheap-model-first: the fast
pass/fail narrative (haiku) is charged against the budget first; the
stronger model (sonnet) is only invoked for nuanced synthesis when the
composite score crosses the approval threshold or the audit-report
endpoint is called, and only if budget remains -- see
agents/risk_scoring_agent.py.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class TokenBudget:
    budget: int
    spent: int = field(default=0, init=False)
    spend_log: list[tuple[str, int]] = field(default_factory=list, init=False)

    def remaining(self) -> int:
        return max(0, self.budget - self.spent)

    def has_budget_for(self, estimated_tokens: int) -> bool:
        return self.remaining() >= estimated_tokens

    def record(self, label: str, tokens: int) -> None:
        self.spent += tokens
        self.spend_log.append((label, tokens))


def estimate_tokens(text: str) -> int:
    """Rough char/4 heuristic -- good enough for a pre-call budget check;
    not billing-accurate."""
    return max(1, len(text) // 4)
