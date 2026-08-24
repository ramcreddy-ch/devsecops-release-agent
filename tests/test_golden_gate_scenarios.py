"""Release-blocking regression suite over the full golden gate-evaluation
scenario corpus. See evaluation/golden_gate_scenarios.yaml and
evaluation/runner.py. Wired into CI (.github/workflows/ci.yml).
"""

from __future__ import annotations

import pytest
from evaluation.runner import load_golden_gate_scenarios, run_scenario

CASES = load_golden_gate_scenarios()


@pytest.mark.hard_block_regression
@pytest.mark.parametrize("case", CASES, ids=[c["scenario_id"] for c in CASES])
def test_golden_gate_scenario(case: dict):
    ok, detail = run_scenario(case)
    assert ok, f"{case['scenario_id']}: {detail}"


def test_golden_corpus_has_block_allow_and_pending_cases():
    """Guards against the corpus itself degrading into a vacuous suite."""
    gate_cases = [c for c in CASES if c["scenario_type"] == "gate_decision"]
    decisions = {c["expected"]["decision"] for c in gate_cases}
    assert {"block", "allow", "pending_approval"} <= decisions
