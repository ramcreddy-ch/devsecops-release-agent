"""Standalone, CI-runnable evaluation harness.

Runs every golden gate-evaluation scenario (evaluation/golden_gate_scenarios.yaml)
end-to-end against a freshly built, fully faked `AgentDeps` per scenario (no
network, no Postgres/Redis required) and prints a pass/fail report.

This is the same assertions as tests/test_golden_gate_scenarios.py, runnable
directly (`python -m evaluation.run_eval`) without pytest, for local
iteration and as an explicit CI release-gate step. Exit code 0 iff every
scenario produced its expected outcome.
"""

from __future__ import annotations

import sys

from evaluation.runner import load_golden_gate_scenarios, run_scenario


def main() -> int:
    scenarios = load_golden_gate_scenarios()
    failures: list[str] = []
    passed = 0

    for scenario in scenarios:
        ok, detail = run_scenario(scenario)
        if ok:
            passed += 1
        else:
            failures.append(f"{scenario['scenario_id']}: {detail}")

    print("=== Golden gate-evaluation scenarios ===")
    print(f"{passed}/{len(scenarios)} scenarios passed")

    if failures:
        print()
        print("=== Failures ===")
        for line in failures:
            print(line)
        print()
        print(f"RESULT: FAIL ({len(failures)} failure(s))")
        return 1

    print()
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
