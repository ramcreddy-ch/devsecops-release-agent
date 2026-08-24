"""YAML-based policy engine for the composite risk score: per-service
severity weights, business-criticality multiplier, and the
require-human-approval threshold. Kept separate from the agents so policy
logic is unit-testable in isolation from LangGraph wiring
(tests/test_policy_engine.py).

Deliberately does NOT expose any way to configure the critical hard-block
rule -- there is no `critical` entry to override in a way that disables
blocking. See agents/gate_decision_agent.py and docs/adr/0001.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from release_gate.tools.models import BusinessCriticality, Severity

DEFAULT_POLICY_PATH = Path(__file__).parent.parent / "policy" / "default_policy.yaml"


@dataclass(frozen=True)
class ResolvedPolicy:
    service: str
    version: int
    severity_weights: dict[Severity, float]
    business_criticality: BusinessCriticality
    criticality_multiplier: float
    require_approval_score_threshold: float
    waiver_default_expiry_days: int


class PolicyEngine:
    def __init__(self, raw_document: dict[str, Any]) -> None:
        self._raw = raw_document

    @classmethod
    def from_path(cls, path: Path = DEFAULT_POLICY_PATH) -> PolicyEngine:
        return cls(yaml.safe_load(path.read_text(encoding="utf-8")))

    @classmethod
    def from_yaml_text(cls, text: str) -> PolicyEngine:
        return cls(yaml.safe_load(text))

    @property
    def raw_document(self) -> dict[str, Any]:
        return self._raw

    def resolve_for_service(self, service: str) -> ResolvedPolicy:
        default = self._raw["default"]
        override = self._raw.get("service_overrides", {}).get(service, {})
        merged = _deep_merge(default, override)

        criticality: BusinessCriticality = merged.get("business_criticality", "standard")
        multiplier = float(merged["criticality_multipliers"][criticality])

        return ResolvedPolicy(
            service=service,
            version=int(self._raw.get("version", 1)),
            severity_weights={k: float(v) for k, v in merged["severity_weights"].items()},
            business_criticality=criticality,
            criticality_multiplier=multiplier,
            require_approval_score_threshold=float(merged["require_approval_score_threshold"]),
            waiver_default_expiry_days=int(merged.get("waiver_default_expiry_days", 30)),
        )

    def validate(self) -> list[str]:
        """Structural validation used by the RBAC-protected policy-update
        endpoint before a new policy document is accepted. Catches the
        class of misconfiguration where `critical` is silently dropped from
        `severity_weights` -- which would make the composite score
        undercount critical findings for approval-routing purposes (it does
        NOT affect the hard-block rule itself, which never reads this
        file -- see agents/gate_decision_agent.py)."""
        errors: list[str] = []
        required_severities = {"info", "low", "medium", "high", "critical"}
        default = self._raw.get("default")
        if not default:
            return ["missing 'default' policy block"]

        weights = default.get("severity_weights", {})
        missing = required_severities - set(weights.keys())
        if missing:
            errors.append(f"default policy is missing required severities: {sorted(missing)}")

        for sev, weight in weights.items():
            if not isinstance(weight, int | float) or weight < 0:
                errors.append(f"severity '{sev}' has invalid weight: {weight}")

        threshold = default.get("require_approval_score_threshold")
        if threshold is None or float(threshold) < 0:
            errors.append(f"invalid require_approval_score_threshold: {threshold}")

        return errors


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result
