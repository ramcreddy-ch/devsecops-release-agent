from __future__ import annotations

import pytest

from release_gate.tools.policy_engine import PolicyEngine


@pytest.fixture
def engine() -> PolicyEngine:
    return PolicyEngine.from_path()


def test_resolve_default_service(engine: PolicyEngine):
    policy = engine.resolve_for_service("some-unconfigured-service")
    assert policy.business_criticality == "standard"
    assert policy.criticality_multiplier == 1.0


def test_resolve_applies_service_override(engine: PolicyEngine):
    policy = engine.resolve_for_service("payments-api")
    assert policy.business_criticality == "critical"
    assert policy.criticality_multiplier == 2.0
    assert policy.require_approval_score_threshold == 2.0


def test_non_overridden_service_inherits_default_weights(engine: PolicyEngine):
    default_policy = engine.resolve_for_service("default")
    override_policy = engine.resolve_for_service("checkout-web")
    assert override_policy.severity_weights == default_policy.severity_weights


def test_validate_default_policy_has_no_errors(engine: PolicyEngine):
    assert engine.validate() == []


def test_validate_catches_missing_severity():
    broken = PolicyEngine.from_yaml_text(
        """
version: 1
default:
  severity_weights: {info: 0, low: 1, medium: 4, high: 9}
  business_criticality: standard
  criticality_multipliers: {low: 0.75, standard: 1.0, high: 1.5, critical: 2.0}
  require_approval_score_threshold: 4.0
"""
    )
    errors = broken.validate()
    assert any("critical" in e for e in errors)


def test_validate_catches_negative_weight():
    broken = PolicyEngine.from_yaml_text(
        """
version: 1
default:
  severity_weights: {info: 0, low: 1, medium: 4, high: 9, critical: -1}
  business_criticality: standard
  criticality_multipliers: {low: 0.75, standard: 1.0, high: 1.5, critical: 2.0}
  require_approval_score_threshold: 4.0
"""
    )
    errors = broken.validate()
    assert any("invalid weight" in e for e in errors)


def test_validate_catches_missing_default_block():
    broken = PolicyEngine.from_yaml_text("version: 1\n")
    assert broken.validate() == ["missing 'default' policy block"]
