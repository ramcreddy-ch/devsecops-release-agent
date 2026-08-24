from __future__ import annotations

import pytest

from release_gate.agents.deps import AgentDeps, build_default_deps
from release_gate.config import Settings


@pytest.fixture
def settings() -> Settings:
    return Settings(llm_provider="fake", vcs_provider="fake", environment="test")


@pytest.fixture
def deps(settings: Settings) -> AgentDeps:
    return build_default_deps(settings)
