"""Dependency container threaded through every graph node and API route.
One place to see (and fake, in tests) everything an agent can reach:
scanner clients, VCS/Slack clients, stores, the RAG index, the LLM client,
and policy. Mirrors the sibling repos' AgentDeps pattern.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from release_gate.config import Settings, get_settings
from release_gate.persistence.audit_log import AuditLog
from release_gate.persistence.gate_evaluation_store import (
    GateEvaluationStore,
    InMemoryGateEvaluationStore,
)
from release_gate.persistence.waiver_store import InMemoryWaiverStore, WaiverStore
from release_gate.rag.vector_store import InMemoryRAGStore, RAGStore
from release_gate.security.circuit_breaker import CircuitBreaker
from release_gate.tools.container_scanner_client import (
    ContainerScannerClient,
    FakeContainerScannerClient,
)
from release_gate.tools.llm_client import LLMClient, build_llm_client
from release_gate.tools.policy_engine import PolicyEngine
from release_gate.tools.sast_client import FakeSASTClient, SASTClient
from release_gate.tools.sca_client import FakeSCAClient, SCAClient
from release_gate.tools.secret_scanner_client import FakeSecretScannerClient, SecretScannerClient
from release_gate.tools.slack_client import FakeSlackApprovalClient, SlackApprovalClient
from release_gate.tools.vcs_client import FakeVCSClient, VCSClient


@dataclass
class AgentDeps:
    settings: Settings

    sast_client: SASTClient
    sca_client: SCAClient
    secret_scanner_client: SecretScannerClient
    container_scanner_client: ContainerScannerClient
    vcs_client: VCSClient
    slack_client: SlackApprovalClient

    waiver_store: WaiverStore
    gate_evaluation_store: GateEvaluationStore
    audit_log: AuditLog
    rag_store: RAGStore

    policy_engine: PolicyEngine
    llm_client: LLMClient

    scanner_breakers: dict[str, CircuitBreaker] = field(default_factory=dict)


def build_default_deps(settings: Settings | None = None) -> AgentDeps:
    settings = settings or get_settings()

    breaker_kwargs = {
        "failure_threshold": settings.scanner_circuit_breaker_failure_threshold,
        "reset_seconds": settings.scanner_circuit_breaker_reset_seconds,
    }
    scanner_breakers = {
        "sast": CircuitBreaker(**breaker_kwargs),
        "sca": CircuitBreaker(**breaker_kwargs),
        "secret_scan": CircuitBreaker(**breaker_kwargs),
        "container_scan": CircuitBreaker(**breaker_kwargs),
        "vcs": CircuitBreaker(**breaker_kwargs),
    }

    return AgentDeps(
        settings=settings,
        sast_client=FakeSASTClient(),
        sca_client=FakeSCAClient(),
        secret_scanner_client=FakeSecretScannerClient(),
        container_scanner_client=FakeContainerScannerClient(),
        vcs_client=FakeVCSClient(),
        slack_client=FakeSlackApprovalClient(),
        waiver_store=InMemoryWaiverStore(),
        gate_evaluation_store=InMemoryGateEvaluationStore(),
        audit_log=AuditLog(),
        rag_store=InMemoryRAGStore(),
        policy_engine=PolicyEngine.from_path(),
        llm_client=build_llm_client(
            provider=settings.llm_provider,
            api_key=settings.anthropic_api_key,
            fast_model=settings.llm_fast_scoring_model,
            synthesis_model=settings.llm_risk_synthesis_model,
            report_model=settings.llm_audit_report_model,
        ),
        scanner_breakers=scanner_breakers,
    )
