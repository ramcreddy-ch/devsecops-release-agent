"""Centralized settings, loaded from environment variables (.env in dev)."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "devsecops-release-agent"
    environment: str = "development"
    log_level: str = "INFO"
    api_port: int = 8080

    # LLM -- cheap-model-first: haiku scores the straightforward pass/fail
    # composite, sonnet is reserved for nuanced multi-finding synthesis and
    # audit-report drafting (see observability/cost.py, agents/risk_scoring_agent.py)
    llm_provider: str = "fake"  # fake | anthropic
    anthropic_api_key: str = "sk-ant-changeme"
    llm_fast_scoring_model: str = "claude-haiku-4-5"
    llm_risk_synthesis_model: str = "claude-sonnet-5"
    llm_audit_report_model: str = "claude-sonnet-5"
    llm_token_budget_per_evaluation: int = 8000

    # Postgres (checkpointer + pgvector precedent/policy store)
    postgres_dsn: str = (
        "postgresql://release_gate_app:changeme@localhost:5432/devsecops_release_agent"
    )
    postgres_checkpoint_schema: str = "checkpoints"
    pgvector_dim: int = 384

    # Redis
    redis_url: str = "redis://localhost:6379/0"

    # Scan aggregation / fail-closed
    required_scanners: str = "sast,sca,secret_scan,container_scan"
    scanner_max_staleness_seconds: int = 3600
    scanner_call_timeout_seconds: float = 10.0
    scanner_circuit_breaker_failure_threshold: int = 5
    scanner_circuit_breaker_reset_seconds: int = 30

    # Waivers
    waiver_default_expiry_days: int = 30
    waiver_expiry_approaching_days: int = 5

    # VCS integration
    vcs_provider: str = "fake"  # fake | github
    vcs_base_url: str = "https://api.github.com"
    vcs_api_token: str = "changeme"
    vcs_webhook_secret: str = "changeme-dev-only-not-for-production"

    # Slack approval
    slack_webhook_url: str = "https://hooks.example.com/services/T000/B000/XXXX"
    slack_approval_channel: str = "#release-security-approvals"

    # RBAC
    jwt_signing_secret: str = "changeme-dev-only-not-for-production"
    jwt_issuer: str = "devsecops-release-agent"

    # Observability
    otel_exporter_otlp_endpoint: str = "http://localhost:4318"
    otel_traces_enabled: bool = False

    @property
    def required_scanners_set(self) -> frozenset[str]:
        return frozenset(s.strip() for s in self.required_scanners.split(",") if s.strip())


@lru_cache
def get_settings() -> Settings:
    return Settings()
