"""HTTP-level integration tests against the FastAPI app using TestClient
and the in-process fake clients/deps (LLM_PROVIDER=fake, VCS_PROVIDER=fake
via .env.example defaults / environment isolation in create_app()).
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from release_gate.api.app import create_app
from release_gate.config import get_settings
from release_gate.security.rbac import issue_dev_token


@pytest.fixture
def client():
    get_settings.cache_clear()
    app = create_app()
    with TestClient(app) as c:
        yield c
    get_settings.cache_clear()


def _auth_header(roles: tuple[str, ...]) -> dict[str, str]:
    settings = get_settings()
    token = issue_dev_token("test-user", roles, settings)
    return {"Authorization": f"Bearer {token}"}


def test_healthz(client: TestClient):
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_metrics_endpoint_exposes_prometheus_text(client: TestClient):
    resp = client.get("/metrics")
    assert resp.status_code == 200
    assert "release_gate_evaluations_total" in resp.text


def test_gate_evaluate_clean_commit_allows(client: TestClient):
    resp = client.post(
        "/v1/gate/evaluate",
        json={"repo": "org/svc", "commit_sha": "api1", "service": "checkout-web"},
    )
    assert resp.status_code == 200
    assert resp.json()["decision"] == "allow"


def test_gate_evaluate_is_idempotent(client: TestClient):
    body = {"repo": "org/svc", "commit_sha": "api2", "service": "checkout-web"}
    first = client.post("/v1/gate/evaluate", json=body)
    second = client.post("/v1/gate/evaluate", json=body)
    assert first.json()["evaluation_id"] == second.json()["evaluation_id"]


def test_waiver_approval_requires_security_lead_role(client: TestClient):
    resp = client.post(
        "/v1/gate/evaluate",
        json={"repo": "org/svc", "commit_sha": "api3", "service": "payments-api"},
    )
    assert resp.status_code == 200

    request_resp = client.post(
        "/v1/waivers",
        json={
            "repo": "org/svc",
            "commit_sha": "nonexistent-finding-flow",
            "finding_id": "x",
            "justification": "test",
        },
        headers=_auth_header(("developer",)),
    )
    # No gate evaluation exists for this commit_sha, so this must 404 --
    # confirms the endpoint doesn't fabricate a waiver out of thin air.
    assert request_resp.status_code == 404

    approve_resp = client.post(
        "/v1/waivers/some-waiver-id/approve",
        json={"justification": "ok"},
        headers=_auth_header(("developer",)),
    )
    assert approve_resp.status_code == 403


def test_waiver_endpoints_require_authentication(client: TestClient):
    resp = client.get("/v1/waivers")
    assert resp.status_code == 200  # read is open in this demo; approval is not
    resp = client.post("/v1/waivers/x/approve", json={"justification": "ok"})
    assert resp.status_code == 401


def test_compliance_report_requires_authentication(client: TestClient):
    resp = client.get(
        "/v1/compliance/reports",
        params={"period_start": "2026-01-01T00:00:00Z", "period_end": "2026-02-01T00:00:00Z"},
    )
    assert resp.status_code == 401

    resp = client.get(
        "/v1/compliance/reports",
        params={"period_start": "2026-01-01T00:00:00Z", "period_end": "2026-02-01T00:00:00Z"},
        headers=_auth_header(("viewer",)),
    )
    assert resp.status_code == 200
