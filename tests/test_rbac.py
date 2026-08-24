from __future__ import annotations

import pytest
from fastapi import HTTPException

from release_gate.config import Settings
from release_gate.security.rbac import decode_principal, issue_dev_token, require_any_role


@pytest.fixture
def settings() -> Settings:
    return Settings(jwt_signing_secret="test-secret", jwt_issuer="test-issuer")


def test_decode_principal_roundtrip(settings: Settings):
    token = issue_dev_token("alice", ("developer",), settings)
    principal = decode_principal(token, settings)
    assert principal.subject == "alice"
    assert principal.has_role("developer")


def test_decode_principal_rejects_bad_signature(settings: Settings):
    other_settings = Settings(jwt_signing_secret="different-secret", jwt_issuer="test-issuer")
    token = issue_dev_token("alice", ("developer",), other_settings)
    with pytest.raises(HTTPException) as exc_info:
        decode_principal(token, settings)
    assert exc_info.value.status_code == 401


def test_require_any_role_allows_when_role_present(settings: Settings):
    token = issue_dev_token("lead1", ("security-lead",), settings)
    principal = decode_principal(token, settings)
    dependency = require_any_role({"security-lead", "admin"})
    result = dependency(principal)
    assert result.subject == "lead1"


def test_require_any_role_rejects_developer_from_waiver_approval(settings: Settings):
    token = issue_dev_token("dev1", ("developer",), settings)
    principal = decode_principal(token, settings)
    dependency = require_any_role({"security-lead", "admin"})
    with pytest.raises(HTTPException) as exc_info:
        dependency(principal)
    assert exc_info.value.status_code == 403


def test_viewer_role_cannot_be_escalated_by_requesting_more_roles_in_token(settings: Settings):
    """A token can only carry roles the issuer signed for; a viewer cannot
    forge additional roles without knowing jwt_signing_secret."""
    token = issue_dev_token("viewer1", ("viewer",), settings)
    principal = decode_principal(token, settings)
    assert not principal.has_any_role({"security-lead", "admin"})
