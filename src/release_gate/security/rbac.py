"""JWT-based RBAC for waiver-approval, policy-management, and
compliance-report endpoints.

Roles (least to most privileged):
  viewer          - read gate evaluations, waivers, compliance reports
  developer       - request a waiver (with justification); trigger a gate
                    re-evaluation
  security-lead   - approve/reject a waiver; everything developer can do
  admin           - write policy config; everything security-lead can do

Waiver APPROVAL specifically requires `security-lead` (or `admin`), not
merely "any authenticated role" -- see SECURITY.md "RBAC model" and
docs/adr/0001. This is deliberately a narrower gate than a typical
release-management override in the sibling ai-security-evals-guardrails
repo, because a waiver approval accepts live, unremediated vulnerability
risk into production.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated

import jwt
from fastapi import Depends, Header, HTTPException, status

from release_gate.config import Settings, get_settings

ROLE_HIERARCHY = ("viewer", "developer", "security-lead", "admin")
WAIVER_APPROVAL_ROLES = {"security-lead", "admin"}


@dataclass(frozen=True)
class Principal:
    subject: str
    roles: tuple[str, ...]

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_any_role(self, roles: set[str]) -> bool:
        return bool(set(self.roles) & roles)


class InsufficientRoleError(HTTPException):
    def __init__(self, required: set[str], actual: tuple[str, ...]) -> None:
        super().__init__(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"requires one of roles {sorted(required)}, principal has {list(actual)}",
        )


def decode_principal(token: str, settings: Settings) -> Principal:
    try:
        payload = jwt.decode(
            token, settings.jwt_signing_secret, algorithms=["HS256"], issuer=settings.jwt_issuer
        )
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail=f"invalid token: {exc}"
        ) from exc

    subject = payload.get("sub")
    roles = tuple(payload.get("roles", []))
    if not subject or not roles:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="token missing sub/roles claims"
        )
    return Principal(subject=subject, roles=roles)


def get_principal(
    authorization: Annotated[str | None, Header()] = None,
    settings: Settings = Depends(get_settings),
) -> Principal:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="missing bearer token")
    token = authorization.split(" ", 1)[1]
    return decode_principal(token, settings)


def require_any_role(allowed: set[str]):
    def _dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if not principal.has_any_role(allowed):
            raise InsufficientRoleError(allowed, principal.roles)
        return principal

    return _dependency


def issue_dev_token(subject: str, roles: tuple[str, ...], settings: Settings) -> str:
    """Dev/test convenience only -- production issues tokens via the org's
    identity provider, never this function (not imported by api/app.py)."""
    payload = {"sub": subject, "roles": list(roles), "iss": settings.jwt_issuer}
    return jwt.encode(payload, settings.jwt_signing_secret, algorithm="HS256")
