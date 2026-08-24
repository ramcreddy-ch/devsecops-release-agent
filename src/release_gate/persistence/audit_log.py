"""Append-only audit log of every gate decision and waiver action --
compliance evidence trail (SOC2/ISO-style) that the Waiver/Compliance
Agent reads back when generating a compliance report. In-memory here;
production backs this with an append-only Postgres table (no UPDATE/DELETE
grants on the service role -- see infrastructure/terraform/modules/rds and
SECURITY.md).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from release_gate.tools.models import AuditLogEntry, utcnow


class AuditLog:
    def __init__(self) -> None:
        self._entries: list[AuditLogEntry] = []

    def record(
        self,
        *,
        actor: str,
        actor_roles: tuple[str, ...],
        action: str,
        resource: str,
        detail: str = "",
        justification: str | None = None,
    ) -> AuditLogEntry:
        entry = AuditLogEntry(
            entry_id=str(uuid.uuid4()),
            actor=actor,
            actor_roles=actor_roles,
            action=action,
            resource=resource,
            detail=detail,
            justification=justification,
        )
        self._entries.append(entry)
        return entry

    def all_entries(self) -> list[AuditLogEntry]:
        return list(self._entries)

    def in_range(self, start: datetime, end: datetime) -> list[AuditLogEntry]:
        return [e for e in self._entries if start <= e.created_at <= end]

    def for_resource(self, resource: str) -> list[AuditLogEntry]:
        return [e for e in self._entries if e.resource == resource]

    def utcnow(self) -> datetime:
        return utcnow()
