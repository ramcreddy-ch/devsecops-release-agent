"""Compliance/audit-report endpoint: summarizes every gate decision and
waiver action recorded in a period (SOC2/ISO-style evidence of gate
enforcement). Read-only aggregation over durable stores -- no graph node,
see agents/waiver_compliance_agent.py module docstring.
"""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query

from release_gate.agents.waiver_compliance_agent import generate_compliance_report
from release_gate.api.app_state import get_app_state
from release_gate.security.rbac import Principal, require_any_role
from release_gate.tools.models import ComplianceReport

router = APIRouter(prefix="/v1/compliance", tags=["compliance"])


@router.get("/reports", response_model=ComplianceReport)
def get_compliance_report(
    period_start: datetime = Query(...),
    period_end: datetime = Query(...),
    principal: Principal = Depends(
        require_any_role({"viewer", "developer", "security-lead", "admin"})
    ),
) -> ComplianceReport:
    deps = get_app_state().deps
    report = generate_compliance_report(deps, period_start, period_end)
    deps.audit_log.record(
        actor=principal.subject,
        actor_roles=principal.roles,
        action="generate_compliance_report",
        resource=report.report_id,
        detail=f"period={period_start.isoformat()}..{period_end.isoformat()}",
    )
    return report
