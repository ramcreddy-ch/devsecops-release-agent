"""Gate-evaluation webhook endpoint -- the product's actual integration
point: a consuming repo's CI pipeline POSTs here (see the example
`.github/workflows/release-gate-example.yml`) and treats the response's
`decision` (or the VCS status check this service posts back) as a required
status check gating merge/deploy.

Idempotent on (repo, commit_sha): a CI retry for the same commit returns
the cached evaluation instead of re-running the pipeline, re-posting a VCS
status check, or opening a duplicate waiver request -- see
docs/adr/0004-idempotent-gate-evaluation-keyed-on-commit-sha.md. The
`Idempotency-Key` header is accepted as an additional signal but
commit_sha is the primary key, since two different idempotency keys for
the literal same commit must still collapse to one evaluation.

Webhook signature verification (HMAC-SHA256, GitHub-style) defends
against a forged evaluation request for a commit the caller doesn't
control -- see security/webhook_verification.py and docs/THREAT_MODEL.md.
"""

from __future__ import annotations

from fastapi import APIRouter, Header, HTTPException, Request, status
from pydantic import BaseModel

from release_gate.agents.state import new_gate_evaluation_state
from release_gate.api.app_state import get_app_state
from release_gate.persistence.checkpointer import gate_thread_config
from release_gate.security.webhook_verification import verify_signature
from release_gate.tools.models import GateEvaluation

router = APIRouter(prefix="/v1/gate", tags=["gate"])


class GateEvaluateRequest(BaseModel):
    repo: str
    commit_sha: str
    service: str
    triggered_by: str = "ci-pipeline"


@router.post("/evaluate", response_model=GateEvaluation)
def evaluate(
    body: GateEvaluateRequest,
    request: Request,
    x_signature_256: str | None = Header(default=None),
) -> GateEvaluation:
    state = get_app_state()
    deps = state.deps
    settings = deps.settings

    if settings.environment != "development":
        raw_body = request.state.raw_body if hasattr(request.state, "raw_body") else b""
        if not verify_signature(raw_body, settings.vcs_webhook_secret, x_signature_256):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid webhook signature"
            )

    existing = deps.gate_evaluation_store.get_by_commit(body.repo, body.commit_sha)
    if existing is not None:
        return existing

    idempotency_key = f"{body.repo}:{body.commit_sha}"
    graph_state = new_gate_evaluation_state(
        repo=body.repo,
        commit_sha=body.commit_sha,
        service=body.service,
        idempotency_key=idempotency_key,
        triggered_by=body.triggered_by,
    )
    result = state.graph.invoke(graph_state, config=gate_thread_config(body.repo, body.commit_sha))
    evaluation: GateEvaluation = result["gate_evaluation"]
    return evaluation


@router.get("/evaluations/{repo:path}/{commit_sha}", response_model=GateEvaluation)
def get_evaluation(repo: str, commit_sha: str) -> GateEvaluation:
    deps = get_app_state().deps
    evaluation = deps.gate_evaluation_store.get_by_commit(repo, commit_sha)
    if evaluation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="no evaluation for commit"
        )
    return evaluation
