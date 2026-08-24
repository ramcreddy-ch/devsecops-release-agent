"""FastAPI application: gate-evaluation webhook, waiver lifecycle,
compliance reporting, health/metrics.

Uses an in-memory checkpointer by default; set
`RELEASE_GATE_USE_POSTGRES_CHECKPOINTER=1` (or run via the Helm chart,
which sets it) to use the durable Postgres checkpointer instead -- needed
in production because waiver-expiry-sweep re-evaluations and long-lived
approval workflows must survive a pod restart.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from release_gate.agents.deps import build_default_deps
from release_gate.agents.graph import build_release_gate_graph
from release_gate.api.app_state import AppState, get_app_state, set_app_state
from release_gate.api.routes import compliance, gate, health, waivers
from release_gate.config import get_settings
from release_gate.observability.tracing import configure_tracing
from release_gate.persistence.checkpointer import in_memory_checkpointer
from release_gate.rag.ingest import ingest_default_corpus

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_tracing()
    deps = build_default_deps()
    ingest_default_corpus(deps.rag_store)

    if os.getenv("RELEASE_GATE_USE_POSTGRES_CHECKPOINTER") == "1":
        from release_gate.persistence.checkpointer import postgres_checkpointer

        with postgres_checkpointer(deps.settings) as checkpointer:
            set_app_state(AppState(deps=deps, graph=build_release_gate_graph(deps, checkpointer)))
            yield
    else:
        checkpointer = in_memory_checkpointer()
        set_app_state(AppState(deps=deps, graph=build_release_gate_graph(deps, checkpointer)))
        yield

    set_app_state(None)


def create_app() -> FastAPI:
    settings = get_settings()
    logging.basicConfig(level=settings.log_level)

    app = FastAPI(title="DevSecOps Release Gate Agent", version="0.1.0", lifespan=lifespan)

    @app.middleware("http")
    async def _capture_raw_body(request: Request, call_next):
        request.state.raw_body = await request.body()
        return await call_next(request)

    app.include_router(health.router)
    app.include_router(gate.router)
    app.include_router(waivers.router)
    app.include_router(compliance.router)

    try:
        from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

        FastAPIInstrumentor.instrument_app(app)
    except Exception:
        logger.warning("OpenTelemetry FastAPI instrumentation unavailable; continuing without it")

    return app


app = create_app()

__all__ = ["app", "create_app", "get_app_state"]
