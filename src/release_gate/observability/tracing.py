"""OpenTelemetry tracing: one span per gate-evaluation pipeline stage
(scan_aggregation, risk_scoring, gate_decision, waiver_compliance), so a
slow or fail-closed evaluation can be root-caused to a specific stage
(e.g. "scan_aggregation p95 spiked because the container scanner breaker
was open") without reading application logs line by line.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from contextlib import contextmanager

from opentelemetry import trace
from opentelemetry.trace import Span

logger = logging.getLogger(__name__)
_TRACER_NAME = "release_gate"
_tracer = trace.get_tracer(_TRACER_NAME)


def configure_tracing() -> None:
    from release_gate.config import get_settings

    settings = get_settings()
    if not settings.otel_traces_enabled:
        logger.info("OTel tracing disabled (OTEL_TRACES_ENABLED=false); using no-op tracer")
        return

    try:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(resource=Resource.create({"service.name": settings.service_name}))
        exporter = OTLPSpanExporter(endpoint=f"{settings.otel_exporter_otlp_endpoint}/v1/traces")
        provider.add_span_processor(BatchSpanProcessor(exporter))
        trace.set_tracer_provider(provider)
    except Exception:
        logger.exception("failed to configure OTel exporter; continuing with no-op tracer")


@contextmanager
def start_span(name: str) -> Iterator[Span]:
    with _tracer.start_as_current_span(f"release_gate.{name}") as span:
        yield span
