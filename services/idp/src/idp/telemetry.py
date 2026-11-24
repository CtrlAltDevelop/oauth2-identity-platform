"""Optional OpenTelemetry tracing (spec §17.5): on when IDP_OTEL_ENDPOINT is set."""

from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor


def setup_tracing(app: FastAPI, endpoint: str) -> None:
    provider = TracerProvider(resource=Resource.create({"service.name": "idp"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=endpoint)))
    trace.set_tracer_provider(provider)
    # health and metrics are noise in a trace view; headers (tokens) are never recorded
    FastAPIInstrumentor.instrument_app(app, excluded_urls="healthz,readyz,metrics")
