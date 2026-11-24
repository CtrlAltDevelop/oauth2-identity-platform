"""Prometheus metrics (spec §17.3). Labels are bounded: route templates, never raw paths or ids."""

from prometheus_client import Counter, Histogram

HTTP_REQUESTS = Counter("idp_http_requests_total", "HTTP requests", ["method", "route", "status"])
HTTP_LATENCY = Histogram(
    "idp_http_request_seconds",
    "HTTP request latency",
    ["route"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5),
)
TOKENS_ISSUED = Counter("idp_tokens_issued_total", "Access tokens issued", ["grant"])
OAUTH_ERRORS = Counter("idp_oauth_errors_total", "OAuth error responses", ["error"])
LOGINS = Counter("idp_logins_total", "Sign-in attempts", ["outcome"])
SECURITY_EVENTS = Counter("idp_security_events_total", "Security signals", ["event"])
