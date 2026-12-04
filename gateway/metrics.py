"""Prometheus metrics instrumentation for GuardRail Gateway."""

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

# Request counters
REQUESTS_TOTAL = Counter(
    "guardrail_requests_total",
    "Total requests processed by the gateway",
    ["status_code", "key_prefix", "provider", "decision"],
)

# Latency histograms (seconds)
LATENCY_TOTAL = Histogram(
    "guardrail_request_duration_seconds",
    "Total round-trip latency experienced by client",
    buckets=[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0],
)

LATENCY_OVERHEAD = Histogram(
    "guardrail_overhead_duration_seconds",
    "Gateway internal processing overhead (excluding upstream provider)",
    buckets=[0.0005, 0.001, 0.002, 0.005, 0.01, 0.02, 0.05],
)

# Caching and budget counters
CACHE_HITS_TOTAL = Counter(
    "guardrail_cache_hits_total",
    "Total exact and semantic cache hits",
)

CACHE_MISSES_TOTAL = Counter(
    "guardrail_cache_misses_total",
    "Total cache misses",
)

COST_SAVED_USD_TOTAL = Counter(
    "guardrail_cost_saved_usd_total",
    "Estimated USD saved from cache hits",
)

TOKENS_SAVED_TOTAL = Counter(
    "guardrail_tokens_saved_total",
    "Total tokens saved from cache hits",
)

# Resilience & Circuit Breaker metrics
CIRCUIT_BREAKER_STATE = Gauge(
    "guardrail_circuit_breaker_state",
    "Current circuit breaker state (0: closed, 1: open, 2: half_open)",
    ["provider"],
)

RETRIES_TOTAL = Counter(
    "guardrail_provider_retries_total",
    "Total retry attempts dispatched to provider",
    ["provider"],
)

FALLBACK_TOTAL = Counter(
    "guardrail_provider_fallback_total",
    "Total requests failed over to secondary provider",
    ["primary_provider", "fallback_provider"],
)


def export_metrics() -> tuple[bytes, str]:
    """Generate Prometheus exposition text format bytes and content type."""
    return generate_latest(), CONTENT_TYPE_LATEST
