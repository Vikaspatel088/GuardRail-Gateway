"""Structured logging and audit persistence."""

import asyncio
import datetime
import json
import logging
import re
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from gateway.storage.models import RequestAudit

# Regular expressions for scrubbing potential secrets from logs
AUTH_HEADER_REGEX = re.compile(
    r"(Bearer\s+gr_live_[a-fA-F0-9]+|gr_live_[a-fA-F0-9]{64})", re.IGNORECASE
)
GENERIC_BEARER_REGEX = re.compile(r"Bearer\s+[\w\.\-]+", re.IGNORECASE)


class LogRedactionFilter(logging.Filter):
    """Filter that strips authorization headers and sensitive tokens from log messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = AUTH_HEADER_REGEX.sub("[REDACTED_API_KEY]", record.msg)
            record.msg = GENERIC_BEARER_REGEX.sub("Bearer [REDACTED]", record.msg)
        return True


class JSONFormatter(logging.Formatter):
    """Structured JSON formatter with request ID and ISO timestamps."""

    def format(self, record: logging.LogRecord) -> str:
        log_obj: dict[str, Any] = {
            "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "request_id"):
            log_obj["request_id"] = record.request_id
        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_obj)


def configure_logging(log_level: str = "INFO") -> None:
    """Configure structured JSON logging across all root and app handlers."""
    root_logger = logging.getLogger()
    root_logger.setLevel(log_level.upper())

    # Remove existing handlers to avoid duplicates
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)

    handler = logging.StreamHandler()
    handler.setFormatter(JSONFormatter())
    handler.addFilter(LogRedactionFilter())
    root_logger.addHandler(handler)


async def record_request_audit(
    session: AsyncSession,
    request_id: str,
    key_id: int | None,
    model: str,
    provider: str,
    status_code: int,
    decisions: dict[str, Any],
    injection_score: float | None,
    pii_counts: dict[str, int],
    cache_status: str,
    prompt_tokens: int,
    completion_tokens: int,
    cost_usd: float,
    latency_ms: float,
    overhead_ms: float,
    error_code: str | None = None,
) -> RequestAudit:
    """Persist request audit metadata. Strictly excludes raw prompt text."""
    audit_entry = RequestAudit(
        request_id=request_id,
        key_id=key_id,
        model=model,
        provider=provider,
        status_code=status_code,
        decisions=decisions,
        injection_score=injection_score,
        pii_counts=pii_counts,
        cache_status=cache_status,
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        cost_usd=cost_usd,
        latency_ms=latency_ms,
        overhead_ms=overhead_ms,
        error_code=error_code,
    )
    session.add(audit_entry)
    await session.commit()
    await session.refresh(audit_entry)

    # Broadcast event to live SSE dashboard subscribers
    try:
        from gateway.feed import TelemetryEvent, global_feed_broadcaster

        pipeline_dec = decisions.get("pipeline", [])
        primary_decision = (
            pipeline_dec[-1] if isinstance(pipeline_dec, list) and pipeline_dec else "allow"
        )

        asyncio.create_task(
            global_feed_broadcaster.broadcast(
                TelemetryEvent(
                    event_id=f"evt_{request_id}",
                    request_id=request_id,
                    key_prefix=decisions.get("key_prefix", "unknown"),
                    model=model,
                    decision=primary_decision,
                    status_code=status_code,
                    pii_detected=bool(pii_counts),
                    pii_types=list(pii_counts.keys()) if pii_counts else [],
                    injection_detected=bool(injection_score and injection_score > 0.5),
                    injection_confidence=float(injection_score or 0.0),
                    injection_reason="classifier" if injection_score else None,
                    latency_ms=round(latency_ms, 2),
                    overhead_ms=round(overhead_ms, 2),
                    tokens_prompt=prompt_tokens,
                    tokens_completion=completion_tokens,
                    estimated_cost_usd=cost_usd,
                )
            )
        )
    except Exception:
        pass

    return audit_entry
