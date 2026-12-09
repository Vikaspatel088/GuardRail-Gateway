"""Structured logging and audit persistence."""

import asyncio
import datetime
import json
import logging
import re
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from gateway.config import settings
from gateway.storage.models import RequestAudit

logger = logging.getLogger(__name__)

# Regular expressions for scrubbing potential secrets and sensitive URLs from logs
AUTH_HEADER_REGEX = re.compile(
    r"(Bearer\s+gr_live_[a-zA-Z0-9_-]+|gr_live_[a-zA-Z0-9_-]{12,})", re.IGNORECASE
)
PROVIDER_SECRET_REGEX = re.compile(
    r"\b(?:sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{16,}|github_pat_[a-zA-Z0-9_]{20,}|AKIA[0-9A-Z]{16})\b"
)
GENERIC_BEARER_REGEX = re.compile(r"Bearer\s+[\w\.\-~+/=]+", re.IGNORECASE)
URL_CREDENTIALS_REGEX = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s:@/]+):([^\s@/]+)@")
URL_QUERY_SECRET_REGEX = re.compile(
    r"([?&](?:token|admin_token|access_token|api_key|apikey|key|secret|password|authorization)=)([^&\s'\"]+)",
    re.IGNORECASE,
)

_LOG_PII_DETECTOR: Any = None


def _get_log_pii_detector() -> Any:
    global _LOG_PII_DETECTOR
    if _LOG_PII_DETECTOR is None:
        from gateway.detectors.pii_rules import PIIRuleDetector

        _LOG_PII_DETECTOR = PIIRuleDetector()
    return _LOG_PII_DETECTOR


def _scrub_secret_text(text: str) -> str:
    """Redact API keys, provider secrets, credentialed URLs, Bearer tokens, and raw PII."""
    scrubbed = AUTH_HEADER_REGEX.sub("[REDACTED_API_KEY]", text)
    scrubbed = PROVIDER_SECRET_REGEX.sub("[REDACTED_SECRET]", scrubbed)
    scrubbed = URL_CREDENTIALS_REGEX.sub(r"\1[REDACTED_CREDENTIALS]@", scrubbed)
    scrubbed = URL_QUERY_SECRET_REGEX.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = GENERIC_BEARER_REGEX.sub("Bearer [REDACTED]", scrubbed)

    # Scrub structured PII (email, phone, Aadhaar, PAN, credit card, secrets) from bounded log text
    scan_target = scrubbed[:64_000]
    detector = _get_log_pii_detector()
    matches = detector.find_matches(scan_target)
    if matches:
        parts: list[str] = []
        cursor = 0
        for m in matches:
            parts.append(scan_target[cursor : m.norm_start])
            parts.append(f"[REDACTED_{m.pii_type.upper()}]")
            cursor = m.norm_end
        parts.append(scan_target[cursor:])
        scrubbed = "".join(parts) + scrubbed[len(scan_target) :]

    return scrubbed


def _scrub_log_value(val: Any) -> Any:
    if isinstance(val, str):
        return _scrub_secret_text(val)
    if isinstance(val, tuple):
        return tuple(_scrub_log_value(item) for item in val)
    if isinstance(val, list):
        return [_scrub_log_value(item) for item in val]
    if isinstance(val, dict):
        return {k: _scrub_log_value(v) for k, v in val.items()}
    return val


class LogRedactionFilter(logging.Filter):
    """Filter that strips authorization headers and sensitive tokens from log messages and args."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = _scrub_secret_text(record.msg)
        if record.args:
            record.args = _scrub_log_value(record.args)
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
            log_obj["exception"] = _scrub_secret_text(self.formatException(record.exc_info))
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
        if not isinstance(pipeline_dec, list):
            pipeline_dec = []

        if status_code == 429:
            primary_decision = (
                "budget_exceeded"
                if (error_code == "monthly_budget_exceeded" or "blocked_budget" in pipeline_dec)
                else "rate_limited"
            )
        elif status_code in (400, 403):
            primary_decision = "block"
        elif (
            status_code >= 500
            or status_code == 499
            or error_code in ("stream_error", "upstream_timeout", "client_disconnected")
        ):
            primary_decision = "error"
        elif cache_status == "hit" or "cache_hit" in pipeline_dec:
            primary_decision = "cached"
        elif "injection_flagged" in pipeline_dec:
            primary_decision = "flagged"
        else:
            primary_decision = "allow"

        inj_detected = bool(
            injection_score is not None and injection_score >= settings.classifier_threshold
        )
        inj_reason = decisions.get("injection_reason") if isinstance(decisions, dict) else None
        if inj_detected and not inj_reason:
            inj_reason = (
                "blocked"
                if (injection_score or 0.0) >= settings.classifier_threshold_block
                else "flagged"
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
                    injection_detected=inj_detected,
                    injection_confidence=float(injection_score)
                    if injection_score is not None
                    else None,
                    injection_reason=inj_reason,
                    latency_ms=round(latency_ms, 2),
                    overhead_ms=round(overhead_ms, 2),
                    tokens_prompt=prompt_tokens,
                    tokens_completion=completion_tokens,
                    estimated_cost_usd=cost_usd,
                )
            )
        )
    except Exception as exc:
        logger.debug("Live telemetry broadcast skipped: %s", exc)

    return audit_entry
