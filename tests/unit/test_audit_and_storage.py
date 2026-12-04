"""Unit tests for storage and audit lifecycle operations."""

import logging

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.audit import (
    JSONFormatter,
    LogRedactionFilter,
    configure_logging,
    record_request_audit,
)
from gateway.storage.db import check_db_health, init_db
from gateway.storage.redis import check_redis_health, get_redis_client


@pytest.mark.asyncio
async def test_audit_json_formatter_and_redaction() -> None:
    """Verify JSONFormatter formats logs as JSON with request ID and redaction."""
    filter_ = LogRedactionFilter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname="test.py",
        lineno=10,
        msg="Calling with Bearer gr_live_1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
        args=(),
        exc_info=None,
    )
    record.request_id = "req_12345"
    filter_.filter(record)
    assert "[REDACTED_API_KEY]" in record.msg

    formatter = JSONFormatter()
    formatted = formatter.format(record)
    assert "req_12345" in formatted
    assert "[REDACTED_API_KEY]" in formatted

    # Test configure_logging
    configure_logging("DEBUG")


@pytest.mark.asyncio
async def test_audit_record_request_audit(db_session: AsyncSession) -> None:
    """Verify record_request_audit persists entry correctly."""
    entry = await record_request_audit(
        session=db_session,
        request_id="req_audit_test",
        key_id=None,
        model="gpt-4o",
        provider="primary",
        status_code=200,
        decisions={"auth": "ok"},
        injection_score=0.0,
        pii_counts={"EMAIL": 1},
        cache_status="miss",
        prompt_tokens=10,
        completion_tokens=20,
        cost_usd=0.0001,
        latency_ms=15.0,
        overhead_ms=1.5,
    )
    assert entry.id is not None
    assert entry.request_id == "req_audit_test"
    assert entry.prompt_tokens == 10


@pytest.mark.asyncio
async def test_db_health_and_lifecycle() -> None:
    """Verify check_db_health returns True and init_db runs safely."""
    healthy = await check_db_health()
    assert healthy is True
    await init_db()


@pytest.mark.asyncio
async def test_redis_health_and_lifecycle() -> None:
    """Verify Redis client retrieval, ping, and safe close."""
    client = await get_redis_client()
    assert client is not None
    healthy = await check_redis_health()
    assert healthy is True
