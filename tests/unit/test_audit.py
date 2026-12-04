"""Unit tests for audit logging, privacy guarantees, and log redaction filters."""

import logging

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.audit import LogRedactionFilter, record_request_audit
from gateway.storage.models import ApiKey, RequestAudit


def test_log_redaction_filter_removes_api_keys() -> None:
    """LogRedactionFilter must scrub raw API keys and Bearer tokens from log messages."""
    filter_instance = LogRedactionFilter()
    sample_key = "gr_live_" + "d" * 64

    record = logging.LogRecord(
        name="test_logger",
        level=logging.INFO,
        pathname="",
        lineno=0,
        msg=f"Client authenticated with key {sample_key} and header Bearer {sample_key}",
        args=(),
        exc_info=None,
    )

    filter_instance.filter(record)

    assert sample_key not in record.msg
    assert "[REDACTED_API_KEY]" in record.msg


@pytest.mark.asyncio
async def test_audit_persisted_without_raw_prompts(
    db_session: AsyncSession, active_api_key: tuple[ApiKey, str]
) -> None:
    """Audit entries must persist metadata while strictly omitting raw prompt text."""
    key_record, _ = active_api_key
    req_id = "req_audit_privacy_test_001"

    await record_request_audit(
        session=db_session,
        request_id=req_id,
        key_id=key_record.id,
        model="gpt-4o",
        provider="mock",
        status_code=200,
        decisions={"allowed": True},
        injection_score=0.01,
        pii_counts={"email": 0},
        cache_status="miss",
        prompt_tokens=25,
        completion_tokens=42,
        cost_usd=0.0003,
        latency_ms=18.5,
        overhead_ms=1.1,
    )

    stmt = select(RequestAudit).where(RequestAudit.request_id == req_id)
    result = await db_session.execute(stmt)
    persisted = result.scalar_one()

    assert persisted.request_id == req_id
    assert persisted.status_code == 200
    assert persisted.model == "gpt-4o"
    assert persisted.latency_ms == 18.5
    # Confirm that neither audit_entry nor RequestAudit model have prompt columns
    assert not hasattr(persisted, "prompt")
    assert not hasattr(persisted, "raw_prompt")
    assert not hasattr(persisted, "messages")
