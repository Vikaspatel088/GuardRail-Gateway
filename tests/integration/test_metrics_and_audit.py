"""Integration tests for Prometheus /metrics telemetry and audit log persistence."""

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from gateway.middleware.auth import generate_api_key
from gateway.storage.models import ApiKey, RequestAudit
from tests.conftest import TEST_ADMIN_TOKEN


@pytest.mark.asyncio
async def test_metrics_endpoint_authentication(pg_test_client: AsyncClient) -> None:
    """GET /metrics requires admin authentication when metrics_auth_required=True."""
    # Unauthenticated request must return 401
    resp_unauth = await pg_test_client.get("/metrics")
    assert resp_unauth.status_code == 401

    # Authenticated request with ADMIN_TOKEN returns Prometheus metrics text
    resp_auth = await pg_test_client.get(
        "/metrics",
        headers={"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"},
    )
    assert resp_auth.status_code == 200
    assert "text/plain" in resp_auth.headers["content-type"]
    body = resp_auth.text
    assert "guardrail_requests_total" in body
    assert "guardrail_request_duration_seconds" in body
    assert "guardrail_overhead_duration_seconds" in body


@pytest.mark.asyncio
async def test_audit_persisted_with_real_decisions(pg_test_client: AsyncClient, pg_session) -> None:
    """Verify request audit table stores real overhead, latency, tokens, cost, and provider."""
    plaintext, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Audit Precision Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=100.0,
        allowed_models=["*"],
    )
    pg_session.add(key_record)
    await pg_session.commit()
    await pg_session.refresh(key_record)

    headers = {"Authorization": f"Bearer {plaintext}"}
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Measure gateway overhead and cost"}],
    }

    resp = await pg_test_client.post("/v1/chat/completions", json=payload, headers=headers)
    assert resp.status_code == 200
    req_id = resp.headers["X-Request-ID"]

    stmt = select(RequestAudit).where(RequestAudit.request_id == req_id)
    res = await pg_session.execute(stmt)
    audit = res.scalar_one_or_none()

    assert audit is not None
    assert audit.request_id == req_id
    assert audit.key_id == key_record.id
    assert audit.provider in ("primary", "mock")
    assert audit.status_code == 200
    assert audit.latency_ms > 0.0
    assert audit.overhead_ms >= 0.0
    assert audit.prompt_tokens > 0
    assert audit.completion_tokens > 0
    assert audit.cost_usd >= 0.0
    assert "pipeline" in audit.decisions
