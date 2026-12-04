"""Integration test for Redis outage fail-closed behavior.

Verifies Security Control 4:
'Redis down = limits bypassed: Fail closed: auth, limits and budgets return 503
if Redis is unreachable (configurable, default closed).'
"""

import pytest
from httpx import AsyncClient

import gateway.storage.redis as gateway_redis
from gateway.config import settings
from gateway.middleware.auth import generate_api_key
from gateway.storage.models import ApiKey


@pytest.mark.asyncio
async def test_redis_outage_fails_closed(
    pg_test_client: AsyncClient, pg_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When Redis is unreachable, requests must fail closed with HTTP 503."""
    plaintext, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Fail Closed Key",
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

    # Simulate Redis connection failure
    async def mock_unhealthy_redis() -> bool:
        return False

    monkeypatch.setattr(gateway_redis, "check_redis_health", mock_unhealthy_redis)
    monkeypatch.setattr(settings, "redis_fail_closed", True)

    headers = {"Authorization": f"Bearer {plaintext}"}
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hello when redis is down"}],
    }

    resp = await pg_test_client.post("/v1/chat/completions", json=payload, headers=headers)
    assert resp.status_code == 503
    data = resp.json()
    assert "error" in data
    assert data["error"]["code"] == "redis_unavailable"
    assert "fail-closed" in data["error"]["message"].lower()


@pytest.mark.asyncio
async def test_redis_outage_configurable_fail_open(
    pg_test_client: AsyncClient, pg_session, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When redis_fail_closed=False, requests proceed through without failing with 503."""
    plaintext, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Fail Open Key",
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

    async def mock_unhealthy_redis() -> bool:
        return False

    monkeypatch.setattr(gateway_redis, "check_redis_health", mock_unhealthy_redis)
    monkeypatch.setattr(settings, "redis_fail_closed", False)

    headers = {"Authorization": f"Bearer {plaintext}"}
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hello when redis fail open"}],
    }

    resp = await pg_test_client.post("/v1/chat/completions", json=payload, headers=headers)
    assert resp.status_code == 200
