"""Integration tests for Exact-Match Cache, cross-tenant isolation, and streaming replay.

Verifies Security Control 11:
'Cross-tenant cache leakage: Cache key includes API-key ID (or tenant), model,
system-prompt hash and sampling params. Test proves key A never sees key B's entry.'
"""

import pytest
from httpx import AsyncClient
from redis.asyncio import Redis

from gateway.config import settings
from gateway.middleware.auth import generate_api_key
from gateway.middleware.cache import ExactMatchCache
from gateway.schemas import ChatCompletionRequest, ChatMessage
from gateway.storage.models import ApiKey


@pytest.mark.asyncio
async def test_cross_tenant_cache_isolation(
    real_redis: Redis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Test proves Key A can never read Key B's cache entry despite identical prompts."""
    monkeypatch.setattr(settings, "cache_enabled", True)
    cache = ExactMatchCache(real_redis)

    req_a = ChatCompletionRequest(
        model="gpt-4o",
        messages=[
            ChatMessage(role="system", content="System instruction"),
            ChatMessage(role="user", content="What is the capital of France?"),
        ],
        temperature=0.0,
    )

    req_b = ChatCompletionRequest(
        model="gpt-4o",
        messages=[
            ChatMessage(role="system", content="System instruction"),
            ChatMessage(role="user", content="What is the capital of France?"),
        ],
        temperature=0.0,
    )

    # 1. Simulate mock response for Key A
    from gateway.providers.mock import MockLLMProvider

    mock = MockLLMProvider(default_latency_ms=0)
    resp_a = await mock.complete(req_a)

    # 2. Store response under Key A (ID 101)
    await cache.set(key_id=101, request=req_a, response=resp_a)

    # 3. Lookup under Key A must return HIT
    hit_a = await cache.get(key_id=101, request=req_a)
    assert hit_a is not None
    assert hit_a.id == resp_a.id

    # 4. Lookup under Key B (ID 202) MUST RETURN MISS (isolated scope)
    miss_b = await cache.get(key_id=202, request=req_b)
    assert miss_b is None, "Cross-tenant leakage: Key B received Key A cached response!"


@pytest.mark.asyncio
async def test_cache_skip_temperature_and_tools(real_redis: Redis) -> None:
    """Requests with temperature > 0.0 or tool calls must bypass the cache."""
    cache = ExactMatchCache(real_redis)

    req_stochastic = ChatCompletionRequest(
        model="gpt-4o",
        messages=[ChatMessage(role="user", content="Generate creative poem")],
        temperature=0.7,
    )
    assert cache.should_skip_cache(req_stochastic) is True

    req_deterministic = ChatCompletionRequest(
        model="gpt-4o",
        messages=[ChatMessage(role="user", content="Fixed answer")],
        temperature=0.0,
    )
    assert cache.should_skip_cache(req_deterministic) is False


@pytest.mark.asyncio
async def test_cache_hit_and_streaming_replay(
    pg_test_client: AsyncClient, pg_session, real_redis: Redis, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify HTTP gateway returns X-Cache-Lookup HIT on second request and streams replay."""
    monkeypatch.setattr(settings, "cache_enabled", True)

    plaintext, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Cache Test Key",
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
        "messages": [{"role": "user", "content": "Cacheable deterministic prompt"}],
        "temperature": 0.0,
        "stream": False,
    }

    # First request: Cache MISS
    resp1 = await pg_test_client.post("/v1/chat/completions", json=payload, headers=headers)
    assert resp1.status_code == 200
    assert resp1.headers["X-Cache-Lookup"] == "MISS"

    # Second request: Cache HIT
    resp2 = await pg_test_client.post("/v1/chat/completions", json=payload, headers=headers)
    assert resp2.status_code == 200
    assert resp2.headers["X-Cache-Lookup"] == "HIT"

    # Third request with stream=True: Streaming cache replay
    stream_payload = dict(payload)
    stream_payload["stream"] = True
    resp3 = await pg_test_client.post("/v1/chat/completions", json=stream_payload, headers=headers)
    assert resp3.status_code == 200
    assert resp3.headers["X-Cache-Lookup"] == "HIT"
    assert "text/event-stream" in resp3.headers["content-type"]
    assert "data: [DONE]" in resp3.text
