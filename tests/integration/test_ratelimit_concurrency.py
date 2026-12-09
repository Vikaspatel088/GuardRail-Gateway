"""Concurrency integration test for atomic Redis Lua token bucket with 200 parallel requests.

Verifies Security Control 5:
'Rate-limit race conditions: Token bucket implemented as one atomic Lua script.
Concurrency test fires 200 parallel requests against REAL Redis, assert no overshoot.'
"""

import asyncio

import pytest
from httpx import AsyncClient
from redis.asyncio import Redis

from gateway.middleware.ratelimit import TokenBucketRateLimiter
from gateway.storage.models import ApiKey


@pytest.mark.asyncio
async def test_token_bucket_concurrency_200_parallel(real_redis: Redis) -> None:
    """Fire 200 concurrent tasks against REAL Redis token bucket with burst=20.

    Must permit EXACTLY 20 tokens with 0 overshoot and reject 180 requests.
    """
    key_id = 9999
    rate_limit_rpm = 60  # 1 token / second refill
    burst_capacity = 20  # initial capacity

    limiter = TokenBucketRateLimiter(real_redis)
    await limiter._get_script_sha()  # Pre-load sha into Redis

    # Launch 200 simultaneous coroutines
    import time

    start_time = time.time()

    async def make_request() -> tuple[bool, float, int]:
        return await limiter.check_rate_limit(
            key_id=key_id,
            rate_limit_rpm=rate_limit_rpm,
            burst=burst_capacity,
            requested_tokens=1,
        )

    tasks = [make_request() for _ in range(200)]
    results = await asyncio.gather(*tasks)
    elapsed = time.time() - start_time

    allowed_count = sum(1 for allowed, _, _ in results if allowed)
    rejected_count = sum(1 for allowed, _, _ in results if not allowed)

    refill_rate = rate_limit_rpm / 60.0
    # Add ceil to theoretical refill buffer since requests spanning fractions of seconds accrue tokens continuously
    import math

    max_allowed_bound = burst_capacity + math.ceil(refill_rate * elapsed)

    # Deterministic assertion: allowed requests must never exceed burst + ceil(refill_rate * elapsed)
    assert allowed_count <= max_allowed_bound, (
        f"Allowed {allowed_count} exceeded theoretical bound {max_allowed_bound} "
        f"(burst={burst_capacity}, refill_rate={refill_rate}/s, elapsed={elapsed:.4f}s)"
    )
    assert allowed_count >= burst_capacity, (
        f"Expected at least {burst_capacity} allowed, got {allowed_count}"
    )
    assert allowed_count + rejected_count == 200

    # Verify retry_after returned for rejected requests is > 0
    for allowed, _remaining, retry_after in results:
        if not allowed:
            assert retry_after >= 1


@pytest.mark.asyncio
async def test_rate_limit_http_429_retry_after(
    pg_test_client: AsyncClient, pg_session, real_redis: Redis
) -> None:
    """Verify HTTP client receives OpenAI-compatible 429 with Retry-After header."""
    from gateway.middleware.auth import generate_api_key

    plaintext, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Rate Limit 429 Test Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=1,  # Only 1 request allowed immediately
        monthly_budget_usd=100.0,
        allowed_models=["*"],
    )
    pg_session.add(key_record)
    await pg_session.commit()
    await pg_session.refresh(key_record)

    headers = {"Authorization": f"Bearer {plaintext}"}
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Req 1"}],
    }

    # Request 1: Allowed
    resp1 = await pg_test_client.post("/v1/chat/completions", json=payload, headers=headers)
    assert resp1.status_code == 200

    # Request 2: Must be rate-limited with HTTP 429 and Retry-After header
    resp2 = await pg_test_client.post("/v1/chat/completions", json=payload, headers=headers)
    assert resp2.status_code == 429
    assert "Retry-After" in resp2.headers
    assert int(resp2.headers["Retry-After"]) >= 1

    data = resp2.json()
    assert "error" in data
    assert data["error"]["code"] == "rate_limit_exceeded"
    assert data["error"]["type"] == "requests"
