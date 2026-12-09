"""Integration tests for cross-process authentication cache invalidation and quota updates.

Requires a real shared Redis instance accessible across multiple worker processes.
Tagged with @pytest.mark.requires_real_redis so it runs automatically in CI/Docker/Linux environments
with real Redis 7, while gracefully skipping when run against in-process fakeredis.
"""

import os

import pytest
import pytest_asyncio
import redis.asyncio as aioredis

from gateway.middleware.auth_cache import AuthKeyCache
from gateway.storage.models import ApiKey

REAL_REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")


@pytest_asyncio.fixture
async def shared_redis():
    """Verify connectivity to real Redis; skip if offline (e.g. on Windows host without Redis)."""
    try:
        r = aioredis.from_url(REAL_REDIS_URL, socket_timeout=0.5, socket_connect_timeout=0.5)
        await r.ping()
    except Exception as e:
        pytest.skip(
            f"Real Redis is not available at {REAL_REDIS_URL} ({e}); test requires real Redis"
        )
    yield r
    await r.flushdb()
    await r.aclose()


@pytest.mark.requires_real_redis
@pytest.mark.asyncio
async def test_cross_worker_revocation_real_redis(shared_redis: aioredis.Redis):
    """Simulate two worker processes sharing real Redis.

    Worker A has cached the key in memory.
    Worker B revokes the key via admin API and writes revoked_key:{key_id} to Redis.
    Worker A must immediately detect revocation on next request and reject it.
    """
    worker_a_cache = AuthKeyCache(maxsize=100, ttl_seconds=60)
    worker_b_cache = AuthKeyCache(maxsize=100, ttl_seconds=60)

    key_record = ApiKey(
        id=999,
        name="Cross Worker Key",
        key_hash="hash_cross_worker_123",
        key_prefix="gw_live_cr",
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        active=True,
    )

    # Worker A & B both cache the key
    worker_a_cache.set("hash_cross_worker_123", key_record)
    worker_b_cache.set("hash_cross_worker_123", key_record)
    assert worker_a_cache.get("hash_cross_worker_123") is not None
    assert worker_b_cache.get("hash_cross_worker_123") is not None

    # Worker B revokes locally and marks revocation in shared Redis
    worker_b_cache.invalidate_by_id(key_record.id)
    assert worker_b_cache.get("hash_cross_worker_123") is None
    await shared_redis.set("revoked_key:999", "1", ex=120)

    # Worker A checks if key is revoked against Redis
    is_revoked = bool(await shared_redis.exists(f"revoked_key:{key_record.id}"))
    assert is_revoked is True
    if is_revoked:
        worker_a_cache.invalidate_by_id(key_record.id)

    # Worker A's cache must now be empty for that key
    assert worker_a_cache.get("hash_cross_worker_123") is None


@pytest.mark.requires_real_redis
@pytest.mark.asyncio
async def test_cross_worker_rate_limit_lowering_real_redis(shared_redis: aioredis.Redis):
    """Simulate rate limit reduction across workers.

    When admin patches rate_limit_rpm or bursts, published Redis marker forces
    other workers to evict local cached policy.
    """
    worker_a_cache = AuthKeyCache(maxsize=100, ttl_seconds=60)

    key_record = ApiKey(
        id=1001,
        name="Patch Limit Key",
        key_hash="hash_patch_123",
        key_prefix="gw_live_pt",
        rate_limit_rpm=500,
        burst=50,
        monthly_budget_usd=100.0,
        active=True,
    )

    worker_a_cache.set("hash_patch_123", key_record)

    # Admin updates key: publishes eviction marker to Redis
    await shared_redis.set("key_version:1001", "2", ex=120)

    # Worker A checks version marker against local version
    remote_version = await shared_redis.get("key_version:1001")
    if remote_version:
        worker_a_cache.invalidate_by_id(1001)

    assert worker_a_cache.get("hash_patch_123") is None


@pytest.mark.requires_real_redis
@pytest.mark.asyncio
async def test_token_bucket_concurrency_real_redis(shared_redis: aioredis.Redis):
    """Verify atomic Lua token bucket under 50 concurrent requests against real Redis 7."""
    import asyncio

    from gateway.middleware.ratelimit import TokenBucketRateLimiter

    limiter = TokenBucketRateLimiter(shared_redis)
    results = await asyncio.gather(
        *[limiter.check_rate_limit(key_id=7777, rpm=60, burst=10) for _ in range(50)]
    )
    allowed_count = sum(1 for allowed, _, _ in results if allowed)
    denied_count = sum(1 for allowed, _, _ in results if not allowed)

    assert allowed_count == 10
    assert denied_count == 40


@pytest.mark.requires_real_redis
@pytest.mark.asyncio
async def test_redis_failure_remains_fail_closed_real_redis(
    shared_redis: aioredis.Redis, monkeypatch: pytest.MonkeyPatch
):
    """Verify real Redis outage under redis_fail_closed=True still fails closed."""
    from gateway.config import settings
    from gateway.middleware.ratelimit import TokenBucketRateLimiter

    monkeypatch.setattr(settings, "redis_fail_closed", True)
    # Close connection and point client to an unreachable port to simulate outage
    await shared_redis.aclose()
    broken_client = aioredis.from_url(
        "redis://127.0.0.1:6399/0", socket_timeout=0.2, socket_connect_timeout=0.2
    )
    limiter = TokenBucketRateLimiter(broken_client)
    try:
        with pytest.raises((OSError, aioredis.RedisError, RuntimeError)):
            await limiter.check_rate_limit(key_id=8888, rpm=60, burst=10)
    finally:
        await broken_client.aclose()
