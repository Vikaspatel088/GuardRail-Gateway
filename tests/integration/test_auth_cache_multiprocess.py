"""Integration tests for cross-process authentication cache invalidation and quota updates.

Requires a real shared Redis instance accessible across multiple worker processes.
Tagged with @pytest.mark.requires_real_redis so it runs automatically in CI/Docker/Linux environments
with real Redis 7, while explicitly skipping whenever real Redis 7 is unavailable (never FakeRedis).
"""

import os

import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from httpx import AsyncClient

import gateway.middleware.auth_cache as auth_cache_mod
import gateway.storage.redis as storage_redis
from gateway.middleware.auth_cache import AuthKeyCache
from tests.conftest import TEST_ADMIN_TOKEN

REAL_REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")


@pytest_asyncio.fixture
async def shared_redis():
    """Verify connectivity to a genuine Redis server (rejects FakeRedis); skip if offline."""
    try:
        r = aioredis.from_url(
            REAL_REDIS_URL,
            encoding="utf-8",
            decode_responses=True,
            socket_timeout=0.5,
            socket_connect_timeout=0.5,
        )
        await r.ping()
        server_info = await r.info("server")
        if not isinstance(server_info, dict) or not server_info.get("redis_version"):
            await r.aclose()
            pytest.skip(
                f"Endpoint at {REAL_REDIS_URL} is not a real Redis daemon (FakeRedis rejected)"
            )
    except Exception as e:
        pytest.skip(
            f"Real Redis is not available at {REAL_REDIS_URL} ({e}); test requires real Redis"
        )
    yield r
    await r.flushdb()
    await r.aclose()


@pytest.mark.requires_real_redis
@pytest.mark.asyncio
async def test_cross_worker_revocation_real_redis(
    shared_redis: aioredis.Redis,
    test_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
):
    """Exercise actual Admin revoke + client auth endpoints across two independent worker AuthKeyCaches on real Redis."""
    monkeypatch.setattr(storage_redis, "redis_client", shared_redis)
    worker_a_cache = AuthKeyCache(maxsize=100, ttl_seconds=60)
    worker_b_cache = AuthKeyCache(maxsize=100, ttl_seconds=60)
    admin_headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}

    # 1. Provision API key via Admin API
    create_resp = await test_client.post(
        "/admin/keys",
        json={
            "name": "Cross Worker Real Redis Key",
            "rate_limit_rpm": 100,
            "burst": 20,
            "monthly_budget_usd": 50.0,
            "allowed_models": ["gpt-4o"],
        },
        headers=admin_headers,
    )
    assert create_resp.status_code == 201
    key_data = create_resp.json()
    key_id = key_data["id"]
    plaintext_key = key_data["plaintext_key"]
    client_headers = {"Authorization": f"Bearer {plaintext_key}"}

    # 2. Worker A authenticates and populates its isolated in-memory AuthKeyCache
    monkeypatch.setattr(auth_cache_mod, "global_auth_cache", worker_a_cache)
    r_a1 = await test_client.get("/v1/models", headers=client_headers)
    assert r_a1.status_code == 200
    assert len(worker_a_cache._cache) == 1

    # 3. Worker B (separate worker cache) revokes the key via Admin API -> sets revoked_key:{id} in real Redis
    monkeypatch.setattr(auth_cache_mod, "global_auth_cache", worker_b_cache)
    revoke_resp = await test_client.post(f"/admin/keys/{key_id}/revoke", headers=admin_headers)
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["active"] is False
    assert await shared_redis.get(f"revoked_key:{key_id}") == "1"

    # 4. Worker A STILL has stale active entry in worker_a_cache, but next request validates against real Redis and rejects
    monkeypatch.setattr(auth_cache_mod, "global_auth_cache", worker_a_cache)
    assert len(worker_a_cache._cache) == 1
    r_a2 = await test_client.get("/v1/models", headers=client_headers)
    assert r_a2.status_code == 401
    assert r_a2.json()["error"]["code"] == "revoked_api_key"
    assert len(worker_a_cache._cache) == 0


@pytest.mark.requires_real_redis
@pytest.mark.asyncio
async def test_cross_worker_rate_limit_lowering_real_redis(
    shared_redis: aioredis.Redis,
    test_client: AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
):
    """Exercise actual Admin PATCH + client completions across two worker caches sharing real Redis 7."""
    monkeypatch.setattr(storage_redis, "redis_client", shared_redis)
    worker_a_cache = AuthKeyCache(maxsize=100, ttl_seconds=60)
    worker_b_cache = AuthKeyCache(maxsize=100, ttl_seconds=60)
    admin_headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}

    # 1. Create generous key and warm Worker A cache
    create_resp = await test_client.post(
        "/admin/keys",
        json={
            "name": "Cross Worker Policy Patch Key",
            "rate_limit_rpm": 500,
            "burst": 50,
            "monthly_budget_usd": 100.0,
            "allowed_models": ["gpt-4o", "gpt-4o-mini"],
        },
        headers=admin_headers,
    )
    assert create_resp.status_code == 201
    key_data = create_resp.json()
    key_id = key_data["id"]
    client_headers = {"Authorization": f"Bearer {key_data['plaintext_key']}"}

    monkeypatch.setattr(auth_cache_mod, "global_auth_cache", worker_a_cache)
    r_a1 = await test_client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello"}]},
        headers=client_headers,
    )
    assert r_a1.status_code == 200
    assert len(worker_a_cache._cache) == 1

    # 2. Worker B lowers rate limits & tightens allowed_models via PATCH /admin/keys/{id}
    monkeypatch.setattr(auth_cache_mod, "global_auth_cache", worker_b_cache)
    patch_resp = await test_client.patch(
        f"/admin/keys/{key_id}",
        json={"rate_limit_rpm": 10, "burst": 1, "allowed_models": ["gpt-4o-mini"]},
        headers=admin_headers,
    )
    assert patch_resp.status_code == 200
    assert await shared_redis.get(f"key_version:{key_id}") is not None

    # 3. Worker A sees key_version bump in real Redis, evicts stale policy, and enforces tightened rules immediately
    monkeypatch.setattr(auth_cache_mod, "global_auth_cache", worker_a_cache)
    r_disallowed = await test_client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o", "messages": [{"role": "user", "content": "Hello again"}]},
        headers=client_headers,
    )
    assert r_disallowed.status_code == 403
    assert r_disallowed.json()["error"]["code"] == "model_not_allowed"

    # First gpt-4o-mini request consumes the burst=1 token; second must immediately 429
    r_ok = await test_client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Allowed model 1"}]},
        headers=client_headers,
    )
    assert r_ok.status_code == 200
    r_429 = await test_client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Allowed model 2"}]},
        headers=client_headers,
    )
    assert r_429.status_code == 429
    assert r_429.json()["error"]["code"] == "rate_limit_exceeded"


@pytest.mark.requires_real_redis
@pytest.mark.asyncio
async def test_token_bucket_concurrency_real_redis(shared_redis: aioredis.Redis):
    """Verify atomic Lua token bucket under 50 concurrent requests against real Redis 7."""
    import asyncio

    from gateway.middleware.ratelimit import TokenBucketRateLimiter

    limiter = TokenBucketRateLimiter(shared_redis)
    results = await asyncio.gather(
        *[limiter.check_rate_limit(key_id=7777, rate_limit_rpm=60, burst=10) for _ in range(50)]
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

    assert await shared_redis.ping() is True
    monkeypatch.setattr(settings, "redis_fail_closed", True)
    # Point a dedicated client to an unreachable port to simulate outage while keeping fixture teardown intact
    broken_client = aioredis.from_url(
        "redis://127.0.0.1:6399/0", socket_timeout=0.2, socket_connect_timeout=0.2
    )
    limiter = TokenBucketRateLimiter(broken_client)
    try:
        with pytest.raises((OSError, aioredis.RedisError, RuntimeError)):
            await limiter.check_rate_limit(key_id=8888, rate_limit_rpm=60, burst=10)
    finally:
        await broken_client.aclose()
