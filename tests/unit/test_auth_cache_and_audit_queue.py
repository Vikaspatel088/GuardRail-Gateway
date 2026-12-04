"""Unit tests for bounded auth cache and async audit queue."""

import asyncio
import time
from unittest.mock import AsyncMock, patch

import pytest

from gateway.audit_queue import AsyncAuditQueue
from gateway.middleware.auth_cache import AuthKeyCache
from gateway.storage.models import ApiKey


@pytest.mark.asyncio
async def test_auth_cache_capacity_and_invalidation() -> None:
    cache = AuthKeyCache(maxsize=3, ttl_seconds=0.1)
    key1 = ApiKey(id=1, key_hash="hash1", active=True)
    key2 = ApiKey(id=2, key_hash="hash2", active=True)
    key3 = ApiKey(id=3, key_hash="hash3", active=True)
    key4 = ApiKey(id=4, key_hash="hash4", active=True)

    cache.set("hash1", key1)
    cache.set("hash2", key2)
    cache.set("hash3", key3)

    assert cache.get("hash1") == key1
    assert cache.get("hash2") == key2

    # Invalidate by id
    cache.invalidate_by_id(1)
    assert cache.get("hash1") is None
    assert cache.get("hash2") == key2

    # Test eviction when exceeding maxsize
    cache.set("hash1", key1)
    cache.set("hash4", key4)  # should evict hash2 (oldest)
    assert cache.get("hash2") is None
    assert cache.get("hash4") == key4

    # Test single hash invalidation
    cache.invalidate("hash4")
    assert cache.get("hash4") is None

    # Test TTL expiration
    cache.set("hash3", key3)
    time.sleep(0.12)
    assert cache.get("hash3") is None

    # Clear cache
    cache.clear()
    assert cache.get("hash1") is None


@pytest.mark.asyncio
async def test_audit_queue_flush_on_shutdown() -> None:
    queue = AsyncAuditQueue(maxsize=10)
    queue.start()

    # Enqueue items up to capacity
    for i in range(5):
        await queue.enqueue(
            {
                "request_id": f"req_test_{i}",
                "key_id": 1,
                "provider": "mock",
                "model": "gpt-4o",
                "status_code": 200,
                "cost_usd": 0.001,
                "latency_ms": 10.0,
                "overhead_ms": 1.0,
            }
        )

    # Test full queue drops item
    for i in range(5, 15):
        await queue.enqueue({"request_id": f"req_drop_{i}"})

    # Flush on shutdown
    await queue.flush_and_stop()
    assert queue.queue.empty()


@pytest.mark.asyncio
async def test_audit_queue_processor_batch() -> None:
    queue = AsyncAuditQueue(maxsize=50)
    with patch.object(queue, "_persist_batch", new_callable=AsyncMock) as mock_persist:
        queue.start()
        await queue.enqueue({"request_id": "batch_1"})
        await queue.enqueue({"request_id": "batch_2"})
        # Allow worker task to process
        await asyncio.sleep(0.2)
        assert mock_persist.called
        await queue.flush_and_stop()
