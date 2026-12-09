"""Tests for Pre-Work items 1 & 2: Budget durability across Redis flushes and reconcile on abnormal paths."""

import pytest
from httpx import AsyncClient
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.middleware.auth import generate_api_key
from gateway.middleware.ratelimit import BudgetManager
from gateway.storage.models import ApiKey, SpendMonthly


@pytest.mark.asyncio
async def test_budget_durability_redis_flush(
    pg_test_client: AsyncClient, pg_session: AsyncSession, real_redis: Redis
) -> None:
    """Pre-Work 1: Rebuild budget from Postgres spend_monthly atomically on Redis flush.

    Asserts that if Redis is flushed mid-run, pre_reserve_budget re-seeds from Postgres
    and enforces the cap without double-counting.
    """
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Budget Durability Test Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=1.00,  # $1.00 cap
        allowed_models=["gpt-4o"],
    )
    pg_session.add(key)
    await pg_session.commit()
    await pg_session.refresh(key)

    bm = BudgetManager(real_redis)

    # 1. Normal run: reserve and reconcile $0.80 into Postgres and Redis
    approved, spend, reserved = await bm.pre_reserve_budget(
        key, estimated_tokens=1000, db=pg_session
    )
    assert approved is True
    await bm.reconcile_budget(key, pg_session, reserved_cost=reserved, actual_cost=0.80)

    # Verify durable record in Postgres is $0.80
    month_key = bm.get_current_month_key(key.id)
    month_str = month_key.split(":")[-1]
    stmt = select(SpendMonthly).where(
        SpendMonthly.key_id == key.id, SpendMonthly.month == month_str
    )
    res = await pg_session.execute(stmt)
    record = res.scalar_one()
    assert record.spend_usd == pytest.approx(0.80, rel=1e-3)

    # 2. Flush Redis to simulate eviction / restart
    await real_redis.delete(month_key)
    assert await real_redis.exists(month_key) == 0

    # 3. Reserve another request for $0.15 (total will be $0.95 <= $1.00)
    approved2, spend2, reserved2 = await bm.pre_reserve_budget(
        key, estimated_tokens=1000, db=pg_session
    )
    assert approved2 is True
    # Spend in Redis must have re-seeded from $0.80 to ~$0.80 + estimated_cost
    assert spend2 > 0.80

    # 4. Now simulate spending $0.98 total (close to cap)
    await bm.reconcile_budget(
        key, pg_session, reserved_cost=reserved2, actual_cost=0.18
    )  # total $0.98

    # 5. Flush Redis AGAIN!
    await real_redis.delete(month_key)
    assert await real_redis.exists(month_key) == 0

    # 6. Try to reserve request needing > $0.02 (e.g. 1000 tokens ~ $0.005)
    # Make key budget 0.985 so 0.005 exceeds it
    key.monthly_budget_usd = 0.982
    approved3, spend3, _ = await bm.pre_reserve_budget(key, estimated_tokens=2000, db=pg_session)
    # Must reject because Postgres durable spend is $0.98, which leaves no headroom
    assert approved3 is False
    assert spend3 == pytest.approx(0.98, rel=1e-3)


@pytest.mark.asyncio
async def test_budget_reconcile_on_upstream_timeout(
    pg_test_client: AsyncClient, pg_session: AsyncSession, real_redis: Redis
) -> None:
    """Pre-Work 2: On 504 upstream timeout, reserved budget is cleanly released."""
    from unittest.mock import patch

    from gateway.middleware.auth import generate_api_key

    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Abnormal Timeout Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["*"],
    )
    pg_session.add(key)
    await pg_session.commit()
    await pg_session.refresh(key)

    bm = BudgetManager(real_redis)
    month_key = bm.get_current_month_key(key.id)
    await real_redis.delete(month_key)

    # Mock router.complete to raise TimeoutError
    with patch(
        "gateway.main.gateway_router.complete", side_effect=TimeoutError("Provider timed out")
    ):
        resp = await pg_test_client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hello"}]},
            headers={"Authorization": f"Bearer {plaintext}"},
        )
        assert resp.status_code == 504

    # Confirm that reserved budget was released back (spend in Redis is 0.0)
    current_spend_str = await real_redis.get(month_key)
    current_spend = float(current_spend_str) if current_spend_str else 0.0
    assert current_spend == pytest.approx(0.0, abs=1e-4)


@pytest.mark.asyncio
async def test_budget_reconcile_on_upstream_502(
    pg_test_client: AsyncClient, pg_session: AsyncSession, real_redis: Redis
) -> None:
    """Pre-Work 2: On 502 upstream error, reserved budget is cleanly released."""
    from unittest.mock import patch

    from gateway.middleware.auth import generate_api_key

    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Abnormal 502 Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["*"],
    )
    pg_session.add(key)
    await pg_session.commit()
    await pg_session.refresh(key)

    bm = BudgetManager(real_redis)
    month_key = bm.get_current_month_key(key.id)
    await real_redis.delete(month_key)

    with patch(
        "gateway.main.gateway_router.complete", side_effect=RuntimeError("Provider crashed")
    ):
        resp = await pg_test_client.post(
            "/v1/chat/completions",
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hello"}]},
            headers={"Authorization": f"Bearer {plaintext}"},
        )
        assert resp.status_code == 502

    # Confirm that reserved budget was released back
    current_spend_str = await real_redis.get(month_key)
    current_spend = float(current_spend_str) if current_spend_str else 0.0
    assert current_spend == pytest.approx(0.0, abs=1e-4)
