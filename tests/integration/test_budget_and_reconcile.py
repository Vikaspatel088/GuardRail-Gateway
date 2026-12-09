"""Integration test for monthly token/cost budget enforcement and PostgreSQL reconciliation.

Verifies Security Control 6:
'Budget bypass through streaming: Pre-reserve estimated cost, reconcile with
provider usage, and count streamed tokens if usage is absent. Hard stop when cap is reached.'
"""

import pytest
from httpx import AsyncClient
from redis.asyncio import Redis
from sqlalchemy import select

from gateway.middleware.auth import generate_api_key
from gateway.middleware.ratelimit import BudgetManager, calculate_cost
from gateway.storage.models import ApiKey, SpendMonthly


@pytest.mark.asyncio
async def test_budget_pre_reserve_and_reconciliation(real_redis: Redis, pg_session) -> None:
    """Verify pre-reserve increments Redis atomically, and reconcile adjusts and writes to Postgres."""
    mgr = BudgetManager(real_redis)

    _, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Budget Test Key",
        key_hash=key_hash,
        key_prefix=prefix,
        monthly_budget_usd=1.00,  # $1.00 budget
        allowed_models=["gpt-4o"],
    )
    pg_session.add(key_record)
    await pg_session.commit()
    await pg_session.refresh(key_record)

    # 1. Pre-reserve 1000 tokens
    approved, spend, reserved_cost = await mgr.pre_reserve_budget(key_record, estimated_tokens=1000)
    assert approved is True
    assert reserved_cost > 0.0
    assert spend == reserved_cost

    # 2. Reconcile with actual lower cost (500 tokens used)
    actual_cost = calculate_cost("gpt-4o", 250, 250)
    final_spend = await mgr.reconcile_budget(
        key=key_record,
        db=pg_session,
        reserved_cost=reserved_cost,
        actual_cost=actual_cost,
    )
    assert final_spend == actual_cost

    # 3. Verify durable PostgreSQL spend_monthly record
    month_str = mgr.get_current_month_key(key_record.id).split(":")[-1]
    stmt = select(SpendMonthly).where(
        SpendMonthly.key_id == key_record.id, SpendMonthly.month == month_str
    )
    res = await pg_session.execute(stmt)
    spend_row = res.scalar_one_or_none()
    assert spend_row is not None
    assert spend_row.spend_usd == pytest.approx(actual_cost, 0.0001)


@pytest.mark.asyncio
async def test_budget_cap_hard_stop(
    pg_test_client: AsyncClient, pg_session, real_redis: Redis
) -> None:
    """Verify request is rejected with 429 when monthly spend cap is reached."""
    plaintext, key_hash, prefix = generate_api_key()
    key_record = ApiKey(
        name="Tiny Budget Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=1000,
        burst=100,
        monthly_budget_usd=0.0001,  # Tiny budget that will be exceeded immediately
        allowed_models=["*"],
    )
    pg_session.add(key_record)
    await pg_session.commit()
    await pg_session.refresh(key_record)

    headers = {"Authorization": f"Bearer {plaintext}"}
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "A prompt that exceeds the budget cap."}],
    }

    # First request: exceeds the tiny $0.0001 cap
    resp = await pg_test_client.post("/v1/chat/completions", json=payload, headers=headers)
    assert resp.status_code == 429
    data = resp.json()
    assert "error" in data
    assert data["error"]["code"] == "monthly_budget_exceeded"
    assert "budget cap" in data["error"]["message"].lower()
