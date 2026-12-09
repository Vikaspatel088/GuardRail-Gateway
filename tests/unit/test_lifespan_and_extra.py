"""Unit tests covering application lifespan, connection disposal, and edge cases."""

import pytest
from httpx import AsyncClient

from gateway.main import app, lifespan
from gateway.storage.db import close_db
from gateway.storage.redis import close_redis, get_redis_client
from tests.conftest import TEST_ADMIN_TOKEN


@pytest.mark.asyncio
async def test_lifespan_lifecycle() -> None:
    """Verify FastAPI lifespan startup and shutdown routines."""
    async with lifespan(app):
        import gateway.main as main_mod

        assert main_mod.primary_mock_provider is not None
        assert main_mod.gateway_router is not None


@pytest.mark.asyncio
async def test_close_redis_and_db() -> None:
    """Verify clean shutdown of Redis connection pool and DB engine."""
    await get_redis_client()
    await close_redis()
    await close_db()


@pytest.mark.asyncio
async def test_admin_update_all_fields(test_client: AsyncClient) -> None:
    """Verify updating all fields in an API key."""
    headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}
    create_resp = await test_client.post(
        "/admin/keys",
        json={"name": "All Fields Key"},
        headers=headers,
    )
    key_id = create_resp.json()["id"]

    update_payload = {
        "name": "Updated Name",
        "rate_limit_rpm": 500,
        "burst": 50,
        "monthly_budget_usd": 250.0,
        "allowed_models": ["gpt-4o", "mock-llm"],
        "pii_mode": "redact",
        "injection_mode": "warn",
        "restore_pii": True,
        "active": False,
    }
    resp = await test_client.patch(f"/admin/keys/{key_id}", json=update_payload, headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["name"] == "Updated Name"
    assert data["rate_limit_rpm"] == 500
    assert data["burst"] == 50
    assert data["monthly_budget_usd"] == 250.0
    assert data["allowed_models"] == ["gpt-4o", "mock-llm"]
    assert data["pii_mode"] == "redact"
    assert data["injection_mode"] == "warn"
    assert data["restore_pii"] is True
    assert data["active"] is False
