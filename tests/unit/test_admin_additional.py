"""Unit tests for extended Admin API operations (update, revoke, audit events)."""

import pytest
from httpx import AsyncClient

from tests.conftest import TEST_ADMIN_TOKEN


@pytest.mark.asyncio
async def test_admin_update_key(test_client: AsyncClient) -> None:
    """Verify updating an API key's limits and budget via Admin API."""
    headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}

    # 1. Create Key
    create_resp = await test_client.post(
        "/admin/keys",
        json={
            "name": "Key to Update",
            "rate_limit_rpm": 60,
            "burst": 5,
            "monthly_budget_usd": 10.0,
        },
        headers=headers,
    )
    assert create_resp.status_code == 201
    key_id = create_resp.json()["id"]

    # 2. Update Key
    update_resp = await test_client.patch(
        f"/admin/keys/{key_id}",
        json={"rate_limit_rpm": 120, "burst": 15, "monthly_budget_usd": 25.0, "active": True},
        headers=headers,
    )
    assert update_resp.status_code == 200
    updated_data = update_resp.json()
    assert updated_data["rate_limit_rpm"] == 120
    assert updated_data["burst"] == 15
    assert updated_data["monthly_budget_usd"] == 25.0

    # 3. Update Nonexistent Key returns 404
    non_existent_resp = await test_client.patch(
        "/admin/keys/99999",
        json={"rate_limit_rpm": 200},
        headers=headers,
    )
    assert non_existent_resp.status_code == 404


@pytest.mark.asyncio
async def test_admin_revoke_nonexistent_key(test_client: AsyncClient) -> None:
    """Verify revoking a non-existent key returns 404."""
    headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}
    resp = await test_client.delete("/admin/keys/99999", headers=headers)
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_admin_list_events(test_client: AsyncClient) -> None:
    """Verify admin audit events endpoint."""
    headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}
    resp = await test_client.get("/admin/events", headers=headers)
    assert resp.status_code == 200
    events = resp.json()
    assert isinstance(events, list)
