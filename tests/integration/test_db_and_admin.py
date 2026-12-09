"""Integration tests for database constraints, admin key lifecycle, and event auditing."""

import pytest
from httpx import AsyncClient
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.middleware.auth import generate_api_key
from gateway.storage.models import ApiKey
from tests.conftest import TEST_ADMIN_TOKEN


@pytest.mark.asyncio
async def test_admin_create_list_revoke_flow(pg_test_client: AsyncClient) -> None:
    """Test end-to-end admin key lifecycle against real PostgreSQL 18: create, list, authenticate, revoke."""
    admin_headers = {"Authorization": f"Bearer {TEST_ADMIN_TOKEN}"}

    # 1. Create a new client API key
    create_payload = {
        "name": "Integration Test Key",
        "rate_limit_rpm": 120,
        "burst": 30,
        "monthly_budget_usd": 75.0,
        "allowed_models": ["gpt-4o", "gpt-4o-mini"],
    }
    create_resp = await pg_test_client.post(
        "/admin/keys", json=create_payload, headers=admin_headers
    )
    assert create_resp.status_code == 201
    created_data = create_resp.json()
    new_key_id = created_data["id"]
    plaintext_key = created_data["plaintext_key"]
    assert plaintext_key.startswith("gr_live_")
    assert created_data["rate_limit_rpm"] == 120

    # 2. List keys and verify absence of secrets
    list_resp = await pg_test_client.get("/admin/keys", headers=admin_headers)
    assert list_resp.status_code == 200
    keys_list = list_resp.json()
    matched_key = next((k for k in keys_list if k["id"] == new_key_id), None)
    assert matched_key is not None
    assert matched_key["name"] == "Integration Test Key"
    assert "plaintext_key" not in matched_key
    assert "key_hash" not in matched_key

    # 3. Authenticate with newly created key
    auth_resp = await pg_test_client.get(
        "/v1/models",
        headers={"Authorization": f"Bearer {plaintext_key}"},
    )
    assert auth_resp.status_code == 200

    # 4. Revoke key
    revoke_resp = await pg_test_client.post(
        f"/admin/keys/{new_key_id}/revoke", headers=admin_headers
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["active"] is False
    assert revoke_resp.json()["revoked_at"] is not None

    # 5. Verify revoked key is now rejected
    rejected_resp = await pg_test_client.get(
        "/v1/models",
        headers={"Authorization": f"Bearer {plaintext_key}"},
    )
    assert rejected_resp.status_code == 401
    assert rejected_resp.json()["error"]["code"] == "revoked_api_key"


@pytest.mark.asyncio
async def test_admin_authentication_enforcement(pg_test_client: AsyncClient) -> None:
    """Admin endpoints must reject invalid or missing admin tokens."""
    # Missing token
    resp1 = await pg_test_client.get("/admin/keys")
    assert resp1.status_code == 401

    # Invalid token
    resp2 = await pg_test_client.get(
        "/admin/keys",
        headers={"Authorization": "Bearer wrong_token_value"},
    )
    assert resp2.status_code == 401


@pytest.mark.asyncio
async def test_api_key_uniqueness_constraint(pg_session: AsyncSession) -> None:
    """Real PostgreSQL 18 database must enforce uniqueness on key_hash."""
    _, key_hash, prefix = generate_api_key()

    key1 = ApiKey(
        name="Key 1",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["*"],
    )
    pg_session.add(key1)
    await pg_session.commit()

    key2 = ApiKey(
        name="Key 2 Duplicate Hash",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["*"],
    )
    pg_session.add(key2)

    with pytest.raises(IntegrityError):
        await pg_session.commit()
    await pg_session.rollback()
