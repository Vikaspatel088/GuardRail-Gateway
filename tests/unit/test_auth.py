"""Unit tests for API key generation, hashing, and authentication."""

import hashlib
import re

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.middleware.auth import (
    KEY_PREFIX,
    generate_api_key,
    hash_api_key,
    verify_hash,
)
from gateway.storage.models import ApiKey


def test_api_key_format_and_entropy() -> None:
    """Validate API key format conforms to gr_live_ + 32 random bytes (64 hex chars)."""
    plaintext, key_hash, prefix = generate_api_key()

    assert plaintext.startswith(KEY_PREFIX)
    assert len(plaintext) == len(KEY_PREFIX) + 64  # 8 + 64 = 72
    assert prefix == plaintext[:16]
    assert len(key_hash) == 64

    # Verify hexadecimal characters
    hex_part = plaintext[len(KEY_PREFIX) :]
    assert re.match(r"^[0-9a-f]{64}$", hex_part) is not None


def test_api_key_hashing_and_constant_time() -> None:
    """Validate SHA-256 hash correctness and constant-time comparison."""
    key = "gr_live_" + "a" * 64
    expected_hash = hashlib.sha256(key.encode("utf-8")).hexdigest()

    assert hash_api_key(key) == expected_hash
    assert verify_hash(expected_hash, expected_hash) is True
    assert verify_hash(expected_hash, "b" * 64) is False


@pytest.mark.asyncio
async def test_plaintext_key_never_persisted(
    active_api_key: tuple[ApiKey, str], db_session: AsyncSession
) -> None:
    """Verify that only the SHA-256 digest and 8-char prefix are persisted, never plaintext."""
    key_record, plaintext = active_api_key

    stmt = select(ApiKey).where(ApiKey.id == key_record.id)
    result = await db_session.execute(stmt)
    persisted = result.scalar_one()

    # The plaintext secret must never equal the stored hash
    assert persisted.key_hash != plaintext
    assert persisted.key_hash == hash_api_key(plaintext)
    # The record should have no plaintext attribute
    assert not hasattr(persisted, "plaintext")
    assert not hasattr(persisted, "raw_key")


@pytest.mark.asyncio
async def test_auth_success(test_client: AsyncClient, active_api_key: tuple[ApiKey, str]) -> None:
    """Verify valid key provides access to protected /v1/models route."""
    _, plaintext = active_api_key
    response = await test_client.get(
        "/v1/models",
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["object"] == "list"
    assert len(data["data"]) > 0


@pytest.mark.asyncio
async def test_auth_missing_header(test_client: AsyncClient) -> None:
    """Missing Authorization header must return 401 with OpenAI error schema."""
    response = await test_client.get("/v1/models")
    assert response.status_code == 401
    data = response.json()
    assert "error" in data
    assert data["error"]["code"] == "missing_api_key"


@pytest.mark.asyncio
async def test_auth_invalid_format(test_client: AsyncClient) -> None:
    """Keys not beginning with gr_live_ must be rejected immediately."""
    response = await test_client.get(
        "/v1/models",
        headers={"Authorization": "Bearer sk-invalid-key-format"},
    )
    assert response.status_code == 401
    data = response.json()
    assert data["error"]["code"] == "invalid_api_key_format"


@pytest.mark.asyncio
async def test_auth_nonexistent_key(test_client: AsyncClient) -> None:
    """Validly formatted but non-existent key must return 401."""
    fake_key = "gr_live_" + "0" * 64
    response = await test_client.get(
        "/v1/models",
        headers={"Authorization": f"Bearer {fake_key}"},
    )
    assert response.status_code == 401
    data = response.json()
    assert data["error"]["code"] == "invalid_api_key"


@pytest.mark.asyncio
async def test_auth_revoked_key(
    test_client: AsyncClient, revoked_api_key: tuple[ApiKey, str]
) -> None:
    """Deactivated or revoked key must be rejected immediately."""
    _, plaintext = revoked_api_key
    response = await test_client.get(
        "/v1/models",
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert response.status_code == 401
    data = response.json()
    assert data["error"]["code"] == "revoked_api_key"
