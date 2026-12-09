"""Unit tests for request limit enforcement and security headers."""

import pytest
from httpx import AsyncClient

from gateway.config import settings
from gateway.middleware.limits import filter_upstream_headers
from gateway.storage.models import ApiKey


@pytest.mark.asyncio
async def test_oversized_body_rejected(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """Requests exceeding MAX_REQUEST_BODY_BYTES must be rejected with 413."""
    _, plaintext = active_api_key
    oversized_length = settings.max_request_body_bytes + 1024

    response = await test_client.post(
        "/v1/chat/completions",
        content=b"x",
        headers={
            "Authorization": f"Bearer {plaintext}",
            "Content-Length": str(oversized_length),
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 413
    data = response.json()
    assert data["error"]["code"] == "request_too_large"


@pytest.mark.asyncio
async def test_max_messages_limit_rejected(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """Requests exceeding MAX_MESSAGES_COUNT must return 400."""
    _, plaintext = active_api_key
    too_many_messages = [
        {"role": "user", "content": f"msg {i}"} for i in range(settings.max_messages_count + 1)
    ]

    payload = {
        "model": "gpt-4o",
        "messages": too_many_messages,
    }

    response = await test_client.post(
        "/v1/chat/completions",
        json=payload,
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert response.status_code == 400
    data = response.json()
    assert data["error"]["code"] == "max_messages_exceeded"


@pytest.mark.asyncio
async def test_max_tokens_limit_rejected(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """Requests with max_tokens exceeding MAX_REQUESTED_TOKENS must return 400."""
    _, plaintext = active_api_key
    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Hello"}],
        "max_tokens": settings.max_requested_tokens + 5000,
    }

    response = await test_client.post(
        "/v1/chat/completions",
        json=payload,
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert response.status_code == 400
    data = response.json()
    assert data["error"]["code"] == "max_tokens_exceeded"


@pytest.mark.asyncio
async def test_security_headers_present(test_client: AsyncClient) -> None:
    """All responses must contain mandatory security defense headers."""
    response = await test_client.get("/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-XSS-Protection"] == "1; mode=block"
    assert "Strict-Transport-Security" in response.headers


def test_upstream_header_filtering() -> None:
    """Header allow-list must drop internal and dangerous headers."""
    incoming = {
        "Host": "evil.internal",
        "Authorization": "Bearer gr_live_secret",
        "X-Internal-Token": "secret123",
        "User-Agent": "OpenAI-Python-Client",
        "Content-Type": "application/json",
        "X-Request-ID": "req_12345",
    }
    filtered = filter_upstream_headers(incoming)

    assert "user-agent" in filtered
    assert "content-type" in filtered
    assert "x-request-id" in filtered
    assert "authorization" not in filtered
    assert "x-internal-token" not in filtered
    assert "host" not in filtered
