"""Unit tests for OpenAI-compatible API routes, health checks, and errors."""

import json

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.main import mock_provider
from gateway.storage.models import ApiKey


@pytest.mark.asyncio
async def test_health_check(test_client: AsyncClient) -> None:
    """GET /health must return 200 with status ok."""
    response = await test_client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.asyncio
async def test_readiness_check(test_client: AsyncClient) -> None:
    """GET /ready must return 200 when dependencies are available."""
    response = await test_client.get("/ready")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ready"
    assert "dependencies" in data


@pytest.mark.asyncio
async def test_chat_completions_non_streaming(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """POST /v1/chat/completions non-streaming returns valid OpenAI response."""
    _, plaintext = active_api_key
    payload = {
        "model": "gpt-4o",
        "messages": [
            {"role": "system", "content": "You are a helpful assistant."},
            {"role": "user", "content": "Hello, how are you?"},
        ],
        "temperature": 0.7,
        "stream": False,
    }

    response = await test_client.post(
        "/v1/chat/completions",
        json=payload,
        headers={"Authorization": f"Bearer {plaintext}"},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["object"] == "chat.completion"
    assert data["model"] == "gpt-4o"
    assert len(data["choices"]) == 1
    assert data["choices"][0]["message"]["role"] == "assistant"
    assert "Mock response to:" in data["choices"][0]["message"]["content"]
    assert "usage" in data
    assert data["usage"]["total_tokens"] > 0
    assert "X-Request-ID" in response.headers


@pytest.mark.asyncio
async def test_chat_completions_streaming_sse(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """POST /v1/chat/completions with stream=True returns valid SSE chunks."""
    _, plaintext = active_api_key
    payload = {
        "model": "gpt-4o-mini",
        "messages": [{"role": "user", "content": "Tell me a short joke"}],
        "stream": True,
    }

    response = await test_client.post(
        "/v1/chat/completions",
        json=payload,
        headers={"Authorization": f"Bearer {plaintext}"},
    )

    assert response.status_code == 200
    assert "text/event-stream" in response.headers["content-type"]

    lines = response.text.strip().split("\n\n")
    assert len(lines) >= 3

    # Check that chunks start with data: and can be parsed as JSON until [DONE]
    data_events = []
    has_done = False
    for line in lines:
        if line.startswith("data: "):
            content = line[6:]
            if content == "[DONE]":
                has_done = True
            else:
                chunk_obj = json.loads(content)
                assert chunk_obj["object"] == "chat.completion.chunk"
                data_events.append(chunk_obj)

    assert has_done is True
    assert len(data_events) >= 2


@pytest.mark.asyncio
async def test_request_id_propagation(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """Custom X-Request-ID header must be preserved in the response."""
    _, plaintext = active_api_key
    custom_req_id = "req_custom_trace_987654321"

    response = await test_client.get(
        "/v1/models",
        headers={
            "Authorization": f"Bearer {plaintext}",
            "X-Request-ID": custom_req_id,
        },
    )
    assert response.headers["X-Request-ID"] == custom_req_id


@pytest.mark.asyncio
async def test_disallowed_model_rejected(
    test_client: AsyncClient,
    active_api_key: tuple[ApiKey, str],
    db_session: AsyncSession,
) -> None:
    """Requesting a model outside of key's allowed_models must return 403."""
    key_record, plaintext = active_api_key
    key_record.allowed_models = ["gpt-4o"]  # Restrict to only gpt-4o
    db_session.add(key_record)
    await db_session.commit()

    payload = {
        "model": "gpt-3.5-turbo",
        "messages": [{"role": "user", "content": "Testing model restriction"}],
    }

    response = await test_client.post(
        "/v1/chat/completions",
        json=payload,
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert response.status_code == 403
    data = response.json()
    assert data["error"]["code"] == "model_not_allowed"


@pytest.mark.asyncio
async def test_upstream_provider_timeout(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Simulated provider timeout must return 504 Gateway Timeout when all providers fail."""
    _, plaintext = active_api_key
    import gateway.main as main_mod

    monkeypatch.setattr(mock_provider, "simulate_timeout", True)
    monkeypatch.setattr(main_mod.primary_mock_provider, "simulate_timeout", True)
    monkeypatch.setattr(main_mod.fallback_mock_provider, "simulate_timeout", True)
    if main_mod.gateway_router:
        if main_mod.gateway_router.primary:
            monkeypatch.setattr(main_mod.gateway_router.primary, "simulate_timeout", True)
        if main_mod.gateway_router.fallback:
            monkeypatch.setattr(main_mod.gateway_router.fallback, "simulate_timeout", True)

    payload = {
        "model": "gpt-4o",
        "messages": [{"role": "user", "content": "Wait for timeout"}],
    }

    try:
        response = await test_client.post(
            "/v1/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {plaintext}"},
        )
        assert response.status_code == 504
        data = response.json()
        assert data["error"]["code"] == "upstream_timeout"
    finally:
        mock_provider.simulate_timeout = False
        if main_mod.gateway_router and main_mod.gateway_router.fallback:
            main_mod.gateway_router.fallback.simulate_timeout = False
