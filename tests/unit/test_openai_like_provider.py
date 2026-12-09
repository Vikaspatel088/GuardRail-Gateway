"""Unit tests for OpenAILikeProvider using HTTPX MockTransport."""

import json

import httpx
import pytest

from gateway.providers.openai_like import OpenAILikeProvider
from gateway.schemas import ChatCompletionRequest, ChatMessage


@pytest.mark.asyncio
async def test_openai_like_complete_success() -> None:
    """Verify OpenAILikeProvider parses standard upstream completion JSON."""

    async def mock_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer upstream-secret-key"
        assert "x-gateway-key" not in request.headers
        content = {
            "id": "chatcmpl-upstream-123",
            "object": "chat.completion",
            "created": 1700000000,
            "model": "gpt-4o",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": "Upstream response content"},
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 15, "completion_tokens": 10, "total_tokens": 25},
        }
        return httpx.Response(200, json=content)

    transport = httpx.MockTransport(mock_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAILikeProvider(
            base_url="https://api.openai.com/v1",
            api_key="upstream-secret-key",
            timeout_seconds=5.0,
            client=client,
        )

        req = ChatCompletionRequest(
            model="gpt-4o",
            messages=[ChatMessage(role="user", content="Hello upstream")],
            temperature=0.7,
        )
        res = await provider.complete(req)
        assert res.id == "chatcmpl-upstream-123"
        assert res.choices[0].message.content == "Upstream response content"
        assert res.usage.total_tokens == 25


@pytest.mark.asyncio
async def test_openai_like_error_scrubbing() -> None:
    """Verify upstream errors and secret keys are scrubbed and not leaked."""

    async def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            500,
            json={
                "error": {
                    "message": "Internal error with upstream-secret-key",
                    "type": "server_error",
                }
            },
        )

    transport = httpx.MockTransport(error_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAILikeProvider(
            base_url="https://api.openai.com/v1",
            api_key="upstream-secret-key",
            timeout_seconds=5.0,
            client=client,
        )

        req = ChatCompletionRequest(
            model="gpt-4o",
            messages=[ChatMessage(role="user", content="Trigger 500")],
        )

        with pytest.raises(RuntimeError) as exc_info:
            await provider.complete(req)

        assert "upstream-secret-key" not in str(exc_info.value)
        assert "500" in str(exc_info.value)


@pytest.mark.asyncio
async def test_openai_like_streaming_chunks() -> None:
    """Verify OpenAILikeProvider parses upstream SSE chunks."""
    chunk1 = {
        "id": "chatcmpl-stream-1",
        "object": "chat.completion.chunk",
        "created": 1700000000,
        "model": "gpt-4o",
        "choices": [{"index": 0, "delta": {"content": "Hello "}, "finish_reason": None}],
    }
    chunk2 = {
        "id": "chatcmpl-stream-1",
        "object": "chat.completion.chunk",
        "created": 1700000000,
        "model": "gpt-4o",
        "choices": [{"index": 0, "delta": {"content": "world!"}, "finish_reason": "stop"}],
    }
    raw_sse = f"data: {json.dumps(chunk1)}\n\ndata: {json.dumps(chunk2)}\n\ndata: [DONE]\n\n"

    async def sse_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=raw_sse.encode("utf-8"),
            headers={"content-type": "text/event-stream"},
        )

    transport = httpx.MockTransport(sse_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAILikeProvider(
            base_url="https://api.openai.com/v1",
            api_key="upstream-secret-key",
            timeout_seconds=5.0,
            client=client,
        )

        req = ChatCompletionRequest(
            model="gpt-4o",
            messages=[ChatMessage(role="user", content="Stream please")],
            stream=True,
        )

        collected = []
        async for chunk in provider.stream_complete(req):
            collected.append(chunk)

        assert len(collected) == 2
        assert collected[0].choices[0].delta.content == "Hello "
        assert collected[1].choices[0].delta.content == "world!"


@pytest.mark.asyncio
async def test_openai_like_health_check() -> None:
    """Verify check_health returns True on 200 and False on failure."""

    async def health_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/models":
            return httpx.Response(200, json={"data": []})
        return httpx.Response(500)

    transport = httpx.MockTransport(health_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAILikeProvider(
            base_url="https://api.openai.com/v1",
            api_key="key",
            timeout_seconds=5.0,
            client=client,
        )
        assert await provider.check_health() is True

    # Health failure test
    async def fail_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Failed to connect")

    transport_fail = httpx.MockTransport(fail_handler)
    async with httpx.AsyncClient(transport=transport_fail) as client:
        provider_fail = OpenAILikeProvider(
            base_url="https://api.openai.com/v1",
            api_key="key",
            timeout_seconds=5.0,
            client=client,
        )
        assert await provider_fail.check_health() is False


@pytest.mark.asyncio
async def test_openai_like_stream_error_status() -> None:
    """Verify stream_complete raises RuntimeError when upstream returns non-200."""

    async def sse_fail_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"error": "Too Many Requests"})

    transport = httpx.MockTransport(sse_fail_handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAILikeProvider(
            base_url="https://api.openai.com/v1",
            api_key="key",
            timeout_seconds=5.0,
            client=client,
        )
        req = ChatCompletionRequest(
            model="gpt-4o",
            messages=[ChatMessage(role="user", content="Stream fail")],
            stream=True,
        )
        with pytest.raises(RuntimeError):
            async for _ in provider.stream_complete(req):
                pass
