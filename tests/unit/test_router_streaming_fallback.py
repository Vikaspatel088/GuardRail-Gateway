"""Unit tests for ResilientRouter stream_complete fallback and failure handling."""

import pytest

from gateway.providers.mock import MockLLMProvider
from gateway.providers.router import ResilientRouter
from gateway.schemas import ChatCompletionRequest, ChatMessage


@pytest.mark.asyncio
async def test_router_stream_complete_fallback() -> None:
    """Verify router stream_complete fails over to fallback provider if primary fails."""
    primary = MockLLMProvider()
    primary.simulate_timeout = True  # Primary fails

    fallback = MockLLMProvider()  # Fallback succeeds

    router = ResilientRouter(primary_provider=primary, fallback_provider=fallback)

    req = ChatCompletionRequest(
        model="gpt-4o",
        messages=[ChatMessage(role="user", content="Stream fallback test")],
        stream=True,
    )

    chunks = []
    providers_used = []
    async for chunk, prov in router.stream_complete(req):
        chunks.append(chunk)
        providers_used.append(prov)

    assert len(chunks) > 0
    assert "fallback" in providers_used


@pytest.mark.asyncio
async def test_router_stream_complete_all_fail() -> None:
    """Verify router stream_complete raises RuntimeError when all providers fail."""
    primary = MockLLMProvider()
    primary.simulate_timeout = True

    fallback = MockLLMProvider()
    fallback.simulate_timeout = True

    router = ResilientRouter(primary_provider=primary, fallback_provider=fallback)

    req = ChatCompletionRequest(
        model="gpt-4o",
        messages=[ChatMessage(role="user", content="All fail test")],
        stream=True,
    )

    with pytest.raises(TimeoutError):
        async for _ in router.stream_complete(req):
            pass
