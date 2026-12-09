"""End-to-end smoke tests using the official OpenAI Python SDK.

Verifies Day 1 Exit Criterion:
'Official OpenAI Python SDK works against the gateway with only base_url changed,
both streaming and non-streaming.'
"""

import openai
import pytest
from httpx import AsyncClient

from gateway.storage.models import ApiKey


@pytest.mark.asyncio
async def test_openai_sdk_non_streaming(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """Verify official OpenAI AsyncOpenAI client works out of the box with only base_url changed."""
    _, plaintext_key = active_api_key

    # Initialize official OpenAI client with gateway base_url and custom httpx client
    client = openai.AsyncOpenAI(
        api_key=plaintext_key,
        base_url="http://test/v1",
        http_client=test_client,
    )

    response = await client.chat.completions.create(
        model="gpt-4o",
        messages=[
            {"role": "system", "content": "You are a helpful coding assistant."},
            {"role": "user", "content": "Explain binary search in one sentence."},
        ],
        temperature=0.5,
        stream=False,
    )

    assert response.id.startswith("chatcmpl-mock-")
    assert response.model == "gpt-4o"
    assert len(response.choices) > 0
    assert response.choices[0].message.role == "assistant"
    assert response.choices[0].message.content is not None
    assert "Mock response to:" in response.choices[0].message.content
    assert response.usage is not None
    assert response.usage.total_tokens > 0


@pytest.mark.asyncio
async def test_openai_sdk_streaming(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """Verify official OpenAI AsyncOpenAI client handles streaming chunk generation."""
    _, plaintext_key = active_api_key

    client = openai.AsyncOpenAI(
        api_key=plaintext_key,
        base_url="http://test/v1",
        http_client=test_client,
    )

    stream = await client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": "Stream this test sentence."}],
        stream=True,
    )

    collected_content = []
    chunk_count = 0
    async for chunk in stream:
        chunk_count += 1
        if chunk.choices and chunk.choices[0].delta.content:
            collected_content.append(chunk.choices[0].delta.content)

    assert chunk_count >= 2
    full_text = "".join(collected_content)
    assert len(full_text) > 0
    assert "Mock response to:" in full_text


@pytest.mark.asyncio
async def test_openai_sdk_models_list(
    test_client: AsyncClient, active_api_key: tuple[ApiKey, str]
) -> None:
    """Verify official OpenAI SDK models.list() works seamlessly."""
    _, plaintext_key = active_api_key

    client = openai.AsyncOpenAI(
        api_key=plaintext_key,
        base_url="http://test/v1",
        http_client=test_client,
    )

    models_page = await client.models.list()
    model_ids = [m.id for m in models_page.data]
    assert "gpt-4o" in model_ids
    assert "gpt-3.5-turbo" in model_ids


@pytest.mark.asyncio
async def test_openai_sdk_auth_error(test_client: AsyncClient) -> None:
    """Verify official OpenAI SDK raises AuthenticationError on invalid key."""
    client = openai.AsyncOpenAI(
        api_key="gr_live_invalid_bad_key" + "0" * 46,
        base_url="http://test/v1",
        http_client=test_client,
    )

    with pytest.raises(openai.AuthenticationError):
        await client.chat.completions.create(
            model="gpt-4o",
            messages=[{"role": "user", "content": "This should fail authentication."}],
        )
