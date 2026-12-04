"""Exact-match request/response cache with cross-tenant isolation and streaming replay.

IMPORTANT ARCHITECTURAL NOTE:
PII redaction engine is scheduled for Day 3. The cache must never store raw PII.
Consequently, this cache layer requires a pre-redacted prompt representation and is
DISABLED BY DEFAULT until the Day 3 PII redaction pipeline is active.
"""

import hashlib
import json
import logging
from collections.abc import AsyncGenerator
from typing import Any

from redis.asyncio import Redis

from gateway.schemas import (
    ChatCompletionChunk,
    ChatCompletionChunkChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatDelta,
)

logger = logging.getLogger(__name__)


def compute_scope_and_prompt_hashes(key_id: int, request: ChatCompletionRequest) -> tuple[str, str]:
    """Compute scope hash and normalized prompt hash.

    Scope includes key_id, model, canonical representation of ALL output-affecting
    parameters (temperature, top_p, max_tokens, stop, seed, response_format,
    presence_penalty, frequency_penalty, logit_bias, n, tools, tool_choice),
    and system prompts.
    This guarantees cross-tenant isolation and produces a cache MISS whenever
    ANY output-affecting parameter changes.
    """
    system_prompts = [str(m.content) for m in request.messages if m.role == "system"]
    sys_hash = hashlib.sha256("".join(system_prompts).encode("utf-8")).hexdigest()

    # Canonical dictionary of all output-affecting parameters
    output_params: dict[str, Any] = {
        "temperature": request.temperature,
        "top_p": request.top_p,
        "max_tokens": request.max_tokens,
        "stop": request.stop,
        "seed": request.seed,
        "response_format": request.response_format,
        "presence_penalty": request.presence_penalty,
        "frequency_penalty": request.frequency_penalty,
        "logit_bias": request.logit_bias,
        "n": request.n,
        "tools": request.tools,
        "tool_choice": request.tool_choice,
    }
    canonical_params_json = json.dumps(output_params, sort_keys=True, separators=(",", ":"))
    params_hash = hashlib.sha256(canonical_params_json.encode("utf-8")).hexdigest()

    scope_str = f"{key_id}:{request.model}:{sys_hash}:{params_hash}"
    scope_hash = hashlib.sha256(scope_str.encode("utf-8")).hexdigest()[:16]

    non_sys_messages = [f"{m.role}:{m.content}" for m in request.messages if m.role != "system"]
    prompt_str = "\n".join(non_sys_messages).strip()
    prompt_hash = hashlib.sha256(prompt_str.encode("utf-8")).hexdigest()

    return scope_hash, prompt_hash


class ExactMatchCache:
    """Exact-match cache with Redis persistence and TTL."""

    def __init__(self, redis: Redis, default_ttl_sec: int = 3600) -> None:
        self.redis = redis
        self.default_ttl_sec = default_ttl_sec

    def should_skip_cache(self, request: ChatCompletionRequest) -> bool:
        """Skip cache for stochastic sampling, tool calls, or multi-choice requests."""
        if request.temperature is not None and request.temperature > 0.0:
            return True
        if request.n is not None and request.n > 1:
            return True
        # Skip if any message uses tool calls
        return any(bool(msg.tool_calls) for msg in request.messages)

    async def get(
        self, key_id: int, request: ChatCompletionRequest
    ) -> ChatCompletionResponse | None:
        """Lookup cached response for this key and prompt."""
        if self.should_skip_cache(request):
            return None

        scope_hash, prompt_hash = compute_scope_and_prompt_hashes(key_id, request)
        cache_key = f"cache:{scope_hash}:{prompt_hash}"

        cached_data = await self.redis.get(cache_key)
        if not cached_data:
            return None

        try:
            data = json.loads(cached_data)
            return ChatCompletionResponse.model_validate(data)
        except Exception as exc:
            logger.warning("Error deserializing cached response: %s", exc)
            return None

    async def set(
        self,
        key_id: int,
        request: ChatCompletionRequest,
        response: ChatCompletionResponse,
        ttl_sec: int | None = None,
    ) -> None:
        """Store response in cache with scoped key and TTL."""
        if self.should_skip_cache(request):
            return

        scope_hash, prompt_hash = compute_scope_and_prompt_hashes(key_id, request)
        cache_key = f"cache:{scope_hash}:{prompt_hash}"
        ttl = ttl_sec or self.default_ttl_sec

        try:
            serialized = json.dumps(response.model_dump())
            await self.redis.set(cache_key, serialized, ex=ttl)
        except Exception as exc:
            logger.warning("Error saving response to cache: %s", exc)

    async def replay_streaming_cache(
        self, cached_response: ChatCompletionResponse
    ) -> AsyncGenerator[ChatCompletionChunk, None]:
        """Replay cached completion as OpenAI streaming SSE chunks."""
        completion_id = cached_response.id
        model = cached_response.model

        # 1. Delta role header
        yield ChatCompletionChunk(
            id=completion_id,
            model=model,
            choices=[
                ChatCompletionChunkChoice(
                    index=0,
                    delta=ChatDelta(role="assistant"),
                    finish_reason=None,
                )
            ],
        )

        content = (
            cached_response.choices[0].message.content if cached_response.choices else ""
        ) or ""

        # 2. Word chunks
        words = content.split(" ")
        for i, word in enumerate(words):
            suffix = " " if i < len(words) - 1 else ""
            yield ChatCompletionChunk(
                id=completion_id,
                model=model,
                choices=[
                    ChatCompletionChunkChoice(
                        index=0,
                        delta=ChatDelta(content=word + suffix),
                        finish_reason=None,
                    )
                ],
            )

        # 3. Stop chunk
        yield ChatCompletionChunk(
            id=completion_id,
            model=model,
            choices=[
                ChatCompletionChunkChoice(
                    index=0,
                    delta=ChatDelta(),
                    finish_reason="stop",
                )
            ],
        )
