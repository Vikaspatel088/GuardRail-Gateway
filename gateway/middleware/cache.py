"""Exact-match request/response cache with cross-tenant isolation and streaming replay.

IMPORTANT ARCHITECTURAL NOTE:
PII redaction engine is scheduled for Day 3. The cache must never store raw PII.
Consequently, this cache layer requires a pre-redacted prompt representation and is
DISABLED BY DEFAULT until the Day 3 PII redaction pipeline is active.
"""

import hashlib
import hmac
import json
import logging
import secrets
from collections.abc import AsyncGenerator
from typing import Any

from redis.asyncio import Redis

from gateway.config import settings
from gateway.middleware.pii import PIIRedactionContext
from gateway.schemas import (
    ChatCompletionChunk,
    ChatCompletionChunkChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatDelta,
)

logger = logging.getLogger(__name__)
_EPHEMERAL_DEV_CACHE_SECRET: bytes = secrets.token_bytes(32)


def resolve_cache_hmac_secret() -> bytes:
    """Resolve dedicated HMAC key for PII cache hashing without static fallbacks or ADMIN_TOKEN reuse."""
    raw = (settings.cache_hmac_secret or "").strip()
    admin_raw = (settings.admin_token or "").strip()

    if raw:
        if admin_raw and hmac.compare_digest(raw, admin_raw):
            raise RuntimeError("CACHE_HMAC_SECRET must be distinct from ADMIN_TOKEN.")
        if settings.gateway_env.lower() == "production" and len(raw) < 16:
            raise RuntimeError(
                "CACHE_HMAC_SECRET must be at least 16 characters in production environments."
            )
        return raw.encode("utf-8")

    if settings.gateway_env.lower() == "production":
        raise RuntimeError(
            "CACHE_HMAC_SECRET must be set when request caching is enabled in production."
        )

    return _EPHEMERAL_DEV_CACHE_SECRET


def _canonicalize_message_content(content: Any, pii_context: PIIRedactionContext | None) -> str:
    if pii_context is None:
        return str(content)
    if isinstance(content, str):
        return pii_context.canonicalize_text_for_cache(content)
    if isinstance(content, list):
        parts: list[Any] = []
        for part in content:
            if (
                isinstance(part, dict)
                and part.get("type") == "text"
                and isinstance(part.get("text"), str)
            ):
                parts.append(
                    {**part, "text": pii_context.canonicalize_text_for_cache(part["text"])}
                )
            else:
                parts.append(part)
        return json.dumps(parts, sort_keys=True, separators=(",", ":"))
    return str(content)


def compute_scope_and_prompt_hashes(
    key_id: int,
    request: ChatCompletionRequest,
    pii_mode: str = "mask",
    pii_type_config: dict[str, str] | None = None,
    restore_pii: bool = False,
    pii_context: PIIRedactionContext | None = None,
) -> tuple[str, str]:
    """Compute scope hash and normalized prompt hash.

    Scope includes key_id, model, canonical representation of ALL output-affecting
    parameters, system prompts, and PII policy configuration.
    When pii_context is supplied, placeholders are canonicalized and keyed HMACs of the
    original PII values are mixed into the prompt hash so identical PII prompts hit cache
    for the same key while different PII values or keys remain strictly isolated.
    """
    system_prompts = [
        _canonicalize_message_content(m.content, pii_context)
        for m in request.messages
        if m.role == "system"
    ]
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

    policy_part = ""
    if pii_context is not None or pii_type_config or pii_mode != "mask" or restore_pii:
        policy_json = json.dumps(
            {
                "pii_mode": pii_mode,
                "pii_type_config": pii_type_config or {},
                "restore_pii": restore_pii,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        policy_part = f":{hashlib.sha256(policy_json.encode('utf-8')).hexdigest()[:16]}"

    scope_str = f"{key_id}:{request.model}:{sys_hash}:{params_hash}{policy_part}"
    scope_hash = hashlib.sha256(scope_str.encode("utf-8")).hexdigest()[:16]

    non_sys_messages = [
        f"{m.role}:{_canonicalize_message_content(m.content, pii_context)}"
        for m in request.messages
        if m.role != "system"
    ]
    prompt_str = "\n".join(non_sys_messages).strip()
    if pii_context is not None and pii_context.redacted_values:
        hmac_secret = resolve_cache_hmac_secret()
        value_digests = [
            hmac.new(
                hmac_secret,
                f"{key_id}:{pii_type}:{val}".encode(),
                hashlib.sha256,
            ).hexdigest()
            for pii_type, val in pii_context.redacted_values
        ]
        prompt_str = f"{prompt_str}|pii:{','.join(value_digests)}"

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
        if request.tools or request.tool_choice:
            return True
        # Skip if any message uses tool calls
        return any(bool(msg.tool_calls) for msg in request.messages)

    async def get(
        self,
        key_id: int,
        request: ChatCompletionRequest,
        pii_mode: str = "mask",
        pii_type_config: dict[str, str] | None = None,
        restore_pii: bool = False,
        pii_context: PIIRedactionContext | None = None,
    ) -> ChatCompletionResponse | None:
        """Lookup cached response for this key and prompt."""
        if self.should_skip_cache(request):
            return None

        scope_hash, prompt_hash = compute_scope_and_prompt_hashes(
            key_id,
            request,
            pii_mode=pii_mode,
            pii_type_config=pii_type_config,
            restore_pii=restore_pii,
            pii_context=pii_context,
        )
        cache_key = f"cache:{scope_hash}:{prompt_hash}"

        cached_data = await self.redis.get(cache_key)
        if not cached_data:
            return None

        try:
            data = json.loads(cached_data)
            resp = ChatCompletionResponse.model_validate(data)
            if pii_context is not None:
                resp = pii_context.rehydrate_cached_response(resp)
            return resp
        except Exception as exc:
            logger.warning("Error deserializing cached response: %s", exc)
            return None

    async def set(
        self,
        key_id: int,
        request: ChatCompletionRequest,
        response: ChatCompletionResponse,
        ttl_sec: int | None = None,
        pii_mode: str = "mask",
        pii_type_config: dict[str, str] | None = None,
        restore_pii: bool = False,
        pii_context: PIIRedactionContext | None = None,
    ) -> None:
        """Store response in cache with scoped key and TTL."""
        if self.should_skip_cache(request):
            return

        scope_hash, prompt_hash = compute_scope_and_prompt_hashes(
            key_id,
            request,
            pii_mode=pii_mode,
            pii_type_config=pii_type_config,
            restore_pii=restore_pii,
            pii_context=pii_context,
        )
        cache_key = f"cache:{scope_hash}:{prompt_hash}"
        ttl = ttl_sec or self.default_ttl_sec

        storable_response = (
            pii_context.canonicalize_response_for_cache(response)
            if pii_context is not None
            else response
        )

        try:
            serialized = json.dumps(storable_response.model_dump())
            await self.redis.set(cache_key, serialized, ex=ttl)
        except Exception as exc:
            logger.warning("Error saving response to cache: %s", exc)

    async def replay_streaming_cache(
        self,
        cached_response: ChatCompletionResponse,
        include_usage: bool = False,
    ) -> AsyncGenerator[ChatCompletionChunk, None]:
        """Replay cached completion as OpenAI streaming SSE chunks."""
        completion_id = cached_response.id
        model = cached_response.model
        finish_reason = (
            cached_response.choices[0].finish_reason if cached_response.choices else "stop"
        ) or "stop"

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
        if content:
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

        # 3. Stop chunk preserving cached finish_reason
        yield ChatCompletionChunk(
            id=completion_id,
            model=model,
            choices=[
                ChatCompletionChunkChoice(
                    index=0,
                    delta=ChatDelta(),
                    finish_reason=finish_reason,
                )
            ],
        )

        # 4. Usage chunk if requested
        if include_usage:
            yield ChatCompletionChunk(
                id=completion_id,
                model=model,
                choices=[],
                usage=cached_response.usage,
            )
