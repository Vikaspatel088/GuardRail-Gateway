"""Regression tests for P1 Batch 1: Streaming Correctness."""

import json
from collections.abc import AsyncGenerator
from unittest.mock import patch

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import gateway.storage.redis as storage_redis
from gateway.config import settings
from gateway.middleware.auth import generate_api_key
from gateway.middleware.pii import PIIRedactionContext, PIIRedactionEngine
from gateway.middleware.ratelimit import BudgetManager
from gateway.providers.mock import MockLLMProvider
from gateway.providers.openai_like import OpenAILikeProvider
from gateway.providers.router import ResilientRouter
from gateway.schemas import (
    ChatCompletionChunk,
    ChatCompletionChunkChoice,
    ChatCompletionRequest,
    ChatDelta,
    ChatMessage,
    StreamFunctionCallDelta,
    StreamToolCallDelta,
    UsageInfo,
)
from gateway.storage.models import ApiKey, RequestAudit


def _parse_sse_events(sse_text: str) -> tuple[list[dict], bool]:
    """Parse SSE text into JSON event dicts and whether [DONE] was observed."""
    events: list[dict] = []
    saw_done = False
    for block in sse_text.strip().split("\n\n"):
        for line in block.splitlines():
            if line.startswith("data: "):
                raw = line[6:].strip()
                if raw == "[DONE]":
                    saw_done = True
                else:
                    events.append(json.loads(raw))
    return events, saw_done


# ---------------------------------------------------------------------------
# 1. Streaming PII Restoration Edge Cases (Unit)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_restore_streaming_splits_nested_escaped_and_multiple_types() -> None:
    engine = PIIRedactionEngine()
    ctx = PIIRedactionContext()

    raw_prompt = (
        "Email alice@example.com phone +91 9876543210 secret AKIAIOSFODNN7EXAMPLE "
        "and forged [EMAIL_1_forged]"
    )
    redacted, matches = engine.redact_text(raw_prompt, ctx, mode="mask")
    assert len(matches) == 3
    assert r"\[EMAIL_1_forged]" in redacted

    email_ph = next(k for k in ctx.restore_map if k.startswith("[EMAIL_"))
    phone_ph = next(k for k in ctx.restore_map if k.startswith("[PHONE_"))
    secret_ph = next(k for k in ctx.restore_map if k.startswith("[SECRET_"))

    # A. Placeholder split across 2 chunks
    async def two_chunks() -> AsyncGenerator[str, None]:
        mid = len(email_ph) // 2
        yield f"Start {email_ph[:mid]}"
        yield f"{email_ph[mid:]} end"

    out_two = "".join([p async for p in engine.restore_streaming(two_chunks(), ctx)])
    assert out_two == "Start alice@example.com end"

    # B. Placeholder split across 3+ chunks (1-char splits) with multiple PII types
    combined = f"E={email_ph}; P={phone_ph}; S={secret_ph}."

    async def multi_chunks() -> AsyncGenerator[str, None]:
        for i in range(0, len(combined), 2):
            yield combined[i : i + 2]

    out_multi = "".join([p async for p in engine.restore_streaming(multi_chunks(), ctx)])
    assert out_multi == "E=alice@example.com; P=+91 9876543210; S=AKIAIOSFODNN7EXAMPLE."

    # C. Nested brackets [[EMAIL_...] and [prefix [EMAIL_...]
    nested = f"[{email_ph} and [tag {phone_ph}"

    async def nested_chunks() -> AsyncGenerator[str, None]:
        for ch in nested:
            yield ch

    out_nested = "".join([p async for p in engine.restore_streaming(nested_chunks(), ctx)])
    assert out_nested == "[alice@example.com and [tag +91 9876543210"

    # D. Escaped bracket sequences \[EMAIL_... (including same-salt forgery attempt) split across chunks
    escaped = rf"Lit \[EMAIL_1_forged] and \[EMAIL_1_{ctx.salt}] but real {email_ph}"

    async def escaped_chunks() -> AsyncGenerator[str, None]:
        for ch in escaped:
            yield ch

    out_escaped = "".join([p async for p in engine.restore_streaming(escaped_chunks(), ctx)])
    assert out_escaped == (
        f"Lit [EMAIL_1_forged] and [EMAIL_1_{ctx.salt}] but real alice@example.com"
    )


@pytest.mark.asyncio
async def test_restore_streaming_cross_request_isolation() -> None:
    engine = PIIRedactionEngine()
    ctx_a = PIIRedactionContext()
    ctx_b = PIIRedactionContext()

    redacted_a, _ = engine.redact_text("Secret alice@a.com", ctx_a, mode="mask")
    ph_a = next(iter(ctx_a.restore_map))

    async def stream_a() -> AsyncGenerator[str, None]:
        yield f"Leaked? {ph_a}"

    # Context B (a different request) must NEVER restore Context A's placeholder
    out_b = "".join([p async for p in engine.restore_streaming(stream_a(), ctx_b)])
    assert "alice@a.com" not in out_b
    assert out_b == f"Leaked? {ph_a}"
    assert redacted_a != "Secret alice@a.com"


# ---------------------------------------------------------------------------
# 2. Full Pipeline Streaming SSE Contract, Audit, Budget & Cache Tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_streaming_normal_and_restore_pii_false_and_true_preserve_sse_contract(
    test_client: AsyncClient, db_session: AsyncSession
) -> None:
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="SSE Contract Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
        pii_mode="mask",
        injection_mode="block",
        restore_pii=False,
    )
    db_session.add(key)
    await db_session.commit()
    await db_session.refresh(key)

    # 1. Normal streaming without PII (restore_pii=False)
    resp_norm = await test_client.post(
        "/v1/chat/completions",
        json={
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Hello streaming world"}],
            "stream": True,
        },
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert resp_norm.status_code == 200
    events_norm, saw_done = _parse_sse_events(resp_norm.text)
    assert saw_done is True
    assert events_norm[0]["choices"][0]["delta"]["role"] == "assistant"
    assert events_norm[-1]["choices"][0]["finish_reason"] == "stop"
    assert all("usage" not in ev for ev in events_norm)

    # 2. Streaming with PII and restore_pii=False: placeholder stays masked in SSE
    resp_no_restore = await test_client.post(
        "/v1/chat/completions",
        json={
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Email alice@corp.com"}],
            "stream": True,
        },
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert resp_no_restore.status_code == 200
    assert "alice@corp.com" not in resp_no_restore.text
    assert "[EMAIL_" in resp_no_restore.text

    # 3. Streaming with PII and restore_pii=True: preserves role, finish_reason, [DONE], AND restores PII + records pii_counts
    key.restore_pii = True
    await db_session.commit()
    from gateway.middleware.auth_cache import global_auth_cache

    global_auth_cache.invalidate_by_id(key.id)

    async def mock_split_pii_stream(req: ChatCompletionRequest):
        ph = str(req.messages[0].content).split("Email ")[-1]
        yield (
            ChatCompletionChunk(
                id="chatcmpl-split-1",
                created=1700000000,
                model=req.model,
                choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(role="assistant"))],
            ),
            "primary",
        )
        # Split placeholder across 3 chunks
        p1, p2, p3 = ph[:4], ph[4:10], ph[10:]
        for piece in ["Found ", p1, p2, p3, " ok."]:
            yield (
                ChatCompletionChunk(
                    id="chatcmpl-split-1",
                    created=1700000000,
                    model=req.model,
                    choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(content=piece))],
                ),
                "primary",
            )
        yield (
            ChatCompletionChunk(
                id="chatcmpl-split-1",
                created=1700000000,
                model=req.model,
                choices=[
                    ChatCompletionChunkChoice(index=0, delta=ChatDelta(), finish_reason="stop")
                ],
            ),
            "primary",
        )

    with patch("gateway.main.gateway_router.stream_complete", side_effect=mock_split_pii_stream):
        resp_restore = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "Email alice@corp.com"}],
                "stream": True,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
    assert resp_restore.status_code == 200
    events_r, done_r = _parse_sse_events(resp_restore.text)
    assert done_r is True
    assert events_r[0]["choices"][0]["delta"]["role"] == "assistant"
    assert events_r[-1]["choices"][0]["finish_reason"] == "stop"
    assembled = "".join(
        ev["choices"][0]["delta"].get("content", "") for ev in events_r if ev["choices"]
    )
    assert assembled == "Found alice@corp.com ok."

    # Verify streaming audit recorded actual pii_counts (not {}) and text-based completion tokens
    req_id = resp_restore.headers["X-Request-ID"]
    audit = (
        await db_session.execute(select(RequestAudit).where(RequestAudit.request_id == req_id))
    ).scalar_one()
    assert audit.pii_counts == {"email": 1}
    # 6 content chunks were streamed for 3 words ("Found [EMAIL_...] ok.") -> must NOT equal chunk count (8)
    assert audit.completion_tokens == 3


@pytest.mark.asyncio
async def test_streaming_tool_calls_finish_reason_and_include_usage(
    test_client: AsyncClient, db_session: AsyncSession
) -> None:
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Tool & Usage Stream Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
        restore_pii=True,
    )
    db_session.add(key)
    await db_session.commit()
    await db_session.refresh(key)

    async def mock_tool_stream(req: ChatCompletionRequest):
        yield (
            ChatCompletionChunk(
                id="chatcmpl-tool-1",
                created=1700000000,
                model=req.model,
                choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(role="assistant"))],
            ),
            "primary",
        )
        yield (
            ChatCompletionChunk(
                id="chatcmpl-tool-1",
                created=1700000000,
                model=req.model,
                choices=[
                    ChatCompletionChunkChoice(
                        index=0,
                        delta=ChatDelta(
                            tool_calls=[
                                StreamToolCallDelta(
                                    index=0,
                                    id="call_abc",
                                    type="function",
                                    function=StreamFunctionCallDelta(
                                        name="get_weather", arguments=""
                                    ),
                                )
                            ]
                        ),
                    )
                ],
            ),
            "primary",
        )
        for frag in ['{"city":', '"Mumbai"}']:
            yield (
                ChatCompletionChunk(
                    id="chatcmpl-tool-1",
                    created=1700000000,
                    model=req.model,
                    choices=[
                        ChatCompletionChunkChoice(
                            index=0,
                            delta=ChatDelta(
                                tool_calls=[
                                    StreamToolCallDelta(
                                        index=0,
                                        function=StreamFunctionCallDelta(arguments=frag),
                                    )
                                ]
                            ),
                        )
                    ],
                ),
                "primary",
            )
        yield (
            ChatCompletionChunk(
                id="chatcmpl-tool-1",
                created=1700000000,
                model=req.model,
                choices=[
                    ChatCompletionChunkChoice(
                        index=0, delta=ChatDelta(), finish_reason="tool_calls"
                    )
                ],
            ),
            "primary",
        )
        yield (
            ChatCompletionChunk(
                id="chatcmpl-tool-1",
                created=1700000000,
                model=req.model,
                choices=[],
                usage=UsageInfo(prompt_tokens=19, completion_tokens=11, total_tokens=30),
            ),
            "primary",
        )

    with patch("gateway.main.gateway_router.stream_complete", side_effect=mock_tool_stream):
        resp = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "temperature": 0.0,
                "messages": [{"role": "user", "content": "Weather in Mumbai?"}],
                "stream": True,
                "stream_options": {"include_usage": True},
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )

    assert resp.status_code == 200
    events, saw_done = _parse_sse_events(resp.text)
    assert saw_done is True
    assert events[0]["choices"][0]["delta"]["role"] == "assistant"
    assert events[1]["choices"][0]["delta"]["tool_calls"][0]["function"]["name"] == "get_weather"
    arg_str = "".join(
        tc["function"].get("arguments", "")
        for ev in events
        if ev["choices"] and ev["choices"][0]["delta"].get("tool_calls")
        for tc in ev["choices"][0]["delta"]["tool_calls"]
    )
    assert arg_str == '{"city":"Mumbai"}'
    assert events[-2]["choices"][0]["finish_reason"] == "tool_calls"
    assert events[-1]["choices"] == []
    assert events[-1]["usage"] == {
        "prompt_tokens": 19,
        "completion_tokens": 11,
        "total_tokens": 30,
    }

    # Audit uses provider usage & tool-call streams are NOT cached
    req_id = resp.headers["X-Request-ID"]
    audit = (
        await db_session.execute(select(RequestAudit).where(RequestAudit.request_id == req_id))
    ).scalar_one()
    assert audit.prompt_tokens == 19
    assert audit.completion_tokens == 11
    r = await storage_redis.get_redis_client()
    assert await r.keys("cache:*") == []


@pytest.mark.asyncio
async def test_streaming_empty_and_failure_before_and_after_partial_output(
    test_client: AsyncClient, db_session: AsyncSession
) -> None:
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Stream Error Paths Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
        restore_pii=True,
    )
    db_session.add(key)
    await db_session.commit()
    await db_session.refresh(key)

    r = await storage_redis.get_redis_client()
    bm = BudgetManager(r)
    month_key = bm.get_current_month_key(key.id)

    # 1. Empty stream -> clean [DONE], 0 completion tokens, $0 cost, no cache write
    async def empty_stream(_req: ChatCompletionRequest):
        if False:
            yield  # pragma: no cover

    with patch("gateway.main.gateway_router.stream_complete", side_effect=empty_stream):
        resp_empty = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "temperature": 0.0,
                "messages": [{"role": "user", "content": "empty"}],
                "stream": True,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
    assert resp_empty.status_code == 200
    events_e, done_e = _parse_sse_events(resp_empty.text)
    assert events_e == []
    assert done_e is True
    assert float(await r.get(month_key) or 0.0) == pytest.approx(0.0, abs=1e-6)
    assert await r.keys("cache:*") == []

    # 2. Failure BEFORE first chunk (Timeout -> 504, RuntimeError -> 502, budget refunded, audited)
    async def fail_before_first(_req: ChatCompletionRequest):
        raise TimeoutError("Upstream timed out before first byte")
        yield  # pragma: no cover

    with patch("gateway.main.gateway_router.stream_complete", side_effect=fail_before_first):
        resp_504 = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "timeout"}],
                "stream": True,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
    assert resp_504.status_code == 504
    assert resp_504.json()["error"]["code"] == "upstream_timeout"
    assert float(await r.get(month_key) or 0.0) == pytest.approx(0.0, abs=1e-6)

    # 3. Router-level mid-stream failure must NOT fall back mid-stream
    class PartialFailPrimary(MockLLMProvider):
        async def stream_complete(self, request: ChatCompletionRequest):
            yield ChatCompletionChunk(
                id="chatcmpl-partial",
                model=request.model,
                choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(role="assistant"))],
            )
            yield ChatCompletionChunk(
                id="chatcmpl-partial",
                model=request.model,
                choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(content="partial "))],
            )
            raise RuntimeError("Mid-stream socket reset")

    test_router = ResilientRouter(
        primary_provider=PartialFailPrimary(),
        fallback_provider=MockLLMProvider(default_latency_ms=0),
    )

    with patch("gateway.main.gateway_router", test_router):
        resp_mid = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "temperature": 0.0,
                "messages": [{"role": "user", "content": "mid-stream fail"}],
                "stream": True,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
    assert resp_mid.status_code == 200
    events_mid, done_mid = _parse_sse_events(resp_mid.text)
    assert done_mid is False
    # Fallback text ("Mock response to:") must NOT appear after primary partial output
    assert "Mock response to:" not in resp_mid.text
    assert any("error" in ev and ev["error"]["code"] == "stream_error" for ev in events_mid)
    # Incomplete stream must NOT be cached
    assert await r.keys("cache:*") == []

    # Verify exactly 1 audit record per request (3 requests total)
    audits = (
        (await db_session.execute(select(RequestAudit).where(RequestAudit.key_id == key.id)))
        .scalars()
        .all()
    )
    assert len(audits) == 3
    by_id = {a.request_id: a for a in audits}
    assert by_id[resp_empty.headers["X-Request-ID"]].completion_tokens == 0
    assert by_id[resp_504.headers["X-Request-ID"]].status_code == 504
    assert by_id[resp_mid.headers["X-Request-ID"]].error_code == "stream_error"


@pytest.mark.asyncio
async def test_streaming_cache_write_replay_with_include_usage_and_no_cross_request_pii(
    test_client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(settings, "cache_enabled", True)

    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Stream Cache Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
        restore_pii=True,
    )
    db_session.add(key)
    await db_session.commit()
    await db_session.refresh(key)

    # 1. Non-PII deterministic stream: MISS writes cache, second request hits & replays with usage
    payload = {
        "model": "gpt-4o",
        "temperature": 0.0,
        "messages": [{"role": "user", "content": "Explain deterministic caching"}],
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    r1 = await test_client.post(
        "/v1/chat/completions", json=payload, headers={"Authorization": f"Bearer {plaintext}"}
    )
    assert r1.status_code == 200
    assert r1.headers["X-Cache-Lookup"] == "MISS"
    e1, d1 = _parse_sse_events(r1.text)
    assert d1 is True
    assert e1[-1]["usage"]["total_tokens"] > 0

    r2 = await test_client.post(
        "/v1/chat/completions", json=payload, headers={"Authorization": f"Bearer {plaintext}"}
    )
    assert r2.status_code == 200
    assert r2.headers["X-Cache-Lookup"] == "HIT"
    e2, d2 = _parse_sse_events(r2.text)
    assert d2 is True
    assert e2[0]["choices"][0]["delta"]["role"] == "assistant"
    assert e2[-2]["choices"][0]["finish_reason"] == "stop"
    assert e2[-1]["choices"] == []
    assert e2[-1]["usage"]["total_tokens"] > 0

    # 2. Stream with PII stores ONLY redacted placeholders in Redis and never restores for another request
    pii_payload = {
        "model": "gpt-4o",
        "temperature": 0.0,
        "messages": [{"role": "user", "content": "Email secret_owner@acme.com"}],
        "stream": True,
    }
    r_pii = await test_client.post(
        "/v1/chat/completions", json=pii_payload, headers={"Authorization": f"Bearer {plaintext}"}
    )
    assert r_pii.status_code == 200
    assert "secret_owner@acme.com" in r_pii.text

    redis_client = await storage_redis.get_redis_client()
    for cache_k in await redis_client.keys("cache:*"):
        raw_val = await redis_client.get(cache_k)
        assert "secret_owner@acme.com" not in (raw_val or "")


@pytest.mark.asyncio
async def test_streaming_length_finish_reason_startup_502_and_openai_like_timeout(
    test_client: AsyncClient, db_session: AsyncSession
) -> None:
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Finish Reason & 502 Stream Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
        restore_pii=True,
    )
    db_session.add(key)
    await db_session.commit()
    await db_session.refresh(key)

    # 1. Non-"stop" finish_reason ("length") preserved through restore_pii=True
    async def mock_length_stream(req: ChatCompletionRequest):
        yield (
            ChatCompletionChunk(
                id="chatcmpl-len-1",
                created=1700000000,
                model=req.model,
                choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(role="assistant"))],
            ),
            "primary",
        )
        yield (
            ChatCompletionChunk(
                id="chatcmpl-len-1",
                created=1700000000,
                model=req.model,
                choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(content="truncated"))],
            ),
            "primary",
        )
        yield (
            ChatCompletionChunk(
                id="chatcmpl-len-1",
                created=1700000000,
                model=req.model,
                choices=[
                    ChatCompletionChunkChoice(index=0, delta=ChatDelta(), finish_reason="length")
                ],
            ),
            "primary",
        )

    with patch("gateway.main.gateway_router.stream_complete", side_effect=mock_length_stream):
        resp_len = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "cut off"}],
                "stream": True,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
    assert resp_len.status_code == 200
    events_len, done_len = _parse_sse_events(resp_len.text)
    assert done_len is True
    assert events_len[-1]["choices"][0]["finish_reason"] == "length"

    # 2. Failure before first chunk (RuntimeError -> 502)
    async def fail_502(_req: ChatCompletionRequest):
        raise RuntimeError("Upstream connection refused")
        yield  # pragma: no cover

    with patch("gateway.main.gateway_router.stream_complete", side_effect=fail_502):
        resp_502 = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": "fail 502"}],
                "stream": True,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
    assert resp_502.status_code == 502
    assert resp_502.json()["error"]["code"] == "upstream_error"

    # 3. OpenAILikeProvider.stream_complete normalizes httpx.ReadTimeout -> TimeoutError
    def _timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Upstream read timeout")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_timeout_handler)) as mock_client:
        provider = OpenAILikeProvider(
            base_url="https://api.example.com/v1", api_key="sk-test", client=mock_client
        )
        req = ChatCompletionRequest(
            model="gpt-4o",
            messages=[ChatMessage(role="user", content="hello")],
            stream=True,
        )
        with pytest.raises(TimeoutError):
            async for _ in provider.stream_complete(req):
                pass
