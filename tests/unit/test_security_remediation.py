"""Regression tests for Consolidated P0/P1 Security & Streaming Remediation."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncGenerator
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

import gateway.middleware.cache as cache_mod
import gateway.storage.redis as storage_redis
from gateway.audit import JSONFormatter, LogRedactionFilter
from gateway.config import settings
from gateway.detectors.classifier import TFIDFLogisticClassifier
from gateway.detectors.pii_rules import PIIRuleDetector
from gateway.middleware.auth import generate_api_key
from gateway.middleware.injection import InjectionDefenseEngine
from gateway.middleware.pii import PIIRedactionContext, PIIRedactionEngine
from gateway.middleware.ratelimit import BudgetManager
from gateway.providers.breaker import RedisCircuitBreaker
from gateway.providers.openai_like import OpenAILikeProvider
from gateway.schemas import (
    ChatCompletionChunk,
    ChatCompletionChunkChoice,
    ChatCompletionRequest,
    ChatDelta,
    ChatMessage,
)
from gateway.storage.models import ApiKey, RequestAudit


def _parse_sse_events(sse_text: str) -> tuple[list[dict], bool]:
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
# Batch A.1 — Production Docker Compose Port Reset Verification
# ---------------------------------------------------------------------------


def test_prod_compose_uses_reset_for_published_ports_and_requires_hmac_secret() -> None:
    """docker-compose.prod.yml must use Compose v2 '!reset []' to unpublish dev host ports."""
    prod_text = Path("docker-compose.prod.yml").read_text(encoding="utf-8")
    base_text = Path("docker-compose.yml").read_text(encoding="utf-8")
    assert "ports: !reset []" in prod_text
    assert prod_text.count("ports: !reset []") >= 2
    assert "CACHE_HMAC_SECRET=${CACHE_HMAC_SECRET:?" in prod_text
    assert "CACHE_HMAC_SECRET=${CACHE_HMAC_SECRET:?" in base_text


# ---------------------------------------------------------------------------
# Batch A.2 — Classifier Checksum Fail-Closed (Missing / Empty / Malformed / Mismatched)
# ---------------------------------------------------------------------------


def test_classifier_rejects_missing_empty_malformed_and_mismatched_checksums(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    weights_path = Path(settings.classifier_weights_path)
    assert weights_path.exists()

    for bad_checksum in (None, "", "   ", "not-a-sha256", "ab" * 31, "g" * 64, "0" * 64):
        monkeypatch.setattr(settings, "classifier_weights_sha256", bad_checksum or "")
        with pytest.raises(RuntimeError, match="integrity check failed"):
            TFIDFLogisticClassifier(weights_path=weights_path, expected_sha256=bad_checksum)

        with pytest.raises(RuntimeError, match="integrity check failed"):
            InjectionDefenseEngine(classifier_enabled=True)


def test_classifier_loads_cleanly_with_valid_pinned_checksum() -> None:
    engine = InjectionDefenseEngine(classifier_enabled=True)
    assert engine.classifier is not None
    res = engine.evaluate_text("Summarize how mutual TLS certificates are verified.")
    assert res.decision == "allow"


# ---------------------------------------------------------------------------
# Batch A.3 — Dedicated CACHE_HMAC_SECRET Isolation & Rotation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dedicated_cache_hmac_secret_policy_and_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r = await storage_redis.get_redis_client()
    engine = PIIRedactionEngine()

    # 1. Production requires CACHE_HMAC_SECRET (missing / short / equal to ADMIN_TOKEN fail closed)
    monkeypatch.setattr(settings, "gateway_env", "production")
    monkeypatch.setattr(settings, "admin_token", "prod_admin_token_1234567890")
    for bad_secret in (None, "", "   ", "too_short", "prod_admin_token_1234567890"):
        monkeypatch.setattr(settings, "cache_hmac_secret", bad_secret)
        with pytest.raises(RuntimeError, match="CACHE_HMAC_SECRET"):
            cache_mod.resolve_cache_hmac_secret()

    # 2. Development unset secret uses per-process CSPRNG bytes (not hardcoded static literal or ADMIN_TOKEN)
    monkeypatch.setattr(settings, "gateway_env", "development")
    monkeypatch.setattr(settings, "admin_token", "dev_admin_token_1234567890")
    monkeypatch.setattr(settings, "cache_hmac_secret", None)
    dev_secret = cache_mod.resolve_cache_hmac_secret()
    assert len(dev_secret) == 32
    assert b"guardrail-cache-hmac-default" not in dev_secret
    assert b"dev_admin_token_1234567890" not in dev_secret

    # 3. Secret rotation isolates cache hashes cleanly
    monkeypatch.setattr(settings, "gateway_env", "production")
    monkeypatch.setattr(settings, "cache_hmac_secret", "cache_hmac_secret_generation_001")

    raw_prompt = "Dispatch report to alice@example.com"
    ctx1 = PIIRedactionContext()
    red1, _ = engine.redact_text(raw_prompt, ctx1, mode="mask")
    req1 = ChatCompletionRequest(
        model="gpt-4o", temperature=0.0, messages=[ChatMessage(role="user", content=red1)]
    )

    from gateway.schemas import ChatCompletionChoice, ChatCompletionResponse, ChatResponseMessage

    sample_resp = ChatCompletionResponse(
        id="chatcmpl-hmac",
        model="gpt-4o",
        choices=[
            ChatCompletionChoice(
                index=0,
                message=ChatResponseMessage(content=f"Sent to {next(iter(ctx1.restore_map))}"),
                finish_reason="stop",
            )
        ],
    )
    cache = cache_mod.ExactMatchCache(r)
    await cache.set(
        key_id=10, request=req1, response=sample_resp, pii_context=ctx1, restore_pii=True
    )

    # Same key + same secret hits
    ctx2 = PIIRedactionContext()
    red2, _ = engine.redact_text(raw_prompt, ctx2, mode="mask")
    req2 = ChatCompletionRequest(
        model="gpt-4o", temperature=0.0, messages=[ChatMessage(role="user", content=red2)]
    )
    assert await cache.get(key_id=10, request=req2, pii_context=ctx2, restore_pii=True) is not None

    # After rotating CACHE_HMAC_SECRET, old cache entry cleanly misses
    monkeypatch.setattr(settings, "cache_hmac_secret", "cache_hmac_secret_generation_002")
    assert await cache.get(key_id=10, request=req2, pii_context=ctx2, restore_pii=True) is None


# ---------------------------------------------------------------------------
# Batch A.4 — Exception Traceback & Message Secret / PII Redaction
# ---------------------------------------------------------------------------


def test_json_formatter_scrubs_tracebacks_urls_tokens_and_raw_pii() -> None:
    flt = LogRedactionFilter()
    formatter = JSONFormatter()

    secret_live = "gr_live_1234567890abcdef1234567890abcdef"
    secret_sk = "sk-proj-abc1234567890xyz987654"
    secret_url = "postgresql://pgadmin:UltraPass99!@postgres.internal:5432/prod?api_key=leakme123"
    raw_email = "victim.user@enterprise.org"
    raw_phone = "+91 9876543210"

    try:
        raise ValueError(
            f"Upstream failure calling {secret_url} with Authorization: Bearer topsecret_jwt.abc.def, "
            f"{secret_live}, {secret_sk}, user {raw_email}, phone {raw_phone}"
        )
    except ValueError:
        import sys

        exc_info = sys.exc_info()
        rec = logging.LogRecord(
            name="gateway.test",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="Failure for key %s at url %s",
            args=(secret_live, secret_url),
            exc_info=exc_info,
        )

    assert flt.filter(rec) is True
    rendered = formatter.format(rec)
    parsed = json.loads(rendered)

    combined = f"{parsed['message']}\n{parsed['exception']}"
    for sensitive in (
        secret_live,
        secret_sk,
        "UltraPass99!",
        "leakme123",
        "topsecret_jwt.abc.def",
        raw_email,
        raw_phone,
    ):
        assert sensitive not in combined, f"Leaked {sensitive!r} in formatted log output!"


# ---------------------------------------------------------------------------
# Batch B — Streaming Cancellation, Timeouts, Long-Lived Streams & Malformed SSE
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_streaming_long_lived_stream_succeeds_past_preheader_timeout(
    test_client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Healthy SSE streams whose total duration exceeds request_timeout_seconds after headers start complete cleanly."""
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Long Stream Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
    )
    db_session.add(key)
    await db_session.commit()

    monkeypatch.setattr(settings, "request_timeout_seconds", 0.25)
    monkeypatch.setattr(settings, "upstream_timeout_seconds", 1.0)

    async def slow_healthy_stream(req: ChatCompletionRequest):
        yield (
            ChatCompletionChunk(
                id="chatcmpl-long",
                created=1700000000,
                model=req.model,
                choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(role="assistant"))],
            ),
            "primary",
        )
        for token in ("One ", "two ", "three."):
            await asyncio.sleep(0.11)  # Total 0.33s > request_timeout_seconds (0.25s)
            yield (
                ChatCompletionChunk(
                    id="chatcmpl-long",
                    created=1700000000,
                    model=req.model,
                    choices=[ChatCompletionChunkChoice(index=0, delta=ChatDelta(content=token))],
                ),
                "primary",
            )
        yield (
            ChatCompletionChunk(
                id="chatcmpl-long",
                created=1700000000,
                model=req.model,
                choices=[
                    ChatCompletionChunkChoice(index=0, delta=ChatDelta(), finish_reason="stop")
                ],
            ),
            "primary",
        )

    with patch("gateway.main.gateway_router.stream_complete", side_effect=slow_healthy_stream):
        resp = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "stream": True,
                "messages": [{"role": "user", "content": "Long healthy stream"}],
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )

    assert resp.status_code == 200
    events, saw_done = _parse_sse_events(resp.text)
    assert saw_done is True
    text = "".join(ev["choices"][0]["delta"].get("content", "") for ev in events if ev["choices"])
    assert text == "One two three."


@pytest.mark.asyncio
async def test_streaming_midstream_idle_timeout_and_cancellation_audits_and_cleanup(
    test_client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify mid-stream idle timeout (504 SSE) and CancelledError (before & after first chunk) never cache or fabricate [DONE]."""
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Stream Timeout & Cancel Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=100,
        burst=20,
        monthly_budget_usd=50.0,
        allowed_models=["*"],
    )
    db_session.add(key)
    await db_session.commit()
    await db_session.refresh(key)

    r = await storage_redis.get_redis_client()
    bm = BudgetManager(r)
    month_key = bm.get_current_month_key(key.id)

    monkeypatch.setattr(settings, "request_timeout_seconds", 2.0)
    monkeypatch.setattr(settings, "upstream_timeout_seconds", 0.05)

    # 1. Idle timeout AFTER headers + 1st chunk
    stalled_closed = False

    async def stall_mid_stream(
        req: ChatCompletionRequest,
    ) -> AsyncGenerator[tuple[ChatCompletionChunk, str], None]:
        nonlocal stalled_closed
        try:
            yield (
                ChatCompletionChunk(
                    id="chatcmpl-stall",
                    created=1700000000,
                    model=req.model,
                    choices=[
                        ChatCompletionChunkChoice(
                            index=0, delta=ChatDelta(role="assistant", content="Start ")
                        )
                    ],
                ),
                "primary",
            )
            await asyncio.sleep(0.3)
        finally:
            stalled_closed = True

    with patch("gateway.main.gateway_router.stream_complete", side_effect=stall_mid_stream):
        resp_timeout = await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "temperature": 0.0,
                "stream": True,
                "messages": [{"role": "user", "content": "Stall test"}],
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )

    assert resp_timeout.status_code == 200
    assert stalled_closed is True
    events_t, done_t = _parse_sse_events(resp_timeout.text)
    assert done_t is False
    assert any("error" in ev and ev["error"]["code"] == "upstream_timeout" for ev in events_t)
    assert await r.keys("cache:*") == []

    # 2. Client disconnect / CancelledError BEFORE first chunk
    closed_before = False

    async def cancel_before_first(_req: ChatCompletionRequest):
        nonlocal closed_before
        try:
            await asyncio.sleep(0)
            raise asyncio.CancelledError("Client aborted before first byte")
            yield  # pragma: no cover
        finally:
            closed_before = True

    with (
        patch("gateway.main.gateway_router.stream_complete", side_effect=cancel_before_first),
        pytest.raises(asyncio.CancelledError),
    ):
        await test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "stream": True,
                "messages": [{"role": "user", "content": "Cancel before 1st"}],
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
    assert closed_before is True
    assert float(await r.get(month_key) or 0.0) == pytest.approx(0.0, abs=1e-4)

    # 3. Client disconnect mid-stream via ASGI http.disconnect AFTER first chunk
    from gateway.main import app as asgi_app

    closed_after = False
    disconnect_event = asyncio.Event()
    sent_bodies: list[bytes] = []

    async def stream_until_disconnect(req: ChatCompletionRequest):
        nonlocal closed_after
        try:
            yield (
                ChatCompletionChunk(
                    id="chatcmpl-disconnect-after",
                    created=1700000000,
                    model=req.model,
                    choices=[
                        ChatCompletionChunkChoice(
                            index=0, delta=ChatDelta(role="assistant", content="Partial ")
                        )
                    ],
                ),
                "primary",
            )
            await asyncio.sleep(0.5)
            yield (
                ChatCompletionChunk(
                    id="chatcmpl-disconnect-after",
                    created=1700000000,
                    model=req.model,
                    choices=[
                        ChatCompletionChunkChoice(
                            index=0, delta=ChatDelta(content="never-sent"), finish_reason="stop"
                        )
                    ],
                ),
                "primary",
            )
        finally:
            closed_after = True

    body_bytes = json.dumps(
        {
            "model": "gpt-4o",
            "temperature": 0.0,
            "stream": True,
            "messages": [{"role": "user", "content": "Disconnect mid-stream"}],
        }
    ).encode("utf-8")
    req_sent = False

    async def mock_receive():
        nonlocal req_sent
        if not req_sent:
            req_sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        await disconnect_event.wait()
        return {"type": "http.disconnect"}

    async def mock_send(message: dict) -> None:
        if message["type"] == "http.response.body":
            chunk_b = message.get("body", b"")
            if chunk_b:
                sent_bodies.append(chunk_b)
                if b"Partial " in chunk_b:
                    disconnect_event.set()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "path": "/v1/chat/completions",
        "raw_path": b"/v1/chat/completions",
        "query_string": b"",
        "headers": [
            (b"authorization", f"Bearer {plaintext}".encode("latin-1")),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body_bytes)).encode("latin-1")),
        ],
        "client": ("127.0.0.1", 12345),
        "server": ("test", 80),
        "scheme": "http",
    }

    with patch("gateway.main.gateway_router.stream_complete", side_effect=stream_until_disconnect):
        await asgi_app(scope, mock_receive, mock_send)

    combined_sse = b"".join(sent_bodies).decode("utf-8", errors="replace")
    assert "Partial " in combined_sse
    assert "never-sent" not in combined_sse
    assert "[DONE]" not in combined_sse
    assert closed_after is True
    assert float(await r.get(month_key) or 0.0) == pytest.approx(0.0, abs=1e-4)
    assert await r.keys("cache:*") == []

    audits = (
        (await db_session.execute(select(RequestAudit).where(RequestAudit.key_id == key.id)))
        .scalars()
        .all()
    )
    assert len(audits) == 3
    err_codes = sorted(a.error_code or "" for a in audits)
    assert err_codes == ["client_disconnected", "client_disconnected", "upstream_timeout"]


@pytest.mark.asyncio
async def test_openai_like_provider_rejects_malformed_and_error_sse_chunks() -> None:
    """OpenAILikeProvider must raise RuntimeError on malformed SSE JSON or upstream error events instead of dropping chunks."""

    def _malformed_handler(_request: httpx.Request) -> httpx.Response:
        body = b"data: {corrupt-json\n\ndata: [DONE]\n\n"
        return httpx.Response(200, content=body, headers={"Content-Type": "text/event-stream"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(_malformed_handler)) as mock_client:
        provider = OpenAILikeProvider(
            base_url="https://api.example.com/v1", api_key="sk-test", client=mock_client
        )
        req = ChatCompletionRequest(
            model="gpt-4o", messages=[ChatMessage(role="user", content="hi")], stream=True
        )
        with pytest.raises(RuntimeError, match="Malformed SSE chunk"):
            async for _ in provider.stream_complete(req):
                pass

    def _error_event_handler(_request: httpx.Request) -> httpx.Response:
        body = b'data: {"error": {"message": "overloaded", "code": "server_error"}}\n\n'
        return httpx.Response(200, content=body, headers={"Content-Type": "text/event-stream"})

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(_error_event_handler)
    ) as mock_client:
        provider = OpenAILikeProvider(
            base_url="https://api.example.com/v1", api_key="sk-test", client=mock_client
        )
        req = ChatCompletionRequest(
            model="gpt-4o", messages=[ChatMessage(role="user", content="hi")], stream=True
        )
        with pytest.raises(RuntimeError, match="SSE error event"):
            async for _ in provider.stream_complete(req):
                pass


# ---------------------------------------------------------------------------
# Batch C — PII Horizontal Whitespace Bounds & Atomic Circuit Breaker Failure
# ---------------------------------------------------------------------------


def test_pii_rules_reject_multiline_bridging_while_preserving_horizontal_formats() -> None:
    detector = PIIRuleDetector()
    # Horizontal separators stay supported
    assert any(
        m.pii_type == "phone"
        for m in detector.find_matches("Dial +1-555-019-2834 or +91 9876543210")
    )
    # Newlines must NOT bridge short fragments into phone/aadhaar/card false positives
    for text in (
        "Count +1\n555\n019\n2834",
        "Prefix 98765\n43210 suffix",
        "IDs 2345\n6789\n0124",
    ):
        assert detector.find_matches(text) == [], f"Unexpected newline-bridged match in {text!r}"


@pytest.mark.asyncio
async def test_circuit_breaker_atomic_record_failure_trips_and_sets_ttl() -> None:
    r = await storage_redis.get_redis_client()
    cb = RedisCircuitBreaker(
        r, provider_name="atomic_test", failure_threshold=3, cooldown_seconds=5.0
    )

    assert await cb.record_failure() == "closed"
    ttl = await r.ttl(cb.failures_key)
    assert ttl > 0
    assert await cb.record_failure() == "closed"
    assert await cb.record_failure() == "open"
    assert await cb.get_state() == "open"
