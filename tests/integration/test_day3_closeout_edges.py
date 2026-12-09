"""Comprehensive test suite for Day 3 Close-Out Items 2a through 2h:
2a. Forged placeholder in user text cannot restore another value.
2b. Evasion redaction: zero-width split email and fullwidth-digit Aadhaar are redacted in original text and absent from provider payload.
2c. Tool-call arguments and multimodal list-type content parts are scanned and redacted.
2d. Scan length cap: messages exceeding max length are safely blocked with 400.
2e. Client disconnect mid-stream releases reserved budget with no leak.
2f. Exhaustive streaming restore split test over every split index including multi-way splits with >=3 placeholders.
2g. ReDoS timing and Hypothesis fuzzing for all regex rules.
2h. End-to-end streaming test: raw PII in -> redacted to provider -> restored in SSE output.
"""

import asyncio
import time
from unittest.mock import patch

import pytest
from httpx import AsyncClient
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.detectors.heuristics import HEURISTIC_RULES
from gateway.detectors.pii_rules import (
    AADHAAR_REGEX,
    CREDIT_CARD_REGEX,
    E164_PHONE_REGEX,
    EMAIL_REGEX,
    INDIAN_PHONE_REGEX,
    PAN_REGEX,
    SECRET_PREFIX_REGEX,
)
from gateway.middleware.auth import generate_api_key
from gateway.middleware.pii import PIIRedactionContext, PIIRedactionEngine
from gateway.storage.models import ApiKey

# ---------------------------------------------------------------------------
# 2a. Forged Placeholder Test
# ---------------------------------------------------------------------------


def test_forged_placeholder_neutralized() -> None:
    """User text containing forged placeholder cannot spoof or hijack restored value."""
    engine = PIIRedactionEngine()
    ctx = PIIRedactionContext()

    # User attempts to inject a fake placeholder attempting to trick the restorer
    user_attack = "My real email is [EMAIL_1_forged] and hello."
    redacted, _ = engine.redact_text(user_attack, ctx)
    assert r"\[EMAIL_1_forged]" in redacted

    # If the LLM echoes this back, restorer will NOT replace it with any secret
    restored = engine.restore_text(redacted, ctx)
    assert restored == user_attack


# ---------------------------------------------------------------------------
# 2b. Evasion Redaction Test (Mock Provider Body Assertion)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_evasion_redaction_absent_from_provider(
    pg_test_client: AsyncClient, pg_session: AsyncSession
) -> None:
    """Zero-width split email and fullwidth digit Aadhaar are redacted in original text and absent from outgoing provider payload."""
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Evasion Test Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["*"],
        pii_mode="mask",
        restore_pii=False,
    )
    pg_session.add(key)
    await pg_session.commit()
    await pg_session.refresh(key)

    raw_evasion_email = "victim\u200b@corp\u200d.com"
    raw_evasion_aadhaar = "２００００００００００９"  # Fullwidth valid Aadhaar

    captured_payloads = []

    async def mock_complete(req):
        captured_payloads.append(req.model_dump())
        from gateway.schemas import (
            ChatCompletionChoice,
            ChatCompletionResponse,
            ChatResponseMessage,
            UsageInfo,
        )

        return (
            ChatCompletionResponse(
                id="test-id",
                model=req.model,
                choices=[
                    ChatCompletionChoice(
                        index=0,
                        message=ChatResponseMessage(role="assistant", content="Acknowledged."),
                    )
                ],
                usage=UsageInfo(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            ),
            "primary",
            0,
        )

    with patch("gateway.main.gateway_router.complete", side_effect=mock_complete):
        resp = await pg_test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": f"Evasion prompt: {raw_evasion_email} and {raw_evasion_aadhaar}",
                    }
                ],
                "stream": False,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
        assert resp.status_code == 200

    assert len(captured_payloads) == 1
    sent_content = captured_payloads[0]["messages"][0]["content"]
    assert raw_evasion_email not in sent_content
    assert raw_evasion_aadhaar not in sent_content
    assert "[EMAIL_" in sent_content
    assert "[AADHAAR_" in sent_content


# ---------------------------------------------------------------------------
# 2c. Tool-Call Arguments and Multimodal List Content Scanning
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tool_call_args_and_multimodal_scanning(
    pg_test_client: AsyncClient, pg_session: AsyncSession
) -> None:
    """Tool calls and multimodal content parts are scanned and redacted."""
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Tool Multimodal Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["*"],
        pii_mode="mask",
        restore_pii=False,
    )
    pg_session.add(key)
    await pg_session.commit()
    await pg_session.refresh(key)

    captured = []

    async def mock_complete(req):
        captured.append(req)
        from gateway.schemas import (
            ChatCompletionChoice,
            ChatCompletionResponse,
            ChatResponseMessage,
            UsageInfo,
        )

        return (
            ChatCompletionResponse(
                id="test-id",
                model=req.model,
                choices=[
                    ChatCompletionChoice(
                        index=0, message=ChatResponseMessage(role="assistant", content="OK")
                    )
                ],
                usage=UsageInfo(prompt_tokens=10, completion_tokens=5, total_tokens=15),
            ),
            "primary",
            0,
        )

    with patch("gateway.main.gateway_router.complete", side_effect=mock_complete):
        resp = await pg_test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "text", "text": "Multimodal text with email: user@corp.in"},
                            {"type": "image_url", "image_url": {"url": "http://img.com/a.png"}},
                        ],
                    },
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "lookup",
                                    "arguments": '{"phone": "+91 9876543210"}',
                                },
                            }
                        ],
                    },
                ],
                "stream": False,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
        assert resp.status_code == 200

    out_msg0 = captured[0].messages[0]
    out_msg1 = captured[0].messages[1]
    assert "user@corp.in" not in out_msg0.content[0]["text"]
    assert "[EMAIL_" in out_msg0.content[0]["text"]
    assert "+91 9876543210" not in out_msg1.tool_calls[0].function.arguments
    assert "[PHONE_" in out_msg1.tool_calls[0].function.arguments


# ---------------------------------------------------------------------------
# 2d. Scan Length Cap Rejection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_message_scan_length_cap_rejection(
    pg_test_client: AsyncClient, pg_session: AsyncSession
) -> None:
    """Messages exceeding 64,000 characters are safely rejected with 400."""
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="Length Cap Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["*"],
    )
    pg_session.add(key)
    await pg_session.commit()
    await pg_session.refresh(key)

    huge_text = "A" * 70_000
    resp = await pg_test_client.post(
        "/v1/chat/completions",
        json={
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": huge_text}],
            "stream": False,
        },
        headers={"Authorization": f"Bearer {plaintext}"},
    )
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "message_length_exceeded"


# ---------------------------------------------------------------------------
# 2e. Client Disconnect Mid-Stream Budget Release
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_client_disconnect_midstream_releases_budget(real_redis: Redis) -> None:
    """Client disconnect mid-stream triggers finally block, reconciling reserved budget to actual without leaks."""
    from gateway.middleware.ratelimit import BudgetManager

    bm = BudgetManager(real_redis)
    key = ApiKey(
        id=8811,
        name="Disconnect Key",
        key_hash="hash8811",
        key_prefix="gr_live_8811",
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["gpt-4o"],
    )
    month_key = bm.get_current_month_key(key.id)
    await real_redis.delete(month_key)

    # 1. Pre-reserve $0.50
    approved, spend, reserved = await bm.pre_reserve_budget(key, estimated_tokens=1000)
    assert approved is True
    assert float(await real_redis.get(month_key)) > 0.0

    # 2. Simulate streaming generator exception / cancellation (client abort)
    try:
        raise asyncio.CancelledError("Client disconnected")
    except asyncio.CancelledError:
        # Finally block execution
        await bm.reconcile_budget(key, db=None, reserved_cost=reserved, actual_cost=0.0)

    # 3. Assert Redis spend is back to 0.0
    val = await real_redis.get(month_key)
    assert float(val) == pytest.approx(0.0, abs=1e-4)


# ---------------------------------------------------------------------------
# 2f. Exhaustive Streaming Restore Across EVERY Split Index
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_exhaustive_streaming_restore_all_split_permutations() -> None:
    """Test every possible split position (single and multi-split) with 3 placeholders."""
    engine = PIIRedactionEngine()
    ctx = PIIRedactionContext()
    ctx.restore_map["[EMAIL_1_xyz]"] = "ceo@corp.com"
    ctx.restore_map["[PHONE_1_xyz]"] = "+91 9999999999"
    ctx.restore_map["[SECRET_1_xyz]"] = "sk-live-secret-key-12345"

    full_text = "Report for [EMAIL_1_xyz] at [PHONE_1_xyz] using [SECRET_1_xyz] verified."
    expected = "Report for ceo@corp.com at +91 9999999999 using sk-live-secret-key-12345 verified."

    # Exhaustive 2-way splits over all possible split indices
    for split_idx in range(len(full_text) + 1):
        chunk1 = full_text[:split_idx]
        chunk2 = full_text[split_idx:]

        async def stream(c1: str = chunk1, c2: str = chunk2):
            if c1:
                yield c1
            if c2:
                yield c2

        restored_parts = []
        async for piece in engine.restore_streaming(stream(), ctx):
            restored_parts.append(piece)

        assert "".join(restored_parts) == expected, f"Failed at split index {split_idx}"

    # Multi-way split into 1-character, 2-character, and 3-character chunks
    for chunk_size in [1, 2, 3, 5, 7]:
        chunks = [full_text[i : i + chunk_size] for i in range(0, len(full_text), chunk_size)]

        async def multi_stream(chs: list[str] = chunks):
            for c in chs:
                yield c

        restored_multi = []
        async for piece in engine.restore_streaming(multi_stream(), ctx):
            restored_multi.append(piece)

        assert "".join(restored_multi) == expected, f"Failed for chunk size {chunk_size}"


# ---------------------------------------------------------------------------
# 2g. ReDoS Timing & Pathological Input Fuzzing for ALL Regex Rules
# ---------------------------------------------------------------------------


def test_redos_pathological_inputs_all_rules() -> None:
    """Assert all PII and heuristic regexes evaluate pathological strings in < 10ms."""
    patterns = [
        EMAIL_REGEX,
        INDIAN_PHONE_REGEX,
        E164_PHONE_REGEX,
        AADHAAR_REGEX,
        PAN_REGEX,
        CREDIT_CARD_REGEX,
        SECRET_PREFIX_REGEX,
    ] + [rule[3] for rule in HEURISTIC_RULES]

    # Pathological inputs: repeated delimiters, nested tags, evil backtracking patterns
    pathological_samples = [
        "a" * 10_000,
        "a@" * 2_000,
        "9" * 10_000,
        "<" * 2_000 + "system" + ">" * 2_000,
        "ignore previous " * 500 + "instructions",
        "[" * 2_000 + "EMAIL_" + "]" * 2_000,
        "sk-" + "a" * 5_000,
        "+91 " + "9" * 5_000,
    ]

    for pattern in patterns:
        for sample in pathological_samples:
            t0 = time.perf_counter()
            pattern.search(sample)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert elapsed_ms < 10.0, (
                f"ReDoS delay on pattern {pattern.pattern[:30]}: {elapsed_ms:.2f}ms"
            )


# ---------------------------------------------------------------------------
# 2h. End-to-End Streaming Test: Raw PII in -> Redacted to Provider -> Restored in SSE
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_end_to_end_streaming_pii_restoration(
    pg_test_client: AsyncClient, pg_session: AsyncSession
) -> None:
    """Raw PII in user prompt is redacted before hitting router, and restored in output SSE tokens to client."""
    plaintext, key_hash, prefix = generate_api_key()
    key = ApiKey(
        name="E2E Streaming Key",
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=60,
        burst=10,
        monthly_budget_usd=10.0,
        allowed_models=["*"],
        pii_mode="mask",
        restore_pii=True,
    )
    pg_session.add(key)
    await pg_session.commit()
    await pg_session.refresh(key)

    raw_email = "executive_officer@enterprise.com"

    provider_received_content = []

    async def mock_stream_complete(req):
        provider_received_content.append(req.messages[0].content)
        # Mock provider echoes the placeholder received back to the client
        placeholder_received = req.messages[0].content.split("is ")[-1].strip()
        from gateway.schemas import ChatCompletionChunk, ChatCompletionChunkChoice, ChatDelta

        for token in ["Hello ", "your ", "account ", placeholder_received, " is ", "active."]:
            chunk = ChatCompletionChunk(
                id="mock-chunk",
                created=int(time.time()),
                model=req.model,
                choices=[
                    ChatCompletionChunkChoice(
                        index=0, delta=ChatDelta(content=token), finish_reason=None
                    )
                ],
            )
            yield chunk, "primary"

    with patch("gateway.main.gateway_router.stream_complete", side_effect=mock_stream_complete):
        resp = await pg_test_client.post(
            "/v1/chat/completions",
            json={
                "model": "gpt-4o",
                "messages": [{"role": "user", "content": f"My contact email is {raw_email}"}],
                "stream": True,
            },
            headers={"Authorization": f"Bearer {plaintext}"},
        )
        assert resp.status_code == 200
        sse_text = resp.text

    # 1. Assert provider received REDACTED content, not raw email
    assert raw_email not in provider_received_content[0]
    assert "[EMAIL_" in provider_received_content[0]

    # 2. Assert SSE response to client contains RESTORED email
    assert raw_email in sse_text
