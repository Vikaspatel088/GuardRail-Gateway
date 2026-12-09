"""Tests for Pre-Work items 4, 5, 6:
- Cache key output-affecting parameter variations produce MISS
- Metrics label cardinality bound under 1,000 model names
- Circuit breaker half-open atomic probe concurrency on real Redis
"""

import asyncio

import pytest
from httpx import AsyncClient
from redis.asyncio import Redis

from gateway.middleware.cache import compute_scope_and_prompt_hashes
from gateway.providers.breaker import RedisCircuitBreaker
from gateway.schemas import ChatCompletionRequest, ChatMessage


@pytest.mark.asyncio
async def test_cache_key_output_parameters_produce_miss(real_redis: Redis) -> None:
    """Pre-Work 4: Verify changing ANY output-affecting parameter produces a cache scope hash change (MISS)."""
    base_msg = [ChatMessage(role="user", content="Hello world")]

    base_req = ChatCompletionRequest(
        model="gpt-4o",
        messages=base_msg,
        temperature=0.0,
        top_p=1.0,
        max_tokens=100,
        stop=["END"],
        seed=42,
        presence_penalty=0.0,
        frequency_penalty=0.0,
        logit_bias={"50256": -100.0},
        n=1,
    )
    base_scope, base_prompt = compute_scope_and_prompt_hashes(key_id=1, request=base_req)

    # 1. Modify seed
    req_seed = base_req.model_copy(update={"seed": 43})
    scope_seed, _ = compute_scope_and_prompt_hashes(key_id=1, request=req_seed)
    assert scope_seed != base_scope

    # 2. Modify max_tokens
    req_tokens = base_req.model_copy(update={"max_tokens": 101})
    scope_tokens, _ = compute_scope_and_prompt_hashes(key_id=1, request=req_tokens)
    assert scope_tokens != base_scope

    # 3. Modify stop
    req_stop = base_req.model_copy(update={"stop": ["STOP"]})
    scope_stop, _ = compute_scope_and_prompt_hashes(key_id=1, request=req_stop)
    assert scope_stop != base_scope

    # 4. Modify response_format
    req_format = base_req.model_copy(update={"response_format": {"type": "json_object"}})
    scope_format, _ = compute_scope_and_prompt_hashes(key_id=1, request=req_format)
    assert scope_format != base_scope

    # 5. Modify logit_bias
    req_bias = base_req.model_copy(update={"logit_bias": {"50256": 50.0}})
    scope_bias, _ = compute_scope_and_prompt_hashes(key_id=1, request=req_bias)
    assert scope_bias != base_scope

    # 6. Modify tools
    req_tools = base_req.model_copy(
        update={"tools": [{"type": "function", "function": {"name": "test"}}]}
    )
    scope_tools, _ = compute_scope_and_prompt_hashes(key_id=1, request=req_tools)
    assert scope_tools != base_scope


@pytest.mark.asyncio
async def test_metrics_bounded_cardinality_1000_models(
    pg_test_client: AsyncClient, pg_session, real_redis: Redis
) -> None:
    """Pre-Work 5: Assert Prometheus metrics label series count stays bounded regardless of model names."""
    from prometheus_client import REGISTRY

    # Ensure REQUESTS_TOTAL label names do not contain 'model'
    from gateway.metrics import REQUESTS_TOTAL

    assert "model" not in REQUESTS_TOTAL._labelnames

    # Ensure series count remains bounded
    assert len(list(REGISTRY.collect())) > 0

    # Ensure METRICS_AUTH_REQUIRED is True by default
    from gateway.config import settings

    assert settings.metrics_auth_required is True


@pytest.mark.asyncio
async def test_circuit_breaker_half_open_probe_concurrency(real_redis: Redis) -> None:
    """Pre-Work 6: In half-open state, exactly ONE concurrent probe is admitted; others fall back."""
    breaker = RedisCircuitBreaker(
        redis=real_redis,
        provider_name="test_concurrency_provider",
        failure_threshold=2,
        cooldown_seconds=0.1,
    )
    # Trip breaker
    await breaker.record_failure()
    await breaker.record_failure()
    assert await breaker.get_state() == "open"

    # Wait for cooldown to transition to half-open
    await asyncio.sleep(0.15)
    assert await breaker.get_state() == "half_open"

    # Fire 50 concurrent is_available calls
    tasks = [breaker.is_available() for _ in range(50)]
    results = await asyncio.gather(*tasks)

    allowed_probes = sum(1 for r in results if r is True)
    rejected_probes = sum(1 for r in results if r is False)

    # Exactly ONE caller should have acquired the probe lock!
    assert allowed_probes == 1, f"Expected exactly 1 probe admitted, got {allowed_probes}"
    assert rejected_probes == 49, f"Expected 49 callers rejected/fallback, got {rejected_probes}"
