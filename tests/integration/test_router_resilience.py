"""Integration tests for Resilient Provider Router, retries, fallback, and circuit breaker.

Verifies Day 2 Exit Criterion:
'Killing provider A triggers fallback to B and the breaker opens.'
"""

import pytest
from redis.asyncio import Redis

from gateway.providers.breaker import RedisCircuitBreaker
from gateway.providers.mock import MockLLMProvider
from gateway.providers.router import ResilientRouter
from gateway.schemas import ChatCompletionRequest, ChatMessage


@pytest.mark.asyncio
async def test_killing_provider_a_triggers_fallback_and_opens_breaker(real_redis: Redis) -> None:
    """When provider A fails, router falls back to B and records breaker open in Redis."""
    # Primary configured to fail
    primary = MockLLMProvider(default_latency_ms=0, simulated_failure_rate=1.0)
    # Fallback configured to succeed
    fallback = MockLLMProvider(default_latency_ms=0, simulated_failure_rate=0.0)

    breaker = RedisCircuitBreaker(
        redis=real_redis,
        provider_name="test_primary",
        failure_threshold=1,
        cooldown_seconds=1.0,
    )

    router = ResilientRouter(
        primary_provider=primary,
        fallback_provider=fallback,
        circuit_breaker=breaker,
        max_retries=1,
        initial_backoff_sec=0.01,
    )

    req = ChatCompletionRequest(
        model="gpt-4o",
        messages=[ChatMessage(role="user", content="Test router failover")],
    )

    # 1. Dispatch request: primary fails, fallback succeeds
    response, provider_used, retries = await router.complete(req)

    assert provider_used == "fallback"
    assert response is not None

    # 2. Assert breaker is now OPEN in Redis
    state = await breaker.get_state()
    assert state == "open"


@pytest.mark.asyncio
async def test_circuit_breaker_half_open_recovery(real_redis: Redis) -> None:
    """After cooldown, breaker enters half_open and closes on recovery."""
    import asyncio

    # Primary initially failing
    primary = MockLLMProvider(default_latency_ms=0, simulated_failure_rate=1.0)
    fallback = MockLLMProvider(default_latency_ms=0, simulated_failure_rate=0.0)

    breaker = RedisCircuitBreaker(
        redis=real_redis,
        provider_name="test_recovery_primary",
        failure_threshold=1,
        cooldown_seconds=0.2,  # 200ms cooldown
    )

    router = ResilientRouter(
        primary_provider=primary,
        fallback_provider=fallback,
        circuit_breaker=breaker,
        max_retries=0,
    )

    req = ChatCompletionRequest(
        model="gpt-4o",
        messages=[ChatMessage(role="user", content="Probe")],
    )

    # Fail once to open circuit
    await router.complete(req)
    assert await breaker.get_state() == "open"

    # Wait for cooldown to elapse
    await asyncio.sleep(0.3)
    assert await breaker.get_state() == "half_open"

    # Recover primary provider
    primary.simulated_failure_rate = 0.0

    # Probe request succeeds
    resp, provider_used, _ = await router.complete(req)
    assert provider_used == "primary"
    assert await breaker.get_state() == "closed"
