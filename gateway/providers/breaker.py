"""Redis-backed distributed circuit breaker for provider resilience."""

import time
from typing import Literal

from redis.asyncio import Redis

CircuitState = Literal["closed", "open", "half_open"]


class RedisCircuitBreaker:
    """Distributed circuit breaker maintaining state in Redis.

    States:
    - closed: Normal operation. Requests flow to provider.
    - open: Breaker tripped due to failure threshold. Requests fail fast / fallback.
    - half_open: Cooldown elapsed; single test request allowed through.
    """

    def __init__(
        self,
        redis: Redis,
        provider_name: str,
        failure_threshold: int = 3,
        cooldown_seconds: float = 5.0,
    ) -> None:
        self.redis = redis
        self.provider = provider_name
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self.state_key = f"cb:{provider_name}:state"
        self.failures_key = f"cb:{provider_name}:failures"
        self.opened_at_key = f"cb:{provider_name}:opened_at"
        self.probe_lock_key = f"cb:{provider_name}:probe_lock"

    async def get_state(self) -> CircuitState:
        """Determine current circuit breaker state, handling cooldown transitions."""
        raw_state = await self.redis.get(self.state_key)
        state_str = (
            raw_state.decode("utf-8") if isinstance(raw_state, bytes) else (raw_state or "closed")
        )
        state: CircuitState = (
            "half_open"
            if state_str == "half_open"
            else ("open" if state_str == "open" else "closed")
        )

        if state == "open":
            opened_at_str = await self.redis.get(self.opened_at_key)
            if opened_at_str:
                elapsed = time.time() - float(opened_at_str)
                if elapsed >= self.cooldown_seconds:
                    # Transition to half-open to allow probe request
                    await self.redis.set(self.state_key, "half_open")
                    return "half_open"
            return "open"

        return state

    async def try_acquire_probe(self) -> bool:
        """Atomically acquire the single probe slot allowed in half-open state.

        Guarantees that under concurrency, exactly ONE probe is admitted through
        while concurrent callers receive False and fall back.
        """
        # Lock probe for the cooldown duration or 10 seconds
        acquired = await self.redis.set(
            self.probe_lock_key, "locked", nx=True, ex=int(max(5, self.cooldown_seconds))
        )
        return bool(acquired)

    async def record_success(self) -> None:
        """Record successful invocation, closing circuit and resetting failures."""
        await self.redis.set(self.state_key, "closed")
        await self.redis.delete(self.failures_key, self.opened_at_key, self.probe_lock_key)

    async def record_failure(self) -> CircuitState:
        """Record an upstream failure and trip circuit to open if threshold met."""
        state = await self.get_state()
        if state == "half_open":
            # Immediate re-trip on failure during probe
            await self.redis.set(self.state_key, "open")
            await self.redis.set(self.opened_at_key, str(time.time()))
            await self.redis.delete(self.probe_lock_key)
            return "open"

        failures = await self.redis.incr(self.failures_key)
        await self.redis.expire(self.failures_key, 60)

        if failures >= self.failure_threshold:
            await self.redis.set(self.state_key, "open")
            await self.redis.set(self.opened_at_key, str(time.time()))
            await self.redis.delete(self.probe_lock_key)
            return "open"

        return "closed"

    async def is_available(self) -> bool:
        """Return True if requests are permitted to attempt provider execution.

        In half-open state, only the single caller that acquires the probe lock is admitted.
        """
        state = await self.get_state()
        if state == "closed":
            return True
        if state == "half_open":
            return await self.try_acquire_probe()
        return False
