"""Multi-provider resilient router with circuit breaking, retries, and fallback."""

import asyncio
import logging
import secrets
from collections.abc import AsyncGenerator

from redis.exceptions import RedisError

from gateway.providers.base import BaseLLMProvider
from gateway.providers.breaker import RedisCircuitBreaker
from gateway.schemas import (
    ChatCompletionChunk,
    ChatCompletionRequest,
    ChatCompletionResponse,
)

logger = logging.getLogger(__name__)
_SYSTEM_RNG = secrets.SystemRandom()


class ResilientRouter:
    """Manages routing between Primary and Fallback providers with circuit breaking and retries."""

    def __init__(
        self,
        primary_provider: BaseLLMProvider,
        fallback_provider: BaseLLMProvider | None = None,
        circuit_breaker: RedisCircuitBreaker | None = None,
        max_retries: int = 2,
        initial_backoff_sec: float = 0.1,
    ) -> None:
        self.primary = primary_provider
        self.fallback = fallback_provider
        self.breaker = circuit_breaker
        self.max_retries = max_retries
        self.initial_backoff = initial_backoff_sec

    @property
    def circuit_breaker(self) -> RedisCircuitBreaker | None:
        return self.breaker

    @circuit_breaker.setter
    def circuit_breaker(self, value: RedisCircuitBreaker | None) -> None:
        self.breaker = value

    async def _is_primary_available(self) -> bool:
        if not self.breaker:
            return True
        try:
            return await self.breaker.is_available()
        except (OSError, RedisError) as exc:
            logger.warning("Circuit breaker availability check skipped due to Redis error: %s", exc)
            return True

    async def _record_breaker_success(self) -> None:
        if not self.breaker:
            return
        try:
            await self.breaker.record_success()
        except (OSError, RedisError) as exc:
            logger.warning("Circuit breaker success update skipped due to Redis error: %s", exc)

    async def _record_breaker_failure(self) -> None:
        if not self.breaker:
            return
        try:
            await self.breaker.record_failure()
        except (OSError, RedisError) as exc:
            logger.warning("Circuit breaker failure update skipped due to Redis error: %s", exc)

    async def complete(
        self, request: ChatCompletionRequest
    ) -> tuple[ChatCompletionResponse, str, int]:
        """Dispatch completion to primary with retries, falling back on breaker or failure.

        Returns:
            (response, provider_used: "primary" | "fallback", retries: int)
        """
        # 1. Check if Primary Circuit Breaker is available
        primary_available = await self._is_primary_available()

        last_exc: Exception | None = None
        if primary_available:
            for attempt in range(self.max_retries + 1):
                try:
                    response = await self.primary.complete(request)
                    await self._record_breaker_success()
                    return response, "primary", attempt
                except Exception as exc:
                    last_exc = exc
                    logger.warning("Primary attempt %d failed: %s", attempt + 1, exc)
                    if attempt == self.max_retries:
                        await self._record_breaker_failure()

                    if attempt < self.max_retries:
                        # Exponential backoff with jitter
                        sleep_time = self.initial_backoff * (2**attempt) + _SYSTEM_RNG.uniform(
                            0, 0.05
                        )
                        await asyncio.sleep(sleep_time)

        # 2. Failover to Fallback Provider
        if self.fallback:
            logger.info("Failing over request to fallback provider")
            try:
                response = await self.fallback.complete(request)
                return response, "fallback", 0
            except TimeoutError as fb_timeout:
                logger.error("Fallback provider execution timed out: %s", fb_timeout)
                raise TimeoutError("All configured upstream providers timed out.") from fb_timeout
            except Exception as fb_exc:
                logger.error("Fallback provider execution also failed: %s", fb_exc)
                if isinstance(last_exc, TimeoutError):
                    raise TimeoutError("All configured upstream providers timed out.") from fb_exc
                raise RuntimeError("All configured upstream providers failed.") from fb_exc

        if isinstance(last_exc, TimeoutError):
            raise TimeoutError(
                "Primary provider timed out and no fallback provider is available."
            ) from last_exc
        raise RuntimeError("Primary provider failed and no fallback provider is available.")

    async def stream_complete(
        self, request: ChatCompletionRequest
    ) -> AsyncGenerator[tuple[ChatCompletionChunk, str], None]:
        """Stream completion from primary or fallback provider.

        Fallback only occurs if primary fails BEFORE yielding any chunk,
        preventing mid-stream corruption of an already-started SSE response.
        """
        primary_available = await self._is_primary_available()

        last_exc: Exception | None = None
        if primary_available:
            yielded_any = False
            try:
                async for chunk in self.primary.stream_complete(request):
                    yielded_any = True
                    yield chunk, "primary"
                await self._record_breaker_success()
                return
            except Exception as exc:
                last_exc = exc
                logger.warning("Primary streaming error: %s", exc)
                await self._record_breaker_failure()
                if yielded_any:
                    # Do not fall over mid-stream after partial output was already emitted
                    raise

        if self.fallback:
            logger.info("Failing over streaming request to fallback provider")
            try:
                async for chunk in self.fallback.stream_complete(request):
                    yield chunk, "fallback"
                return
            except TimeoutError as fb_timeout:
                raise TimeoutError("All configured upstream providers timed out.") from fb_timeout
            except Exception as fb_exc:
                if isinstance(last_exc, TimeoutError):
                    raise TimeoutError("All configured upstream providers timed out.") from fb_exc
                raise RuntimeError("All configured upstream providers failed.") from fb_exc

        if isinstance(last_exc, TimeoutError):
            raise TimeoutError(
                "Primary provider timed out and no fallback provider is available."
            ) from last_exc
        raise RuntimeError("Primary streaming failed and no fallback is available.")
