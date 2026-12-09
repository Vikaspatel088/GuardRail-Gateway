"""Deterministic mock LLM provider for reliable local development and testing."""

import asyncio
import secrets
import time
import uuid
from collections.abc import AsyncGenerator

from gateway.providers.base import BaseLLMProvider
from gateway.schemas import (
    ChatCompletionChoice,
    ChatCompletionChunk,
    ChatCompletionChunkChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatDelta,
    ChatResponseMessage,
    UsageInfo,
)

_SYSTEM_RNG = secrets.SystemRandom()


class MockLLMProvider(BaseLLMProvider):
    """Deterministic mock provider.

    Does not call external APIs. Supports configurable response delay,
    simulated exceptions, simulated timeouts, and deterministic streaming.
    """

    def __init__(
        self,
        default_latency_ms: int = 10,
        simulated_failure_rate: float = 0.0,
        simulate_timeout: bool = False,
    ) -> None:
        self.default_latency_ms = default_latency_ms
        self.simulated_failure_rate = simulated_failure_rate
        self.simulate_timeout = simulate_timeout

    async def _simulate_latency(self) -> None:
        """Simulate network/inference latency if configured."""
        if self.simulate_timeout:
            await asyncio.sleep(0.05)
            raise TimeoutError("Simulated upstream provider timeout")

        if self.simulated_failure_rate > 0.0 and _SYSTEM_RNG.random() < self.simulated_failure_rate:
            raise RuntimeError("Simulated upstream provider failure")

        if self.default_latency_ms > 0:
            await asyncio.sleep(self.default_latency_ms / 1000.0)

    def _generate_content(self, request: ChatCompletionRequest) -> str:
        """Create deterministic response text based on user prompt."""
        last_message = request.messages[-1].content if request.messages else ""
        text = str(last_message) if last_message else ""
        return f"Mock response to: {text[:60]}" if text else "Mock assistant response."

    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        """Generate a complete mock chat completion response."""
        await self._simulate_latency()

        generated_text = self._generate_content(request)
        prompt_tokens = sum(len(str(m.content).split()) for m in request.messages)
        completion_tokens = len(generated_text.split())

        completion_id = f"chatcmpl-mock-{uuid.uuid4().hex[:12]}"
        return ChatCompletionResponse(
            id=completion_id,
            model=request.model,
            created=int(time.time()),
            choices=[
                ChatCompletionChoice(
                    index=0,
                    message=ChatResponseMessage(
                        role="assistant",
                        content=generated_text,
                    ),
                    finish_reason="stop",
                )
            ],
            usage=UsageInfo(
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=prompt_tokens + completion_tokens,
            ),
        )

    async def stream_complete(
        self, request: ChatCompletionRequest
    ) -> AsyncGenerator[ChatCompletionChunk, None]:
        """Generate streaming SSE chunks deterministically."""
        await self._simulate_latency()

        generated_text = self._generate_content(request)
        words = generated_text.split()
        completion_id = f"chatcmpl-mock-{uuid.uuid4().hex[:12]}"

        # Initial chunk specifying role
        yield ChatCompletionChunk(
            id=completion_id,
            model=request.model,
            choices=[
                ChatCompletionChunkChoice(
                    index=0,
                    delta=ChatDelta(role="assistant"),
                    finish_reason=None,
                )
            ],
        )

        # Word-by-word streaming deltas
        for idx, word in enumerate(words):
            if self.default_latency_ms > 0:
                await asyncio.sleep((self.default_latency_ms / 1000.0) / max(len(words), 1))
            suffix = " " if idx < len(words) - 1 else ""
            yield ChatCompletionChunk(
                id=completion_id,
                model=request.model,
                choices=[
                    ChatCompletionChunkChoice(
                        index=0,
                        delta=ChatDelta(content=word + suffix),
                        finish_reason=None,
                    )
                ],
            )

        # Terminal chunk specifying finish_reason="stop"
        yield ChatCompletionChunk(
            id=completion_id,
            model=request.model,
            choices=[
                ChatCompletionChunkChoice(
                    index=0,
                    delta=ChatDelta(),
                    finish_reason="stop",
                )
            ],
        )

        # Emit usage chunk only when stream_options.include_usage is requested
        if request.stream_options and request.stream_options.include_usage:
            prompt_tokens = sum(len(str(m.content).split()) for m in request.messages)
            completion_tokens = len(words)
            yield ChatCompletionChunk(
                id=completion_id,
                model=request.model,
                choices=[],
                usage=UsageInfo(
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    total_tokens=prompt_tokens + completion_tokens,
                ),
            )

    async def check_health(self) -> bool:
        """Mock provider health check."""
        return not self.simulate_timeout
