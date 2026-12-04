"""Abstract interface for LLM providers."""

from abc import ABC, abstractmethod
from collections.abc import AsyncGenerator

from gateway.schemas import ChatCompletionChunk, ChatCompletionRequest, ChatCompletionResponse


class BaseLLMProvider(ABC):
    """Abstract base class for upstream and local LLM execution providers."""

    @abstractmethod
    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        """Execute non-streaming completion."""
        pass

    @abstractmethod
    def stream_complete(
        self, request: ChatCompletionRequest
    ) -> AsyncGenerator[ChatCompletionChunk, None]:
        """Execute streaming completion yielding SSE chunks."""
        pass

    @abstractmethod
    async def check_health(self) -> bool:
        """Verify provider availability."""
        pass
