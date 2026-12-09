"""Real OpenAI-compatible HTTP upstream provider using connection pooling."""

import json
import logging
from collections.abc import AsyncGenerator

import httpx

from gateway.middleware.limits import filter_upstream_headers, incoming_headers_ctx
from gateway.providers.base import BaseLLMProvider
from gateway.schemas import (
    ChatCompletionChunk,
    ChatCompletionRequest,
    ChatCompletionResponse,
)

logger = logging.getLogger(__name__)


class OpenAILikeProvider(BaseLLMProvider):
    """Upstream client connecting to real OpenAI or OpenAI-compatible endpoints."""

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        timeout_seconds: float = 25.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout_seconds
        self.client = client or httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            limits=httpx.Limits(max_keepalive_connections=50, max_connections=200),
        )

    def _get_headers(self, incoming_headers: dict[str, str] | None = None) -> dict[str, str]:
        source_headers = (
            incoming_headers if incoming_headers is not None else (incoming_headers_ctx.get() or {})
        )
        headers = filter_upstream_headers(source_headers)
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json"
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        return headers

    async def complete(self, request: ChatCompletionRequest) -> ChatCompletionResponse:
        """Forward non-streaming chat completion to upstream provider."""
        url = f"{self.base_url}/chat/completions"
        payload = request.model_dump(exclude_none=True)
        payload["stream"] = False

        try:
            response = await self.client.post(url, json=payload, headers=self._get_headers())
        except (httpx.TimeoutException, TimeoutError) as exc:
            raise TimeoutError("Upstream provider request timed out") from exc
        except Exception as exc:
            logger.error("Upstream HTTP connection error: %s", exc)
            raise RuntimeError("Upstream provider connection error") from exc

        if response.status_code != 200:
            logger.warning("Upstream returned HTTP %d", response.status_code)
            raise RuntimeError(f"Upstream provider returned status {response.status_code}")

        try:
            data = response.json()
            return ChatCompletionResponse.model_validate(data)
        except Exception as exc:
            logger.error("Error parsing upstream response: %s", exc)
            raise RuntimeError("Invalid response structure from upstream provider") from exc

    async def stream_complete(
        self, request: ChatCompletionRequest
    ) -> AsyncGenerator[ChatCompletionChunk, None]:
        """Forward streaming chat completion to upstream provider via SSE."""
        url = f"{self.base_url}/chat/completions"
        payload = request.model_dump(exclude_none=True)
        payload["stream"] = True

        headers = self._get_headers()
        headers["Accept"] = "text/event-stream"

        try:
            async with self.client.stream("POST", url, json=payload, headers=headers) as response:
                if response.status_code != 200:
                    raise RuntimeError(f"Upstream stream returned HTTP {response.status_code}")

                async for line in response.aiter_lines():
                    line = line.strip()
                    if not line or line.startswith(":"):
                        continue
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        chunk_dict = json.loads(data_str)
                    except json.JSONDecodeError as parse_err:
                        logger.warning("Malformed JSON in upstream SSE chunk: %s", parse_err)
                        raise RuntimeError(
                            "Malformed SSE chunk received from upstream provider"
                        ) from parse_err

                    if (
                        isinstance(chunk_dict, dict)
                        and "error" in chunk_dict
                        and "choices" not in chunk_dict
                    ):
                        err_obj = chunk_dict.get("error")
                        err_code = err_obj.get("code") if isinstance(err_obj, dict) else None
                        logger.warning(
                            "Upstream provider returned SSE error chunk (code=%s)", err_code
                        )
                        raise RuntimeError("Upstream provider returned an SSE error event")

                    try:
                        yield ChatCompletionChunk.model_validate(chunk_dict)
                    except Exception as schema_err:
                        logger.warning("Invalid upstream SSE chunk schema: %s", schema_err)
                        raise RuntimeError(
                            "Invalid SSE chunk schema from upstream provider"
                        ) from schema_err
        except (httpx.TimeoutException, TimeoutError) as exc:
            raise TimeoutError("Upstream stream timed out") from exc
        except httpx.HTTPError as exc:
            logger.error("Upstream streaming HTTP error: %s", exc)
            raise RuntimeError("Upstream provider streaming connection error") from exc

    async def check_health(self) -> bool:
        """Health probe to upstream /models or ping."""
        url = f"{self.base_url}/models"
        try:
            resp = await self.client.get(url, headers=self._get_headers(), timeout=5.0)
            return resp.status_code == 200
        except Exception:
            return False
