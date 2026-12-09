"""OpenAI-compatible request, response, and error schemas."""

import time
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

# ---------------------------------------------------------------------------
# Error Schemas (OpenAI Standard Format)
# ---------------------------------------------------------------------------


class OpenAIErrorDetail(BaseModel):
    """Inner error payload following OpenAI specification."""

    message: str = Field(..., description="Human-readable error description")
    type: str = Field(default="invalid_request_error", description="Error category")
    param: str | None = Field(default=None, description="Request parameter related to the error")
    code: str | None = Field(default=None, description="Specific error code")


class OpenAIErrorResponse(BaseModel):
    """Top-level error wrapper adhering to OpenAI API schema."""

    error: OpenAIErrorDetail


# ---------------------------------------------------------------------------
# Chat Completion Request Schemas
# ---------------------------------------------------------------------------


class FunctionCall(BaseModel):
    """Function call detail."""

    name: str
    arguments: str


class ToolCall(BaseModel):
    """Tool call payload."""

    id: str = Field(default="", description="Tool call identifier")
    type: Literal["function"] = "function"
    function: FunctionCall


class ChatMessage(BaseModel):
    """Single chat message schema."""

    role: Literal["system", "user", "assistant", "tool", "function"] = Field(
        ..., description="Role of the message sender"
    )
    content: str | list[dict[str, Any]] | None = Field(
        default="", description="Text content or multi-part content list"
    )
    name: str | None = Field(default=None, description="Optional author name")
    tool_calls: list[ToolCall] | None = Field(default=None, description="Generated tool calls")
    tool_call_id: str | None = Field(
        default=None, description="ID of tool call this message responds to"
    )

    model_config = ConfigDict(extra="ignore")


class StreamOptions(BaseModel):
    """Streaming options matching OpenAI API specification."""

    include_usage: bool = False

    model_config = ConfigDict(extra="ignore")


class ChatCompletionRequest(BaseModel):
    """Request payload for /v1/chat/completions."""

    model: str = Field(..., description="Model identifier (e.g. gpt-4o, gpt-3.5-turbo, mock-llm)")
    messages: list[ChatMessage] = Field(
        ..., min_length=1, description="List of messages in conversation"
    )
    temperature: float | None = Field(
        default=1.0, ge=0.0, le=2.0, description="Sampling temperature"
    )
    top_p: float | None = Field(
        default=1.0, ge=0.0, le=1.0, description="Nucleus sampling probability"
    )
    n: int | None = Field(default=1, ge=1, le=10, description="Completions to generate")
    stream: bool | None = Field(
        default=False, description="Whether to stream response tokens via SSE"
    )
    stream_options: StreamOptions | None = Field(
        default=None, description="Additional options for streaming responses"
    )
    stop: str | list[str] | None = Field(default=None, description="Stop sequence(s)")
    max_tokens: int | None = Field(default=None, ge=1, description="Maximum tokens to generate")
    presence_penalty: float | None = Field(default=0.0, ge=-2.0, le=2.0)
    frequency_penalty: float | None = Field(default=0.0, ge=-2.0, le=2.0)
    seed: int | None = Field(default=None, description="Deterministic seed")
    response_format: dict[str, Any] | None = Field(
        default=None, description="Desired output format"
    )
    logit_bias: dict[str, float] | None = Field(default=None, description="Token logit bias map")
    tools: list[dict[str, Any]] | None = Field(default=None, description="List of available tools")
    tool_choice: str | dict[str, Any] | None = Field(
        default=None, description="Specific tool choice"
    )
    user: str | None = Field(default=None, description="Client user identifier")

    model_config = ConfigDict(extra="ignore")


# ---------------------------------------------------------------------------
# Chat Completion Response Schemas
# ---------------------------------------------------------------------------


class UsageInfo(BaseModel):
    """Token usage breakdown."""

    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)


class ChatResponseMessage(BaseModel):
    """Message returned in non-streaming completion."""

    role: Literal["assistant"] = "assistant"
    content: str | None = Field(default="", description="Generated assistant message content")
    tool_calls: list[ToolCall] | None = Field(default=None)


class ChatCompletionChoice(BaseModel):
    """Single completion option."""

    index: int = 0
    message: ChatResponseMessage
    finish_reason: Literal["stop", "length", "tool_calls", "content_filter"] | None = "stop"


class ChatCompletionResponse(BaseModel):
    """Response payload for /v1/chat/completions non-streaming."""

    id: str = Field(..., description="Unique completion identifier")
    object: Literal["chat.completion"] = "chat.completion"
    created: int = Field(
        default_factory=lambda: int(time.time()), description="Unix timestamp of creation"
    )
    model: str = Field(..., description="Model used for generation")
    choices: list[ChatCompletionChoice] = Field(..., description="Generated choices")
    usage: UsageInfo = Field(default_factory=UsageInfo, description="Token consumption summary")
    system_fingerprint: str | None = Field(
        default=None, description="System configuration fingerprint"
    )


# ---------------------------------------------------------------------------
# Streaming SSE Chunk Schemas
# ---------------------------------------------------------------------------


class StreamFunctionCallDelta(BaseModel):
    """Incremental function call delta in a streaming chunk."""

    name: str | None = None
    arguments: str | None = None


class StreamToolCallDelta(BaseModel):
    """Incremental tool call delta adhering to OpenAI streaming format."""

    index: int = 0
    id: str | None = None
    type: Literal["function"] | None = None
    function: StreamFunctionCallDelta | None = None


class ChatDelta(BaseModel):
    """Delta update in streaming chunk."""

    role: Literal["assistant"] | None = None
    content: str | None = None
    tool_calls: list[StreamToolCallDelta] | None = None


class ChatCompletionChunkChoice(BaseModel):
    """Streaming chunk choice."""

    index: int = 0
    delta: ChatDelta
    finish_reason: Literal["stop", "length", "tool_calls", "content_filter"] | None = None


class ChatCompletionChunk(BaseModel):
    """Streaming SSE chunk adhering to OpenAI format."""

    id: str = Field(..., description="Completion identifier")
    object: Literal["chat.completion.chunk"] = "chat.completion.chunk"
    created: int = Field(default_factory=lambda: int(time.time()))
    model: str = Field(..., description="Model identifier")
    choices: list[ChatCompletionChunkChoice] = Field(..., description="Delta choices")
    usage: UsageInfo | None = None


# ---------------------------------------------------------------------------
# Model Listing Schemas (GET /v1/models)
# ---------------------------------------------------------------------------


class ModelObject(BaseModel):
    """Model metadata descriptor."""

    id: str = Field(..., description="Model name or ID")
    object: Literal["model"] = "model"
    created: int = Field(default_factory=lambda: int(time.time()))
    owned_by: str = Field(default="guardrail-gateway")


class ModelListResponse(BaseModel):
    """Response returned by GET /v1/models."""

    object: Literal["list"] = "list"
    data: list[ModelObject]
