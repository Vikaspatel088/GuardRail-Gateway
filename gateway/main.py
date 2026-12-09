"""GuardRail Gateway main FastAPI application."""

import asyncio
import contextlib
import hmac
import json
import logging
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any, Literal

import anyio
import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.responses import Response as PlainResponse
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.admin_api import admin_router
from gateway.audit import configure_logging, record_request_audit
from gateway.config import settings
from gateway.metrics import (
    CACHE_HITS_TOTAL,
    CACHE_MISSES_TOTAL,
    CIRCUIT_BREAKER_STATE,
    COST_SAVED_USD_TOTAL,
    FALLBACK_TOTAL,
    LATENCY_OVERHEAD,
    LATENCY_TOTAL,
    REQUESTS_TOTAL,
    RETRIES_TOTAL,
    TOKENS_SAVED_TOTAL,
    export_metrics,
)
from gateway.middleware.auth import authenticate_api_key
from gateway.middleware.cache import ExactMatchCache, resolve_cache_hmac_secret
from gateway.middleware.injection import get_injection_engine
from gateway.middleware.limits import RequestSecurityMiddleware
from gateway.middleware.pii import (
    PIIRedactionContext,
    PIIRedactionEngine,
    StreamingPIIRestorer,
)
from gateway.middleware.ratelimit import BudgetManager, TokenBucketRateLimiter, calculate_cost
from gateway.providers.breaker import RedisCircuitBreaker
from gateway.providers.mock import MockLLMProvider
from gateway.providers.openai_like import OpenAILikeProvider
from gateway.providers.router import ResilientRouter
from gateway.schemas import (
    ChatCompletionChoice,
    ChatCompletionChunk,
    ChatCompletionChunkChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatDelta,
    ChatResponseMessage,
    ModelListResponse,
    ModelObject,
    StreamFunctionCallDelta,
    StreamToolCallDelta,
    UsageInfo,
)
from gateway.storage import redis as storage_redis
from gateway.storage.db import check_db_health, get_db, init_db
from gateway.storage.models import ApiKey
from gateway.storage.redis import close_redis, get_redis_client

logger = logging.getLogger(__name__)

# Providers and Routers
http_client: httpx.AsyncClient | None = None
primary_mock_provider = MockLLMProvider(
    default_latency_ms=settings.mock_default_latency_ms,
    simulated_failure_rate=settings.mock_simulated_failure_rate,
)
mock_provider = primary_mock_provider
fallback_mock_provider = MockLLMProvider(
    default_latency_ms=settings.mock_default_latency_ms,
    simulated_failure_rate=0.0,
)

# Core State Components (Initialized in Lifespan or on-demand)
rate_limiter: TokenBucketRateLimiter | None = None
budget_manager: BudgetManager | None = None
exact_cache: ExactMatchCache | None = None
primary_circuit_breaker: RedisCircuitBreaker | None = None
gateway_router: ResilientRouter | None = ResilientRouter(
    primary_provider=primary_mock_provider,
    fallback_provider=fallback_mock_provider,
    circuit_breaker=None,
    max_retries=settings.router_max_retries,
)


async def _get_healthy_redis(component: str) -> Any | None:
    try:
        r = await storage_redis.get_redis_client()
        if r is not None and await storage_redis.check_redis_health():
            return r
    except Exception as exc:
        logger.debug("Redis unavailable while resolving %s: %s", component, exc)
    return None


async def get_active_rate_limiter() -> TokenBucketRateLimiter | None:
    r = await _get_healthy_redis("rate_limiter")
    return TokenBucketRateLimiter(r) if r is not None else None


async def get_active_budget_manager() -> BudgetManager | None:
    r = await _get_healthy_redis("budget_manager")
    return BudgetManager(r) if r is not None else None


async def get_active_exact_cache() -> ExactMatchCache | None:
    r = await _get_healthy_redis("exact_cache")
    return ExactMatchCache(r, default_ttl_sec=settings.cache_ttl_seconds) if r is not None else None


async def get_active_circuit_breaker() -> RedisCircuitBreaker | None:
    r = await _get_healthy_redis("circuit_breaker")
    if r is None:
        return None
    return RedisCircuitBreaker(
        redis=r,
        provider_name="primary_mock",
        failure_threshold=settings.circuit_breaker_failure_threshold,
        cooldown_seconds=settings.circuit_breaker_cooldown_seconds,
    )


def get_active_router() -> ResilientRouter:
    global gateway_router, primary_circuit_breaker
    if gateway_router is None:
        gateway_router = ResilientRouter(
            primary_provider=primary_mock_provider,
            fallback_provider=fallback_mock_provider,
            circuit_breaker=primary_circuit_breaker,
            max_retries=settings.router_max_retries,
        )
    return gateway_router


SUPPORTED_MODELS: list[str] = [
    "gpt-4o",
    "gpt-4o-mini",
    "gpt-4-turbo",
    "gpt-3.5-turbo",
    "mock-llm",
]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """Manage application startup and shutdown lifecycle."""
    global \
        http_client, \
        rate_limiter, \
        budget_manager, \
        exact_cache, \
        primary_circuit_breaker, \
        gateway_router
    # 1. Logging setup
    configure_logging(settings.log_level)
    logger.info(
        "Starting GuardRail Gateway (env=%s, port=%d)", settings.gateway_env, settings.gateway_port
    )

    # Start AsyncAuditQueue worker
    from gateway.audit_queue import global_audit_queue

    global_audit_queue.start()

    # Initialize shared injection defense engine once at startup
    get_injection_engine()

    # Validate dedicated cache HMAC secret upfront when caching is enabled in production
    if settings.cache_enabled and settings.gateway_env.lower() == "production":
        resolve_cache_hmac_secret()

    # 2. Database initialization
    try:
        await init_db()
        logger.info("Database initialized.")
    except Exception as exc:
        logger.warning("Could not auto-initialize DB on startup: %s", exc)

    # 3. Redis connection initialization
    redis_instance = None
    redis_healthy = False
    try:
        redis_instance = await get_redis_client()
        redis_healthy = await storage_redis.check_redis_health()
        if redis_healthy:
            logger.info("Redis client connected.")
        else:
            logger.warning("Redis configured but unreachable at startup.")
    except Exception as exc:
        logger.warning("Redis initialization error: %s", exc)

    # 4. State & Middleware Managers
    if redis_instance is not None and redis_healthy:
        rate_limiter = TokenBucketRateLimiter(redis_instance)
        budget_manager = BudgetManager(redis_instance)
        exact_cache = ExactMatchCache(redis_instance, default_ttl_sec=settings.cache_ttl_seconds)
        primary_circuit_breaker = RedisCircuitBreaker(
            redis=redis_instance,
            provider_name="primary_mock",
            failure_threshold=settings.circuit_breaker_failure_threshold,
            cooldown_seconds=settings.circuit_breaker_cooldown_seconds,
        )
    else:
        rate_limiter = None
        budget_manager = None
        exact_cache = None
        primary_circuit_breaker = None

    # 5. Shared HTTP client pool & Providers
    http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(settings.upstream_timeout_seconds),
        limits=httpx.Limits(max_keepalive_connections=50, max_connections=200),
    )

    # If real upstream is configured, use OpenAILikeProvider; else use primary mock
    primary_provider = (
        OpenAILikeProvider(
            base_url=settings.upstream_openai_api_base,
            api_key=settings.upstream_openai_api_key,
            timeout_seconds=settings.upstream_timeout_seconds,
            client=http_client,
        )
        if (not settings.mock_provider_enabled and settings.upstream_openai_api_key)
        else primary_mock_provider
    )

    gateway_router = ResilientRouter(
        primary_provider=primary_provider,
        fallback_provider=fallback_mock_provider,
        circuit_breaker=primary_circuit_breaker,
        max_retries=settings.router_max_retries,
    )

    yield

    # Teardown
    from gateway.audit_queue import global_audit_queue

    await global_audit_queue.flush_and_stop()

    if http_client:
        await http_client.aclose()
    await close_redis()
    primary_circuit_breaker = None
    if gateway_router is not None:
        gateway_router.circuit_breaker = None
    logger.info("GuardRail Gateway shutdown complete.")


app = FastAPI(
    title="GuardRail Gateway",
    description="Self-hosted, OpenAI-compatible proxy with PII defense, prompt injection detection, rate limits, budgets and caching.",
    version="0.2.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.debug else None,
    openapi_url=(
        "/openapi.json" if (settings.debug or settings.gateway_env != "production") else None
    ),
    redoc_url=None,
)

# Attach Security & Request Middleware
app.add_middleware(RequestSecurityMiddleware)

# Attach CORS Middleware with strict origins and no wildcard credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID", "Accept"],
    expose_headers=["X-Request-ID", "Retry-After"],
)

# Register Admin Sub-router
app.include_router(admin_router)


# ---------------------------------------------------------------------------
# Global Exception Handlers (OpenAI Format)
# ---------------------------------------------------------------------------


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    request_id = getattr(request.state, "request_id", "req_unknown")
    errors = exc.errors()
    first_err = errors[0] if errors else {}
    loc = first_err.get("loc", ())
    param = ".".join(str(p) for p in loc if p != "body") if loc else None
    msg = first_err.get("msg", "Invalid request payload.")
    return JSONResponse(
        status_code=422,
        content={
            "error": {
                "message": f"Invalid request: {msg}",
                "type": "invalid_request_error",
                "param": param or None,
                "code": "validation_error",
            }
        },
        headers={"X-Request-ID": request_id},
    )


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    request_id = getattr(request.state, "request_id", "req_unknown")
    headers = {"X-Request-ID": request_id}
    if exc.headers:
        headers.update(exc.headers)

    if isinstance(exc.detail, dict) and "error" in exc.detail:
        error_content = exc.detail
        if isinstance(error_content.get("error"), dict):
            error_content["error"].setdefault("param", None)
    else:
        error_content = {
            "error": {
                "message": str(exc.detail),
                "type": "invalid_request_error" if exc.status_code < 500 else "api_error",
                "param": None,
                "code": None,
            }
        }
    return JSONResponse(
        status_code=exc.status_code,
        content=error_content,
        headers=headers,
    )


@app.exception_handler(Exception)
async def general_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    request_id = getattr(request.state, "request_id", "req_unknown")
    logger.error("Unhandled gateway exception on %s: %s", request.url.path, exc, exc_info=True)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "error": {
                "message": "The server had an error processing your request. Please retry later.",
                "type": "api_error",
                "param": None,
                "code": "internal_gateway_error",
            }
        },
        headers={"X-Request-ID": request_id},
    )


# ---------------------------------------------------------------------------
# System Endpoints: Health, Readiness, and Prometheus Metrics
# ---------------------------------------------------------------------------


@app.get("/", tags=["system"])
async def root_info() -> dict[str, Any]:
    """Provide helpful API index for browsers opening the gateway root port directly."""
    return {
        "service": "GuardRail Gateway",
        "version": app.version,
        "status": "ok",
        "endpoints": {
            "health": "/health",
            "ready": "/ready",
            "chat_completions": "/v1/chat/completions",
            "models": "/v1/models",
            "admin_stats": "/admin/stats",
        },
        "dashboard_note": "Open the GuardRail Dashboard UI on port 3000 (Vite dev or Docker Nginx).",
    }


@app.get("/health", tags=["system"])
async def health() -> dict[str, str]:
    """Liveness probe indicating gateway server process is responsive."""
    return {"status": "ok"}


@app.get("/ready", tags=["system"])
async def ready() -> JSONResponse:
    """Readiness probe checking PostgreSQL and Redis dependencies."""
    db_ok = await check_db_health()
    redis_ok = await storage_redis.check_redis_health()

    status_data = {
        "status": "ready"
        if (db_ok and (redis_ok or not settings.redis_fail_closed))
        else "not_ready",
        "dependencies": {
            "database": "connected" if db_ok else "unreachable",
            "redis": "connected" if redis_ok else "unreachable",
        },
    }

    if not db_ok or (settings.redis_fail_closed and not redis_ok):
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=status_data)

    return JSONResponse(status_code=status.HTTP_200_OK, content=status_data)


@app.get("/metrics", tags=["system"])
async def get_metrics(request: Request) -> PlainResponse:
    """Expose Prometheus telemetry metrics."""
    if settings.metrics_auth_required:
        auth_hdr = request.headers.get("authorization", "")
        token = auth_hdr.replace("Bearer ", "").strip() if "Bearer " in auth_hdr else ""
        if not settings.admin_token or not hmac.compare_digest(token, settings.admin_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required to view /metrics",
            )

    # Sync circuit breaker state gauge
    if primary_circuit_breaker:
        try:
            state = await primary_circuit_breaker.get_state()
            state_val = 0 if state == "closed" else (1 if state == "open" else 2)
            CIRCUIT_BREAKER_STATE.labels(provider="primary_mock").set(state_val)
        except Exception as exc:
            logger.debug("Unable to read circuit breaker state for /metrics: %s", exc)

    content, content_type = export_metrics()
    return PlainResponse(content=content, media_type=content_type)


# ---------------------------------------------------------------------------
# OpenAI-Compatible Endpoints
# ---------------------------------------------------------------------------


class StreamChunkProcessor:
    """Processes OpenAI SSE chunks across multiple choices and tool calls with isolated PII buffers."""

    def __init__(self, context: PIIRedactionContext | None, include_usage: bool) -> None:
        self.context = context
        self.include_usage = include_usage
        self.content_restorers: dict[int, StreamingPIIRestorer] = {}
        self.tool_restorers: dict[tuple[int, int], StreamingPIIRestorer] = {}
        self.flushed_choices: set[int] = set()

    def _content_restorer(self, choice_idx: int) -> StreamingPIIRestorer:
        if self.context is None:
            raise RuntimeError("PIIRedactionContext is required for content restoration")
        if choice_idx not in self.content_restorers:
            self.content_restorers[choice_idx] = StreamingPIIRestorer(self.context)
        return self.content_restorers[choice_idx]

    def _tool_restorer(self, choice_idx: int, tc_idx: int) -> StreamingPIIRestorer:
        if self.context is None:
            raise RuntimeError("PIIRedactionContext is required for tool argument restoration")
        key = (choice_idx, tc_idx)
        if key not in self.tool_restorers:
            self.tool_restorers[key] = StreamingPIIRestorer(self.context)
        return self.tool_restorers[key]

    def process_chunk(self, chunk: ChatCompletionChunk) -> list[ChatCompletionChunk]:
        chunk_usage = chunk.usage if self.include_usage else None

        if not chunk.choices:
            if chunk_usage is not None:
                return [chunk.model_copy(update={"usage": chunk_usage})]
            return []

        if self.context is None:
            return [chunk.model_copy(update={"usage": chunk_usage})]

        emitted: list[ChatCompletionChunk] = []
        delta_choices: list[ChatCompletionChunkChoice] = []
        pre_finish_flush_choices: list[ChatCompletionChunkChoice] = []
        finish_choices: list[ChatCompletionChunkChoice] = []

        for ch in chunk.choices:
            restored_content: str | None = None
            if ch.delta.content:
                piece = self._content_restorer(ch.index).feed(ch.delta.content)
                if piece:
                    restored_content = piece

            restored_tool_calls: list[StreamToolCallDelta] | None = None
            if ch.delta.tool_calls:
                tc_out: list[StreamToolCallDelta] = []
                for tc in ch.delta.tool_calls:
                    if tc.function and tc.function.arguments is not None:
                        restored_args = self._tool_restorer(ch.index, tc.index).feed(
                            tc.function.arguments
                        )
                        has_meta = (
                            tc.id is not None or tc.type is not None or tc.function.name is not None
                        )
                        if restored_args or has_meta or tc.function.arguments == "":
                            arg_val = (
                                restored_args
                                if (restored_args or tc.function.arguments == "")
                                else None
                            )
                            tc_out.append(
                                StreamToolCallDelta(
                                    index=tc.index,
                                    id=tc.id,
                                    type=tc.type,
                                    function=StreamFunctionCallDelta(
                                        name=tc.function.name,
                                        arguments=arg_val,
                                    ),
                                )
                            )
                    else:
                        tc_out.append(tc)
                if tc_out:
                    restored_tool_calls = tc_out

            if (
                ch.delta.role is not None
                or restored_content is not None
                or restored_tool_calls is not None
            ):
                delta_choices.append(
                    ChatCompletionChunkChoice(
                        index=ch.index,
                        delta=ChatDelta(
                            role=ch.delta.role,
                            content=restored_content,
                            tool_calls=restored_tool_calls,
                        ),
                        finish_reason=None,
                    )
                )

            if ch.finish_reason is not None:
                self.flushed_choices.add(ch.index)
                tail_content = self._content_restorer(ch.index).flush()
                tail_tools: list[StreamToolCallDelta] = []
                for (c_idx, tc_idx), tc_restorer in sorted(self.tool_restorers.items()):
                    if c_idx == ch.index:
                        arg_tail = tc_restorer.flush()
                        if arg_tail:
                            tail_tools.append(
                                StreamToolCallDelta(
                                    index=tc_idx,
                                    function=StreamFunctionCallDelta(arguments=arg_tail),
                                )
                            )
                if tail_content or tail_tools:
                    pre_finish_flush_choices.append(
                        ChatCompletionChunkChoice(
                            index=ch.index,
                            delta=ChatDelta(
                                content=tail_content or None,
                                tool_calls=tail_tools or None,
                            ),
                            finish_reason=None,
                        )
                    )
                finish_choices.append(
                    ChatCompletionChunkChoice(
                        index=ch.index,
                        delta=ChatDelta(),
                        finish_reason=ch.finish_reason,
                    )
                )

        if delta_choices:
            emitted.append(
                ChatCompletionChunk(
                    id=chunk.id,
                    created=chunk.created,
                    model=chunk.model,
                    choices=delta_choices,
                    usage=chunk_usage if not finish_choices else None,
                )
            )
        if pre_finish_flush_choices:
            emitted.append(
                ChatCompletionChunk(
                    id=chunk.id,
                    created=chunk.created,
                    model=chunk.model,
                    choices=pre_finish_flush_choices,
                )
            )
        if finish_choices:
            emitted.append(
                ChatCompletionChunk(
                    id=chunk.id,
                    created=chunk.created,
                    model=chunk.model,
                    choices=finish_choices,
                    usage=chunk_usage,
                )
            )
        elif chunk_usage is not None and not emitted:
            emitted.append(chunk.model_copy(update={"usage": chunk_usage}))

        return emitted

    def flush_remaining(
        self, stream_id: str, stream_created: int, stream_model: str
    ) -> list[ChatCompletionChunk]:
        """Flush any buffered text or tool arguments for choices that lacked finish_reason."""
        if self.context is None:
            return []
        all_choice_indices = sorted(
            set(self.content_restorers.keys()) | {c_idx for (c_idx, _) in self.tool_restorers}
        )
        flush_choices: list[ChatCompletionChunkChoice] = []
        for c_idx in all_choice_indices:
            if c_idx in self.flushed_choices:
                continue
            tail_content = (
                self.content_restorers[c_idx].flush() if c_idx in self.content_restorers else ""
            )
            tail_tools: list[StreamToolCallDelta] = []
            for (tc_c_idx, tc_idx), tc_restorer in sorted(self.tool_restorers.items()):
                if tc_c_idx == c_idx:
                    arg_tail = tc_restorer.flush()
                    if arg_tail:
                        tail_tools.append(
                            StreamToolCallDelta(
                                index=tc_idx,
                                function=StreamFunctionCallDelta(arguments=arg_tail),
                            )
                        )
            if tail_content or tail_tools:
                flush_choices.append(
                    ChatCompletionChunkChoice(
                        index=c_idx,
                        delta=ChatDelta(
                            content=tail_content or None,
                            tool_calls=tail_tools or None,
                        ),
                        finish_reason=None,
                    )
                )
        if not flush_choices:
            return []
        return [
            ChatCompletionChunk(
                id=stream_id,
                created=stream_created,
                model=stream_model,
                choices=flush_choices,
            )
        ]


def _restore_response_pii(
    response: ChatCompletionResponse,
    pii_engine: PIIRedactionEngine,
    pii_context: PIIRedactionContext,
) -> None:
    """Restore request-scoped PII in non-streaming completion choices and tool call arguments."""
    for choice in response.choices:
        if choice.message.content:
            choice.message.content = pii_engine.restore_text(choice.message.content, pii_context)
        if choice.message.tool_calls:
            for tc in choice.message.tool_calls:
                if tc.function.arguments:
                    tc.function.arguments = pii_engine.restore_text(
                        tc.function.arguments, pii_context
                    )


@app.get("/v1/models", response_model=ModelListResponse, tags=["openai"])
async def list_models(
    api_key: ApiKey = Depends(authenticate_api_key),
) -> ModelListResponse:
    """Return available LLM models supported by the gateway."""
    if settings.redis_fail_closed and not await storage_redis.check_redis_health():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": {
                    "message": "Rate limiting and revocation state service unavailable. Request rejected (fail-closed).",
                    "type": "service_unavailable",
                    "code": "redis_unavailable",
                }
            },
        )
    data = [ModelObject(id=m) for m in SUPPORTED_MODELS]
    return ModelListResponse(data=data)


@app.post("/v1/chat/completions", tags=["openai"])
async def chat_completions(
    request: Request,
    payload: ChatCompletionRequest,
    api_key: ApiKey = Depends(authenticate_api_key),
    db: AsyncSession = Depends(get_db),
) -> Response:
    """OpenAI-compatible chat completion endpoint with full Day 2 limits, budgets, cache, and router."""
    request_id = getattr(request.state, "request_id", "req_unknown")
    start_time = time.perf_counter()
    overhead_start = time.perf_counter()
    pipeline_decisions: list[str] = ["auth"]

    active_bm: BudgetManager | None = None
    budget_reserved = False
    reserved_cost = 0.0
    budget_reconciled = False
    audit_recorded = False

    async def _reconcile_reserved_budget(actual_cost: float = 0.0) -> None:
        nonlocal budget_reconciled, reserved_cost
        if (
            budget_reserved
            and not budget_reconciled
            and active_bm is not None
            and reserved_cost > 0.0
        ):
            budget_reconciled = True
            cost_to_release = reserved_cost
            reserved_cost = 0.0
            try:
                await active_bm.reconcile_budget(api_key, db, cost_to_release, actual_cost)
            except Exception as cleanup_err:
                logger.warning("Budget reconciliation error: %s", cleanup_err)

    async def _record_rejection_audit(
        status_code: int,
        decision_label: str,
        error_code: str,
        provider: str = "none",
        pii_counts: dict[str, int] | None = None,
        injection_score: float | None = None,
    ) -> None:
        nonlocal audit_recorded
        if audit_recorded:
            return
        audit_recorded = True
        pipeline_decisions.append(decision_label)
        total_ms = (time.perf_counter() - start_time) * 1000.0
        overhead_ms = (time.perf_counter() - overhead_start) * 1000.0
        try:
            await record_request_audit(
                session=db,
                request_id=request_id,
                key_id=api_key.id,
                model=payload.model,
                provider=provider,
                status_code=status_code,
                decisions={
                    "pipeline": list(pipeline_decisions),
                    "key_prefix": api_key.key_prefix,
                },
                injection_score=injection_score,
                pii_counts=pii_counts or {},
                cache_status="bypass",
                prompt_tokens=0,
                completion_tokens=0,
                cost_usd=0.0,
                latency_ms=total_ms,
                overhead_ms=overhead_ms,
                error_code=error_code,
            )
        except Exception as audit_err:
            logger.warning("Failed to record rejection audit log: %s", audit_err)

    # 1. Model allow-list verification
    if (
        api_key.allowed_models
        and "*" not in api_key.allowed_models
        and payload.model not in api_key.allowed_models
    ):
        await _record_rejection_audit(403, "model_not_allowed", "model_not_allowed")
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": {
                    "message": f"Model '{payload.model}' is not permitted for your API key.",
                    "type": "invalid_request_error",
                    "code": "model_not_allowed",
                }
            },
        )

    # 2. Request limits validation
    if len(payload.messages) > settings.max_messages_count:
        await _record_rejection_audit(400, "blocked_limits", "max_messages_exceeded")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": {
                    "message": f"Too many messages ({len(payload.messages)}). Maximum allowed is {settings.max_messages_count}.",
                    "type": "invalid_request_error",
                    "code": "max_messages_exceeded",
                }
            },
        )

    if payload.max_tokens and payload.max_tokens > settings.max_requested_tokens:
        await _record_rejection_audit(400, "blocked_limits", "max_tokens_exceeded")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": {
                    "message": f"Requested max_tokens ({payload.max_tokens}) exceeds maximum limit of {settings.max_requested_tokens}.",
                    "type": "invalid_request_error",
                    "code": "max_tokens_exceeded",
                }
            },
        )
    pipeline_decisions.append("limits")

    # 3. Rate Limit & Budget Check (Atomic Redis Lua)
    # Single Redis health check per request (avoids redundant PING probes)
    redis_available = await storage_redis.check_redis_health()
    redis_conn = None
    if redis_available:
        try:
            redis_conn = await storage_redis.get_redis_client()
        except Exception as exc:
            logger.warning("Failed to obtain Redis client after health check: %s", exc)
            redis_conn = None
    if (not redis_available or redis_conn is None) and settings.redis_fail_closed:
        await _record_rejection_audit(503, "redis_unavailable", "redis_unavailable")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": {
                    "message": "Rate limiting and budget state service unavailable. Request rejected (fail-closed).",
                    "type": "service_unavailable",
                    "code": "redis_unavailable",
                }
            },
        )

    active_rl: TokenBucketRateLimiter | None = None
    active_cache: ExactMatchCache | None = None
    active_cb: RedisCircuitBreaker | None = None
    if redis_available and redis_conn is not None:
        active_rl = TokenBucketRateLimiter(redis_conn)
        active_bm = BudgetManager(redis_conn)
        active_cache = ExactMatchCache(redis_conn, default_ttl_sec=settings.cache_ttl_seconds)
        active_cb = RedisCircuitBreaker(
            redis=redis_conn,
            provider_name="primary_mock",
            failure_threshold=settings.circuit_breaker_failure_threshold,
            cooldown_seconds=settings.circuit_breaker_cooldown_seconds,
        )

    router = get_active_router()
    if active_cb is not None and (
        router.circuit_breaker is None
        or (
            isinstance(router.circuit_breaker, RedisCircuitBreaker)
            and router.circuit_breaker.redis is not redis_conn
        )
    ):
        router.circuit_breaker = active_cb

    estimated_tokens = sum(len(str(m.content).split()) for m in payload.messages) + (
        payload.max_tokens or 50
    )

    if active_rl is not None:
        try:
            allowed, remaining, retry_after = await active_rl.check_rate_limit(
                key_id=api_key.id,
                rate_limit_rpm=api_key.rate_limit_rpm,
                burst=api_key.burst,
            )
            if not allowed:
                REQUESTS_TOTAL.labels(
                    status_code="429",
                    key_prefix=api_key.key_prefix,
                    provider="none",
                    decision="blocked_rate_limit",
                ).inc()
                await _record_rejection_audit(429, "blocked_rate_limit", "rate_limit_exceeded")
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    headers={"Retry-After": str(retry_after)},
                    detail={
                        "error": {
                            "message": f"Rate limit exceeded. Try again in {retry_after} seconds.",
                            "type": "requests",
                            "code": "rate_limit_exceeded",
                        }
                    },
                )
            pipeline_decisions.append("rate_limit_ok")
        except HTTPException:
            raise
        except Exception as exc:
            if settings.redis_fail_closed:
                await _record_rejection_audit(503, "redis_unavailable", "redis_unavailable")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={
                        "error": {
                            "message": "Rate limit check failed (fail-closed).",
                            "type": "service_unavailable",
                            "code": "redis_unavailable",
                        }
                    },
                ) from exc

    if active_bm is not None:
        try:
            approved, current_spend, est_reserved_cost = await active_bm.pre_reserve_budget(
                key=api_key,
                estimated_tokens=estimated_tokens,
                db=db,
            )
            if not approved:
                REQUESTS_TOTAL.labels(
                    status_code="429",
                    key_prefix=api_key.key_prefix,
                    provider="none",
                    decision="blocked_budget",
                ).inc()
                await _record_rejection_audit(429, "blocked_budget", "monthly_budget_exceeded")
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail={
                        "error": {
                            "message": f"Monthly spend budget cap (${api_key.monthly_budget_usd:.2f}) reached.",
                            "type": "insufficient_quota",
                            "code": "monthly_budget_exceeded",
                        }
                    },
                )
            budget_reserved = True
            reserved_cost = est_reserved_cost
            pipeline_decisions.append("budget_reserved")
        except HTTPException:
            raise
        except Exception as exc:
            if settings.redis_fail_closed:
                await _record_rejection_audit(503, "redis_unavailable", "redis_unavailable")
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={
                        "error": {
                            "message": "Budget check failed (fail-closed).",
                            "type": "service_unavailable",
                            "code": "redis_unavailable",
                        }
                    },
                ) from exc

    # -----------------------------------------------------------------------
    # [PIPELINE STAGE 4: PII REDACTION & SCAN LENGTH CAP]
    # Redaction runs BEFORE cache lookup so raw PII is never stored in cache.
    # -----------------------------------------------------------------------
    pii_engine = PIIRedactionEngine()
    injection_engine = get_injection_engine()
    pii_context = PIIRedactionContext()

    # Max single-message character length cap for safe scanning (default: 64,000 chars)
    MAX_SCAN_CHAR_LEN = 64_000

    all_pii_matches = []
    redacted_messages = []

    for msg in payload.messages:
        # Check message length cap
        raw_content = msg.content
        if isinstance(raw_content, str) and len(raw_content) > MAX_SCAN_CHAR_LEN:
            REQUESTS_TOTAL.labels(
                status_code="400",
                key_prefix=api_key.key_prefix,
                provider="none",
                decision="blocked_length_cap",
            ).inc()
            await _reconcile_reserved_budget(0.0)
            await _record_rejection_audit(400, "blocked_length_cap", "message_length_exceeded")
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": {
                        "message": f"Message content exceeds maximum scan length cap ({len(raw_content)} > {MAX_SCAN_CHAR_LEN}).",
                        "type": "invalid_request_error",
                        "code": "message_length_exceeded",
                    }
                },
            )

        updated_msg = msg
        # 1. String content scanning & redaction
        if isinstance(raw_content, str):
            redacted_content, pii_matches = pii_engine.redact_text(
                raw_content,
                pii_context,
                mode=api_key.pii_mode,  # type: ignore[arg-type]
                type_config=api_key.pii_type_config,
            )
            all_pii_matches.extend(pii_matches)
            updated_msg = updated_msg.model_copy(update={"content": redacted_content})

        # 2. Multimodal list-type content parts scanning & redaction
        elif isinstance(raw_content, list):
            redacted_parts = []
            for part in raw_content:
                if (
                    isinstance(part, dict)
                    and part.get("type") == "text"
                    and isinstance(part.get("text"), str)
                ):
                    p_text = part["text"]
                    if len(p_text) > MAX_SCAN_CHAR_LEN:
                        REQUESTS_TOTAL.labels(
                            status_code="400",
                            key_prefix=api_key.key_prefix,
                            provider="none",
                            decision="blocked_length_cap",
                        ).inc()
                        await _reconcile_reserved_budget(0.0)
                        await _record_rejection_audit(
                            400, "blocked_length_cap", "message_length_exceeded"
                        )
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail={
                                "error": {
                                    "message": "Multimodal text part exceeds scan length cap.",
                                    "type": "invalid_request_error",
                                    "code": "message_length_exceeded",
                                }
                            },
                        )
                    p_redacted, p_matches = pii_engine.redact_text(
                        p_text,
                        pii_context,
                        mode=api_key.pii_mode,  # type: ignore[arg-type]
                        type_config=api_key.pii_type_config,
                    )
                    all_pii_matches.extend(p_matches)
                    redacted_parts.append({**part, "text": p_redacted})
                else:
                    redacted_parts.append(part)
            updated_msg = updated_msg.model_copy(update={"content": redacted_parts})

        # 3. Tool-call arguments scanning & redaction
        if updated_msg.tool_calls:
            redacted_tool_calls = []
            for tc in updated_msg.tool_calls:
                tc_args = tc.function.arguments
                if isinstance(tc_args, str):
                    if len(tc_args) > MAX_SCAN_CHAR_LEN:
                        REQUESTS_TOTAL.labels(
                            status_code="400",
                            key_prefix=api_key.key_prefix,
                            provider="none",
                            decision="blocked_length_cap",
                        ).inc()
                        await _reconcile_reserved_budget(0.0)
                        await _record_rejection_audit(
                            400, "blocked_length_cap", "message_length_exceeded"
                        )
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail={
                                "error": {
                                    "message": "Tool call arguments exceed scan length cap.",
                                    "type": "invalid_request_error",
                                    "code": "message_length_exceeded",
                                }
                            },
                        )
                    r_args, tc_matches = pii_engine.redact_text(
                        tc_args,
                        pii_context,
                        mode=api_key.pii_mode,  # type: ignore[arg-type]
                        type_config=api_key.pii_type_config,
                    )
                    all_pii_matches.extend(tc_matches)
                    new_func = tc.function.model_copy(update={"arguments": r_args})
                    redacted_tool_calls.append(tc.model_copy(update={"function": new_func}))
                else:
                    redacted_tool_calls.append(tc)
            updated_msg = updated_msg.model_copy(update={"tool_calls": redacted_tool_calls})

        redacted_messages.append(updated_msg)

    type_cfg = api_key.pii_type_config or {}
    if any(type_cfg.get(m.pii_type, api_key.pii_mode) == "block" for m in all_pii_matches):
        blocked_pii_counts: dict[str, int] = {}
        for m in all_pii_matches:
            blocked_pii_counts[m.pii_type] = blocked_pii_counts.get(m.pii_type, 0) + 1
        REQUESTS_TOTAL.labels(
            status_code="400",
            key_prefix=api_key.key_prefix,
            provider="none",
            decision="blocked_pii",
        ).inc()
        await _reconcile_reserved_budget(0.0)
        await _record_rejection_audit(
            400,
            "blocked_pii",
            "pii_detected",
            pii_counts=blocked_pii_counts,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": {
                    "message": f"Request blocked due to PII policy violation ({len(all_pii_matches)} findings).",
                    "type": "invalid_request_error",
                    "code": "pii_detected",
                }
            },
        )

    # Replace messages with redacted version for downstream pipeline & cache
    payload = payload.model_copy(update={"messages": redacted_messages})
    pipeline_decisions.append("pii_redacted")

    # -----------------------------------------------------------------------
    # [PIPELINE STAGE 5: INJECTION DETECTION (L1 Heuristic + L2 Classifier)]
    # -----------------------------------------------------------------------
    injection_result = injection_engine.evaluate_messages(
        payload.messages, injection_mode=api_key.injection_mode
    )
    max_injection_score = injection_result.score

    if injection_result.decision == "block":
        REQUESTS_TOTAL.labels(
            status_code="400",
            key_prefix=api_key.key_prefix,
            provider="none",
            decision="blocked_injection",
        ).inc()
        await _reconcile_reserved_budget(0.0)
        await _record_rejection_audit(
            400,
            "blocked_injection",
            "prompt_injection_detected",
            pii_counts=pii_context.detected_counts,
            injection_score=max_injection_score,
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": {
                    "message": "Prompt injection detected.",
                    "type": "invalid_request_error",
                    "code": "prompt_injection_detected",
                }
            },
        )
    elif injection_result.decision == "flag":
        pipeline_decisions.append("injection_flagged")
    else:
        pipeline_decisions.append("injection_ok")

    # 6. Cache Lookup (Exact-Match Cache)
    if settings.cache_enabled and active_cache and redis_available:
        cached_resp = await active_cache.get(
            key_id=api_key.id,
            request=payload,
            pii_mode=api_key.pii_mode,
            pii_type_config=api_key.pii_type_config,
            restore_pii=api_key.restore_pii,
            pii_context=pii_context,
        )
        if cached_resp:
            overhead_ms = (time.perf_counter() - overhead_start) * 1000.0
            total_duration_ms = (time.perf_counter() - start_time) * 1000.0
            pipeline_decisions.append("cache_hit")

            # Metrics
            CACHE_HITS_TOTAL.inc()
            saved_cost = calculate_cost(
                cached_resp.model,
                cached_resp.usage.prompt_tokens,
                cached_resp.usage.completion_tokens,
            )
            COST_SAVED_USD_TOTAL.inc(saved_cost)
            TOKENS_SAVED_TOTAL.inc(cached_resp.usage.total_tokens)
            REQUESTS_TOTAL.labels(
                status_code="200",
                key_prefix=api_key.key_prefix,
                provider="cache",
                decision="cached",
            ).inc()
            LATENCY_TOTAL.observe(total_duration_ms / 1000.0)
            LATENCY_OVERHEAD.observe(overhead_ms / 1000.0)

            # Reconcile budget (cache hit cost = 0.0)
            await _reconcile_reserved_budget(0.0)

            # Audit
            if not audit_recorded:
                audit_recorded = True
                try:
                    await record_request_audit(
                        session=db,
                        request_id=request_id,
                        key_id=api_key.id,
                        model=payload.model,
                        provider="cache",
                        status_code=200,
                        decisions={
                            "pipeline": pipeline_decisions,
                            "cache": "hit",
                            "key_prefix": api_key.key_prefix,
                        },
                        injection_score=max_injection_score,
                        pii_counts=pii_context.detected_counts,
                        cache_status="hit",
                        prompt_tokens=cached_resp.usage.prompt_tokens,
                        completion_tokens=cached_resp.usage.completion_tokens,
                        cost_usd=0.0,
                        latency_ms=total_duration_ms,
                        overhead_ms=overhead_ms,
                    )
                except Exception as audit_err:
                    logger.warning("Audit error on cache hit: %s", audit_err)

            if payload.stream:
                include_usage = bool(
                    payload.stream_options and payload.stream_options.include_usage
                )

                async def stream_cache_replay() -> AsyncGenerator[str, None]:
                    if active_cache:
                        processor = StreamChunkProcessor(
                            pii_context if api_key.restore_pii else None,
                            include_usage=include_usage,
                        )
                        async for chunk in active_cache.replay_streaming_cache(
                            cached_resp, include_usage=include_usage
                        ):
                            for out_chunk in processor.process_chunk(chunk):
                                yield f"data: {out_chunk.model_dump_json(exclude_none=True)}\n\n"
                        for tail_chunk in processor.flush_remaining(
                            cached_resp.id, cached_resp.created, cached_resp.model
                        ):
                            yield f"data: {tail_chunk.model_dump_json(exclude_none=True)}\n\n"
                        yield "data: [DONE]\n\n"

                return StreamingResponse(
                    stream_cache_replay(),
                    media_type="text/event-stream",
                    headers={"X-Request-ID": request_id, "X-Cache-Lookup": "HIT"},
                )

            if api_key.restore_pii:
                _restore_response_pii(cached_resp, pii_engine, pii_context)

            return JSONResponse(
                status_code=200,
                content=cached_resp.model_dump(),
                headers={"X-Request-ID": request_id, "X-Cache-Lookup": "HIT"},
            )
        CACHE_MISSES_TOTAL.inc()
        pipeline_decisions.append("cache_miss")

    # 7. Provider Router Execution (Primary -> Retries -> Fallback)
    # 7A. Streaming Response via SSE
    if payload.stream:
        overhead_ms = (time.perf_counter() - overhead_start) * 1000.0
        LATENCY_OVERHEAD.observe(overhead_ms / 1000.0)
        include_usage = bool(payload.stream_options and payload.stream_options.include_usage)

        stream_iter = router.stream_complete(payload)
        first_item: tuple[ChatCompletionChunk, str] | None = None
        try:
            if settings.upstream_timeout_seconds > 0:
                first_item = await asyncio.wait_for(
                    anext(stream_iter), timeout=settings.upstream_timeout_seconds
                )
            else:
                first_item = await anext(stream_iter)
        except StopAsyncIteration:
            first_item = None
        except asyncio.CancelledError:
            with anyio.CancelScope(shield=True):
                with contextlib.suppress(Exception):
                    await stream_iter.aclose()
                REQUESTS_TOTAL.labels(
                    status_code="499",
                    key_prefix=api_key.key_prefix,
                    provider="router",
                    decision="client_disconnected",
                ).inc()
                await _reconcile_reserved_budget(0.0)
                await _record_rejection_audit(
                    499,
                    "client_disconnected",
                    "client_disconnected",
                    provider="router",
                    pii_counts=pii_context.detected_counts,
                    injection_score=max_injection_score,
                )
            raise
        except TimeoutError as timeout_exc:
            with contextlib.suppress(Exception):
                await stream_iter.aclose()
            REQUESTS_TOTAL.labels(
                status_code="504",
                key_prefix=api_key.key_prefix,
                provider="router",
                decision="timeout",
            ).inc()
            await _reconcile_reserved_budget(0.0)
            await _record_rejection_audit(
                504,
                "upstream_timeout",
                "upstream_timeout",
                provider="router",
                pii_counts=pii_context.detected_counts,
                injection_score=max_injection_score,
            )
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail={
                    "error": {
                        "message": "Upstream LLM provider timed out.",
                        "type": "api_error",
                        "param": None,
                        "code": "upstream_timeout",
                    }
                },
            ) from timeout_exc
        except Exception as exc:
            with contextlib.suppress(Exception):
                await stream_iter.aclose()
            REQUESTS_TOTAL.labels(
                status_code="502",
                key_prefix=api_key.key_prefix,
                provider="router",
                decision="error",
            ).inc()
            logger.error("Router streaming startup failure: %s", exc)
            await _reconcile_reserved_budget(0.0)
            await _record_rejection_audit(
                502,
                "upstream_error",
                "upstream_error",
                provider="router",
                pii_counts=pii_context.detected_counts,
                injection_score=max_injection_score,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "error": {
                        "message": "Failed to communicate with LLM provider.",
                        "type": "api_error",
                        "param": None,
                        "code": "upstream_error",
                    }
                },
            ) from exc

        async def streaming_generator() -> AsyncGenerator[str, None]:
            nonlocal audit_recorded
            stream_start = time.perf_counter()
            prompt_tokens_est = sum(len(str(m.content).split()) for m in payload.messages)
            provider_used = first_item[1] if first_item is not None else "primary"
            if provider_used == "fallback":
                FALLBACK_TOTAL.labels(
                    primary_provider="primary", fallback_provider="fallback"
                ).inc()

            stream_id = first_item[0].id if first_item is not None else f"chatcmpl-{request_id}"
            stream_created = first_item[0].created if first_item is not None else int(time.time())
            stream_model = first_item[0].model if first_item is not None else payload.model

            processor = StreamChunkProcessor(
                pii_context if api_key.restore_pii else None,
                include_usage=include_usage,
            )
            redacted_content_parts: list[str] = []
            tool_arg_parts: list[str] = []
            has_delivered_output = False
            final_finish_reason: (
                Literal["stop", "length", "tool_calls", "content_filter"] | None
            ) = None
            provider_usage: UsageInfo | None = None
            stream_completed = False
            stream_errored = False
            stream_timed_out = False
            stream_cancelled = False

            async def _iter_chunks() -> AsyncGenerator[tuple[ChatCompletionChunk, str], None]:
                if first_item is not None:
                    yield first_item
                while True:
                    try:
                        if settings.upstream_timeout_seconds > 0:
                            item = await asyncio.wait_for(
                                anext(stream_iter), timeout=settings.upstream_timeout_seconds
                            )
                        else:
                            item = await anext(stream_iter)
                    except StopAsyncIteration:
                        break
                    yield item

            try:
                async for chunk, prov in _iter_chunks():
                    provider_used = prov
                    stream_id = chunk.id
                    stream_created = chunk.created
                    stream_model = chunk.model

                    if chunk.usage is not None:
                        provider_usage = chunk.usage

                    for ch in chunk.choices:
                        if ch.delta.content:
                            redacted_content_parts.append(ch.delta.content)
                            has_delivered_output = True
                        if ch.delta.tool_calls:
                            has_delivered_output = True
                            for tc in ch.delta.tool_calls:
                                if tc.function and tc.function.arguments:
                                    tool_arg_parts.append(tc.function.arguments)
                        if ch.finish_reason is not None:
                            final_finish_reason = ch.finish_reason

                    for out_chunk in processor.process_chunk(chunk):
                        yield f"data: {out_chunk.model_dump_json(exclude_none=True)}\n\n"

                for tail_chunk in processor.flush_remaining(
                    stream_id, stream_created, stream_model
                ):
                    yield f"data: {tail_chunk.model_dump_json(exclude_none=True)}\n\n"

                stream_completed = True
                yield "data: [DONE]\n\n"
            except asyncio.CancelledError:
                stream_cancelled = True
                logger.info(
                    "Client disconnected or request cancelled during SSE stream %s", request_id
                )
                raise
            except TimeoutError as timeout_err:
                stream_errored = True
                stream_timed_out = True
                logger.warning("Upstream SSE stream idle timeout: %s", timeout_err)
                err_chunk = {
                    "error": {
                        "message": "Upstream stream timed out.",
                        "type": "api_error",
                        "param": None,
                        "code": "upstream_timeout",
                    }
                }
                yield f"data: {json.dumps(err_chunk)}\n\n"
            except Exception as stream_err:
                stream_errored = True
                logger.error("Error during streaming generation: %s", stream_err)
                err_chunk = {
                    "error": {
                        "message": "Stream interrupted by upstream failure",
                        "type": "api_error",
                        "param": None,
                        "code": "stream_error",
                    }
                }
                yield f"data: {json.dumps(err_chunk)}\n\n"
            finally:
                with anyio.CancelScope(shield=True):
                    with contextlib.suppress(Exception):
                        await stream_iter.aclose()

                    total_duration_ms = (time.perf_counter() - stream_start) * 1000.0

                    if provider_usage is not None:
                        actual_prompt_tokens = provider_usage.prompt_tokens
                        actual_completion_tokens = provider_usage.completion_tokens
                        actual_cost = calculate_cost(
                            payload.model, actual_prompt_tokens, actual_completion_tokens
                        )
                    elif has_delivered_output:
                        actual_prompt_tokens = prompt_tokens_est
                        combined_text = "".join(redacted_content_parts)
                        if tool_arg_parts:
                            combined_text = f"{combined_text} {' '.join(tool_arg_parts)}"
                        actual_completion_tokens = len(combined_text.split())
                        actual_cost = calculate_cost(
                            payload.model, actual_prompt_tokens, actual_completion_tokens
                        )
                    else:
                        actual_prompt_tokens = 0
                        actual_completion_tokens = 0
                        actual_cost = 0.0

                    await _reconcile_reserved_budget(actual_cost)

                    if (
                        stream_completed
                        and not stream_errored
                        and not stream_cancelled
                        and has_delivered_output
                        and not tool_arg_parts
                        and final_finish_reason != "tool_calls"
                        and settings.cache_enabled
                        and active_cache is not None
                        and redis_available
                        and not active_cache.should_skip_cache(payload)
                    ):
                        redacted_cached_resp = ChatCompletionResponse(
                            id=stream_id,
                            created=stream_created,
                            model=stream_model,
                            choices=[
                                ChatCompletionChoice(
                                    index=0,
                                    message=ChatResponseMessage(
                                        role="assistant",
                                        content="".join(redacted_content_parts),
                                    ),
                                    finish_reason=final_finish_reason or "stop",
                                )
                            ],
                            usage=provider_usage
                            or UsageInfo(
                                prompt_tokens=actual_prompt_tokens,
                                completion_tokens=actual_completion_tokens,
                                total_tokens=actual_prompt_tokens + actual_completion_tokens,
                            ),
                        )
                        await active_cache.set(
                            key_id=api_key.id,
                            request=payload,
                            response=redacted_cached_resp,
                            pii_mode=api_key.pii_mode,
                            pii_type_config=api_key.pii_type_config,
                            restore_pii=api_key.restore_pii,
                            pii_context=pii_context,
                        )

                    stream_decision = (
                        "client_disconnected"
                        if stream_cancelled
                        else (
                            "stream_timeout"
                            if stream_timed_out
                            else ("stream_error" if stream_errored else "allowed_streaming")
                        )
                    )
                    stream_status_str = (
                        "499"
                        if stream_cancelled
                        else ("504" if stream_timed_out else ("502" if stream_errored else "200"))
                    )
                    audit_status_code = int(stream_status_str)
                    audit_error_code = (
                        "client_disconnected"
                        if stream_cancelled
                        else (
                            "upstream_timeout"
                            if stream_timed_out
                            else ("stream_error" if stream_errored else None)
                        )
                    )
                    if stream_cancelled or stream_errored:
                        pipeline_decisions.append(stream_decision)

                    REQUESTS_TOTAL.labels(
                        status_code=stream_status_str,
                        key_prefix=api_key.key_prefix,
                        provider=provider_used,
                        decision=stream_decision,
                    ).inc()
                    LATENCY_TOTAL.observe(total_duration_ms / 1000.0)

                    if not audit_recorded:
                        audit_recorded = True
                        try:
                            await record_request_audit(
                                session=db,
                                request_id=request_id,
                                key_id=api_key.id,
                                model=payload.model,
                                provider=provider_used,
                                status_code=audit_status_code,
                                decisions={
                                    "pipeline": pipeline_decisions,
                                    "provider": provider_used,
                                    "key_prefix": api_key.key_prefix,
                                },
                                injection_score=max_injection_score,
                                pii_counts=pii_context.detected_counts,
                                cache_status="miss",
                                prompt_tokens=actual_prompt_tokens,
                                completion_tokens=actual_completion_tokens,
                                cost_usd=actual_cost,
                                latency_ms=total_duration_ms,
                                overhead_ms=overhead_ms,
                                error_code=audit_error_code,
                            )
                        except Exception as audit_err:
                            logger.warning("Failed to record streaming audit log: %s", audit_err)

        return StreamingResponse(
            streaming_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Request-ID": request_id,
                "X-Cache-Lookup": "MISS",
            },
        )

    # 7B. Non-Streaming Response
    try:
        try:
            completion_response, provider_used, retries = await router.complete(payload)
            if retries > 0:
                RETRIES_TOTAL.labels(provider="primary").inc(retries)
            if provider_used == "fallback":
                FALLBACK_TOTAL.labels(
                    primary_provider="primary", fallback_provider="fallback"
                ).inc()
        except TimeoutError as timeout_exc:
            REQUESTS_TOTAL.labels(
                status_code="504",
                key_prefix=api_key.key_prefix,
                provider="router",
                decision="timeout",
            ).inc()
            await _reconcile_reserved_budget(0.0)
            await _record_rejection_audit(
                504,
                "upstream_timeout",
                "upstream_timeout",
                provider="router",
                pii_counts=pii_context.detected_counts,
                injection_score=max_injection_score,
            )
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail={
                    "error": {
                        "message": "Upstream LLM provider timed out.",
                        "type": "api_error",
                        "param": None,
                        "code": "upstream_timeout",
                    }
                },
            ) from timeout_exc
        except Exception as exc:
            REQUESTS_TOTAL.labels(
                status_code="502",
                key_prefix=api_key.key_prefix,
                provider="router",
                decision="error",
            ).inc()
            logger.error("Router execution failure: %s", exc)
            await _reconcile_reserved_budget(0.0)
            await _record_rejection_audit(
                502,
                "upstream_error",
                "upstream_error",
                provider="router",
                pii_counts=pii_context.detected_counts,
                injection_score=max_injection_score,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "error": {
                        "message": "Failed to communicate with LLM provider.",
                        "type": "api_error",
                        "param": None,
                        "code": "upstream_error",
                    }
                },
            ) from exc

        overhead_ms = (time.perf_counter() - overhead_start) * 1000.0
        total_duration_ms = (time.perf_counter() - start_time) * 1000.0

        # Store in Cache if enabled
        if settings.cache_enabled and active_cache and redis_available:
            await active_cache.set(
                key_id=api_key.id,
                request=payload,
                response=completion_response,
                pii_mode=api_key.pii_mode,
                pii_type_config=api_key.pii_type_config,
                restore_pii=api_key.restore_pii,
                pii_context=pii_context,
            )

        # Reconcile budget with actual cost
        actual_cost = calculate_cost(
            payload.model,
            completion_response.usage.prompt_tokens,
            completion_response.usage.completion_tokens,
        )
        await _reconcile_reserved_budget(actual_cost)

        # Restore PII in response if requested by client configuration
        if api_key.restore_pii:
            _restore_response_pii(completion_response, pii_engine, pii_context)
    finally:
        # Guarantee budget is released/reconciled on abnormal exit (e.g. timeout, 502, disconnect)
        await _reconcile_reserved_budget(0.0)

    # Telemetry metrics
    REQUESTS_TOTAL.labels(
        status_code="200",
        key_prefix=api_key.key_prefix,
        provider=provider_used,
        decision="allowed",
    ).inc()
    LATENCY_TOTAL.observe(total_duration_ms / 1000.0)
    LATENCY_OVERHEAD.observe(overhead_ms / 1000.0)

    # Persistent audit metadata
    try:
        await record_request_audit(
            session=db,
            request_id=request_id,
            key_id=api_key.id,
            model=payload.model,
            provider=provider_used,
            status_code=200,
            decisions={
                "pipeline": pipeline_decisions,
                "provider": provider_used,
                "retries": retries,
                "key_prefix": api_key.key_prefix,
            },
            injection_score=max_injection_score,
            pii_counts=pii_context.detected_counts,
            cache_status="miss",
            prompt_tokens=completion_response.usage.prompt_tokens,
            completion_tokens=completion_response.usage.completion_tokens,
            cost_usd=actual_cost,
            latency_ms=total_duration_ms,
            overhead_ms=overhead_ms,
        )
    except Exception as audit_err:
        logger.warning("Failed to record request audit log: %s", audit_err)

    return JSONResponse(
        status_code=200,
        content=completion_response.model_dump(),
        headers={"X-Request-ID": request_id, "X-Cache-Lookup": "MISS"},
    )
