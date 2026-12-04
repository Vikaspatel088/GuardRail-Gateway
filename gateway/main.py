"""GuardRail Gateway main FastAPI application."""

import json
import logging
import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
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
from gateway.middleware.cache import ExactMatchCache
from gateway.middleware.limits import RequestSecurityMiddleware
from gateway.middleware.ratelimit import BudgetManager, TokenBucketRateLimiter, calculate_cost
from gateway.providers.breaker import RedisCircuitBreaker
from gateway.providers.mock import MockLLMProvider
from gateway.providers.openai_like import OpenAILikeProvider
from gateway.providers.router import ResilientRouter
from gateway.schemas import (
    ChatCompletionChunk,
    ChatCompletionChunkChoice,
    ChatCompletionRequest,
    ChatDelta,
    ModelListResponse,
    ModelObject,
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


async def get_active_rate_limiter() -> TokenBucketRateLimiter | None:
    try:
        r = await storage_redis.get_redis_client()
        if r is not None and await storage_redis.check_redis_health():
            return TokenBucketRateLimiter(r)
    except Exception:
        pass
    return None


async def get_active_budget_manager() -> BudgetManager | None:
    try:
        r = await storage_redis.get_redis_client()
        if r is not None and await storage_redis.check_redis_health():
            return BudgetManager(r)
    except Exception:
        pass
    return None


async def get_active_exact_cache() -> ExactMatchCache | None:
    try:
        r = await storage_redis.get_redis_client()
        if r is not None and await storage_redis.check_redis_health():
            return ExactMatchCache(r, default_ttl_sec=settings.cache_ttl_seconds)
    except Exception:
        pass
    return None


async def get_active_circuit_breaker() -> RedisCircuitBreaker | None:
    try:
        r = await storage_redis.get_redis_client()
        if r is not None and await storage_redis.check_redis_health():
            return RedisCircuitBreaker(
                redis=r,
                provider_name="primary_mock",
                failure_threshold=settings.circuit_breaker_failure_threshold,
                cooldown_seconds=settings.circuit_breaker_cooldown_seconds,
            )
    except Exception:
        pass
    return None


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

    # 2. Database initialization
    try:
        await init_db()
        logger.info("Database initialized.")
    except Exception as exc:
        logger.warning("Could not auto-initialize DB on startup: %s", exc)

    # 3. Redis connection initialization
    redis_instance = None
    try:
        redis_instance = await get_redis_client()
        logger.info("Redis client connected.")
    except Exception as exc:
        logger.warning("Redis initialization error: %s", exc)

    # 4. State & Middleware Managers
    if redis_instance is not None:
        rate_limiter = TokenBucketRateLimiter(redis_instance)
        budget_manager = BudgetManager(redis_instance)
        exact_cache = ExactMatchCache(redis_instance, default_ttl_sec=settings.cache_ttl_seconds)
        primary_circuit_breaker = RedisCircuitBreaker(
            redis=redis_instance,
            provider_name="primary_mock",
            failure_threshold=settings.circuit_breaker_failure_threshold,
            cooldown_seconds=settings.circuit_breaker_cooldown_seconds,
        )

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
    logger.info("GuardRail Gateway shutdown complete.")


app = FastAPI(
    title="GuardRail Gateway",
    description="Self-hosted, OpenAI-compatible proxy with PII defense, prompt injection detection, rate limits, budgets and caching.",
    version="0.1.0",
    lifespan=lifespan,
    docs_url="/docs" if settings.debug else None,
    redoc_url=None,
)

# Attach Security & Request Middleware
app.add_middleware(RequestSecurityMiddleware)

# Attach CORS Middleware with strict origins and no wildcard credentials
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Request-ID", "Accept"],
    expose_headers=["X-Request-ID", "Retry-After"],
)

# Register Admin Sub-router
app.include_router(admin_router)


# ---------------------------------------------------------------------------
# Global Exception Handlers (OpenAI Format)
# ---------------------------------------------------------------------------


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    request_id = getattr(request.state, "request_id", "req_unknown")
    headers = {"X-Request-ID": request_id}
    if exc.headers:
        headers.update(exc.headers)

    if isinstance(exc.detail, dict) and "error" in exc.detail:
        error_content = exc.detail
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
        if not settings.admin_token or token != settings.admin_token:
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
        except Exception:
            pass

    content, content_type = export_metrics()
    return PlainResponse(content=content, media_type=content_type)


# ---------------------------------------------------------------------------
# OpenAI-Compatible Endpoints
# ---------------------------------------------------------------------------


@app.get("/v1/models", response_model=ModelListResponse, tags=["openai"])
async def list_models(
    api_key: ApiKey = Depends(authenticate_api_key),
) -> ModelListResponse:
    """Return available LLM models supported by the gateway."""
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

    # 1. Model allow-list verification
    if (
        api_key.allowed_models
        and "*" not in api_key.allowed_models
        and payload.model not in api_key.allowed_models
    ):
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
    # Fail closed check: if Redis is unavailable and redis_fail_closed is True -> HTTP 503
    redis_available = await storage_redis.check_redis_health()
    if not redis_available and settings.redis_fail_closed:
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

    active_rl = await get_active_rate_limiter()
    active_bm = await get_active_budget_manager()
    active_cache = await get_active_exact_cache()
    active_cb = await get_active_circuit_breaker()
    router = get_active_router()
    if active_cb and router.circuit_breaker is None:
        router.circuit_breaker = active_cb

    reserved_cost = 0.0
    estimated_tokens = sum(len(str(m.content).split()) for m in payload.messages) + (
        payload.max_tokens or 50
    )

    if active_rl and redis_available:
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
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={
                        "error": {
                            "message": "Rate limit check failed (fail-closed).",
                            "type": "service_unavailable",
                        }
                    },
                ) from exc

    if active_bm and redis_available:
        try:
            approved, current_spend, reserved_cost = await active_bm.pre_reserve_budget(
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
            pipeline_decisions.append("budget_reserved")
        except HTTPException:
            raise
        except Exception as exc:
            if settings.redis_fail_closed:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={
                        "error": {
                            "message": "Budget check failed (fail-closed).",
                            "type": "service_unavailable",
                        }
                    },
                ) from exc

    # -----------------------------------------------------------------------
    # [PIPELINE STAGE 4: PII REDACTION & SCAN LENGTH CAP]
    # Redaction runs BEFORE cache lookup so raw PII is never stored in cache.
    # -----------------------------------------------------------------------
    from gateway.middleware.injection import InjectionDefenseEngine
    from gateway.middleware.pii import PIIRedactionContext, PIIRedactionEngine

    pii_engine = PIIRedactionEngine()
    injection_engine = InjectionDefenseEngine()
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
                    r_args, tc_matches = pii_engine.redact_text(
                        tc_args,
                        pii_context,
                        mode=api_key.pii_mode,  # type: ignore[arg-type]
                    )
                    all_pii_matches.extend(tc_matches)
                    new_func = tc.function.model_copy(update={"arguments": r_args})
                    redacted_tool_calls.append(tc.model_copy(update={"function": new_func}))
                else:
                    redacted_tool_calls.append(tc)
            updated_msg = updated_msg.model_copy(update={"tool_calls": redacted_tool_calls})

        redacted_messages.append(updated_msg)

    if api_key.pii_mode == "block" and all_pii_matches:
        REQUESTS_TOTAL.labels(
            status_code="400",
            key_prefix=api_key.key_prefix,
            provider="none",
            decision="blocked_pii",
        ).inc()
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
    # Disabled by default until Day 3 PII engine is active.
    if settings.cache_enabled and active_cache and redis_available:
        cached_resp = await active_cache.get(key_id=api_key.id, request=payload)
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
            if active_bm:
                await active_bm.reconcile_budget(api_key, db, reserved_cost, 0.0)

            # Audit
            try:
                await record_request_audit(
                    session=db,
                    request_id=request_id,
                    key_id=api_key.id,
                    model=payload.model,
                    provider="cache",
                    status_code=200,
                    decisions={"pipeline": pipeline_decisions, "cache": "hit"},
                    injection_score=max_injection_score,
                    pii_counts={},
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

                async def stream_cache_replay() -> AsyncGenerator[str, None]:
                    if active_cache:
                        async for chunk in active_cache.replay_streaming_cache(cached_resp):
                            yield f"data: {chunk.model_dump_json()}\n\n"
                        yield "data: [DONE]\n\n"

                return StreamingResponse(
                    stream_cache_replay(),
                    media_type="text/event-stream",
                    headers={"X-Request-ID": request_id, "X-Cache-Lookup": "HIT"},
                )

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

        async def streaming_generator() -> AsyncGenerator[str, None]:
            stream_start = time.perf_counter()
            prompt_tokens_est = sum(len(str(m.content).split()) for m in payload.messages)
            completion_tokens_count = 0
            provider_used = "primary"
            try:
                if api_key.restore_pii:

                    async def raw_stream() -> AsyncGenerator[str, None]:
                        nonlocal provider_used, completion_tokens_count
                        async for chunk, prov in router.stream_complete(payload):
                            provider_used = prov
                            completion_tokens_count += 1
                            if (
                                chunk.choices
                                and chunk.choices[0].delta
                                and chunk.choices[0].delta.content
                            ):
                                yield chunk.choices[0].delta.content

                    async for restored_piece in pii_engine.restore_streaming(
                        raw_stream(), pii_context
                    ):
                        mock_chunk = ChatCompletionChunk(
                            id=f"chatcmpl-{request_id}",
                            created=int(time.time()),
                            model=payload.model,
                            choices=[
                                ChatCompletionChunkChoice(
                                    index=0,
                                    delta=ChatDelta(content=restored_piece),
                                    finish_reason=None,
                                )
                            ],
                        )
                        yield f"data: {mock_chunk.model_dump_json()}\n\n"
                else:
                    async for chunk, prov in router.stream_complete(payload):
                        provider_used = prov
                        completion_tokens_count += 1
                        yield f"data: {chunk.model_dump_json()}\n\n"
                yield "data: [DONE]\n\n"
            except Exception as stream_err:
                logger.error("Error during streaming generation: %s", stream_err)
                err_chunk = {
                    "error": {
                        "message": "Stream interrupted by upstream failure",
                        "type": "api_error",
                        "code": "stream_error",
                    }
                }
                yield f"data: {json.dumps(err_chunk)}\n\n"
            finally:
                total_duration_ms = (time.perf_counter() - stream_start) * 1000.0
                actual_cost = calculate_cost(
                    payload.model, prompt_tokens_est, completion_tokens_count
                )
                if active_bm:
                    try:
                        await active_bm.reconcile_budget(api_key, db, reserved_cost, actual_cost)
                    except Exception as b_err:
                        logger.warning("Budget reconcile error on stream: %s", b_err)

                REQUESTS_TOTAL.labels(
                    status_code="200",
                    key_prefix=api_key.key_prefix,
                    provider=provider_used,
                    decision="allowed_streaming",
                ).inc()
                LATENCY_TOTAL.observe(total_duration_ms / 1000.0)

                try:
                    await record_request_audit(
                        session=db,
                        request_id=request_id,
                        key_id=api_key.id,
                        model=payload.model,
                        provider=provider_used,
                        status_code=200,
                        decisions={"pipeline": pipeline_decisions, "provider": provider_used},
                        injection_score=max_injection_score,
                        pii_counts={},
                        cache_status="miss",
                        prompt_tokens=prompt_tokens_est,
                        completion_tokens=completion_tokens_count,
                        cost_usd=actual_cost,
                        latency_ms=total_duration_ms,
                        overhead_ms=overhead_ms,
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
    reconciled = False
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
            raise HTTPException(
                status_code=status.HTTP_504_GATEWAY_TIMEOUT,
                detail={
                    "error": {
                        "message": "Upstream LLM provider timed out.",
                        "type": "api_error",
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
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail={
                    "error": {
                        "message": "Failed to communicate with LLM provider.",
                        "type": "api_error",
                        "code": "upstream_error",
                    }
                },
            ) from exc

        overhead_ms = (time.perf_counter() - overhead_start) * 1000.0
        total_duration_ms = (time.perf_counter() - start_time) * 1000.0

        # Store in Cache if enabled
        if settings.cache_enabled and active_cache and redis_available:
            await active_cache.set(key_id=api_key.id, request=payload, response=completion_response)

        # Reconcile budget with actual cost
        actual_cost = calculate_cost(
            payload.model,
            completion_response.usage.prompt_tokens,
            completion_response.usage.completion_tokens,
        )
        if active_bm:
            try:
                await active_bm.reconcile_budget(api_key, db, reserved_cost, actual_cost)
                reconciled = True
            except Exception as b_err:
                logger.warning("Budget reconcile error: %s", b_err)

        # Restore PII in response if requested by client configuration
        if api_key.restore_pii:
            for choice in completion_response.choices:
                if choice.message.content:
                    choice.message.content = pii_engine.restore_text(
                        choice.message.content, pii_context
                    )
    finally:
        # Guarantee budget is released/reconciled on abnormal exit (e.g. timeout, 502, disconnect)
        if not reconciled and active_bm and reserved_cost > 0.0:
            try:
                await active_bm.reconcile_budget(api_key, db, reserved_cost, 0.0)
            except Exception as cleanup_err:
                logger.warning("Abnormal path budget cleanup error: %s", cleanup_err)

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
