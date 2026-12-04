"""Admin API for API key lifecycle and gateway configuration management."""

import asyncio
import datetime
import hmac
import logging
from collections.abc import AsyncGenerator
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Security, status
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.config import settings
from gateway.feed import global_feed_broadcaster
from gateway.middleware.auth import generate_api_key
from gateway.storage.db import get_db
from gateway.storage.models import AdminEvent, ApiKey, RequestAudit

logger = logging.getLogger(__name__)
admin_router = APIRouter(prefix="/admin", tags=["admin"])
admin_bearer = HTTPBearer(auto_error=False)


class CreateKeyRequest(BaseModel):
    """Schema for creating a new client API key."""

    name: str = Field(..., min_length=1, max_length=100)
    rate_limit_rpm: int = Field(default=60, ge=1, le=100_000)
    burst: int = Field(default=10, ge=1, le=10_000)
    monthly_budget_usd: float = Field(default=100.0, ge=0.0)
    allowed_models: list[str] = Field(default_factory=lambda: ["*"])
    pii_mode: str = Field(default="mask")
    pii_type_config: dict[str, str] = Field(default_factory=dict)
    injection_mode: str = Field(default="block")
    restore_pii: bool = Field(default=False)


class CreateKeyResponse(BaseModel):
    """One-time disclosure of generated API key plaintext."""

    id: int
    name: str
    key_prefix: str
    plaintext_key: str = Field(..., description="Displayed once only. Will not be stored.")
    rate_limit_rpm: int
    burst: int
    monthly_budget_usd: float
    created_at: datetime.datetime


class KeyDetailResponse(BaseModel):
    """Public details of an existing API key."""

    id: int
    name: str
    key_prefix: str
    rate_limit_rpm: int
    burst: int
    monthly_budget_usd: float
    allowed_models: list[str]
    pii_mode: str
    pii_type_config: dict[str, str] = Field(default_factory=dict)
    injection_mode: str
    restore_pii: bool
    active: bool
    created_at: datetime.datetime
    revoked_at: datetime.datetime | None = None


async def verify_admin_token(
    credentials: HTTPAuthorizationCredentials | None = Security(admin_bearer),
) -> str:
    """Ensure caller has configured ADMIN_TOKEN.

    Admin API is disabled if ADMIN_TOKEN is not configured.
    """
    if not settings.admin_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin surface is disabled. Set ADMIN_TOKEN environment variable to enable.",
        )

    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication required.",
        )

    token = credentials.credentials.strip()
    if not hmac.compare_digest(token, settings.admin_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin credentials.",
        )

    return token


@admin_router.post("/keys", response_model=CreateKeyResponse, status_code=status.HTTP_201_CREATED)
async def create_key(
    payload: CreateKeyRequest,
    _token: str = Depends(verify_admin_token),
    db: AsyncSession = Depends(get_db),
) -> CreateKeyResponse:
    """Generate and store a new hashed API key, returning plaintext once."""
    plaintext_key, key_hash, prefix = generate_api_key()

    new_key = ApiKey(
        name=payload.name,
        key_hash=key_hash,
        key_prefix=prefix,
        rate_limit_rpm=payload.rate_limit_rpm,
        burst=payload.burst,
        monthly_budget_usd=payload.monthly_budget_usd,
        allowed_models=payload.allowed_models,
        pii_mode=payload.pii_mode,
        pii_type_config=payload.pii_type_config,
        injection_mode=payload.injection_mode,
        restore_pii=payload.restore_pii,
        active=True,
    )
    db.add(new_key)
    await db.flush()

    # Log admin event
    event = AdminEvent(
        action="create_key",
        target=f"key_id:{new_key.id}",
        actor="admin",
    )
    db.add(event)
    await db.commit()
    await db.refresh(new_key)

    logger.info("Admin created new API key ID %d (prefix: %s)", new_key.id, prefix)

    return CreateKeyResponse(
        id=new_key.id,
        name=new_key.name,
        key_prefix=new_key.key_prefix,
        plaintext_key=plaintext_key,
        rate_limit_rpm=new_key.rate_limit_rpm,
        burst=new_key.burst,
        monthly_budget_usd=new_key.monthly_budget_usd,
        created_at=new_key.created_at,
    )


@admin_router.get("/keys", response_model=list[KeyDetailResponse])
async def list_keys(
    _token: str = Depends(verify_admin_token),
    db: AsyncSession = Depends(get_db),
) -> list[KeyDetailResponse]:
    """List all API keys with metadata (no secrets or hashes)."""
    stmt = select(ApiKey).order_by(ApiKey.created_at.desc())
    result = await db.execute(stmt)
    keys = result.scalars().all()

    return [
        KeyDetailResponse(
            id=k.id,
            name=k.name,
            key_prefix=k.key_prefix,
            rate_limit_rpm=k.rate_limit_rpm,
            burst=k.burst,
            monthly_budget_usd=k.monthly_budget_usd,
            allowed_models=k.allowed_models,
            pii_mode=k.pii_mode,
            pii_type_config=k.pii_type_config or {},
            injection_mode=k.injection_mode,
            restore_pii=k.restore_pii,
            active=k.active,
            created_at=k.created_at,
            revoked_at=k.revoked_at,
        )
        for k in keys
    ]


@admin_router.post("/keys/{key_id}/revoke", response_model=KeyDetailResponse)
async def revoke_key(
    key_id: int,
    _token: str = Depends(verify_admin_token),
    db: AsyncSession = Depends(get_db),
) -> KeyDetailResponse:
    """Immediately revoke an API key."""
    stmt = select(ApiKey).where(ApiKey.id == key_id)
    result = await db.execute(stmt)
    key = result.scalar_one_or_none()

    if not key:
        raise HTTPException(status_code=404, detail="API key not found")

    key.active = False
    key.revoked_at = datetime.datetime.now(datetime.UTC)

    # Invalidate auth cache & set Redis revocation marker immediately
    from gateway.middleware.auth_cache import global_auth_cache
    from gateway.storage import redis as storage_redis

    global_auth_cache.invalidate(key.key_hash)
    try:
        r = await storage_redis.get_redis_client()
        if r is not None and await storage_redis.check_redis_health():
            await r.setex(f"revoked_key:{key.id}", 86400, "1")
    except Exception:
        pass

    event = AdminEvent(
        action="revoke_key",
        target=f"key_id:{key.id}",
        actor="admin",
    )
    db.add(event)
    await db.commit()
    await db.refresh(key)

    logger.info("Admin revoked API key ID %d", key.id)

    return KeyDetailResponse(
        id=key.id,
        name=key.name,
        key_prefix=key.key_prefix,
        rate_limit_rpm=key.rate_limit_rpm,
        burst=key.burst,
        monthly_budget_usd=key.monthly_budget_usd,
        allowed_models=key.allowed_models,
        pii_mode=key.pii_mode,
        pii_type_config=key.pii_type_config or {},
        injection_mode=key.injection_mode,
        restore_pii=key.restore_pii,
        active=key.active,
        created_at=key.created_at,
        revoked_at=key.revoked_at,
    )


class UpdateKeyRequest(BaseModel):
    """Schema for updating an existing API key."""

    name: str | None = None
    rate_limit_rpm: int | None = Field(default=None, ge=1, le=100_000)
    burst: int | None = Field(default=None, ge=1, le=10_000)
    monthly_budget_usd: float | None = Field(default=None, ge=0.0)
    allowed_models: list[str] | None = None
    pii_mode: str | None = None
    pii_type_config: dict[str, str] | None = None
    injection_mode: str | None = None
    restore_pii: bool | None = None
    active: bool | None = None


@admin_router.patch("/keys/{key_id}", response_model=KeyDetailResponse)
async def update_key(
    key_id: int,
    payload: UpdateKeyRequest,
    _token: str = Depends(verify_admin_token),
    db: AsyncSession = Depends(get_db),
) -> KeyDetailResponse:
    """Update limits, budget or configuration for an existing API key."""
    stmt = select(ApiKey).where(ApiKey.id == key_id)
    result = await db.execute(stmt)
    key = result.scalar_one_or_none()

    if not key:
        raise HTTPException(status_code=404, detail="API key not found")

    if payload.name is not None:
        key.name = payload.name
    if payload.rate_limit_rpm is not None:
        key.rate_limit_rpm = payload.rate_limit_rpm
    if payload.burst is not None:
        key.burst = payload.burst
    if payload.monthly_budget_usd is not None:
        key.monthly_budget_usd = payload.monthly_budget_usd
    if payload.allowed_models is not None:
        key.allowed_models = payload.allowed_models
    if payload.pii_mode is not None:
        key.pii_mode = payload.pii_mode
    if payload.pii_type_config is not None:
        key.pii_type_config = payload.pii_type_config
    if payload.injection_mode is not None:
        key.injection_mode = payload.injection_mode
    if payload.restore_pii is not None:
        key.restore_pii = payload.restore_pii
    if payload.active is not None:
        key.active = payload.active

    event = AdminEvent(
        action="update_key",
        target=f"key_id:{key.id}",
        actor="admin",
    )
    db.add(event)
    await db.commit()
    await db.refresh(key)

    return KeyDetailResponse(
        id=key.id,
        name=key.name,
        key_prefix=key.key_prefix,
        rate_limit_rpm=key.rate_limit_rpm,
        burst=key.burst,
        monthly_budget_usd=key.monthly_budget_usd,
        allowed_models=key.allowed_models,
        pii_mode=key.pii_mode,
        pii_type_config=key.pii_type_config or {},
        injection_mode=key.injection_mode,
        restore_pii=key.restore_pii,
        active=key.active,
        created_at=key.created_at,
        revoked_at=key.revoked_at,
    )


@admin_router.delete("/keys/{key_id}", response_model=KeyDetailResponse)
async def delete_key(
    key_id: int,
    token: str = Depends(verify_admin_token),
    db: AsyncSession = Depends(get_db),
) -> KeyDetailResponse:
    """Revoke key via DELETE method."""
    return await revoke_key(key_id=key_id, _token=token, db=db)


class DryRunRequest(BaseModel):
    """Schema for dry-run evaluation."""

    messages: list[dict[str, Any]]
    pii_mode: str = Field(default="mask")
    injection_mode: str = Field(default="block")


class DryRunResponse(BaseModel):
    """Result of dry-run evaluation without calling LLM or billing budget."""

    redacted_messages: list[dict[str, Any]]
    pii_detected_counts: dict[str, int]
    injection_score: float
    injection_decision: str
    injection_findings: list[dict[str, Any]]


@admin_router.post("/dry-run", response_model=DryRunResponse)
async def dry_run_pipeline(
    payload: DryRunRequest,
    _token: str = Depends(verify_admin_token),
) -> DryRunResponse:
    """Evaluate PII redaction and injection detection in dry-run mode without billing or LLM call."""
    from gateway.middleware.injection import InjectionDefenseEngine
    from gateway.middleware.pii import PIIRedactionContext, PIIRedactionEngine

    pii_engine = PIIRedactionEngine()
    injection_engine = InjectionDefenseEngine()
    context = PIIRedactionContext()

    from typing import cast

    from gateway.detectors.heuristics import HeuristicMatch
    from gateway.middleware.pii import PIIMode

    redacted_msgs: list[dict[str, Any]] = []
    all_l1_matches: list[HeuristicMatch] = []
    highest_score = 0.0

    for msg in payload.messages:
        content = msg.get("content", "")
        if isinstance(content, str):
            redacted_content, _ = pii_engine.redact_text(
                content, context, mode=cast(PIIMode, payload.pii_mode)
            )
            redacted_msgs.append({**msg, "content": redacted_content})
            res = injection_engine.evaluate_text(redacted_content)
            all_l1_matches.extend(res.l1_matches)
            if res.score > highest_score:
                highest_score = res.score
        else:
            redacted_msgs.append(msg)

    # Use calibrated thresholds (flag 0.50, block 0.85) matching core gateway
    block_threshold = (
        settings.classifier_threshold_block
        if hasattr(settings, "classifier_threshold_block")
        else 0.85
    )
    flag_threshold = (
        settings.classifier_threshold if hasattr(settings, "classifier_threshold") else 0.50
    )

    decision = "allow"
    if payload.injection_mode == "block" and highest_score >= block_threshold:
        decision = "blocked_injection"
    elif payload.injection_mode in ("block", "flag") and highest_score >= flag_threshold:
        decision = "flagged_injection"

    findings = [
        {"rule_id": m.rule_id, "severity": m.severity, "reason": m.reason} for m in all_l1_matches
    ]

    return DryRunResponse(
        redacted_messages=redacted_msgs,
        pii_detected_counts=context.detected_counts,
        injection_score=highest_score,
        injection_decision=decision,
        injection_findings=findings,
    )


class AdminEventResponse(BaseModel):
    """Admin event audit schema."""

    id: int
    action: str
    target: str | None
    actor: str | None
    ts: datetime.datetime


@admin_router.get("/events", response_model=list[AdminEventResponse])
async def list_admin_events(
    _token: str = Depends(verify_admin_token),
    db: AsyncSession = Depends(get_db),
) -> list[AdminEventResponse]:
    """List administrative events audit trail."""
    stmt = select(AdminEvent).order_by(AdminEvent.ts.desc())
    result = await db.execute(stmt)
    events = result.scalars().all()
    return [
        AdminEventResponse(
            id=e.id,
            action=e.action,
            target=e.target,
            actor=e.actor,
            ts=e.ts,
        )
        for e in events
    ]


# ---------------------------------------------------------------------------
# Live Telemetry Feed (SSE) & Analytics
# ---------------------------------------------------------------------------


class GatewayStatsResponse(BaseModel):
    """Aggregated gateway runtime statistics."""

    total_requests: int
    blocked_requests: int
    blocked_rate: float
    total_cost_usd: float
    estimated_cost_saved_usd: float
    p95_overhead_ms: float
    active_keys_count: int
    key_stats: list[dict[str, Any]]


class RequestLogResponse(BaseModel):
    """Audit log entry for recent gateway requests (metadata only, no raw PII)."""

    id: int
    request_id: str
    key_id: int | None
    model: str
    provider: str
    status_code: int
    decisions: dict[str, Any]
    injection_score: float | None
    pii_counts: dict[str, int]
    cache_status: str
    cost_usd: float
    latency_ms: float
    overhead_ms: float
    created_at: datetime.datetime


@admin_router.get("/feed")
async def stream_live_feed(
    request: Request,
    _token: str = Depends(verify_admin_token),
) -> StreamingResponse:
    """Stream live gateway request telemetry as Server-Sent Events (SSE).

    Client must use fetch-based streaming with Authorization: Bearer <ADMIN_TOKEN>.
    Tokens in URL query parameters are strictly rejected (HTTP 401).
    Events carry metadata only (zero raw PII).
    """
    for forbidden_param in ("token", "admin_token", "access_token", "api_key", "authorization"):
        if forbidden_param in request.query_params:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Admin token must not be passed in URL query parameters. Use Authorization header.",
            )

    try:
        queue = await global_feed_broadcaster.register_subscriber()
    except RuntimeError as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"error": {"message": str(e), "type": "server_error"}},
        ) from e

    async def event_generator() -> AsyncGenerator[str, None]:
        try:
            yield ": connected\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15.0)
                    yield msg
                except TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            await global_feed_broadcaster.remove_subscriber(queue)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@admin_router.get("/stats", response_model=GatewayStatsResponse)
async def get_gateway_stats(
    _token: str = Depends(verify_admin_token),
    db: AsyncSession = Depends(get_db),
) -> GatewayStatsResponse:
    """Retrieve operational metrics, cost savings, and budget health."""
    total_req_stmt = select(func.count(RequestAudit.id))
    total_requests = (await db.execute(total_req_stmt)).scalar() or 0

    blocked_stmt = select(func.count(RequestAudit.id)).where(
        RequestAudit.status_code.in_([400, 429])
    )
    blocked_requests = (await db.execute(blocked_stmt)).scalar() or 0

    blocked_rate = (blocked_requests / total_requests * 100.0) if total_requests > 0 else 0.0

    cost_stmt = select(func.sum(RequestAudit.cost_usd))
    total_cost_usd = (await db.execute(cost_stmt)).scalar() or 0.0

    cache_hit_stmt = select(func.count(RequestAudit.id)).where(RequestAudit.cache_status == "hit")
    cache_hits = (await db.execute(cache_hit_stmt)).scalar() or 0
    # Estimated cost saved: ~0.003 USD per cached LLM completion
    estimated_cost_saved_usd = cache_hits * 0.003

    # Overhead p95
    overheads_stmt = select(RequestAudit.overhead_ms).order_by(RequestAudit.id.desc()).limit(200)
    overheads = (await db.execute(overheads_stmt)).scalars().all()
    if overheads:
        sorted_o = sorted(overheads)
        idx = int(len(sorted_o) * 0.95)
        p95_overhead = sorted_o[min(idx, len(sorted_o) - 1)]
    else:
        p95_overhead = 0.0

    # Active keys count
    keys_stmt = select(ApiKey).where(ApiKey.active.is_(True))
    keys = (await db.execute(keys_stmt)).scalars().all()
    active_keys_count = len(keys)

    key_stats = [
        {
            "id": k.id,
            "name": k.name,
            "prefix": k.key_prefix,
            "monthly_budget_usd": k.monthly_budget_usd,
            "rate_limit_rpm": k.rate_limit_rpm,
            "burst": k.burst,
        }
        for k in keys
    ]

    return GatewayStatsResponse(
        total_requests=total_requests,
        blocked_requests=blocked_requests,
        blocked_rate=round(blocked_rate, 2),
        total_cost_usd=round(total_cost_usd, 4),
        estimated_cost_saved_usd=round(estimated_cost_saved_usd, 4),
        p95_overhead_ms=round(p95_overhead, 2),
        active_keys_count=active_keys_count,
        key_stats=key_stats,
    )


@admin_router.get("/requests", response_model=list[RequestLogResponse])
async def list_recent_requests(
    limit: int = 50,
    offset: int = 0,
    decision: str | None = None,
    _token: str = Depends(verify_admin_token),
    db: AsyncSession = Depends(get_db),
) -> list[RequestLogResponse]:
    """Retrieve paginated recent request audit logs (metadata only)."""
    stmt = (
        select(RequestAudit).order_by(RequestAudit.id.desc()).offset(offset).limit(min(limit, 100))
    )
    audits = (await db.execute(stmt)).scalars().all()

    return [
        RequestLogResponse(
            id=a.id,
            request_id=a.request_id,
            key_id=a.key_id,
            model=a.model,
            provider=a.provider,
            status_code=a.status_code,
            decisions=a.decisions,
            injection_score=a.injection_score,
            pii_counts=a.pii_counts,
            cache_status=a.cache_status,
            cost_usd=a.cost_usd,
            latency_ms=a.latency_ms,
            overhead_ms=a.overhead_ms,
            created_at=a.ts if a.ts else datetime.datetime.now(datetime.UTC),
        )
        for a in audits
    ]
