"""API Key generation, hashing, verification, and authentication middleware."""

import hashlib
import hmac
import logging
import secrets

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.storage.db import get_db
from gateway.storage.models import ApiKey

logger = logging.getLogger(__name__)

KEY_PREFIX = "gr_live_"
security_bearer = HTTPBearer(auto_error=False)


def generate_api_key() -> tuple[str, str, str]:
    """Generate a high-entropy random API key.

    Returns:
        (plaintext_key, key_hash, key_prefix)
    Format:
        gr_live_ + 32 random bytes in hex (64 chars). Total length: 72 chars.
    """
    random_hex = secrets.token_hex(32)
    plaintext_key = f"{KEY_PREFIX}{random_hex}"
    key_hash = hash_api_key(plaintext_key)
    # Visible prefix is gr_live_ + first 8 hex characters
    visible_prefix = plaintext_key[:16]
    return plaintext_key, key_hash, visible_prefix


def hash_api_key(plaintext_key: str) -> str:
    """Compute SHA-256 hexadecimal digest of API key."""
    return hashlib.sha256(plaintext_key.encode("utf-8")).hexdigest()


def verify_hash(candidate_hash: str, stored_hash: str) -> bool:
    """Perform constant-time comparison of two SHA-256 hashes to prevent timing attacks."""
    return hmac.compare_digest(candidate_hash, stored_hash)


async def authenticate_api_key(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(security_bearer),
    db: AsyncSession = Depends(get_db),
) -> ApiKey:
    """Authenticate incoming API requests using Bearer API key.

    Validates:
    - Presence of Bearer token.
    - Format starts with gr_live_.
    - Key exists in database and SHA-256 hash matches in constant time.
    - Key is active and not revoked.
    """
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "message": "Missing API key. Please provide Bearer token in Authorization header.",
                    "type": "invalid_request_error",
                    "param": None,
                    "code": "missing_api_key",
                }
            },
        )

    raw_key = credentials.credentials.strip()
    if not raw_key.startswith(KEY_PREFIX):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "message": "Invalid API key format. Expected 'gr_live_...'",
                    "type": "invalid_request_error",
                    "param": None,
                    "code": "invalid_api_key_format",
                }
            },
        )

    incoming_hash = hash_api_key(raw_key)

    # Fast path: Bounded in-memory auth cache with immediate Redis revocation & version validation
    from gateway.config import settings
    from gateway.middleware.auth_cache import global_auth_cache
    from gateway.storage import redis as storage_redis

    cached_entry = global_auth_cache.get_with_version(incoming_hash)
    cached_key: ApiKey | None = None
    if cached_entry is not None:
        cached_key, cached_version = cached_entry
        # Verify revocation & key version in a single Redis round-trip (no redundant PING)
        try:
            r = await storage_redis.get_redis_client()
            if r is None:
                raise RuntimeError("Redis client unavailable")
            revoked_val, remote_version = await r.mget(
                f"revoked_key:{cached_key.id}",
                f"key_version:{cached_key.id}",
            )
            if revoked_val is not None or (
                remote_version is not None and remote_version != cached_version
            ):
                global_auth_cache.invalidate(incoming_hash)
                cached_key = None
        except Exception as exc:
            logger.warning("Redis check failed during cached auth lookup: %s", exc)
            global_auth_cache.invalidate(incoming_hash)
            cached_key = None
            if settings.redis_fail_closed:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail={
                        "error": {
                            "message": "Authentication revocation state unavailable. Request rejected (fail-closed).",
                            "type": "service_unavailable",
                            "param": None,
                            "code": "redis_unavailable",
                        }
                    },
                ) from exc

    resolved_key: ApiKey | None = None
    if cached_key is not None:
        resolved_key = cached_key
    else:
        try:
            stmt = select(ApiKey).where(ApiKey.key_hash == incoming_hash)
            result = await db.execute(stmt)
            resolved_key = result.scalar_one_or_none()
        except Exception as exc:
            logger.error("Database error during key authentication: %s", exc)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={
                    "error": {
                        "message": "Authentication service temporarily unavailable.",
                        "type": "service_unavailable",
                        "param": None,
                        "code": "auth_db_unavailable",
                    }
                },
            ) from exc

        if resolved_key is not None and resolved_key.active and resolved_key.revoked_at is None:
            key_version: str | None = None
            cache_allowed = True
            try:
                r = await storage_redis.get_redis_client()
                if r is not None:
                    raw_ver = await r.get(f"key_version:{resolved_key.id}")
                    key_version = str(raw_ver) if raw_ver is not None else None
                else:
                    cache_allowed = False
            except Exception:
                cache_allowed = False
            if cache_allowed:
                cached_snapshot = ApiKey(
                    id=resolved_key.id,
                    name=resolved_key.name,
                    key_hash=resolved_key.key_hash,
                    key_prefix=resolved_key.key_prefix,
                    rate_limit_rpm=resolved_key.rate_limit_rpm,
                    burst=resolved_key.burst,
                    monthly_budget_usd=resolved_key.monthly_budget_usd,
                    allowed_models=list(resolved_key.allowed_models or []),
                    pii_mode=resolved_key.pii_mode,
                    pii_type_config=dict(resolved_key.pii_type_config or {}),
                    injection_mode=resolved_key.injection_mode,
                    restore_pii=resolved_key.restore_pii,
                    active=resolved_key.active,
                    created_at=resolved_key.created_at,
                    revoked_at=resolved_key.revoked_at,
                )
                global_auth_cache.put(incoming_hash, cached_snapshot, version=key_version)

    api_key = resolved_key

    if api_key is None or not verify_hash(incoming_hash, api_key.key_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "message": "Incorrect API key provided.",
                    "type": "invalid_request_error",
                    "param": None,
                    "code": "invalid_api_key",
                }
            },
        )

    if not api_key.active or api_key.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "message": "API key has been revoked or deactivated.",
                    "type": "invalid_request_error",
                    "param": None,
                    "code": "revoked_api_key",
                }
            },
        )

    # Attach key to request state for downstream middleware access
    request.state.api_key = api_key
    return api_key
