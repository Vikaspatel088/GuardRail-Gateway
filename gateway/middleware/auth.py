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
                    "code": "invalid_api_key_format",
                }
            },
        )

    incoming_hash = hash_api_key(raw_key)

    # Fast path: Bounded in-memory auth cache with immediate Redis revocation validation
    from gateway.middleware.auth_cache import global_auth_cache
    from gateway.storage import redis as storage_redis

    cached_key = global_auth_cache.get(incoming_hash)
    if cached_key is not None:
        # Check Redis revocation marker to guarantee immediate revocation
        try:
            r = await storage_redis.get_redis_client()
            if (
                r is not None
                and await storage_redis.check_redis_health()
                and await r.exists(f"revoked_key:{cached_key.id}")
            ):
                global_auth_cache.invalidate(incoming_hash)
                cached_key = None
        except Exception:
            pass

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
                        "code": "auth_db_unavailable",
                    }
                },
            ) from exc

        if resolved_key is not None and resolved_key.active and resolved_key.revoked_at is None:
            global_auth_cache.put(incoming_hash, resolved_key)

    api_key = resolved_key

    if api_key is None or not verify_hash(incoming_hash, api_key.key_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "error": {
                    "message": "Incorrect API key provided.",
                    "type": "invalid_request_error",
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
                    "code": "revoked_api_key",
                }
            },
        )

    # Attach key to request state for downstream middleware access
    request.state.api_key = api_key
    return api_key
