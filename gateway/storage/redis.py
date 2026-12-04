"""Redis async connection and lifecycle management."""

import logging

import redis.asyncio as aioredis

from gateway.config import settings

logger = logging.getLogger(__name__)

redis_client: aioredis.Redis | None = None


async def get_redis_client() -> aioredis.Redis:
    """Return the global Redis client instance, initializing if required."""
    global redis_client
    if redis_client is None:
        redis_client = aioredis.from_url(
            settings.redis_url,
            encoding="utf-8",
            decode_responses=True,
            socket_timeout=2.0,
            socket_connect_timeout=2.0,
        )
    return redis_client


async def close_redis() -> None:
    """Safely close the Redis connection pool."""
    global redis_client
    if redis_client is not None:
        try:
            await redis_client.aclose()
        except Exception as exc:
            logger.warning("Error closing Redis connection: %s", exc)
        finally:
            redis_client = None


async def check_redis_health() -> bool:
    """Check connectivity to Redis via PING probe."""
    try:
        client = await get_redis_client()
        response = await client.ping()
        return bool(response)
    except Exception as exc:
        logger.warning("Redis health check failed: %s", exc)
        return False
