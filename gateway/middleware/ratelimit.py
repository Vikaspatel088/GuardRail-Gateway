"""Atomic Redis Lua token bucket rate limiter and monthly spend budget enforcer."""

import datetime
import logging
import time

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.storage.models import ApiKey, SpendMonthly

logger = logging.getLogger(__name__)

# Atomic Lua Token Bucket script
# KEYS[1]: rl:{key_id}
# ARGV[1]: capacity (burst)
# ARGV[2]: refill_rate_per_sec (rate_limit_rpm / 60.0)
# ARGV[3]: now (epoch timestamp in seconds)
# ARGV[4]: requested_tokens (default 1)
# Redis Lua script constant name (not a secret)
TOKEN_BUCKET_LUA = (  # nosec B105
    """
local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local requested = tonumber(ARGV[4])

local state = redis.call('HMGET', key, 'tokens', 'last_refreshed')
local tokens = tonumber(state[1])
local last_refreshed = tonumber(state[2])

if not tokens or not last_refreshed then
    tokens = capacity
    last_refreshed = now
else
    local elapsed = math.max(0, now - last_refreshed)
    tokens = math.min(capacity, tokens + (elapsed * refill_rate))
    last_refreshed = now
end

if tokens >= requested then
    tokens = tokens - requested
    redis.call('HMSET', key, 'tokens', tokens, 'last_refreshed', last_refreshed)
    redis.call('EXPIRE', key, 3600)
    return {1, tokens, 0}
else
    local needed = requested - tokens
    local retry_after = math.ceil(needed / refill_rate)
    redis.call('HMSET', key, 'tokens', tokens, 'last_refreshed', last_refreshed)
    redis.call('EXPIRE', key, 3600)
    return {0, tokens, retry_after}
end
"""
)

# Pricing estimate per 1k tokens in USD for budget checks (default: $0.005 / 1k)
MODEL_PRICING_PER_1K: dict[str, float] = {
    "gpt-4o": 0.005,
    "gpt-4o-mini": 0.0006,
    "gpt-4-turbo": 0.01,
    "gpt-3.5-turbo": 0.0015,
    "mock-llm": 0.001,
}

# Atomic Lua Budget Pre-Reserve Script
# KEYS[1]: budget:{key_id}:{YYYY-MM}
# ARGV[1]: estimated_cost (string float)
# ARGV[2]: max_budget_usd (string float)
# ARGV[3]: durable_spend_usd (string float from Postgres if key doesn't exist)
# Returns: {approved (1 or 0), new_spend, reserved_cost}
BUDGET_RESERVE_LUA = """
local key = KEYS[1]
local estimated_cost = tonumber(ARGV[1])
local max_budget = tonumber(ARGV[2])
local durable_spend = tonumber(ARGV[3])

local exists = redis.call('EXISTS', key)
local current_spend = 0.0

if exists == 0 then
    current_spend = durable_spend
    redis.call('SET', key, string.format("%.6f", current_spend))
    redis.call('EXPIRE', key, 86400 * 35) -- 35 days TTL
else
    current_spend = tonumber(redis.call('GET', key)) or 0.0
end

local projected_spend = current_spend + estimated_cost

if projected_spend > max_budget then
    return {0, string.format("%.6f", current_spend), string.format("%.6f", estimated_cost)}
else
    redis.call('SET', key, string.format("%.6f", projected_spend))
    return {1, string.format("%.6f", projected_spend), string.format("%.6f", estimated_cost)}
end
"""


def calculate_cost(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """Calculate USD cost given model and token counts."""
    rate = MODEL_PRICING_PER_1K.get(model, 0.002)
    total_tokens = prompt_tokens + completion_tokens
    return round((total_tokens / 1000.0) * rate, 6)


class TokenBucketRateLimiter:
    """Distributed token-bucket rate limiter executed atomically in Redis."""

    def __init__(self, redis: Redis) -> None:
        self.redis = redis
        self._script_sha: str | None = None

    async def _get_script_sha(self) -> str:
        if self._script_sha is None:
            self._script_sha = await self.redis.script_load(TOKEN_BUCKET_LUA)
        return self._script_sha

    async def check_rate_limit(
        self, key_id: int, rate_limit_rpm: int, burst: int, requested_tokens: int = 1
    ) -> tuple[bool, float, int]:
        """Atomically evaluate rate limit for key.

        Returns:
            (allowed: bool, remaining_tokens: float, retry_after_sec: int)
        """
        key = f"rl:{key_id}"
        refill_rate = rate_limit_rpm / 60.0
        now = time.time()

        sha = await self._get_script_sha()
        try:
            result = await self.redis.evalsha(
                sha,
                1,
                key,
                str(burst),
                str(refill_rate),
                str(now),
                str(requested_tokens),
            )
        except Exception:
            # Fallback to direct EVAL if script cache cleared
            result = await self.redis.eval(
                TOKEN_BUCKET_LUA,
                1,
                key,
                str(burst),
                str(refill_rate),
                str(now),
                str(requested_tokens),
            )

        allowed = bool(result[0] == 1)
        remaining = float(result[1])
        retry_after = int(result[2])
        return allowed, remaining, retry_after


class BudgetManager:
    """Manages monthly token/cost budget pre-reservation and reconciliation."""

    def __init__(self, redis: Redis) -> None:
        self.redis = redis
        self._reserve_sha: str | None = None

    def get_current_month_key(self, key_id: int) -> str:
        month_str = datetime.datetime.now(datetime.UTC).strftime("%Y-%m")
        return f"budget:{key_id}:{month_str}"

    async def _get_reserve_sha(self) -> str:
        if self._reserve_sha is None:
            self._reserve_sha = await self.redis.script_load(BUDGET_RESERVE_LUA)
        return self._reserve_sha

    async def get_durable_spend(self, key_id: int, db: AsyncSession | None) -> float:
        """Fetch durable spend from Postgres if available."""
        if db is None:
            return 0.0
        month_str = datetime.datetime.now(datetime.UTC).strftime("%Y-%m")
        try:
            stmt = select(SpendMonthly.spend_usd).where(
                SpendMonthly.key_id == key_id, SpendMonthly.month == month_str
            )
            result = await db.execute(stmt)
            val = result.scalar_one_or_none()
            return float(val) if val is not None else 0.0
        except Exception as exc:
            logger.warning("Could not fetch durable spend from DB: %s", exc)
            return 0.0

    async def pre_reserve_budget(
        self, key: ApiKey, estimated_tokens: int, db: AsyncSession | None = None
    ) -> tuple[bool, float, float]:
        """Pre-reserve estimated cost before dispatching request.

        If Redis was flushed or key missed, restores atomically from Postgres spend_monthly.
        Returns:
            (approved: bool, current_spend: float, reserved_cost: float)
        """
        redis_key = self.get_current_month_key(key.id)
        estimated_cost = calculate_cost(
            key.allowed_models[0] if key.allowed_models != ["*"] else "gpt-4o", estimated_tokens, 50
        )

        durable_spend = 0.0
        # Check if key exists in Redis. If not, fetch durable spend from DB to seed atomically
        key_exists = await self.redis.exists(redis_key)
        if not key_exists:
            durable_spend = await self.get_durable_spend(key.id, db)

        sha = await self._get_reserve_sha()
        try:
            result = await self.redis.evalsha(
                sha,
                1,
                redis_key,
                str(estimated_cost),
                str(key.monthly_budget_usd),
                str(durable_spend),
            )
        except Exception:
            result = await self.redis.eval(
                BUDGET_RESERVE_LUA,
                1,
                redis_key,
                str(estimated_cost),
                str(key.monthly_budget_usd),
                str(durable_spend),
            )

        approved = bool(int(result[0]) == 1)
        current_spend = float(result[1])
        res_cost = float(result[2])
        return approved, current_spend, res_cost

    async def reconcile_budget(
        self,
        key: ApiKey,
        db: AsyncSession | None,
        reserved_cost: float,
        actual_cost: float,
    ) -> float:
        """Reconcile pre-reserved cost with actual usage and sync to spend_monthly."""
        redis_key = self.get_current_month_key(key.id)
        adjustment = actual_cost - reserved_cost
        updated_spend = await self.redis.incrbyfloat(redis_key, adjustment)

        # Sync durable monthly spend in Postgres if db session is provided
        if db is not None:
            month_str = datetime.datetime.now(datetime.UTC).strftime("%Y-%m")
            try:
                stmt = select(SpendMonthly).where(
                    SpendMonthly.key_id == key.id, SpendMonthly.month == month_str
                )
                result = await db.execute(stmt)
                record = result.scalar_one_or_none()
                if record:
                    record.spend_usd = updated_spend
                else:
                    record = SpendMonthly(
                        key_id=key.id,
                        month=month_str,
                        spend_usd=updated_spend,
                    )
                    db.add(record)
                await db.commit()
            except Exception:
                await db.rollback()

        return updated_spend
