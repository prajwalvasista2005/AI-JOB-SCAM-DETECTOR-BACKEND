"""
Redis-backed Distributed Sliding-Window Log Rate Limiter.
Enforces shared request quotas across multiple FastAPI workers using Redis Sorted Sets (ZSETs),
authoritative Redis server time, unique request identifiers, and keyed HMAC-SHA256 identity protection.
"""

import asyncio
import dataclasses
import enum
import hashlib
import hmac
import logging
import math
from typing import Any, Callable, Optional
import uuid

from fastapi import HTTPException, Request, Response, status
import redis.asyncio as aioredis
from redis.exceptions import (
    ConnectionError as RedisConnectionError,
    TimeoutError as RedisTimeoutError,
)

from app.core.redis import get_redis_client

logger = logging.getLogger(__name__)

# Atomic Redis Lua script for distributed sliding-window log using Sorted Sets (ZSET)
# - Obtains authoritative current time via Redis server TIME to eliminate worker clock drift.
# - Cleans up entries outside the active sliding window using ZREMRANGEBYSCORE.
# - Counts entries using ZCARD.
# - If below limit: adds unique member via ZADD, sets TTL via EXPIRE, returns allowed.
# - If at limit: rejects without mutating ZSET or TTL, calculates Retry-After from oldest entry.
# Returns: {allowed (1 or 0), remaining_quota, retry_after_seconds, reset_timestamp_seconds}
LUA_SLIDING_WINDOW_SCRIPT = """
local key = KEYS[1]
local window_ms = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local member = ARGV[3]
local ttl_seconds = tonumber(ARGV[4])

-- 1. Authoritative Redis server time
local time_res = redis.call('TIME')
local now_sec = tonumber(time_res[1])
local now_usec = tonumber(time_res[2])
local now_ms = (now_sec * 1000) + math.floor(now_usec / 1000)

-- 2. Evict expired entries outside the active sliding window (now_ms - window_ms, now_ms]
local cutoff_ms = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff_ms)

-- 3. Current count of requests in active window
local current_count = redis.call('ZCARD', key)

-- 4. Check quota
if current_count < limit then
    -- Allowed: record current request and maintain key TTL
    redis.call('ZADD', key, now_ms, member)
    redis.call('EXPIRE', key, ttl_seconds)
    local remaining = limit - (current_count + 1)
    
    -- Calculate reset timestamp from oldest active request
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local reset_ts = now_sec + math.ceil(window_ms / 1000)
    if oldest and #oldest >= 2 then
        local oldest_ms = tonumber(oldest[2])
        reset_ts = math.ceil((oldest_ms + window_ms) / 1000)
    end
    if reset_ts <= now_sec then
        reset_ts = now_sec + 1
    end
    return {1, remaining, 0, reset_ts}
else
    -- Rejected: do NOT add member, do NOT refresh TTL
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_after = 1
    local reset_ts = now_sec + math.ceil(window_ms / 1000)
    if oldest and #oldest >= 2 then
        local oldest_ms = tonumber(oldest[2])
        local expiry_ms = oldest_ms + window_ms
        local diff_ms = expiry_ms - now_ms
        if diff_ms > 0 then
            retry_after = math.ceil(diff_ms / 1000)
        else
            retry_after = 1
        end
        reset_ts = math.ceil(expiry_ms / 1000)
    end
    if retry_after < 1 then
        retry_after = 1
    end
    if reset_ts <= now_sec then
        reset_ts = now_sec + 1
    end
    return {0, 0, retry_after, reset_ts}
end
"""


class RedisOutageError(Exception):
    """Raised when Redis is unreachable or times out during rate limit verification."""
    pass


REDIS_OUTAGE_EXCEPTIONS = (
    RedisConnectionError,
    RedisTimeoutError,
    TimeoutError,
    asyncio.TimeoutError,
)


class OutagePolicy(str, enum.Enum):
    FALLBACK_LOCAL = "fallback_local"
    FAIL_OPEN = "fail_open"


@dataclasses.dataclass(frozen=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after: int
    reset_timestamp: int


def generate_identity_digest(
    policy: str,
    identity_type: str,
    identity_val: str | int,
    secret: str,
) -> str:
    """
    Computes a keyed HMAC-SHA256 hex digest for rate-limit client identity.
    Enforces domain separation between policies and identity types to prevent
    cross-context correlation.
    Rejects missing or weak secrets (< 32 bytes) explicitly.
    """
    if not secret or not secret.strip():
        raise ValueError("RATE_LIMIT_HMAC_SECRET cannot be empty or whitespace")
    secret_bytes = secret.encode("utf-8")
    if len(secret_bytes) < 32:
        raise ValueError("RATE_LIMIT_HMAC_SECRET must contain at least 32 bytes of secret material")

    message = f"{policy}:{identity_type}:{identity_val}".encode("utf-8")
    return hmac.new(secret_bytes, message, hashlib.sha256).hexdigest()


def generate_rate_limit_key(
    policy: str,
    identity_type: str,
    identity_val: str | int,
    secret: str,
    prefix: str = "rl",
) -> str:
    """
    Generates a structured Redis key with HMAC-SHA256 privacy protection:
    rl:<policy>:<identity_type>:<identity_digest>
    Never exposes raw IP addresses, user IDs, or secret material in the key.
    """
    digest = generate_identity_digest(policy, identity_type, identity_val, secret)
    return f"{prefix}:{policy}:{identity_type}:{digest}"


async def check_rate_limit_redis(
    redis_client: aioredis.Redis,
    key: str,
    limit: int,
    window_seconds: float,
    member: Optional[str] = None,
) -> RateLimitResult:
    """
    Executes the atomic Lua sliding-window rate limit script in Redis.
    """
    if member is None:
        member = uuid.uuid4().hex

    window_ms = int(math.ceil(window_seconds * 1000))
    # TTL safety margin: active window plus 5 seconds (minimum 5s)
    ttl_seconds = max(1, int(math.ceil(window_seconds)) + 5)

    try:
        raw_res = await redis_client.eval(
            LUA_SLIDING_WINDOW_SCRIPT,
            1,
            key,
            window_ms,
            limit,
            member,
            ttl_seconds,
        )
    except REDIS_OUTAGE_EXCEPTIONS as exc:
        raise RedisOutageError(f"Redis rate limit check failed due to availability outage: {exc}") from exc

    if not isinstance(raw_res, (list, tuple)) or len(raw_res) < 4:
        raise RuntimeError("Malformed response from Redis rate limit Lua script")

    allowed = bool(raw_res[0] == 1)
    remaining = int(raw_res[1])
    retry_after = int(raw_res[2])
    reset_ts = int(raw_res[3])

    return RateLimitResult(
        allowed=allowed,
        limit=limit,
        remaining=remaining,
        retry_after=retry_after,
        reset_timestamp=reset_ts,
    )


class DistributedRateLimiter:
    """
    Coordinates Redis-backed sliding-window rate limiting with graceful local fallback.
    - Uses shared Redis ZSET counters when Redis is operational.
    - Seamlessly falls back to process-local in-memory limiting or fail-open on outage.
    - Injects standard RFC/draft rate-limit headers (Retry-After, X-RateLimit-*).
    """

    def __init__(
        self,
        local_limiter: Any,
        secret_getter: Callable[[], str],
        enabled_getter: Callable[[], bool],
    ) -> None:
        self._local_limiter = local_limiter
        self._get_secret = secret_getter
        self._is_enabled = enabled_getter

    async def check(
        self,
        request: Request,
        policy: str,
        identity_type: str,
        identity_val: str | int,
        limit: int,
        window_seconds: float,
        outage_policy: OutagePolicy,
        local_key: Optional[str] = None,
        response: Optional[Response] = None,
    ) -> None:
        eff_local_key = local_key or f"{policy}:{identity_type}:{identity_val}"

        # If Redis rate limiting is disabled globally, delegate directly to local limiter
        if not self._is_enabled():
            local_res = self._local_limiter.check(eff_local_key, limit, window_seconds)
            if response is not None and local_res is not None:
                response.headers["X-RateLimit-Limit"] = str(local_res.limit)
                response.headers["X-RateLimit-Remaining"] = str(local_res.remaining)
                response.headers["X-RateLimit-Reset"] = str(local_res.reset_timestamp)
            return

        redis_client = get_redis_client(request)
        redis_available = redis_client is not None

        result: Optional[RateLimitResult] = None

        if redis_available:
            try:
                secret = self._get_secret()
                key = generate_rate_limit_key(policy, identity_type, identity_val, secret)
                result = await check_rate_limit_redis(
                    redis_client=redis_client,
                    key=key,
                    limit=limit,
                    window_seconds=window_seconds,
                )
            except RedisOutageError as exc:
                cause_cls = type(exc.__cause__ if exc.__cause__ is not None else exc).__name__
                logger.warning(
                    "Redis rate limit check failed for policy '%s'; activating outage policy '%s'. Error class: %s",
                    policy,
                    outage_policy.value,
                    cause_cls,
                )
                redis_available = False
            # Programming errors (e.g. ValueError from invalid secret or Lua script defects)
            # are NOT caught and propagate directly.

        if not redis_available:
            if outage_policy == OutagePolicy.FALLBACK_LOCAL:
                logger.warning(
                    "Redis rate limiter unavailable for policy '%s'; executing process-local fallback.",
                    policy,
                )
                local_res = self._local_limiter.check(eff_local_key, limit, window_seconds)
                if response is not None and local_res is not None:
                    response.headers["X-RateLimit-Limit"] = str(local_res.limit)
                    response.headers["X-RateLimit-Remaining"] = str(local_res.remaining)
                    response.headers["X-RateLimit-Reset"] = str(local_res.reset_timestamp)
                return
            elif outage_policy == OutagePolicy.FAIL_OPEN:
                logger.warning(
                    "Redis rate limiter unavailable for policy '%s'; failing open per policy.",
                    policy,
                )
                return
            else:
                raise ValueError(f"Unknown outage policy: {outage_policy}")

        assert result is not None

        if not result.allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please try again later.",
                headers={
                    "Retry-After": str(result.retry_after),
                    "X-RateLimit-Limit": str(result.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(result.reset_timestamp),
                },
            )

        if response is not None:
            response.headers["X-RateLimit-Limit"] = str(result.limit)
            response.headers["X-RateLimit-Remaining"] = str(result.remaining)
            response.headers["X-RateLimit-Reset"] = str(result.reset_timestamp)
