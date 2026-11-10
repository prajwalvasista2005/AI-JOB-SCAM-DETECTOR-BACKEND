import asyncio
import logging
import time
from typing import Any, Optional

from fastapi import Request
import redis.asyncio as aioredis
from redis.asyncio.connection import ConnectionPool
from redis.exceptions import (
    AuthenticationError,
    AuthorizationError,
    BusyLoadingError,
    ConnectionError as RedisConnectionError,
    RedisError,
    TimeoutError as RedisTimeoutError,
)

from app.core.config import settings

logger = logging.getLogger(__name__)


def init_redis_pool() -> tuple[ConnectionPool, aioredis.Redis]:
    """
    Initializes an asynchronous Redis connection pool and client.
    Sockets are created lazily upon the first executed command.
    """
    pool = ConnectionPool.from_url(
        settings.REDIS_URL,
        max_connections=settings.REDIS_MAX_CONNECTIONS,
        socket_timeout=settings.REDIS_SOCKET_TIMEOUT_SECONDS,
        socket_connect_timeout=settings.REDIS_CONNECT_TIMEOUT_SECONDS,
        socket_keepalive=settings.REDIS_SOCKET_KEEPALIVE,
        decode_responses=True,
    )
    client = aioredis.Redis(connection_pool=pool)
    return pool, client


async def close_redis_pool(pool: Optional[ConnectionPool], client: Optional[aioredis.Redis]) -> None:
    """
    Gracefully terminates open Redis connections and releases the pool.
    Guarantees pool.disconnect() is always attempted even if client.aclose() raises.
    """
    try:
        if client is not None:
            try:
                await client.aclose()
            except Exception as exc:
                logger.warning("Error while closing Redis client: %s", exc)
    finally:
        if pool is not None:
            try:
                await pool.disconnect()
            except Exception as exc:
                logger.warning("Error while disconnecting Redis connection pool: %s", exc)


def get_redis_client(request: Optional[Request] = None) -> Optional[aioredis.Redis]:
    """
    Retrieves the active Redis client.
    Primary path: reads from request.app.state.redis_client.
    Returns None if lifespan is not active or client is not configured.
    """
    if request is not None and hasattr(request, "app"):
        client = getattr(request.app.state, "redis_client", None)
        if client is not None:
            return client
    return None


async def check_redis_health(
    client: Optional[aioredis.Redis] = None,
    timeout: Optional[float] = None,
) -> dict[str, Any]:
    """
    Asynchronously probes Redis connectivity with a strict timeout.
    Internal exception details are logged securely; API clients receive sanitized errors.
    """
    effective_timeout = timeout if timeout is not None else settings.REDIS_HEALTH_TIMEOUT_SECONDS

    if client is None:
        logger.error("Redis health probe invoked with uninitialized client")
        return {
            "status": "unhealthy",
            "error": "Redis service unavailable",
        }

    start = time.perf_counter()
    try:
        ping_coro = client.ping()
        result = await asyncio.wait_for(ping_coro, timeout=effective_timeout)
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        if result is True or str(result).upper() == "PONG":
            return {
                "status": "healthy",
                "latency_ms": duration_ms,
            }
        logger.warning(
            "Redis ping returned unexpected payload: %r (duration_ms=%.2f)",
            result,
            duration_ms,
        )
        return {
            "status": "unhealthy",
            "error": "Redis service unavailable",
            "latency_ms": duration_ms,
        }
    except (TimeoutError, RedisTimeoutError):
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.warning(
            "Redis health probe timed out after %.2fs (duration_ms=%.2f)",
            effective_timeout,
            duration_ms,
        )
        return {
            "status": "unhealthy",
            "error": "Redis service timeout",
            "latency_ms": duration_ms,
        }
    except (AuthenticationError, AuthorizationError, BusyLoadingError) as exc:
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.error(
            "Redis health probe authentication/authorization/engine failure: %s: %s (duration_ms=%.2f)",
            type(exc).__name__,
            exc,
            duration_ms,
            exc_info=True,
        )
        return {
            "status": "unhealthy",
            "error": "Redis service unavailable",
            "latency_ms": duration_ms,
        }
    except (RedisConnectionError, RedisError) as exc:
        duration_ms = round((time.perf_counter() - start) * 1000, 2)
        logger.warning(
            "Redis health probe connection failure: %s: %s (duration_ms=%.2f)",
            type(exc).__name__,
            exc,
            duration_ms,
            exc_info=True,
        )
        return {
            "status": "unhealthy",
            "error": "Redis service unavailable",
            "latency_ms": duration_ms,
        }
