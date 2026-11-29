import asyncio
from contextlib import asynccontextmanager
import logging
from typing import Any
from fastapi import FastAPI, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import settings
from app.core.redis import check_redis_health, close_redis_pool, get_redis_client, init_redis_pool
from app.routers import auth, scan, user
from app.services.gemini_service import close_gemini_client

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize scan concurrency semaphore bound to this event loop
    app.state.scan_semaphore = asyncio.Semaphore(settings.SCAN_MAX_CONCURRENCY)

    # Startup: Initialize async Redis connection pool and client
    pool, redis_client = init_redis_pool()
    app.state.redis_pool = pool
    app.state.redis_client = redis_client

    try:
        yield
    finally:
        # Shutdown: Close Gemini client if initialized (isolated so other cleanup always runs)
        try:
            close_gemini_client()
        except Exception:
            logger.exception("Error closing Gemini client during shutdown")

        # Shutdown: Gracefully disconnect Redis pool
        redis_client = getattr(app.state, "redis_client", None)
        redis_pool = getattr(app.state, "redis_pool", None)
        await close_redis_pool(redis_pool, redis_client)
        app.state.redis_client = None
        app.state.redis_pool = None

        # Shutdown: Explicitly clear reference to prevent cross-loop reuse
        app.state.scan_semaphore = None


app = FastAPI(title="AI Job Scam Detector", lifespan=lifespan)

if settings.CORS_ORIGINS:
    # Wildcard origins with credentials enabled violate browser security standards
    allow_credentials = "*" not in settings.CORS_ORIGINS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=allow_credentials,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )


_BASELINE_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
)


class SecurityHeadersMiddleware:
    """ASGI middleware injecting baseline security headers when absent."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_security_headers(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in _BASELINE_SECURITY_HEADERS:
                    headers.setdefault(name, value)
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


# Registered outermost (after CORSMiddleware) so baseline headers apply to CORS, docs, and handled errors.
app.add_middleware(SecurityHeadersMiddleware)


@app.get("/health", tags=["Health"])
async def health_check() -> dict[str, str]:
    """
    Asynchronous health check probe for container orchestrators and load balancers.
    Executes directly on the asyncio event loop without consuming an AnyIO threadpool token.
    """
    return {"status": "Healthy"}


@app.get("/health/redis", tags=["Health"])
async def redis_health_check(request: Request, response: Response) -> dict[str, Any]:
    """
    Asynchronous connectivity probe specifically for the Redis infrastructure.
    Returns HTTP 200 when healthy, HTTP 503 when Redis is unavailable or times out.
    """
    client = get_redis_client(request)
    probe_result = await check_redis_health(client)
    if probe_result.get("status") != "healthy":
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return probe_result


app.include_router(auth.router)
app.include_router(user.router)
app.include_router(scan.router)
