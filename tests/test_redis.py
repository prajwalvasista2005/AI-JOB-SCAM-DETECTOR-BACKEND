import asyncio
import math
import os
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from redis.exceptions import (
    AuthenticationError,
    AuthorizationError,
    BusyLoadingError,
    ConnectionError as RedisConnectionError,
    RedisError,
    TimeoutError as RedisTimeoutError,
)

from app.core.config import Settings, settings
from app.core.redis import (
    check_redis_health,
    close_redis_pool,
    get_redis_client,
    init_redis_pool,
)
from app.main import app, health_check, lifespan, redis_health_check


class TestRedisConfig(unittest.TestCase):
    """Validates configuration bounds, URL prefixes, boolean rejection, and positive finite timeouts."""

    def test_redis_url_validation(self):
        """Validates valid and invalid Redis URL schemes, hostnames, ports, sockets, and credential safety."""
        # Valid URL variants
        valid_urls = [
            "redis://localhost:6379/0",
            "redis://:mypassword@localhost:6379/1",
            "redis://user:pass@127.0.0.1:6379/2",
            "rediss://user:secret@redis.internal:6380/3?ssl_cert_reqs=required",
            "unix:///var/run/redis/redis.sock?db=0",
            "unix://localhost?path=/tmp/redis.sock&db=1",
            "redis://standalone-host",
            "redis://standalone-host:6379",
        ]
        for url in valid_urls:
            s = Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY="test-secret",
                GEMINI_API_KEY="test-key",
                REDIS_URL=url,
            )
            self.assertEqual(s.REDIS_URL, url)

        # Invalid URL variants
        invalid_urls = [
            ("", "empty string"),
            ("   ", "whitespace only"),
            ("http://localhost:6379", "unsupported scheme"),
            ("ftp://localhost:6379", "unsupported scheme"),
            ("redis://", "missing hostname"),
            ("redis://:6379", "missing hostname"),
            ("redis://localhost:99999", "port out of range > 65535"),
            ("redis://localhost:0", "port out of range 0"),
            ("redis://localhost:invalidport", "non-integer port"),
            ("unix://", "missing socket path"),
            ("unix:///", "root only socket path"),
            ("unix://localhost", "unix scheme without socket path"),
        ]
        for url, desc in invalid_urls:
            with self.subTest(msg=desc, url=url):
                with self.assertRaises(ValueError):
                    Settings(
                        DATABASE_URL="sqlite:///:memory:",
                        SECRET_KEY="test-secret",
                        GEMINI_API_KEY="test-key",
                        REDIS_URL=url,
                    )

        # Ensure credentials are not exposed in validation error messages when parse_url fails
        sensitive_url = "redis://user:super_secret_pw@localhost:6379/0?health_check_interval=not_an_int"
        with self.assertRaises(ValueError) as ctx:
            Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY="test-secret",
                GEMINI_API_KEY="test-key",
                REDIS_URL=sensitive_url,
            )
        err_msg = str(ctx.exception)
        self.assertIn("Invalid REDIS_URL configuration: ValueError", err_msg)
        self.assertNotIn("super_secret_pw", err_msg)

    def test_redis_config_validation(self):
        valid_settings = Settings(
            DATABASE_URL="sqlite:///:memory:",
            SECRET_KEY="test-secret",
            GEMINI_API_KEY="test-key",
            REDIS_URL="redis://127.0.0.1:6379/1",
            REDIS_MAX_CONNECTIONS=15,
            REDIS_SOCKET_TIMEOUT_SECONDS=1.5,
            REDIS_CONNECT_TIMEOUT_SECONDS=2.5,
            REDIS_HEALTH_TIMEOUT_SECONDS=0.5,
        )
        self.assertEqual(valid_settings.REDIS_MAX_CONNECTIONS, 15)
        self.assertEqual(valid_settings.REDIS_SOCKET_TIMEOUT_SECONDS, 1.5)
        self.assertEqual(valid_settings.REDIS_CONNECT_TIMEOUT_SECONDS, 2.5)
        self.assertEqual(valid_settings.REDIS_HEALTH_TIMEOUT_SECONDS, 0.5)

        # Invalid URL scheme
        with self.assertRaises(ValueError):
            Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY="test-secret",
                GEMINI_API_KEY="test-key",
                REDIS_URL="http://invalid-url",
            )

        # Max connections bounds
        with self.assertRaises(ValueError):
            Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY="test-secret",
                GEMINI_API_KEY="test-key",
                REDIS_MAX_CONNECTIONS=0,
            )

        with self.assertRaises(ValueError):
            Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY="test-secret",
                GEMINI_API_KEY="test-key",
                REDIS_MAX_CONNECTIONS=True,
            )

        # Boolean timeouts rejected before float coercion
        with self.assertRaises(ValueError):
            Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY="test-secret",
                GEMINI_API_KEY="test-key",
                REDIS_SOCKET_TIMEOUT_SECONDS=True,
            )

        with self.assertRaises(ValueError):
            Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY="test-secret",
                GEMINI_API_KEY="test-key",
                REDIS_CONNECT_TIMEOUT_SECONDS=False,
            )

        # Non-finite and non-positive timeouts rejected
        for bad_timeout in [float("nan"), float("inf"), float("-inf"), 0.0, -1.0]:
            with self.assertRaises(ValueError):
                Settings(
                    DATABASE_URL="sqlite:///:memory:",
                    SECRET_KEY="test-secret",
                    GEMINI_API_KEY="test-key",
                    REDIS_SOCKET_TIMEOUT_SECONDS=bad_timeout,
                )

    def test_fastapi_actual_asgi_lifespan_startup_and_shutdown(self):
        """
        Verifies that FastAPI's actual ASGI lifespan lifecycle executes startup and shutdown
        handlers when the ASGI application is managed by an ASGI runner.
        """
        app.state.redis_client = None
        app.state.redis_pool = None
        app.state.scan_semaphore = None

        with TestClient(app) as test_client:
            self.assertTrue(hasattr(app.state, "redis_pool"))
            self.assertIsNotNone(app.state.redis_pool)
            self.assertTrue(hasattr(app.state, "redis_client"))
            self.assertIsNotNone(app.state.redis_client)
            self.assertTrue(hasattr(app.state, "scan_semaphore"))
            self.assertIsNotNone(app.state.scan_semaphore)

            resp = test_client.get("/health")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"status": "Healthy"})

        self.assertIsNone(app.state.redis_pool)
        self.assertIsNone(app.state.redis_client)
        self.assertIsNone(app.state.scan_semaphore)

    def test_get_redis_client_resolution(self):
        """Verifies get_redis_client resolves client from request.app.state or returns None."""
        mock_request = MagicMock(spec=Request)
        mock_app = MagicMock()
        mock_client = MagicMock()
        mock_app.state.redis_client = mock_client
        mock_request.app = mock_app

        self.assertIs(get_redis_client(mock_request), mock_client)
        self.assertIsNone(get_redis_client(None))

        mock_empty_request = MagicMock(spec=Request)
        mock_empty_app = MagicMock()
        del mock_empty_app.state.redis_client
        mock_empty_request.app = mock_empty_app
        self.assertIsNone(get_redis_client(mock_empty_request))


class TestRedisAsyncOperations(unittest.IsolatedAsyncioTestCase):
    """Asynchronous tests for Redis connection pool, lifecycle, and health probing."""

    async def test_redis_client_bound_to_pool_instance(self):
        """
        Verifies that the Redis client deterministically binds to the created ConnectionPool
        and that configuration settings are applied, using only public APIs.
        """
        pool, client = init_redis_pool()
        try:
            self.assertIs(client.connection_pool, pool)
            self.assertEqual(pool.max_connections, settings.REDIS_MAX_CONNECTIONS)
            self.assertEqual(pool.connection_kwargs["socket_timeout"], settings.REDIS_SOCKET_TIMEOUT_SECONDS)
            self.assertTrue(pool.connection_kwargs["decode_responses"])
            # Verify repeated client access maintains the identical pool reference
            self.assertIs(client.connection_pool, pool)
        finally:
            await close_redis_pool(pool, client)

    async def test_close_redis_pool_nested_cleanup_guarantee(self):
        """
        Verifies that close_redis_pool executes pool.disconnect() even if client.aclose() raises.
        """
        mock_pool = MagicMock()
        mock_pool.disconnect = AsyncMock()

        mock_client = MagicMock()
        mock_client.aclose = AsyncMock(side_effect=RuntimeError("Client close failure"))

        await close_redis_pool(mock_pool, mock_client)

        mock_client.aclose.assert_awaited_once()
        mock_pool.disconnect.assert_awaited_once()

    async def test_check_redis_health_success(self):
        """Health check returns healthy with latency when PING succeeds."""
        mock_client = MagicMock()
        mock_client.ping = AsyncMock(return_value=True)

        result = await check_redis_health(mock_client)
        self.assertEqual(result["status"], "healthy")
        self.assertIn("latency_ms", result)
        self.assertGreaterEqual(result["latency_ms"], 0)

    async def test_check_redis_health_uninitialized(self):
        """Health check returns sanitized unhealthy when client is None."""
        result = await check_redis_health(None)
        self.assertEqual(result["status"], "unhealthy")
        self.assertEqual(result["error"], "Redis service unavailable")

    async def test_check_redis_health_unexpected_ping(self):
        """Health check returns sanitized unhealthy when ping returns unexpected value."""
        mock_client = MagicMock()
        mock_client.ping = AsyncMock(return_value="UNEXPECTED_RESPONSE")

        result = await check_redis_health(mock_client)
        self.assertEqual(result["status"], "unhealthy")
        self.assertEqual(result["error"], "Redis service unavailable")

    async def test_check_redis_health_timeout(self):
        """Health check returns sanitized timeout error when ping times out."""
        mock_client = MagicMock()

        async def slow_ping():
            await asyncio.sleep(0.5)
            return True

        mock_client.ping = slow_ping

        result = await check_redis_health(mock_client, timeout=0.05)
        self.assertEqual(result["status"], "unhealthy")
        self.assertEqual(result["error"], "Redis service timeout")

    async def test_check_redis_health_connection_failure_sanitized(self):
        """Health check returns sanitized error and logs details when connection is refused."""
        mock_client = MagicMock()
        mock_client.ping = AsyncMock(side_effect=RedisConnectionError("Connection refused by target"))

        with patch("app.core.redis.logger.warning") as mock_log:
            result = await check_redis_health(mock_client)
            self.assertEqual(result["status"], "unhealthy")
            self.assertEqual(result["error"], "Redis service unavailable")
            self.assertIn("latency_ms", result)
            mock_log.assert_called_once()
            self.assertIn(
                "Connection refused by target",
                str(mock_log.call_args.args[2]),
            )

    async def test_check_redis_health_authentication_failure_sanitized(self):
        """Health check logs auth failure as error and returns sanitized response."""
        mock_client = MagicMock()
        mock_client.ping = AsyncMock(side_effect=AuthenticationError("WRONGPASS invalid password"))

        with patch("app.core.redis.logger.error") as mock_log:
            result = await check_redis_health(mock_client)
            self.assertEqual(result["status"], "unhealthy")
            self.assertEqual(result["error"], "Redis service unavailable")
            mock_log.assert_called_once()
            self.assertIn("WRONGPASS", str(mock_log.call_args.args[2]))

    async def test_check_redis_health_authorization_failure_sanitized(self):
        """Health check logs authz failure as error and returns sanitized response."""
        mock_client = MagicMock()
        mock_client.ping = AsyncMock(side_effect=AuthorizationError("NOPERM this user has no permissions"))

        with patch("app.core.redis.logger.error") as mock_log:
            result = await check_redis_health(mock_client)
            self.assertEqual(result["status"], "unhealthy")
            self.assertEqual(result["error"], "Redis service unavailable")
            mock_log.assert_called_once()

    async def test_check_redis_health_busy_loading_sanitized(self):
        """Health check logs loading failure as error and returns sanitized response."""
        mock_client = MagicMock()
        mock_client.ping = AsyncMock(side_effect=BusyLoadingError("LOADING Redis is loading the dataset in memory"))

        with patch("app.core.redis.logger.error") as mock_log:
            result = await check_redis_health(mock_client)
            self.assertEqual(result["status"], "unhealthy")
            self.assertEqual(result["error"], "Redis service unavailable")
            mock_log.assert_called_once()

    async def test_redis_health_endpoint(self):
        """Endpoint returns 200 on healthy probe and 503 on unhealthy probe."""
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            # 1. Healthy test
            with patch("app.main.get_redis_client") as mock_get:
                mock_client = MagicMock()
                mock_client.ping = AsyncMock(return_value=True)
                mock_get.return_value = mock_client

                resp = await ac.get("/health/redis")
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.json()["status"], "healthy")

            # 2. Unhealthy test (connection error)
            with patch("app.main.get_redis_client") as mock_get:
                mock_client = MagicMock()
                mock_client.ping = AsyncMock(side_effect=RedisConnectionError("Offline"))
                mock_get.return_value = mock_client

                resp = await ac.get("/health/redis")
                self.assertEqual(resp.status_code, 503)
                self.assertEqual(resp.json()["status"], "unhealthy")
                self.assertEqual(resp.json()["error"], "Redis service unavailable")

            # 3. Preserved /health endpoint test
            resp_base = await ac.get("/health")
            self.assertEqual(resp_base.status_code, 200)
            self.assertEqual(resp_base.json(), {"status": "Healthy"})

    # Optional integration test: only enabled when RUN_REDIS_LIVE_INTEGRATION=1 is set
    # so standard suite execution does not introduce SKIPPED outcomes when Redis container is offline.
    if os.environ.get("RUN_REDIS_LIVE_INTEGRATION") == "1":
        async def test_redis_live_ping_and_reuse(self):
            """
            Optional integration test against an active Redis 7 server.
            Confirms wire protocol command execution via public APIs.
            Skips ONLY when the server is genuinely unavailable (connection refusal or timeout).
            Authentication, authorization, or engine loading errors will raise and fail the test.
            """
            pool, client = init_redis_pool()
            try:
                res1 = await client.ping()
                res2 = await client.ping()
                self.assertTrue(res1 is True or str(res1).upper() == "PONG")
                self.assertTrue(res2 is True or str(res2).upper() == "PONG")
            except (AuthenticationError, AuthorizationError, BusyLoadingError):
                raise
            except (RedisConnectionError, RedisTimeoutError, TimeoutError) as exc:
                self.skipTest(f"Redis 7 server genuinely unavailable ({type(exc).__name__}: {exc})")
            finally:
                await close_redis_pool(pool, client)
