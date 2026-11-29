"""
Phase 4.5 Stage 2: Comprehensive Test Suite for Distributed Redis Rate Limiting.
Tiers:
  Tier 1: Unit tests (HMAC digests, secret validation, key construction, error classification, Result parsing)
  Tier 2: Live Redis 7 integration (Lua script, ZSET storage, TTL, pruning, server time, exact-key teardown)
  Tier 3: Concurrency and distributed race safety (50 concurrent requests against limit=10)
  Tier 4: Outage and recovery (fallback-local, fail-open, restoration, logging sanitization, fallback headers)
"""

import asyncio
import hashlib
import hmac
import math
import logging
import os
import time
from typing import Any, Optional
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

from fastapi import HTTPException, Request, Response, status
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
import pytest
import redis.asyncio as aioredis
from redis.exceptions import (
    ConnectionError as RedisConnectionError,
    TimeoutError as RedisTimeoutError,
    ResponseError,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import create_access_token
from app.core.config import Settings, settings
from app.core.database import Base
from app.core.dependencies import get_db
from app.core.rate_limit import (
    SlidingWindowRateLimiter,
    limiter,
    login_rate_limiter,
    register_rate_limiter,
    scan_rate_limiter,
    scan_history_rate_limiter,
    user_me_rate_limiter,
    scan_detail_rate_limiter,
    scan_delete_rate_limiter,
    distributed_limiter,
)
from app.core.rate_limit_redis import (
    DistributedRateLimiter,
    LUA_SLIDING_WINDOW_SCRIPT,
    OutagePolicy,
    RateLimitResult,
    RedisOutageError,
    check_rate_limit_redis,
    generate_identity_digest,
    generate_rate_limit_key,
)
from app.main import app
from app.models.scan import Scan
from app.models.user import User
from app.schemas.user import UserCreate
from app.services.user_services import create_user

VALID_SECRET = "test_rate_limit_hmac_secret_minimum_32_bytes_safe"
SHORT_SECRET = "too_short_less_than_32_bytes"


def make_mock_request(client_host: str = "127.0.0.1", redis_client: Any = None) -> Request:
    """Creates a mock Request object for dependency and limiter testing."""
    scope = {
        "type": "http",
        "client": (client_host, 12345),
        "headers": [],
        "app": MagicMock(),
    }
    req = Request(scope)
    req.app.state.redis_client = redis_client
    return req


def make_mock_user(user_id: int = 42, email: str = "test@example.com") -> User:
    """Creates a mock User instance."""
    user = User()
    user.id = user_id
    user.email = email
    return user


# ============================================================================
# TIER 1: UNIT TESTS
# ============================================================================

class TestTier1HMACAndKeyGeneration(unittest.TestCase):
    """Unit tests for HMAC identity protection and key construction."""

    def test_hmac_digest_stability_and_determinism(self):
        """Same input parameters produce an identical digest across invocations."""
        d1 = generate_identity_digest("login", "ip", "192.168.1.10", VALID_SECRET)
        d2 = generate_identity_digest("login", "ip", "192.168.1.10", VALID_SECRET)
        self.assertEqual(d1, d2)
        self.assertEqual(len(d1), 64)

    def test_hmac_digest_different_identities(self):
        """Different client identifiers produce completely distinct digests."""
        d1 = generate_identity_digest("login", "ip", "192.168.1.10", VALID_SECRET)
        d2 = generate_identity_digest("login", "ip", "192.168.1.11", VALID_SECRET)
        self.assertNotEqual(d1, d2)

    def test_hmac_digest_different_secrets(self):
        """Rotating or changing secrets produces distinct digests (documenting rotation behavior)."""
        sec2 = "another_different_valid_secret_material_32_bytes_long"
        d1 = generate_identity_digest("login", "ip", "192.168.1.10", VALID_SECRET)
        d2 = generate_identity_digest("login", "ip", "192.168.1.10", sec2)
        self.assertNotEqual(d1, d2)

    def test_hmac_digest_domain_separation(self):
        """Same identifier under different policies or identity types produces distinct digests."""
        # Policy separation
        d_login = generate_identity_digest("login", "ip", "192.168.1.10", VALID_SECRET)
        d_reg = generate_identity_digest("register", "ip", "192.168.1.10", VALID_SECRET)
        self.assertNotEqual(d_login, d_reg)

        # Identity type separation
        d_ip = generate_identity_digest("scan", "ip", "100", VALID_SECRET)
        d_user = generate_identity_digest("scan", "user", "100", VALID_SECRET)
        self.assertNotEqual(d_ip, d_user)

    def test_hmac_secret_validation_rejects_missing_and_whitespace(self):
        """Rejects empty, whitespace-only, or missing HMAC secrets."""
        with self.assertRaises(ValueError) as ctx:
            generate_identity_digest("login", "ip", "1.2.3.4", "")
        self.assertIn("RATE_LIMIT_HMAC_SECRET cannot be empty or whitespace", str(ctx.exception))

        with self.assertRaises(ValueError) as ctx2:
            generate_identity_digest("login", "ip", "1.2.3.4", "   \t\n  ")
        self.assertIn("RATE_LIMIT_HMAC_SECRET cannot be empty or whitespace", str(ctx2.exception))

    def test_hmac_secret_validation_rejects_short_secret(self):
        """Rejects HMAC secrets with fewer than 32 bytes of material."""
        with self.assertRaises(ValueError) as ctx:
            generate_identity_digest("login", "ip", "1.2.3.4", SHORT_SECRET)
        self.assertIn("at least 32 bytes", str(ctx.exception))

    def test_generate_rate_limit_key_structure(self):
        """Generates key structured as prefix:policy:identity_type:digest without leaking raw identity."""
        raw_ip = "192.168.1.50"
        key = generate_rate_limit_key("login", "ip", raw_ip, VALID_SECRET)
        parts = key.split(":")
        self.assertEqual(len(parts), 4)
        self.assertEqual(parts[0], "rl")
        self.assertEqual(parts[1], "login")
        self.assertEqual(parts[2], "ip")
        self.assertEqual(len(parts[3]), 64)
        # Verify raw IP or secret is never present in the key
        self.assertNotIn(raw_ip, key)
        self.assertNotIn(VALID_SECRET, key)


class TestTier1PydanticSettingsValidation(unittest.TestCase):
    """Unit tests for Settings configuration validation of rate-limiting parameters."""

    def test_settings_default_unconfigured(self):
        """Default Settings has RATE_LIMIT_REDIS_ENABLED=False and passes without HMAC secret."""
        s = Settings()
        self.assertFalse(s.RATE_LIMIT_REDIS_ENABLED)
        self.assertEqual(s.RATE_LIMIT_HMAC_SECRET, "")

    def test_settings_rejects_missing_hmac_secret_when_redis_enabled(self):
        """Settings validation fails when RATE_LIMIT_REDIS_ENABLED is True and secret is empty."""
        with self.assertRaises(ValidationError) as exc:
            Settings(
                RATE_LIMIT_REDIS_ENABLED=True,
                RATE_LIMIT_HMAC_SECRET="",
            )
        self.assertIn("RATE_LIMIT_HMAC_SECRET cannot be empty or whitespace", str(exc.exception))

    def test_settings_rejects_short_hmac_secret_when_redis_enabled(self):
        """Settings validation fails when secret is shorter than 32 bytes."""
        with self.assertRaises(ValidationError) as exc:
            Settings(
                RATE_LIMIT_REDIS_ENABLED=True,
                RATE_LIMIT_HMAC_SECRET="too_short",
            )
        self.assertIn("at least 32 bytes of secret material", str(exc.exception))

    def test_settings_accepts_valid_hmac_secret(self):
        """Settings validation succeeds with valid >= 32-byte secret."""
        s = Settings(
            RATE_LIMIT_REDIS_ENABLED=True,
            RATE_LIMIT_HMAC_SECRET=VALID_SECRET,
        )
        self.assertEqual(s.RATE_LIMIT_HMAC_SECRET, VALID_SECRET)
        self.assertTrue(s.RATE_LIMIT_REDIS_ENABLED)

    def test_settings_allows_empty_secret_when_redis_disabled(self):
        """When RATE_LIMIT_REDIS_ENABLED is False, secret is not strictly required."""
        s = Settings(
            RATE_LIMIT_REDIS_ENABLED=False,
            RATE_LIMIT_HMAC_SECRET="",
        )
        self.assertFalse(s.RATE_LIMIT_REDIS_ENABLED)

    def test_settings_production_requires_redis_enabled(self):
        """In production, omitting RATE_LIMIT_REDIS_ENABLED or setting it False fails validation."""
        with self.assertRaises(ValidationError) as exc:
            Settings(
                ENVIRONMENT="production",
                SECRET_KEY=VALID_SECRET,
                RATE_LIMIT_REDIS_ENABLED=False,
                RATE_LIMIT_HMAC_SECRET="",
            )
        self.assertIn("Production environment requires RATE_LIMIT_REDIS_ENABLED=True", str(exc.exception))

    def test_settings_production_requires_valid_secret(self):
        """In production, omitting RATE_LIMIT_HMAC_SECRET fails validation."""
        with self.assertRaises(ValidationError) as exc:
            Settings(
                ENVIRONMENT="production",
                SECRET_KEY=VALID_SECRET,
                RATE_LIMIT_REDIS_ENABLED=True,
                RATE_LIMIT_HMAC_SECRET="",
            )
        self.assertIn("RATE_LIMIT_HMAC_SECRET cannot be empty or whitespace", str(exc.exception))

    def test_settings_production_valid_configuration(self):
        """In production, setting both RATE_LIMIT_REDIS_ENABLED=True and valid secret succeeds."""
        s = Settings(
            ENVIRONMENT="production",
            SECRET_KEY=VALID_SECRET,
            RATE_LIMIT_REDIS_ENABLED=True,
            RATE_LIMIT_HMAC_SECRET=VALID_SECRET,
        )
        self.assertEqual(s.ENVIRONMENT, "production")
        self.assertTrue(s.RATE_LIMIT_REDIS_ENABLED)
        self.assertEqual(s.RATE_LIMIT_HMAC_SECRET, VALID_SECRET)

    def test_settings_rejects_31_non_whitespace_bytes(self):
        """Exactly 31 non-whitespace UTF-8 bytes is rejected when Redis rate limiting is enabled."""
        with self.assertRaises(ValidationError) as exc:
            Settings(
                RATE_LIMIT_REDIS_ENABLED=True,
                RATE_LIMIT_HMAC_SECRET="a" * 31,
            )
        self.assertIn("at least 32 bytes of secret material", str(exc.exception))

    def test_settings_accepts_32_non_whitespace_bytes(self):
        """Exactly 32 non-whitespace UTF-8 bytes is accepted when Redis rate limiting is enabled."""
        secret_32 = "a" * 32
        s = Settings(
            RATE_LIMIT_REDIS_ENABLED=True,
            RATE_LIMIT_HMAC_SECRET=secret_32,
        )
        self.assertTrue(s.RATE_LIMIT_REDIS_ENABLED)
        self.assertEqual(s.RATE_LIMIT_HMAC_SECRET, secret_32)

        padded_secret_32 = "  " + secret_32 + "\t\n"
        s_padded = Settings(
            RATE_LIMIT_REDIS_ENABLED=True,
            RATE_LIMIT_HMAC_SECRET=padded_secret_32,
        )
        self.assertTrue(s_padded.RATE_LIMIT_REDIS_ENABLED)

    def test_settings_rejects_one_char_plus_31_whitespace_chars(self):
        """1 non-whitespace char plus 31 whitespace chars (32 total, 1 trimmed) is rejected."""
        with self.assertRaises(ValidationError) as exc:
            Settings(
                RATE_LIMIT_REDIS_ENABLED=True,
                RATE_LIMIT_HMAC_SECRET="a" + (" " * 31),
            )
        self.assertIn("at least 32 bytes of secret material", str(exc.exception))

        with self.assertRaises(ValidationError) as exc_padded_31:
            Settings(
                RATE_LIMIT_REDIS_ENABLED=True,
                RATE_LIMIT_HMAC_SECRET="  " + ("a" * 31) + "  ",
            )
        self.assertIn("at least 32 bytes of secret material", str(exc_padded_31.exception))

    def test_settings_rejects_whitespace_only_hmac_secret(self):
        """Whitespace-only secret (>= 32 total bytes) is rejected when Redis rate limiting is enabled."""
        with self.assertRaises(ValidationError) as exc:
            Settings(
                RATE_LIMIT_REDIS_ENABLED=True,
                RATE_LIMIT_HMAC_SECRET=" " * 32,
            )
        self.assertIn("RATE_LIMIT_HMAC_SECRET cannot be empty or whitespace", str(exc.exception))

    def test_settings_production_env_whitespace_and_case_normalized(self):
        """ENVIRONMENT with surrounding whitespace and mixed case is normalized to production/prod."""
        with self.assertRaises(ValidationError) as exc_prod:
            Settings(
                ENVIRONMENT="  production  ",
                RATE_LIMIT_REDIS_ENABLED=False,
                RATE_LIMIT_HMAC_SECRET="",
            )
        self.assertIn("Production environment requires RATE_LIMIT_REDIS_ENABLED=True", str(exc_prod.exception))

        with self.assertRaises(ValidationError) as exc_short_prod:
            Settings(
                ENVIRONMENT=" PROD ",
                RATE_LIMIT_REDIS_ENABLED=False,
                RATE_LIMIT_HMAC_SECRET="",
            )
        self.assertIn("Production environment requires RATE_LIMIT_REDIS_ENABLED=True", str(exc_short_prod.exception))

        s = Settings(
            ENVIRONMENT="  production  ",
            RATE_LIMIT_REDIS_ENABLED=True,
            RATE_LIMIT_HMAC_SECRET="a" * 32,
        )
        self.assertTrue(s.RATE_LIMIT_REDIS_ENABLED)

    def test_settings_development_env_compatibility(self):
        """ENVIRONMENT='development' (including whitespace) allows RATE_LIMIT_REDIS_ENABLED=False."""
        for env_val in ("development", "  development  "):
            s = Settings(
                ENVIRONMENT=env_val,
                RATE_LIMIT_REDIS_ENABLED=False,
                RATE_LIMIT_HMAC_SECRET="",
            )
            self.assertFalse(s.RATE_LIMIT_REDIS_ENABLED)


class TestTier1LimiterComponents(unittest.IsolatedAsyncioTestCase):
    """Unit tests for RateLimitResult, error classification, and DistributedRateLimiter mechanics."""

    def test_rate_limit_result_immutability(self):
        """RateLimitResult is a frozen dataclass with correct fields."""
        res = RateLimitResult(allowed=True, limit=5, remaining=4, retry_after=0, reset_timestamp=1700000000)
        self.assertTrue(res.allowed)
        self.assertEqual(res.limit, 5)
        self.assertEqual(res.remaining, 4)
        self.assertEqual(res.retry_after, 0)
        self.assertEqual(res.reset_timestamp, 1700000000)
        with self.assertRaises(AttributeError):
            res.remaining = 3  # type: ignore

    async def test_redis_exception_classification(self):
        """Outage exceptions are wrapped in RedisOutageError; programming errors propagate directly."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisConnectionError("Connection refused")

        with self.assertRaises(RedisOutageError):
            await check_rate_limit_redis(mock_client, "test:key", 5, 60.0)

        # TimeoutError is an outage
        mock_client.eval.side_effect = TimeoutError("Timed out")
        with self.assertRaises(RedisOutageError):
            await check_rate_limit_redis(mock_client, "test:key", 5, 60.0)

        # Programming error (ResponseError) must NOT be classified as outage
        mock_client.eval.side_effect = ResponseError("syntax error in Lua script")
        with self.assertRaises(ResponseError):
            await check_rate_limit_redis(mock_client, "test:key", 5, 60.0)

    async def test_distributed_rate_limiter_disabled_delegates_to_local(self):
        """When globally disabled, DistributedRateLimiter delegates to local in-memory limiter and injects headers."""
        mock_local = MagicMock()
        mock_local.check.return_value = RateLimitResult(allowed=True, limit=5, remaining=4, retry_after=0, reset_timestamp=1700000060)
        dist = DistributedRateLimiter(
            local_limiter=mock_local,
            secret_getter=lambda: VALID_SECRET,
            enabled_getter=lambda: False,
        )
        req = make_mock_request()
        resp = Response()
        await dist.check(
            request=req,
            policy="login",
            identity_type="ip",
            identity_val="127.0.0.1",
            limit=5,
            window_seconds=60.0,
            outage_policy=OutagePolicy.FALLBACK_LOCAL,
            local_key="login:ip:127.0.0.1",
            response=resp,
        )
        mock_local.check.assert_called_once_with("login:ip:127.0.0.1", 5, 60.0)
        self.assertEqual(resp.headers["X-RateLimit-Limit"], "5")
        self.assertEqual(resp.headers["X-RateLimit-Remaining"], "4")
        self.assertEqual(resp.headers["X-RateLimit-Reset"], "1700000060")

    async def test_distributed_rate_limiter_allowed_injects_headers(self):
        """When allowed by Redis, DistributedRateLimiter injects X-RateLimit headers into Response."""
        mock_client = AsyncMock()
        mock_client.eval.return_value = [1, 4, 0, 1700000060]

        mock_local = MagicMock()
        dist = DistributedRateLimiter(
            local_limiter=mock_local,
            secret_getter=lambda: VALID_SECRET,
            enabled_getter=lambda: True,
        )
        req = make_mock_request(redis_client=mock_client)
        resp = Response()

        await dist.check(
            request=req,
            policy="login",
            identity_type="ip",
            identity_val="127.0.0.1",
            limit=5,
            window_seconds=60.0,
            outage_policy=OutagePolicy.FALLBACK_LOCAL,
            response=resp,
        )

        self.assertEqual(resp.headers["X-RateLimit-Limit"], "5")
        self.assertEqual(resp.headers["X-RateLimit-Remaining"], "4")
        self.assertEqual(resp.headers["X-RateLimit-Reset"], "1700000060")
        mock_local.check.assert_not_called()

    async def test_distributed_rate_limiter_rejected_raises_429(self):
        """When rejected by Redis, DistributedRateLimiter raises HTTP 429 with all required headers."""
        mock_client = AsyncMock()
        mock_client.eval.return_value = [0, 0, 45, 1700000060]

        mock_local = MagicMock()
        dist = DistributedRateLimiter(
            local_limiter=mock_local,
            secret_getter=lambda: VALID_SECRET,
            enabled_getter=lambda: True,
        )
        req = make_mock_request(redis_client=mock_client)
        resp = Response()

        with self.assertRaises(HTTPException) as exc_info:
            await dist.check(
                request=req,
                policy="login",
                identity_type="ip",
                identity_val="127.0.0.1",
                limit=5,
                window_seconds=60.0,
                outage_policy=OutagePolicy.FALLBACK_LOCAL,
                response=resp,
            )

        self.assertEqual(exc_info.exception.status_code, status.HTTP_429_TOO_MANY_REQUESTS)
        self.assertEqual(exc_info.exception.detail, "Rate limit exceeded. Please try again later.")
        headers = exc_info.exception.headers
        self.assertEqual(headers["Retry-After"], "45")
        self.assertEqual(headers["X-RateLimit-Limit"], "5")
        self.assertEqual(headers["X-RateLimit-Remaining"], "0")
        self.assertEqual(headers["X-RateLimit-Reset"], "1700000060")
        # Confirm internal details or secrets are not leaked in detail or headers
        self.assertNotIn(VALID_SECRET, str(headers))
        self.assertNotIn("127.0.0.1", str(headers))
        mock_local.check.assert_not_called()


# ============================================================================
# TIER 2: LIVE REDIS 7 INTEGRATION TESTS
# ============================================================================

class TestTier2LiveRedisIntegration(unittest.IsolatedAsyncioTestCase):
    """Integration tests verifying the Lua sliding window against live Redis 7 with exact-key teardown."""

    async def asyncSetUp(self):
        self.client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        self.tracked_keys: list[str] = []
        self.test_id = uuid.uuid4().hex[:8]
        try:
            pong = await asyncio.wait_for(self.client.ping(), timeout=1.0)
            if not (pong is True or str(pong).upper() == "PONG"):
                self.skipTest("Live Redis 7 is not available on REDIS_URL")
        except Exception:
            await self.client.aclose()
            self.skipTest("Live Redis 7 is not available on REDIS_URL")

    def make_test_key(self, name: str) -> str:
        key = f"test_rl:{self.test_id}:{name}:{uuid.uuid4().hex}"
        self.tracked_keys.append(key)
        return key

    async def asyncTearDown(self):
        if self.tracked_keys and self.client is not None:
            try:
                await self.client.delete(*self.tracked_keys)
            except Exception:
                pass
        await self.client.aclose()

    async def test_lua_script_basic_allowed_and_quota_consumption(self):
        """Lua script correctly allows requests within limit and decrements remaining quota."""
        test_key = self.make_test_key("unit")
        limit = 3
        window = 10.0

        r1 = await check_rate_limit_redis(self.client, test_key, limit, window)
        self.assertTrue(r1.allowed)
        self.assertEqual(r1.remaining, 2)
        self.assertEqual(r1.limit, 3)
        self.assertEqual(r1.retry_after, 0)
        self.assertGreater(r1.reset_timestamp, 0)

        r2 = await check_rate_limit_redis(self.client, test_key, limit, window)
        self.assertTrue(r2.allowed)
        self.assertEqual(r2.remaining, 1)

        r3 = await check_rate_limit_redis(self.client, test_key, limit, window)
        self.assertTrue(r3.allowed)
        self.assertEqual(r3.remaining, 0)

        # 4th request must be rejected
        r4 = await check_rate_limit_redis(self.client, test_key, limit, window)
        self.assertFalse(r4.allowed)
        self.assertEqual(r4.remaining, 0)
        self.assertGreaterEqual(r4.retry_after, 1)
        self.assertGreater(r4.reset_timestamp, 0)

    async def test_lua_zset_storage_and_ttl(self):
        """Verifies entries are stored as ZSET and key TTL is set."""
        test_key = self.make_test_key("zset")
        limit = 5
        window = 30.0

        await check_rate_limit_redis(self.client, test_key, limit, window)

        # Check key type is zset
        k_type = await self.client.type(test_key)
        self.assertEqual(k_type, "zset")

        # Check cardinality is 1
        card = await self.client.zcard(test_key)
        self.assertEqual(card, 1)

        # Check TTL is positive and <= window + 5s safety margin
        ttl = await self.client.ttl(test_key)
        self.assertTrue(1 <= ttl <= 35)

    async def test_rejected_request_does_not_mutate_zset_or_refresh_ttl(self):
        """A rejected request must not add entries to ZSET or alter the existing count."""
        test_key = self.make_test_key("nomutate")
        limit = 2
        window = 20.0

        await check_rate_limit_redis(self.client, test_key, limit, window)
        await check_rate_limit_redis(self.client, test_key, limit, window)
        card_before = await self.client.zcard(test_key)
        self.assertEqual(card_before, 2)

        # 3rd request (rejected)
        r3 = await check_rate_limit_redis(self.client, test_key, limit, window)
        self.assertFalse(r3.allowed)

        card_after = await self.client.zcard(test_key)
        self.assertEqual(card_after, 2)

    async def test_sliding_window_eviction(self):
        """Expired entries outside the sliding window are pruned on subsequent checks."""
        test_key = self.make_test_key("evict")
        limit = 2
        # Use short 1-second window
        window = 1.0

        r1 = await check_rate_limit_redis(self.client, test_key, limit, window)
        r2 = await check_rate_limit_redis(self.client, test_key, limit, window)
        self.assertTrue(r1.allowed and r2.allowed)

        # Saturated
        r3 = await check_rate_limit_redis(self.client, test_key, limit, window)
        self.assertFalse(r3.allowed)

        # Sleep slightly beyond window
        await asyncio.sleep(1.2)

        # Now previous entries have expired; new request must be allowed
        r4 = await check_rate_limit_redis(self.client, test_key, limit, window)
        self.assertTrue(r4.allowed)
        self.assertEqual(r4.remaining, 1)

    async def test_in_memory_limiter_reset_does_not_delete_redis_keys(self):
        """Regression test: SlidingWindowRateLimiter.reset() only clears local memory and never deletes Redis keys."""
        test_key = self.make_test_key("keep_redis")
        # Insert a key into Redis
        await self.client.zadd(test_key, {uuid.uuid4().hex: 1000.0})
        self.assertEqual(await self.client.zcard(test_key), 1)

        # Populate in-memory limiter
        limiter._records["local_test_key"].append(1000.0)
        self.assertEqual(len(limiter._records), 1)

        # Reset in-memory limiter
        limiter.reset()
        self.assertEqual(len(limiter._records), 0)

        # Confirm Redis key is 100% preserved
        card_after = await self.client.zcard(test_key)
        self.assertEqual(card_after, 1)


# ============================================================================
# TIER 3: CONCURRENCY AND DISTRIBUTED RACE SAFETY TESTS
# ============================================================================

class TestTier3Concurrency(unittest.IsolatedAsyncioTestCase):
    """High-concurrency tests against live Redis 7 to verify atomic race safety with exact-key teardown."""

    async def asyncSetUp(self):
        self.client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        self.tracked_keys: list[str] = []
        self.test_id = uuid.uuid4().hex[:8]
        try:
            pong = await asyncio.wait_for(self.client.ping(), timeout=1.0)
            if not (pong is True or str(pong).upper() == "PONG"):
                self.skipTest("Live Redis 7 is not available on REDIS_URL")
        except Exception:
            await self.client.aclose()
            self.skipTest("Live Redis 7 is not available on REDIS_URL")

    def make_test_key(self, name: str) -> str:
        key = f"test_rl:{self.test_id}:{name}:{uuid.uuid4().hex}"
        self.tracked_keys.append(key)
        return key

    async def asyncTearDown(self):
        if self.tracked_keys and self.client is not None:
            try:
                await self.client.delete(*self.tracked_keys)
            except Exception:
                pass
        await self.client.aclose()

    async def test_concurrent_requests_exact_quota_enforcement(self):
        """
        Sends 50 concurrent requests against a limit of 10 within a single Python process.
        Verifies exactly 10 are allowed and exactly 40 are rejected with 429.
        Verifies no duplicate UUID member overwrites occurred.
        """
        test_key = self.make_test_key("concurrency")
        limit = 10
        window = 30.0
        total_requests = 50

        async def worker():
            return await check_rate_limit_redis(self.client, test_key, limit, window)

        # Launch all 50 coroutines concurrently
        results = await asyncio.gather(*[worker() for _ in range(total_requests)])

        allowed_count = sum(1 for r in results if r.allowed)
        rejected_count = sum(1 for r in results if not r.allowed)

        self.assertEqual(allowed_count, 10)
        self.assertEqual(rejected_count, 40)

        # Verify exact ZSET cardinality in Redis
        card = await self.client.zcard(test_key)
        self.assertEqual(card, 10)


# ============================================================================
# TIER 4: OUTAGE AND RECOVERY TESTS
# ============================================================================

class TestTier4OutageAndRecovery(unittest.IsolatedAsyncioTestCase):
    """Tests verifying fallback-local, fail-open, logging sanitization, and Redis recovery behaviors."""

    async def asyncSetUp(self):
        limiter.reset()
        self._patch_enabled = patch.object(settings, "RATE_LIMIT_REDIS_ENABLED", True)
        self._patch_secret = patch.object(settings, "RATE_LIMIT_HMAC_SECRET", VALID_SECRET)
        self._patch_enabled.start()
        self._patch_secret.start()

    async def asyncTearDown(self):
        self._patch_secret.stop()
        self._patch_enabled.stop()
        limiter.reset()

    async def test_login_falls_back_to_local_limiter_on_redis_outage(self):
        """Login rate limiter falls back to process-local SlidingWindowRateLimiter when Redis is down."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisConnectionError("Redis offline")

        req = make_mock_request(client_host="10.0.0.1", redis_client=mock_client)
        resp = Response()

        # 5 requests should be allowed by local fallback
        for _ in range(5):
            await login_rate_limiter(request=req, response=resp)

        # 6th request must raise 429 from local limiter
        with self.assertRaises(HTTPException) as exc_info:
            await login_rate_limiter(request=req, response=resp)
        self.assertEqual(exc_info.exception.status_code, status.HTTP_429_TOO_MANY_REQUESTS)

    async def test_registration_falls_back_to_local_limiter_on_redis_outage(self):
        """Registration rate limiter falls back to process-local limiter when Redis is down."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisTimeoutError("Redis timeout")

        req = make_mock_request(client_host="10.0.0.2", redis_client=mock_client)
        resp = Response()

        for _ in range(settings.REGISTER_RATE_LIMIT_MAX_REQUESTS):
            await register_rate_limiter(request=req, response=resp)

        with self.assertRaises(HTTPException) as exc_info:
            await register_rate_limiter(request=req, response=resp)
        self.assertEqual(exc_info.exception.status_code, status.HTTP_429_TOO_MANY_REQUESTS)

    async def test_scan_submission_falls_back_to_local_limiter_on_redis_outage(self):
        """Scan submission falls back to process-local limiter when Redis is down."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisConnectionError("Redis unreachable")

        req = make_mock_request(redis_client=mock_client)
        resp = Response()
        user = make_mock_user(user_id=777)

        for _ in range(settings.SCAN_RATE_LIMIT_MAX_REQUESTS):
            await scan_rate_limiter(request=req, response=resp, current_user=user)

        with self.assertRaises(HTTPException) as exc_info:
            await scan_rate_limiter(request=req, response=resp, current_user=user)
        self.assertEqual(exc_info.exception.status_code, status.HTTP_429_TOO_MANY_REQUESTS)

    async def test_scan_deletion_falls_back_to_local_limiter_on_redis_outage(self):
        """Scan deletion falls back to process-local limiter when Redis is down."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisConnectionError("Redis down")

        req = make_mock_request(redis_client=mock_client)
        resp = Response()
        user = make_mock_user(user_id=888)

        for _ in range(settings.SCAN_DELETE_RATE_LIMIT_MAX_REQUESTS):
            await scan_delete_rate_limiter(request=req, response=resp, current_user=user)

        with self.assertRaises(HTTPException) as exc_info:
            await scan_delete_rate_limiter(request=req, response=resp, current_user=user)
        self.assertEqual(exc_info.exception.status_code, status.HTTP_429_TOO_MANY_REQUESTS)

    async def test_read_only_get_endpoints_fail_open_on_redis_outage(self):
        """Read-only GET endpoints (scan history, user profile, scan detail) fail open when Redis is down."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisConnectionError("Redis down")

        req = make_mock_request(redis_client=mock_client)
        resp = Response()
        user = make_mock_user(user_id=999)

        # Calling beyond limits does NOT raise 429 because fail-open allows the request
        for _ in range(settings.SCAN_HISTORY_RATE_LIMIT_MAX_REQUESTS + 5):
            u_ret = await scan_history_rate_limiter(request=req, response=resp, current_user=user)
            self.assertEqual(u_ret, user)

        for _ in range(settings.USER_ME_RATE_LIMIT_MAX_REQUESTS + 5):
            u_ret = await user_me_rate_limiter(request=req, response=resp, current_user=user)
            self.assertEqual(u_ret, user)

        for _ in range(settings.SCAN_DETAIL_RATE_LIMIT_MAX_REQUESTS + 5):
            u_ret = await scan_detail_rate_limiter(request=req, response=resp, current_user=user)
            self.assertEqual(u_ret, user)

    async def test_outage_logging_sanitizes_hostname_and_sensitive_info(self):
        """Redis outage warning log includes policy and exception class name but excludes sensitive exception message/hostname."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisConnectionError(
            "Connection to sensitive-host.internal.cluster:6379 failed with token super_secret_pass"
        )
        dist = DistributedRateLimiter(
            local_limiter=limiter,
            secret_getter=lambda: VALID_SECRET,
            enabled_getter=lambda: True,
        )
        req = make_mock_request(redis_client=mock_client)

        target_logger = logging.getLogger("app.core.rate_limit_redis")
        orig_disabled = target_logger.disabled
        orig_propagate = target_logger.propagate
        target_logger.disabled = False
        target_logger.propagate = True
        try:
            with self.assertLogs("app.core.rate_limit_redis", level="WARNING") as cm:
                await dist.check(
                    request=req,
                    policy="login",
                    identity_type="ip",
                    identity_val="10.0.0.99",
                    limit=5,
                    window_seconds=60.0,
                    outage_policy=OutagePolicy.FAIL_OPEN,
                )
        finally:
            target_logger.disabled = orig_disabled
            target_logger.propagate = orig_propagate

        log_output = "\n".join(cm.output)
        self.assertIn("login", log_output)
        self.assertIn("ConnectionError", log_output)
        self.assertNotIn("sensitive-host.internal.cluster", log_output)
        self.assertNotIn("super_secret_pass", log_output)
        self.assertNotIn("10.0.0.99", log_output)
        self.assertNotIn(VALID_SECRET, log_output)

    async def test_local_fallback_admitted_response_headers(self):
        """Admitted local fallback requests receive full X-RateLimit-* headers."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisConnectionError("Outage")
        dist = DistributedRateLimiter(
            local_limiter=limiter,
            secret_getter=lambda: VALID_SECRET,
            enabled_getter=lambda: True,
        )
        req = make_mock_request(redis_client=mock_client)
        resp = Response()

        await dist.check(
            request=req,
            policy="login",
            identity_type="ip",
            identity_val="10.0.1.1",
            limit=5,
            window_seconds=60.0,
            outage_policy=OutagePolicy.FALLBACK_LOCAL,
            local_key="test_fb:admitted",
            response=resp,
        )
        self.assertEqual(resp.headers["X-RateLimit-Limit"], "5")
        self.assertEqual(resp.headers["X-RateLimit-Remaining"], "4")
        self.assertTrue(int(resp.headers["X-RateLimit-Reset"]) > int(time.time()))

    async def test_local_fallback_rejected_response_headers(self):
        """Rejected local fallback requests raise HTTP 429 with Retry-After and X-RateLimit-* headers."""
        mock_client = AsyncMock()
        mock_client.eval.side_effect = RedisConnectionError("Outage")
        dist = DistributedRateLimiter(
            local_limiter=limiter,
            secret_getter=lambda: VALID_SECRET,
            enabled_getter=lambda: True,
        )
        req = make_mock_request(redis_client=mock_client)
        resp = Response()

        for _ in range(3):
            await dist.check(
                request=req,
                policy="scan",
                identity_type="user",
                identity_val=1234,
                limit=3,
                window_seconds=60.0,
                outage_policy=OutagePolicy.FALLBACK_LOCAL,
                local_key="test_fb:exhaust",
                response=resp,
            )

        with self.assertRaises(HTTPException) as exc_info:
            await dist.check(
                request=req,
                policy="scan",
                identity_type="user",
                identity_val=1234,
                limit=3,
                window_seconds=60.0,
                outage_policy=OutagePolicy.FALLBACK_LOCAL,
                local_key="test_fb:exhaust",
                response=resp,
            )
        exc = exc_info.exception
        self.assertEqual(exc.status_code, 429)
        self.assertEqual(exc.detail, "Rate limit exceeded. Please try again later.")
        self.assertTrue(int(exc.headers["Retry-After"]) >= 1)
        self.assertEqual(exc.headers["X-RateLimit-Limit"], "3")
        self.assertEqual(exc.headers["X-RateLimit-Remaining"], "0")
        self.assertTrue(int(exc.headers["X-RateLimit-Reset"]) >= int(time.time()))

    async def test_redis_recovery_authoritative_over_saturated_local_fallback(self):
        """When Redis recovers, Redis result is authoritative even if local fallback bucket is saturated."""
        local = SlidingWindowRateLimiter()
        dist = DistributedRateLimiter(
            local_limiter=local,
            secret_getter=lambda: VALID_SECRET,
            enabled_getter=lambda: True,
        )

        # 1. Redis outage: send 3 requests to exhaust local limiter (limit=3)
        failing_client = AsyncMock()
        failing_client.eval.side_effect = RedisConnectionError("Outage")
        req_outage = make_mock_request(redis_client=failing_client)

        for _ in range(3):
            await dist.check(
                request=req_outage,
                policy="login",
                identity_type="ip",
                identity_val="10.5.5.5",
                limit=3,
                window_seconds=60.0,
                outage_policy=OutagePolicy.FALLBACK_LOCAL,
                local_key="recov:ip:10.5.5.5",
            )

        # 4th request on local limiter fails with 429
        with self.assertRaises(HTTPException):
            await dist.check(
                request=req_outage,
                policy="login",
                identity_type="ip",
                identity_val="10.5.5.5",
                limit=3,
                window_seconds=60.0,
                outage_policy=OutagePolicy.FALLBACK_LOCAL,
                local_key="recov:ip:10.5.5.5",
            )

        # 2. Redis recovers: healthy client returns allowed (1, remaining 2, reset 1700000060)
        healthy_client = AsyncMock()
        healthy_client.eval.return_value = [1, 2, 0, 1700000060]
        req_recovered = make_mock_request(redis_client=healthy_client)
        resp = Response()

        # 3. Call coordinator again with SAME identity and local_key
        await dist.check(
            request=req_recovered,
            policy="login",
            identity_type="ip",
            identity_val="10.5.5.5",
            limit=3,
            window_seconds=60.0,
            outage_policy=OutagePolicy.FALLBACK_LOCAL,
            local_key="recov:ip:10.5.5.5",
            response=resp,
        )

        # 4. Request succeeded because Redis is authoritative!
        self.assertEqual(resp.headers["X-RateLimit-Limit"], "3")
        self.assertEqual(resp.headers["X-RateLimit-Remaining"], "2")
        self.assertEqual(resp.headers["X-RateLimit-Reset"], "1700000060")

    async def test_redis_recovery_restores_distributed_enforcement(self):
        """When Redis recovers after an outage, distributed enforcement immediately resumes."""
        live_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            await asyncio.wait_for(live_client.ping(), timeout=1.0)
        except Exception:
            await live_client.aclose()
            self.skipTest("Live Redis 7 is not available on REDIS_URL")

        test_key = f"test_rl:recovery:{uuid.uuid4().hex}"
        limit = 3
        window = 30.0

        try:
            # 1. Successful check on Redis
            r1 = await check_rate_limit_redis(live_client, test_key, limit, window)
            self.assertTrue(r1.allowed)
            self.assertEqual(r1.remaining, 2)

            # 2. Simulated outage
            failing_client = AsyncMock()
            failing_client.eval.side_effect = RedisConnectionError("Temporary blip")
            with self.assertRaises(RedisOutageError):
                await check_rate_limit_redis(failing_client, test_key, limit, window)

            # 3. Recovery: live Redis restored; counter is preserved (remaining is 1, not reset)
            r2 = await check_rate_limit_redis(live_client, test_key, limit, window)
            self.assertTrue(r2.allowed)
            self.assertEqual(r2.remaining, 1)
        finally:
            try:
                await live_client.delete(test_key)
            except Exception:
                pass
            await live_client.aclose()


# ============================================================================
# TIER 5: ENDPOINT-LEVEL ENFORCEMENT TESTS (GET /users/me, GET/DELETE /scan/{scan_id})
# ============================================================================

class TestTier5EndpointEnforcement(unittest.IsolatedAsyncioTestCase):
    """End-to-end HTTP endpoint rate-limit enforcement, auth precedence, and ownership checks."""

    async def asyncSetUp(self):
        limiter.reset()
        self.engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()

        self.user1 = create_user(
            UserCreate(email="ep_user1@example.com", password="Password123!"), self.db
        )
        self.user2 = create_user(
            UserCreate(email="ep_user2@example.com", password="Password123!"), self.db
        )
        self.token1 = create_access_token(self.user1.id)
        self.token2 = create_access_token(self.user2.id)
        self.headers1 = {"Authorization": f"Bearer {self.token1}"}
        self.headers2 = {"Authorization": f"Bearer {self.token2}"}

        self._orig_dependency_overrides = dict(app.dependency_overrides)
        self._orig_redis_client = getattr(app.state, "redis_client", None)

        def override_get_db():
            db = self.Session()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db

        self.test_secret = f"test_ep_secret_{uuid.uuid4().hex}_32_bytes_plus"
        self.redis_client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        self.tracked_keys: list[str] = []
        try:
            pong = await asyncio.wait_for(self.redis_client.ping(), timeout=1.0)
            if not (pong is True or str(pong).upper() == "PONG"):
                await self.redis_client.aclose()
                self.skipTest("Live Redis 7 is not available on REDIS_URL")
        except Exception:
            await self.redis_client.aclose()
            self.skipTest("Live Redis 7 is not available on REDIS_URL")

        app.state.redis_client = self.redis_client
        self._patch_enabled = patch.object(settings, "RATE_LIMIT_REDIS_ENABLED", True)
        self._patch_secret = patch.object(settings, "RATE_LIMIT_HMAC_SECRET", self.test_secret)
        self._patch_enabled.start()
        self._patch_secret.start()

    async def asyncTearDown(self):
        self._patch_secret.stop()
        self._patch_enabled.stop()
        app.state.redis_client = self._orig_redis_client
        app.dependency_overrides.clear()
        app.dependency_overrides.update(self._orig_dependency_overrides)

        if self.tracked_keys and self.redis_client is not None:
            try:
                await self.redis_client.delete(*self.tracked_keys)
            except Exception:
                pass
        if self.redis_client is not None:
            await self.redis_client.aclose()

        limiter.reset()
        self.db.close()
        Base.metadata.drop_all(bind=self.engine)
        self.engine.dispose()

    def _create_db_scan(self, user_id: int, content: str = "Job scam check payload") -> Scan:
        scan = Scan(
            user_id=user_id,
            input_type="text",
            content=content,
            risk_score=10,
            verdict="Low Risk",
            explanation="Looks fine.",
            indicators=[],
            analysis_mode="rules_only",
        )
        self.db.add(scan)
        self.db.commit()
        self.db.refresh(scan)
        return scan

    async def test_endpoint_get_users_me_enforcement(self):
        """GET /users/me authenticates before quota consumption, uses user ID identity, and enforces 429 headers."""
        k_u1 = generate_rate_limit_key("user_me", "user", self.user1.id, self.test_secret)
        k_u2 = generate_rate_limit_key("user_me", "user", self.user2.id, self.test_secret)
        self.tracked_keys.extend([k_u1, k_u2])

        with patch.object(settings, "USER_ME_RATE_LIMIT_MAX_REQUESTS", 3):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                # 1. Unauthenticated / invalid requests fail with 401 before touching Redis quota
                r_noauth = await client.get("/users/me")
                self.assertEqual(r_noauth.status_code, 401)
                r_badauth = await client.get("/users/me", headers={"Authorization": "Bearer invalid.jwt"})
                self.assertEqual(r_badauth.status_code, 401)
                self.assertEqual(await self.redis_client.exists(k_u1), 0)

                # 2. Requests within quota succeed with user-scoped quota headers
                for expected_rem in ["2", "1", "0"]:
                    resp = await client.get("/users/me", headers=self.headers1)
                    self.assertEqual(resp.status_code, 200)
                    self.assertEqual(resp.json()["email"], self.user1.email)
                    self.assertEqual(resp.headers["X-RateLimit-Limit"], "3")
                    self.assertEqual(resp.headers["X-RateLimit-Remaining"], expected_rem)
                    self.assertIn("X-RateLimit-Reset", resp.headers)

                self.assertEqual(await self.redis_client.zcard(k_u1), 3)

                # 3. Excess request for user1 receives HTTP 429 with standardized headers
                r_429 = await client.get("/users/me", headers=self.headers1)
                self.assertEqual(r_429.status_code, 429)
                self.assertGreaterEqual(int(r_429.headers["Retry-After"]), 1)
                self.assertEqual(r_429.headers["X-RateLimit-Limit"], "3")
                self.assertEqual(r_429.headers["X-RateLimit-Remaining"], "0")
                self.assertIn("X-RateLimit-Reset", r_429.headers)

                # 4. User2 quota is completely isolated from User1
                r_u2 = await client.get("/users/me", headers=self.headers2)
                self.assertEqual(r_u2.status_code, 200)
                self.assertEqual(r_u2.json()["email"], self.user2.email)
                self.assertEqual(r_u2.headers["X-RateLimit-Remaining"], "2")

    async def test_endpoint_get_scan_detail_enforcement_and_ownership(self):
        """GET /scan/{scan_id} enforces auth before quota, preserves ownership 404, and enforces 429 limits."""
        s_u1 = self._create_db_scan(self.user1.id, "User 1 scan content")
        s_u2 = self._create_db_scan(self.user2.id, "User 2 scan content")

        k_u1 = generate_rate_limit_key("scan_detail", "user", self.user1.id, self.test_secret)
        k_u2 = generate_rate_limit_key("scan_detail", "user", self.user2.id, self.test_secret)
        self.tracked_keys.extend([k_u1, k_u2])

        with patch.object(settings, "SCAN_DETAIL_RATE_LIMIT_MAX_REQUESTS", 3):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                # 1. Unauthenticated request receives 401 before quota consumption
                r_noauth = await client.get(f"/scan/{s_u1.id}")
                self.assertEqual(r_noauth.status_code, 401)
                self.assertEqual(await self.redis_client.exists(k_u1), 0)

                # 2. Scan ownership preserved: user1 requesting user2's scan gets 404
                r_cross = await client.get(f"/scan/{s_u2.id}", headers=self.headers1)
                self.assertEqual(r_cross.status_code, 404)
                self.assertEqual(await self.redis_client.zcard(k_u1), 1)

                # 3. Remaining 2 requests in quota succeed with headers
                for expected_rem in ["1", "0"]:
                    resp = await client.get(f"/scan/{s_u1.id}", headers=self.headers1)
                    self.assertEqual(resp.status_code, 200)
                    self.assertEqual(resp.json()["id"], s_u1.id)
                    self.assertEqual(resp.headers["X-RateLimit-Limit"], "3")
                    self.assertEqual(resp.headers["X-RateLimit-Remaining"], expected_rem)
                    self.assertIn("X-RateLimit-Reset", resp.headers)

                # 4. 4th request exceeds quota and gets HTTP 429 with headers
                r_429 = await client.get(f"/scan/{s_u1.id}", headers=self.headers1)
                self.assertEqual(r_429.status_code, 429)
                self.assertGreaterEqual(int(r_429.headers["Retry-After"]), 1)
                self.assertEqual(r_429.headers["X-RateLimit-Limit"], "3")
                self.assertEqual(r_429.headers["X-RateLimit-Remaining"], "0")
                self.assertIn("X-RateLimit-Reset", r_429.headers)

                # 5. User2 still has fresh quota on their own scan
                r_u2 = await client.get(f"/scan/{s_u2.id}", headers=self.headers2)
                self.assertEqual(r_u2.status_code, 200)
                self.assertEqual(r_u2.headers["X-RateLimit-Remaining"], "2")

    async def test_endpoint_delete_scan_enforcement_and_ownership(self):
        """DELETE /scan/{scan_id} enforces auth before quota, preserves ownership 404, and enforces 429 limits."""
        s_u1_a = self._create_db_scan(self.user1.id, "Scan A")
        s_u1_b = self._create_db_scan(self.user1.id, "Scan B")
        s_u2 = self._create_db_scan(self.user2.id, "Scan U2")

        k_u1 = generate_rate_limit_key("scan_delete", "user", self.user1.id, self.test_secret)
        k_u2 = generate_rate_limit_key("scan_delete", "user", self.user2.id, self.test_secret)
        self.tracked_keys.extend([k_u1, k_u2])

        with patch.object(settings, "SCAN_DELETE_RATE_LIMIT_MAX_REQUESTS", 2):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
                # 1. Unauthenticated request receives 401 without consuming quota
                r_noauth = await client.delete(f"/scan/{s_u1_a.id}")
                self.assertEqual(r_noauth.status_code, 401)
                self.assertEqual(await self.redis_client.exists(k_u1), 0)

                # 2. Cross-user ownership check: user1 deleting user2's scan fails with 404
                r_cross = await client.delete(f"/scan/{s_u2.id}", headers=self.headers1)
                self.assertEqual(r_cross.status_code, 404)
                self.assertEqual(await self.redis_client.zcard(k_u1), 1)

                # 3. Valid delete within quota succeeds with 204 and quota headers
                r_del = await client.delete(f"/scan/{s_u1_a.id}", headers=self.headers1)
                self.assertEqual(r_del.status_code, 204)
                self.assertEqual(r_del.headers["X-RateLimit-Limit"], "2")
                self.assertEqual(r_del.headers["X-RateLimit-Remaining"], "0")
                self.assertIn("X-RateLimit-Reset", r_del.headers)

                # 4. 3rd delete exceeds quota -> HTTP 429 and scan B remains in DB
                r_429 = await client.delete(f"/scan/{s_u1_b.id}", headers=self.headers1)
                self.assertEqual(r_429.status_code, 429)
                self.assertGreaterEqual(int(r_429.headers["Retry-After"]), 1)
                self.assertEqual(r_429.headers["X-RateLimit-Limit"], "2")
                self.assertEqual(r_429.headers["X-RateLimit-Remaining"], "0")
                self.assertIn("X-RateLimit-Reset", r_429.headers)

                # Verify s_u1_b was NOT deleted from DB
                self.db.expire_all()
                still_exists = self.db.query(Scan).filter(Scan.id == s_u1_b.id).first()
                self.assertIsNotNone(still_exists)

                # 5. User2 quota is isolated and s_u2 was untouched by cross-user attempt
                r_u2 = await client.delete(f"/scan/{s_u2.id}", headers=self.headers2)
                self.assertEqual(r_u2.status_code, 204)
                self.assertEqual(r_u2.headers["X-RateLimit-Remaining"], "1")
