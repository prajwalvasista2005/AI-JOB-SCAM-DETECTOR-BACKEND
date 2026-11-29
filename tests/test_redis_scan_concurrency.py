"""
Phase 4.5 Stage 3: Comprehensive Test Suite for Redis-Backed Global Scan Concurrency.
Tiers:
  Tier 1: Config & Pydantic validation (SCAN_LEASE_TTL_SECONDS, safety margin, production guard),
          error/status classification, InvariantViolationRegistry, cancellation safety, renewal & teardown.
  Tier 2: Live Redis integration (Lua acquire/renew/release, server TIME pruning, ownership loss,
          key isolation S3-CFG-ISO-01, server-side acquire timeout recovery S3-ACQ-TO-01).
  Tier 3: FastAPI dependency & endpoint integration (auth & rate limit before global admission,
          fail-closed HTTP 503 on Redis outage, cancellation before worker acceptance).
  Tier 4: Multi-process Uvicorn integration (Test A S3-INT-4W-01: uvicorn --workers 4;
          Test B S3-INT-4P-01: 4 independent single-worker processes on dedicated ports).
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone, timedelta
import json
import logging
import math
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from typing import Any, Optional
import unittest
from unittest.mock import AsyncMock, MagicMock, patch
import uuid

from fastapi import HTTPException, Request, status
import httpx
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError
import redis
import redis.asyncio as aioredis
from redis.exceptions import (
    ConnectionError as RedisConnectionError,
    ResponseError,
    TimeoutError as RedisTimeoutError,
)
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import create_access_token
from app.core.config import Settings, settings
from app.core.database import Base
from app.core.dependencies import get_db
from app.core.rate_limit import distributed_limiter, limiter, scan_admission_control
from app.core.scan_concurrency_redis import (
    AcquireOutcome,
    CleanupStatus,
    LUA_ACQUIRE_LEASE,
    LUA_RELEASE_LEASE,
    LUA_RENEW_LEASE,
    LeaseSaturatedError,
    RedisConcurrencyOutageError,
    RedisScanAdmissionSlot,
    SlotState,
    acquire_lease_redis,
    enter_redis_scan_slot,
    invariant_violations,
)
from app.main import app as production_app
from app.models.scan import Scan
from app.models.user import User

VALID_HMAC_SECRET = "test_rate_limit_hmac_secret_minimum_32_bytes_safe"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _get_live_redis_sync(url: Optional[str] = None) -> Optional[redis.Redis]:
    target = url or settings.REDIS_URL
    client = redis.Redis.from_url(target, decode_responses=True, socket_connect_timeout=1.0, socket_timeout=1.0)
    try:
        if client.ping():
            return client
    except Exception:
        client.close()
        return None
    client.close()
    return None


def build_stage3_test_app():
    """
    Test-only ASGI factory invoked exclusively by child Uvicorn workers during Stage 3
    multi-process integration tests. Zero production code hooks are used.
    Reads coordination keys and SQLite DB path from test-only environment variables.
    """
    import app.services.scan_services as scan_services_mod

    startup_pids_key = os.environ["STAGE3_TEST_STARTUP_PIDS_KEY"]
    entered_key = os.environ["STAGE3_TEST_ENTERED_KEY"]
    release_key = os.environ["STAGE3_TEST_RELEASE_KEY"]
    sqlite_path = os.environ["STAGE3_TEST_SQLITE_PATH"]

    # Configure per-process SQLite engine with generous busy timeout and WAL support
    worker_engine = create_engine(
        f"sqlite:///{sqlite_path}",
        connect_args={"check_same_thread": False, "timeout": 30.0},
    )
    WorkerSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=worker_engine)

    def override_get_db():
        db = WorkerSessionLocal()
        try:
            yield db
        finally:
            db.close()

    production_app.dependency_overrides[get_db] = override_get_db

    # Patch external Gemini network call strictly inside the test worker process
    def barrier_analyze_job_content(text_content: str) -> dict[str, Any]:
        pid = os.getpid()
        token = f"{pid}:{uuid.uuid4().hex}"
        r = redis.Redis.from_url(
            settings.REDIS_URL,
            decode_responses=True,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
        )
        try:
            r.sadd(entered_key, token)
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if r.get(release_key) == "1":
                    break
                time.sleep(0.025)
        finally:
            r.close()

        return {
            "risk_score": 15,
            "explanation": "Stage 3 multi-process test deterministic stub response.",
            "indicators": ["test_stub"],
            "job_details": None,
        }

    scan_services_mod.analyze_job_content = barrier_analyze_job_content

    orig_lifespan = production_app.router.lifespan_context

    @asynccontextmanager
    async def test_wrapped_lifespan(app_instance):
        async with orig_lifespan(app_instance) as state:
            rc = getattr(app_instance.state, "redis_client", None)
            if rc is not None:
                server_info = await rc.info("server")
                client_info = await rc.client_info()
                record = json.dumps(
                    {
                        "pid": os.getpid(),
                        "redis_run_id": str(server_info["run_id"]),
                        "redis_db": int(client_info.get("db", 0)),
                        "concurrency_key": settings.SCAN_CONCURRENCY_REDIS_KEY,
                    },
                    sort_keys=True,
                )
                await rc.sadd(startup_pids_key, record)
            yield state
        worker_engine.dispose()

    production_app.router.lifespan_context = test_wrapped_lifespan
    return production_app


# ============================================================================
# TIER 1: UNIT TESTS (CONFIG, SAFETY INVARIANTS, CANCELLATION, TEARDOWN)
# ============================================================================

class TestTier1ScanConcurrencyConfigAndPrimitives(unittest.TestCase):
    """Unit tests for normalized SCAN_LEASE_TTL_SECONDS, validation, and registries."""

    def test_scan_concurrency_settings_defaults_and_custom_valid(self):
        s_default = Settings(
            DATABASE_URL="sqlite:///:memory:",
            SECRET_KEY="s",
            GEMINI_API_KEY="k",
        )
        self.assertFalse(s_default.SCAN_CONCURRENCY_REDIS_ENABLED)
        self.assertEqual(s_default.SCAN_CONCURRENCY_REDIS_KEY, "scan:concurrency:leases")
        self.assertEqual(s_default.SCAN_LEASE_TTL_SECONDS, 30.0)
        self.assertEqual(s_default.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS, 10.0)

        s_custom = Settings(
            DATABASE_URL="sqlite:///:memory:",
            SECRET_KEY="s",
            GEMINI_API_KEY="k",
            SCAN_CONCURRENCY_REDIS_ENABLED=True,
            SCAN_CONCURRENCY_REDIS_KEY="staging:scan:concurrency:leases",
            SCAN_MAX_CONCURRENCY=12,
            SCAN_CONCURRENCY_TIMEOUT_SECONDS=0.0,
            SCAN_LEASE_TTL_SECONDS=25.0,
            SCAN_LEASE_RENEWAL_INTERVAL_SECONDS=8.0,
        )
        self.assertTrue(s_custom.SCAN_CONCURRENCY_REDIS_ENABLED)
        self.assertEqual(s_custom.SCAN_CONCURRENCY_REDIS_KEY, "staging:scan:concurrency:leases")
        self.assertEqual(s_custom.SCAN_LEASE_TTL_SECONDS, 25.0)
        self.assertEqual(s_custom.SCAN_CONCURRENCY_TIMEOUT_SECONDS, 0.0)

    def test_scan_lease_safety_margin_enforced(self):
        # 2 * 10.0 + 2.0 + 2.0 = 24.0; setting 23.9 must fail validation.
        with self.assertRaises(ValidationError) as exc:
            Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY="s",
                GEMINI_API_KEY="k",
                SCAN_LEASE_TTL_SECONDS=23.9,
                SCAN_LEASE_RENEWAL_INTERVAL_SECONDS=10.0,
                REDIS_CONNECT_TIMEOUT_SECONDS=2.0,
                REDIS_SOCKET_TIMEOUT_SECONDS=2.0,
            )
        self.assertIn("SCAN_LEASE_TTL_SECONDS", str(exc.exception))

    def test_production_env_concurrency_guard(self):
        # Omitted SCAN_CONCURRENCY_REDIS_ENABLED auto-enables in production
        s_prod = Settings(
            DATABASE_URL="sqlite:///:memory:",
            SECRET_KEY=VALID_HMAC_SECRET,
            GEMINI_API_KEY="k",
            ENVIRONMENT="production",
            RATE_LIMIT_REDIS_ENABLED=True,
            RATE_LIMIT_HMAC_SECRET=VALID_HMAC_SECRET,
        )
        self.assertTrue(s_prod.SCAN_CONCURRENCY_REDIS_ENABLED)

        # Explicitly disabling in production must raise ValidationError
        with self.assertRaises(ValidationError) as exc:
            Settings(
                DATABASE_URL="sqlite:///:memory:",
                SECRET_KEY=VALID_HMAC_SECRET,
                GEMINI_API_KEY="k",
                ENVIRONMENT="prod",
                RATE_LIMIT_REDIS_ENABLED=True,
                RATE_LIMIT_HMAC_SECRET=VALID_HMAC_SECRET,
                SCAN_CONCURRENCY_REDIS_ENABLED=False,
            )
        self.assertIn("SCAN_CONCURRENCY_REDIS_ENABLED=True", str(exc.exception))

    def test_invalid_scan_concurrency_booleans_and_keys_rejected(self):
        for bad_kwargs in [
            {"SCAN_MAX_CONCURRENCY": 0},
            {"SCAN_MAX_CONCURRENCY": True},
            {"SCAN_CONCURRENCY_TIMEOUT_SECONDS": -0.1},
            {"SCAN_CONCURRENCY_TIMEOUT_SECONDS": True},
            {"SCAN_LEASE_TTL_SECONDS": False},
            {"SCAN_LEASE_TTL_SECONDS": 0.0},
            {"SCAN_LEASE_RENEWAL_INTERVAL_SECONDS": float("inf")},
            {"SCAN_CONCURRENCY_REDIS_KEY": "   "},
        ]:
            with self.subTest(bad_kwargs=bad_kwargs):
                with self.assertRaises(ValidationError):
                    Settings(
                        DATABASE_URL="sqlite:///:memory:",
                        SECRET_KEY="s",
                        GEMINI_API_KEY="k",
                        **bad_kwargs,
                    )

    def test_invariant_violation_registry_records_and_resets(self):
        invariant_violations.reset()
        rec = invariant_violations.record(
            kind="lease_ownership_lost",
            phase="renewal",
            detail="sanitized diagnostic",
        )
        self.assertEqual(rec.kind, "lease_ownership_lost")
        self.assertEqual(invariant_violations.total_count, 1)
        self.assertEqual(len(invariant_violations.snapshot()), 1)
        invariant_violations.reset()
        self.assertEqual(invariant_violations.total_count, 0)


class TestTier1CancellationAndCleanupContracts(unittest.IsolatedAsyncioTestCase):
    """Unit tests covering cancellation safety, renewal errors, and bounded cleanup settlement."""

    async def asyncSetUp(self):
        invariant_violations.reset()

    async def asyncTearDown(self):
        invariant_violations.reset()

    async def test_acquire_cancelled_after_server_grant_releases_confirmed_lease(self):
        eval_started = asyncio.Event()
        release_calls: list[tuple[Any, ...]] = []

        async def mock_eval(script, numkeys, *args):
            if script == LUA_ACQUIRE_LEASE:
                eval_started.set()
                await asyncio.sleep(0.05)
                return [1, 1, 9999999999999]
            if script == LUA_RELEASE_LEASE:
                release_calls.append((numkeys, *args))
                return [1, 0]
            raise AssertionError("Unexpected script")

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)

        task = asyncio.create_task(
            acquire_lease_redis(
                redis_client=mock_client,
                key="scan:concurrency:test",
                limit=10,
                ttl_seconds=30.0,
                timeout_seconds=1.0,
            )
        )
        await eval_started.wait()
        task.cancel()

        with self.assertRaises(asyncio.CancelledError):
            await task

        self.assertEqual(len(release_calls), 1)
        self.assertEqual(release_calls[0][1], "scan:concurrency:test")

    async def test_acquire_cancelled_while_unresolved_does_not_issue_premature_zrem(self):
        eval_started = asyncio.Event()
        release_calls: list[Any] = []

        async def mock_eval(script, numkeys, *args):
            if script == LUA_ACQUIRE_LEASE:
                eval_started.set()
                await asyncio.sleep(5.0)
                return [1, 1, 9999999999999]
            if script == LUA_RELEASE_LEASE:
                release_calls.append(args)
                return [1, 0]
            return [1, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)

        with patch.object(settings, "REDIS_SOCKET_TIMEOUT_SECONDS", 0.05):
            task = asyncio.create_task(
                acquire_lease_redis(
                    redis_client=mock_client,
                    key="scan:concurrency:test",
                    limit=10,
                    ttl_seconds=30.0,
                    timeout_seconds=1.0,
                )
            )
            await eval_started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

        # Crucial invariant: never send ZREM when LUA_ACQUIRE_LEASE did not resolve!
        self.assertEqual(len(release_calls), 0)
        self.assertTrue(any(r.kind == "acquire_unresolved_on_cancel" for r in invariant_violations.snapshot()))

    async def test_renewal_ownership_loss_recorded_and_surfaced_on_cleanup(self):
        async def mock_eval(script, numkeys, *args):
            if script == LUA_RENEW_LEASE:
                return [0, 0]  # Ownership lost
            if script == LUA_RELEASE_LEASE:
                return [0, 0]
            return [1, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)
        loop = asyncio.get_running_loop()

        slot = RedisScanAdmissionSlot(
            loop=loop,
            redis_client=mock_client,
            key="scan:concurrency:test",
            lease_id="lease-abc",
            lease_ttl_seconds=2.0,
            renewal_interval_seconds=0.03,
        )
        slot.start_renewal()
        await asyncio.sleep(0.1)

        self.assertTrue(slot.ownership_lost)
        self.assertTrue(any(r.kind == "lease_ownership_lost" for r in invariant_violations.snapshot()))

        status_res = await slot.aclose_and_cleanup()
        self.assertEqual(status_res, CleanupStatus.UNCERTAIN_RENEWAL_FAILED)

    async def test_teardown_phase2_cancelled_cleanup_classified_uncertain_never_success(self):
        release_started = asyncio.Event()
        release_gate = asyncio.Event()

        async def mock_eval(script, numkeys, *args):
            if script == LUA_RELEASE_LEASE:
                release_started.set()
                while not release_gate.is_set():
                    try:
                        await asyncio.wait_for(release_gate.wait(), timeout=2.0)
                    except asyncio.CancelledError:
                        # Deliberately cancellation-resistant until release_gate opens
                        continue
                return [1, 0]
            return [1, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)
        loop = asyncio.get_running_loop()

        slot = RedisScanAdmissionSlot(
            loop=loop,
            redis_client=mock_client,
            key="scan:concurrency:test",
            lease_id="lease-stuck",
            lease_ttl_seconds=30.0,
            renewal_interval_seconds=10.0,
        )
        try:
            with patch(
                "app.core.scan_concurrency_redis._compute_socket_bound_wait", return_value=0.5
            ), patch(
                "app.core.scan_concurrency_redis._PHASE1_TEARDOWN_BUFFER_SECONDS", -0.45
            ), patch(
                "app.core.scan_concurrency_redis._TASK_CANCEL_DRAIN_TIMEOUT_SECONDS", 0.05
            ), patch(
                "app.core.scan_concurrency_redis._PHASE2_CLEANUP_DRAIN_TIMEOUT_SECONDS", 0.15
            ):
                status_res = await slot.aclose_and_cleanup()

            self.assertTrue(release_started.is_set())
            self.assertEqual(status_res, CleanupStatus.UNCERTAIN_CANCELLED)
            self.assertGreaterEqual(invariant_violations.active_undrained_count, 1)
            kinds = [r.kind for r in invariant_violations.snapshot()]
            self.assertIn("cleanup_uncertain_cancelled", kinds)
            self.assertIn("release_task_undrained", kinds)
        finally:
            release_gate.set()
            await asyncio.sleep(0.05)
            self.assertEqual(invariant_violations.active_undrained_count, 0)

    async def test_undrained_task_normal_completion_removes_registry_handle(self):
        gate = asyncio.Event()
        task = asyncio.create_task(gate.wait())
        await asyncio.sleep(0)

        rec = invariant_violations.register_undrained_task(
            task,
            kind="test_undrained",
            phase="cleanup",
            detail="slow subtask",
        )
        self.assertEqual(rec.kind, "test_undrained")
        self.assertEqual(invariant_violations.active_undrained_count, 1)

        gate.set()
        await asyncio.sleep(0.03)
        self.assertEqual(invariant_violations.active_undrained_count, 0)
        self.assertFalse(
            any(r.kind.endswith("_late_exception") for r in invariant_violations.snapshot())
        )

    async def test_undrained_task_late_exception_retrieved_and_recorded_without_warning(self):
        import gc

        loop = asyncio.get_running_loop()
        orig_handler = loop.get_exception_handler()
        loop_errors: list[dict[str, Any]] = []

        def _capture_handler(_loop, context):
            loop_errors.append(context)

        loop.set_exception_handler(_capture_handler)
        try:
            gate = asyncio.Event()

            async def _late_fail():
                await gate.wait()
                raise RuntimeError("late-boom")

            task = asyncio.create_task(_late_fail())
            await asyncio.sleep(0)

            invariant_violations.register_undrained_task(
                task,
                kind="test_undrained",
                phase="cleanup",
                detail="failing slow subtask",
            )
            self.assertEqual(invariant_violations.active_undrained_count, 1)

            gate.set()
            await asyncio.sleep(0.03)
            del task
            gc.collect()
            await asyncio.sleep(0)

            self.assertEqual(invariant_violations.active_undrained_count, 0)
            self.assertTrue(
                any(
                    r.kind == "test_undrained_late_exception" and "RuntimeError" in r.detail
                    for r in invariant_violations.snapshot()
                )
            )
            self.assertEqual(loop_errors, [])
        finally:
            loop.set_exception_handler(orig_handler)

    async def test_renewal_cancelled_lua_undrained_records_renewal_phase_and_settles(self):
        renew_started = asyncio.Event()
        renew_gate = asyncio.Event()

        async def mock_eval(script, numkeys, *args):
            if script == LUA_RENEW_LEASE:
                renew_started.set()
                while not renew_gate.is_set():
                    try:
                        await asyncio.wait_for(renew_gate.wait(), timeout=2.0)
                    except asyncio.CancelledError:
                        continue
                return [1, 1]
            if script == LUA_RELEASE_LEASE:
                return [1, 0]
            return [1, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)
        loop = asyncio.get_running_loop()

        slot = RedisScanAdmissionSlot(
            loop=loop,
            redis_client=mock_client,
            key="scan:concurrency:test",
            lease_id="lease-renew-undrained",
            lease_ttl_seconds=30.0,
            renewal_interval_seconds=0.02,
        )
        slot.start_renewal()
        try:
            await renew_started.wait()
            with patch(
                "app.core.scan_concurrency_redis._RENEWAL_DRAIN_TIMEOUT_SECONDS", 0.03
            ), patch(
                "app.core.scan_concurrency_redis._TASK_CANCEL_DRAIN_TIMEOUT_SECONDS", 0.05
            ):
                status_res = await slot.aclose_and_cleanup()

            self.assertEqual(status_res, CleanupStatus.RELEASED)
            snaps = invariant_violations.snapshot()
            self.assertTrue(
                any(r.kind == "renewal_task_undrained" and r.phase == "renewal" for r in snaps)
            )
            self.assertFalse(any(r.kind == "acquire_task_undrained" for r in snaps))
            self.assertGreaterEqual(invariant_violations.active_undrained_count, 1)
        finally:
            renew_gate.set()
            await asyncio.sleep(0.05)
            self.assertEqual(invariant_violations.active_undrained_count, 0)

    async def test_renewal_unexpected_non_redis_exception_marks_uncertain_renewal_failed(self):
        async def mock_eval(script, numkeys, *args):
            if script == LUA_RENEW_LEASE:
                raise ValueError("unexpected Lua output")
            if script == LUA_RELEASE_LEASE:
                return [0, 0]
            return [1, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)
        loop = asyncio.get_running_loop()

        slot = RedisScanAdmissionSlot(
            loop=loop,
            redis_client=mock_client,
            key="scan:concurrency:test",
            lease_id="lease-unexpected-exc",
            lease_ttl_seconds=2.0,
            renewal_interval_seconds=0.02,
        )
        slot.start_renewal()
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline and not slot._renewal_task.done():
            await asyncio.sleep(0.01)
        self.assertTrue(slot._renewal_task.done())

        status_res = await slot.aclose_and_cleanup()
        self.assertEqual(status_res, CleanupStatus.UNCERTAIN_RENEWAL_FAILED)
        snaps = invariant_violations.snapshot()
        self.assertTrue(
            any(r.kind == "renewal_unexpected_exception" and "ValueError" in r.detail for r in snaps)
        )
        self.assertTrue(any(r.kind == "renewal_task_exception_observed" for r in snaps))

    async def test_renewal_transient_redis_outage_recovers_without_losing_ownership(self):
        renew_calls = 0
        recovered = asyncio.Event()

        async def mock_eval(script, numkeys, *args):
            nonlocal renew_calls
            if script == LUA_RENEW_LEASE:
                renew_calls += 1
                if renew_calls == 1:
                    raise RedisConnectionError("transient Redis blip")
                recovered.set()
                return [1, 1]
            if script == LUA_RELEASE_LEASE:
                return [1, 0]
            return [1, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)
        loop = asyncio.get_running_loop()

        slot = RedisScanAdmissionSlot(
            loop=loop,
            redis_client=mock_client,
            key="scan:concurrency:test",
            lease_id="lease-transient",
            lease_ttl_seconds=2.0,
            renewal_interval_seconds=0.02,
        )
        slot.start_renewal()
        await asyncio.wait_for(recovered.wait(), timeout=1.0)
        self.assertFalse(slot.ownership_lost)
        self.assertTrue(
            any(r.kind == "renewal_redis_outage" for r in invariant_violations.snapshot())
        )

        status_res = await slot.aclose_and_cleanup()
        self.assertEqual(status_res, CleanupStatus.RELEASED)

    async def test_outer_cancelled_error_propagates_after_bounded_cleanup(self):
        release_started = asyncio.Event()
        release_completed = False

        async def mock_eval(script, numkeys, *args):
            nonlocal release_completed
            if script == LUA_RELEASE_LEASE:
                release_started.set()
                await asyncio.sleep(0.05)
                release_completed = True
                return [1, 0]
            return [1, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)
        loop = asyncio.get_running_loop()

        slot = RedisScanAdmissionSlot(
            loop=loop,
            redis_client=mock_client,
            key="scan:concurrency:test",
            lease_id="lease-outer-cancel",
            lease_ttl_seconds=30.0,
            renewal_interval_seconds=10.0,
        )
        t = asyncio.create_task(slot.aclose_and_cleanup())
        await release_started.wait()
        t.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await t
        self.assertTrue(release_completed)
        self.assertEqual(slot.cleanup_status, CleanupStatus.RELEASED)

    async def test_acquire_cancelled_before_lua_executes_never_sends_speculative_zrem(self):
        acquire_calls = 0
        release_calls: list[Any] = []

        async def mock_eval(script, numkeys, *args):
            nonlocal acquire_calls
            if script == LUA_ACQUIRE_LEASE:
                acquire_calls += 1
                return [0, 10, 0]
            if script == LUA_RELEASE_LEASE:
                release_calls.append(args)
                return [1, 0]
            return [0, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)

        with patch("app.core.scan_concurrency_redis.random.uniform", return_value=0.5):
            acq_task = asyncio.create_task(
                acquire_lease_redis(
                    redis_client=mock_client,
                    key="scan:concurrency:test",
                    limit=10,
                    ttl_seconds=30.0,
                    timeout_seconds=1.0,
                )
            )
            # First poll returns saturated and enters inter-poll sleep(0.5) BEFORE 2nd LUA call
            await asyncio.sleep(0.05)
            self.assertEqual(acquire_calls, 1)
            acq_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await acq_task

        self.assertEqual(acquire_calls, 1)
        self.assertEqual(len(release_calls), 0)

    async def test_acquire_positive_timeout_polls_and_succeeds_after_slot_frees(self):
        acquire_calls = 0

        async def mock_eval(script, numkeys, *args):
            nonlocal acquire_calls
            if script == LUA_ACQUIRE_LEASE:
                acquire_calls += 1
                if acquire_calls == 1:
                    return [0, 10, 0]
                return [1, 10, 9999999999999]
            return [0, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)

        with patch("app.core.scan_concurrency_redis._ACQUIRE_POLL_MIN_SECONDS", 0.01), patch(
            "app.core.scan_concurrency_redis._ACQUIRE_POLL_MAX_SECONDS", 0.02
        ):
            res = await acquire_lease_redis(
                redis_client=mock_client,
                key="scan:concurrency:test",
                limit=10,
                ttl_seconds=30.0,
                timeout_seconds=0.5,
            )
            self.assertEqual(res.outcome, AcquireOutcome.ACQUIRED)
            self.assertIsNotNone(res.lease_id)
            self.assertEqual(acquire_calls, 2)

            # Exhausting timeout while saturated returns REJECTED_SATURATED
            acquire_calls = 0
            mock_client.eval = AsyncMock(return_value=[0, 10, 0])
            res2 = await acquire_lease_redis(
                redis_client=mock_client,
                key="scan:concurrency:test",
                limit=10,
                ttl_seconds=30.0,
                timeout_seconds=0.05,
            )
            self.assertEqual(res2.outcome, AcquireOutcome.REJECTED_SATURATED)
            self.assertGreaterEqual(mock_client.eval.await_count, 2)


# ============================================================================
# TIER 2: LIVE REDIS INTEGRATION TESTS
# ============================================================================

def _sanitize_for_json(obj):
    """Recursively converts structures to JSON-serializable types, rejecting non-finite floats."""
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else str(obj)
    if isinstance(obj, (list, tuple, set)):
        return [_sanitize_for_json(item) for item in obj]
    if isinstance(obj, dict):
        return {str(k): _sanitize_for_json(v) for k, v in obj.items()}
    if isinstance(obj, BaseException):
        return f"{type(obj).__name__}: {obj}"
    return str(obj)


def _build_diagnostic_summary(diag_telemetry):
    """Safely builds and writes JSON report and prints structured diagnostic text."""
    try:
        sanitized = _sanitize_for_json(diag_telemetry)
        report_json = json.dumps(sanitized, indent=2, allow_nan=False)
        out_path = Path("diagnostics") / "diagnostic_test_s3_acq_to_01.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report_json, encoding="utf-8")
        print(f"\n[DIAGNOSTIC TELEMETRY CAPTURED] Wrote {len(report_json)} bytes to {out_path.resolve()}")
    except Exception as ser_err:
        print(f"\n[DIAGNOSTIC ERROR] Failed to serialize telemetry: {ser_err}")


class TestTier2LiveRedisScanConcurrency(unittest.IsolatedAsyncioTestCase):
    """Integration tests against live Redis validating Lua leases, isolation, and timeout recovery."""

    async def asyncSetUp(self):
        invariant_violations.reset()
        self.tracked_keys: list[str] = []
        self.client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            pong = await asyncio.wait_for(self.client.ping(), timeout=1.0)
            if not (pong is True or str(pong).upper() == "PONG"):
                self.skipTest("Live Redis is not available on REDIS_URL")
        except Exception:
            await self.client.aclose()
            self.client = None
            self.skipTest("Live Redis is not available on REDIS_URL")

    async def asyncTearDown(self):
        invariant_violations.reset()
        if self.client is not None:
            if self.tracked_keys:
                try:
                    await self.client.delete(*self.tracked_keys)
                except Exception as exc:
                    logging.getLogger(__name__).warning(
                        "Failed to delete tracked keys in asyncTearDown: %s", exc
                    )
            await self.client.aclose()

    def make_key(self, suffix: str) -> str:
        k = f"test_scan_conc:{uuid.uuid4().hex[:8]}:{suffix}"
        self.tracked_keys.append(k)
        return k

    async def test_lua_acquire_renew_release_and_expiry_pruning(self):
        key = self.make_key("basic")
        r1 = await acquire_lease_redis(self.client, key, limit=2, ttl_seconds=2.0, timeout_seconds=0.0)
        self.assertEqual(r1.outcome, AcquireOutcome.ACQUIRED)
        r2 = await acquire_lease_redis(self.client, key, limit=2, ttl_seconds=2.0, timeout_seconds=0.0)
        self.assertEqual(r2.outcome, AcquireOutcome.ACQUIRED)
        r3 = await acquire_lease_redis(self.client, key, limit=2, ttl_seconds=2.0, timeout_seconds=0.0)
        self.assertEqual(r3.outcome, AcquireOutcome.REJECTED_SATURATED)
        self.assertEqual(await self.client.zcard(key), 2)

        # Renew r1
        renewed = await self.client.eval(LUA_RENEW_LEASE, 1, key, r1.lease_id, 5000, 20)
        self.assertEqual(int(renewed[0]), 1)

        # Release r1 and r2
        rel1 = await self.client.eval(LUA_RELEASE_LEASE, 1, key, r1.lease_id)
        rel2 = await self.client.eval(LUA_RELEASE_LEASE, 1, key, r2.lease_id)
        self.assertEqual(int(rel1[0]), 1)
        self.assertEqual(int(rel2[0]), 1)
        self.assertEqual(await self.client.zcard(key), 0)

    async def test_s3_cfg_iso_01_environment_concurrency_key_isolation(self):
        """S3-CFG-ISO-01: Distinct SCAN_CONCURRENCY_REDIS_KEY values isolate environments sharing one Redis DB."""
        staging_key = self.make_key("staging")
        prod_key = self.make_key("prod")

        # Saturate staging key with limit=2
        s1 = await acquire_lease_redis(self.client, staging_key, limit=2, ttl_seconds=10.0, timeout_seconds=0.0)
        s2 = await acquire_lease_redis(self.client, staging_key, limit=2, ttl_seconds=10.0, timeout_seconds=0.0)
        s3 = await acquire_lease_redis(self.client, staging_key, limit=2, ttl_seconds=10.0, timeout_seconds=0.0)
        self.assertEqual(s1.outcome, AcquireOutcome.ACQUIRED)
        self.assertEqual(s2.outcome, AcquireOutcome.ACQUIRED)
        self.assertEqual(s3.outcome, AcquireOutcome.REJECTED_SATURATED)

        # Production key remains completely isolated and uncontended
        p1 = await acquire_lease_redis(self.client, prod_key, limit=2, ttl_seconds=10.0, timeout_seconds=0.0)
        self.assertEqual(p1.outcome, AcquireOutcome.ACQUIRED)
        self.assertEqual(await self.client.zcard(staging_key), 2)
        self.assertEqual(await self.client.zcard(prod_key), 1)

    async def test_s3_acq_to_01_acquire_timeout_after_server_execution_fails_closed_and_recovers(self):
        """
        S3-ACQ-TO-01: Normal RedisTimeoutError after LUA_ACQUIRE_LEASE executed server-side
        fails closed with HTTP 503, runs NO scan, starts NO renewal task, emits sanitized log,
        and recovers full capacity automatically once SCAN_LEASE_TTL_SECONDS expires.
        """
        key = self.make_key("acq_timeout_recovery")
        short_ttl = 1.6  # > 2 * 0.2 + 0.5 + 0.5 = 1.4

        # In-memory DB + seeded user
        engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(bind=engine)
        LocalSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        db = LocalSession()
        user = User(id=1, email="acqto01@example.com", password_hash="dummy")
        db.add(user)
        db.commit()
        db.close()

        token = create_access_token(1)
        headers = {"Authorization": f"Bearer {token}"}

        def _override_db():
            s = LocalSession()
            try:
                yield s
            finally:
                s.close()

        diag_telemetry = {
            "test_redis_key": key,
            "configured_short_ttl_sec": short_ttl,
            "expected_ttl_ms": int(short_ttl * 1000),
            "configured_sleep_sec": short_ttl + 0.25,
            "lua_acquire_calls": 0,
            "lua_release_calls": 0,
            "timeouts_attempted": 0,
            "timeouts_injected": 0,
            "eval_exceptions": [],
            "acquire_calls_detail": [],
            "release_results": [],
            "t1_req1_dispatch_host_monotonic": None,
            "t3_pre_req2_redis_ms": None,
            "t3_pre_req2_host_monotonic": None,
            "t3_pre_req2_zset_dump": [],
            "host_ms_between_probes": None,
            "redis_ms_between_probes": None,
            "host_vs_redis_observed_elapsed_delta_ms": None,
            "t3_pre_req2_vs_call1_expiry_delta_ms": None,
            "t5_post_lua2_vs_call1_expiry_delta_ms": None,
            "resp1_status": None,
            "resp2_status": None,
            "resp2_body": None,
            "diag_failure": None,
        }

        # Wrapper client that genuinely runs LUA_ACQUIRE_LEASE in live Redis (so lease enters ZSET)
        # then raises RedisTimeoutError ONCE to simulate dropped socket response.
        inject_timeout_once = True
        captured_lease_ids: list[str] = []
        orig_eval = self.client.eval

        async def eval_with_post_exec_timeout(script, numkeys, *args):
            nonlocal inject_timeout_once
            call_record = None
            if script == LUA_ACQUIRE_LEASE:
                diag_telemetry["lua_acquire_calls"] += 1
                # STAGE 1: Append minimal record before ANY parsing
                call_record = {
                    "call_index": diag_telemetry["lua_acquire_calls"],
                    "numkeys": numkeys,
                    "raw_args_repr": [repr(a) for a in args],
                    "key_arg": None,
                    "limit_arg": None,
                    "lease_id_arg": None,
                    "actual_integer_ttl_ms_arg": None,
                    "key_ttl_sec_arg": None,
                    "returned_raw": None,
                    "returned_acquired_flag": None,
                    "returned_active_count": None,
                    "returned_expiry_ms": None,
                    "inferred_creation_ms": None,
                    "post_lua_redis_ms": None,
                    "post_lua_host_monotonic": None,
                    "post_lua_time_error": None,
                    "post_eval_exception_redis_ms": None,
                    "post_eval_exception_host_monotonic": None,
                    "post_eval_exception_probe_err": None,
                    "arg_parse_error": None,
                    "result_parse_error": None,
                    "exception_stage": None,
                    "exception": None,
                    "injection_attempted": False,
                    "injection_conditions_met": False,
                    "injection_aborted_reason": None,
                    "is_injected_timeout": False,
                    "synthetic_exception_type": None,
                    "synthetic_exception_message": None,
                }
                diag_telemetry["acquire_calls_detail"].append(call_record)

                # STAGE 2: Parse arguments safely in separate protected block
                try:
                    if len(args) > 0:
                        call_record["key_arg"] = str(args[0])
                    if len(args) > 1:
                        call_record["limit_arg"] = int(args[1])
                    if len(args) > 2:
                        call_record["lease_id_arg"] = str(args[2])
                    if len(args) > 3:
                        call_record["actual_integer_ttl_ms_arg"] = int(args[3])
                    if len(args) > 4:
                        call_record["key_ttl_sec_arg"] = int(args[4])
                except Exception as parse_err:
                    call_record["arg_parse_error"] = f"{type(parse_err).__name__}: {parse_err}"
                    if call_record["exception_stage"] is None:
                        call_record["exception_stage"] = "argument_parsing"
                    call_record["exception"] = f"{type(parse_err).__name__}: {parse_err}"
            elif script == LUA_RELEASE_LEASE:
                diag_telemetry["lua_release_calls"] += 1

            # STAGE 3: Call orig_eval() inside its own isolated exception boundary
            try:
                res = await orig_eval(script, numkeys, *args)
            except Exception as eval_exc:
                if call_record is not None:
                    call_record["exception_stage"] = "orig_eval"
                    call_record["exception"] = f"{type(eval_exc).__name__}: {eval_exc}"
                    diag_telemetry["eval_exceptions"].append(
                        f"Call {diag_telemetry['lua_acquire_calls']} (orig_eval): {type(eval_exc).__name__}: {eval_exc}"
                    )
                    # Attempt post-exception Redis TIME observation safely
                    try:
                        t_exc = await self.client.time()
                        call_record["post_eval_exception_redis_ms"] = (t_exc[0] * 1000.0) + (t_exc[1] / 1000.0)
                        call_record["post_eval_exception_host_monotonic"] = time.monotonic()
                    except Exception as probe_exc:
                        call_record["post_eval_exception_probe_err"] = f"{type(probe_exc).__name__}: {probe_exc}"
                raise

            # STAGE 4: Parse returned result and returned_raw inside fully protected block
            if call_record is not None:
                try:
                    call_record["returned_raw"] = list(res) if isinstance(res, (list, tuple)) else str(res)
                    if isinstance(res, (list, tuple)):
                        if len(res) > 0:
                            call_record["returned_acquired_flag"] = int(res[0])
                        if len(res) > 1:
                            call_record["returned_active_count"] = int(res[1])
                        if len(res) > 2:
                            call_record["returned_expiry_ms"] = int(res[2])
                            if call_record["actual_integer_ttl_ms_arg"] is not None:
                                call_record["inferred_creation_ms"] = int(res[2]) - call_record["actual_integer_ttl_ms_arg"]
                except Exception as res_parse_err:
                    call_record["result_parse_error"] = f"{type(res_parse_err).__name__}: {res_parse_err}"
                    if call_record["exception_stage"] is None:
                        call_record["exception_stage"] = "result_parsing"
                    call_record["exception"] = f"{type(res_parse_err).__name__}: {res_parse_err}"

                # STAGE 5: Capture post-Lua Redis TIME; preserve failures in dedicated field
                try:
                    t_post = await self.client.time()
                    call_record["post_lua_redis_ms"] = (t_post[0] * 1000.0) + (t_post[1] / 1000.0)
                    call_record["post_lua_host_monotonic"] = time.monotonic()
                except Exception as t_err:
                    call_record["post_lua_time_error"] = f"{type(t_err).__name__}: {t_err}"
                    if call_record["exception_stage"] is None:
                        call_record["exception_stage"] = "post_lua_time"
                    if call_record["exception"] is None:
                        call_record["exception"] = f"{type(t_err).__name__}: {t_err}"

            if script == LUA_RELEASE_LEASE:
                diag_telemetry["release_results"].append(list(res) if isinstance(res, (list, tuple)) else str(res))

            # STAGE 6: Apply deliberate simulated timeout injection ONLY IF strictly verified
            if script == LUA_ACQUIRE_LEASE and inject_timeout_once:
                inject_timeout_once = False
                diag_telemetry["timeouts_attempted"] += 1
                if call_record is not None:
                    call_record["injection_attempted"] = True
                    conditions_met = (
                        call_record["arg_parse_error"] is None
                        and call_record["result_parse_error"] is None
                        and call_record["returned_acquired_flag"] == 1
                        and call_record["returned_active_count"] == 1
                        and call_record["returned_expiry_ms"] is not None
                    )
                    if conditions_met:
                        call_record["injection_conditions_met"] = True
                        call_record["is_injected_timeout"] = True
                        call_record["exception_stage"] = "injected_timeout"
                        call_record["synthetic_exception_type"] = "RedisTimeoutError"
                        timeout_msg = "Simulated socket read timeout after Redis server execution"
                        call_record["synthetic_exception_message"] = timeout_msg
                        diag_telemetry["timeouts_injected"] += 1
                        lease_id_str = call_record["lease_id_arg"] or (str(args[2]) if len(args) > 2 else "unknown")
                        captured_lease_ids.append(lease_id_str)
                        raise RedisTimeoutError(timeout_msg)
                    else:
                        call_record["injection_conditions_met"] = False
                        reasons = []
                        if call_record["arg_parse_error"] is not None:
                            reasons.append(f"arg_parse_error: {call_record['arg_parse_error']}")
                        if call_record["result_parse_error"] is not None:
                            reasons.append(f"result_parse_error: {call_record['result_parse_error']}")
                        if call_record["returned_acquired_flag"] != 1:
                            reasons.append(f"returned_acquired_flag != 1 (was {call_record['returned_acquired_flag']})")
                        if call_record["returned_active_count"] != 1:
                            reasons.append(f"returned_active_count != 1 (was {call_record['returned_active_count']})")
                        if call_record["returned_expiry_ms"] is None:
                            reasons.append("returned_expiry_ms is None")
                        call_record["injection_aborted_reason"] = "; ".join(reasons)

            return res

        proxy_client = MagicMock(wraps=self.client)
        proxy_client.eval = AsyncMock(side_effect=eval_with_post_exec_timeout)

        orig_redis_client = getattr(production_app.state, "redis_client", None)
        orig_overrides = dict(production_app.dependency_overrides)
        orig_settings = {
            "SCAN_CONCURRENCY_REDIS_ENABLED": settings.SCAN_CONCURRENCY_REDIS_ENABLED,
            "SCAN_CONCURRENCY_REDIS_KEY": settings.SCAN_CONCURRENCY_REDIS_KEY,
            "SCAN_MAX_CONCURRENCY": settings.SCAN_MAX_CONCURRENCY,
            "SCAN_CONCURRENCY_TIMEOUT_SECONDS": settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS,
            "SCAN_LEASE_TTL_SECONDS": settings.SCAN_LEASE_TTL_SECONDS,
            "SCAN_LEASE_RENEWAL_INTERVAL_SECONDS": settings.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS,
            "RATE_LIMIT_REDIS_ENABLED": settings.RATE_LIMIT_REDIS_ENABLED,
        }

        try:
            production_app.dependency_overrides[get_db] = _override_db
            production_app.state.redis_client = proxy_client
            settings.SCAN_CONCURRENCY_REDIS_ENABLED = True
            settings.SCAN_CONCURRENCY_REDIS_KEY = key
            settings.SCAN_MAX_CONCURRENCY = 1
            settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS = 0.0
            settings.SCAN_LEASE_TTL_SECONDS = short_ttl
            settings.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS = 0.2
            settings.RATE_LIMIT_REDIS_ENABLED = False
            limiter.reset()

            mock_create_scan = MagicMock(
                return_value=Scan(
                    id=1,
                    user_id=1,
                    input_type="text",
                    content="Valid test posting content",
                    risk_score=10,
                    verdict="Low Risk",
                    analysis_mode="rules_only",
                    created_at=datetime.now(timezone.utc),
                )
            )

            target_logger = logging.getLogger("app.core.scan_concurrency_redis")
            orig_disabled = target_logger.disabled
            target_logger.disabled = False
            try:
                with patch("app.routers.scan.create_scan", mock_create_scan), self.assertLogs(
                    "app.core.scan_concurrency_redis", level=logging.WARNING
                ) as log_cm:
                    async with AsyncClient(transport=ASGITransport(app=production_app), base_url="http://test") as ac:
                        diag_telemetry["t1_req1_dispatch_host_monotonic"] = time.monotonic()
                        resp1 = await ac.post(
                            "/scan/",
                            json={"content": "Legitimate software engineer posting for timeout test"},
                            headers=headers,
                        )
                        diag_telemetry["resp1_status"] = resp1.status_code
                        self.assertEqual(resp1.status_code, 503)
                        # Scan must NOT have executed and lease must still sit unconfirmed in Redis (ZCARD == 1)
                        self.assertEqual(mock_create_scan.call_count, 0)
                        self.assertEqual(await self.client.zcard(key), 1)

                        # Sanitized logging check: includes uncertain_timeout, excludes raw lease_id & URL secrets
                        joined_logs = "\n".join(log_cm.output)
                        self.assertIn("uncertain_timeout", joined_logs)
                        self.assertIn("TimeoutError", joined_logs)
                        self.assertTrue(len(captured_lease_ids) == 1)
                        self.assertNotIn(captured_lease_ids[0], joined_logs)

                        # Wait cleanly past SCAN_LEASE_TTL_SECONDS so expired lease is pruned by next LUA_ACQUIRE_LEASE
                        await asyncio.sleep(short_ttl + 0.25)

                        # PROBE 2: Pre-Request-2 state (Serialized sampling for tight timestamp pairing)
                        t3_time_res = await self.client.time()
                        diag_telemetry["t3_pre_req2_host_monotonic"] = time.monotonic()
                        diag_telemetry["t3_pre_req2_redis_ms"] = (t3_time_res[0] * 1000.0) + (t3_time_res[1] / 1000.0)

                        zset_members = await self.client.zrangebyscore(key, "-inf", "+inf", withscores=True)
                        diag_telemetry["t3_pre_req2_zset_dump"] = [
                            {"member": m.decode() if isinstance(m, bytes) else str(m), "score": s}
                            for m, s in zset_members
                        ]

                        # Paired host and Redis elapsed time calculation from Call 1 post-Lua baseline
                        call1_recs = [c for c in diag_telemetry["acquire_calls_detail"] if c["call_index"] == 1]
                        if (
                            call1_recs
                            and call1_recs[0]["post_lua_host_monotonic"] is not None
                            and call1_recs[0]["post_lua_redis_ms"] is not None
                            and diag_telemetry["t3_pre_req2_host_monotonic"] is not None
                            and diag_telemetry["t3_pre_req2_redis_ms"] is not None
                        ):
                            diag_telemetry["host_ms_between_probes"] = (
                                diag_telemetry["t3_pre_req2_host_monotonic"] - call1_recs[0]["post_lua_host_monotonic"]
                            ) * 1000.0
                            diag_telemetry["redis_ms_between_probes"] = (
                                diag_telemetry["t3_pre_req2_redis_ms"] - call1_recs[0]["post_lua_redis_ms"]
                            )
                            diag_telemetry["host_vs_redis_observed_elapsed_delta_ms"] = (
                                diag_telemetry["host_ms_between_probes"] - diag_telemetry["redis_ms_between_probes"]
                            )

                        if call1_recs and call1_recs[0]["returned_expiry_ms"] is not None and diag_telemetry["t3_pre_req2_redis_ms"] is not None:
                            diag_telemetry["t3_pre_req2_vs_call1_expiry_delta_ms"] = (
                                diag_telemetry["t3_pre_req2_redis_ms"] - call1_recs[0]["returned_expiry_ms"]
                            )

                        # Next scan reclaims expired member automatically, succeeds with 201, and leaves ZCARD == 0
                        resp2 = await ac.post(
                            "/scan/",
                            json={"content": "Legitimate software engineer posting after TTL recovery"},
                            headers=headers,
                        )
                        diag_telemetry["resp2_status"] = resp2.status_code
                        try:
                            diag_telemetry["resp2_body"] = resp2.json()
                        except Exception:
                            diag_telemetry["resp2_body"] = resp2.text

                        call2_recs = [c for c in diag_telemetry["acquire_calls_detail"] if c["call_index"] == 2]
                        if call1_recs and call1_recs[0]["returned_expiry_ms"] is not None and call2_recs and call2_recs[0]["post_lua_redis_ms"] is not None:
                            diag_telemetry["t5_post_lua2_vs_call1_expiry_delta_ms"] = (
                                call2_recs[0]["post_lua_redis_ms"] - call1_recs[0]["returned_expiry_ms"]
                            )

                        self.assertEqual(resp2.status_code, 201)
                        self.assertEqual(mock_create_scan.call_count, 1)
                        self.assertEqual(await self.client.zcard(key), 0)
            except Exception as e:
                diag_telemetry["diag_failure"] = {
                    "error_type": type(e).__name__,
                    "error_message": str(e),
                    "traceback": traceback.format_exc(),
                }
                raise
            finally:
                try:
                    _build_diagnostic_summary(diag_telemetry)
                finally:
                    target_logger.disabled = orig_disabled
        finally:
            for k, v in orig_settings.items():
                setattr(settings, k, v)
            production_app.dependency_overrides = orig_overrides
            production_app.state.redis_client = orig_redis_client
            limiter.reset()
            Base.metadata.drop_all(bind=engine)
            engine.dispose()

    async def test_live_redis_ttl_expiry_pruning_via_zremrangebyscore(self):
        key = self.make_key("ttl_prune")
        lease_1 = f"old-{uuid.uuid4().hex}"
        lease_2 = f"new-{uuid.uuid4().hex}"

        res1 = await self.client.eval(LUA_ACQUIRE_LEASE, 1, key, 1, lease_1, 250, 5)
        self.assertEqual(int(res1[0]), 1)
        self.assertEqual(await self.client.zcard(key), 1)

        # While still within TTL, limit=1 rejects lease_2
        res_busy = await self.client.eval(LUA_ACQUIRE_LEASE, 1, key, 1, lease_2, 5000, 10)
        self.assertEqual(int(res_busy[0]), 0)

        # Wait past 250ms TTL so server TIME ZREMRANGEBYSCORE prunes lease_1
        await asyncio.sleep(0.35)

        res2 = await self.client.eval(LUA_ACQUIRE_LEASE, 1, key, 1, lease_2, 5000, 10)
        self.assertEqual(int(res2[0]), 1)
        self.assertEqual(int(res2[1]), 1)
        self.assertIsNone(await self.client.zscore(key, lease_1))
        self.assertIsNotNone(await self.client.zscore(key, lease_2))
        self.assertEqual(await self.client.zcard(key), 1)

        rel = await self.client.eval(LUA_RELEASE_LEASE, 1, key, lease_2)
        self.assertEqual(int(rel[0]), 1)
        self.assertEqual(await self.client.zcard(key), 0)


# ============================================================================
# TIER 3: ENDPOINT ORDERING & FAIL-CLOSED OUTAGE INTEGRATION TESTS
# ============================================================================

class TestTier3EndpointOrderingAndOutage(unittest.IsolatedAsyncioTestCase):
    """Validates Decision 1 (Auth + Rate limit BEFORE global admission) and fail-closed outage behavior."""

    async def test_auth_and_rate_limit_execute_before_global_admission(self):
        engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(bind=engine)
        LocalSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        db = LocalSession()
        db.add(User(id=1, email="order@example.com", password_hash="dummy"))
        db.commit()
        db.close()

        def _override_db():
            s = LocalSession()
            try:
                yield s
            finally:
                s.close()

        token = create_access_token(1)
        enter_mock = AsyncMock(side_effect=AssertionError("Should NOT reach Redis concurrency before auth/rate limit!"))

        orig_overrides = dict(production_app.dependency_overrides)
        orig_enabled = settings.SCAN_CONCURRENCY_REDIS_ENABLED
        orig_rl_enabled = settings.RATE_LIMIT_REDIS_ENABLED
        orig_scan_max = settings.SCAN_RATE_LIMIT_MAX_REQUESTS

        try:
            production_app.dependency_overrides[get_db] = _override_db
            settings.SCAN_CONCURRENCY_REDIS_ENABLED = True
            settings.RATE_LIMIT_REDIS_ENABLED = False
            settings.SCAN_RATE_LIMIT_MAX_REQUESTS = 1
            limiter.reset()

            # Exhaust local rate limit once
            with patch("app.core.rate_limit.enter_redis_scan_slot") as patched_enter:
                mock_slot = MagicMock(spec=RedisScanAdmissionSlot)
                mock_slot.accept_worker.return_value = True
                mock_slot.aclose_and_cleanup = AsyncMock(return_value=CleanupStatus.RELEASED)
                patched_enter.return_value = mock_slot

                with patch(
                    "app.routers.scan.create_scan",
                    return_value=Scan(
                        id=1,
                        user_id=1,
                        input_type="text",
                        content="Job posting text",
                        risk_score=0,
                        verdict="Low Risk",
                        analysis_mode="rules_only",
                        created_at=datetime.now(timezone.utc),
                    ),
                ):
                    async with AsyncClient(transport=ASGITransport(app=production_app), base_url="http://test") as ac:
                        # 1) Unauthenticated -> 401 before concurrency slot
                        r_unauth = await ac.post("/scan/", json={"content": "Valid job posting content"})
                        self.assertEqual(r_unauth.status_code, 401)
                        patched_enter.assert_not_called()

                        # 2) First authenticated scan succeeds and consumes rate-limit quota (=1)
                        r_ok = await ac.post(
                            "/scan/",
                            json={"content": "Valid job posting content"},
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        self.assertEqual(r_ok.status_code, 201)
                        self.assertEqual(patched_enter.await_count, 1)

                        # 3) Second authenticated scan hits 429 BEFORE concurrency admission
                        patched_enter.side_effect = enter_mock
                        r_rl = await ac.post(
                            "/scan/",
                            json={"content": "Valid job posting content"},
                            headers={"Authorization": f"Bearer {token}"},
                        )
                        self.assertEqual(r_rl.status_code, 429)
                        enter_mock.assert_not_awaited()
        finally:
            settings.SCAN_CONCURRENCY_REDIS_ENABLED = orig_enabled
            settings.RATE_LIMIT_REDIS_ENABLED = orig_rl_enabled
            settings.SCAN_RATE_LIMIT_MAX_REQUESTS = orig_scan_max
            production_app.dependency_overrides = orig_overrides
            limiter.reset()
            Base.metadata.drop_all(bind=engine)
            engine.dispose()

    async def test_redis_outage_fails_closed_503_no_local_fallback(self):
        engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(bind=engine)
        LocalSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
        db = LocalSession()
        db.add(User(id=1, email="outage@example.com", password_hash="dummy"))
        db.commit()
        db.close()

        def _override_db():
            s = LocalSession()
            try:
                yield s
            finally:
                s.close()

        token = create_access_token(1)
        orig_redis_client = getattr(production_app.state, "redis_client", None)
        orig_sem = getattr(production_app.state, "scan_semaphore", None)
        orig_overrides = dict(production_app.dependency_overrides)
        orig_enabled = settings.SCAN_CONCURRENCY_REDIS_ENABLED
        orig_rl_enabled = settings.RATE_LIMIT_REDIS_ENABLED

        mock_down_redis = MagicMock()
        mock_down_redis.eval = AsyncMock(side_effect=RedisConnectionError("Redis connection refused"))

        try:
            production_app.dependency_overrides[get_db] = _override_db
            production_app.state.redis_client = mock_down_redis
            production_app.state.scan_semaphore = asyncio.Semaphore(10)  # Local semaphore has free permits
            settings.SCAN_CONCURRENCY_REDIS_ENABLED = True
            settings.RATE_LIMIT_REDIS_ENABLED = False
            limiter.reset()

            mock_scan = MagicMock()
            with patch("app.routers.scan.create_scan", mock_scan):
                async with AsyncClient(transport=ASGITransport(app=production_app), base_url="http://test") as ac:
                    resp = await ac.post(
                        "/scan/",
                        json={"content": "Valid job posting content for fail-closed check"},
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    self.assertEqual(resp.status_code, 503)
                    self.assertEqual(resp.headers.get("Retry-After"), "5")
                    mock_scan.assert_not_called()
        finally:
            settings.SCAN_CONCURRENCY_REDIS_ENABLED = orig_enabled
            settings.RATE_LIMIT_REDIS_ENABLED = orig_rl_enabled
            production_app.dependency_overrides = orig_overrides
            production_app.state.redis_client = orig_redis_client
            production_app.state.scan_semaphore = orig_sem
            limiter.reset()
            Base.metadata.drop_all(bind=engine)
            engine.dispose()

    async def test_scan_admission_control_preserves_scan_body_exception_on_cleanup_failure(self):
        invariant_violations.reset()
        orig_enabled = settings.SCAN_CONCURRENCY_REDIS_ENABLED
        orig_limit = settings.SCAN_MAX_CONCURRENCY
        orig_timeout = settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS
        orig_ttl = settings.SCAN_LEASE_TTL_SECONDS
        orig_renew = settings.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS

        async def mock_eval(script, numkeys, *args):
            if script == LUA_ACQUIRE_LEASE:
                return [1, 1, 9999999999999]
            if script == LUA_RELEASE_LEASE:
                raise RedisConnectionError("release socket drop")
            return [1, 0]

        mock_client = MagicMock()
        mock_client.eval = AsyncMock(side_effect=mock_eval)
        fake_request = MagicMock(spec=Request)
        fake_request.app = MagicMock()
        fake_request.app.state = MagicMock()
        fake_request.app.state.redis_client = mock_client

        try:
            settings.SCAN_CONCURRENCY_REDIS_ENABLED = True
            settings.SCAN_MAX_CONCURRENCY = 10
            settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS = 0.0
            settings.SCAN_LEASE_TTL_SECONDS = 30.0
            settings.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS = 10.0

            gen = scan_admission_control(fake_request)
            slot = await gen.__anext__()
            with self.assertRaisesRegex(ValueError, "scan-body-boom"):
                await gen.athrow(ValueError("scan-body-boom"))

            self.assertEqual(slot.cleanup_status, CleanupStatus.UNCERTAIN_OUTAGE)
            self.assertTrue(
                any(r.kind == "release_exception" for r in invariant_violations.snapshot())
            )
        finally:
            settings.SCAN_CONCURRENCY_REDIS_ENABLED = orig_enabled
            settings.SCAN_MAX_CONCURRENCY = orig_limit
            settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS = orig_timeout
            settings.SCAN_LEASE_TTL_SECONDS = orig_ttl
            settings.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS = orig_renew
            invariant_violations.reset()

    def test_ownership_lost_emits_structured_warning_on_scan_completion(self):
        from app.routers.scan import create_scan_endpoint
        from app.schemas.scan import ScanRequest
        from app.services.scan_services import ScanServiceUnavailableError

        mock_slot = MagicMock(spec=RedisScanAdmissionSlot)
        mock_slot.accept_worker.return_value = True
        mock_slot.ownership_lost = True
        fake_user = MagicMock()
        fake_user.id = 42
        fake_db = MagicMock()
        fake_scan = MagicMock(id=99)

        with patch("app.routers.scan.create_scan", return_value=fake_scan), \
             patch("app.routers.scan._emit_scan_telemetry") as mock_telemetry:
            result = create_scan_endpoint(
                scan_request=ScanRequest(content="Legitimate job posting content here."),
                db=fake_db,
                current_user=fake_user,
                slot=mock_slot,
            )

        self.assertIs(result, fake_scan)
        mock_slot.release_from_worker.assert_called_once_with()
        mock_telemetry.assert_called_once_with(
            event="scan_lease_ownership_lost_on_completion",
            level=logging.WARNING,
            payload={
                "event": "scan_lease_ownership_lost_on_completion",
                "user_id": 42,
                "scan_completed": True,
            },
        )

    def test_normal_scan_completion_does_not_emit_ownership_lost_warning(self):
        from app.routers.scan import create_scan_endpoint
        from app.schemas.scan import ScanRequest

        mock_slot = MagicMock(spec=RedisScanAdmissionSlot)
        mock_slot.accept_worker.return_value = True
        mock_slot.ownership_lost = False
        fake_user = MagicMock()
        fake_user.id = 42
        fake_db = MagicMock()
        fake_scan = MagicMock(id=100)

        with patch("app.routers.scan.create_scan", return_value=fake_scan), \
             patch("app.routers.scan._emit_scan_telemetry") as mock_telemetry:
            result = create_scan_endpoint(
                scan_request=ScanRequest(content="Legitimate job posting content here."),
                db=fake_db,
                current_user=fake_user,
                slot=mock_slot,
            )

        self.assertIs(result, fake_scan)
        mock_slot.release_from_worker.assert_called_once_with()
        mock_telemetry.assert_not_called()

    def test_ownership_lost_telemetry_does_not_mask_scan_exception(self):
        from fastapi import HTTPException
        from app.routers.scan import create_scan_endpoint
        from app.schemas.scan import ScanRequest
        from app.services.scan_services import ScanServiceUnavailableError

        mock_slot = MagicMock(spec=RedisScanAdmissionSlot)
        mock_slot.accept_worker.return_value = True
        mock_slot.ownership_lost = True
        fake_user = MagicMock()
        fake_user.id = 42
        fake_db = MagicMock()

        with patch(
            "app.routers.scan.create_scan",
            side_effect=ScanServiceUnavailableError(message="Engines down", retry_after=30),
        ), patch("app.routers.scan._emit_scan_telemetry") as mock_telemetry:
            with self.assertRaises(HTTPException) as ctx:
                create_scan_endpoint(
                    scan_request=ScanRequest(content="Legitimate job posting content here."),
                    db=fake_db,
                    current_user=fake_user,
                    slot=mock_slot,
                )

        self.assertEqual(ctx.exception.status_code, 503)
        mock_slot.release_from_worker.assert_called_once_with()
        mock_telemetry.assert_called_once_with(
            event="scan_lease_ownership_lost_on_completion",
            level=logging.WARNING,
            payload={
                "event": "scan_lease_ownership_lost_on_completion",
                "user_id": 42,
                "scan_completed": False,
            },
        )


# ============================================================================
# TIER 4: REAL MULTI-PROCESS UVICORN INTEGRATION TESTS (S3-INT-4W-01 & S3-INT-4P-01)
# ============================================================================

class TestTier4MultiProcessUvicornIntegration(unittest.IsolatedAsyncioTestCase):
    """
    Executes Test A (S3-INT-4W-01: actual `uvicorn --workers 4`) and Test B
    (S3-INT-4P-01: 4 independent `--workers 1` processes on separate ports) against live Redis.
    """

    def setUp(self):
        self.sync_redis = _get_live_redis_sync()
        if self.sync_redis is None:
            self.skipTest("Live Redis is not available on REDIS_URL")
        self.active_test_keys: list[str] = []

    def tearDown(self):
        if self.sync_redis is not None:
            if getattr(self, "active_test_keys", None):
                try:
                    self.sync_redis.delete(*self.active_test_keys)
                except Exception as exc:
                    logging.getLogger(__name__).warning(
                        "Failed to delete active test keys in tearDown: %s", exc
                    )
                self.active_test_keys.clear()
            self.sync_redis.close()

    def _prepare_temp_db_and_token(self, tmp_dir: str) -> tuple[str, str]:
        db_path = (Path(tmp_dir) / "stage3_mp.db").as_posix()
        eng = create_engine(f"sqlite:///{db_path}", connect_args={"check_same_thread": False, "timeout": 30.0})
        with eng.connect() as conn:
            conn.execute(text("PRAGMA journal_mode=WAL"))
            conn.commit()
        Base.metadata.create_all(bind=eng)
        SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=eng)
        db = SessionLocal()
        try:
            u = User(id=1, email="mp_user@example.com", password_hash="dummy")
            db.add(u)
            db.commit()
        finally:
            db.close()
        eng.dispose()
        return db_path, create_access_token(1)

    def _build_worker_env(
        self,
        db_path: str,
        concurrency_key: str,
        startup_pids_key: str,
        entered_key: str,
        release_key: str,
    ) -> dict[str, str]:
        env = dict(os.environ)
        env["DATABASE_URL"] = f"sqlite:///{db_path}"
        env["SECRET_KEY"] = settings.SECRET_KEY
        env["GEMINI_API_KEY"] = settings.GEMINI_API_KEY
        env["REDIS_URL"] = settings.REDIS_URL
        env["ENVIRONMENT"] = "development"
        env["RATE_LIMIT_REDIS_ENABLED"] = "true"
        env["RATE_LIMIT_HMAC_SECRET"] = VALID_HMAC_SECRET
        env["SCAN_RATE_LIMIT_MAX_REQUESTS"] = "200"
        env["SCAN_CONCURRENCY_REDIS_ENABLED"] = "true"
        env["SCAN_CONCURRENCY_REDIS_KEY"] = concurrency_key
        env["SCAN_MAX_CONCURRENCY"] = "10"
        env["SCAN_CONCURRENCY_TIMEOUT_SECONDS"] = "0.0"
        env["SCAN_LEASE_TTL_SECONDS"] = "30.0"
        env["SCAN_LEASE_RENEWAL_INTERVAL_SECONDS"] = "10.0"
        env["STAGE3_TEST_SQLITE_PATH"] = db_path
        env["STAGE3_TEST_STARTUP_PIDS_KEY"] = startup_pids_key
        env["STAGE3_TEST_ENTERED_KEY"] = entered_key
        env["STAGE3_TEST_RELEASE_KEY"] = release_key
        return env

    @staticmethod
    def _parse_windows_creation_date(raw_date: object) -> Optional[float]:
        """
        Parses Windows WMI/CIM CreationDate into Unix epoch seconds.
        Handles:
          1. WMI/CIM DMTF datetime string: YYYYMMDDHHMMSS.mmmmmm+UUU (or -UUU)
          2. .NET JSON Date representation: /Date(<epoch_ms>)/
          3. ISO-8601 formatted datetime string: YYYY-MM-DDTHH:MM:SS...
        Never divides initial DMTF date digits by 1000.
        """
        if raw_date is None:
            return None
        raw_str = str(raw_date).strip()
        if not raw_str:
            return None

        # Format 1: .NET JSON serialization format /Date(1794579015714)/
        date_match = re.search(r"^/?Date\((\d+)\)/?$", raw_str)
        if date_match:
            try:
                return int(date_match.group(1)) / 1000.0
            except (ValueError, OverflowError):
                return None

        # Format 2: WMI/CIM DMTF datetime string: YYYYMMDDHHMMSS.mmmmmm+UUU or YYYYMMDDHHMMSS.mmmmmm-UUU
        # e.g. 20261113194015.714000+330
        dmtf_match = re.match(
            r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})\.(\d{1,6})([+-])(\d{3})$",
            raw_str,
        )
        if dmtf_match:
            try:
                year = int(dmtf_match.group(1))
                month = int(dmtf_match.group(2))
                day = int(dmtf_match.group(3))
                hour = int(dmtf_match.group(4))
                minute = int(dmtf_match.group(5))
                second = int(dmtf_match.group(6))
                usec_str = dmtf_match.group(7).ljust(6, "0")[:6]
                microsecond = int(usec_str)
                sign = 1 if dmtf_match.group(8) == "+" else -1
                offset_mins = int(dmtf_match.group(9))
                tz = timezone(timedelta(minutes=sign * offset_mins))
                dt = datetime(year, month, day, hour, minute, second, microsecond, tzinfo=tz)
                return dt.timestamp()
            except (ValueError, OverflowError):
                return None

        # Format 3: Timezone-aware ISO-8601 datetime string (e.g. 2026-11-13T19:40:15.714000+05:30)
        try:
            dt = datetime.fromisoformat(raw_str)
            if dt.tzinfo is None:
                return None
            return dt.timestamp()
        except (ValueError, TypeError):
            pass

        return None

    @staticmethod
    def _get_linux_process_start_time(pid: int) -> tuple[Optional[int], Optional[float]]:
        """
        On Linux, derives (parent_pid, creation_epoch) using /proc/<pid>/stat field 22 (starttime)
        and /proc/stat btime (boot time). Does NOT use /proc/<pid> directory st_ctime.
        Returns (parent_pid, creation_epoch), with creation_epoch=None if parsing fails.
        """
        try:
            stat_path = Path(f"/proc/{pid}/stat")
            if not stat_path.exists():
                return None, None
            content = stat_path.read_text(encoding="utf-8", errors="replace").strip()
            # The comm field is enclosed in parentheses and may contain spaces or parentheses.
            rparen_idx = content.rfind(")")
            if rparen_idx == -1:
                return None, None
            fields = content[rparen_idx + 1:].strip().split()
            # fields[0] is state (field 3)
            # fields[1] is ppid (field 4)
            # fields[19] is starttime (field 22)
            if len(fields) < 20:
                return None, None
            ppid = int(fields[1])
            starttime_ticks = int(fields[19])

            proc_stat = Path("/proc/stat")
            if not proc_stat.exists():
                return ppid, None
            btime: Optional[int] = None
            for line in proc_stat.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("btime "):
                    btime = int(line.split()[1])
                    break
            if btime is None:
                return ppid, None

            if not hasattr(os, "sysconf"):
                return ppid, None
            try:
                raw_tck = os.sysconf("SC_CLK_TCK")
                if raw_tck is None:
                    return ppid, None
                clk_tck = float(raw_tck)
                if not math.isfinite(clk_tck) or clk_tck <= 0.0:
                    return ppid, None
            except (ValueError, OSError, TypeError, OverflowError):
                return ppid, None

            creation_epoch = btime + (starttime_ticks / clk_tck)
            return ppid, creation_epoch
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "Failed to parse Linux start time for PID %d: %s", pid, exc
            )
            return None, None

    def _is_expected_uvicorn_worker(
        self,
        pid: int,
        expected_ancestors: Optional[set[int]] = None,
        min_creation_time: Optional[float] = None,
    ) -> bool:
        """
        Verifies using process identity evidence that `pid` is indeed an expected
        test Uvicorn supervisor or child worker before termination.
        Prevents killing recycled, generic, or unrelated PIDs.

        Note on PID reuse: The verification-to-termination interval is minimized
        by verifying identity immediately prior to issuing the termination signal,
        but this operation is not completely atomic at the operating system level.
        """
        if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
            logging.getLogger(__name__).warning(
                "Rejecting PID %r: invalid PID or matches test runner PID", pid
            )
            return False

        cmd: str = ""
        parent_pid: Optional[int] = None
        creation_epoch: Optional[float] = None

        if os.name == "nt":
            try:
                ps_cmd = (
                    f"(Get-CimInstance Win32_Process -Filter 'ProcessId = {pid}') "
                    f"| Select-Object ProcessId, ParentProcessId, CommandLine, CreationDate "
                    f"| ConvertTo-Json -Compress"
                )
                res = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", ps_cmd],
                    capture_output=True,
                    text=True,
                    timeout=6.0,
                )
                if res.returncode != 0 or not res.stdout.strip():
                    logging.getLogger(__name__).info(
                        "PID %d: process not found or CimInstance query failed (code %d)",
                        pid,
                        res.returncode,
                    )
                    return False

                data = json.loads(res.stdout.strip())
                cmd = (data.get("CommandLine") or "").strip().lower()
                parent_pid = data.get("ParentProcessId")
                raw_creation = data.get("CreationDate")
                creation_epoch = self._parse_windows_creation_date(raw_creation)
            except Exception as exc:
                logging.getLogger(__name__).warning(
                    "Process identity query failed for PID %d: %s", pid, exc
                )
                return False
        else:
            try:
                proc_dir = Path(f"/proc/{pid}")
                if proc_dir.exists():
                    cmdline_file = proc_dir / "cmdline"
                    if cmdline_file.exists():
                        cmd = (
                            cmdline_file.read_text(encoding="utf-8", errors="replace")
                            .replace("\x00", " ")
                            .strip()
                            .lower()
                        )
                    parent_pid, creation_epoch = self._get_linux_process_start_time(pid)
                else:
                    res = subprocess.run(
                        ["ps", "-p", str(pid), "-o", "ppid=,command="],
                        capture_output=True,
                        text=True,
                        timeout=4.0,
                    )
                    if res.returncode == 0 and res.stdout.strip():
                        parts = res.stdout.strip().split(None, 1)
                        if parts:
                            try:
                                parent_pid = int(parts[0])
                            except ValueError:
                                pass
                            if len(parts) > 1:
                                cmd = parts[1].strip().lower()
                    # Non-Linux POSIX without /proc does not supply creation_epoch reliably
                    creation_epoch = None
            except Exception as exc:
                logging.getLogger(__name__).warning(
                    "POSIX process identity query failed for PID %d: %s", pid, exc
                )
                return False

        # 1. Require a Python process executable
        if not cmd or "python" not in cmd:
            logging.getLogger(__name__).info(
                "Rejecting PID %d: command line is empty or does not contain 'python': %r",
                pid,
                cmd,
            )
            return False

        # 2. Check specific process signatures
        is_direct_test_uvicorn = (
            "uvicorn" in cmd
            and (
                "build_stage3_test_app" in cmd
                or "test_redis_scan_concurrency" in cmd
            )
        )
        is_multiprocessing_child = any(
            marker in cmd
            for marker in (
                "multiprocessing.spawn",
                "--multiprocessing-fork",
                "multiprocessing.resource_tracker",
                "from multiprocessing",
            )
        )

        if not is_direct_test_uvicorn and not is_multiprocessing_child:
            logging.getLogger(__name__).info(
                "Rejecting PID %d: does not match test Uvicorn or multiprocessing worker signatures: %r",
                pid,
                cmd,
            )
            return False

        # 3. For multiprocessing children, strictly require parent validation against test process tree
        if is_multiprocessing_child:
            if expected_ancestors is not None:
                if parent_pid is None or parent_pid not in expected_ancestors:
                    logging.getLogger(__name__).info(
                        "Rejecting multiprocessing child PID %d: parent PID %r not in expected ancestors %r",
                        pid,
                        parent_pid,
                        expected_ancestors,
                    )
                    return False
            else:
                logging.getLogger(__name__).info(
                    "Rejecting multiprocessing child PID %d: cannot confirm parent without expected ancestors",
                    pid,
                )
                return False

        # 4. For direct test Uvicorn processes, validate parent if expected ancestors provided and parent known
        if is_direct_test_uvicorn and expected_ancestors is not None and parent_pid is not None:
            if parent_pid not in expected_ancestors:
                logging.getLogger(__name__).info(
                    "Rejecting test Uvicorn PID %d: parent PID %r not in expected ancestors %r",
                    pid,
                    parent_pid,
                    expected_ancestors,
                )
                return False

        # 5. Fail-safe creation-time validation
        if min_creation_time is not None:
            if creation_epoch is None:
                logging.getLogger(__name__).info(
                    "Rejecting PID %d: min_creation_time was specified (%.3f) but creation_epoch could not be reliably determined",
                    pid,
                    min_creation_time,
                )
                return False
            if creation_epoch < (min_creation_time - 2.0):
                logging.getLogger(__name__).info(
                    "Rejecting PID %d: creation time %.3f is older than test start threshold %.3f",
                    pid,
                    creation_epoch,
                    min_creation_time - 2.0,
                )
                return False

        logging.getLogger(__name__).debug(
            "Verified PID %d as expected test worker (parent=%r, creation=%r, direct=%s, mp=%s)",
            pid,
            parent_pid,
            creation_epoch,
            is_direct_test_uvicorn,
            is_multiprocessing_child,
        )
        return True

    async def _drain_tasks_bounded(
        self,
        tasks: list[asyncio.Task[Any]],
        timeout_seconds: float = 5.0,
        drain_name: str = "tasks",
    ) -> None:
        """
        Drains in-flight test tasks using bounded asyncio.wait().
        Cancels unfinished tasks if initial drain exceeds timeout,
        and reports tasks that remain pending after cancellation.
        """
        task_set = {t for t in tasks if isinstance(t, asyncio.Task)}
        if not task_set:
            return

        # Phase 1: Bounded wait for tasks to complete naturally
        done, pending = await asyncio.wait(task_set, timeout=timeout_seconds)

        # Phase 2: If tasks remain, cancel them and boundedly await cancellation drain
        if pending:
            logging.getLogger(__name__).warning(
                "Initial drain of %s timed out with %d tasks pending; initiating cancellation",
                drain_name,
                len(pending),
            )
            for t in pending:
                t.cancel()

            cancel_done, cancel_pending = await asyncio.wait(
                pending,
                timeout=max(1.0, timeout_seconds / 2.0),
            )
            if cancel_pending:
                logging.getLogger(__name__).error(
                    "Bounded cancellation drain of %s failed: %d tasks remained pending after cancellation timeout: %s",
                    drain_name,
                    len(cancel_pending),
                    [repr(t) for t in cancel_pending],
                )
            done = done | cancel_done

        # Retrieve exceptions on all completed tasks to prevent unhandled exception warnings
        for t in done:
            if not t.cancelled():
                _ = t.exception()

    def _terminate_procs(
        self,
        procs: list[subprocess.Popen[Any]],
        extra_pids: Optional[set[int]] = None,
        min_creation_time: Optional[float] = None,
    ) -> None:
        for p in procs:
            if p.poll() is None:
                try:
                    if os.name == "nt" and hasattr(signal, "CTRL_BREAK_EVENT"):
                        p.send_signal(signal.CTRL_BREAK_EVENT)
                    else:
                        p.terminate()
                except Exception as exc:
                    logging.getLogger(__name__).debug(
                        "Initial graceful signal to PID %s failed: %s; falling back to terminate",
                        p.pid,
                        exc,
                    )
                    try:
                        p.terminate()
                    except Exception as inner_exc:
                        logging.getLogger(__name__).warning(
                            "Fallback terminate on PID %s failed: %s", p.pid, inner_exc
                        )
        deadline = time.monotonic() + 8.0
        for p in procs:
            rem = max(0.2, deadline - time.monotonic())
            if p.poll() is None:
                try:
                    p.wait(timeout=rem)
                except Exception as exc:
                    logging.getLogger(__name__).debug(
                        "Bounded wait on PID %s expired: %s", p.pid, exc
                    )
                    if os.name == "nt":
                        try:
                            subprocess.run(
                                ["taskkill", "/F", "/T", "/PID", str(p.pid)],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=5.0,
                            )
                        except Exception as kill_exc:
                            logging.getLogger(__name__).warning(
                                "taskkill /T on PID %s failed: %s", p.pid, kill_exc
                            )
                    try:
                        p.terminate()
                        p.wait(timeout=2.0)
                    except Exception as term_exc:
                        logging.getLogger(__name__).debug(
                            "Bounded terminate wait on PID %s failed: %s; attempting kill",
                            p.pid,
                            term_exc,
                        )
                        try:
                            p.kill()
                            p.wait(timeout=2.0)
                        except Exception as kill_exc:
                            logging.getLogger(__name__).warning(
                                "Kill on PID %s failed: %s", p.pid, kill_exc
                            )
            for pipe in (p.stdout, p.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception as pipe_exc:
                        logging.getLogger(__name__).warning(
                            "Failed to close process pipe for PID %s: %s", p.pid, pipe_exc
                        )

        # Phase 3: Terminate verified worker child PIDs explicitly on Windows/POSIX
        # to ensure no orphaned worker survives even if the supervisor has already exited.
        if extra_pids:
            ancestor_pids = {p.pid for p in procs if p.pid is not None} | {os.getpid()}
            for pid in extra_pids:
                if any(p.pid == pid for p in procs):
                    continue
                if not self._is_expected_uvicorn_worker(
                    pid,
                    expected_ancestors=ancestor_pids,
                    min_creation_time=min_creation_time,
                ):
                    continue
                # Terminate immediately after verification. The verification-to-termination
                # interval is minimized to the smallest practical window without yields or sleeps,
                # but cannot be completely atomic at the OS level due to potential PID recycling.
                if os.name == "nt":
                    try:
                        res = subprocess.run(
                            ["taskkill", "/F", "/PID", str(pid)],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE,
                            text=True,
                            timeout=5.0,
                        )
                        if res.returncode != 0:
                            logging.getLogger(__name__).warning(
                                "taskkill on verified worker PID %d returned %d: %s",
                                pid,
                                res.returncode,
                                res.stderr.strip() if res.stderr else "unknown",
                            )
                        else:
                            logging.getLogger(__name__).info(
                                "Successfully terminated verified test worker PID %d", pid
                            )
                    except Exception as exc:
                        logging.getLogger(__name__).warning(
                            "Failed to kill verified worker PID %d: %s", pid, exc
                        )
                else:
                    try:
                        os.kill(pid, signal.SIGKILL)
                        logging.getLogger(__name__).info(
                            "Successfully terminated verified test worker PID %d via SIGKILL", pid
                        )
                    except (ProcessLookupError, PermissionError) as exc:
                        logging.getLogger(__name__).debug(
                            "POSIX kill on verified worker PID %d settled: %s", pid, exc
                        )
                    except Exception as exc:
                        logging.getLogger(__name__).warning(
                            "Unexpected error killing verified worker PID %d: %s", pid, exc
                        )

    async def _assert_shared_startup_identity(
        self,
        startup_pids_key: str,
        expected_concurrency_key: str,
        timeout_seconds: float = 30.0,
    ) -> set[int]:
        server_info = self.sync_redis.info("server")
        client_info = self.sync_redis.client_info()
        expected_redis_identity = (str(server_info["run_id"]), int(client_info.get("db", 0)))

        deadline = time.monotonic() + timeout_seconds
        raw_records: set[str] = set()
        while time.monotonic() < deadline:
            raw_records = self.sync_redis.smembers(startup_pids_key)
            if len(raw_records) >= 4:
                break
            await asyncio.sleep(0.1)

        startup_records = [json.loads(r) for r in raw_records]
        self.assertEqual(len(startup_records), 4, f"Expected 4 startup records, got {len(startup_records)}")
        startup_pids = {rec["pid"] for rec in startup_records}
        self.assertEqual(len(startup_pids), 4)
        self.assertTrue(all(isinstance(pid, int) and pid > 0 for pid in startup_pids))
        self.assertTrue(
            all((rec["redis_run_id"], rec["redis_db"]) == expected_redis_identity for rec in startup_records),
            f"Worker Redis identity mismatch: {startup_records} vs {expected_redis_identity}",
        )
        self.assertTrue(
            all(rec["concurrency_key"] == expected_concurrency_key for rec in startup_records),
            f"Worker concurrency key mismatch: {startup_records} vs {expected_concurrency_key}",
        )
        return startup_pids

    async def test_s3_int_4w_01_four_worker_global_cap_deterministic_barrier(self):
        """Test A (S3-INT-4W-01): Single `uvicorn --workers 4` with deterministic Redis barrier."""
        test_start_time = time.time()
        run_tag = uuid.uuid4().hex[:10]
        concurrency_key = f"test_s3_4w:{run_tag}:leases"
        startup_pids_key = f"test_s3_4w:{run_tag}:startup_pids"
        entered_key = f"test_s3_4w:{run_tag}:entered"
        release_key = f"test_s3_4w:{run_tag}:release"
        self.active_test_keys.extend([concurrency_key, startup_pids_key, entered_key, release_key])
        port = _find_free_port()

        procs: list[subprocess.Popen[Any]] = []
        log_files: list[Any] = []
        startup_pids: set[int] = set()
        popen_kwargs: dict[str, Any] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
            db_path, token = self._prepare_temp_db_and_token(tmp_dir)
            log_path = Path(tmp_dir) / "uvicorn_4w.log"
            env = self._build_worker_env(
                db_path, concurrency_key, startup_pids_key, entered_key, release_key
            )
            wave1_tasks: list[asyncio.Task[Any]] = []
            try:
                log_fh = open(log_path, "w", encoding="utf-8", errors="replace")
                log_files.append(log_fh)
                proc = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "uvicorn",
                        "tests.test_redis_scan_concurrency:build_stage3_test_app",
                        "--factory",
                        "--host",
                        "127.0.0.1",
                        "--port",
                        str(port),
                        "--workers",
                        "4",
                        "--log-level",
                        "warning",
                    ],
                    env=env,
                    cwd=os.getcwd(),
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    **popen_kwargs,
                )
                procs.append(proc)

                startup_pids = await self._assert_shared_startup_identity(startup_pids_key, concurrency_key)

                headers = {"Authorization": f"Bearer {token}", "Connection": "close"}
                payload = {"content": "Senior Software Engineer position legitimate job posting text"}
                async with AsyncClient(base_url=f"http://127.0.0.1:{port}", timeout=30.0) as client:
                    # Wait until HTTP /health/redis is accepting
                    health_ok = False
                    for _ in range(50):
                        try:
                            hr = await client.get("/health/redis")
                            if hr.status_code == 200:
                                health_ok = True
                                break
                        except Exception:
                            pass
                        await asyncio.sleep(0.1)
                    self.assertTrue(health_ok, "/health/redis did not return 200 within timeout")

                    # Phase 1: Dispatch 10 scans to occupy the global cap = 10
                    wave1_tasks = [
                        asyncio.create_task(client.post("/scan/", json=payload, headers=headers))
                        for _ in range(10)
                    ]

                    # Confirm all 10 entered barrier and hold all 10 Redis leases
                    deadline = time.monotonic() + 20.0
                    while time.monotonic() < deadline:
                        early_done = [t for t in wave1_tasks if t.done()]
                        if early_done:
                            diag = [repr(t.exception()) if t.exception() else t.result().status_code for t in early_done]
                            self.fail(f"Wave-1 request exited early before barrier release: {diag}")
                        if (
                            self.sync_redis.scard(entered_key) == 10
                            and self.sync_redis.zcard(concurrency_key) == 10
                        ):
                            break
                        await asyncio.sleep(0.05)

                    self.assertEqual(self.sync_redis.scard(entered_key), 10)
                    self.assertEqual(self.sync_redis.zcard(concurrency_key), 10)

                    # Phase 2: Send 10 extra requests while barrier is closed -> must reject 503
                    wave2_responses = await asyncio.gather(
                        *[client.post("/scan/", json=payload, headers=headers) for _ in range(10)]
                    )
                    self.assertTrue(all(r.status_code == 503 for r in wave2_responses))
                    self.assertLessEqual(self.sync_redis.zcard(concurrency_key), 10)
                    self.assertEqual(self.sync_redis.scard(entered_key), 10)

                    # Phase 3: Release barrier & verify all 10 admitted scans finish cleanly
                    self.sync_redis.set(release_key, "1", ex=60)
                    wave1_responses = await asyncio.gather(*wave1_tasks)
                    self.assertTrue(
                        all(r.status_code == 201 for r in wave1_responses),
                        f"Expected all 201, got {[r.status_code for r in wave1_responses]}",
                    )

                # Poll briefly for final ZREM cleanup confirmation
                cleanup_deadline = time.monotonic() + 5.0
                while time.monotonic() < cleanup_deadline and self.sync_redis.zcard(concurrency_key) != 0:
                    await asyncio.sleep(0.05)
                self.assertEqual(self.sync_redis.zcard(concurrency_key), 0)
            except Exception as exc:
                for lf in log_files:
                    try:
                        lf.flush()
                    except Exception as lf_exc:
                        logging.getLogger(__name__).warning("Failed to flush worker log file: %s", lf_exc)
                worker_log_tail = ""
                if log_path.exists():
                    worker_log_tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
                raise type(exc)(f"{exc}\n--- uvicorn_4w.log tail ---\n{worker_log_tail}").with_traceback(
                    exc.__traceback__
                ) from None
            finally:
                try:
                    try:
                        try:
                            self.sync_redis.set(release_key, "1", ex=60)
                        except Exception as exc:
                            logging.getLogger(__name__).warning(
                                "Failed to set release_key in Redis during Test A teardown: %s", exc
                            )
                        if wave1_tasks:
                            await self._drain_tasks_bounded(
                                wave1_tasks,
                                timeout_seconds=5.0,
                                drain_name="test_a_wave1_tasks",
                            )
                    finally:
                        # Process termination must ALWAYS be attempted, even if Redis release or async drain fails
                        try:
                            registered_records = self.sync_redis.smembers(startup_pids_key)
                            for r in registered_records:
                                try:
                                    rec_data = json.loads(r)
                                    if isinstance(rec_data.get("pid"), int) and rec_data["pid"] > 0:
                                        startup_pids.add(rec_data["pid"])
                                except Exception as json_exc:
                                    logging.getLogger(__name__).warning(
                                        "Failed to parse startup record %r from Redis: %s", r, json_exc
                                    )
                        except Exception as exc:
                            logging.getLogger(__name__).warning(
                                "Failed to harvest startup PIDs from Redis during Test A teardown: %s", exc
                            )
                        self._terminate_procs(procs, extra_pids=startup_pids, min_creation_time=test_start_time)
                finally:
                    # Log file closure and Redis coordination key deletion must ALWAYS execute
                    for lf in log_files:
                        try:
                            lf.close()
                        except Exception as exc:
                            logging.getLogger(__name__).warning("Failed to close worker log file: %s", exc)
                    try:
                        self.sync_redis.delete(
                            concurrency_key, startup_pids_key, entered_key, release_key
                        )
                    except Exception as exc:
                        logging.getLogger(__name__).warning(
                            "Failed to delete Redis coordination keys in Test A finally: %s", exc
                        )

    async def test_s3_int_4p_01_four_independent_processes_global_cap_deterministic(self):
        """
        Test B (S3-INT-4P-01): Four independently addressed single-worker Uvicorn processes on
        dedicated ports sharing one Redis concurrency key, proving global limit=10 (not 4x10=40).
        Reuses STAGE3_TEST_ENTERED_KEY (`<pid>:<uuid>`) to derive barrier PIDs without a 5th key.
        """
        run_tag = uuid.uuid4().hex[:10]
        test_start_time = time.time()
        concurrency_key = f"test_s3_4p:{run_tag}:leases"
        startup_pids_key = f"test_s3_4p:{run_tag}:startup_pids"
        entered_key = f"test_s3_4p:{run_tag}:entered"
        release_key = f"test_s3_4p:{run_tag}:release"
        self.active_test_keys.extend([concurrency_key, startup_pids_key, entered_key, release_key])
        ports = [_find_free_port() for _ in range(4)]

        procs: list[subprocess.Popen[Any]] = []
        log_files: list[Any] = []
        log_paths: list[Path] = []
        startup_pids: set[int] = set()
        popen_kwargs: dict[str, Any] = {}
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp_dir:
            db_path, token = self._prepare_temp_db_and_token(tmp_dir)
            env = self._build_worker_env(
                db_path, concurrency_key, startup_pids_key, entered_key, release_key
            )
            wave1_tasks: list[asyncio.Task[Any]] = []
            try:
                for idx, p in enumerate(ports):
                    lp = Path(tmp_dir) / f"uvicorn_4p_{idx}.log"
                    log_paths.append(lp)
                    lf = open(lp, "w", encoding="utf-8", errors="replace")
                    log_files.append(lf)
                    proc = subprocess.Popen(
                        [
                            sys.executable,
                            "-m",
                            "uvicorn",
                            "tests.test_redis_scan_concurrency:build_stage3_test_app",
                            "--factory",
                            "--host",
                            "127.0.0.1",
                            "--port",
                            str(p),
                            "--workers",
                            "1",
                            "--log-level",
                            "warning",
                        ],
                        env=env,
                        cwd=os.getcwd(),
                        stdout=lf,
                        stderr=subprocess.STDOUT,
                        **popen_kwargs,
                    )
                    procs.append(proc)

                startup_pids = await self._assert_shared_startup_identity(startup_pids_key, concurrency_key)

                headers = {"Authorization": f"Bearer {token}", "Connection": "close"}
                payload = {"content": "Senior Cloud Engineer position legitimate job posting text"}
                async with AsyncClient(timeout=30.0) as client:
                    # Wait until every single process responds 200 on /health/redis
                    for p in ports:
                        health_ok = False
                        for _ in range(50):
                            try:
                                hr = await client.get(f"http://127.0.0.1:{p}/health/redis")
                                if hr.status_code == 200:
                                    health_ok = True
                                    break
                            except Exception:
                                pass
                            await asyncio.sleep(0.1)
                        self.assertTrue(health_ok, f"/health/redis on port {p} did not return 200")

                    # Wave 1 exact distribution [3, 3, 2, 2] = 10 across ports[0..3]
                    wave1_counts = [3, 3, 2, 2]
                    wave1_tasks = [
                        asyncio.create_task(
                            client.post(f"http://127.0.0.1:{ports[idx]}/scan/", json=payload, headers=headers)
                        )
                        for idx, cnt in enumerate(wave1_counts)
                        for _ in range(cnt)
                    ]

                    # Wait until all 10 entered barrier AND all 4 distinct PIDs derived from ENTERED_KEY match startup_pids
                    deadline = time.monotonic() + 20.0
                    entered_members: set[str] = set()
                    while time.monotonic() < deadline:
                        early_done = [t for t in wave1_tasks if t.done()]
                        if early_done:
                            diag = [repr(t.exception()) if t.exception() else t.result().status_code for t in early_done]
                            self.fail(f"Wave-1 request exited early before barrier release: {diag}")
                        entered_members = self.sync_redis.smembers(entered_key)
                        zcard = self.sync_redis.zcard(concurrency_key)
                        self.assertLessEqual(zcard, 10)
                        if len(entered_members) == 10 and zcard == 10:
                            break
                        await asyncio.sleep(0.05)

                    barrier_pids = {int(member.split(":", 1)[0]) for member in entered_members}
                    self.assertEqual(len(entered_members), 10)
                    self.assertEqual(self.sync_redis.zcard(concurrency_key), 10)
                    self.assertEqual(len(barrier_pids), 4)
                    self.assertEqual(barrier_pids, startup_pids)

                    # Wave 2 exact distribution [3, 3, 2, 2] = 10 additional requests across ports[0..3]
                    # Each individual process only has 2 or 3 local active scans (<10); global cap=10 rejects all 10!
                    wave2_tasks = [
                        asyncio.create_task(
                            client.post(f"http://127.0.0.1:{ports[idx]}/scan/", json=payload, headers=headers)
                        )
                        for idx, cnt in enumerate(wave1_counts)
                        for _ in range(cnt)
                    ]
                    wave2_responses = await asyncio.gather(*wave2_tasks)
                    self.assertTrue(
                        all(r.status_code == 503 for r in wave2_responses),
                        f"Expected all Wave 2 responses 503, got {[r.status_code for r in wave2_responses]}",
                    )
                    self.assertLessEqual(self.sync_redis.zcard(concurrency_key), 10)

                    # Release barrier and confirm all 10 Wave-1 scans complete 201 and leases drain to 0
                    self.sync_redis.set(release_key, "1", ex=60)
                    wave1_responses = await asyncio.gather(*wave1_tasks)
                    self.assertTrue(
                        all(r.status_code == 201 for r in wave1_responses),
                        f"Expected all Wave 1 responses 201, got {[r.status_code for r in wave1_responses]}",
                    )

                cleanup_deadline = time.monotonic() + 5.0
                while time.monotonic() < cleanup_deadline and self.sync_redis.zcard(concurrency_key) != 0:
                    await asyncio.sleep(0.05)
                self.assertEqual(self.sync_redis.zcard(concurrency_key), 0)
            except Exception as exc:
                for lf in log_files:
                    try:
                        lf.flush()
                    except Exception as lf_exc:
                        logging.getLogger(__name__).warning("Failed to flush worker log file: %s", lf_exc)
                tails = []
                for lp in log_paths:
                    if lp.exists():
                        tails.append(f"=== {lp.name} ===\n{lp.read_text(encoding='utf-8', errors='replace')[-2000:]}")
                joined_tails = "\n".join(tails)
                raise type(exc)(f"{exc}\n--- worker log tails ---\n{joined_tails}").with_traceback(
                    exc.__traceback__
                ) from None
            finally:
                try:
                    try:
                        try:
                            self.sync_redis.set(release_key, "1", ex=60)
                        except Exception as exc:
                            logging.getLogger(__name__).warning(
                                "Failed to set release_key in Redis during Test B teardown: %s", exc
                            )
                        if wave1_tasks:
                            await self._drain_tasks_bounded(
                                wave1_tasks,
                                timeout_seconds=5.0,
                                drain_name="test_b_wave1_tasks",
                            )
                    finally:
                        # Process termination must ALWAYS be attempted, even if Redis release or async drain fails
                        try:
                            registered_records = self.sync_redis.smembers(startup_pids_key)
                            for r in registered_records:
                                try:
                                    rec_data = json.loads(r)
                                    if isinstance(rec_data.get("pid"), int) and rec_data["pid"] > 0:
                                        startup_pids.add(rec_data["pid"])
                                except Exception as json_exc:
                                    logging.getLogger(__name__).warning(
                                        "Failed to parse startup record %r from Redis: %s", r, json_exc
                                    )
                        except Exception as exc:
                            logging.getLogger(__name__).warning(
                                "Failed to harvest startup PIDs from Redis during Test B teardown: %s", exc
                            )
                        self._terminate_procs(procs, extra_pids=startup_pids, min_creation_time=test_start_time)
                finally:
                    # Log file closure and Redis coordination key deletion must ALWAYS execute
                    for lf in log_files:
                        try:
                            lf.close()
                        except Exception as exc:
                            logging.getLogger(__name__).warning("Failed to close worker log file: %s", exc)
                    try:
                        self.sync_redis.delete(
                            concurrency_key, startup_pids_key, entered_key, release_key
                        )
                    except Exception as exc:
                        logging.getLogger(__name__).warning(
                            "Failed to delete Redis coordination keys in Test B finally: %s", exc
                        )
