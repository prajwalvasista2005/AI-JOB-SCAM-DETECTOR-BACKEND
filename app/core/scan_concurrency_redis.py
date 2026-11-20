"""
Redis-backed Distributed Global Scan Concurrency Limiter.
Enforces a cluster-wide active scan cap across all FastAPI/Uvicorn workers using:
- Atomic Redis Lua lease scripts backed by authoritative Redis server TIME.
- Explicit lease acquisition, periodic background renewal, and verified release.
- Cancellation-safe acquisition drain (never issuing speculative ZREM on unresolved acquire).
- Bounded dependency teardown with explicit uncertain-outcome classification and
  sanitized InvariantViolationRegistry telemetry.
"""

from __future__ import annotations

import asyncio
from collections import deque
import dataclasses
import datetime
import enum
import logging
import math
import random
import threading
import time
from typing import Any, Awaitable, Callable, Optional
import uuid

import redis.asyncio as aioredis
from redis.exceptions import (
    ConnectionError as RedisConnectionError,
    TimeoutError as RedisTimeoutError,
)

from app.core.config import settings
from app.core.redis import get_redis_client

logger = logging.getLogger(__name__)

# Bounded polling interval when waiting for admission up to SCAN_CONCURRENCY_TIMEOUT_SECONDS.
_ACQUIRE_POLL_MIN_SECONDS = 0.03
_ACQUIRE_POLL_MAX_SECONDS = 0.08
# Extra ZSET key expiration padding beyond the longest individual lease score.
_KEY_EXPIRE_PADDING_SECONDS = 15
# Minimum lease-drain wait after signalling renewal cancellation.
_RENEWAL_DRAIN_TIMEOUT_SECONDS = 1.0
# Teardown Phase 1 slack above the socket-bound release wait before Phase 2 cancels cleanup.
_PHASE1_TEARDOWN_BUFFER_SECONDS = 1.5
# Cancellation drain grace window for in-flight subtasks.
_TASK_CANCEL_DRAIN_TIMEOUT_SECONDS = 1.0
# Phase 2 outer cleanup drain budget (> subtask drain timeout so child unwinds finish first).
_PHASE2_CLEANUP_DRAIN_TIMEOUT_SECONDS = _TASK_CANCEL_DRAIN_TIMEOUT_SECONDS + 0.5

REDIS_CONCURRENCY_OUTAGE_EXCEPTIONS = (
    RedisConnectionError,
    RedisTimeoutError,
    TimeoutError,
    asyncio.TimeoutError,
)


# Atomic Lua script to acquire a global scan lease.
# KEYS[1]: sorted set key (default scan:concurrency:leases)
# ARGV[1]: limit (max global concurrency)
# ARGV[2]: lease_id (unique per admission attempt)
# ARGV[3]: ttl_ms (SCAN_LEASE_TTL_SECONDS in milliseconds)
# ARGV[4]: key_ttl_seconds (EXPIRE safety horizon for idle cleanup)
# Returns: {acquired (1 or 0), active_count, expiry_ms}
LUA_ACQUIRE_LEASE = """
local key = KEYS[1]
local limit = tonumber(ARGV[1])
local lease_id = ARGV[2]
local ttl_ms = tonumber(ARGV[3])
local key_ttl_seconds = tonumber(ARGV[4])

local time_res = redis.call('TIME')
local now_sec = tonumber(time_res[1])
local now_usec = tonumber(time_res[2])
local now_ms = (now_sec * 1000) + math.floor(now_usec / 1000)

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms)
local active = redis.call('ZCARD', key)

if active < limit then
    local expiry_ms = now_ms + ttl_ms
    redis.call('ZADD', key, expiry_ms, lease_id)
    redis.call('EXPIRE', key, key_ttl_seconds)
    return {1, active + 1, expiry_ms}
else
    return {0, active, 0}
end
"""


# Atomic Lua script to renew an active lease only if still owned and unexpired.
# KEYS[1]: sorted set key
# ARGV[1]: lease_id
# ARGV[2]: ttl_ms
# ARGV[3]: key_ttl_seconds
# Returns: {renewed (1 or 0), new_expiry_ms}
LUA_RENEW_LEASE = """
local key = KEYS[1]
local lease_id = ARGV[1]
local ttl_ms = tonumber(ARGV[2])
local key_ttl_seconds = tonumber(ARGV[3])

local time_res = redis.call('TIME')
local now_sec = tonumber(time_res[1])
local now_usec = tonumber(time_res[2])
local now_ms = (now_sec * 1000) + math.floor(now_usec / 1000)

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms)
local score = redis.call('ZSCORE', key, lease_id)
if not score then
    return {0, 0}
end

local new_expiry_ms = now_ms + ttl_ms
redis.call('ZADD', key, new_expiry_ms, lease_id)
redis.call('EXPIRE', key, key_ttl_seconds)
return {1, new_expiry_ms}
"""


# Atomic Lua script to release a confirmed lease by lease_id.
# KEYS[1]: sorted set key
# ARGV[1]: lease_id
# Returns: {removed (1 or 0), remaining_count}
LUA_RELEASE_LEASE = """
local key = KEYS[1]
local lease_id = ARGV[1]

local removed = redis.call('ZREM', key, lease_id)
local remaining = redis.call('ZCARD', key)
return {removed, remaining}
"""


class AcquireOutcome(str, enum.Enum):
    ACQUIRED = "acquired"
    REJECTED_SATURATED = "rejected_saturated"
    CANCELLED_BEFORE_CONFIRM = "cancelled_before_confirm"
    UNCERTAIN_TIMEOUT = "uncertain_timeout"


class CleanupStatus(str, enum.Enum):
    NOT_NEEDED = "not_needed"
    RELEASED = "released"
    ALREADY_ABSENT = "already_absent"
    UNCERTAIN_OUTAGE = "uncertain_outage"
    UNCERTAIN_CANCELLED = "uncertain_cancelled"
    UNCERTAIN_RENEWAL_FAILED = "uncertain_renewal_failed"


class SlotState(enum.Enum):
    DEPENDENCY_OWNED = 0
    WORKER_ACCEPTED = 1
    RELEASED = 2


class RedisConcurrencyOutageError(Exception):
    """Raised when Redis cannot confirm global admission due to outage or timeout."""


@dataclasses.dataclass(frozen=True)
class InvariantViolationRecord:
    timestamp: str
    kind: str
    phase: str
    detail: str


class InvariantViolationRegistry:
    """
    Thread-safe bounded registry recording sanitized concurrency invariant anomalies
    and retaining strong references (with done callbacks) to undrained asyncio tasks
    until they settle cleanly.
    """

    def __init__(self, maxlen: int = 200) -> None:
        self._lock = threading.Lock()
        self._records: deque[InvariantViolationRecord] = deque(maxlen=max(1, maxlen))
        self._total_count = 0
        self._undrained_tasks: dict[asyncio.Task[Any], tuple[str, str]] = {}

    def record(self, kind: str, phase: str, detail: str) -> InvariantViolationRecord:
        entry = InvariantViolationRecord(
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            kind=kind,
            phase=phase,
            detail=detail,
        )
        with self._lock:
            self._records.append(entry)
            self._total_count += 1
        return entry

    def _consume_finished_task(
        self,
        task: asyncio.Task[Any],
        kind: str,
        phase: str,
    ) -> None:
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            err_cls = type(exc).__name__
            logger.error(
                "Late exception from undrained task; kind=%s phase=%s error_class=%s",
                kind,
                phase,
                err_cls,
            )
            self.record(
                kind=f"{kind}_late_exception",
                phase=phase,
                detail=f"error_class={err_cls}",
            )

    def _on_undrained_task_done(self, task: asyncio.Task[Any]) -> None:
        with self._lock:
            meta = self._undrained_tasks.pop(task, None)
        kind, phase = meta if meta is not None else ("undrained_task", "unknown")
        self._consume_finished_task(task, kind=kind, phase=phase)

    def register_undrained_task(
        self,
        task: asyncio.Task[Any],
        *,
        kind: str,
        phase: str,
        detail: str,
    ) -> InvariantViolationRecord:
        """
        Records an undrained-task invariant violation and retains a strong handle to
        `task` with a done callback so completion cleans up the handle and captures
        any late exception without emitting unretrieved-task warnings.
        """
        entry = self.record(kind=kind, phase=phase, detail=detail)
        if task.done():
            self._consume_finished_task(task, kind=kind, phase=phase)
            return entry

        with self._lock:
            self._undrained_tasks[task] = (kind, phase)
        task.add_done_callback(self._on_undrained_task_done)
        return entry

    @property
    def active_undrained_count(self) -> int:
        with self._lock:
            return len(self._undrained_tasks)

    def snapshot(self) -> list[InvariantViolationRecord]:
        with self._lock:
            return list(self._records)

    @property
    def total_count(self) -> int:
        with self._lock:
            return self._total_count

    def reset(self) -> None:
        with self._lock:
            self._records.clear()
            self._total_count = 0
            self._undrained_tasks.clear()


invariant_violations = InvariantViolationRegistry()


def _lease_key_ttl_seconds(lease_ttl_seconds: float) -> int:
    return max(5, int(math.ceil(lease_ttl_seconds)) + _KEY_EXPIRE_PADDING_SECONDS)


def _compute_socket_bound_wait() -> float:
    return max(0.2, float(settings.REDIS_SOCKET_TIMEOUT_SECONDS) + 1.0)


async def _wait_task_shielded_bounded(
    task: asyncio.Task[Any],
    timeout: float,
) -> tuple[bool, Optional[asyncio.CancelledError]]:
    """
    Waits for `task` up to `timeout` seconds using asyncio.wait (without spawning
    additional background tasks), suppressing outer CancelledError until bounded
    settlement completes and returning any captured outer CancelledError.
    """
    captured_cancel: Optional[asyncio.CancelledError] = None
    deadline = time.monotonic() + max(0.0, timeout)

    while not task.done():
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            break
        try:
            await asyncio.wait({task}, timeout=remaining)
        except asyncio.CancelledError as cancel_exc:
            if captured_cancel is None:
                captured_cancel = cancel_exc
            # Continue draining inside remaining budget so task state settles cleanly.
    return task.done(), captured_cancel


async def _cancel_and_drain_task(
    task: asyncio.Task[Any],
    *,
    kind: str,
    phase: str,
    detail: str,
    drain_timeout: Optional[float] = None,
) -> Optional[asyncio.CancelledError]:
    """Cancels an unresolved task, awaits bounded drain, and tracks any undrained handle."""
    if not task.done():
        task.cancel()
    timeout = drain_timeout if drain_timeout is not None else _TASK_CANCEL_DRAIN_TIMEOUT_SECONDS
    done, extra_cancel = await _wait_task_shielded_bounded(task, timeout)
    if not done:
        invariant_violations.register_undrained_task(
            task,
            kind=kind,
            phase=phase,
            detail=detail,
        )
    elif not task.cancelled():
        _ = task.exception()  # Retrieve to avoid unawaited task exception warning.
    return extra_cancel


async def _execute_release_lease(
    redis_client: aioredis.Redis,
    key: str,
    lease_id: str,
    bound_timeout: float,
    *,
    allow_cancellation: bool = True,
) -> tuple[CleanupStatus, Optional[asyncio.CancelledError]]:
    """
    Executes LUA_RELEASE_LEASE under a bounded wait with outcome classification.
    When `allow_cancellation=True`, an outer cancellation (e.g. Phase 2 teardown)
    interrupts the release wait, cancels/drains the child task, and re-raises
    CancelledError so cleanup_task records UNCERTAIN_CANCELLED.
    """
    release_task: asyncio.Task[Any] = asyncio.create_task(
        redis_client.eval(LUA_RELEASE_LEASE, 1, key, lease_id)
    )
    captured_cancel: Optional[asyncio.CancelledError] = None
    if allow_cancellation:
        try:
            await asyncio.wait({release_task}, timeout=max(0.0, bound_timeout))
        except asyncio.CancelledError:
            await _cancel_and_drain_task(
                release_task,
                kind="release_task_undrained",
                phase="cleanup",
                detail="Cancelled Redis lease release task did not drain cleanly",
            )
            raise
        done = release_task.done()
    else:
        done, captured_cancel = await _wait_task_shielded_bounded(release_task, bound_timeout)

    if not done:
        extra_cancel = await _cancel_and_drain_task(
            release_task,
            kind="release_task_undrained",
            phase="cleanup",
            detail="Redis lease release task did not drain cleanly after cancellation",
        )
        if captured_cancel is None:
            captured_cancel = extra_cancel
        return CleanupStatus.UNCERTAIN_OUTAGE, captured_cancel

    if release_task.cancelled():
        invariant_violations.record(
            kind="release_cancelled",
            phase="cleanup",
            detail="Redis lease release task was cancelled before completion",
        )
        return CleanupStatus.UNCERTAIN_CANCELLED, captured_cancel

    exc = release_task.exception()
    if exc is not None:
        err_cls = type(exc).__name__
        logger.warning(
            "Scan concurrency cleanup uncertain; phase=release error_class=%s",
            err_cls,
        )
        invariant_violations.record(
            kind="release_exception",
            phase="cleanup",
            detail=f"error_class={err_cls}",
        )
        return CleanupStatus.UNCERTAIN_OUTAGE, captured_cancel

    raw_res = release_task.result()
    if isinstance(raw_res, (list, tuple)) and len(raw_res) >= 1 and int(raw_res[0]) >= 1:
        return CleanupStatus.RELEASED, captured_cancel
    return CleanupStatus.ALREADY_ABSENT, captured_cancel


async def _cancel_and_drain_acq_task(acq_task: asyncio.Task[Any]) -> Optional[asyncio.CancelledError]:
    """Cancels an unresolved acquisition task and awaits its bounded completion."""
    return await _cancel_and_drain_task(
        acq_task,
        kind="acquire_task_undrained",
        phase="acquire",
        detail="Timed-out acquisition task did not drain within cancellation grace window",
    )


@dataclasses.dataclass(frozen=True)
class LeaseAcquisitionResult:
    outcome: AcquireOutcome
    lease_id: Optional[str] = None
    active_count: int = 0
    expiry_ms: int = 0


async def acquire_lease_redis(
    redis_client: aioredis.Redis,
    key: str,
    limit: int,
    ttl_seconds: float,
    timeout_seconds: float,
) -> LeaseAcquisitionResult:
    """
    Attempts to acquire a lease in Redis within `timeout_seconds`.
    - Returns LeaseAcquisitionResult(ACQUIRED, lease_id=...) on grant.
    - Returns LeaseAcquisitionResult(REJECTED_SATURATED) when capacity remains full.
    - Raises RedisConcurrencyOutageError on Redis outage or socket timeout (fail-closed,
      WITHOUT issuing a speculative ZREM when response confirmation timed out).
    - Preserves outer asyncio.CancelledError safely: settles any in-flight LUA_ACQUIRE_LEASE
      first; releases ONLY if Redis confirmed ACQUIRED; never sends speculative ZREM if
      acquisition remains unresolved.
    """
    lease_id = uuid.uuid4().hex
    ttl_ms = max(1, int(math.ceil(ttl_seconds * 1000.0)))
    key_ttl = _lease_key_ttl_seconds(ttl_seconds)
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    bound_wait = _compute_socket_bound_wait()

    while True:
        acq_task: asyncio.Task[Any] = asyncio.create_task(
            redis_client.eval(LUA_ACQUIRE_LEASE, 1, key, limit, lease_id, ttl_ms, key_ttl)
        )
        try:
            # Wait via asyncio.wait so outer CancelledError does NOT prematurely cancel
            # an in-flight LUA_ACQUIRE_LEASE socket read before we settle its result.
            await asyncio.wait({acq_task})
            raw_res = acq_task.result()
        except asyncio.CancelledError as outer_cancel:
            # Settle any in-flight acquisition before deciding whether release is safe.
            done, _ = await _wait_task_shielded_bounded(acq_task, bound_wait)
            if done and not acq_task.cancelled():
                acq_exc = acq_task.exception()
                if acq_exc is None:
                    res = acq_task.result()
                    if isinstance(res, (list, tuple)) and len(res) >= 1 and int(res[0]) == 1:
                        logger.info(
                            "Scan concurrency acquire confirmed during cancellation; releasing lease cleanly"
                        )
                        rel_status, _ = await _execute_release_lease(
                            redis_client, key, lease_id, bound_wait, allow_cancellation=False
                        )
                        if rel_status not in (CleanupStatus.RELEASED, CleanupStatus.ALREADY_ABSENT):
                            logger.warning(
                                "Scan concurrency cancellation release uncertain; status=%s ttl_seconds=%s",
                                rel_status.value,
                                ttl_seconds,
                            )
                else:
                    # Completed with exception (e.g. outage/timeout): do not send speculative ZREM;
                    # let SCAN_LEASE_TTL_SECONDS reclaim if server executed prior to error.
                    logger.warning(
                        "Scan concurrency acquire cancelled with ambiguous completion; phase=acquire outcome=%s error_class=%s ttl_seconds=%s",
                        AcquireOutcome.CANCELLED_BEFORE_CONFIRM.value,
                        type(acq_exc).__name__,
                        ttl_seconds,
                    )
            else:
                # Unresolved within bounded wait -> cancel/drain task and DO NOT send ZREM
                # (prevents ZREM overtaking an in-flight ZADD on Redis). Rely on lease TTL.
                await _cancel_and_drain_acq_task(acq_task)
                logger.warning(
                    "Scan concurrency acquire remained unresolved on cancellation; relying on lease TTL; phase=acquire outcome=%s ttl_seconds=%s",
                    AcquireOutcome.CANCELLED_BEFORE_CONFIRM.value,
                    ttl_seconds,
                )
                invariant_violations.record(
                    kind="acquire_unresolved_on_cancel",
                    phase="acquire",
                    detail=f"relying_on_ttl_seconds={ttl_seconds}",
                )
            raise outer_cancel
        except REDIS_CONCURRENCY_OUTAGE_EXCEPTIONS as exc:
            err_cls = type(exc).__name__
            if isinstance(exc, (RedisTimeoutError, TimeoutError, asyncio.TimeoutError)):
                # Normal acquire timeout (no outer cancellation): Redis may have executed
                # LUA_ACQUIRE_LEASE server-side. Fail closed immediately with NO speculative ZREM;
                # capacity recovers via SCAN_LEASE_TTL_SECONDS expiry and ZREMRANGEBYSCORE pruning.
                logger.warning(
                    "Scan concurrency acquire uncertain; phase=acquire outcome=%s error_class=%s ttl_seconds=%s",
                    AcquireOutcome.UNCERTAIN_TIMEOUT.value,
                    err_cls,
                    ttl_seconds,
                )
            else:
                logger.warning(
                    "Scan concurrency acquire failed due to Redis outage; phase=acquire error_class=%s",
                    err_cls,
                )
            raise RedisConcurrencyOutageError(f"Redis scan concurrency outage: {err_cls}") from exc

        if not isinstance(raw_res, (list, tuple)) or len(raw_res) < 3:
            raise RuntimeError("Malformed response from Redis scan concurrency Lua script")

        acquired_flag = int(raw_res[0])
        active_count = int(raw_res[1])
        expiry_ms = int(raw_res[2])

        if acquired_flag == 1:
            return LeaseAcquisitionResult(
                outcome=AcquireOutcome.ACQUIRED,
                lease_id=lease_id,
                active_count=active_count,
                expiry_ms=expiry_ms,
            )

        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            return LeaseAcquisitionResult(
                outcome=AcquireOutcome.REJECTED_SATURATED,
                lease_id=None,
                active_count=active_count,
                expiry_ms=0,
            )

        sleep_for = min(
            remaining,
            random.uniform(_ACQUIRE_POLL_MIN_SECONDS, _ACQUIRE_POLL_MAX_SECONDS),
        )
        await asyncio.sleep(sleep_for)


class RedisScanAdmissionSlot:
    """
    Thread-safe, atomic distributed admission slot managing a Redis concurrency lease
    and its background asyncio renewal task.
    Preserves the exact SlotState / accept_worker / release_from_* API used by
    app/routers/scan.py and tests.
    """

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        redis_client: aioredis.Redis,
        key: str,
        lease_id: str,
        lease_ttl_seconds: Optional[float] = None,
        renewal_interval_seconds: Optional[float] = None,
        on_cleanup_complete: Optional[Callable[[CleanupStatus], None]] = None,
    ) -> None:
        self._loop = loop
        self._redis_client = redis_client
        self._key = key
        self._lease_id = lease_id
        self._lease_ttl_seconds = (
            float(lease_ttl_seconds)
            if lease_ttl_seconds is not None
            else float(settings.SCAN_LEASE_TTL_SECONDS)
        )
        self._renewal_interval_seconds = (
            float(renewal_interval_seconds)
            if renewal_interval_seconds is not None
            else float(settings.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS)
        )
        self._on_cleanup_complete = on_cleanup_complete

        self._state = SlotState.DEPENDENCY_OWNED
        self._lock = threading.Lock()
        self._renewal_stopped = False
        self._stop_event = asyncio.Event()
        self._renewal_task: Optional[asyncio.Task[None]] = None
        self._cleanup_task: Optional[asyncio.Task[CleanupStatus]] = None
        self._cleanup_status: Optional[CleanupStatus] = None
        self._ownership_lost = False
        self._renewal_failed = False

    @property
    def state(self) -> SlotState:
        with self._lock:
            return self._state

    @property
    def lease_id(self) -> str:
        return self._lease_id

    @property
    def cleanup_status(self) -> Optional[CleanupStatus]:
        with self._lock:
            return self._cleanup_status

    @property
    def ownership_lost(self) -> bool:
        with self._lock:
            return self._ownership_lost

    def start_renewal(self) -> asyncio.Task[None]:
        if self._renewal_task is None:
            self._renewal_task = asyncio.create_task(self._renewal_loop())
        return self._renewal_task

    def accept_worker(self) -> bool:
        with self._lock:
            if self._state == SlotState.DEPENDENCY_OWNED:
                self._state = SlotState.WORKER_ACCEPTED
                return True
            return False

    def release_from_dependency(self) -> None:
        self._transition_to_released(expected_state=SlotState.DEPENDENCY_OWNED)

    def release_from_worker(self) -> None:
        self._transition_to_released(expected_state=SlotState.WORKER_ACCEPTED)

    def _is_renewal_stopped(self) -> bool:
        with self._lock:
            return self._renewal_stopped

    def _signal_stop_on_loop(self) -> None:
        self._stop_event.set()

    def _transition_to_released(self, expected_state: SlotState) -> bool:
        should_signal = False
        with self._lock:
            if self._state == expected_state:
                self._state = SlotState.RELEASED
                self._renewal_stopped = True
                should_signal = True

        if should_signal and not self._loop.is_closed():
            try:
                running_loop: Optional[asyncio.AbstractEventLoop]
                try:
                    running_loop = asyncio.get_running_loop()
                except RuntimeError:
                    running_loop = None

                if running_loop is self._loop:
                    self._stop_event.set()
                else:
                    self._loop.call_soon_threadsafe(self._signal_stop_on_loop)
            except RuntimeError:
                logger.debug("Event loop closed before Redis lease renewal stop could be signaled")
        return should_signal

    async def _renewal_loop(self) -> None:
        """
        Periodically renews the lease until stopped cleanly.
        Retries transient Redis outage exceptions briefly rather than crashing immediately,
        while surfacing permanent ownership loss or unexpected exceptions via
        InvariantViolationRegistry.
        """
        ttl_ms = max(1, int(math.ceil(self._lease_ttl_seconds * 1000.0)))
        key_ttl = _lease_key_ttl_seconds(self._lease_ttl_seconds)
        next_wait = self._renewal_interval_seconds

        while not self._is_renewal_stopped():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=next_wait)
                break  # Stop event was set cleanly
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                raise

            if self._is_renewal_stopped():
                break

            renew_task: asyncio.Task[Any] = asyncio.create_task(
                self._redis_client.eval(
                    LUA_RENEW_LEASE, 1, self._key, self._lease_id, ttl_ms, key_ttl
                )
            )
            try:
                await asyncio.wait({renew_task})
                raw_res = renew_task.result()
            except asyncio.CancelledError:
                await _cancel_and_drain_task(
                    renew_task,
                    kind="renewal_task_undrained",
                    phase="renewal",
                    detail="Cancelled renewal Lua task did not drain within cancellation grace window",
                )
                raise
            except REDIS_CONCURRENCY_OUTAGE_EXCEPTIONS as exc:
                err_cls = type(exc).__name__
                logger.warning(
                    "Scan concurrency lease renewal transient outage; error_class=%s ttl_seconds=%s",
                    err_cls,
                    self._lease_ttl_seconds,
                )
                invariant_violations.record(
                    kind="renewal_redis_outage",
                    phase="renewal",
                    detail=f"error_class={err_cls}; transient Redis error during renewal",
                )
                # Retry promptly after transient outage unless stopped.
                next_wait = min(2.0, max(0.2, self._renewal_interval_seconds / 4.0))
                continue
            except Exception as exc:
                err_cls = type(exc).__name__
                with self._lock:
                    self._renewal_failed = True
                logger.error(
                    "Scan concurrency lease renewal failed unexpectedly; error_class=%s ttl_seconds=%s",
                    err_cls,
                    self._lease_ttl_seconds,
                )
                invariant_violations.record(
                    kind="renewal_unexpected_exception",
                    phase="renewal",
                    detail=f"error_class={err_cls}; active worker thread continues without guaranteed lease",
                )
                raise

            if not isinstance(raw_res, (list, tuple)) or len(raw_res) < 2:
                with self._lock:
                    self._renewal_failed = True
                invariant_violations.record(
                    kind="renewal_malformed_response",
                    phase="renewal",
                    detail="Malformed Redis response during lease renewal",
                )
                raise RuntimeError("Malformed response from Redis lease renewal Lua script")

            renewed_flag = int(raw_res[0])
            if renewed_flag == 0:
                with self._lock:
                    self._ownership_lost = True
                logger.error(
                    "Scan concurrency lease ownership lost during active scan; ttl_seconds=%s",
                    self._lease_ttl_seconds,
                )
                invariant_violations.record(
                    kind="lease_ownership_lost",
                    phase="renewal",
                    detail="Lease missing or expired in Redis while scan execution remained active",
                )
                return

            next_wait = self._renewal_interval_seconds

    async def _perform_slot_cleanup(self) -> CleanupStatus:
        """Stops/drains the renewal task, inspects its outcome, and releases the Redis lease."""
        with self._lock:
            self._renewal_stopped = True
            if self._state != SlotState.RELEASED:
                self._state = SlotState.RELEASED
        self._stop_event.set()

        renewal_issue_status: Optional[CleanupStatus] = None
        if self._renewal_task is not None:
            if not self._renewal_task.done():
                try:
                    await asyncio.wait(
                        {self._renewal_task}, timeout=_RENEWAL_DRAIN_TIMEOUT_SECONDS
                    )
                except asyncio.CancelledError:
                    await _cancel_and_drain_task(
                        self._renewal_task,
                        kind="renewal_task_undrained",
                        phase="cleanup",
                        detail="Cancelled renewal task failed to drain within shutdown window",
                    )
                    raise
                if not self._renewal_task.done():
                    await _cancel_and_drain_task(
                        self._renewal_task,
                        kind="renewal_task_undrained",
                        phase="cleanup",
                        detail="Renewal task failed to drain within shutdown window",
                        drain_timeout=_TASK_CANCEL_DRAIN_TIMEOUT_SECONDS + 0.1,
                    )

            if self._renewal_task.done() and not self._renewal_task.cancelled():
                ren_exc = self._renewal_task.exception()
                if ren_exc is not None:
                    renewal_issue_status = CleanupStatus.UNCERTAIN_RENEWAL_FAILED
                    invariant_violations.record(
                        kind="renewal_task_exception_observed",
                        phase="cleanup",
                        detail=f"error_class={type(ren_exc).__name__}",
                    )
                elif self._ownership_lost:
                    renewal_issue_status = CleanupStatus.UNCERTAIN_RENEWAL_FAILED

        bound_wait = _compute_socket_bound_wait()
        release_status, release_cancel = await _execute_release_lease(
            self._redis_client,
            self._key,
            self._lease_id,
            bound_wait,
            allow_cancellation=True,
        )
        if release_cancel is not None:
            # Propagate cancellation only if outer cleanup was interrupted inside release.
            return CleanupStatus.UNCERTAIN_CANCELLED

        if renewal_issue_status is not None and release_status == CleanupStatus.ALREADY_ABSENT:
            return CleanupStatus.UNCERTAIN_RENEWAL_FAILED
        return release_status

    async def aclose_and_cleanup(self) -> CleanupStatus:
        """
        Bounded two-phase dependency teardown settlement:
        - Phase 1: Awaits cleanup_task up to (REDIS_SOCKET_TIMEOUT_SECONDS + 1.0) + buffer
          even under outer CancelledError (preserving original CancelledError).
        - Phase 2: If Phase 1 times out and cleanup_task is still running, cancels cleanup_task
          and drains termination cleanly, classifying cancelled/incomplete cleanup as
          UNCERTAIN_CANCELLED (never false success).
        - Re-raises captured outer CancelledError after bounded cleanup completes.
        """
        with self._lock:
            if self._cleanup_status is not None:
                return self._cleanup_status
            if self._cleanup_task is None:
                self._cleanup_task = asyncio.create_task(self._perform_slot_cleanup())
            cleanup_task = self._cleanup_task

        phase1_budget = _compute_socket_bound_wait() + _PHASE1_TEARDOWN_BUFFER_SECONDS
        done, outer_cancel = await _wait_task_shielded_bounded(cleanup_task, phase1_budget)

        if not done and not cleanup_task.done():
            cleanup_task.cancel()
            phase2_done, extra_cancel = await _wait_task_shielded_bounded(
                cleanup_task, _PHASE2_CLEANUP_DRAIN_TIMEOUT_SECONDS
            )
            if outer_cancel is None:
                outer_cancel = extra_cancel
            if not phase2_done:
                invariant_violations.register_undrained_task(
                    cleanup_task,
                    kind="cleanup_task_undrained",
                    phase="teardown",
                    detail="Cleanup coroutine did not reach done() after Phase 2 cancellation",
                )

        if cleanup_task.done():
            if cleanup_task.cancelled():
                final_status = CleanupStatus.UNCERTAIN_CANCELLED
                logger.warning(
                    "Scan concurrency cleanup cancelled during teardown; status=%s ttl_seconds=%s",
                    final_status.value,
                    self._lease_ttl_seconds,
                )
                invariant_violations.record(
                    kind="cleanup_uncertain_cancelled",
                    phase="teardown",
                    detail=f"status={final_status.value}; ttl_seconds={self._lease_ttl_seconds}",
                )
            else:
                cleanup_exc = cleanup_task.exception()
                if cleanup_exc is not None:
                    final_status = CleanupStatus.UNCERTAIN_OUTAGE
                    err_cls = type(cleanup_exc).__name__
                    logger.warning(
                        "Scan concurrency cleanup raised exception; status=%s error_class=%s ttl_seconds=%s",
                        final_status.value,
                        err_cls,
                        self._lease_ttl_seconds,
                    )
                    invariant_violations.record(
                        kind="cleanup_exception",
                        phase="teardown",
                        detail=f"status={final_status.value}; error_class={err_cls}",
                    )
                else:
                    final_status = cleanup_task.result()
        else:
            final_status = CleanupStatus.UNCERTAIN_CANCELLED
            logger.warning(
                "Scan concurrency cleanup did not finish; status=%s ttl_seconds=%s",
                final_status.value,
                self._lease_ttl_seconds,
            )

        with self._lock:
            self._cleanup_status = final_status

        if self._on_cleanup_complete is not None:
            try:
                self._on_cleanup_complete(final_status)
            except Exception:
                logger.debug("Ignoring exception in slot cleanup observer callback")

        if outer_cancel is not None:
            raise outer_cancel

        return final_status


async def enter_redis_scan_slot(
    request: Any,
    limit: Optional[int] = None,
    timeout_seconds: Optional[float] = None,
    ttl_seconds: Optional[float] = None,
    renewal_interval_seconds: Optional[float] = None,
    key: Optional[str] = None,
) -> RedisScanAdmissionSlot:
    """
    Acquires a distributed scan concurrency lease via Redis and initializes a
    RedisScanAdmissionSlot with its live background renewal task.
    Raises RedisConcurrencyOutageError on Redis outage/timeout, or SaturationError
    signal (via None return or caller check — here raises LeaseSaturatedError? No, returns slot
    or raises cleanly).
    """
    eff_limit = int(limit if limit is not None else settings.SCAN_MAX_CONCURRENCY)
    eff_timeout = float(
        timeout_seconds if timeout_seconds is not None else settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS
    )
    eff_ttl = float(ttl_seconds if ttl_seconds is not None else settings.SCAN_LEASE_TTL_SECONDS)
    eff_renewal = float(
        renewal_interval_seconds
        if renewal_interval_seconds is not None
        else settings.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS
    )
    eff_key = key if key is not None else settings.SCAN_CONCURRENCY_REDIS_KEY

    redis_client = get_redis_client(request)
    if redis_client is None:
        logger.warning(
            "Scan concurrency Redis client unavailable; failing closed (key_configured=%s)",
            bool(eff_key),
        )
        raise RedisConcurrencyOutageError("Redis client is unavailable for global scan concurrency")

    acq_result = await acquire_lease_redis(
        redis_client=redis_client,
        key=eff_key,
        limit=eff_limit,
        ttl_seconds=eff_ttl,
        timeout_seconds=eff_timeout,
    )

    if acq_result.outcome != AcquireOutcome.ACQUIRED or not acq_result.lease_id:
        raise LeaseSaturatedError("Global scan concurrency capacity saturated")

    loop = asyncio.get_running_loop()
    slot = RedisScanAdmissionSlot(
        loop=loop,
        redis_client=redis_client,
        key=eff_key,
        lease_id=acq_result.lease_id,
        lease_ttl_seconds=eff_ttl,
        renewal_interval_seconds=eff_renewal,
    )
    slot.start_renewal()
    return slot


class LeaseSaturatedError(Exception):
    """Raised when global concurrency slots are all actively held."""
