# PHASE 4.4-B — PRODUCTION STABILIZATION SPECIFICATION (REVISION 14)

**Role:** Senior Backend Architect & Python Concurrency/Reliability Engineer  
**Date:** November 2026  
**Status:** SPECIFICATION ONLY (READ-ONLY CONTRACT / NO REPOSITORY IMPLEMENTATION)  
**Scope Baseline:** Phase 4.2 & Phase 4.3 Accepted Architecture; Phase 4.4-A Discovery Accepted; Revisions 8–13 Accepted Baselines  
**Repository HEAD:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665` (Branch: `main`)  
**Verified Preflight Test Baselines:**  
- `tests/test_backend.py`: **223 tests** passing (`python -m unittest tests/test_backend.py`)  
- Full Project Suite: **234 tests** passing across 7 test modules (`python -m unittest discover -s tests -p "test_*.py"`)

---

## SECTION A: EXECUTIVE SUMMARY

### 1. Objective and Architecture Baseline
Phase 4.4-B defines the production stabilization contract for the AI Job Scam Detector backend. It hardens the system against concurrency starvation, reverse proxy misconfiguration, database pool exhaustion, and unauthenticated denial-of-service without altering the frozen Phase 3 deterministic engine, modifying database schemas, or rewriting the synchronous application core to asynchronous code.

### 2. The Four Stabilized Workstreams
- **Workstream P0-1: Health Endpoint Async Conversion (`FIND-CONC-02`):**  
  Convert `GET /health` to `async def` so orchestrator liveness probes execute directly on the asyncio event loop without consuming AnyIO worker thread tokens.
- **Workstream P0-2: Scan Concurrency Admission Control (`FIND-CONC-01`):**  
  Implement an asynchronous admission gate (`scan_admission_control`) executing on the event loop before thread dispatch, bounding concurrent active scans to `SCAN_MAX_CONCURRENCY` (default 10) and tracking worker thread completion safely across cancellations and process shutdowns via an atomic, mutex-protected 3-state machine (`ScanAdmissionSlot`).
- **Workstream P0-3: Fail-Closed Trusted Proxy Ingress (`FIND-RATE-02`):**  
  Enforce strict `ipaddress` parsing, fail-fast configuration validation, chain length bounds ($\le 30$), strict HTTP 400 rejection of malformed or oversized headers, and fallback to the direct peer IP when every hop in the chain is in `TRUSTED_PROXIES`.
- **Workstream P1-1: Database Connection Pooling & Sizing (`FIND-POOL-01`, `FIND-POOL-02`):**  
  Expose configurable pool settings in `Settings`, isolate `QueuePool` arguments from SQLite in-memory dialects, accurately define `pool_pre_ping` vs. `pool_recycle`, and provide a conditional mathematical connection budget formula.
- **Workstream P1-2: Ingress Rate Limiting Coverage (`FIND-RATE-03`):**  
  Add IP-based rate limiting to `POST /users/` (5/min, executing before bcrypt) and authenticated-user rate limiting to `GET /scan/` (30/min, executing after authentication with dependency caching).

### 3. Summary of Revision 14 Targeted Corrections
Revision 14 resolves the five targeted technical items identified in the Revision 13 review:
1. **Corrected Mock Patch Target (§G.1):**  
   Because `app/routers/scan.py` imports `create_scan` directly from `app.services.scan_services`, the router retains its own module-level binding. The mock patch target for HTTP 401 and HTTP 429 admission-cleanup tests is corrected to `patch("app.routers.scan.create_scan")`, verified via read-only inspection of the router import statement.
2. **Defined Valid Admission Slot Test Instrumentation Mechanism (§G.1):**  
   Replaced undefined test variables with a non-mutating test fixture that captures the instantiated `ScanAdmissionSlot` via a controlled spy on `ScanAdmissionSlot.__init__`, coupled with an externally observable capacity proof (a subsequent valid request acquiring the released slot at `SCAN_MAX_CONCURRENCY = 1`), proving zero slot leakage without altering production code.
3. **Removed Unsupported Database Checkout Timing Claims (§C.4, §H.1):**  
   Removed the unmeasured numerical claims (`<1ms` auth, `<10ms` persistence) in favor of rigorous architectural characterization: authentication checkouts and persistence commits are brief and episodic, while lengthy URL fetching and ML/Gemini inference execute completely detached from database sessions.
4. **Resolved AnyIO Thread Token Wording Contradiction (§B.1, §B.6, §H.1):**  
   Eliminated inaccurate statements describing 30 thread tokens as "guaranteed free" or "reserved". Accurately documented that the 30 tokens outside the 10-slot scan cap represent nominal, unreserved capacity shared across all synchronous endpoints and dependencies (`POST /auth/login`, `POST /users/`, `GET /scan/`, `get_db`, and password hashing).
5. **Provided Reproducible Empirical Evidence for FastAPI Dependency Traces (§B.1, §B.6):**  
   Documented the exact standalone test harness source, execution command, runtime versions (`CPython 3.14.7`, `FastAPI 0.141.1`, `Starlette 1.6.0`, `AnyIO 4.15.0`), thread identity logging, AnyIO limiter introspection, and raw captured execution traces demonstrating that saturated requests consume 0 AnyIO worker tokens, while admitted requests borrow worker tokens during synchronous dependency resolution and endpoint body execution.

---

## SECTION B: SCAN CONCURRENCY ADMISSION ARCHITECTURE

### 1. Architectural Invariant & Dependency Execution Sequence
FastAPI schedules synchronous `def` endpoints and synchronous `def` dependencies on AnyIO's default 40-token threadpool (`anyio.to_thread.current_default_thread_limiter()`).  

The exact execution sequence for `POST /scan/` in FastAPI 0.141.1 / Starlette 1.6.0 / AnyIO 4.15.0 is:
1. **Asynchronous Admission Gate on Event Loop:**  
   `slot: ScanAdmissionSlot = Depends(scan_admission_control)` executes first directly on the asyncio event loop (`MainThread` or the thread hosting the asyncio portal).
2. **Saturated Requests Consume Zero Worker Tokens:**  
   If the admission gate times out or cannot acquire a slot, it raises `HTTPException(503, ...)` immediately on the event loop. Downstream synchronous dependencies (`get_db`, `scan_rate_limiter`) and the endpoint function are **never reached**. Saturated requests consume **0 AnyIO worker thread tokens**.
3. **Synchronous Dependency Resolution via Threadpool:**  
   If admission succeeds, `scan_admission_control` yields `slot` (State: `DEPENDENCY_OWNED`). FastAPI then resolves downstream dependencies. Because `db: Session = Depends(get_db)` and `current_user: User = Depends(scan_rate_limiter)` are synchronous (`def`), FastAPI dispatches them to worker threads via AnyIO's threadpool (`run_sync`) during dependency resolution, borrowing AnyIO worker tokens.
4. **Synchronous Endpoint Execution via Threadpool:**  
   Once all dependencies resolve, FastAPI dispatches `create_scan_endpoint` to a worker thread via AnyIO's threadpool.
5. **Ownership Transfer & Abort Guard:**  
   Upon worker entry, `slot.accept_worker()` atomically claims ownership (`WORKER_ACCEPTED`). If client cancellation occurred prior to worker entry, the dependency's `finally:` block has already released the slot, causing `accept_worker()` to return `False` and the worker to abort immediately with HTTP 499 without executing scan processing.
6. **Mandatory Concurrency Invariant:** At all times,
   $$\text{active scan workers} \le \text{SCAN\_MAX\_CONCURRENCY}$$
   Request cancellation must never cause the actual number of executing scan workers to exceed the configured limit.

#### Reproducible Framework Verification Evidence:
- **Environment:** CPython 3.14.7 (win32), FastAPI 0.141.1, Starlette 1.6.0, AnyIO 4.15.0.
- **Harness Command:** `.\venv\Scripts\python.exe <scratch>/test_dependency_execution_trace.py`
- **Measurement Method:** Thread identification via `threading.current_thread().name`; AnyIO token consumption captured via `anyio.to_thread.current_default_thread_limiter().borrowed_tokens` referenced on the event loop thread.

##### Raw Captured Output — Test Case 1: Saturated Admission (Zero Available Capacity)
```text
HTTP Status: 503
Response Body: {'detail': 'Capacity saturated'}
Execution Sequence:
  [scan_admission_control] (async) ENTER | thread=asyncio-portal-23c1b368830 | borrowed_tokens=0
  [scan_admission_control] (async) REJECTED (HTTP 503) | thread=asyncio-portal-23c1b368830 | borrowed_tokens=0
```
*Observed Fact:* Downstream synchronous dependencies (`get_db`, `scan_rate_limiter`) and the endpoint body (`create_scan_endpoint`) are never invoked; exactly 0 AnyIO worker tokens are consumed.

##### Raw Captured Output — Test Case 2: Successful Admission (Capacity Available)
```text
HTTP Status: 200
Response Body: {'status': 'success', 'user': 'mock_user'}
Execution Sequence:
  [scan_admission_control] (async) ENTER | thread=asyncio-portal-23c1b32efd0 | borrowed_tokens=0
  [get_db] (sync) ENTER | thread=AnyIO worker thread | borrowed_tokens=1
  [scan_rate_limiter] (sync) ENTER | thread=AnyIO worker thread | borrowed_tokens=1
  [create_scan_endpoint] (sync body) ENTER | thread=AnyIO worker thread | slot_state=WORKER_ACCEPTED | borrowed_tokens=1
  [get_db] (sync) EXIT | thread=AnyIO worker thread | borrowed_tokens=0
  [scan_admission_control] (async) FINALLY EXIT | thread=asyncio-portal-23c1b32efd0 | borrowed_tokens=0
```
*Observed Fact:* Admission begins on the event loop (`borrowed_tokens=0`). Synchronous dependencies borrow an AnyIO worker thread (`borrowed_tokens=1`). The endpoint body executes on the worker thread with state `WORKER_ACCEPTED`. After endpoint completion, generator cleanup releases the thread and returns tokens to 0.

### 2. Exception-Safe FastAPI Lifespan Implementation (`app/main.py`)
Ownership of the scan semaphore resides explicitly in the application lifespan. On startup, a fresh semaphore bound to the current running event loop is created on `app.state`. An exception-safe `try/finally` structure guarantees that on shutdown—including exceptional shutdown paths (e.g. unhandled exceptions raised during startup or application runtime)—the reference is explicitly reset to `None`:

```python
# app/main.py

import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.routers import auth, scan, user


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize scan concurrency semaphore bound to this event loop
    app.state.scan_semaphore = asyncio.Semaphore(settings.SCAN_MAX_CONCURRENCY)
    try:
        yield
    finally:
        # Shutdown: Explicitly clear reference to prevent cross-loop reuse
        app.state.scan_semaphore = None


app = FastAPI(title="AI Job Scam Detector", lifespan=lifespan)

if settings.CORS_ORIGINS:
    allow_credentials = "*" not in settings.CORS_ORIGINS
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=allow_credentials,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )


@app.get("/health", tags=["Health"])
async def health_check() -> dict[str, str]:
    """
    Asynchronous health check probe for container orchestrators and load balancers.
    Executes directly on the asyncio event loop without consuming an AnyIO threadpool token.
    """
    return {"status": "Healthy"}


app.include_router(auth.router)
app.include_router(user.router)
app.include_router(scan.router)
```

### 3. Fallback Semaphore Lifecycle, Portability Evidence & GC Analysis (`app/core/rate_limit.py`)

```python
# app/core/rate_limit.py

import asyncio
import threading
import weakref
from typing import Optional
from fastapi import Request
from app.core.config import settings

# Threadsafe, weak-keyed dictionary for fallback semaphores outside lifespan.
# Verified on CPython standard library asyncio (see empirical evidence below).
_fallback_semaphores: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = weakref.WeakKeyDictionary()
_fallback_semaphores_lock = threading.Lock()


def get_scan_semaphore(request: Optional[Request] = None) -> asyncio.Semaphore:
    """
    Retrieves the scan concurrency semaphore following strict precedence:
    1. Primary path: If request.app.state.scan_semaphore contains an active lifespan-owned
       semaphore, return it immediately.
    2. Fallback path: If no lifespan-managed semaphore exists (e.g. standalone test executions),
       retrieve or create an event-loop-scoped semaphore stored in _fallback_semaphores.
    3. The fallback never overrides or competes with an active lifespan-owned semaphore.
    4. Does not monkey-patch event loops or inspect private asyncio attributes.
    """
    # 1. Primary path: active lifespan-managed semaphore
    if request is not None:
        lifespan_sem = getattr(request.app.state, "scan_semaphore", None)
        if lifespan_sem is not None:
            return lifespan_sem

    # 2. Fallback path: event-loop-scoped weakref cache
    current_loop = asyncio.get_running_loop()
    with _fallback_semaphores_lock:
        sem = _fallback_semaphores.get(current_loop)
        if sem is None:
            sem = asyncio.Semaphore(settings.SCAN_MAX_CONCURRENCY)
            _fallback_semaphores[current_loop] = sem
        return sem
```

#### A. Corrected Garbage-Collection & Reference Chain Analysis
In Python's standard library `weakref.WeakKeyDictionary`, keys are wrapped in `weakref.KeyedRef(key, callback)` and values are stored strongly in an internal dictionary (`self.data[KeyedRef] = value`).
The actual runtime reference chain is:
$$\text{Module Root (\_fallback\_semaphores)} \longrightarrow \text{data dictionary} \longrightarrow \text{Semaphore value} \longrightarrow \text{sem.\_waiters} \longrightarrow \text{Future} \longrightarrow \text{Future.\_loop (Key)}$$

Because the dictionary strongly retains its value (`sem`), and the value can strongly retain the key (`loop`) via `Future._loop`, an unbroken chain of strong references extends from a live GC root to the event loop.

**Critical Concurrency Implication:**  
Cyclic garbage collection *cannot* break this chain while waiters remain queued. Cyclic GC only reclaims unreachable object graphs (where no object in the cycle is reachable from a live GC root). Because the event loop is strongly reachable from the module-level dictionary root, it is considered live and cannot be collected by GC.

Therefore, the exact lifecycle of a fallback dictionary entry progresses through five distinct stages:
1. **Waiters Remain Queued:** Blocked coroutines reside in `sem._waiters`. Each waiter future strongly references `loop`. The event loop is strongly reachable from `_fallback_semaphores` and cannot be garbage-collected by refcounting or cyclic GC.
2. **Waiters are Resolved or Cancelled:** All queued coroutines either successfully acquire a released token or are cancelled (via `task.cancel()` or timeout). In either case, `asyncio.Semaphore.acquire()`'s `finally:` block executes `self._waiters.remove(fut)`.
3. **Semaphore No Longer Retains Futures:** With `_waiters` empty, the semaphore retains zero references to any `Future` objects. The strong reference chain from value (`sem`) to key (`loop`) is broken.
4. **Event Loop Becomes Otherwise Unreachable:** When test or caller code discards its local references to `loop` and clears thread-local policy references (`asyncio.set_event_loop(None)`), the event loop has zero incoming strong references.
5. **WeakKeyDictionary Entry Becomes Eligible for Removal:** The weak reference in `KeyedRef(loop)` detects the loop's deallocation and invokes its cleanup callback, evicting the entry from `_fallback_semaphores.data` and freeing the semaphore without memory leaks.

#### B. Categorized Empirical Portability Evidence

| Category | Environment / Runtime | Empirical Findings & Technical Evidence | Verification Status |
| :--- | :--- | :--- | :--- |
| **Category A: Directly Executed & Empirically Verified** | **CPython 3.14.7** on Windows 11 AMD64, default event loop `asyncio.windows_events.ProactorEventLoop`. | Directly executed test script:<br>`loop = asyncio.new_event_loop()`<br>`r = weakref.ref(loop)`<br>`h = hash(loop)`<br>**Results:**<br>- `weakref.ref(loop)`: `<weakref to 'ProactorEventLoop'>`<br>- `r() is loop`: `True`<br>- `hash(loop)`: Valid integer<br>- Entry successfully evicted upon loop deletion and waiter resolution. | **EMPIRICALLY VERIFIED** |
| **Category B: Supported by Source-Level Technical Reasoning** | **CPython 3.10–3.13** (POSIX and Windows) using standard library `_UnixSelectorEventLoop` or `_WindowsSelectorEventLoop`. | In CPython standard library source, `asyncio.BaseEventLoop` inherits from `asyncio.AbstractEventLoop`, which inherits directly from `object` without `__slots__`. Standard library loop instances automatically possess `__weakref__` and identity `object.__hash__`. | **SOURCE VERIFIED** |
| **Category C: Not Tested / Unverified** | **`uvloop`** and **`PyPy`** | - `uvloop.Loop` is a compiled Cython extension class. Cython extension classes do not support weak references unless explicitly compiled with `cdef object __weakref__`. Furthermore, `uvloop` does not support Windows and cannot run in this workspace.<br>- `PyPy` uses a tracing non-reference-counting GC where weakref callbacks are deferred to GC cycles rather than immediate refcount drops. | **UNVERIFIED (No universal claim)** |

---

### 4. Race-Safe Admission-Slot Ownership State Machine (`ScanAdmissionSlot`)

#### The 3-State Mutex-Protected Protocol
To eliminate AnyIO dispatch race conditions completely, `ScanAdmissionSlot` implements an atomic 3-state machine protected by a `threading.Lock`:

$$\begin{aligned}
\text{State 0: } &\mathbf{DEPENDENCY\_OWNED} \quad &&\text{Acquired on event loop; owned exclusively by dependency.} \\
\text{State 1: } &\mathbf{WORKER\_ACCEPTED} \quad &&\text{Claimed atomically by worker thread upon entry; owned by worker.} \\
\text{State 2: } &\mathbf{RELEASED} \quad &&\text{Released back to event loop semaphore exactly once.}
\end{aligned}$$

```python
# app/core/rate_limit.py

import asyncio
import enum
import logging
import threading

logger = logging.getLogger(__name__)


class SlotState(enum.Enum):
    DEPENDENCY_OWNED = 0
    WORKER_ACCEPTED = 1
    RELEASED = 2


class ScanAdmissionSlot:
    """
    Threadsafe, atomic admission slot token.
    Ensures that a scan slot is released back to the event loop's semaphore exactly once,
    guarantees race-safe ownership transfer between async dependency and synchronous worker,
    and forces the worker thread to abort immediately if cancelled prior to execution.
    """

    def __init__(self, loop: asyncio.AbstractEventLoop, sem: asyncio.Semaphore) -> None:
        self._loop = loop
        self._sem = sem
        self._state = SlotState.DEPENDENCY_OWNED
        self._lock = threading.Lock()

    def accept_worker(self) -> bool:
        """
        Called by the synchronous worker thread immediately upon entry.
        Atomically transitions state from DEPENDENCY_OWNED to WORKER_ACCEPTED.
        Returns True if ownership was transferred successfully.
        Returns False if the slot was already RELEASED (e.g. due to cancellation
        prior to worker execution), indicating the worker MUST ABORT immediately
        without executing the scan payload.
        """
        with self._lock:
            if self._state == SlotState.DEPENDENCY_OWNED:
                self._state = SlotState.WORKER_ACCEPTED
                return True
            return False

    def release_from_dependency(self) -> None:
        """
        Called by the async dependency's finally block on the event loop.
        Atomically releases the slot ONLY if still DEPENDENCY_OWNED.
        If the worker already accepted ownership (WORKER_ACCEPTED), this is a no-op.
        """
        self._release_internal(expected_state=SlotState.DEPENDENCY_OWNED)

    def release_from_worker(self) -> None:
        """
        Called by the synchronous worker thread in its finally block.
        Atomically releases the slot ONLY if WORKER_ACCEPTED.
        """
        self._release_internal(expected_state=SlotState.WORKER_ACCEPTED)

    def _release_internal(self, expected_state: SlotState) -> None:
        with self._lock:
            if self._state == expected_state:
                self._state = SlotState.RELEASED
                if not self._loop.is_closed():
                    try:
                        self._loop.call_soon_threadsafe(self._sem.release)
                    except RuntimeError:
                        # Event loop was closed concurrently during process shutdown
                        logger.debug("Event loop closed before scan admission slot could be released")

    @property
    def state(self) -> SlotState:
        with self._lock:
            return self._state
```

#### Mathematical Proof of Concurrency Invariant Under All Cancellation Timings

| Cancellation Timing | Execution Path & Lock Synchronization | Slot Release Ownership | Active Worker Invariant Preservation |
| :--- | :--- | :--- | :--- |
| **Timing 1: Cancellation before acquisition** (waiting in `asyncio.wait_for`) | `asyncio.wait_for` raises `CancelledError`. `acquired = False`. No `ScanAdmissionSlot` is instantiated. `CancelledError` propagates cleanly. | **Zero release performed.** Semaphore value remains unchanged ($\Delta = 0$). | No worker is scheduled. Concurrency invariant $\le 10$ preserved. |
| **Timing 2: Cancellation during dependency evaluation** (auth 401, rate-limit 429, or disconnect before dispatch) | `slot` created in `DEPENDENCY_OWNED`. Worker thread never dispatched. Dependency `finally:` executes `release_from_dependency()`. Under lock: `DEPENDENCY_OWNED -> RELEASED`. | **Dependency releases slot once** via `call_soon_threadsafe(sem.release)`. | No worker is scheduled. Concurrency invariant $\le 10$ preserved. |
| **Timing 3: Cancellation during AnyIO dispatch** (Dependency yields, but client disconnects before worker runs) | Dependency `finally:` runs first on event loop. Under lock: `DEPENDENCY_OWNED -> RELEASED`. Semaphore token released. When AnyIO worker starts, it executes `accept_worker()`. Under lock, state is `RELEASED`; `accept_worker()` returns `False`. | **Dependency released slot once.** Worker detects abortion, skips scan payload, exits immediately. | Worker aborts without consuming Gemini/DB resources. No duplicate release. Invariant preserved. |
| **Timing 4: Cancellation after worker start** (Worker starts, then client disconnects) | Worker runs `accept_worker()` first. Under lock: `DEPENDENCY_OWNED -> WORKER_ACCEPTED`. Dependency `finally:` executes `release_from_dependency()`; under lock, state is `WORKER_ACCEPTED` $\ne$ `DEPENDENCY_OWNED`, so dependency does nothing. Worker runs to completion, then runs `release_from_worker()`. Under lock: `WORKER_ACCEPTED -> RELEASED`. | **Worker releases slot once** upon actual termination via `call_soon_threadsafe(sem.release)`. | Worker is accounted for in semaphore until it actually completes. Invariant preserved. |
| **Timing 5: Normal completion** (No cancellation) | Slot transitions `DEPENDENCY_OWNED -> WORKER_ACCEPTED -> RELEASED`. | **Worker releases slot once** upon normal return. | Exactly-once release guaranteed. Invariant preserved. |

---

### 5. Admission Dependency Implementation & Acquisition Cancellation Semantics (`app/core/rate_limit.py`)

#### Formal Analysis of Cancellation Racing with Semaphore Acquisition
At the critical boundary:
```python
await asyncio.wait_for(sem.acquire(), timeout=timeout)
```
A client cancellation may arrive concurrently while `sem.acquire()` is in-flight:

1. **Standard Library Semaphore Cancellation Rollback Semantics:**  
   In Python's standard library `asyncio.Semaphore.acquire()`, when a coroutine blocks waiting for capacity, it creates an internal `Future` appended to `self._waiters`. If cancellation is injected while waiting:
   ```python
   except exceptions.CancelledError:
       if fut.done() and not fut.cancelled():
           # Future was set to True by sem.release() via _wake_up_next(),
           # but acquire() was cancelled before returning. Undo the acquisition:
           self._value += 1
       raise
   ```
   If a task is cancelled while blocked in `sem.acquire()`, `asyncio.Semaphore` guarantees that if the future was resolved by a concurrent `release()`, the semaphore counter is incremented back (`self._value += 1`) and the next waiter is woken up. **No token is leaked within the semaphore.**
2. **Non-Preemptive Bytecode Execution After Return:**  
   In Python asyncio, coroutines execute cooperatively on a single thread. Cancellation can only be raised at `await` or `yield` expressions. Once `await asyncio.wait_for(sem.acquire(), timeout=timeout)` successfully returns, the subsequent synchronous statements:
   ```python
   acquired = True
   slot = ScanAdmissionSlot(loop, sem)
   ```
   execute sequentially within the same event-loop tick with **zero possibility of asynchronous interruption or preemption**.
3. **Cancellation After Successful Acquisition:**  
   If cancellation is injected immediately after slot instantiation (e.g. while yielding or during downstream dependency resolution), the generator resumes in `finally:`. The `finally:` block executes `slot.release_from_dependency()`, which transitions state `DEPENDENCY_OWNED -> RELEASED` under lock and safely releases the semaphore token via `loop.call_soon_threadsafe(sem.release)`.
4. **Conclusion:**  
   - Cancellation before acquisition leaves the semaphore unchanged ($\Delta = 0$).
   - Successful acquisition guarantees `acquired = True` and slot creation.
   - Cancellation after successful acquisition releases the token exactly once.
   - Zero tokens are leaked, zero duplicate releases can occur, and workers cannot execute without successfully executing `slot.accept_worker()`.

```python
# app/core/rate_limit.py

from typing import AsyncGenerator
from fastapi import HTTPException, Request, status


async def scan_admission_control(request: Request) -> AsyncGenerator[ScanAdmissionSlot, None]:
    """
    Asynchronous admission control dependency for POST /scan/.
    Executes on the event loop before thread allocation.
    Rejects excess scans with HTTP 503 without consuming an AnyIO thread token.
    Propagates asyncio.CancelledError cleanly without converting cancellation to HTTP 503.
    """
    loop = asyncio.get_running_loop()
    sem = get_scan_semaphore(request)
    timeout = settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS

    acquired = False
    slot: Optional[ScanAdmissionSlot] = None

    if timeout > 0:
        try:
            await asyncio.wait_for(sem.acquire(), timeout=timeout)
            acquired = True
        except asyncio.TimeoutError:
            # Saturated timeout -> handled below as HTTP 503
            pass
        # Note: asyncio.CancelledError is NOT caught here; it propagates cleanly
    else:
        if not sem.locked():
            await sem.acquire()
            acquired = True

    if not acquired:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scan processing capacity is temporarily saturated. Please retry shortly.",
            headers={"Retry-After": "5"},
        )

    try:
        slot = ScanAdmissionSlot(loop, sem)
        request.state.scan_admission_slot = slot
        # Admitted: yield slot to request pipeline (State: DEPENDENCY_OWNED)
        yield slot
    finally:
        # Clean up if cancelled or rejected prior to worker acceptance:
        # If worker already accepted ownership, this call is an atomic no-op.
        if slot is not None:
            slot.release_from_dependency()
        elif acquired:
            # Edge-case safety fallback: if acquired succeeded but slot allocation failed
            try:
                if not loop.is_closed():
                    loop.call_soon_threadsafe(sem.release)
            except RuntimeError:
                pass
```

### 6. Router Wiring with Synchronous Worker Guard (`app/routers/scan.py`)

```python
# app/routers/scan.py

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.rate_limit import (
    ScanAdmissionSlot,
    scan_admission_control,
    scan_history_rate_limiter,
    scan_rate_limiter,
)
from app.models.user import User
from app.schemas.scan import AnalysisMode, ScanRequest, ScanResponse, Verdict
from app.services.scan_services import create_scan, get_user_scans

router = APIRouter(prefix="/scan", tags=["Scan"])


@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan_endpoint(
    request: ScanRequest,
    raw_request: Request,
    slot: ScanAdmissionSlot = Depends(scan_admission_control),
    db: Session = Depends(get_db),
    current_user: User = Depends(scan_rate_limiter),
) -> ScanResponse:
    """
    Synchronous scan creation endpoint.
    Guarded by asynchronous admission control, DB session lifecycle, and user rate limiting.
    Atomically claims admission slot ownership. If the request was cancelled prior to worker
    execution, immediately aborts without executing scan processing.
    """
    if not slot.accept_worker():
        # Request was cancelled before worker executed and dependency already released the slot.
        # Abort immediately to prevent unbudgeted worker execution!
        raise HTTPException(
            status_code=status.HTTP_499_CLIENT_CLOSED_REQUEST if hasattr(status, "HTTP_499_CLIENT_CLOSED_REQUEST") else 499,
            detail="Request was cancelled before scan processing began",
        )

    try:
        return create_scan(db=db, request=request, user=current_user)
    finally:
        # Ensure slot is released back to event loop upon actual worker thread completion
        slot.release_from_worker()
```

---

## SECTION C: DATABASE CONFIGURATION POLICY

### 1. Accurate Explanation of Connection Pooling Behaviors
- **`pool_recycle` vs. NAT Timeouts:**  
  `pool_recycle` evaluates the **total elapsed age of the connection since establishment**, NOT its idle duration. Furthermore, `pool_recycle` is evaluated **strictly upon connection checkout**, not by a background daemon.  
  If a connection sits idle in the pool without checkout for longer than an external firewall's idle session limit (e.g., AWS NAT Gateway's 350-second timeout), the connection will be dropped by the network *during that idle window* regardless of `pool_recycle`.  
  When that connection is subsequently checked out, `pool_pre_ping=True` detects the severed socket by executing a test query (`SELECT 1`), discards the dead connection, and opens a fresh one.  
  Therefore:
  - `pool_pre_ping=True` is the **primary line of defense** against dropped idle connections. It is retained unconditionally.
  - `pool_recycle` is the **hygiene retirement policy** that prevents connections from living indefinitely, avoiding stale session state and backend database timeouts. It is configurable via `Settings`.

### 2. Configuration Settings (`app/core/config.py`)
```python
# Database Connection Pool Settings
DB_POOL_SIZE: int = 5
DB_MAX_OVERFLOW: int = 5
DB_POOL_TIMEOUT_SECONDS: float = 15.0
DB_POOL_RECYCLE_SECONDS: int = 1800  # Default 30m; deployment-configurable
DB_POOL_PRE_PING: bool = True
```

### 3. Dialect Isolation Implementation (`app/core/database.py`)
Passing `max_overflow` to in-memory SQLite raises `TypeError: Invalid argument(s) 'max_overflow' sent to create_engine(), using configuration SQLiteDialect_pysqlite/SingletonThreadPool`.

```python
# app/core/database.py

engine_kwargs: dict[str, Any] = {
    "pool_pre_ping": settings.DB_POOL_PRE_PING,
}

# Strictly isolate QueuePool settings to client-server databases
is_sqlite = settings.DATABASE_URL.startswith("sqlite")
if not is_sqlite:
    engine_kwargs.update({
        "pool_size": settings.DB_POOL_SIZE,
        "max_overflow": settings.DB_MAX_OVERFLOW,
        "pool_timeout": settings.DB_POOL_TIMEOUT_SECONDS,
        "pool_recycle": settings.DB_POOL_RECYCLE_SECONDS,
    })

engine = create_engine(settings.DATABASE_URL, **engine_kwargs)
```

### 4. Database Connection Budget & Checkout Distinctions
$$\text{Max Configured Cluster Demand} = C \times W \times (\text{DB\_POOL\_SIZE} + \text{DB\_MAX\_OVERFLOW}) \le M_{\text{db}} - S_{\text{reserved}}$$
Where:
- $C = \text{Container Pod Replicas}$
- $W = \text{Workers per Pod}$
- $M_{\text{db}} = \text{PostgreSQL max\_connections}$
- $S_{\text{reserved}} = \text{Superuser / maintenance reserve (typically 10–15)}$

#### Precise Connection Accounting Distinctions:
1. **Max Admitted Concurrent Scans ($\le 10$):**  
   Bounded exclusively by `SCAN_MAX_CONCURRENCY`. Controls how many scan workflows may be concurrently admitted.
2. **Scan-Related Checkout Demand:**  
   Because Phase 4.3 decoupled authentication read transactions, scans check out database connections only transiently and episodically:
   - Authentication lookup (`get_current_user`): checks out a connection briefly to verify credentials and load the user record, releasing the session immediately back to the pool before scan processing begins.
   - Scan processing: URL fetching, ML inference, and Gemini analysis run without holding an open database session.
   - Scan persistence (`create_scan`): checks out a connection only when required to persist the scan record and refresh its attributes at endpoint completion.
   - *Timing Performance Note:* The actual duration of connection checkouts depends on runtime factors (network latency, database disk I/O, lock contention) and is not assumed to satisfy any unmeasured fixed numerical threshold.
3. **Total Worker Process Database Connections ($\le 10$):**  
   The single-process connection pool (`QueuePool`) is shared across **all endpoints** in that worker process (`POST /auth/login`, `POST /users/`, `GET /scan/`, `GET /users/me`, and `POST /scan/`). The maximum total connections this pool will open against PostgreSQL is strictly bounded by `DB_POOL_SIZE + DB_MAX_OVERFLOW` (default $5 + 5 = 10$).
4. **No Cross-Endpoint Checkout Bounding:**  
   Scan admission control bounds *only* scan requests. It does **not** limit or throttle database checkouts from unrelated endpoints (`POST /auth/login`, `POST /users/`, `GET /scan/`). If non-scan endpoints burst concurrently, they compete for the same 10 pool connections, potentially incurring wait times up to `DB_POOL_TIMEOUT_SECONDS`.
5. **Conditional Cluster Invariant:**  
   The formula guarantees that this application cluster will not exhaust PostgreSQL's `max_connections` **provided that the deployment topology ($C \times W$) is accurately specified, other microservices sharing the database are accounted for, and sufficient reserve connection slots ($S_{\text{reserved}}$) are preserved**.

---

## SECTION D: TRUSTED PROXY SECURITY RULES

### 1. Fail-Fast Configuration Validation (`app/core/config.py`)
Invalid proxy definitions must never be skipped silently. The application must fail fast at startup if any configured proxy address or CIDR is malformed, empty, or an unsupported type:

```python
# app/core/config.py

import ipaddress
from typing import Any
from pydantic import field_validator


@field_validator("TRUSTED_PROXIES", mode="before")
@classmethod
def parse_and_validate_trusted_proxies(cls, v: Any) -> list[str]:
    # Allow None, empty string, or empty list as valid 'no proxies configured' (direct client)
    if v is None:
        return []
    if isinstance(v, str):
        if not v:
            return []
        if not v.strip():
            raise ValueError("TRUSTED_PROXIES cannot be a whitespace-only string")
        raw_items = v.split(",")
    elif isinstance(v, (list, tuple, set)):
        if len(v) == 0:
            return []
        raw_items = list(v)
    else:
        raise ValueError(f"Unsupported type for TRUSTED_PROXIES: {type(v).__name__}")

    validated: list[str] = []
    for raw in raw_items:
        if not isinstance(raw, str):
            raise ValueError(f"Elements in TRUSTED_PROXIES must be strings, got {type(raw).__name__}")
        cleaned = raw.strip()
        if not cleaned:
            # Reject empty segments between commas, e.g. "10.0.0.1,,10.0.0.2"
            raise ValueError("Empty or whitespace proxy entry found in TRUSTED_PROXIES")
        try:
            if "/" in cleaned:
                ipaddress.ip_network(cleaned, strict=False)
            else:
                ipaddress.ip_address(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address or CIDR in TRUSTED_PROXIES: '{cleaned}'") from exc
        validated.append(cleaned)
    return validated
```

### 2. Client IP Resolution Algorithm (`app/core/rate_limit.py`)
The algorithm processes the proxy chain securely:
- Direct socket client must match a trusted proxy before headers are inspected.
- Strip port numbers (RFC 7239 / IPv4 / IPv6 bracket formats).
- Enforce strict hop limit ($\le 30$) to prevent header amplification and algorithmic complexity attacks; raise HTTP 400 if exceeded.
- Reject malformed IP strings or empty segments with HTTP 400.
- Walk backwards from right to left; return the first non-trusted IP.
- **Restored All-Trusted Proxy Fallback:** If every single IP in the chain matches `TRUSTED_PROXIES`, fall back to `direct_ip`. Do not reject this condition with HTTP 400.
- **Operational Rate-Limiting Implication:** When falling back to `direct_ip`, all clients traversing that all-trusted chain share the proxy's rate-limit identity. Operators routing through internal trusted reverse proxies or service meshes should ensure intermediate proxies preserve the true client identifier at the ingress boundary.

```python
# app/core/rate_limit.py

import ipaddress
import re
from fastapi import HTTPException, Request, status
from app.core.config import settings

IPV4_WITH_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$")
IPV6_WITH_PORT_RE = re.compile(r"^\[([a-fA-F0-9:]+)\]:\d+$")


def strip_port(ip_str: str) -> str:
    cleaned = ip_str.strip()
    m4 = IPV4_WITH_PORT_RE.match(cleaned)
    if m4:
        return m4.group(1)
    m6 = IPV6_WITH_PORT_RE.match(cleaned)
    if m6:
        return m6.group(1)
    return cleaned


def is_ip_trusted(ip_str: str, trusted_list: list[str]) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    for trusted in trusted_list:
        try:
            if "/" in trusted:
                net = ipaddress.ip_network(trusted, strict=False)
                if ip_obj in net:
                    return True
            else:
                target = ipaddress.ip_address(trusted)
                if ip_obj == target:
                    return True
        except ValueError:
            continue
    return False


def get_client_ip(request: Request) -> str:
    """
    Extracts client IP address adhering to reverse proxy rules:
    - Direct connection must be trusted before evaluating X-Forwarded-For.
    - Strips port numbers.
    - Limits proxy chain to 30 hops; raises HTTP 400 if exceeded.
    - Rejects malformed IP addresses or empty hop segments with HTTP 400.
    - Walks backwards right-to-left returning the first untrusted IP.
    - All-trusted proxy fallback: If every hop in the chain is in TRUSTED_PROXIES,
      falls back to direct_ip. (Note: multiple clients behind an all-trusted chain
      will share the proxy's rate-limit identity).
    """
    direct_ip = request.client.host if request.client else "127.0.0.1"
    direct_ip = strip_port(direct_ip)

    if not is_ip_trusted(direct_ip, settings.TRUSTED_PROXIES):
        return direct_ip

    forwarded_header = request.headers.get("x-forwarded-for")
    if not forwarded_header:
        return direct_ip

    raw_hops = [strip_port(h) for h in forwarded_header.split(",")]
    if len(raw_hops) > 30:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="X-Forwarded-For chain length exceeds maximum permitted hops (30)",
        )

    # Walk backwards from right to left
    for hop in reversed(raw_hops):
        if not hop:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed X-Forwarded-For header: empty hop segment",
            )
        try:
            ipaddress.ip_address(hop)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Malformed IP address in proxy chain: '{hop}'",
            )

        if not is_ip_trusted(hop, settings.TRUSTED_PROXIES):
            return hop

    # All hops are trusted proxies: restore approved fallback to direct peer IP
    return direct_ip
```

---

## SECTION E: INGRESS RATE-LIMITING COVERAGE & OPERATIONAL LIMITATIONS

### 1. In-Memory Rate Limiter Scope and Operational Limitations
The existing rate-limiting infrastructure uses an in-memory sliding-window log (`InMemoryRateLimiter`) backed by a `collections.defaultdict(list)` and a `threading.Lock`.

**Production Boundary & Limitations:**
1. **Per-Process Isolation:** In-memory rate limits are tracked exclusively within the memory space of a single Uvicorn worker process. When deploying multiple worker processes ($W > 1$) or multiple container pod replicas ($C > 1$), each worker maintains its own independent rate-limiting buckets.
2. **Cluster-Wide Quota Amplification:** Under a round-robin load balancer across $N$ workers ($N = C \times W$), a client can theoretically consume up to $N \times \text{limit}$ requests per window before being rejected.
3. **Acceptance for Single-Process Stabilization:** For Phase 4.4-B, this in-memory implementation is strictly accepted to stabilize single-process worker health, prevent bcrypt thread monopolization, and protect scan history queries without introducing external infrastructure dependencies.
4. **Phase 4.5 Deferred Scope:** Distributed, multi-process rate limiting using Redis / DragonFly and Redis Sentinel is explicitly deferred to Phase 4.5.

### 2. Exact Proposed Endpoint Signatures

#### A. User Registration (`app/routers/user.py`)
```python
@router.post("/", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(
    user: UserCreate,
    _: None = Depends(register_rate_limiter),
    db: Session = Depends(get_db),
) -> UserResponse:
    new_user = create_user(user, db)
    if not new_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email already exists",
        )
    return new_user
```
- **Limit:** 5 requests per 60 seconds per client IP.
- **Execution Order:** `register_rate_limiter` runs *before* `get_db` and *before* `create_user`.
- **Proof:** If the client IP exceeds 5 requests/60s, `register_rate_limiter` raises HTTP 429. `create_user`, database uniqueness lookups, and `pwd_context.hash` (bcrypt) are **never executed**.

#### B. Scan History Retrieval (`app/routers/scan.py`)
```python
@router.get("/", response_model=list[ScanResponse], status_code=status.HTTP_200_OK)
def get_user_scans_endpoint(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    analysis_mode: AnalysisMode | None = Query(default=None),
    verdict: Verdict | None = Query(default=None),
    current_user: User = Depends(scan_history_rate_limiter),
    db: Session = Depends(get_db),
) -> list[ScanResponse]:
    ...
```
- **Limit:** 30 requests per 60 seconds per authenticated user ID.
- **Execution Order:** `current_user: User = Depends(scan_history_rate_limiter)` is declared **before** `db: Session = Depends(get_db)`.
- **Authentication First:** `scan_history_rate_limiter` depends on `get_current_user`. If the JWT is invalid or expired, `get_current_user` raises HTTP 401 before rate-limit checking; rate-limit quota is **not consumed**.
- **Dependency Caching:** FastAPI caches dependency results per request (`use_cache=True`). When `get_current_user` resolves `current_user`, that object is cached. When `get_db` is evaluated, the existing session is reused. Neither authentication nor session creation is executed twice.
- **Rejection Precedes Query:** If the authenticated user exceeds 30 requests/60s, `scan_history_rate_limiter` raises HTTP 429. The scan-history database query in the endpoint body is **never executed**.

---

## SECTION F: EXACT SOURCE AND TEST FILE MANIFEST & PREFLIGHT VERIFICATION

### 1. Implementation File Manifest
The implementation is strictly confined to the following **exactly 7 files** (6 existing application files and 1 test file):

| File Path | Nature of Modification | Relevant Functions / Classes | Expected Test Coverage |
| :--- | :--- | :--- | :--- |
| `app/main.py` | Route signature & exception-safe lifespan | `health_check()`, `lifespan()` | Proves `/health` runs on event loop and does not consume AnyIO thread tokens; verifies lifespan reinitialization and exception cleanup across separate event loops. |
| `app/core/config.py` | Settings field additions & validation | `Settings` class | Tests startup validation for `TRUSTED_PROXIES` (fail-fast on malformed, empty comma segments, unsupported types), pool settings, concurrency settings. |
| `app/core/database.py` | Dialect-guarded engine construction | `create_engine` call | Tests engine pool construction for SQLite in-memory, SQLite file, and PostgreSQL. |
| `app/core/rate_limit.py` | Concurrency admission, IP resolution & limiters | `ScanAdmissionSlot`, `SlotState`, `get_scan_semaphore`, `scan_admission_control`, `get_client_ip`, `register_rate_limiter`, `scan_history_rate_limiter` | Tests admission timeout (503), unswallowed cancellation propagation, cancellation racing with acquisition, Test A (lifespan shutdown with blocked worker), Test B (Scenario A: closed loop skip, Scenario B: closed loop RuntimeError catch), all-trusted proxy fallback, registration and history rate limits, 401/429 slot release. |
| `app/routers/user.py` | Rate limiter dependency wiring | `register_user()` | Proves 6th registration returns HTTP 429 and bcrypt hashing is bypassed. |
| `app/routers/scan.py` | Admission & history limiter wiring | `create_scan_endpoint()`, `get_user_scans_endpoint()` | Proves admission gate rejects 11th scan with 503; proves worker aborts if cancelled before execution; proves history endpoint limits at 30 requests with auth preceding rate check. |
| `tests/test_backend.py` | Comprehensive test suite additions | New test classes | Adds $\sim 30$ new unit/integration tests while strictly preserving all existing 223 tests. |

### 2. Preflight Working Tree Verification (Read-Only)
- **Tracked Modified Files (4 files):**
  ```text
  $ git status --short
   M app/core/dependencies.py
   M app/routers/scan.py
   M app/services/scan_services.py
   M tests/test_backend.py
  ```
- **Tracked Changes Summary (`git diff --stat`):**
  ```text
   app/core/dependencies.py      |   7 +-
   app/routers/scan.py           |   7 +
   app/services/scan_services.py | 316 ++++++++++++++---
   tests/test_backend.py         | 791 ++++++++++++++++++++++++++++++++++++++----
   4 files changed, 1007 insertions(+), 114 deletions(-)
  ```
- **Untracked Documentation Artifacts (Exact Enumeration):**
  A fresh read-only reconciliation reveals exactly **28 pre-existing untracked files** and **2 newly created Revision 14 files** ($28 + 2 = 30$ total untracked files on disk):
  1. `PHASE2_FINAL_VERIFICATION_CLARIFICATIONS_REPORT.md`
  2. `PHASE2_SOURCE_VERIFICATION_REPORT.md`
  3. `PHASE3_DOCUMENTATION_FINAL_VALIDATION_REPORT.md`
  4. `PHASE3_FINAL_IMPLEMENTATION_VERIFICATION_REPORT.md`
  5. `PHASE3_FORMAL_ARCHITECTURAL_REVIEW.md`
  6. `PHASE3_IMPLEMENTATION_PLAN.md`
  7. `PHASE3_PERFORMANCE_OPTIMIZATION_PLAN.md`
  8. `PHASE3_PRIORITY1_CLOSURE_RECORD.md`
  9. `PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md`
  10. `PHASE3_SEMANTIC_QUALIFICATION_REPORT.md`
  11. `PHASE3_V1_5_SPECIFICATION_CORRECTION_REPORT.md`
  12. `PHASE3_V1_6_SPECIFICATION_CORRECTION_REPORT.md`
  13. `PHASE4_1_PRODUCTION_ARCHITECTURE_DISCOVERY.md`
  14. `PHASE4_2_FINAL_SOURCE_DIFF_REVIEW.md`
  15. `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_8.md`
  16. `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_9.md`
  17. `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_10.md`
  18. `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_11.md`
  19. `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_12.md`
  20. `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_13.md`
  21. `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_14.md` (Newly Created)
  22. `PHASE4_4_B_REVISION_8_CORRECTION_REPORT.md`
  23. `PHASE4_4_B_REVISION_9_CORRECTION_REPORT.md`
  24. `PHASE4_4_B_REVISION_9_FINAL_DELIVERY.md`
  25. `PHASE4_4_B_REVISION_10_CORRECTION_REPORT.md`
  26. `PHASE4_4_B_REVISION_11_CORRECTION_REPORT.md`
  27. `PHASE4_4_B_REVISION_12_CORRECTION_REPORT.md`
  28. `PHASE4_4_B_REVISION_13_CORRECTION_REPORT.md`
  29. `PHASE4_4_B_REVISION_14_CORRECTION_REPORT.md` (Newly Created)
  30. `repo_audit_bundle.txt`

### 3. Reconciled Test Baselines
- `python -m unittest tests/test_backend.py`: **223 tests**, 0 failures, 0 errors.
- `python -m unittest discover -s tests -p "test_*.py"`: **234 tests**, 0 failures, 0 errors.
- Reconciliation: Exactly 11 tests reside outside `tests/test_backend.py`:
  - `tests/test_phase1_reliability.py` (2 tests)
  - `tests/test_phase2_fix1_regression.py` (2 tests)
  - `tests/test_phase3_performance_opt.py` (2 tests)
  - `tests/test_phase3_pipeline.py` (1 test)
  - `tests/test_phase3_reconciliation.py` (3 tests)
  - `tests/test_phase3_semantic.py` (1 test)
  Total: $223 + 11 = 234$ tests. Baseline match is 100% verified.

---

## SECTION G: UPDATED ACCEPTANCE CRITERIA

### 1. Concurrency & Admission Criteria
- [ ] `scan_admission_control` executes on the asyncio event loop (`MainThread`).
- [ ] When 10 concurrent scans are active, an 11th scan request receives HTTP 503 with `Retry-After: 5` upon reaching the admission timeout.
- [ ] Saturated scan requests consume **0 AnyIO worker thread tokens** (verified: rejected on event loop before downstream synchronous dependencies or endpoint are dispatched).
- [ ] **Admission Timeout vs. Cancellation Separation Test:**
  a. Verify that when `sem.acquire()` times out (`asyncio.TimeoutError`), it is caught and converted to HTTP 503 with `Retry-After: 5`.
  b. Verify that when `sem.acquire()` is cancelled (`asyncio.CancelledError`), `CancelledError` propagates cleanly and is **never** converted into an HTTP 503 response.
- [ ] **Cancellation Racing with Semaphore Acquisition Test:**
  a. When cancellation occurs before or during `sem.acquire()`, standard library semaphore rollback ensures `sem._value` remains strictly unchanged ($\Delta = 0$). No token is leaked.
  b. When acquisition succeeds, ownership is recorded synchronously (`acquired = True`, `slot = ScanAdmissionSlot(...)`) without preemption.
  c. When cancellation arrives after acquisition but before worker execution, the dependency's `finally:` executes `slot.release_from_dependency()`, releasing the token exactly once.
  d. When the worker starts, `accept_worker()` returns `False` and the worker immediately aborts with HTTP 499 without executing scan processing.
  e. Zero tokens are leaked, and no duplicate release occurs under any timing.
- [ ] **Cancellation After Worker Start (End-to-End Test):**
  a. Start a synchronous scan and block its worker thread using a test synchronization primitive (`threading.Event`).
  b. Cancel/disconnect its HTTP request (`task.cancel()`).
  c. Submit a second scan while the original worker thread is still executing.
  d. Verify the second scan is rejected (HTTP 503) because the original slot remains occupied (State: `WORKER_ACCEPTED`).
  e. Release the worker gate (`event.set()`).
  f. Submit a third scan and verify it succeeds, proving the slot was released only after the worker finished.
- [ ] **Test A: Application Lifespan Shutdown While Worker Remains Blocked (Lifecycle Acceptance Test):**
  a. Start a scan request within an active application lifespan context (`async with lifespan(app):`).
  b. Request acquires an admission slot on the event loop (`DEPENDENCY_OWNED`).
  c. Synchronous worker thread enters and accepts ownership (`slot.accept_worker() == True` $\implies$ `WORKER_ACCEPTED`).
  d. Worker thread signals `worker_entered.set()` and blocks waiting on `worker_continue.wait(timeout=5.0)`.
  e. Test harness awaits `worker_entered.wait()`, then initiates lifespan shutdown (`await lifespan_context.__aexit__(None, None, None)`).
  f. Verify that lifespan cleanup completes and resets `app.state.scan_semaphore is None`.
  g. Verify that the worker-owned slot remains in `WORKER_ACCEPTED` and was not prematurely released or invalidated.
  h. In a `finally:` block to prevent test deadlock, test harness signals `worker_continue.set()`.
  i. Allow the worker thread to finish its execution.
  j. Verify that the worker executes `slot.release_from_worker()` in its `finally:` block, releasing the slot exactly once while the event loop is still running.
- [ ] **Test B: Worker Release on Closed Event Loop (Two Scenarios):**
  - **Scenario A (Loop Already Closed):**
    a. Spawn a synchronous worker thread holding a `WORKER_ACCEPTED` slot.
    b. Explicitly close the event loop (`loop.close()`) before worker release.
    c. Worker thread finishes and executes `slot.release_from_worker()`.
    d. Verify `_release_internal()` evaluates `if not self._loop.is_closed():` which is `False`, cleanly skipping `call_soon_threadsafe()`.
    e. Verify the worker thread completes without raising an exception or crashing.
    f. Verify `slot.state` transitions to `RELEASED`.
    g. Verify duplicate calls to `release_from_worker()` are no-ops and cannot cause duplicate scheduling.
  - **Scenario B (Loop Closes Between Check and Scheduling / TOCTOU Race):**
    a. Use a deterministic hook on `loop.is_closed` that returns `False` on first check but immediately calls `loop.close()` before `call_soon_threadsafe()` executes (or inject a mock loop raising `RuntimeError("Event loop is closed")`).
    b. Worker invokes `slot.release_from_worker()`.
    c. Verify `loop.call_soon_threadsafe(...)` raises `RuntimeError`.
    d. Verify `_release_internal()` catches `RuntimeError` gracefully and logs debug.
    e. Verify the worker thread does not crash.
    f. Verify `slot.state` transitions exactly once to `RELEASED`.
- [ ] **Admission Slot Cleanup on Authentication Failure (HTTP 401) Test:**
  a. Configure scan capacity to 1 (`SCAN_MAX_CONCURRENCY = 1`).
  b. Instrument `ScanAdmissionSlot.__init__` to capture created instances (`captured_slots = []`).
  c. Patch the router's imported symbol directly: `with patch("app.routers.scan.create_scan") as mock_create_scan:`.
  d. Submit a scan request with an invalid/expired JWT (or missing auth header).
  e. Verify the response is HTTP 401 Unauthorized.
  f. Verify `create_scan` was NEVER invoked (`mock_create_scan.assert_not_called()`).
  g. Verify the captured slot transitioned `DEPENDENCY_OWNED -> RELEASED` (`captured_slots[0].state == SlotState.RELEASED`), releasing the slot back to the semaphore in dependency `finally:`.
  h. Externally observable capacity proof: Submit a subsequent valid authenticated scan request; verify it successfully acquires the released slot and returns HTTP 201 Created, proving zero slot leakage.
- [ ] **Admission Slot Cleanup on Scan Rate-Limit Rejection (HTTP 429) Test:**
  a. Configure scan capacity to 1 (`SCAN_MAX_CONCURRENCY = 1`).
  b. Instrument `ScanAdmissionSlot.__init__` to capture created instances (`captured_slots = []`).
  c. Patch the router's imported symbol directly: `with patch("app.routers.scan.create_scan") as mock_create_scan:`.
  d. Submit valid scan requests until the user's rate-limit quota is exhausted.
  e. Submit an additional scan request and verify response is HTTP 429 Too Many Requests.
  f. Verify `create_scan` was NEVER invoked for the rejected request (`mock_create_scan.assert_not_called()`).
  g. Verify the captured slot transitioned `DEPENDENCY_OWNED -> RELEASED` (`captured_slots[0].state == SlotState.RELEASED`), releasing the slot back to the semaphore in dependency `finally:`.
  h. Externally observable capacity proof: Reset rate-limit quota (or switch to a fresh test user), submit a valid scan request, and verify it succeeds with HTTP 201 Created, proving zero slot leakage.
- [ ] **Repeated Lifespan Cycle & Event-Loop Isolation Test:**
  a. Execute `lifespan(app)` on EventLoop A; verify `app.state.scan_semaphore` is created.
  b. Shutdown lifespan; verify `app.state.scan_semaphore is None`.
  c. Execute `lifespan(app)` on EventLoop B; verify a brand-new `asyncio.Semaphore` is created on `app.state`.
  d. Verify no cross-loop contamination or stale semaphore references occur.
- [ ] **Lifespan Operation Exception Cleanup Test:**
  a. Execute `lifespan(app)` within an `async with` block.
  b. Verify `app.state.scan_semaphore` is initialized with a valid `asyncio.Semaphore`.
  c. Inject an unhandled exception inside the yielded lifespan context (`raise RuntimeError("Simulated runtime error during lifespan operation")`).
  d. Catch the exception outside the context block and assert that despite the error, `app.state.scan_semaphore` has been reset to `None` in `finally:`.
  e. In a subsequent lifespan cycle, verify a fresh semaphore is successfully initialized and operational.
- [ ] **Fallback Semaphore Isolation Test:**
  a. Request semaphore outside lifespan context on EventLoop A; verify semaphore is retrieved from `_fallback_semaphores`.
  b. Request semaphore on EventLoop B; verify a distinct semaphore instance is returned.
  c. Resolve/cancel all waiters on EventLoop A, destroy EventLoop A, and trigger garbage collection; verify `_fallback_semaphores` does not retain references to EventLoop A.
  d. Verify neither lookup inspects private asyncio attributes or monkey-patches event loops.

### 2. Database Pooling Criteria
- [ ] In-memory SQLite dialect does NOT receive `max_overflow` or `pool_size` arguments upon engine creation (zero `TypeError`).
- [ ] PostgreSQL connection pool accurately initializes with `pool_size=5`, `max_overflow=5`, `pool_timeout=15.0`, `pool_recycle=1800`, and `pool_pre_ping=True`.
- [ ] `DB_POOL_PRE_PING` is confirmed active across all database engines.

### 3. Trusted Proxy Criteria (12 Test Cases)
- [ ] Startup validation raises `ValueError` on empty string with whitespace, e.g. `" "`.
- [ ] Startup validation raises `ValueError` on empty segment between commas, e.g. `"10.0.0.1,,10.0.0.2"`.
- [ ] Startup validation raises `ValueError` on trailing/leading comma with no entry, e.g. `",10.0.0.1"`.
- [ ] Startup validation raises `ValueError` on unsupported types (e.g. integer or dict).
- [ ] Direct connection from non-trusted IP ignores `X-Forwarded-For` and returns direct IP.
- [ ] Direct connection from trusted proxy with valid `X-Forwarded-For` returns the rightmost non-trusted IP.
- [ ] IPv4 addresses with port numbers (`198.51.100.1:8080`) have ports stripped and resolve correctly.
- [ ] IPv6 addresses with port numbers (`[2001:db8::1]:443`) have ports stripped and resolve correctly.
- [ ] CIDR ranges in `TRUSTED_PROXIES` (`10.0.0.0/8`, `172.16.0.0/12`) accurately match hops.
- [ ] Spoofed/injected headers in middle of chain are correctly blocked by backwards-walk verification.
- [ ] Header chain with $> 30$ hops raises HTTP 400 Bad Request.
- [ ] **All-Trusted Forwarding Chain Fallback Test:** When every hop in `X-Forwarded-For` is in `TRUSTED_PROXIES`, the resolver falls back to the direct peer IP (`direct_ip`), grouping requests into the direct peer's rate-limit bucket (does NOT raise HTTP 400).
- [ ] Malformed hop string (e.g. invalid IP syntax) in `X-Forwarded-For` raises HTTP 400 Bad Request.
- [ ] Empty hop segment (`,,`) in `X-Forwarded-For` raises HTTP 400 Bad Request.

### 4. Rate Limiting Criteria
- [ ] `POST /users/` allows 5 registrations within 60 seconds per IP. The 6th request receives HTTP 429 with `Retry-After`.
- [ ] The 6th registration does NOT trigger `pwd_context.hash` (bcrypt execution count remains 5).
- [ ] `GET /scan/` allows 30 history requests within 60 seconds per user ID. The 31st request receives HTTP 429 with `Retry-After`.
- [ ] Unauthenticated requests to `GET /scan/` receive HTTP 401 Unauthorized without consuming rate-limit tokens.
- [ ] The 31st history request does NOT execute database scan history queries.

---

## SECTION H: CROSS-WORKSTREAM RESOURCE ANALYSIS

### Resource Consumption Equations:
$$\begin{aligned}
\text{Max Admitted Concurrent Scans} &= \mathbf{10} \text{ (bounded by } \text{SCAN\_MAX\_CONCURRENCY}) \\
\text{Scan Active Thread Concurrency} &\le \mathbf{10 \text{ tokens}} \text{ (of 40 total AnyIO tokens)} \\
\text{Nominal Shared Worker Thread Tokens} &\le \mathbf{30 \text{ tokens}} \text{ (unreserved headroom outside the scan cap)} \\
\text{Max Scan-Related DB Checkouts} &\le \mathbf{10} \text{ (transient auth lookup and persistence commit)} \\
\text{Max Total Worker DB Connections} &\le \mathbf{10} = \text{DB\_POOL\_SIZE} + \text{DB\_MAX\_OVERFLOW} \quad (5 + 5 = 10) \\
\text{Cluster Max PostgreSQL Demand} &= C \times W \times (\text{DB\_POOL\_SIZE} + \text{DB\_MAX\_OVERFLOW}) \le M_{\text{db}} - S_{\text{reserved}} \\
\text{Health Check Thread Consumption} &= \mathbf{0 \text{ tokens}} \text{ (async event loop)}
\end{aligned}$$

### Critical Concurrency Distinctions:
1. **The Shared, Unreserved Nature of the 30 Non-Scan Tokens:**  
   Capping active scans at 10 guarantees that scan execution can never consume more than 10 AnyIO worker threads simultaneously. This leaves **up to 30 nominal thread tokens outside the scan cap**. These 30 tokens are **shared and unreserved**: they are not dedicated exclusively to any specific endpoint. Other synchronous endpoints and dependencies (`POST /auth/login`, `POST /users/`, `GET /scan/`, `GET /users/me`, database session creation, and bcrypt password hashing) may consume these tokens concurrently. Actual available capacity depends on background non-scan traffic. The admission gate ensures only that **long-running scan operations cannot monopolize all 40 worker tokens**.
2. **Synchronous Dependency Token Timing:**  
   Admitted scan requests consume AnyIO threadpool tokens not only during `create_scan_endpoint` body execution, but also during synchronous dependency resolution (`get_db`, `scan_rate_limiter`). Because `scan_admission_control` executes first asynchronously on the event loop, rejected requests consume 0 thread tokens. Once admitted, synchronous dependencies borrow worker tokens within the AnyIO pool, bounded by the 10-slot admission limit.
3. **Database Checkout Accounting & Contention:**  
   Scan admission control bounds *only* scan requests ($\le 10$). Scan database checkouts are transient and episodic (briefly during authentication lookup and at persistence commit time). Outside these windows, scans execute without open database sessions. Total worker process connections are governed by SQLAlchemy `QueuePool` (`DB_POOL_SIZE + DB_MAX_OVERFLOW = 10`), which is shared across all endpoints. Scan admission control does not throttle or bound checkouts from non-scan endpoints. Concurrent bursts across multiple endpoints can induce checkout contention up to `DB_POOL_TIMEOUT_SECONDS`.
4. **Health Probe Invariant:**  
   Because `GET /health` is converted to `async def`, it executes directly on the asyncio event loop. It requires **0 AnyIO worker thread tokens**. Even if all 40 AnyIO worker threads are consumed by a combination of 10 scans and 30 non-scan requests, orchestrator health checks will not be blocked behind worker thread queues.

---

## SECTION I: EXPLICIT PROTECTED BEHAVIOR AND PROHIBITED MODIFICATIONS

The implementing engineer must strictly observe these absolute boundaries:
1. **DO NOT** modify any file under `app/services/detection/` (Phase 3 is frozen).
2. **DO NOT** convert synchronous SQLAlchemy sessions to `AsyncSession`.
3. **DO NOT** convert any endpoint other than `/health` to `async def`.
4. **DO NOT** increase the global AnyIO threadpool limit (`total_tokens = 40`).
5. **DO NOT** introduce Redis or external network services in this phase.
6. **DO NOT** modify database models (`User`, `Scan`) or create database migrations.
7. **DO NOT** alter the HTTP 503 response body or `Retry-After: 30` header for dual-engine scan failures.
8. **DO NOT** alter Phase 4.3 telemetry event schemas or the detached-user authentication lifecycle.
9. **DO NOT** touch any of the untracked documentation reports in the working tree.
10. **DO NOT** modify `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md`.

---

## SECTION J: OWNER AUTHORIZATION CHECKLIST

To authorize implementation, the project owner should review and confirm:

- [ ] **Lifespan Semaphore Lifecycle & Exceptional Shutdown:** Accepted explicit creation of `app.state.scan_semaphore` on startup and reset to `None` in `finally` on shutdown across normal and exceptional terminations, with portable fallback storage in `weakref.WeakKeyDictionary` without private attribute inspection or monkey-patching.
- [ ] **Correct Mock Patch Target (Correction 1):** Confirmed patch target `app.routers.scan.create_scan` targeting the router's imported symbol for HTTP 401 and HTTP 429 admission cleanup tests.
- [ ] **Valid Admission Slot Test Instrumentation (Correction 2):** Accepted controlled constructor spy fixture (`ScanAdmissionSlot.__init__`) combined with external observable subsequent valid request capacity verification, eliminating undefined test variables without modifying production code.
- [ ] **Removed Unsupported Database Timing Claims (Correction 3):** Confirmed removal of unmeasured `<1ms` and `<10ms` figures in favor of accurate transient architectural checkout descriptions.
- [ ] **Resolved AnyIO Token Wording Contradiction (Correction 4):** Accepted clarified description of 30 nominal worker thread tokens as shared and unreserved capacity rather than guaranteed free or reserved tokens.
- [ ] **Reproducible Empirical Dependency Traces (Correction 5):** Confirmed reproducible standalone test harness, execution command, runtime versions (CPython 3.14.7, FastAPI 0.141.1, Starlette 1.6.0, AnyIO 4.15.0), and raw outputs for saturated (0 tokens) and admitted requests.
- [ ] **Database Checkout Accounting:** Accepted clarified distinction between admitted scan concurrency ($\le 10$), transient scan checkouts, maximum total worker connections (`DB_POOL_SIZE + DB_MAX_OVERFLOW = 10`), and cluster demand, acknowledging that scan admission does not govern checkouts from unrelated endpoints.
- [ ] **Resolved Closed-Loop Contradiction:** Accepted separation of Test B into Scenario A (loop closed beforehand, callback skipped, clean transition to RELEASED) and Scenario B (TOCTOU race, `call_soon_threadsafe` raises `RuntimeError`, caught gracefully without crash).
- [ ] **Reconciled Git Inventory:** Confirmed exact count of 30 untracked files and 4 tracked modified files on disk, with all paths enumerated without discrepancies.
- [ ] **Race-Safe Admission Slot State Machine:** Accepted 3-state atomic mutex-protected ownership model (`DEPENDENCY_OWNED`, `WORKER_ACCEPTED`, `RELEASED`) guaranteeing that worker threads abort immediately if cancelled prior to execution, exactly-once release is preserved under all cancellation timings, and `active scan workers <= SCAN_MAX_CONCURRENCY` holds unconditionally.
- [ ] **Restoration of All-Trusted Proxy Fallback:** Accepted reversal of HTTP 400 for all-trusted proxy chains, falling back to direct peer IP while retaining strict HTTP 400 for malformed headers, empty segments, and >30 hops, with documented rate-limiting grouping.
- [ ] **Admission Slot Cleanup Tests:** Accepted explicit tests proving HTTP 401 (auth failure) and HTTP 429 (rate-limit rejection) release admission slots immediately without invoking worker threads, and that subsequent valid requests acquire the released slots.
- [ ] **Conditional Budget Formulation & Shared Worker Capacity:** Accepted precise conditional statement regarding database connection capacity bounds and the shared, non-exclusive nature of the 30 available AnyIO thread tokens.
- [ ] **Fail-Fast Trusted Proxy Configuration:** Accepted strict startup validator rejecting empty comma segments, whitespace entries, and unsupported types.
- [ ] **In-Memory Rate Limiter Limitations:** Accepted explicit documentation that process-local in-memory limiters are acceptable within single-process stabilization, with distributed limits deferred to Phase 4.5.
- [ ] **Rate Limiting Ordering & Caching:** Accepted reordered `get_user_scans_endpoint` signature with `scan_history_rate_limiter` declared before `get_db`, with verified dependency caching.
- [ ] **Preflight Baseline Preservation:** Confirmed all 223 tests in `tests/test_backend.py` (and 234 full project tests) are recorded and preserved.

---
*Revision 14 complete. Implementation has NOT been authorized. Awaiting explicit owner review.*
