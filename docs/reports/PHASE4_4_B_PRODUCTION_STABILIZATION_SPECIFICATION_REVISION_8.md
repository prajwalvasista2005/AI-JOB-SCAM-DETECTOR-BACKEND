# PHASE 4.4-B — PRODUCTION STABILIZATION SPECIFICATION (REVISION 8)

**Role:** Senior Backend Architect & Reliability Engineer  
**Date:** November 2026  
**Status:** SPECIFICATION ONLY (READ-ONLY CONTRACT / NO IMPLEMENTATION)  
**Scope Baseline:** Phase 4.2 & Phase 4.3 Accepted Architecture; Phase 4.4-A Discovery Accepted  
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
  Implement an asynchronous admission gate (`scan_admission_control`) executing on the event loop before thread dispatch, bounding concurrent active scans to `SCAN_MAX_CONCURRENCY` (default 10) and tracking worker thread completion safely across cancellations and process shutdowns.
- **Workstream P0-3: Fail-Closed Trusted Proxy Ingress (`FIND-RATE-02`):**  
  Enforce strict `ipaddress` parsing, fail-fast configuration validation, chain length bounds ($\le 30$), and fail-closed handling for all-trusted, malformed, or spoofed proxy chains.
- **Workstream P1-1: Database Connection Pooling & Sizing (`FIND-POOL-01`, `FIND-POOL-02`):**  
  Expose configurable pool settings in `Settings`, isolate `QueuePool` arguments from SQLite in-memory dialects, accurately define `pool_pre_ping` vs. `pool_recycle`, and provide a mathematical connection budget formula.
- **Workstream P1-2: Ingress Rate Limiting Coverage (`FIND-RATE-03`):**  
  Add IP-based rate limiting to `POST /users/` (5/min, executing before bcrypt) and authenticated-user rate limiting to `GET /scan/` (30/min, executing after authentication with dependency caching).

---

## SECTION B: SCAN CONCURRENCY ADMISSION ARCHITECTURE

### 1. Architectural Invariant
FastAPI schedules synchronous `def` endpoints on AnyIO's default 40-token threadpool (`anyio.to_thread.current_default_thread_limiter()`).  
To prevent scan requests (which block worker threads for 2–30 seconds during URL fetching and Gemini analysis) from monopolizing the threadpool:
1. Scan requests must pass an **asynchronous admission gate on the asyncio event loop** before any worker thread is borrowed.
2. Excess scans beyond `SCAN_MAX_CONCURRENCY` must be rejected on the event loop with HTTP 503 (`Retry-After: 5`) **without acquiring an AnyIO worker thread token**.
3. **Mandatory Concurrency Invariant:** At all times,
   $$\text{active scan workers} \le \text{SCAN\_MAX\_CONCURRENCY}$$
   Request cancellation must never cause the actual number of executing scan workers to exceed the configured limit. A cancelled HTTP request does not imply that its underlying synchronous worker has stopped.

### 2. Exception-Safe FastAPI Lifespan Implementation (`app/main.py`)
Ownership of the scan semaphore resides explicitly in the application lifespan. On startup, a fresh semaphore bound to the current running event loop is created on `app.state`. An exception-safe `try/finally` structure guarantees that on shutdown—including exceptional shutdown paths—the reference is explicitly cleared:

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

### 3. Fallback Semaphore Lifecycle & Precedence (`app/core/rate_limit.py`)
To prevent private attribute inspection (`_loop`), semaphore retrieval follows strict precedence:

```python
# app/core/rate_limit.py

import asyncio
from typing import Optional
from fastapi import Request
from app.core.config import settings

def get_scan_semaphore(request: Optional[Request] = None) -> asyncio.Semaphore:
    """
    Retrieves the scan concurrency semaphore following strict precedence:
    1. If request.app.state.scan_semaphore contains an active lifespan-owned semaphore, return it.
    2. Only when no lifespan-owned semaphore is present (e.g. standalone test executions),
       use the event-loop-local fallback attached to the running loop.
    3. The fallback never overrides or competes with an active lifespan-owned semaphore.
    4. Does not inspect private asyncio internals.
    """
    # 1. Primary path: active lifespan-managed semaphore
    if request is not None:
        lifespan_sem = getattr(request.app.state, "scan_semaphore", None)
        if lifespan_sem is not None:
            return lifespan_sem

    # 2. Fallback path for test runners executing outside a lifespan context:
    current_loop = asyncio.get_running_loop()
    if not hasattr(current_loop, "_scan_semaphore"):
        current_loop._scan_semaphore = asyncio.Semaphore(settings.SCAN_MAX_CONCURRENCY)
    return current_loop._scan_semaphore
```

#### Why This Prevents Stale Semaphore Reuse:
- In production (Uvicorn), `lifespan` runs once on the worker's event loop, creates `app.state.scan_semaphore`, and holds it for the process lifetime.
- In automated tests running across multiple event loops with `TestClient` or `IsolatedAsyncioTestCase`:
  - On shutdown, `lifespan` clears `app.state.scan_semaphore = None`.
  - On next startup in a new loop, `lifespan` sets a fresh `asyncio.Semaphore` bound to the new loop.
  - If a test executes outside lifespan, the fallback binds directly to `current_loop._scan_semaphore`, which is garbage-collected when that loop is closed and destroyed.
  - Stale semaphores from closed event loops are never retained or reused.

### 4. Admission-Slot Ownership States (`ScanAdmissionSlot`)
`ScanAdmissionSlot` manages two mutually exclusive ownership states:

#### State 1: Dependency-Owned Slot
- The asynchronous admission dependency (`scan_admission_control`) acquired a slot on the event loop, but the synchronous scan worker thread has not started (`request.state.scan_worker_started is False`).
- The dependency owns the slot.
- If authentication fails (HTTP 401), rate limiting rejects the request (HTTP 429), client cancels while waiting, or any pre-worker failure occurs, the dependency releases the slot immediately in its `finally` block.
- The synchronous worker thread has not started and will never execute.

#### State 2: Worker-Owned Slot
- Execution transfers to the synchronous worker thread; `raw_request.state.scan_worker_started = True`.
- Ownership transfers completely to the worker thread.
- The worker thread releases the slot in its `finally` block upon actual completion.
- HTTP request cancellation does **not** release the slot while the worker thread continues executing in AnyIO. The slot remains occupied until the worker thread actually finishes.
- The dependency's `finally` block does not touch the slot once transferred.

```python
# app/core/rate_limit.py

import asyncio
import threading
import logging

logger = logging.getLogger(__name__)

class ScanAdmissionSlot:
    """
    Threadsafe admission slot token.
    Ensures that a scan slot is released back to the event loop's semaphore exactly once,
    and ONLY after the synchronous worker thread has fully completed execution.
    """

    def __init__(self, loop: asyncio.AbstractEventLoop, sem: asyncio.Semaphore) -> None:
        self._loop = loop
        self._sem = sem
        self._released = False
        self._lock = threading.Lock()

    def release(self) -> None:
        """Threadsafe and idempotent release back to the event loop."""
        with self._lock:
            if not self._released:
                self._released = True
                if not self._loop.is_closed():
                    try:
                        self._loop.call_soon_threadsafe(self._sem.release)
                    except RuntimeError:
                        # Event loop was closed concurrently during process shutdown
                        logger.debug("Event loop closed before scan admission slot could be released")
```

### 5. Admission Dependency Implementation
```python
# app/core/rate_limit.py

from typing import AsyncGenerator
from fastapi import HTTPException, Request, status

async def scan_admission_control(request: Request) -> AsyncGenerator[ScanAdmissionSlot, None]:
    """
    Asynchronous admission control dependency for POST /scan/.
    Executes on the event loop before thread allocation.
    Rejects excess scans with HTTP 503 without consuming an AnyIO thread token.
    """
    loop = asyncio.get_running_loop()
    sem = get_scan_semaphore(request)
    timeout = settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS

    acquired = False
    if timeout > 0:
        try:
            await asyncio.wait_for(sem.acquire(), timeout=timeout)
            acquired = True
        except asyncio.TimeoutError:
            pass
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

    slot = ScanAdmissionSlot(loop, sem)
    request.state.scan_admission_slot = slot
    request.state.scan_worker_started = False

    try:
        # Admitted: yield slot to request pipeline (State 1: Dependency-owned)
        yield slot
    finally:
        # State 1 cleanup: If the request failed before reaching the worker thread
        # (e.g. auth 401 or rate-limit 429), or cancelled while waiting:
        # Release the slot immediately. If worker started (State 2), worker owns release.
        if not getattr(request.state, "scan_worker_started", False):
            slot.release()
```

### 6. Router Wiring with Synchronous Completion Guard (`app/routers/scan.py`)
```python
# app/routers/scan.py

@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan_endpoint(
    request: ScanRequest,
    raw_request: Request,
    slot: ScanAdmissionSlot = Depends(scan_admission_control),
    db: Session = Depends(get_db),
    current_user: User = Depends(scan_rate_limiter),
) -> ScanResponse:
    # State 2 transition: Worker accepts ownership of the admission slot
    raw_request.state.scan_worker_started = True
    try:
        return create_scan(
            raw_content=request.content,
            user_id=current_user.id,
            db=db,
        )
    finally:
        # Guarantee slot release occurs when the worker thread ACTUALLY finishes,
        # even if the client cancelled the async request task during execution.
        slot.release()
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

### 4. Conditional Connection Budget Statement
$$\text{Max Configured Cluster Demand} = C \times W \times (\text{DB\_POOL\_SIZE} + \text{DB\_MAX\_OVERFLOW}) \le M_{\text{db}} - S_{\text{reserved}}$$
Where:
- $C = \text{Container Pod Replicas}$
- $W = \text{Workers per Pod}$
- $M_{\text{db}} = \text{PostgreSQL max\_connections}$
- $S_{\text{reserved}} = \text{Superuser / maintenance reserve (typically 10–15)}$

*Conditional Invariant:* This formula bounds the theoretical maximum number of connections that this application's configured worker processes will attempt to open against PostgreSQL. **Provided that the deployment topology ($C \times W$) is accurately specified, other services and applications sharing the database instance are accounted for, and sufficient connection slots are reserved for database maintenance and superusers ($S_{\text{reserved}}$), this configuration prevents the application from exhausting PostgreSQL's `max_connections` limit.** However, it does not guarantee zero checkout contention within individual worker connection pools, where concurrent non-scan endpoints also request database sessions.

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
            # Reject empty comma-separated segments explicitly (e.g. '10.0.0.1,,10.0.0.2')
            raise ValueError("Empty or whitespace-only entry in TRUSTED_PROXIES")
        try:
            ipaddress.ip_network(cleaned, strict=False)
            validated.append(cleaned)
        except ValueError as exc:
            raise ValueError(
                f"Invalid IP address or CIDR network in TRUSTED_PROXIES: {cleaned!r}"
            ) from exc

    return validated
```

### 2. Client IP Resolution Rules (`app/core/rate_limit.py`)
1. **Direct Peer Validation:** Parse `request.client.host` with `ipaddress.ip_address()`. If invalid, return `"127.0.0.1"`.
2. **Untrusted Direct Peer:** If direct peer does not match any entry in `TRUSTED_PROXIES`, ignore `X-Forwarded-For` completely and return direct peer IP (spoof protection).
3. **Missing Header:** If `X-Forwarded-For` is missing or whitespace-only, return direct peer IP.
4. **Length Guard:** If chain length $>30$, fail-closed: discard header and return direct peer IP.
5. **Malformed Entries:** If any entry in `X-Forwarded-For` is empty (e.g. `10.0.0.1,,10.0.0.2`) or fails `ipaddress.ip_address()` parsing, fail-closed: discard header and return direct peer IP.
6. **Right-to-Left Traversal:** Traverse the chain right-to-left. Return the **first untrusted IP**.
7. **All-Trusted Chain Policy (Fail-Closed):** If *every* entry in `X-Forwarded-For` is a trusted proxy, there is no evidence of an external untrusted client. **Fall back to the direct peer IP**.
   - *Operational Consequence & Rate-Limiting Implications:* Multiple end users behind the same fully trusted proxy chain will resolve to the same direct-peer IP. Those users will share the same process-local IP-based rate-limit identity (`register:ip:<direct_ip>` or `login:ip:<direct_ip>`). This is an intentional, conservative security design: it prevents internal proxies or compromised intermediaries from bypassing IP rate limits via forged internal chains. The system must never silently trust the leftmost address merely because it is present in the header.

---

## SECTION E: INGRESS RATE-LIMITING COVERAGE & OPERATIONAL LIMITATIONS

### 1. In-Memory Process-Local Limitations (Explicit Operational Scope)
The application rate limiter (`SlidingWindowRateLimiter`) uses process-local memory (`defaultdict(deque)`):
- **Worker Isolation:** Each application worker process maintains independent rate-limit counters. In a deployment with $W$ workers, a client whose requests are round-robined across workers may make up to $W \times \text{limit}$ requests before being throttled.
- **Worker Restarts:** Restarting a worker process resets its in-memory counters to zero.
- **Non-Distributed:** The current design is not a distributed rate limiter and does not synchronize state across pods or workers.
- **Operational Fit:** This design is acceptable and approved strictly within the single-process stabilization scope of Phase 4.4-B. Distributed rate limiting (via Redis) is deferred to Phase 4.5.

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
| `app/main.py` | Route signature & exception-safe lifespan | `health_check()`, `lifespan()` | Proves `/health` runs on event loop and does not consume AnyIO thread tokens; verifies lifespan reinitialization across separate event loops. |
| `app/core/config.py` | Settings field additions & validation | `Settings` class | Tests startup validation for `TRUSTED_PROXIES` (fail-fast on malformed, empty comma segments, unsupported types), pool settings, concurrency settings. |
| `app/core/database.py` | Dialect-guarded engine construction | `create_engine` call | Tests engine pool construction for SQLite in-memory, SQLite file, and PostgreSQL. |
| `app/core/rate_limit.py` | Concurrency admission, IP resolution & limiters | `ScanAdmissionSlot`, `get_scan_semaphore`, `scan_admission_control`, `get_client_ip`, `register_rate_limiter`, `scan_history_rate_limiter` | Tests admission timeout, rejection without thread consumption, cancellation during wait, cancellation during execution, shutdown handling, 11 proxy cases, registration and history rate limits, 401/429 slot release. |
| `app/routers/user.py` | Rate limiter dependency wiring | `register_user()` | Proves 6th registration returns HTTP 429 and bcrypt hashing is bypassed. |
| `app/routers/scan.py` | Admission & history limiter wiring | `create_scan_endpoint()`, `get_user_scans_endpoint()` | Proves admission gate rejects 11th scan with 503; proves history endpoint limits at 30 requests with auth preceding rate check. |
| `tests/test_backend.py` | Comprehensive test suite additions | New test classes | Adds $\sim 30$ new unit/integration tests while strictly preserving all existing 223 tests. |

### 2. Preflight Working Tree Verification (Read-Only)
- **Tracked Modified Files (4 files):**
  ```
  $ git status --short
   M app/core/dependencies.py
   M app/routers/scan.py
   M app/services/scan_services.py
   M tests/test_backend.py
  ```
- **Tracked Changes Summary (`git diff --stat`):**
  ```
   app/core/dependencies.py      |   7 +-
   app/routers/scan.py           |   7 +
   app/services/scan_services.py | 316 ++++++++++++++---
   tests/test_backend.py         | 791 ++++++++++++++++++++++++++++++++++++++----
   4 files changed, 1007 insertions(+), 114 deletions(-)
  ```
- **Excerpts of Tracked Working Tree Changes:**
  - `app/core/dependencies.py`: Phase 4.3 P4.3-B `db.expunge(user)` followed by `db.rollback()` for connection lifecycle release.
  - `app/routers/scan.py`: Phase 4.2 exception mapping for `ScanServiceUnavailableError` returning HTTP 503 with `Retry-After: 30`.
  - `app/services/scan_services.py`: Phase 4.2 deterministic rule reconciliation + Phase 4.3 structured operational telemetry (`_emit_scan_telemetry`).
  - `tests/test_backend.py`: Phase 4.2 and Phase 4.3 endpoint and regression tests.
- **Untracked Documentation Artifacts (15 files reconciled from `git status --short`):**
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
  15. `repo_audit_bundle.txt`

  *Reconciliation Note:* `PHASE4_3_FINAL_SOURCE_DIFF_REVIEW.md` does not appear in `git status --short` because the Phase 4.3 final diff review was delivered directly as text within the assistant chat response (strictly obeying the read-only directive), rather than being written to a repository markdown file. Conversely, `repo_audit_bundle.txt` is an existing untracked file generated during earlier pre-Phase-4 workspace audits. Exactly 15 untracked files are present on disk, and all 15 remain untouched.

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
- [ ] When 10 concurrent scans are active, an 11th scan request receives HTTP 503 with `Retry-After: 5` within the configured timeout.
- [ ] Saturated scan requests consume **0 AnyIO worker thread tokens**.
- [ ] **Cancellation Before Worker Start:** When a client cancels an HTTP request while waiting for admission (State 1), the slot wait is aborted, the dependency releases the slot immediately, and no worker thread is allocated.
- [ ] **Cancellation After Worker Start (End-to-End Test):**
  a. Start a synchronous scan and block its worker thread using a test synchronization primitive (`threading.Event`).
  b. Cancel/disconnect its HTTP request (`task.cancel()`).
  c. Submit a second scan while the original worker thread is still executing.
  d. Verify the second scan is rejected (HTTP 503) because the original slot remains occupied (State 2: Worker-owned).
  e. Release the worker gate (`event.set()`).
  f. Submit a third scan and verify it succeeds, proving the slot was released only after the worker finished.
- [ ] **Admission Slot Cleanup on Authentication Failure (HTTP 401) Test:**
  a. Configure scan capacity to 1 (`SCAN_MAX_CONCURRENCY = 1`).
  b. Submit a scan request with an invalid/expired JWT (or missing auth header).
  c. Verify the response is HTTP 401 Unauthorized.
  d. Verify `create_scan` was NEVER invoked (`request.state.scan_worker_started` remains False).
  e. Verify the admission slot was released immediately on the event loop via `scan_admission_control`'s `finally:` block (State 1).
  f. Submit a subsequent valid authenticated scan request and verify it successfully acquires the released slot and returns HTTP 201, proving no slot was leaked.
- [ ] **Admission Slot Cleanup on Rate-Limit Rejection (HTTP 429) Test:**
  a. Configure scan capacity to 1 (`SCAN_MAX_CONCURRENCY = 1`).
  b. Exhaust the authenticated user's scan rate limit (10 scans / 60s).
  c. Submit an 11th scan request with valid authentication.
  d. Verify `scan_rate_limiter` raises HTTP 429 Too Many Requests (`Retry-After`).
  e. Verify `create_scan` was NEVER invoked (`request.state.scan_worker_started` remains False).
  f. Verify the admission slot was released immediately on the event loop via `scan_admission_control`'s `finally:` block (State 1).
  g. Submit a valid scan request from an unthrottled user and verify it acquires the released slot and returns HTTP 201, proving no slot was leaked.
- [ ] **Idempotent Slot Release:** Duplicate release attempts on `ScanAdmissionSlot` do not increase available semaphore capacity beyond `SCAN_MAX_CONCURRENCY`.
- [ ] **Shutdown Test:** Verify that when a worker completes after the event loop has closed, `slot.release()` gracefully catches `RuntimeError` and does not crash the worker thread.
- [ ] **Lifespan Reinitialization Test:** Verify that starting and shutting down the same `FastAPI` instance across separate event loops cleanly initializes `app.state.scan_semaphore` on each startup and resets it to `None` in `finally` on shutdown without cross-loop binding errors.
- [ ] **Fallback Precedence Test:** Verify that an active lifespan-managed semaphore takes precedence over the fallback, and that fallback operations across distinct event loops remain isolated.

### 2. Health Endpoint Criteria
- [ ] `GET /health` is an `async def` route returning `{"status": "Healthy"}` with HTTP 200.
- [ ] An isolated test saturating all 40 AnyIO thread tokens verifies `client.get("/health")` responds successfully while available tokens are 0.

### 3. Database Engine & Dialect Criteria
- [ ] `create_engine("sqlite:///:memory:")` initializes cleanly without `TypeError`.
- [ ] `create_engine("postgresql+psycopg://...")` configures `QueuePool` with `pool_size`, `max_overflow`, `pool_timeout`, and `pool_recycle` matching `Settings`.

### 4. Trusted Proxy Resolution Criteria
- [ ] Startup validation raises `ValueError` on malformed IP, invalid CIDR, whitespace-only entry, empty comma segments (`"10.0.0.1,,10.0.0.2"`), empty list elements, and unsupported types.
- [ ] Untrusted direct peer attempting to spoof `X-Forwarded-For` $\implies$ returns direct peer IP.
- [ ] Trusted proxy with single forwarded client $\implies$ returns forwarded client IP.
- [ ] Trusted proxy chain with CIDR subnet matching $\implies$ returns authentic client IP.
- [ ] Chain with untrusted intermediate IP $\implies$ returns the first untrusted IP.
- [ ] Malformed entry (alphabetic characters, control characters) $\implies$ fails closed to direct peer IP.
- [ ] Empty entry (e.g., `,,`) $\implies$ fails closed to direct peer IP.
- [ ] Excessively long chain ($>30$ hops) $\implies$ fails closed to direct peer IP.
- [ ] IPv6 client through trusted IPv4 proxy $\implies$ returns IPv6 address string.
- [ ] **All-Trusted Forwarding Chain Test:** When every hop in `X-Forwarded-For` is in `TRUSTED_PROXIES`, the resolver falls back to the direct peer IP, grouping requests into the direct peer's rate-limit bucket.
- [ ] Missing header behind trusted proxy $\implies$ returns direct peer IP.
- [ ] Invalid direct peer IP $\implies$ returns `"127.0.0.1"`.

### 5. Rate Limiting Criteria
- [ ] `POST /users/`: Rejects 6th request within 60s from same IP with HTTP 429 and `Retry-After`.
- [ ] `POST /users/`: Rate-limited 6th request does not execute `hash_password()` or database queries.
- [ ] `GET /scan/`: Rejects 31st request within 60s from same user ID with HTTP 429 and `Retry-After`.
- [ ] `GET /scan/`: Unauthenticated requests fail with HTTP 401 without consuming history rate-limit quota.
- [ ] `get_current_user` and `get_db` execute only once per request through FastAPI dependency caching.
- [ ] Existing `POST /auth/login` (5/min) and `POST /scan/` (10/min) rate limits operate unchanged.

### 6. Test Suite Baselines
- [ ] All **223 existing tests** in `tests/test_backend.py` continue to pass with 0 failures and 0 errors (`python -m unittest tests/test_backend.py`).
- [ ] All **234 existing tests** across the full project continue to pass with 0 failures and 0 errors (`python -m unittest discover -s tests -p "test_*.py"`).

---

## SECTION H: CROSS-WORKSTREAM RESOURCE ANALYSIS

### Resource Sizing & Threadpool Allocation Model

$$\begin{aligned}
\text{Total AnyIO Threads Available} &= 40 \\
\text{Max Scan Concurrency Cap} &= 10 \\
\text{Thread Tokens Available for Other Concurrent Workloads} &\le 40 - 10 = \mathbf{30 \text{ tokens}} \\
\text{Max Simultaneous Scan Database Commit Checkouts} &\le 10 \\
\text{PostgreSQL Connection Pool per Worker} &= 5 + 5 = \mathbf{10 \text{ connections}} \\
\text{Health Check Thread Consumption} &= \mathbf{0 \text{ tokens}} \text{ (async event loop)}
\end{aligned}$$

### Critical Concurrency Distinctions:
1. **The 30-Token Availability Invariant:**  
   Capping active scans at 10 guarantees that scan execution can never consume more than 10 AnyIO worker threads simultaneously. This leaves **up to 30 thread tokens available** for non-scan traffic. These 30 tokens are **not** exclusively idle: they are shared across all other synchronous endpoints and dependencies (`POST /auth/login`, `POST /users/`, `GET /scan/`, `GET /users/me`, database session creation, and password hashing). If concurrent non-scan traffic spikes, those endpoints can also consume AnyIO tokens. The admission gate ensures only that **long-running scan operations cannot monopolize the threadpool**.
2. **Health Probe Invariant:**  
   Because `GET /health` is converted to `async def`, it executes directly on the asyncio event loop. It requires **0 AnyIO worker thread tokens**. Even if all 40 AnyIO worker threads are consumed by a combination of 10 scans and 30 non-scan requests, orchestrator health checks will not be blocked behind worker thread queues.
3. **Database Checkouts & Contention:**  
   The connection-budget formula bounds the theoretical maximum number of connections that application processes can open against PostgreSQL. Because Phase 4.3 decoupled authentication read transactions, scans check out database connections only for $<1\text{ms}$ during auth and $<10\text{ms}$ at commit time. However, all endpoints in the process share the same `QueuePool`. While capping scan concurrency at 10 bounds scan checkout demand, concurrent bursts on other endpoints (`POST /auth/login`, `POST /users/`, `GET /scan/`) can still induce temporary connection wait times up to `DB_POOL_TIMEOUT_SECONDS`.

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
9. **DO NOT** touch any of the 15 untracked documentation reports in the working tree.
10. **DO NOT** modify `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md`.

---

## SECTION J: OWNER AUTHORIZATION CHECKLIST

To authorize implementation, the project owner should review and confirm:

- [ ] **Lifespan Semaphore Lifecycle:** Accepted explicit creation of `app.state.scan_semaphore` on startup and reset to `None` in `finally` on shutdown, with fallback precedence and cross-loop isolation without private attribute inspection.
- [ ] **Admission Slot Ownership & Cancellation:** Accepted two-state ownership model (Dependency-owned vs Worker-owned) guaranteeing that worker threads retain slots until execution actually terminates and `active scan workers <= SCAN_MAX_CONCURRENCY` is preserved at all times.
- [ ] **Admission Slot Cleanup Tests:** Accepted explicit tests proving HTTP 401 (auth failure) and HTTP 429 (rate-limit rejection) release admission slots immediately without invoking worker threads, and that subsequent valid requests acquire the released slots.
- [ ] **Conditional Budget Formulation:** Accepted precise conditional statement regarding database connection capacity bounds.
- [ ] **Fail-Fast Trusted Proxy Configuration:** Accepted strict startup validator rejecting empty comma segments, whitespace entries, and unsupported types, paired with fail-closed all-trusted chain resolution and documented rate-limiting implications.
- [ ] **In-Memory Rate Limiter Limitations:** Accepted explicit documentation that process-local in-memory limiters are acceptable within single-process stabilization, with distributed limits deferred to Phase 4.5.
- [ ] **Rate Limiting Ordering & Caching:** Accepted reordered `get_user_scans_endpoint` signature with `scan_history_rate_limiter` declared before `get_db`, with verified dependency caching.
- [ ] **Preflight Baseline & Untracked Inventory:** Confirmed that the working tree state is captured, untracked documentation inventory is reconciled, and all 223 tests in `tests/test_backend.py` (and 234 full project tests) are recorded and preserved.

---
*Targeted Revision 8 complete. Awaiting explicit owner authorization before proceeding to implementation.*
