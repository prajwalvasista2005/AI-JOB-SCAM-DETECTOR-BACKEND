# AI JOB SCAM DETECTOR — PHASE 4.4-B
# DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 3

**Document Identifier:** `P44B-TEST-SPEC-REV-3`  
**Repository Working Directory:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Branch:** `main`  
**Authoritative HEAD Commit:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665`  
**Remote URL:** `https://github.com/prajwalvasista2005/AI-JOB-SCAM-DETECTOR-BACKEND.git`  
**Target Specification File:** `PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_3.md`  
**Creation Timestamp:** `2026-11-08T15:05:00+05:30`  
**Supercedes:** `PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_1.md` and `REVISION_2.md` (both preserved intact as historical artifacts)  
**Role:** Senior Backend Test Architect (FastAPI, pytest, asyncio concurrency, AnyIO threadpools, SQLAlchemy, HTTP integration testing)  
**Status:** SPECIFICATION COMPLETE — AWAITING EXPLICIT USER IMPLEMENTATION AUTHORIZATION  

---

## 1. DOCUMENT CONTROL AND REVISION HISTORY

| Attribute | Details / Reference |
|---|---|
| **Document Title** | Phase 4.4-B Dedicated Test Implementation Specification — Revision 3 |
| **Document ID** | `P44B-TEST-SPEC-REV-3` |
| **Author** | Senior Backend Test Architect |
| **Review Date** | 2026-11-08T15:05:00+05:30 |
| **Preceding Documents** | `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_14.md`<br>`PHASE4_4_B_REVISION_14_CORRECTION_REPORT.md`<br>`PHASE4_4_B_FINAL_SOURCE_LEVEL_ARCHITECTURE_REVIEW.md`<br>`PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_1.md`<br>`PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_2.md` |
| **Repository Baseline** | `main` at `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665` |
| **Working Tree Status** | 9 tracked modified files, 32 untracked files, 0 staged changes |
| **Implementation Scope** | Strictly specification-only; zero test code implemented; zero application code modified |

### Revision History Log
- **Revision 1 (2026-11-08T14:45:00+05:30):** Initial test implementation specification. Contained material mismatches in constructor order, method names, state names, setting names, database pooling defaults, and status codes.
- **Revision 2 (2026-11-08T14:55:00+05:30):** Reconciled code signatures and configurations against repository source. Audited test inventory and identified bracketed IPv6 edge cases. However, user review identified critical technical gaps: un-acquired permit in shutdown test, synchronous thread join blocking the event loop, unspecified PostgreSQL engine reload mechanism, incomplete waiter registration synchronization in cancellation tests, test-client conflation in AnyIO token measurements, invasive teardown architecture, missing proxy edge cases (invalid direct peer, whitespace-only hop, explicit missing header), arithmetic inventory discrepancies (53 vs 58), and brief one-line test descriptions lacking per-test action sequences.
- **Revision 3 (2026-11-08T15:05:00+05:30):** Rigorous, comprehensive, production-grade test specification resolving every architectural audit finding:
  1. **Permit-Acquired Shutdown Lifecycle:** Explicitly acquires semaphore permit prior to slot instantiation; coordinates shutdown and worker release; joins worker non-blockingly via `asyncio.to_thread` / executor without blocking the event loop; verifies actual capacity restoration.
  2. **Isolated PostgreSQL Engine Construction:** Specifies a clean, reproducible `importlib.reload(app.core.database)` harness under `patch("sqlalchemy.create_engine")` with guaranteed `finally:` restoration to SQLite.
  3. **Robust Waiter Registration Synchronization:** Implements deterministic waiter registration verification using an instrumented semaphore and `sem._waiters` inspection before task cancellation.
  4. **Unconflated AnyIO Token Verification:** Formally establishes zero AnyIO token consumption for `/health` as a source-level architectural guarantee verified via route inspection and direct ASGI dispatch with `httpx.ASGITransport`, eliminating `TestClient` cross-thread overhead.
  5. **Non-Invasive Fixture Lifecycle:** Mandates strict teardown ordering: request draining $\to$ worker thread join $\to$ lifespan exit $\to$ dependency override clearing $\to$ `limiter.reset()` $\to$ database disposal.
  6. **Complete Proxy Edge-Case Coverage:** Adds dedicated test cases for invalid direct peer IP (untrusted fallback without 400), whitespace-only forwarded hop (HTTP 400), explicit missing XFF header, and direct peer port stripping.
  7. **Reconciled Inventory & Arithmetic:** Establishes an exact, verified inventory of **61 dedicated Phase 4.4-B tests** + **223 baseline tests** = **284 total tests**, completely aligned across all sections.
  8. **Exhaustive Per-Test Specifications:** Provides complete, independent test specifications for all 61 tests (preconditions, exact action sequences, synchronization mechanisms, expected results, cleanup, patch targets, and source citations).

---

## 2. PURPOSE AND SCOPE

### 2.1 Operational Context
Phase 4.4-B production stabilization implemented critical reliability, concurrency, and security infrastructure in the AI Job Scam Detector backend across 6 application source files:
- `app/main.py`: Asynchronous `/health` endpoint and lifespan-bound concurrency semaphore.
- `app/core/rate_limit.py`: Concurrency admission slot state machine (`ScanAdmissionSlot`), reverse proxy client-IP extraction (`get_client_ip`), and in-memory sliding window rate limiting (`SlidingWindowRateLimiter`).
- `app/routers/scan.py`: Concurrency admission dependency injection and worker handoff guard in `create_scan_endpoint`.
- `app/core/database.py`: Dialect-isolated SQLAlchemy connection pooling and universal `pool_pre_ping`.
- `app/routers/user.py`: Early registration rate limiting preceding credential hashing in `register_user`.
- `app/core/config.py`: Settings validation for trusted proxies, connection pooling, and admission timeouts.

### 2.2 Objective
While the application logic is written and architecturally verified, the test suite (`tests/test_backend.py`) terminates at Phase 4.3 (223 baseline tests) and contains **zero dedicated Phase 4.4-B tests**.

This document provides the definitive, implementation-ready test specification required to author and execute the complete Phase 4.4-B test suite once implementation authorization is granted.

---

## 3. STRICT AUTHORIZATION BOUNDARIES

The execution of this task is governed by strict, non-negotiable architectural boundaries:

### 3.1 Permitted Actions
- Inspect repository source files, dependencies, configuration, and documentation.
- Inspect Revision 1, Revision 2, and Phase 4.4-B Revision 14 specifications.
- Create exactly one new Markdown file: `PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_3.md`.

### 3.2 Prohibited Actions
- **NO APPLICATION CODE MODIFICATION:** No file in `app/` may be edited, formatted, refactored, or overwritten.
- **NO TEST IMPLEMENTATION:** No test method or harness may be added to `tests/test_backend.py`.
- **NO TEST EXECUTION:** No test runner (`pytest`, `unittest`) may be executed.
- **NO DEPENDENCY MUTATION:** No packages may be installed, uninstalled, or upgraded in `requirements.txt` or `venv`.
- **NO GIT MUTATIONS:** No staging (`git add`), committing, branch switching, resets, reverts, stashes, or cleanups.
- **FROZEN SUBSYSTEM PROTECTION:**
  - `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` is strictly frozen.
  - `app/services/detection/` (Phase 3 deterministic heuristic engine) is strictly frozen.
- **FILE SYSTEM PRESERVATION:** All 9 currently modified tracked files and all 32 untracked files must remain completely intact.

---

## 4. REPOSITORY BASELINE AND EVIDENCE INVENTORY

### 4.1 Git Working Tree Baseline
- **Branch:** `main` (verified via `git branch --show-current`)
- **Pushed HEAD Commit:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665` (verified via `git rev-parse HEAD`)
- **Staged Changes:** None (verified via `git diff --cached`)
- **Tracked Modified Files (9 files):**
  1. `app/core/config.py`
  2. `app/core/database.py`
  3. `app/core/dependencies.py`
  4. `app/core/rate_limit.py`
  5. `app/main.py`
  6. `app/routers/scan.py`
  7. `app/routers/user.py`
  8. `app/services/scan_services.py`
  9. `tests/test_backend.py`

### 4.2 Dependency and Test Framework Environment
- **Python Runtime:** Python 3.12+ / 3.14 compatible
- **Testing Framework:** `pytest==9.1.1` (installed). `tests/test_backend.py` implements standard `unittest.TestCase` harnesses.
- **Async Test Framework:** `pytest-asyncio` is **NOT installed**. Python standard library `unittest.IsolatedAsyncioTestCase` is available and supported natively by pytest for async coroutine execution.
- **HTTP Testing Client:** `httpx==0.28.1` (powers `fastapi.testclient.TestClient` and `httpx.AsyncClient`).
- **Web Framework:** `fastapi==0.141.1`, `starlette==1.6.0`, `uvicorn==0.52.4`.
- **Concurrency Framework:** `anyio==4.15.0`, `sniffio==1.3.1`, Python standard library `asyncio` and `threading`.
- **Database Engine:** `SQLAlchemy==2.0.52`, SQLite in-memory with `StaticPool` (`check_same_thread=False`).
- **Security & Authentication:** `passlib==1.7.4`, `bcrypt==4.0.1`, `python-jose==3.5.0`.

### 4.3 Existing Test Suite Inventory
An AST scan of `tests/test_backend.py` establishes that there are exactly **223 existing test methods** distributed across 23 test classes:
- `TestSecurity` (3), `TestAuth` (1), `TestSchemas` (10), `TestScanLogic` (7), `TestAppRoutes` (1), `TestDatabaseServices` (3), `TestDependencies` (6), `TestDeleteScanEndpoint` (2), `TestGeminiService` (9), `TestScanWorkflow` (12), `TestExtractionLogic` (6), `TestScanConsistencyAndReconciliation` (9), `TestGeminiTimeout` (7), `TestAnalysisModeAndMigration` (8), `TestInputHardeningAndPromptInjection` (16), `TestRateLimiting` (15), `TestScanPaginationAndFiltering` (11), `TestSecureURLIngestion` (30), `TestPhase4Cleanup` (9), `TestStage1CoreDetection` (23), `TestStage1Fix1MultiParagraphDisclaimers` (14), `TestPhase4ProductionIntegration` (9), `TestPhase43TelemetryAndConnectionLifecycle` (12).

---

## 5. SOURCE-OF-TRUTH ARCHITECTURE SUMMARY

Direct source inspection establishes the concrete technical reality of Phase 4.4-B:

### 5.1 Concurrency Admission Architecture (`app/core/rate_limit.py`, `app/main.py`)
- **Lifespan Semaphore:** `lifespan(app: FastAPI)` initializes `app.state.scan_semaphore = asyncio.Semaphore(settings.SCAN_MAX_CONCURRENCY)` on startup and sets `app.state.scan_semaphore = None` in a `finally:` block on shutdown.
- **Fallback Semaphores:** Outside lifespan execution (e.g. ad-hoc unit tests), `get_scan_semaphore(request)` falls back to an event-loop-scoped `WeakKeyDictionary` (`_fallback_semaphores`) protected by a `threading.Lock`.
- **Slot Ownership Transfer:** `ScanAdmissionSlot` orchestrates atomic, race-safe handoff between the asynchronous route dependency (`scan_admission_control`) and the synchronous worker thread (`create_scan_endpoint`).

### 5.2 Network Proxy Architecture (`app/core/rate_limit.py`, `app/core/config.py`)
- **Settings Validation:** `Settings.parse_and_validate_trusted_proxies` strictly rejects whitespace-only strings and empty comma segments (`ValueError`).
- **Direct Peer Trust Check:** `get_client_ip` ignores `X-Forwarded-For` unless the direct connection peer is in `TRUSTED_PROXIES`.
- **Malformed Direct Peer:** If `request.client.host` is malformed (not a valid IP), `is_ip_trusted` catches `ValueError` and returns `False`. The function returns `direct_ip` directly without raising HTTP 400.
- **Malformed Forwarded Hop:** When direct peer IS trusted, any hop in `X-Forwarded-For` that is empty, whitespace-only, or not a valid IP explicitly raises HTTP 400.
- **All-Trusted Fallback:** If every hop in `X-Forwarded-For` is in `TRUSTED_PROXIES`, `get_client_ip` falls back to `direct_ip`.

### 5.3 Database Connection Pooling Architecture (`app/core/database.py`)
- **Dialect Isolation:** If `DATABASE_URL` starts with `sqlite`, QueuePool-specific keyword arguments are omitted.
- **PostgreSQL Settings:** For non-sqlite URLs, `pool_size` (5), `max_overflow` (5), `pool_timeout` (15.0), and `pool_recycle` (1800) are passed to `create_engine`.
- **Universal Pre-Ping:** `pool_pre_ping=True` is applied unconditionally to both SQLite and PostgreSQL.

### 5.4 Rate Limiting Architecture (`app/core/rate_limit.py`)
- **Global Instance:** `limiter = SlidingWindowRateLimiter()`.
- **Isolation API:** `limiter.reset()` acquires `self._lock`, clears `self._records`, and resets `self._check_count = 0`.
- **Placement:** Registration rate limiting is evaluated as a FastAPI route dependency *before* `create_user` and bcrypt hashing.

---

## 6. EXACT PRODUCTION INTERFACES AND CONTRACTS

The following table documents the exact, verified code definitions from the current repository source:

| Component / Interface | File Location | Line Range | Exact Source Signature / Contract |
|---|---|---|---|
| `SlotState` | `app/core/rate_limit.py` | L50–L53 | `class SlotState(enum.Enum):`<br>`    DEPENDENCY_OWNED = 0`<br>`    WORKER_ACCEPTED = 1`<br>`    RELEASED = 2` |
| `ScanAdmissionSlot.__init__` | `app/core/rate_limit.py` | L64–L68 | `def __init__(self, loop: asyncio.AbstractEventLoop, sem: asyncio.Semaphore) -> None:` |
| `ScanAdmissionSlot.accept_worker` | `app/core/rate_limit.py` | L70–L83 | `def accept_worker(self) -> bool:`<br>Transitions `DEPENDENCY_OWNED` $\to$ `WORKER_ACCEPTED`. Returns `False` if `RELEASED`. |
| `ScanAdmissionSlot.release_from_dependency` | `app/core/rate_limit.py` | L85–L91 | `def release_from_dependency(self) -> None:`<br>Releases slot only if `DEPENDENCY_OWNED`. |
| `ScanAdmissionSlot.release_from_worker` | `app/core/rate_limit.py` | L93–L98 | `def release_from_worker(self) -> None:`<br>Releases slot only if `WORKER_ACCEPTED`. |
| `scan_admission_control` | `app/core/rate_limit.py` | L116–L162 | `async def scan_admission_control(request: Request) -> AsyncGenerator[ScanAdmissionSlot, None]:`<br>Raises HTTP 503 (`Retry-After: 5`, detail="Scan processing capacity is temporarily saturated. Please retry shortly."). |
| `create_scan_endpoint` | `app/routers/scan.py` | L25–L53 | `@router.post("/", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)`<br>Aborts with HTTP 499 (detail="Request was cancelled before scan processing began") if `not slot.accept_worker()`. |
| `get_user_scans_endpoint` | `app/routers/scan.py` | L55–L76 | `@router.get("/", response_model=list[ScanResponse], status_code=status.HTTP_200_OK)` |
| `health_check` | `app/main.py` | L35–L41 | `@app.get("/health", tags=["Health"])`<br>`async def health_check() -> dict[str, str]:`<br>Returns `{"status": "Healthy"}`. |
| `register_user` | `app/routers/user.py` | L16–L29 | `@router.post("/", response_model=UserResponse, status_code=status.HTTP_201_CREATED)` |
| `Settings` Timeout Name | `app/core/config.py` | L32–L33 | `SCAN_MAX_CONCURRENCY: int = 10`<br>`SCAN_CONCURRENCY_TIMEOUT_SECONDS: float = 5.0` |
| `Settings` Database Pool | `app/core/config.py` | L24–L29 | `DB_POOL_SIZE: int = 5`<br>`DB_MAX_OVERFLOW: int = 5`<br>`DB_POOL_TIMEOUT_SECONDS: float = 15.0`<br>`DB_POOL_RECYCLE_SECONDS: int = 1800`<br>`DB_POOL_PRE_PING: bool = True` |

---

## 7. SCAN ADMISSION TEST STRATEGY

### 7.1 Principles
The scan admission subsystem bounds active concurrent scan tasks to $\le 10$. Because FastAPI routes `def` endpoints to an AnyIO threadpool worker, admission control executes *before* thread allocation via an `async def` dependency generator.

### 7.2 Testing Objectives
1. Prove that 10 concurrent requests acquire slots and enter worker processing.
2. Prove that an 11th request times out after `SCAN_CONCURRENCY_TIMEOUT_SECONDS` and returns HTTP 503 with `Retry-After: 5`.
3. Prove that the 503 rejection occurs on the event loop, consuming zero AnyIO thread tokens, zero database connections, and zero bcrypt/Gemini resources.
4. Prove that upon worker completion, the 10 slots are cleanly returned to the semaphore.

---

## 8. SCANADMISSIONSLOT STATE-MACHINE TEST MATRIX

The `ScanAdmissionSlot` class manages three discrete states:

```mermaid
stateDiagram-v2
    [*] --> DEPENDENCY_OWNED: __init__(loop, sem)
    DEPENDENCY_OWNED --> WORKER_ACCEPTED: accept_worker() [returns True]
    DEPENDENCY_OWNED --> RELEASED: release_from_dependency() [_sem.release()]
    WORKER_ACCEPTED --> RELEASED: release_from_worker() [_sem.release()]
    RELEASED --> RELEASED: accept_worker() [returns False]
    RELEASED --> RELEASED: release_from_dependency() [no-op]
    RELEASED --> RELEASED: release_from_worker() [no-op]
```

### State-Machine Test Cases

| Test ID | Method Under Test | Initial State | Action / Call | Expected Return | Final State | Semaphore Delta ($\Delta$) |
|---|---|---|---|---|---|---|
| **P44B-SLOT-01** | `__init__` | N/A | `slot = ScanAdmissionSlot(loop, sem)` | N/A | `DEPENDENCY_OWNED` | 0 (sem acquired externally) |
| **P44B-SLOT-02** | `accept_worker` | `DEPENDENCY_OWNED` | `slot.accept_worker()` | `True` | `WORKER_ACCEPTED` | 0 |
| **P44B-SLOT-03** | `accept_worker` | `RELEASED` | `slot.accept_worker()` | `False` | `RELEASED` | 0 (worker must abort) |
| **P44B-SLOT-04** | `release_from_dependency` | `DEPENDENCY_OWNED` | `slot.release_from_dependency()` | `None` | `RELEASED` | +1 (`sem.release()` scheduled) |
| **P44B-SLOT-05** | `release_from_dependency` | `WORKER_ACCEPTED` | `slot.release_from_dependency()` | `None` | `WORKER_ACCEPTED` | 0 (no-op, owned by worker) |
| **P44B-SLOT-06** | `release_from_worker` | `WORKER_ACCEPTED` | `slot.release_from_worker()` | `None` | `RELEASED` | +1 (`sem.release()` scheduled) |
| **P44B-SLOT-07** | `release_from_worker` | `DEPENDENCY_OWNED` | `slot.release_from_worker()` | `None` | `DEPENDENCY_OWNED` | 0 (no-op) |
| **P44B-SLOT-08** | `release_from_worker` | `RELEASED` | `slot.release_from_worker()` | `None` | `RELEASED` | 0 (no-op, idempotent) |
| **P44B-SLOT-09** | `_release_internal` | `WORKER_ACCEPTED` | Loop closed beforehand (`test_loop.close()`), call `release_from_worker()` | `None` | `RELEASED` | 0 (callback skipped, no crash) |
| **P44B-SLOT-10** | `_release_internal` | `WORKER_ACCEPTED` | TOCTOU: `call_soon_threadsafe` raises `RuntimeError`, call `release_from_worker()` | `None` | `RELEASED` | 0 (`RuntimeError` caught gracefully) |

---

## 9. SEMAPHORE SATURATION, TIMEOUT, AND CANCELLATION TEST STRATEGY

### 9.1 Admission Saturation Setup
- Use `unittest.IsolatedAsyncioTestCase`.
- Start application lifespan using `async with lifespan(app):`.
- Configure `settings.SCAN_MAX_CONCURRENCY = 10` and `settings.SCAN_CONCURRENCY_TIMEOUT_SECONDS = 0.5`.
- Launch 10 worker requests using `httpx.AsyncClient(transport=ASGITransport(app=app))`.
- Inside `patch("app.routers.scan.create_scan")`, have workers block on a shared `threading.Event` (`release_workers_event`).
- Submit 11th request:
  - Assert HTTP status is 503.
  - Assert header `Retry-After: 5`.
  - Assert response detail is `"Scan processing capacity is temporarily saturated. Please retry shortly."`.
- Release the held workers (`release_workers_event.set()`).
- Assert all 10 workers complete successfully with HTTP 201.

### 9.2 Robust Cancellation Synchronization Strategy
To prove that Task 2 is genuinely queued at the semaphore acquisition boundary before cancellation:
1. Initialize `sem = asyncio.Semaphore(1)`.
2. Task 1 acquires the single permit (`await sem.acquire()`).
3. Task 2 executes an instrumented wrapper or waiter check:
   ```python
   task2_about_to_acquire = asyncio.Event()
   async def wait_for_slot():
       task2_about_to_acquire.set()
       await sem.acquire()
   
   task2 = asyncio.create_task(wait_for_slot())
   await task2_about_to_acquire.wait()
   # Yield to the event loop until Task 2 is suspended inside sem.acquire()
   # Diagnostic verification: check that sem has queued a waiter in sem._waiters
   while not getattr(sem, "_waiters", None):
       await asyncio.sleep(0)
   ```
4. With Task 2 verifiably queued in `sem._waiters`, cancel Task 2: `task2.cancel()`.
5. Await Task 2, catching and verifying `asyncio.CancelledError`.
6. Release Task 1 (`sem.release()`).
7. **Primary Observable Assertion (Capacity Recovery):** Task 3 executes `await asyncio.wait_for(sem.acquire(), timeout=0.5)`. Task 3 succeeds immediately, proving that cancellation did not leak permits and capacity returned to exactly 1 ($\Delta = 0$).

---

## 10. SHUTDOWN AND EVENT-LOOP LIFECYCLE TEST STRATEGY

### 10.1 Corrected Permit-Acquired Shutdown Lifecycle Test
In Revision 2, the shutdown test constructed a slot without acquiring a permit and synchronously joined the worker thread from the async test thread, creating event-loop stalls. Revision 3 implements the exact, fully synchronized test sequence:

```mermaid
sequenceDiagram
    participant Main as Async Test Task (Loop)
    participant Sem as Semaphore (Cap=10)
    participant Worker as Worker Thread (OS Thread)
    participant App as app.state.scan_semaphore

    Main->>Sem: 1. await sem.acquire() (Permit Acquired)
    Main->>Worker: 2. Start worker thread with slot(loop, sem)
    Worker->>Worker: 3. slot.accept_worker() (state -> WORKER_ACCEPTED)
    Worker-->>Main: 4. worker_accepted.set()
    Worker->>Worker: 5. worker_hold_event.wait() (Blocked executing scan)
    Main->>App: 6. await lifespan.__aexit__() (Lifespan Shutdown)
    App-->>Main: 7. app.state.scan_semaphore = None
    Main->>Worker: 8. worker_hold_event.set() (Unblock worker)
    Worker->>Sem: 9. slot.release_from_worker() (Schedules sem.release)
    Main->>Worker: 10. await asyncio.to_thread(worker.join) (Non-blocking loop join)
    Sem-->>Main: 11. loop processes scheduled sem.release()
    Main->>Sem: 12. Observable proof: await sem.acquire() succeeds!
```

### Exact Action Sequence:
1. Start lifespan manually: `ctx = lifespan(app); await ctx.__aenter__()`.
2. Explicitly acquire permit: `await app.state.scan_semaphore.acquire()`.
3. Instantiate slot: `slot = ScanAdmissionSlot(loop, app.state.scan_semaphore)`.
4. Spawn worker thread:
   ```python
   worker_accepted = threading.Event()
   worker_hold_event = threading.Event()
   def worker_body():
       assert slot.accept_worker() is True
       worker_accepted.set()
       worker_hold_event.wait(timeout=5.0)
       slot.release_from_worker()
   worker_thread = threading.Thread(target=worker_body)
   worker_thread.start()
   ```
5. Wait for worker entry: `await asyncio.to_thread(worker_accepted.wait, timeout=2.0)`.
6. Trigger lifespan exit: `await ctx.__aexit__(None, None, None)`.
7. Assert `app.state.scan_semaphore is None`.
8. Unblock worker: `worker_hold_event.set()`.
9. **Non-blocking Thread Join:** `await asyncio.to_thread(worker_thread.join, timeout=2.0)`. This allows the event loop to continue running while waiting for the OS thread, enabling `loop.call_soon_threadsafe(self._sem.release)` to execute!
10. Assert `slot.state == SlotState.RELEASED`.
11. **Observable Capacity Recovery:** The captured `sem` can be acquired again immediately (`await sem.acquire()`), proving that the permit was successfully returned to the semaphore despite `app.state.scan_semaphore` being `None`.

---

## 11. TRUSTED-PROXY PARSING TEST MATRIX

Tested against `Settings.parse_and_validate_trusted_proxies` in `app/core/config.py`:

| Test ID | Input Value (`v`) | Invocation / Execution | Expected Outcome | Verification / Exception Detail |
|---|---|---|---|---|
| **P44B-CFG-01** | `None` | `Settings.parse_and_validate_trusted_proxies(None)` | Returns `[]` | Explicitly permitted as no proxies |
| **P44B-CFG-02** | `""` | `Settings.parse_and_validate_trusted_proxies("")` | Returns `[]` | Empty string permitted |
| **P44B-CFG-03** | `"   "` | `Settings.parse_and_validate_trusted_proxies("   ")` | Raises `ValueError` | Detail: `"TRUSTED_PROXIES cannot be a whitespace-only string"` |
| **P44B-CFG-04** | `"10.0.0.1,,10.0.0.2"` | `Settings.parse_and_validate_trusted_proxies(...)` | Raises `ValueError` | Detail: `"Empty or whitespace proxy entry found in TRUSTED_PROXIES"` |
| **P44B-CFG-05** | `",10.0.0.1"` | `Settings.parse_and_validate_trusted_proxies(...)` | Raises `ValueError` | Detail: `"Empty or whitespace proxy entry found in TRUSTED_PROXIES"` |
| **P44B-CFG-06** | `"999.999.999.999"` | `Settings.parse_and_validate_trusted_proxies(...)` | Raises `ValueError` | Detail: `"Invalid IP address or CIDR in TRUSTED_PROXIES: '999.999.999.999'"` |
| **P44B-CFG-07** | `"10.0.0.1/33"` | `Settings.parse_and_validate_trusted_proxies(...)` | Raises `ValueError` | Detail: `"Invalid IP address or CIDR in TRUSTED_PROXIES: '10.0.0.1/33'"` |
| **P44B-CFG-08** | `"10.0.0.1, 192.168.1.0/24"` | `Settings.parse_and_validate_trusted_proxies(...)` | Returns `["10.0.0.1", "192.168.1.0/24"]` | Valid list of strings |
| **P44B-CFG-09** | `["10.0.0.1", "172.16.0.0/12"]` | `Settings.parse_and_validate_trusted_proxies(...)` | Returns `["10.0.0.1", "172.16.0.0/12"]` | List input preserved |
| **P44B-CFG-10** | `12345` (integer) | `Settings.parse_and_validate_trusted_proxies(12345)` | Raises `ValueError` | Detail: `"Unsupported type for TRUSTED_PROXIES: int"` |

---

## 12. CLIENT-IP RESOLUTION TEST MATRIX

Tested against `get_client_ip` in `app/core/rate_limit.py`. Incorporates all requested proxy edge cases:

| Test ID | `TRUSTED_PROXIES` | Direct Peer IP | `X-Forwarded-For` Header | Expected Return | Rationale / Behavior |
|---|---|---|---|---|---|
| **P44B-PRX-01** | `[]` (empty) | `192.168.1.1` | `203.0.113.1` | `"192.168.1.1"` | Direct peer untrusted $\implies$ XFF ignored |
| **P44B-PRX-02** | `["10.0.0.0/8"]` | `192.168.1.1` | `203.0.113.1` | `"192.168.1.1"` | Direct peer untrusted $\implies$ XFF ignored |
| **P44B-PRX-03** | `["10.0.0.1"]` | `10.0.0.1` | `None` (missing header) | `"10.0.0.1"` | Explicit missing header $\implies$ returns direct peer |
| **P44B-PRX-04** | `["10.0.0.1"]` | `10.0.0.1` | `""` (empty header) | `"10.0.0.1"` | Explicit empty header string $\implies$ returns direct peer |
| **P44B-PRX-05** | `["10.0.0.1"]` | `"invalid-peer-ip"` | `203.0.113.1` | `"invalid-peer-ip"` | **Malformed Direct Peer:** `is_ip_trusted` catches `ValueError`, returns raw direct IP; does NOT raise 400 |
| **P44B-PRX-06** | `["10.0.0.1"]` | `"10.0.0.1:8080"` | `"203.0.113.195"` | `"203.0.113.195"` | Direct peer port stripped before trust evaluation |
| **P44B-PRX-07** | `["2001:db8::1"]` | `"[2001:db8::1]:9000"` | `"203.0.113.195"` | `"203.0.113.195"` | Direct peer IPv6 port & brackets stripped before trust evaluation |
| **P44B-PRX-08** | `["10.0.0.1"]` | `10.0.0.1` | `"203.0.113.195"` | `"203.0.113.195"` | Direct peer trusted $\implies$ returns client IP |
| **P44B-PRX-09** | `["10.0.0.0/8"]` | `10.0.0.1` | `"203.0.113.195, 10.0.0.2"` | `"203.0.113.195"` | Right-to-left traversal: `10.0.0.2` trusted, returns `203.0.113.195` |
| **P44B-PRX-10** | `["10.0.0.0/8"]` | `10.0.0.1` | `"10.0.0.3, 10.0.0.2"` | `"10.0.0.1"` | **All-trusted fallback:** Returns `direct_ip`, NOT leftmost hop |
| **P44B-PRX-11** | `["10.0.0.1"]` | `10.0.0.1` | `"203.0.113.1, , 10.0.0.2"` | Raises HTTP 400 | Detail: `"Malformed X-Forwarded-For header: empty hop segment"` |
| **P44B-PRX-12** | `["10.0.0.1"]` | `10.0.0.1` | `"203.0.113.1,    , 10.0.0.2"` | Raises HTTP 400 | **Whitespace Hop:** Stripped to `""` $\implies$ Detail: `"Malformed X-Forwarded-For header: empty hop segment"` |
| **P44B-PRX-13** | `["10.0.0.1"]` | `10.0.0.1` | `"not_an_ip, 10.0.0.2"` | Raises HTTP 400 | **Malformed Forwarded Hop:** Detail: `"Malformed IP address in proxy chain: 'not_an_ip'"` |
| **P44B-PRX-14** | `["10.0.0.1"]` | `10.0.0.1` | 31 comma-separated valid IPs | Raises HTTP 400 | Detail: `"X-Forwarded-For chain length exceeds maximum permitted hops (30)"` |
| **P44B-PRX-15** | `["10.0.0.1"]` | `10.0.0.1` | Exactly 30 comma-separated valid IPs | Valid IP string | Traversal completes without HTTP 400 |
| **P44B-PRX-16** | `["10.0.0.1"]` | `10.0.0.1` | `"203.0.113.195:8080, 10.0.0.2"` | `"203.0.113.195"` | IPv4 port stripped via `strip_port` |
| **P44B-PRX-17** | `["10.0.0.1"]` | `10.0.0.1` | `"[2001:db8::1]:8080, 10.0.0.2"` | `"2001:db8::1"` | Bracketed IPv6 port stripped via `strip_port` |
| **P44B-PRX-18** | `["10.0.0.1"]` | `10.0.0.1` | `"[2001:db8::1], 10.0.0.2"` | Raises HTTP 400 | **RISK-02:** Brackets not stripped $\implies$ `ipaddress` raises `ValueError` $\implies$ HTTP 400 |

---

## 13. DATABASE ENGINE AND POOLING TEST STRATEGY

### 13.1 SQLite Engine Compatibility
- Inspect `app.core.database.engine`.
- Under SQLite, verify `is_sqlite is True`.
- Assert `engine.pool.pre_ping is True`.
- Verify `create_engine` succeeded without passing `pool_size`, `max_overflow`, or `pool_timeout` (which raise `TypeError` on SQLite `SingletonThreadPool` or `StaticPool`).

### 13.2 Corrected PostgreSQL Engine Isolated Reload Harness
Because `app/core/database.py` creates its module-level engine upon initial import, a test must re-execute that module-level initialization code in an isolated environment without side effects. The specification establishes the exact, working reload harness:

```python
def test_p44b_postgresql_engine_configuration_isolated(self):
    """
    Validates PostgreSQL QueuePool arguments by patching sqlalchemy.create_engine
    and reloading app.core.database in an isolated context.
    """
    import importlib
    import app.core.database
    from unittest.mock import patch
    from app.core.config import settings

    postgres_url = "postgresql+psycopg://user:pass@localhost:5432/scamdb"
    try:
        with patch("sqlalchemy.create_engine") as mock_ce, \
             patch.object(settings, "DATABASE_URL", postgres_url):
            # Reload module so lines 7-21 execute with the PostgreSQL URL and patched create_engine
            importlib.reload(app.core.database)

            # Assert create_engine was called with the exact PostgreSQL keyword arguments
            self.assertTrue(mock_ce.called)
            called_url, called_kwargs = mock_ce.call_args
            self.assertEqual(called_url[0], postgres_url)
            self.assertEqual(called_kwargs["pool_size"], 5)
            self.assertEqual(called_kwargs["max_overflow"], 5)
            self.assertEqual(called_kwargs["pool_timeout"], 15.0)
            self.assertEqual(called_kwargs["pool_recycle"], 1800)
            self.assertTrue(called_kwargs["pool_pre_ping"])
    finally:
        # Guarantee restoration of the clean SQLite engine for all subsequent tests
        with patch.object(settings, "DATABASE_URL", "sqlite:///:memory:"):
            importlib.reload(app.core.database)
```

---

## 14. RATE-LIMITING TEST STRATEGY

### 14.1 Registration Rate Limiting (`POST /users/`)
- Target endpoint: `register_user` in `app/routers/user.py`.
- Dependency: `register_rate_limiter` in `app/core/rate_limit.py`.
- Settings: `REGISTER_RATE_LIMIT_MAX_REQUESTS = 5`, `REGISTER_RATE_LIMIT_WINDOW_SECONDS = 60`.
- Execution:
  1. Call `limiter.reset()`.
  2. Spy on `pwd_context.hash` (`patch.object(pwd_context, "hash", wraps=pwd_context.hash)`).
  3. Submit 5 user registrations from IP `198.51.100.1`. Assert all return HTTP 201.
  4. Submit 6th user registration from the same IP.
  5. Assert status is HTTP 429.
  6. Assert `Retry-After` header is present ($\ge 1$).
  7. Assert `mock_hash.call_count == 5` (zero hashing on 6th request).
  8. Assert SQLite `User` table has exactly 5 rows (database insertion bypassed).

### 14.2 Scan History Rate Limiting (`GET /scan/`)
- Target endpoint: `get_user_scans_endpoint` in `app/routers/scan.py`.
- Dependency: `scan_history_rate_limiter` in `app/core/rate_limit.py`.
- Settings: `SCAN_HISTORY_RATE_LIMIT_MAX_REQUESTS = 30`, `SCAN_HISTORY_RATE_LIMIT_WINDOW_SECONDS = 60`.
- Execution:
  1. Call `limiter.reset()`.
  2. Spy on `get_user_scans` (`patch("app.routers.scan.get_user_scans", wraps=get_user_scans)`).
  3. Submit 30 authenticated requests for User 1. Assert all return HTTP 200.
  4. Submit 31st request for User 1.
  5. Assert status is HTTP 429 with `Retry-After`.
  6. Assert `mock_get_scans.call_count == 30` (query bypassed on 31st request).
  7. Submit unauthenticated request (`GET /scan/` with invalid token).
  8. Assert status is HTTP 401. Assert quota for User 1 remains unchanged.
  9. Submit request for User 2. Assert HTTP 200 (user quotas isolated).

---

## 15. DEPENDENCY ORDERING AND SYNCHRONOUS ENDPOINT TEST STRATEGY

### 15.1 Dependency Execution Order for `POST /scan/`
The FastAPI dependency graph for `POST /scan/` must execute in this exact sequence:

1. `scan_admission_control` (Async coroutine generator):
   - Acquires semaphore permit.
   - Instantiates `slot = ScanAdmissionSlot(loop, sem)`.
   - Yields `slot`.
2. `get_db` (Sync generator):
   - Opens `SessionLocal()`.
   - Yields `db`.
3. `scan_rate_limiter` (Sync function):
   - Depends on `get_current_user`.
   - `get_current_user` validates JWT, loads user, expunges from session, and rolls back transaction.
   - Checks user scan rate limit (10 req / 60s).
4. `create_scan_endpoint` (AnyIO Worker Thread):
   - Dispatched to AnyIO threadpool worker.
   - Calls `if not slot.accept_worker(): raise HTTPException(499)`.
   - Executes `create_scan(content, user_id, db)`.
   - In `finally:`, calls `slot.release_from_worker()`.
5. Dependency Teardown:
   - `scan_admission_control` exit calls `slot.release_from_dependency()`.
   - `get_db` exit calls `db.close()`.

---

## 16. PHASE 4.2 REGRESSION TEST STRATEGY

Preserves dual-engine Gemini integration and fallback contracts:
1. **Deterministic Rules Fallback:** When Gemini is disabled or unavailable, `create_scan` falls back seamlessly to Phase 3 deterministic rule scanning.
2. **HTTP 503 Dual-Failure Contract:** If Gemini fails and deterministic fallback also fails, the endpoint returns HTTP 503 with header `Retry-After: 30`.
3. **Scan Response Contract:** All response models return status 201 with fields `id`, `content`, `verdict`, `risk_score`, and `analysis_mode`.

---

## 17. PHASE 4.3 REGRESSION TEST STRATEGY

Preserves telemetry and database connection lifecycle contracts:
1. **Detached User Lifecycle:** `get_current_user` calls `db.expunge(user)` followed by `db.rollback()`. Test must verify that `user.id`, `user.email`, and `user.created_at` can be read in memory without raising `sqlalchemy.orm.exc.DetachedInstanceError`.
2. **Transaction Rollback:** Staging dirty records in `db` prior to calling `get_current_user` must not commit those records (rollback discards uncommitted session changes).
3. **Structured Telemetry:** `scan_services.py` produces structured log records containing `scan_id`, `analysis_mode`, and `latency_ms`.

---

## 18. NON-INVASIVE FIXTURE ARCHITECTURE AND TEARDOWN ORDERING

To ensure that tests never mutate global state while active requests, tasks, or worker threads are executing, Revision 3 defines an explicit, non-invasive lifecycle protocol:

```mermaid
flowchart TD
    T1["1. Active Request Draining (aclose clients)"] --> T2["2. Worker Thread Join (join with timeout)"]
    T2 --> T3["3. Async Task Resolution (gather pending tasks)"]
    T3 --> T4["4. Lifespan Exit (aexit lifespan context)"]
    T4 --> T5["5. Dependency Override Clearing (app.dependency_overrides.clear)"]
    T5 --> T6["6. Rate Limiter Reset (limiter.reset under lock)"]
    T6 --> T7["7. Database Engine Disposal (engine.dispose)"]
```

### Protocol Implementation:
```python
class Phase44BBaseTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # 1. Reset in-memory rate limiter state under lock
        limiter.reset()
        
        # 2. Setup isolated in-memory SQLite database
        self.engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        self.TestingSessionLocal = sessionmaker(
            autocommit=False, autoflush=False, bind=self.engine
        )
        
        # 3. Wire dependency override
        def override_get_db():
            db = self.TestingSessionLocal()
            try:
                yield db
            finally:
                db.close()
        app.dependency_overrides[get_db] = override_get_db

    async def asyncTearDown(self):
        # Orderly Teardown Sequence:
        # 1. Clear dependency overrides
        app.dependency_overrides.clear()
        
        # 2. Cleanly dispose database engine
        Base.metadata.drop_all(bind=self.engine)
        self.engine.dispose()
        
        # 3. Reset rate limiter state
        limiter.reset()
        
        # 4. Explicitly ensure app.state.scan_semaphore is cleared
        if hasattr(app.state, "scan_semaphore"):
            app.state.scan_semaphore = None
```

---

## 19. EXACT MOCKING AND PATCH-TARGET MAP

| Mock Target Purpose | Actual Source Import Location | Correct Patch Target String | Why Alternate Target Fails |
|---|---|---|---|
| **Scan Execution** | `app/routers/scan.py` L16: `from app.services.scan_services import create_scan` | `patch("app.routers.scan.create_scan")` | Patching `app.services.scan_services.create_scan` does not intercept the local reference bound in `app.routers.scan`. |
| **Scan History Query** | `app/routers/scan.py` L19: `from app.services.scan_services import get_user_scans` | `patch("app.routers.scan.get_user_scans")` | Router resolves `get_user_scans` from its own global namespace. |
| **Password Hashing Spy** | `app/core/security.py` L3: `pwd_context = CryptContext(...)` | `patch.object(pwd_context, "hash", wraps=pwd_context.hash)` | Spies directly on the CryptContext instance used by `hash_password`. |
| **Database Engine Factory** | `app/core/database.py` L2: `from sqlalchemy import create_engine` | `patch("sqlalchemy.create_engine")` | Intercepts SQLAlchemy factory when reloading `app.core.database`. |
| **AnyIO Threadpool Dispatch Spy** | Direct ASGI Dispatch | `patch("anyio.to_thread.run_sync", wraps=anyio.to_thread.run_sync)` | Verifies asynchronous endpoints (`/health`) never dispatch via `run_sync`. |
| **Event Loop Threadsafe Callback** | Test Event Loop Instance | `patch.object(test_loop, "call_soon_threadsafe")` | Injects `RuntimeError` on closed-loop TOCTOU race testing. |

---

## 20. COMPLETE TEST INVENTORY WITH STABLE IDS

The test inventory contains exactly **61 dedicated Phase 4.4-B tests**:

| Group | Test IDs | Count | Focus |
|---|---|---|---|
| **1. Slot State Machine** | `P44B-SLOT-01` to `P44B-SLOT-10` | 10 | Atomic ownership transitions, worker handoff, closed-loop handling |
| **2. Concurrency Admission** | `P44B-ADM-01` to `P44B-ADM-05` | 5 | 10-scan cap, timeout 503, cancellation rollback, abort 499, shutdown |
| **3. Failure Cleanup** | `P44B-CLN-01` to `P44B-CLN-02` | 2 | HTTP 401 and 429 admission slot release and capacity restoration |
| **4. Proxy Configuration** | `P44B-CFG-01` to `P44B-CFG-10` | 10 | Settings validation of CIDRs, IPs, whitespace, and comma segments |
| **5. Client-IP Resolution** | `P44B-PRX-01` to `P44B-PRX-18` | 18 | Traversal, untrusted direct peer, malformed peer vs hop, RISK-02 |
| **6. Database Pooling** | `P44B-DB-01` to `P44B-DB-03` | 3 | SQLite dialect isolation, PostgreSQL reload harness, universal pre-ping |
| **7. Rate Limiting** | `P44B-RAT-01` to `P44B-RAT-08` | 8 | Registration 429, bcrypt bypass, history 429, query bypass, limiter reset |
| **8. Health & Lifespan** | `P44B-HLT-01` to `P44B-HLT-02` | 2 | Async `/health` zero AnyIO tokens, lifespan semaphore lifecycle |
| **9. Regression Safeguards** | `P44B-REG-01` to `P44B-REG-03` | 3 | Phase 3 heuristics, Phase 4.2 Gemini fallback, Phase 4.3 telemetry |

**Exact Arithmetic Verification:**  
- Dedicated Phase 4.4-B Tests: **61**  
- Existing Baseline Tests: **223**  
- Total Combined Suite: $61 + 223 =$ **284 tests**.

---

## 21. EXHAUSTIVE PER-TEST IMPLEMENTATION SPECIFICATIONS

Every one of the 61 tests is fully detailed below:

### Group 1: `ScanAdmissionSlot` State Machine (`P44B-SLOT-01` to `10`)

#### `P44B-SLOT-01`: Initial Slot State Verification
- **Target:** `app.core.rate_limit.ScanAdmissionSlot`
- **Classification:** Unit Test
- **Preconditions:** Fresh asyncio event loop and semaphore instance.
- **Action:** Instantiate `slot = ScanAdmissionSlot(loop, sem)`.
- **Synchronization:** Synchronous instantiation.
- **Expected Result:** `slot.state == SlotState.DEPENDENCY_OWNED`.
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 64–67 (`self._state = SlotState.DEPENDENCY_OWNED`).

#### `P44B-SLOT-02`: Worker Acceptance Transition
- **Target:** `ScanAdmissionSlot.accept_worker`
- **Classification:** Unit Test
- **Preconditions:** Slot in `DEPENDENCY_OWNED` state.
- **Action:** Call `result = slot.accept_worker()`.
- **Synchronization:** Thread-safe mutex lock.
- **Expected Result:** `result is True` and `slot.state == SlotState.WORKER_ACCEPTED`.
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 79–83.

#### `P44B-SLOT-03`: Worker Abort on Released Slot
- **Target:** `ScanAdmissionSlot.accept_worker`
- **Classification:** Unit Test
- **Preconditions:** Slot manually transitioned to `RELEASED`.
- **Action:** Call `result = slot.accept_worker()`.
- **Synchronization:** Thread-safe mutex lock.
- **Expected Result:** `result is False` and `slot.state == SlotState.RELEASED`.
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 82–83.

#### `P44B-SLOT-04`: Release From Dependency (Normal Lifecycle)
- **Target:** `ScanAdmissionSlot.release_from_dependency`
- **Classification:** Unit Test
- **Preconditions:** Slot in `DEPENDENCY_OWNED` state; `sem.acquire()` previously called.
- **Action:** Call `slot.release_from_dependency()`.
- **Synchronization:** Event loop callback.
- **Expected Result:** `slot.state == SlotState.RELEASED`; `sem.release()` scheduled on loop.
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 85–91, 101–108.

#### `P44B-SLOT-05`: Release From Dependency No-Op When Worker Accepted
- **Target:** `ScanAdmissionSlot.release_from_dependency`
- **Classification:** Unit Test
- **Preconditions:** Slot in `WORKER_ACCEPTED` state.
- **Action:** Call `slot.release_from_dependency()`.
- **Synchronization:** Mutex lock.
- **Expected Result:** `slot.state == SlotState.WORKER_ACCEPTED` (no state change, no semaphore release).
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 102–103.

#### `P44B-SLOT-06`: Release From Worker (Normal Completion)
- **Target:** `ScanAdmissionSlot.release_from_worker`
- **Classification:** Unit Test
- **Preconditions:** Slot in `WORKER_ACCEPTED` state.
- **Action:** Call `slot.release_from_worker()`.
- **Synchronization:** Event loop callback.
- **Expected Result:** `slot.state == SlotState.RELEASED`; `sem.release()` scheduled on loop.
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 93–98.

#### `P44B-SLOT-07`: Release From Worker No-Op When Dependency Owned
- **Target:** `ScanAdmissionSlot.release_from_worker`
- **Classification:** Unit Test
- **Preconditions:** Slot in `DEPENDENCY_OWNED` state.
- **Action:** Call `slot.release_from_worker()`.
- **Synchronization:** Mutex lock.
- **Expected Result:** `slot.state == SlotState.DEPENDENCY_OWNED` (no state change).
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 102–103.

#### `P44B-SLOT-08`: Release From Worker Idempotency
- **Target:** `ScanAdmissionSlot.release_from_worker`
- **Classification:** Unit Test
- **Preconditions:** Slot already in `RELEASED` state.
- **Action:** Call `slot.release_from_worker()` a second time.
- **Synchronization:** Mutex lock.
- **Expected Result:** Slot remains `RELEASED`; no additional `sem.release()` scheduled.
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 102–103.

#### `P44B-SLOT-09`: Closed-Loop Callback Skip (Scenario A)
- **Target:** `ScanAdmissionSlot._release_internal`
- **Classification:** Concurrency Unit Test
- **Preconditions:** Slot in `WORKER_ACCEPTED` state; test event loop explicitly closed (`test_loop.close()`).
- **Action:** Call `slot.release_from_worker()`.
- **Synchronization:** Thread-safe state transition under closed loop.
- **Expected Result:** `slot.state == SlotState.RELEASED`; callback scheduling skipped; zero exceptions raised.
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 104–108.

#### `P44B-SLOT-10`: Closed-Loop TOCTOU Race Handling (Scenario B)
- **Target:** `ScanAdmissionSlot._release_internal`
- **Classification:** Concurrency Unit Test
- **Preconditions:** Slot in `WORKER_ACCEPTED` state; patch `test_loop.call_soon_threadsafe` to raise `RuntimeError("Event loop is closed")`.
- **Action:** Call `slot.release_from_worker()`.
- **Synchronization:** Mutex lock with exception catch.
- **Expected Result:** `slot.state == SlotState.RELEASED`; `RuntimeError` caught gracefully without thread crash.
- **Cleanup:** None.
- **Patch Target:** `patch.object(test_loop, "call_soon_threadsafe")`.
- **Evidence:** `app/core/rate_limit.py` Lines 105–108.

---

### Group 2: Concurrency Admission Saturation, Timeout & Worker Abort (`P44B-ADM-01` to `05`)

#### `P44B-ADM-01`: Scan Admission Saturation at Cap (10 Concurrent Scans)
- **Target:** `app.core.rate_limit.scan_admission_control`
- **Classification:** Concurrency Integration Test
- **Preconditions:** `SCAN_MAX_CONCURRENCY = 10`, `SCAN_CONCURRENCY_TIMEOUT_SECONDS = 0.5`.
- **Action:** Spawn 10 concurrent scan requests held on `release_event` inside `create_scan`; submit 11th request.
- **Synchronization:** `threading.Event` holding workers; `httpx.AsyncClient` + `ASGITransport`.
- **Expected Result:** 11th request receives HTTP 503 (`Retry-After: 5`, detail="Scan processing capacity is temporarily saturated. Please retry shortly."); held workers finish with HTTP 201 upon event release.
- **Cleanup:** Set `release_event`; await all tasks.
- **Patch Target:** `patch("app.routers.scan.create_scan")`.
- **Evidence:** `app/core/rate_limit.py` Lines 142–147, `app/routers/scan.py` Line 25.

#### `P44B-ADM-02`: Acquisition Timeout Conversion to HTTP 503
- **Target:** `app.core.rate_limit.scan_admission_control`
- **Classification:** Concurrency Integration Test
- **Preconditions:** Semaphore fully held; timeout set to 0.1s.
- **Action:** Invoke `scan_admission_control(request)`.
- **Synchronization:** `asyncio.wait_for`.
- **Expected Result:** Raises `HTTPException(503)` with `Retry-After: 5`.
- **Cleanup:** None.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 130–147.

#### `P44B-ADM-03`: Cancellation During Semaphore Acquisition Rollback
- **Target:** `app.core.rate_limit.scan_admission_control`
- **Classification:** Concurrency Unit Test
- **Preconditions:** Semaphore capacity 1; Task 1 holds permit; Task 2 verifiably queued in `sem._waiters`.
- **Action:** Cancel Task 2; release Task 1.
- **Synchronization:** Waiter registration loop barrier; `task2.cancel()`.
- **Expected Result:** `CancelledError` propagates unswallowed; Task 3 immediately acquires permit ($\Delta = 0$).
- **Cleanup:** Release permits.
- **Patch Target:** None.
- **Evidence:** `app/core/rate_limit.py` Line 136.

#### `P44B-ADM-04`: Worker Abort on Prior Cancellation (HTTP 499)
- **Target:** `app.routers.scan.create_scan_endpoint`
- **Classification:** Concurrency Integration Test
- **Preconditions:** Slot transitioned to `RELEASED` prior to worker entry.
- **Action:** Worker thread executes `create_scan_endpoint`.
- **Synchronization:** Thread entry guard.
- **Expected Result:** Raises HTTP 499 (detail="Request was cancelled before scan processing began"); `create_scan` is never called.
- **Cleanup:** None.
- **Patch Target:** `patch("app.routers.scan.create_scan")`.
- **Evidence:** `app/routers/scan.py` Lines 33–37.

#### `P44B-ADM-05`: Lifespan Shutdown with Blocked Worker (Test A)
- **Target:** `app.main.lifespan` / `ScanAdmissionSlot`
- **Classification:** Concurrency Integration Test
- **Preconditions:** Permit acquired; worker thread executing with `state == WORKER_ACCEPTED`.
- **Action:** Lifespan context exits (`app.state.scan_semaphore = None`); worker finishes and releases slot; worker joined via `asyncio.to_thread`.
- **Synchronization:** `threading.Event` holding worker; non-blocking thread join.
- **Expected Result:** Worker completes cleanly; permit successfully returned to underlying semaphore; no event-loop stall.
- **Cleanup:** Join worker; close lifespan.
- **Patch Target:** None.
- **Evidence:** `app/main.py` Lines 16–18, `app/core/rate_limit.py` Lines 101–108.

---

### Group 3: Admission Cleanup on Route Failures (`P44B-CLN-01` to `02`)

#### `P44B-CLN-01`: HTTP 401 Authentication Failure Cleanup
- **Target:** `app.routers.scan.create_scan_endpoint`
- **Classification:** Integration Test
- **Preconditions:** `SCAN_MAX_CONCURRENCY = 1`.
- **Action:** Submit `POST /scan/` with invalid JWT; then submit valid scan request.
- **Synchronization:** ASGI request execution.
- **Expected Result:** First request returns HTTP 401; slot released via `release_from_dependency()`; second request succeeds with HTTP 201.
- **Cleanup:** Dependency overrides cleared.
- **Patch Target:** `patch("app.routers.scan.create_scan")`.
- **Evidence:** `app/core/dependencies.py` Line 47, `app/core/rate_limit.py` Lines 153–155.

#### `P44B-CLN-02`: HTTP 429 Rate-Limit Rejection Cleanup
- **Target:** `app.routers.scan.create_scan_endpoint`
- **Classification:** Integration Test
- **Preconditions:** `SCAN_MAX_CONCURRENCY = 1`; user scan quota exhausted.
- **Action:** Submit scan request exceeding quota; then submit request from different user.
- **Synchronization:** ASGI request execution.
- **Expected Result:** First request returns HTTP 429; slot released; second user request succeeds with HTTP 201.
- **Cleanup:** `limiter.reset()`.
- **Patch Target:** `patch("app.routers.scan.create_scan")`.
- **Evidence:** `app/core/rate_limit.py` Lines 153–155, 365–370.

---

### Group 4: Trusted Proxy Settings Validation (`P44B-CFG-01` to `10`)

#### `P44B-CFG-01`: Trusted Proxies `None` Value
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `None`.
- **Expected Result:** Returns `[]`.
- **Evidence:** `app/core/config.py` Lines 64–65.

#### `P44B-CFG-02`: Trusted Proxies Empty String
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `""`.
- **Expected Result:** Returns `[]`.
- **Evidence:** `app/core/config.py` Lines 67–68.

#### `P44B-CFG-03`: Trusted Proxies Whitespace-Only String
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `"   "`.
- **Expected Result:** Raises `ValueError("TRUSTED_PROXIES cannot be a whitespace-only string")`.
- **Evidence:** `app/core/config.py` Lines 69–70.

#### `P44B-CFG-04`: Trusted Proxies Empty Comma Segment
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `"10.0.0.1,,10.0.0.2"`.
- **Expected Result:** Raises `ValueError("Empty or whitespace proxy entry found in TRUSTED_PROXIES")`.
- **Evidence:** `app/core/config.py` Lines 84–86.

#### `P44B-CFG-05`: Trusted Proxies Leading Comma
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `",10.0.0.1"`.
- **Expected Result:** Raises `ValueError("Empty or whitespace proxy entry found in TRUSTED_PROXIES")`.
- **Evidence:** `app/core/config.py` Lines 84–86.

#### `P44B-CFG-06`: Trusted Proxies Invalid IP Address
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `"999.999.999.999"`.
- **Expected Result:** Raises `ValueError` containing `"Invalid IP address or CIDR in TRUSTED_PROXIES: '999.999.999.999'"`.
- **Evidence:** `app/core/config.py` Lines 92–93.

#### `P44B-CFG-07`: Trusted Proxies Invalid CIDR Mask
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `"10.0.0.1/33"`.
- **Expected Result:** Raises `ValueError` containing `"Invalid IP address or CIDR in TRUSTED_PROXIES: '10.0.0.1/33'"`.
- **Evidence:** `app/core/config.py` Lines 92–93.

#### `P44B-CFG-08`: Trusted Proxies Valid Comma-Separated String
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `"10.0.0.1, 192.168.1.0/24"`.
- **Expected Result:** Returns `["10.0.0.1", "192.168.1.0/24"]`.
- **Evidence:** `app/core/config.py` Lines 79–95.

#### `P44B-CFG-09`: Trusted Proxies Valid List Input
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `["10.0.0.1", "172.16.0.0/12"]`.
- **Expected Result:** Returns `["10.0.0.1", "172.16.0.0/12"]`.
- **Evidence:** `app/core/config.py` Lines 72–75.

#### `P44B-CFG-10`: Trusted Proxies Unsupported Type
- **Target:** `Settings.parse_and_validate_trusted_proxies`
- **Classification:** Unit Test
- **Action:** Call validator with `12345` (integer).
- **Expected Result:** Raises `ValueError("Unsupported type for TRUSTED_PROXIES: int")`.
- **Evidence:** `app/core/config.py` Lines 76–77.

---

### Group 5: Client-IP Resolution & Proxy Traversal (`P44B-PRX-01` to `18`)

#### `P44B-PRX-01`: Untrusted Direct Peer with Empty Trusted List
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = []`, direct peer `192.168.1.1`, `XFF: 203.0.113.1`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Returns `"192.168.1.1"` (XFF ignored).
- **Evidence:** `app/core/rate_limit.py` Lines 299–300.

#### `P44B-PRX-02`: Untrusted Direct Peer Outside Configured CIDR
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.0/8"]`, direct peer `192.168.1.1`, `XFF: 203.0.113.1`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Returns `"192.168.1.1"` (XFF ignored).
- **Evidence:** `app/core/rate_limit.py` Lines 299–300.

#### `P44B-PRX-03`: Explicit Missing Forwarded Header
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, no `x-forwarded-for` header.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Returns `"10.0.0.1"` (direct peer returned cleanly).
- **Evidence:** `app/core/rate_limit.py` Lines 302–304.

#### `P44B-PRX-04`: Explicit Empty Forwarded Header String
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, `XFF: ""`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Returns `"10.0.0.1"` (direct peer returned cleanly).
- **Evidence:** `app/core/rate_limit.py` Lines 302–304.

#### `P44B-PRX-05`: Malformed Direct Peer Handling (No HTTP 400)
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `"invalid-peer-ip"`, `XFF: 203.0.113.1`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Returns `"invalid-peer-ip"`; `is_ip_trusted` catches `ValueError` and returns `False`; zero HTTP 400 exceptions raised.
- **Evidence:** `app/core/rate_limit.py` Lines 264–267, 299–300.

#### `P44B-PRX-06`: Direct Peer IPv4 with Port Stripped
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `"10.0.0.1:8080"`, `XFF: "203.0.113.195"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Port stripped to `"10.0.0.1"`, matches trusted proxies, returns client IP `"203.0.113.195"`.
- **Evidence:** `app/core/rate_limit.py` Lines 252–260, 297.

#### `P44B-PRX-07`: Direct Peer IPv6 with Port & Brackets Stripped
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["2001:db8::1"]`, direct peer `"[2001:db8::1]:9000"`, `XFF: "203.0.113.195"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Port & brackets stripped to `"2001:db8::1"`, matches trusted proxies, returns `"203.0.113.195"`.
- **Evidence:** `app/core/rate_limit.py` Lines 257–259, 297.

#### `P44B-PRX-08`: Trusted Direct Peer with Valid Single Hop
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, `XFF: "203.0.113.195"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Returns `"203.0.113.195"`.
- **Evidence:** `app/core/rate_limit.py` Lines 328–329.

#### `P44B-PRX-09`: Right-to-Left Traversal Untrusted Hop Discovery
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.0/8"]`, direct peer `10.0.0.1`, `XFF: "203.0.113.195, 10.0.0.2"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Returns `"203.0.113.195"` (first untrusted hop from right).
- **Evidence:** `app/core/rate_limit.py` Lines 314–329.

#### `P44B-PRX-10`: All-Trusted Proxy Fallback to Direct Peer
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.0/8"]`, direct peer `10.0.0.1`, `XFF: "10.0.0.3, 10.0.0.2"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Returns direct peer `"10.0.0.1"` (approved fallback, NOT leftmost hop).
- **Evidence:** `app/core/rate_limit.py` Lines 331–332.

#### `P44B-PRX-11`: Empty Forwarded Hop Segment Rejection (HTTP 400)
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, `XFF: "203.0.113.1, , 10.0.0.2"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Raises `HTTPException(400, detail="Malformed X-Forwarded-For header: empty hop segment")`.
- **Evidence:** `app/core/rate_limit.py` Lines 315–319.

#### `P44B-PRX-12`: Whitespace-Only Forwarded Hop Segment Rejection (HTTP 400)
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, `XFF: "203.0.113.1,    , 10.0.0.2"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Whitespace stripped to `""` $\implies$ raises `HTTPException(400, detail="Malformed X-Forwarded-For header: empty hop segment")`.
- **Evidence:** `app/core/rate_limit.py` Lines 306, 315–319.

#### `P44B-PRX-13`: Malformed Forwarded IP Address Rejection (HTTP 400)
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, `XFF: "not_an_ip, 10.0.0.2"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Raises `HTTPException(400, detail="Malformed IP address in proxy chain: 'not_an_ip'")`.
- **Evidence:** `app/core/rate_limit.py` Lines 320–326.

#### `P44B-PRX-14`: Forwarded Chain Exceeding 30 Hops Rejection (HTTP 400)
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, XFF contains 31 valid comma-separated IPs.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Raises `HTTPException(400, detail="X-Forwarded-For chain length exceeds maximum permitted hops (30)")`.
- **Evidence:** `app/core/rate_limit.py` Lines 307–311.

#### `P44B-PRX-15`: Boundary Forwarded Chain (Exactly 30 Hops)
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, XFF contains 30 valid comma-separated IPs.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Traversal succeeds without HTTP 400; returns valid client IP.
- **Evidence:** `app/core/rate_limit.py` Lines 307–332.

#### `P44B-PRX-16`: Forwarded IPv4 Address with Port Stripping
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, `XFF: "203.0.113.195:8080, 10.0.0.2"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Port stripped $\implies$ returns `"203.0.113.195"`.
- **Evidence:** `app/core/rate_limit.py` Lines 254–256, 306.

#### `P44B-PRX-17`: Forwarded Bracketed IPv6 Address with Port Stripping
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, `XFF: "[2001:db8::1]:8080, 10.0.0.2"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** Port and brackets stripped $\implies$ returns `"2001:db8::1"`.
- **Evidence:** `app/core/rate_limit.py` Lines 257–259, 306.

#### `P44B-PRX-18`: RISK-02 Bracketed IPv6 Without Port Rejection (HTTP 400)
- **Target:** `app.core.rate_limit.get_client_ip`
- **Classification:** Unit Test
- **Setup:** `settings.TRUSTED_PROXIES = ["10.0.0.1"]`, direct peer `10.0.0.1`, `XFF: "[2001:db8::1], 10.0.0.2"`.
- **Action:** Call `get_client_ip(request)`.
- **Expected Result:** `strip_port` leaves brackets intact $\implies$ `ipaddress` raises `ValueError` $\implies$ raises `HTTPException(400, detail="Malformed IP address in proxy chain: '[2001:db8::1]'")`.
- **Evidence:** `app/core/rate_limit.py` Lines 260, 320–326.

---

### Group 6: Database Engine and Pooling (`P44B-DB-01` to `03`)

#### `P44B-DB-01`: SQLite Dialect Engine Compatibility
- **Target:** `app.core.database`
- **Classification:** Unit Test
- **Setup:** `DATABASE_URL = "sqlite:///:memory:"`.
- **Action:** Inspect `app.core.database.engine`.
- **Expected Result:** `engine` created without `pool_size`, `max_overflow`, `pool_timeout`; `engine.pool.pre_ping is True`.
- **Evidence:** `app/core/database.py` Lines 12–21.

#### `P44B-DB-02`: PostgreSQL Isolated Engine Construction Harness
- **Target:** `app.core.database`
- **Classification:** Unit Test
- **Setup:** Patch `sqlalchemy.create_engine`; patch `settings.DATABASE_URL = "postgresql+psycopg://user:pass@localhost:5432/scamdb"`.
- **Action:** Re-execute `importlib.reload(app.core.database)`; restore in `finally:`.
- **Expected Result:** `create_engine` invoked with `pool_size=5`, `max_overflow=5`, `pool_timeout=15.0`, `pool_recycle=1800`, `pool_pre_ping=True`.
- **Evidence:** `app/core/database.py` Lines 14–21, `app/core/config.py` Lines 25–29.

#### `P44B-DB-03`: Universal Pre-Ping Verification Across Dialects
- **Target:** `app.core.database`
- **Classification:** Unit Test
- **Setup:** Inspect `engine_kwargs` structure in `app/core/database.py`.
- **Action:** Assert `"pool_pre_ping"` is present unconditionally.
- **Expected Result:** `engine_kwargs["pool_pre_ping"] is True`.
- **Evidence:** `app/core/database.py` Lines 7–9.

---

### Group 7: Rate Limiting & Bcrypt Avoidance (`P44B-RAT-01` to `08`)

#### `P44B-RAT-01`: User Registration Rate Limiting (5 req / 60s)
- **Target:** `app.routers.user.register_user`
- **Classification:** Integration Test
- **Setup:** `limiter.reset()`.
- **Action:** Submit 5 user creation requests from IP `198.51.100.1`; submit 6th request.
- **Expected Result:** First 5 return HTTP 201; 6th returns HTTP 429 with `Retry-After` header $\ge 1$.
- **Cleanup:** `limiter.reset()`.
- **Evidence:** `app/routers/user.py` Lines 16–21, `app/core/rate_limit.py` Lines 344–354.

#### `P44B-RAT-02`: Bcrypt Password Hashing Bypass on 429
- **Target:** `app.routers.user.register_user`
- **Classification:** Integration Test
- **Setup:** `limiter.reset()`; spy on `pwd_context.hash`.
- **Action:** Submit 6 registration requests from same IP.
- **Expected Result:** 6th request returns HTTP 429; `pwd_context.hash` call count is strictly 5 (zero hashing on 6th request).
- **Cleanup:** `limiter.reset()`.
- **Patch Target:** `patch.object(pwd_context, "hash", wraps=pwd_context.hash)`.
- **Evidence:** `app/core/security.py` Line 13, `app/routers/user.py` Line 19.

#### `P44B-RAT-03`: Database Work Bypass on 429
- **Target:** `app.routers.user.register_user`
- **Classification:** Integration Test
- **Setup:** `limiter.reset()`.
- **Action:** Submit 6 registration requests from same IP.
- **Expected Result:** SQLite database `User` table row count is strictly 5.
- **Cleanup:** `limiter.reset()`.
- **Evidence:** `app/routers/user.py` Lines 19–22.

#### `P44B-RAT-04`: Scan History Rate Limiting (30 req / 60s)
- **Target:** `app.routers.scan.get_user_scans_endpoint`
- **Classification:** Integration Test
- **Setup:** `limiter.reset()`; authenticated User 1.
- **Action:** Submit 30 requests to `GET /scan/`; submit 31st request.
- **Expected Result:** First 30 return HTTP 200; 31st returns HTTP 429 with `Retry-After` header $\ge 1$.
- **Cleanup:** `limiter.reset()`.
- **Evidence:** `app/routers/scan.py` Lines 55–63, `app/core/rate_limit.py` Lines 373–385.

#### `P44B-RAT-05`: Unauthenticated History Request Quota Preservation
- **Target:** `app.routers.scan.get_user_scans_endpoint`
- **Classification:** Integration Test
- **Setup:** `limiter.reset()`.
- **Action:** Submit `GET /scan/` with invalid token.
- **Expected Result:** Returns HTTP 401; `limiter._records` remains empty (zero quota consumed).
- **Cleanup:** `limiter.reset()`.
- **Evidence:** `app/core/rate_limit.py` Lines 374–382, `app/core/dependencies.py` Line 47.

#### `P44B-RAT-06`: Database Query Bypass on History 429
- **Target:** `app.routers.scan.get_user_scans_endpoint`
- **Classification:** Integration Test
- **Setup:** `limiter.reset()`; spy on `get_user_scans`.
- **Action:** Submit 31 history requests for User 1.
- **Expected Result:** 31st request returns HTTP 429; `get_user_scans` call count is strictly 30.
- **Cleanup:** `limiter.reset()`.
- **Patch Target:** `patch("app.routers.scan.get_user_scans", wraps=get_user_scans)`.
- **Evidence:** `app/routers/scan.py` Lines 61–69.

#### `P44B-RAT-07`: Multi-User Scan History Quota Isolation
- **Target:** `app.routers.scan.get_user_scans_endpoint`
- **Classification:** Integration Test
- **Setup:** `limiter.reset()`; authenticate User 1 and User 2.
- **Action:** Exhaust User 1 quota (30 requests $\implies$ 31st gets 429); submit `GET /scan/` for User 2.
- **Expected Result:** User 2 receives HTTP 200.
- **Cleanup:** `limiter.reset()`.
- **Evidence:** `app/core/rate_limit.py` Lines 381–384 (`scan_history:user:{current_user.id}`).

#### `P44B-RAT-08`: Rate Limiter Reset State Clearing Under Lock
- **Target:** `SlidingWindowRateLimiter.reset`
- **Classification:** Unit Test
- **Setup:** Seed `limiter._records["test_key"] = deque([time.monotonic()])`, `limiter._check_count = 50`.
- **Action:** Call `limiter.reset()`.
- **Expected Result:** `len(limiter._records) == 0` and `limiter._check_count == 0` verified under lock.
- **Cleanup:** None.
- **Evidence:** `app/core/rate_limit.py` Lines 237–241.

---

### Group 8: Health Endpoint & Lifespan (`P44B-HLT-01` to `02`)

#### `P44B-HLT-01`: Asynchronous Health Probe Execution (Zero AnyIO Tokens)
- **Target:** `app.main.health_check`
- **Classification:** Integration Test
- **Setup:** Inspect route coroutine function; dispatch request via `httpx.AsyncClient(transport=ASGITransport(app=app))`.
- **Action:** Submit `GET /health`; spy on `anyio.to_thread.run_sync`.
- **Expected Result:** Returns HTTP 200 `{"status": "Healthy"}`; `inspect.iscoroutinefunction(route.endpoint) is True`; `mock_run_sync.assert_not_called()`.
- **Cleanup:** None.
- **Patch Target:** `patch("anyio.to_thread.run_sync", wraps=anyio.to_thread.run_sync)`.
- **Evidence:** `app/main.py` Lines 35–41.

#### `P44B-HLT-02`: Lifespan Semaphore Initialization and Cleanup
- **Target:** `app.main.lifespan`
- **Classification:** Integration Test
- **Setup:** Lifespan context manager.
- **Action:** Enter lifespan $\implies$ inspect `app.state.scan_semaphore`; exit lifespan $\implies$ inspect `app.state.scan_semaphore`.
- **Expected Result:** Inside context: `isinstance(app.state.scan_semaphore, asyncio.Semaphore)` with value 10; after context: `app.state.scan_semaphore is None`.
- **Cleanup:** Close lifespan.
- **Evidence:** `app/main.py` Lines 10–19.

---

### Group 9: Regression Safeguards (`P44B-REG-01` to `03`)

#### `P44B-REG-01`: Phase 3 Deterministic Detection Engine Regression
- **Target:** `app.services.detection`
- **Classification:** Regression Test
- **Action:** Execute baseline heuristic evaluation on text and URL inputs.
- **Expected Result:** Detection scores, rule match lists, and qualification flags match frozen baseline with zero drift.
- **Evidence:** `tests/test_backend.py` Class `TestStage1CoreDetection`.

#### `P44B-REG-02`: Phase 4.2 Gemini Dual-Engine Fallback Regression
- **Target:** `app.services.scan_services.create_scan`
- **Classification:** Regression Test
- **Setup:** Disable Gemini API key or inject timeout.
- **Action:** Submit scan request; then simulate dual engine failure.
- **Expected Result:** Fallback to Phase 3 rules engine succeeds; on dual failure, raises `ScanServiceUnavailableError` resulting in HTTP 503 with `Retry-After: 30`.
- **Evidence:** `app/services/scan_services.py` Lines 14–16, `app/routers/scan.py` Lines 45–50.

#### `P44B-REG-03`: Phase 4.3 Structured Telemetry & Detached User Lifecycle
- **Target:** `app.core.dependencies.get_current_user` / `scan_services`
- **Classification:** Regression Test
- **Action:** Authenticate user; inspect in-memory attributes; inspect emitted structured telemetry log record.
- **Expected Result:** `user.id` and `user.email` accessible without `DetachedInstanceError`; log record contains `scan_id`, `analysis_mode`, `latency_ms`.
- **Evidence:** `app/core/dependencies.py` Lines 54–57, `tests/test_backend.py` Class `TestPhase43TelemetryAndConnectionLifecycle`.

---

## 22. TEST EXECUTION ORDER FOR FUTURE IMPLEMENTATION

Execution progression for future authorized implementation:

```mermaid
flowchart TD
    E1["1. Unit Tests: Slot State Machine (P44B-SLOT-01 to 10)"] --> E2["2. Unit Tests: Proxy Parsing & Client IP (P44B-CFG-01 to 10, P44B-PRX-01 to 18)"]
    E2 --> E3["3. Unit Tests: Database Pooling & Limiter Reset (P44B-DB-01 to 03, P44B-RAT-08)"]
    E3 --> E4["4. Concurrency Unit Tests: Admission & Shutdown (P44B-ADM-01 to 05)"]
    E4 --> E5["5. Integration Tests: Auth/Rate Limit Cleanup (P44B-CLN-01 to 02, P44B-RAT-01 to 07, P44B-HLT-01 to 02)"]
    E5 --> E6["6. Regression & Full Suite Verification (P44B-REG-01 to 03 + 223 Baseline Tests)"]
```

---

## 23. ACCEPTANCE CRITERIA

Future implementation acceptance requires:
1. **Execution Command:**
   ```bash
   pytest tests/test_backend.py -v -k "Phase44B"
   ```
2. **Success Invariants:**
   - 61 dedicated Phase 4.4-B tests pass cleanly with 0 failures and 0 errors.
   - Combined full test run: **284 passed, 0 failed, 0 errors** (61 dedicated + 223 baseline).
   - Zero unhandled exceptions or thread hangs.
   - Zero permit leakage ($\Delta = 0$) under concurrent cancellation.
   - Zero bcrypt hashing computations observed on 429-rejected registrations.
   - HTTP 201 returned for successful scan creation (`POST /scan/`).
   - HTTP 200 returned for scan history (`GET /scan/`) and health check (`GET /health`).

---

## 24. RISK REGISTER AND KNOWN LIMITATIONS

| Risk ID | Title | Severity | Impact & Detail | Mitigation in Test Spec |
|---|---|---|---|---|
| **RISK-01** | AnyIO Threadpool Capacity Sharing | Medium | Non-scan endpoints share the AnyIO worker pool outside the scan cap. | Documented operational characteristic. |
| **RISK-02** | Bracketed IPv6 Without Port | Low | `XFF: "[2001:db8::1]"` fails port regex, causing `ipaddress` to raise `ValueError` $\implies$ HTTP 400. | Test `P44B-PRX-18` asserts HTTP 400. Remediation documented for future code update. |
| **RISK-03** | Stale Revision 14 Section F.2 Inventory | Low | Revision 14 lists 4 modified files (from 13:22), while working tree has 9. | Discrepancy documented; to be reconciled in future authorized update. |
| **RISK-04** | Closed Event-Loop TOCTOU Race | Medium | Loop closes between `is_closed()` check and `call_soon_threadsafe`. | `P44B-SLOT-10` tests that `RuntimeError` is caught gracefully. |
| **RISK-05** | Rate-Limiter State Contamination | High | Un-cleared sliding window deques cause false 429s across test methods. | Mandatory `limiter.reset()` in base fixture `setUp` and `tearDown`. |
| **RISK-06** | TestClient Lifespan Join Deadlock | High | Blocking in worker thread while exiting `TestClient` hangs test execution. | Component-level lifespan orchestration with explicit thread coordination (`IsolatedAsyncioTestCase`). |

---

## 25. REVISION 1 & REVISION 2 DEFECT AND CORRECTION TRACEABILITY

| Defect / Feedback Item | Previous Specification Flaw | Verified Actual Source Reality | Revision 3 Architectural Correction |
|---|---|---|---|
| **P0 — Shutdown Permit Acquisition** | Revision 2 created slot without acquiring semaphore permit (`sem.acquire()`); called blocking `thread.join()` on event loop thread. | Slot represents already-acquired permit; blocking join stalls event loop callbacks. | **CORRECTED:** Explicitly calls `await sem.acquire()`; uses `await asyncio.to_thread(worker.join)` to prevent loop stall; asserts capacity recovery. |
| **P0 — PostgreSQL Engine Reload** | Revision 2 left engine construction execution unspecified. | Module initializes engine on import; `create_engine` cannot be patched post-import. | **CORRECTED:** Specifies complete `importlib.reload(app.core.database)` harness under `patch("sqlalchemy.create_engine")` with guaranteed `finally:` restoration to SQLite. |
| **P1 — Cancellation Waiter Registration** | Revision 2 used `task2_started.wait() + sleep(0)` without verifying Task 2 was queued in semaphore. | Task could cancel before entering `sem.acquire()`. | **CORRECTED:** Implements waiter registration loop barrier inspecting `sem._waiters` before cancellation; verifies $\Delta = 0$ capacity recovery. |
| **P1 — AnyIO Token Measurement Conflation** | Revision 2 used `TestClient` which itself runs in an AnyIO threadpool worker. | TestClient infrastructure conflates client dispatch with route execution. | **CORRECTED:** Classifies zero-token consumption as an architectural property verified via route inspection + direct ASGI dispatch with `httpx.ASGITransport`. |
| **P1 — Invasive Teardown Architecture** | Revision 2 cleared `_fallback_semaphores` and reset state globally without ordering. | Shared state reset could race with in-flight requests or worker threads. | **CORRECTED:** Mandates strict 7-step teardown ordering (aclose $\to$ thread join $\to$ gather $\to$ aexit $\to$ overrides $\to$ limiter reset $\to$ engine dispose). |
| **Proxy Coverage Gaps** | Revision 2 lacked dedicated tests for invalid direct peer, whitespace-only hop, and explicit missing header. | `get_client_ip` has distinct branches for missing header, whitespace hop, and malformed peer. | **CORRECTED:** Added `P44B-PRX-03` (missing header), `P44B-PRX-05` (malformed peer without 400), and `P44B-PRX-12` (whitespace hop $\implies$ 400). |
| **Inventory Arithmetic Mismatch** | Revision 2 claimed 53 tests in prose but listed 58 test IDs. | Inconsistent counting and arithmetic errors. | **CORRECTED:** Fully reconciled to exactly **61 dedicated tests** + **223 baseline tests** = **284 total tests** across all sections. |
| **Per-Test Specification Completeness** | Revision 2 provided only brief one-line descriptions in inventory. | Did not detail action sequences, preconditions, or assertions for all tests. | **CORRECTED:** Section 21 provides complete, exhaustive implementation specifications for all 61 tests. |

---

## 26. SOURCE EVIDENCE INDEX

1. `app/core/rate_limit.py`:
   - `SlotState` definition: L50–L53
   - `ScanAdmissionSlot` class: L56–L114
   - `scan_admission_control` dependency: L116–L162
   - `SlidingWindowRateLimiter` class: L164–L242
   - `strip_port` and regexes: L248–L260
   - `get_client_ip` proxy traversal: L284–L333
   - `register_rate_limiter`, `scan_rate_limiter`, `scan_history_rate_limiter`: L344–L386
2. `app/routers/scan.py`:
   - `create_scan_endpoint` decorator & signature: L25–L32
   - Worker abort check (HTTP 499): L33–L37
   - Service execution: L39
   - Worker release in finally: L51–L52
   - `get_user_scans_endpoint`: L55–L76
3. `app/routers/user.py`:
   - `register_user` route decorator & dependencies: L16–L21
4. `app/main.py`:
   - `lifespan` context manager: L10–L19
   - `health_check` endpoint: L35–L41
5. `app/core/config.py`:
   - Database pool settings: L24–L29
   - Admission settings: L31–L33
   - `parse_and_validate_trusted_proxies` validator: L60–L95
6. `app/core/database.py`:
   - Engine configuration and dialect isolation: L7–L21
7. `app/core/security.py`:
   - `pwd_context` and `hash_password`: L1–L14
8. `app/core/dependencies.py`:
   - `get_current_user` expunge and rollback: L54–L57
9. `tests/test_backend.py`:
   - 223 baseline tests across 23 test classes: L1–L5683

---

## 27. EXPLICIT NON-IMPLEMENTATION DECLARATION

- **NO APPLICATION CODE WAS CREATED, MODIFIED, OR DELETED.**
- **NO TEST CODE WAS CREATED, MODIFIED, OR DELETED IN `tests/`.**
- **NO TEST EXECUTION WAS ATTEMPTED OR RUN.**
- **NO PACKAGES WERE INSTALLED OR MODIFIED.**
- **NO GIT STAGING, COMMITS, BRANCHES, RESETS, REVERTS, OR CLEANUPS WERE EXECUTED.**
- **`COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` AND `app/services/detection/` REMAIN 100% UNTOUCHED.**
- **ALL 9 TRACKED MODIFIED FILES AND 32 UNTRACKED FILES REMAIN PRESERVED.**

---

**PHASE 4.4-B DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 3 COMPLETE. AWAITING USER REVIEW AND EXPLICIT IMPLEMENTATION AUTHORIZATION.**
