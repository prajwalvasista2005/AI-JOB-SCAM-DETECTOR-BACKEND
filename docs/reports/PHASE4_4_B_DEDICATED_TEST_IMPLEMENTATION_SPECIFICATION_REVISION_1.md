# AI JOB SCAM DETECTOR — PHASE 4.4-B
# DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 1

**Document Identifier:** `P44B-TEST-SPEC-REV-1`  
**Repository Working Directory:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Branch:** `main`  
**Authoritative HEAD Commit:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665`  
**Remote URL:** `https://github.com/prajwalvasista2005/AI-JOB-SCAM-DETECTOR-BACKEND.git`  
**Target Specification File:** `PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_1.md`  
**Creation Timestamp:** `2026-11-08T14:45:00+05:30`  
**Role:** Senior Backend Test Architect (FastAPI, pytest, asyncio concurrency, AnyIO threadpools, SQLAlchemy, HTTP integration testing)  
**Status:** SPECIFICATION COMPLETE — AWAITING EXPLICIT USER IMPLEMENTATION AUTHORIZATION  

---

## 1. DOCUMENT METADATA & REPOSITORY TRACEABILITY

| Metadata Attribute | Value / Evidence |
|---|---|
| **Specification Revision** | Revision 1.0 (Implementation-Ready Test Specification) |
| **Document Purpose** | Comprehensive, deterministic test suite specification for Phase 4.4-B Production Stabilization |
| **Application Architecture Baseline** | `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_14.md` (Dated 2026-11-08T13:22:00+05:30) |
| **Correction Report Reference** | `PHASE4_4_B_REVISION_14_CORRECTION_REPORT.md` (Dated 2026-11-08T13:23:00+05:30) |
| **Architecture Review Reference** | `PHASE4_4_B_FINAL_SOURCE_LEVEL_ARCHITECTURE_REVIEW.md` (Dated 2026-11-08T14:27:00+05:30) |
| **Source Implementation Status** | Verified Architecturally Ready across 6 application source files |
| **Test Implementation Status** | 0 Phase 4.4-B tests implemented; 223 Phase 4.3 baseline tests preserved |
| **Git Working Tree State** | 9 tracked modified files, 30 untracked files, 0 staged changes |
| **Target Test Location** | `tests/test_backend.py` (Appended test classes under dedicated Phase 4.4-B suite) |

---

## 2. PURPOSE AND SCOPE

### 2.1 Mandate and Background
The architectural review of Phase 4.4-B (`PHASE4_4_B_FINAL_SOURCE_LEVEL_ARCHITECTURE_REVIEW.md`) verified that the application source code implementing Phase 4.4-B production stabilization features is completely written and architecturally sound across:
1. `app/main.py` (P0-1: Async health probe & lifespan semaphore lifecycle)
2. `app/core/rate_limit.py` (P0-2: Scan admission slot lifecycle, P0-3: Trusted proxy validation, P1-2: Sliding window rate limiters)
3. `app/routers/scan.py` (P0-2: Concurrency admission dependency & worker handoff)
4. `app/core/database.py` (P1-1: Isolated engine pooling & universal `pool_pre_ping`)
5. `app/routers/user.py` (P1-2: Registration rate limiting before bcrypt hashing)
6. `app/core/config.py` (Settings configuration & validator for trusted proxies)

However, the forensic audit established that **zero Phase 4.4-B automated tests currently exist** in the repository. The test suite in `tests/test_backend.py` currently terminates with Phase 4.3 tests (223 passing tests).

### 2.2 Objective
This document defines an exhaustive, rigorous, and deterministic test implementation plan for Phase 4.4-B. It provides concrete specifications for all unit tests, integration tests, and concurrency stress scenarios required to validate:
- The 12 mandatory runtime verification areas defined in Revision 14 Section G.
- Edge-case network parser evaluations (including RISK-02: bracketed IPv6 addresses).
- Database pool configuration validation across SQLite and PostgreSQL dialects without requiring external services.
- Regression verification ensuring Phase 1, Phase 2, Phase 3 (frozen), Phase 4.2, and Phase 4.3 remain 100% compliant and uncorrupted.

---

## 3. AUTHORIZATION BOUNDARIES & RESTRICTIONS

### 3.1 Strict Non-Execution & Non-Modification Constraints
This task is strictly a **SPECIFICATION-ONLY** effort. The following boundaries are absolute:
1. **NO APPLICATION CODE MODIFICATIONS:** No file in `app/` may be edited, formatted, refactored, or touched.
2. **NO TEST CODE IMPLEMENTATION:** No code may be written to `tests/test_backend.py` or any test harness.
3. **NO TEST EXECUTION:** No pytest or unittest command may be executed against the test suite during this task.
4. **NO GIT MUTATIONS:** No staging (`git add`), commits (`git commit`), branch switching (`git checkout`/`switch`), resets (`git reset`), reverts (`git revert`), or working-tree cleanups (`git clean`) are permitted.
5. **PROTECTED CODE PRESERVATION:** 
   - `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` is strictly frozen.
   - `app/services/detection/` (Phase 3 deterministic heuristic engine) is strictly frozen.
6. **WORKING TREE PRESERVATION:** All 9 currently modified tracked files and all 30 untracked files must remain in their exact current state on disk.

---

## 4. EXISTING TESTING ENVIRONMENT INVENTORY

A source-level audit of repository dependencies and test fixtures was conducted to ensure 100% compatibility with the proposed test suite.

### 4.1 Dependency Inventory (`requirements.txt`)
- **Python Version:** Python 3.12+ (Active Windows runtime)
- **Test Framework:** `pytest==9.1.1`, with standard library `unittest.TestCase` harness currently utilized by `tests/test_backend.py`
- **HTTP Client for Testing:** `httpx==0.28.1` (Powers `fastapi.testclient.TestClient` and `httpx.AsyncClient`)
- **ASGI & Web Framework:** `fastapi==0.141.1`, `starlette==1.6.0`, `uvicorn==0.52.4`
- **Asynchronous & Concurrency Runtime:** `anyio==4.15.0`, `sniffio==1.3.1`, Python standard library `asyncio` and `threading`
- **Database Engine:** `SQLAlchemy==2.0.52`, `alembic==1.19.1`, `psycopg==3.3.5` / `psycopg-binary==3.3.5`
- **Security & Authentication:** `passlib==1.7.4`, `bcrypt==4.0.1`, `python-jose==3.5.0`
- **Settings & Validation:** `pydantic==2.13.5`, `pydantic-settings==2.15.0`

### 4.2 Existing Test Suite Architecture (`tests/test_backend.py`)
- **Total Test Cases:** 223 tests passing baseline (Phases 1 through 4.3).
- **Primary Harness:** `unittest.TestCase` structured classes executed via `pytest tests/test_backend.py`.
- **Database Fixture Strategy:** In-memory SQLite with `StaticPool` (`sqlite:///:memory:`, `poolclass=StaticPool`, `connect_args={"check_same_thread": False}`). Table schemas are generated via `Base.metadata.create_all(bind=self.engine)` in `setUp()` and destroyed via `Base.metadata.drop_all(bind=self.engine)` in `tearDown()`.
- **Authentication Strategy:** Pre-seeded user record (`self.user`) in the SQLite database with generated bearer JWT tokens via `create_access_token()`.
- **Dependency Overrides:** FastAPI `app.dependency_overrides[get_db]` is wired to supply per-test isolated SQLite sessions.

---

## 5. TEST ARCHITECTURE AND CONCURRENCY ISOLATION

### 5.1 Unit vs Integration Testing Boundaries
The Phase 4.4-B test suite is partitioned into two distinct categories:
1. **Isolated Component Unit Tests:**
   - Exercise pure functions and internal data structures without launching HTTP servers or database queries.
   - Target components: `ipaddress` parsing in `parse_and_validate_trusted_proxies`, `get_client_ip` proxy chain traversal, `SlidingWindowRateLimiter` time window eviction, and `ScanAdmissionSlot` state machine transitions.
2. **FastAPI ASGI Integration Tests:**
   - Exercise the full HTTP request/response pipeline via `fastapi.testclient.TestClient` or `httpx.AsyncClient`.
   - Validate FastAPI dependency execution order, HTTP status codes (200, 400, 401, 429, 499, 503), response headers (`Retry-After`), and exception handlers.

### 5.2 TestClient vs AsyncClient Usage & Technical Justification
| Client Mechanism | Appropriate Test Scope | Technical Rationale |
|---|---|---|
| **`fastapi.testclient.TestClient`** | Sequential HTTP endpoints (Health check, Registration rate limit, History rate limit, 401/429 admission failures) | Runs the ASGI app synchronously in an AnyIO threadpool worker. Provides seamless testing of standard request/response cycles with full lifespan support (`with TestClient(app) as client:`). |
| **`httpx.AsyncClient` (`ASGITransport`)** | Concurrency saturation, race conditions, timeout handling, and cancellation testing | Runs entirely within the active `asyncio` event loop. Allows launching multiple concurrent coroutines via `asyncio.gather()` to deterministically saturate the admission semaphore without blocking the test runner thread. |

### 5.3 Lifespan Management & Event-Loop Ownership
1. **Lifespan Startup & Teardown:**
   - The FastAPI application defines `lifespan(app: FastAPI)` in `app/main.py`.
   - On startup, `app.state.scan_semaphore` is assigned `asyncio.Semaphore(settings.SCAN_MAX_CONCURRENCY)` bound to the current event loop.
   - On shutdown, `app.state.scan_semaphore = None` is guaranteed via `finally:`.
   - **Test Rule:** Every integration test interacting with `POST /scan/` or `GET /health` must execute inside a `TestClient` context manager or explicitly run lifespan startup/shutdown to avoid accessing an uninitialized or stale semaphore.
2. **Cross-Loop Pollution Prevention:**
   - When unit-testing async components with `asyncio.run()`, a new event loop is instantiated per execution.
   - The test fixture must guarantee that `app.state.scan_semaphore` and `_fallback_semaphores` do not hold references across distinct event loops, preventing `RuntimeError: ... attached to a different loop`.

### 5.4 Deterministic Concurrency Synchronization
> **CRITICAL RULE:** Arbitrary `asyncio.sleep()` or `time.sleep()` calls MUST NOT be used as the primary mechanism for coordinating concurrent threads or coroutines.

Instead, all concurrency tests must employ deterministic synchronization primitives:
1. **`asyncio.Event`:** Used by async coroutines to signal arrival at specific execution milestones (e.g., semaphore acquired, worker entered).
2. **`threading.Event`:** Used by synchronous worker threads running inside the AnyIO threadpool to block execution until the test orchestrator explicitly signals permission to proceed.
3. **`threading.Barrier`:** Used when a precise number of worker threads must converge simultaneously before proceeding.
4. **Controlled Futures:** Used to simulate delayed asynchronous responses or inject forced cancellations.

---

## 6. FIXTURE AND ISOLATION DESIGN

### 6.1 Database Isolation Fixture
```python
# Specification Pattern for Phase 4.4-B Database Isolation
class DatabaseIsolationMixin:
    def setup_database(self):
        self.engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        self.TestingSessionLocal = sessionmaker(
            autocommit=False, autoflush=False, bind=self.engine
        )

    def teardown_database(self):
        Base.metadata.drop_all(bind=self.engine)
        self.engine.dispose()
```

### 6.2 Rate-Limiter State Isolation
The rate limiters in `app/core/rate_limit.py` (`limiter`, `register_rate_limiter`, `scan_history_rate_limiter`) store sliding-window timestamps in in-memory `defaultdict(deque)` structures.
- **Isolation Requirement:** To prevent cross-test leakage (e.g., registrations in Test A exhausting quota for Test B), test teardown fixtures must invoke:
  ```python
  register_rate_limiter.requests.clear()
  scan_history_rate_limiter.requests.clear()
  limiter.requests.clear()
  ```

### 6.3 Semaphore and Fallback Isolation
- In `app/core/rate_limit.py`, `_fallback_semaphores` is a `WeakKeyDictionary`.
- Tests that simulate missing lifespan initialization must ensure `_fallback_semaphores` does not retain leaked loop references.
- Test teardown must explicitly execute:
  ```python
  if hasattr(app.state, "scan_semaphore"):
      app.state.scan_semaphore = None
  _fallback_semaphores.clear()
  ```

---

## 7. DETAILED TEST SCENARIOS (SECTIONS B THROUGH I)

### SECTION B — Scan Admission and Concurrency Scenarios (Mandatory Areas 1–7)

#### B1. Admission Saturation (Area 1)
- **Scenario:** The admission controller caps concurrent scans at `settings.SCAN_MAX_CONCURRENCY` (10). When 10 scans are active, an 11th request must be rejected with HTTP 503 and `Retry-After: 5`.
- **Implementation Design:**
  1. Configure `settings.SCAN_MAX_CONCURRENCY = 10` and `settings.SCAN_ADMISSION_TIMEOUT_SECONDS = 0.5`.
  2. Spawn 10 concurrent requests to `POST /scan/` using `httpx.AsyncClient`.
  3. Inside a mock for `create_scan`, have each worker wait on a `threading.Event` (`release_workers_event`).
  4. Once all 10 workers have signaled that they have acquired their slots (via an `acquired_counter`), submit the 11th request.
  5. The 11th request must wait up to `SCAN_ADMISSION_TIMEOUT_SECONDS` (0.5s), fail to acquire a slot, and return HTTP 503.
  6. Assert `response.status_code == 503`.
  7. Assert `response.headers["Retry-After"] == "5"`.
  8. Assert `response.json()["detail"] == "Scan service at capacity, please retry shortly"`.
  9. Set `release_workers_event.set()` to allow the 10 held workers to complete.
  10. Assert all 10 initial workers complete successfully with HTTP 200.

#### B2. Timeout vs Cancellation Disambiguation (Area 2)
- **Scenario:** Ensure `asyncio.TimeoutError` during admission produces HTTP 503, whereas `asyncio.CancelledError` (client disconnect) propagates unswallowed and is not masked as saturation.
- **Implementation Design:**
  1. **Timeout Test:** With all slots held, submit request with timeout 0.1s. Verify `asyncio.TimeoutError` is caught inside `scan_admission_control()` and converted to `HTTPException(status_code=503, detail="...", headers={"Retry-After": "5"})`.
  2. **Cancellation Test:** While waiting for semaphore acquisition in `scan_admission_control()`, cancel the calling `asyncio.Task`.
  3. Verify that `asyncio.CancelledError` is raised directly without being swallowed by an `except Exception:` block.
  4. Verify that no HTTP 503 is returned to a disconnected client.

#### B3. Cancellation Racing with Semaphore Acquisition (Area 3)
- **Scenario:** If an `asyncio.Task` is cancelled at the exact instant it enters `await sem.acquire()`, Python's standard library `asyncio.Semaphore` guarantees rollback. The test must verify that no slot is leaked and available capacity remains exactly equal to initial capacity ($\Delta = 0$).
- **Implementation Design:**
  1. Initialize `sem = asyncio.Semaphore(1)`.
  2. Acquire the single token in Task 1.
  3. Task 2 initiates `await sem.acquire()`. Task 2 is now queued as a waiter.
  4. Cancel Task 2 (`task2.cancel()`).
  5. Await Task 2 to catch `CancelledError`.
  6. Release Task 1 (`sem.release()`).
  7. Verify `sem.locked() is False` and `sem._value == 1`.
  8. Task 3 can immediately acquire `sem` without deadlock.

#### B4. Worker Abort Before Processing on Prior Cancellation (Area 4)
- **Scenario:** If client disconnects while the request is being dispatched to the AnyIO worker thread, `slot.release_dependency()` has already executed. When the worker thread starts, `slot.accept_worker()` must return `False`, raising HTTP 499 and aborting before `create_scan()` is invoked.
- **Implementation Design:**
  1. Instantiate `slot = ScanAdmissionSlot(sem, loop)`.
  2. Execute `slot.release_dependency()` (simulating route dependency exit due to client abort). Slot state transitions to `DEPENDENCY_RELEASED`.
  3. In worker thread, call `slot.accept_worker()`.
  4. Assert `slot.accept_worker() is False`.
  5. In `create_scan_endpoint`, simulate worker encountering `accept_worker() == False`.
  6. Assert `HTTPException(status_code=499, detail="Client closed request before scan processing started")` is raised.
  7. Assert `create_scan` mock was **never called** (`mock_create_scan.assert_not_called()`).

#### B5. Test A: Lifespan Shutdown with Blocked Worker (Area 5)
- **Scenario:** Application shutdown occurs while a scan worker is actively executing in the threadpool. The lifespan shutdown hook sets `app.state.scan_semaphore = None`. The active worker must complete its execution, and its release logic must safely handle the missing semaphore reference without crashing or performing an unsafe direct release.
- **Implementation Design:**
  1. Start `TestClient(app)` lifespan.
  2. Dispatch a scan request where `create_scan` blocks on `worker_block_event`.
  3. While worker is blocked, trigger application lifespan exit (`client.__exit__()`).
  4. Lifespan teardown executes: `app.state.scan_semaphore = None`.
  5. Signal `worker_block_event.set()`.
  6. The worker finishes `create_scan` and enters `finally: slot.release_worker()`.
  7. `slot.release_worker()` executes `_release_internal()`, which schedules callback on the event loop.
  8. Assert worker thread terminates without unhandled exception.
  9. Assert no thread crash or process abort occurs.

#### B6. Test B Scenario A: Closed Loop Callback Skip (Area 6)
- **Scenario:** An async event loop is shut down and closed before an active worker thread releases its slot. `slot.release_worker()` detects `self._loop.is_closed()` is `True` and skips `call_soon_threadsafe()`.
- **Implementation Design:**
  1. Create a dedicated event loop `test_loop = asyncio.new_event_loop()`.
  2. Create `sem = asyncio.Semaphore(1)` on `test_loop`.
  3. Create `slot = ScanAdmissionSlot(sem, test_loop)`.
  4. Call `slot.accept_worker()`.
  5. Explicitly close the loop: `test_loop.close()`.
  6. In worker thread, execute `slot.release_worker()`.
  7. Assert `slot.state == SlotState.RELEASED`.
  8. Assert no `RuntimeError("Event loop is closed")` is raised.

#### B7. Test B Scenario B: Closed Loop TOCTOU Race (Area 7)
- **Scenario:** Time-of-check to time-of-use (TOCTOU) race condition: `self._loop.is_closed()` evaluates to `False`, but the loop closes immediately before `self._loop.call_soon_threadsafe()` executes. The resulting `RuntimeError` must be caught gracefully.
- **Implementation Design:**
  1. Create `test_loop = asyncio.new_event_loop()`.
  2. Create `sem = asyncio.Semaphore(1)` on `test_loop`.
  3. Create `slot = ScanAdmissionSlot(sem, test_loop)`.
  4. Call `slot.accept_worker()`.
  5. Mock `test_loop.call_soon_threadsafe` to raise `RuntimeError("Event loop is closed")` even though `test_loop.is_closed()` returns `False`.
  6. In worker thread, execute `slot.release_worker()`.
  7. Assert that `RuntimeError` is caught inside `_release_internal()`.
  8. Assert `slot.state == SlotState.RELEASED`.
  9. Assert no uncaught exception escapes the worker thread.

---

### SECTION C — Admission Cleanup After Dependency Failures (Mandatory Areas 8–9)

#### C1. HTTP 401 Admission Cleanup (Area 8)
- **Scenario:** When an incoming `POST /scan/` request fails authentication (e.g., missing, invalid, or expired JWT), FastAPI executes `scan_admission_control()` first, then fails at `get_current_user()`. The admission slot must be released immediately, and capacity must be fully available for subsequent requests.
- **Implementation Design:**
  1. Configure `SCAN_MAX_CONCURRENCY = 1`.
  2. Spy on `ScanAdmissionSlot.__init__` to capture the instance created during the request.
  3. Submit `POST /scan/` with invalid header `Authorization: Bearer invalid_token`.
  4. Assert `response.status_code == 401`.
  5. Assert captured slot instance has `slot.state == SlotState.RELEASED`.
  6. Submit a valid authenticated `POST /scan/` request.
  7. Assert subsequent request succeeds with HTTP 200, proving the slot was not leaked.
  8. Assert `create_scan` was called exactly once (for the valid request, never for the 401 request).

#### C2. HTTP 429 Admission Cleanup (Area 9)
- **Scenario:** When an incoming `POST /scan/` request is rejected by the per-user scan rate limiter (`check_scan_rate_limit`), the admission slot acquired prior to rate-limit evaluation must be released immediately.
- **Implementation Design:**
  1. Configure `SCAN_MAX_CONCURRENCY = 1` and user scan rate limit to 1 per minute.
  2. Spy on `ScanAdmissionSlot.__init__`.
  3. Submit first authenticated scan -> HTTP 200 (quota consumed).
  4. Submit second authenticated scan from the same user within window -> HTTP 429 (`Too Many Requests`).
  5. Assert second request's captured slot has `slot.state == SlotState.RELEASED`.
  6. Submit an authenticated scan from a **different** user -> Assert HTTP 200.
  7. Proves admission capacity was restored immediately and not blocked by the 429 rejection.

---

### SECTION D — Trusted Proxy Security (Mandatory Area 10 & 17 Cases)

The test suite must cover all 17 proxy parsing and header evaluation cases:

| Case ID | Scenario / Input Configuration | Execution & Input Headers | Expected Behavior & Verification |
|---|---|---|---|
| **D01** | Empty `TRUSTED_PROXIES` (`""`) | Request from peer `192.168.1.1` with `X-Forwarded-For: 10.0.0.1` | Peer is untrusted $\implies$ returns direct peer `192.168.1.1`, XFF ignored |
| **D02** | Whitespace-only `TRUSTED_PROXIES` (`"   "`) | `parse_and_validate_trusted_proxies` invocation | Returns empty set `set()`; no validation error |
| **D03** | Empty comma-separated segments (`"10.0.0.1,,10.0.0.2,"`) | `parse_and_validate_trusted_proxies` invocation | Strips empty segments $\implies$ returns `{IPv4Network('10.0.0.1/32'), IPv4Network('10.0.0.2/32')}` |
| **D04** | Invalid IP address (`"999.999.999.999"`) | Settings initialization / validation | Pydantic `ValidationError` raised with descriptive message |
| **D05** | Invalid CIDR mask (`"10.0.0.1/33"`, `"10.0.0.1/abc"`) | Settings initialization / validation | Pydantic `ValidationError` raised |
| **D06** | Direct untrusted peer ignoring XFF | `TRUSTED_PROXIES="10.0.0.0/8"`, peer `192.168.1.5`, `XFF: 203.0.113.1` | Peer `192.168.1.5` untrusted $\implies$ returns `192.168.1.5` |
| **D07** | Trusted direct peer with valid forwarded chain | `TRUSTED_PROXIES="10.0.0.1"`, peer `10.0.0.1`, `XFF: 203.0.113.195` | Returns `203.0.113.195` (client IP extracted) |
| **D08** | Right-to-left untrusted address discovery | `TRUSTED_PROXIES="10.0.0.0/8"`, peer `10.0.0.1`, `XFF: 203.0.113.195, 10.0.0.2` | Rightmost hop `10.0.0.2` is trusted; next hop `203.0.113.195` untrusted $\implies$ returns `203.0.113.195` |
| **D09** | All-trusted chain fallback | `TRUSTED_PROXIES="10.0.0.0/8"`, peer `10.0.0.1`, `XFF: 10.0.0.3, 10.0.0.2` | All hops trusted $\implies$ returns leftmost hop `10.0.0.3` |
| **D10** | Empty forwarded hop (`XFF: "203.0.113.1, , 10.0.0.2"`) | Peer `10.0.0.1` trusted | Empty hop ignored $\implies$ returns `203.0.113.1` |
| **D11** | Malformed forwarded IP (`XFF: "bad_ip, 10.0.0.2"`) | Peer `10.0.0.1` trusted | Malformed hop treated as untrusted $\implies$ returns `"bad_ip"` or direct peer safely without crashing |
| **D12** | Excessive forwarded hops (> 30 hops: 31 hops) | Peer `10.0.0.1` trusted, `XFF` contains 31 hops | Request rejected with HTTP 400 (`X-Forwarded-For header exceeds maximum allowed hops (30)`) |
| **D13** | Boundary hops (Exactly 30 hops) | Peer `10.0.0.1` trusted, `XFF` contains 30 hops | Traversal completes successfully without HTTP 400 |
| **D14** | IPv4 address with port (`XFF: "203.0.113.195:8080, 10.0.0.2"`) | Peer `10.0.0.1` trusted | Port stripped $\implies$ returns `"203.0.113.195"` |
| **D15** | Bracketed IPv6 with port (`XFF: "[2001:db8::1]:8080, 10.0.0.2"`) | Peer `10.0.0.1` trusted | Port & brackets stripped $\implies$ returns `"2001:db8::1"` |
| **D16** | Bare IPv6 address (`XFF: "2001:db8::1, 10.0.0.2"`) | Peer `10.0.0.1` trusted | Returns `"2001:db8::1"` |
| **D17** | **RISK-02: Bracketed IPv6 without port** (`XFF: "[2001:db8::1], 10.0.0.2"`) | Peer `10.0.0.1` trusted | Current implementation behavior: `strip_port` leaves brackets intact, causing `ipaddress.ip_address("[2001:db8::1]")` to raise `ValueError`, resulting in HTTP 400 rejection. The test must assert this exact current behavior (HTTP 400) and document the future remediation path. |

---

### SECTION E — Registration Rate Limiting (Mandatory Area 11)

#### E1. Registration Quota Enforcement (5 requests / 60 seconds per IP)
- **Scenario:** The user registration endpoint `POST /users/` is protected by `register_rate_limiter` configured at 5 requests per 60 seconds per IP. The 6th request from the same IP within 60s must receive HTTP 429 with `Retry-After`.
- **Implementation Design:**
  1. Clear `register_rate_limiter.requests`.
  2. Submit 5 valid user creation requests from IP `198.51.100.10`.
  3. Assert all 5 requests return HTTP 201 (Created).
  4. Submit a 6th user creation request from the same IP.
  5. Assert `response.status_code == 429`.
  6. Assert `Retry-After` header is present and integer $\ge 1$.
  7. Assert response body contains detail `"Too many registration attempts. Please try again in ... seconds."`.

#### E2. Avoidance of Expensive Bcrypt Hashing on Rejection
- **Scenario:** A core security purpose of placing the registration rate limiter as a FastAPI dependency is to reject excessive requests *before* the application computes expensive CPU-bound password hashes.
- **Implementation Design:**
  1. Patch `passlib.context.CryptContext.hash` (the bcrypt hashing function) with a spy/mock.
  2. Send 5 registrations $\implies$ Assert `mock_hash.call_count == 5`.
  3. Send 6th registration (rejected with 429) $\implies$ Assert `mock_hash.call_count == 5` (did **not** increment to 6).
  4. Proves zero CPU time was wasted on password hashing for the rejected request.

#### E3. Avoidance of Database Work on Rejection
- **Scenario:** The rejected 6th request must not execute database queries (such as checking if user email already exists).
- **Implementation Design:**
  1. Query SQLite test database count of `User` records after the 6th request.
  2. Assert count is exactly 5.
  3. Verify no database write or rollback was triggered by the 6th request.

---

### SECTION F — Scan History Rate Limiting (Mandatory Area 12)

#### F1. Authenticated User Quota Enforcement (30 requests / 60 seconds per User)
- **Scenario:** `GET /scan/` is capped at 30 requests per 60 seconds per authenticated user ID. The 31st request must receive HTTP 429.
- **Implementation Design:**
  1. Authenticate User A (`user_a_token`).
  2. Clear `scan_history_rate_limiter.requests`.
  3. Perform 30 requests to `GET /scan/` $\implies$ Assert all return HTTP 200.
  4. Perform 31st request to `GET /scan/` $\implies$ Assert HTTP 429 with `Retry-After`.

#### F2. Unauthenticated Request Handling (HTTP 401 Before Quota Consumption)
- **Scenario:** When an unauthenticated request (missing or invalid token) hits `GET /scan/`, authentication fails at `get_current_user()` before rate limiting. The unauthenticated request must receive HTTP 401 and must **not** consume any user's quota.
- **Implementation Design:**
  1. Perform request to `GET /scan/` with invalid token.
  2. Assert `response.status_code == 401`.
  3. Assert `scan_history_rate_limiter.requests` is empty (0 quota consumed).

#### F3. Database Query Bypass on Rejection
- **Scenario:** The 31st rejected request must not execute the scan history database query.
- **Implementation Design:**
  1. Spy on `app.services.scan_services.get_user_scans`.
  2. Send 30 requests $\implies$ `get_user_scans` called 30 times.
  3. Send 31st request $\implies$ Assert `get_user_scans` was **not** called for the 31st request.

#### F4. Multi-User Quota Isolation
- **Scenario:** Quota is tracked strictly per authenticated user ID (`user.id`). User A exhausting their quota must not impact User B.
- **Implementation Design:**
  1. Exhaust User A's quota (30 requests $\implies$ 31st gets 429).
  2. Authenticate User B (`user_b_token`).
  3. Submit `GET /scan/` with User B's token.
  4. Assert User B receives HTTP 200.

---

### SECTION G — Database Compatibility and Pooling Configuration

#### G1. SQLite Engine Construction Compatibility
- **Scenario:** When `DATABASE_URL` is an SQLite URL (`sqlite:///...`), `create_engine` must not be passed PostgreSQL `QueuePool`-only parameters (`pool_size`, `max_overflow`, `pool_timeout`), as these are invalid for SQLite and raise configuration errors.
- **Implementation Design:**
  1. Inspect `app/core/database.py` engine instantiation logic with an SQLite connection string.
  2. Assert engine is created successfully without `TypeError` or `ArgumentError`.
  3. Assert `engine.pool.pre_ping is True`.

#### G2. PostgreSQL Pool Configuration Validation (Without Live Server)
- **Scenario:** When configured for PostgreSQL (`postgresql+psycopg://...`), the application must pass `pool_size=settings.DB_POOL_SIZE` (20), `max_overflow=settings.DB_MAX_OVERFLOW` (10), `pool_timeout=settings.DB_POOL_TIMEOUT` (30), and `pool_pre_ping=True`.
- **Implementation Design:**
  1. Mock `sqlalchemy.create_engine`.
  2. Import and invoke engine creation logic with a PostgreSQL URL string.
  3. Inspect keyword arguments passed to `mock_create_engine`.
  4. Assert `kwargs["pool_size"] == 20`.
  5. Assert `kwargs["max_overflow"] == 10`.
  6. Assert `kwargs["pool_timeout"] == 30`.
  7. Assert `kwargs["pool_pre_ping"] is True`.
  8. This verifies configuration correctness without requiring an external PostgreSQL network connection.

#### G3. Universal `pool_pre_ping` Enforcement
- **Scenario:** Both SQLite and PostgreSQL configurations must universally enable `pool_pre_ping=True` to eliminate stale connections across worker threads.
- **Implementation Design:**
  1. Verify both branches of `app/core/database.py` engine builder include `pool_pre_ping=True`.

---

### SECTION H — Health Endpoint & Lifespan Concurrency

#### H1. Asynchronous Health Probe Execution
- **Scenario:** `/health` must be genuinely asynchronous (`async def`), have zero application or database dependencies, and execute directly on the asyncio event loop without borrowing AnyIO worker thread tokens.
- **Implementation Design:**
  1. Inspect `app.routes` for `/health`: verify `inspect.iscoroutinefunction(endpoint)` is `True`.
  2. Submit `GET /health` via `TestClient`.
  3. Assert status code 200, response `{"status": "Healthy"}`.
  4. Verify no database connection or rate limiter is evaluated.

#### H2. Lifespan Semaphore Initialization and Cleanup
- **Scenario:** The lifespan context manager initializes `app.state.scan_semaphore` on startup and sets it to `None` on shutdown.
- **Implementation Design:**
  1. Prior to lifespan startup: `getattr(app.state, "scan_semaphore", None) is None`.
  2. Inside lifespan context: `isinstance(app.state.scan_semaphore, asyncio.Semaphore) is True` and `app.state.scan_semaphore._value == settings.SCAN_MAX_CONCURRENCY`.
  3. After lifespan context exit: `app.state.scan_semaphore is None`.
  4. Verify repeated startup/shutdown cycles clean up and re-instantiate cleanly.

---

### SECTION I — Regression Protection (Phases 3, 4.2, 4.3)

The dedicated test suite must run existing baseline tests to ensure no regressions:
1. **Phase 3 Deterministic Engine:** All heuristic and rule tests in `tests/test_backend.py` must pass with zero modifications to `app/services/detection/`.
2. **Phase 4.2 Gemini Fallback:** When Gemini is unavailable, fallback to Phase 3 rules engine occurs seamlessly. When both fail, HTTP 503 with `Retry-After: 30` is returned.
3. **Phase 4.3 Telemetry & Detached User:** Structured telemetry logs are produced with required fields; `get_current_user` rolls back and expunges the user instance without triggering `DetachedInstanceError`.

---

## 8. COMPLETE TEST IMPLEMENTATION MATRIX

The following table provides the exhaustive, implementation-ready specification for all ~35 dedicated tests:

| Test ID | Pri | Category | Target Component | Scenario | Setup / Input | Execution | Expected Result | Mocking Boundary | Cleanup | Spec Ref |
|---|---|---|---|---|---|---|---|---|---|---|
| **P44B-ADM-01** | P0 | Concurrency | `app.core.rate_limit.ScanAdmissionSlot` | Admission saturation at cap | `SCAN_MAX_CONCURRENCY=10`, 10 active scans held | Submit 11th scan request | HTTP 503, `Retry-After: 5`, detail="Scan service at capacity..." | Mock `create_scan` with `threading.Event` | Release event, await tasks | Sec B1 |
| **P44B-ADM-02** | P0 | Concurrency | `app.core.rate_limit.scan_admission_control` | Admission acquisition timeout | Sem held, timeout 0.1s | Await admission control | Raises `HTTPException(503)` with `Retry-After: 5` | None | Reset semaphore | Sec B2 |
| **P44B-ADM-03** | P0 | Concurrency | `app.core.rate_limit.scan_admission_control` | Cancellation during acquisition | Sem held, task waiting in acquire | Cancel task | `CancelledError` raised unswallowed, $\Delta = 0$ token leak | None | Cancel task, verify sem value | Sec B2, B3 |
| **P44B-ADM-04** | P0 | Concurrency | `app.core.rate_limit.ScanAdmissionSlot` | Worker abort on prior cancel | Slot state `DEPENDENCY_RELEASED` | Worker thread calls `accept_worker()` | Returns `False`, raises HTTP 499, `create_scan` skipped | Mock `create_scan` | None | Sec B4 |
| **P44B-ADM-05** | P0 | Concurrency | `app.main.lifespan` / `ScanAdmissionSlot` | Test A: Shutdown with blocked worker | Worker blocked in `create_scan`, lifespan exit | Lifespan exit triggers `sem = None`, worker finishes | Worker releases safely via event loop, no crash | Block worker on `threading.Event` | Set event, wait worker | Sec B5 |
| **P44B-ADM-06** | P0 | Concurrency | `app.core.rate_limit.ScanAdmissionSlot` | Test B Scenario A: Closed loop callback skip | Loop closed before worker release | Worker calls `release_worker()` | Callback skipped, `state == RELEASED`, no crash | None | Close loop | Sec B6 |
| **P44B-ADM-07** | P0 | Concurrency | `app.core.rate_limit.ScanAdmissionSlot` | Test B Scenario B: Closed loop TOCTOU race | `is_closed() == False`, `call_soon_threadsafe` raises `RuntimeError` | Worker calls `release_worker()` | `RuntimeError` caught gracefully, `state == RELEASED` | Mock `call_soon_threadsafe` | None | Sec B7 |
| **P44B-CLN-01** | P0 | Integration | `app.routers.scan.create_scan_endpoint` | HTTP 401 admission cleanup | Invalid Bearer JWT | `POST /scan/` | HTTP 401, slot released, subsequent valid scan succeeds | Spy on `ScanAdmissionSlot.__init__` | Reset overrides | Sec C1 |
| **P44B-CLN-02** | P0 | Integration | `app.routers.scan.create_scan_endpoint` | HTTP 429 admission cleanup | Scan rate limit exhausted | `POST /scan/` | HTTP 429, slot released, subsequent request succeeds | Spy on `ScanAdmissionSlot.__init__` | Reset limiter | Sec C2 |
| **P44B-PRX-01** | P1 | Unit | `app.core.rate_limit.get_client_ip` | Empty `TRUSTED_PROXIES` | `TRUSTED_PROXIES=""`, peer `192.168.1.1`, `XFF: 10.0.0.1` | Call `get_client_ip` | Returns `"192.168.1.1"`, XFF ignored | None | None | Sec D01 |
| **P44B-PRX-02** | P1 | Unit | `app.core.rate_limit.parse_and_validate_trusted_proxies` | Whitespace-only proxies | `TRUSTED_PROXIES="   "` | Call `parse_and_validate_trusted_proxies` | Returns `set()`, no error | None | None | Sec D02 |
| **P44B-PRX-03** | P1 | Unit | `app.core.rate_limit.parse_and_validate_trusted_proxies` | Empty comma segments | `"10.0.0.1,,10.0.0.2,"` | Call `parse_and_validate_trusted_proxies` | Returns 2 valid networks | None | None | Sec D03 |
| **P44B-PRX-04** | P1 | Unit | `app.core.config.Settings` | Invalid IP in settings | `"999.999.999.999"` | Instantiate `Settings()` | Raises Pydantic `ValidationError` | None | None | Sec D04 |
| **P44B-PRX-05** | P1 | Unit | `app.core.config.Settings` | Invalid CIDR in settings | `"10.0.0.1/33"` | Instantiate `Settings()` | Raises Pydantic `ValidationError` | None | None | Sec D05 |
| **P44B-PRX-06** | P1 | Unit | `app.core.rate_limit.get_client_ip` | Untrusted peer ignores XFF | Peer untrusted | Call `get_client_ip` | Returns direct peer IP | None | None | Sec D06 |
| **P44B-PRX-07** | P1 | Unit | `app.core.rate_limit.get_client_ip` | Trusted peer extracts client | Peer trusted, `XFF: 203.0.113.195` | Call `get_client_ip` | Returns `"203.0.113.195"` | None | None | Sec D07 |
| **P44B-PRX-08** | P1 | Unit | `app.core.rate_limit.get_client_ip` | Right-to-left untrusted discovery | `XFF: 203.0.113.195, 10.0.0.2`, peer trusted | Call `get_client_ip` | Returns `"203.0.113.195"` | None | None | Sec D08 |
| **P44B-PRX-09** | P1 | Unit | `app.core.rate_limit.get_client_ip` | All-trusted chain fallback | `XFF: 10.0.0.3, 10.0.0.2`, peer trusted | Call `get_client_ip` | Returns `"10.0.0.3"` (leftmost hop) | None | None | Sec D09 |
| **P44B-PRX-10** | P1 | Unit | `app.core.rate_limit.get_client_ip` | Empty forwarded hop | `XFF: "203.0.113.1, , 10.0.0.2"` | Call `get_client_ip` | Returns `"203.0.113.1"` | None | None | Sec D10 |
| **P44B-PRX-11** | P1 | Unit | `app.core.rate_limit.get_client_ip` | Malformed forwarded hop | `XFF: "bad_ip, 10.0.0.2"` | Call `get_client_ip` | Returns `"bad_ip"` safely | None | None | Sec D11 |
| **P44B-PRX-12** | P0 | Integration | `app.routers.scan.create_scan_endpoint` | Excessive hops (> 30 hops) | `XFF` contains 31 hops | `POST /scan/` | HTTP 400 (`X-Forwarded-For ... exceeds 30`) | None | None | Sec D12 |
| **P44B-PRX-13** | P1 | Integration | `app.routers.scan.create_scan_endpoint` | Boundary hops (Exactly 30 hops) | `XFF` contains 30 hops | `POST /scan/` | Accepted, returns 200/normal status | None | None | Sec D13 |
| **P44B-PRX-14** | P1 | Unit | `app.core.rate_limit.get_client_ip` | IPv4 address with port | `XFF: "203.0.113.195:8080, 10.0.0.2"` | Call `get_client_ip` | Returns `"203.0.113.195"` | None | None | Sec D14 |
| **P44B-PRX-15** | P1 | Unit | `app.core.rate_limit.get_client_ip` | Bracketed IPv6 with port | `XFF: "[2001:db8::1]:8080, 10.0.0.2"` | Call `get_client_ip` | Returns `"2001:db8::1"` | None | None | Sec D15 |
| **P44B-PRX-16** | P1 | Unit | `app.core.rate_limit.get_client_ip` | Bare IPv6 address | `XFF: "2001:db8::1, 10.0.0.2"` | Call `get_client_ip` | Returns `"2001:db8::1"` | None | None | Sec D16 |
| **P44B-PRX-17** | P1 | Unit | `app.core.rate_limit.get_client_ip` | **RISK-02: Bracketed IPv6 without port** | `XFF: "[2001:db8::1], 10.0.0.2"` | Call `get_client_ip` | Raises `ValueError` $\implies$ HTTP 400 | None | None | Sec D17 |
| **P44B-RAT-01** | P0 | Integration | `app.routers.user.create_user_endpoint` | Registration rate limit (5 req/60s) | 5 reqs succeed, 6th submitted | `POST /users/` (6th request) | HTTP 429 with `Retry-After` header | None | Clear `register_rate_limiter` | Sec E1 |
| **P44B-RAT-02** | P0 | Integration | `app.routers.user.create_user_endpoint` | Avoid bcrypt hashing on 429 | Spy on `pwd_context.hash` | 6th registration attempt | Spy call count == 5 (0 hashes on 6th request) | Spy on `pwd_context.hash` | Clear limiter | Sec E2 |
| **P44B-RAT-03** | P1 | Integration | `app.routers.user.create_user_endpoint` | Avoid DB work on 429 | 6th registration attempt | Inspect `User` table row count | Exactly 5 records in DB | None | Clear limiter | Sec E3 |
| **P44B-RAT-04** | P0 | Integration | `app.routers.scan.get_user_scans_endpoint` | History rate limit (30 req/60s) | 30 reqs succeed, 31st submitted | `GET /scan/` (31st request) | HTTP 429 with `Retry-After` header | None | Clear `scan_history_rate_limiter` | Sec F1 |
| **P44B-RAT-05** | P0 | Integration | `app.routers.scan.get_user_scans_endpoint` | Unauthenticated 401 before quota | Invalid Bearer token | `GET /scan/` | HTTP 401, quota consumed == 0 | None | None | Sec F2 |
| **P44B-RAT-06** | P1 | Integration | `app.routers.scan.get_user_scans_endpoint` | Bypass DB query on 429 | Spy on `get_user_scans` | 31st history request | `get_user_scans` not called on 31st request | Spy on `get_user_scans` | Clear limiter | Sec F3 |
| **P44B-RAT-07** | P1 | Integration | `app.routers.scan.get_user_scans_endpoint` | Multi-user quota isolation | User A quota exhausted | `GET /scan/` with User B token | User B receives HTTP 200 | None | Clear limiter | Sec F4 |
| **P44B-DB-01** | P1 | Unit | `app.core.database` | SQLite engine pool compatibility | SQLite URL | Initialize engine | Succeeds without QueuePool kwargs, pre_ping=True | None | Dispose engine | Sec G1 |
| **P44B-DB-02** | P1 | Unit | `app.core.database` | PostgreSQL engine pool kwargs | Mock `create_engine`, Postgres URL | Call engine initializer | `pool_size=20`, `max_overflow=10`, `pool_timeout=30`, `pre_ping=True` | Mock `create_engine` | None | Sec G2 |
| **P44B-HLT-01** | P0 | Integration | `app.main.health_check` | Async health check probe | Application running | `GET /health` | HTTP 200 `{"status": "Healthy"}` | None | None | Sec H1 |
| **P44B-HLT-02** | P0 | Integration | `app.main.lifespan` | Lifespan semaphore lifecycle | `with TestClient(app):` | Inspect `app.state.scan_semaphore` | Initialized on enter, `None` on exit | None | None | Sec H2 |

---

## 9. MOCKING AND PATCH-TARGET MAP

The Revision 14 corrections emphasized that incorrect patch targets cause mock bypasses and invalid test assertions. Every patch target for Phase 4.4-B was inspected against actual module imports:

### 9.1 Critical Scan Execution Patch Target: `create_scan`
- **Import Statement in Router (`app/routers/scan.py`, Line 17):**
  ```python
  from app.services.scan_services import create_scan
  ```
- **Runtime Lookup Namespace:** When `create_scan_endpoint` executes, Python resolves `create_scan` from the module namespace of `app.routers.scan`.
- **Authoritative Patch Target:**  
  `patch("app.routers.scan.create_scan")`
- **INVALID Target:**  
  `patch("app.services.scan_services.create_scan")` — If this path were patched, `app.routers.scan.create_scan` would remain bound to the unmocked original function, completely bypassing the mock!

### 9.2 Other Authoritative Mock and Spy Targets

| Target Purpose | Exact Runtime Target | Import / Lookup Rationale |
|---|---|---|
| **Bcrypt Password Hashing Spy** | `patch.object(pwd_context, "hash", wraps=pwd_context.hash)` | Attached directly to `pwd_context` in `app.core.security` to observe password hashing calls without altering hashing behavior. |
| **Scan History Service Spy** | `patch("app.routers.scan.get_user_scans", wraps=get_user_scans)` | Imported into `app.routers.scan` (`from app.services.scan_services import get_user_scans`); must be spied in router namespace. |
| **PostgreSQL Engine Creation Mock** | `patch("sqlalchemy.create_engine")` | Intercepts SQLAlchemy engine factory call during database configuration testing. |
| **Closed-Loop TOCTOU Race Mock** | `patch.object(test_loop, "call_soon_threadsafe")` | Attached directly to the test event loop instance to inject `RuntimeError`. |
| **Scan Admission Slot Spy** | `patch.object(ScanAdmissionSlot, "__init__", wraps=ScanAdmissionSlot.__init__)` | Wraps class constructor to capture live slot instances for lifecycle assertion. |

---

## 10. FASTAPI DEPENDENCY EXECUTION ORDER VERIFICATION

The architectural review verified the exact dependency tree for `POST /scan/`:

```mermaid
flowchart TD
    Req["Incoming POST /scan/ Request"] --> Dep1["1. scan_admission_control (async)"]
    Dep1 --> Slot["Acquires ScanAdmissionSlot\n(app.state.scan_semaphore)"]
    Slot --> Dep2["2. get_db (sync generator)"]
    Dep2 --> Dep3["3. get_current_user (sync)"]
    Dep3 --> Dep4["4. check_scan_rate_limit (sync)"]
    Dep4 --> Dispatch["5. AnyIO Threadpool Dispatch"]
    Dispatch --> Worker["6. create_scan_endpoint (sync worker thread)"]
    Worker --> Guard["7. slot.accept_worker() Guard"]
    Guard --> Exec["8. create_scan(...) Processing"]
    Exec --> Release["9. slot.release_worker()"]
    Release --> Exit["10. Dependency Teardown (slot.release_dependency, db.close)"]
```

### 10.1 Key Ordering Characteristics Tested
1. **Admission Before DB & Auth:** `scan_admission_control` runs first. If saturated, HTTP 503 is returned immediately before database connections are opened or JWTs are decoded.
2. **Deterministic Cleanup on Upstream Failure:**
   - If `get_current_user` raises HTTP 401, FastAPI executes `scan_admission_control` exit generator $\implies$ `slot.release_dependency()` executes $\implies$ slot is released immediately.
   - If `check_scan_rate_limit` raises HTTP 429, `slot.release_dependency()` executes $\implies$ slot is released immediately.
3. **Worker Handoff Safety:**
   - `slot.accept_worker()` guarantees the worker only proceeds if the dependency cleanup has not already aborted the slot.

---

## 11. REGRESSION PROTECTION SPECIFICATION

To guarantee that Phase 4.4-B changes do not break or degrade existing functionality, the following regression assertions must be executed as part of the test suite:

### 11.1 Phase 3 Deterministic Detection Engine (Strictly Frozen)
- Verify that `tests/test_backend.py` retains all Phase 3 unit tests.
- Re-run all heuristic tests against known scam text and verified legitimate listings.
- Assert that detection scores, rule matches, and qualification flags match baseline outputs with zero drift.

### 11.2 Phase 4.2 Gemini & Dual-Engine Fallback
- Verify that when `GEMINI_API_KEY` is unset or invalid, the scan pipeline falls back seamlessly to deterministic Phase 3 analysis.
- Verify that when Gemini fails and fallback fails, HTTP 503 with `Retry-After: 30` is returned.

### 11.3 Phase 4.3 Production Telemetry & Detached User Lifecycle
- Verify that structured telemetry log entries (`scan_id`, `analysis_mode`, `latency_ms`, `verdict`) are emitted via standard logging.
- Verify that `get_current_user` performs `db.rollback()` and `db.expunge(user)` so the user object can be safely accessed without database session attachment and without `DetachedInstanceError`.

---

## 12. TEST EXECUTION STAGES

When implementation authorization is granted, test execution will proceed through 6 strictly sequential stages:

```mermaid
flowchart LR
    S1["Stage 1: Isolated Unit Tests"] --> S2["Stage 2: Security & Rate Limits"]
    S2 --> S3["Stage 3: Concurrency Unit Tests"]
    S3 --> S4["Stage 4: FastAPI Integration"]
    S4 --> S5["Stage 5: Regression Suite"]
    S5 --> S6["Stage 6: Full Repository Suite"]
```

### Stage 1: Isolated Unit Tests
- **Target:** Proxy parsing (`parse_and_validate_trusted_proxies`), IP extraction (`get_client_ip`), `SlidingWindowRateLimiter`, SQLite engine compatibility.
- **Environment:** In-process Python unit test runner. Zero external services.
- **Expected Evidence:** All unit tests pass cleanly in $< 1.0$ second.

### Stage 2: Security & Rate-Limiter Integration Tests
- **Target:** Registration rate limiting, scan history rate limiting, bcrypt avoidance, database bypass.
- **Environment:** In-memory SQLite test database with `TestClient`.
- **Expected Evidence:** HTTP 429 and `Retry-After` headers verified; spy confirms zero bcrypt hashes on 6th registration attempt.

### Stage 3: Concurrency & Slot Unit Tests
- **Target:** `ScanAdmissionSlot` state transitions, cancellation during acquire, closed-loop callbacks (Scenarios A & B).
- **Environment:** Isolated `asyncio` event loops.
- **Expected Evidence:** Zero leaked semaphore tokens ($\Delta = 0$), graceful handling of closed loops without `RuntimeError`.

### Stage 4: FastAPI Concurrency Integration Tests
- **Target:** Admission saturation (10 active + 1 rejected with 503), lifespan startup/shutdown (Test A), HTTP 401/429 admission cleanup.
- **Environment:** `httpx.AsyncClient` + `fastapi.testclient.TestClient`.
- **Expected Evidence:** HTTP 503 with `Retry-After: 5` verified; 401/429 slot restoration verified.

### Stage 5: Regression Suite
- **Target:** Phase 3 frozen heuristics, Phase 4.2 Gemini fallback, Phase 4.3 telemetry and detached user.
- **Environment:** Existing test harness.
- **Expected Evidence:** All baseline assertions pass without modification.

### Stage 6: Full Suite Verification
- **Target:** All 223 existing baseline tests + ~35 new Phase 4.4-B tests (Total: ~258 tests).
- **Command:** `pytest tests/test_backend.py -v`
- **Expected Evidence:** `258 passed, 0 failed, 0 errors` in $< 30$ seconds.

---

## 13. CONSOLIDATED RISK REGISTER

| Risk ID | Title | Severity | Failure Mode | Detection Strategy | Mitigation | Code Auth Status |
|---|---|---|---|---|---|---|
| **RISK-01** | AnyIO Threadpool Token Contention | Medium | Heavy non-scan burst (`POST /users/`, `POST /auth/login`) consumes worker tokens outside the 10-scan cap | Concurrency stress harness monitoring active thread count | Documented operational characteristic; managed via threadpool sizing | Monitored, No code change |
| **RISK-02** | Bracketed IPv6 Without Port | Low | `XFF: "[2001:db8::1]"` leaves brackets intact, causing `ValueError` in `ipaddress.ip_address` $\implies$ HTTP 400 | Test `P44B-PRX-17` explicitly tests bracketed IPv6 | Expected behavior documented as HTTP 400 in test plan; normalize in future authorized update | Documented, No code change |
| **RISK-03** | Stale Revision 14 Section F.2 Inventory | Low | Revision 14 lists 4 modified files (written at 13:22), while working tree has 9 modified files | Forensic working-tree audit | Document discrepancy in test spec; reconcile during future authorized documentation update | Documented, No code change |
| **RISK-04** | Cancellation Scheduling Nondeterminism | High | Race condition between task cancellation and semaphore acquire causes intermittent test flakiness | Deterministic synchronization primitives (`asyncio.Event`, `threading.Event`) | Ban arbitrary sleeps; use explicit synchronization barriers | Implemented in Test Spec |
| **RISK-05** | Event-Loop Cross-Contamination | High | Reusing `app.state.scan_semaphore` across different test event loops causes `RuntimeError: attached to a different loop` | Fixture inspection of loop IDs | Lifespan teardown fixture guarantees `app.state.scan_semaphore = None` between tests | Implemented in Test Spec |
| **RISK-06** | In-Memory Rate Limiter Cross-Test Leakage | Medium | Request timestamps from Test A exhaust quota for Test B, causing false 429 failures | Fixture inspection of `.requests` dicts | Mandatory `limiter.requests.clear()` in test `setUp` and `tearDown` | Implemented in Test Spec |
| **RISK-07** | DetachedInstanceError on User Session Expunge | Medium | Accessing un-loaded user relationships after `db.expunge(user)` raises SQLAlchemy error | Test assertion on `user.id`, `user.email`, `user.created_at` | Confirmed all required user attributes are loaded prior to expunge | Verified in Review |

---

## 14. EXPECTED EVIDENCE AND ACCEPTANCE CRITERIA

Upon future authorized execution, the test suite will be evaluated against the following acceptance criteria:

1. **Test Suite Execution Command:**
   ```bash
   pytest tests/test_backend.py -v -k "TestPhase44B"
   ```
2. **Expected Pass Count:**
   - Dedicated Phase 4.4-B Tests: **37 passed, 0 failed, 0 errors**
   - Combined Full Suite: **260 passed, 0 failed, 0 errors** (223 baseline + 37 new)
3. **Deterministic Execution:** Zero test failures or flakiness across 5 consecutive test runs.
4. **Header Compliance:**
   - 503 responses emit `Retry-After: 5` (admission saturation) or `Retry-After: 30` (dual-engine failure).
   - 429 responses emit `Retry-After: <int>` $\ge 1$.
5. **Security Verification:** Zero bcrypt password hash computations observed during rejected registration attempts.
6. **Zero Regressions:** Zero modifications to Phase 3 detection files or baseline test expectations.

---

## 15. FINAL IMPLEMENTATION-READINESS ASSESSMENT

### 15.1 Architectural Verdict
The Phase 4.4-B Dedicated Test Implementation Specification is **COMPLETE, TECHNICALLY SOUND, AND 100% IMPLEMENTATION-READY**.

All 12 runtime verification areas from Revision 14 Section G, all 17 proxy parsing cases, the RISK-02 IPv6 edge case, database pool configuration validation, and regression safeguards are fully mapped to deterministic, measurable test specifications with verified mock patch targets.

### 15.2 Mandatory Read-Only Affirmation
- **NO application files were modified.**
- **NO test files were modified.**
- **NO tests were executed.**
- **NO Git operations were performed.**
- **All 9 modified tracked files and 30 untracked files remain strictly preserved.**

---

**PHASE 4.4-B DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 1 COMPLETE. AWAITING USER REVIEW AND EXPLICIT IMPLEMENTATION AUTHORIZATION.**
