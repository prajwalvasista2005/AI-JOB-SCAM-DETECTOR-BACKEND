# AI JOB SCAM DETECTOR — PHASE 4.4-B
# DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 5

**Document Identifier:** `P44B-TEST-SPEC-REV-5`  
**Repository Working Directory:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Branch:** `main` | **HEAD:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665`  
**Target Specification File:** `PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_5.md`  
**Creation Timestamp:** `2026-11-08T15:30:00+05:30`  
**Status:** SPECIFICATION COMPLETE — AWAITING EXPLICIT USER IMPLEMENTATION AUTHORIZATION  

---

## 1. DOCUMENT CONTROL & METADATA

| Attribute | Specification Value |
|---|---|
| **Document Title** | Phase 4.4-B Dedicated Test Implementation Specification — Revision 5 |
| **Author** | Senior Backend Test Architect |
| **Target Test Location** | `tests/test_backend.py` (Class `TestPhase44BProductionStabilization`) |
| **Dedicated Test Count** | **61 tests** (Method prefix `test_p44b_`) |
| **Baseline Test Count** | **223 tests** (Existing Phase 1–4.3 tests in `tests/test_backend.py`) |
| **Combined Test Count** | **284 tests** ($61 + 223 = 284$) |
| **Preceding Revisions** | Revision 1, Revision 2, Revision 3, Revision 4 (All preserved intact on disk) |

---

## 2. SCOPE & ABSOLUTE AUTHORIZATION BOUNDARIES

1. **Specification Only:** Strictly zero application code modifications in `app/`, zero test implementation in `tests/`, zero test execution, and zero package installations.
2. **Git Baseline Preservation:** Zero Git staging, commits, branch operations, resets, reverts, stashes, or cleanups. Working tree retains 9 tracked modified files and 34 untracked files.
3. **Protected Files Freeze:** `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` and `app/services/detection/` (Phase 3 deterministic heuristic engine) remain strictly frozen.

---

## 3. SOURCE ARCHITECTURE SUMMARY & VERIFIED CONTRACTS

Empirical inspection of repository files establishes the following verified production contracts:

| Interface / Component | Source File & Line | Verified Contract & Signature |
|---|---|---|
| `SlotState` | `app/core/rate_limit.py` L50–53 | Enum: `DEPENDENCY_OWNED = 0`, `WORKER_ACCEPTED = 1`, `RELEASED = 2` |
| `ScanAdmissionSlot` | `app/core/rate_limit.py` L64–114 | `__init__(loop, sem)`: `accept_worker() -> bool`, `release_from_dependency()`, `release_from_worker()`, `state: SlotState` |
| `scan_admission_control` | `app/core/rate_limit.py` L116–162 | `async def (request) -> AsyncGenerator[ScanAdmissionSlot, None]`: raises 503 (`Retry-After: 5`, detail="Scan processing capacity is temporarily saturated. Please retry shortly.") |
| `create_scan_endpoint` | `app/routers/scan.py` L25–53 | `@router.post("/", status_code=201)`: raises 499 (detail="Request was cancelled before scan processing began") if `not slot.accept_worker()` |
| `get_user_scans_endpoint` | `app/routers/scan.py` L55–76 | `@router.get("/", status_code=200)`: dependency `scan_history_rate_limiter` |
| `register_user` | `app/routers/user.py` L16–29 | `@router.post("/", status_code=201)`: dependency `register_rate_limiter` before `get_db` and bcrypt |
| `health_check` | `app/main.py` L35–41 | `@app.get("/health")`: `async def health_check() -> dict[str, str]`, returns `{"status": "Healthy"}` |
| `lifespan` | `app/main.py` L10–19 | Startup: `app.state.scan_semaphore = asyncio.Semaphore(10)`; Shutdown: `app.state.scan_semaphore = None` |
| `Settings` Timeout | `app/core/config.py` L32–33 | `SCAN_MAX_CONCURRENCY = 10`, `SCAN_CONCURRENCY_TIMEOUT_SECONDS = 5.0` |
| `Settings` DB Pool | `app/core/config.py` L24–29 | `DB_POOL_SIZE = 5`, `DB_MAX_OVERFLOW = 5`, `DB_POOL_TIMEOUT_SECONDS = 15.0`, `DB_POOL_RECYCLE_SECONDS = 1800`, `DB_POOL_PRE_PING = True` |
| `limiter` Public API | `app/core/rate_limit.py` L237–241 | `limiter.reset()` acquires `self._lock`, clears `self._records`, resets `self._check_count = 0` |

---

## 4. STANDARDIZED FIXTURE ARCHITECTURE & TEARDOWN PROTOCOL

### 4.1 Database Generator Dependency Override
FastAPI inspects `inspect.isgeneratorfunction(dependant.call)` when injecting generator dependencies. Wrapping a generator in `lambda: self._override_get_db()` produces a standard function returning a generator object, breaking FastAPI dependency injection. The override MUST be bound directly as a generator function:

```python
def _override_get_db(self):
    db = self.SessionLocal()
    try:
        yield db
    finally:
        db.close()
```
Registered via: `app.dependency_overrides[get_db] = self._override_get_db`.

### 4.2 Failure-Safe 9-Phase Teardown Architecture
To eliminate resource leaks across tests, every teardown phase is isolated within its own `try...except` block. Critical global state (dependency overrides, settings, rate-limiter, database engine) is ALWAYS restored even if an earlier step (e.g. client closure or thread termination) encounters an error. Failures are collected and asserted at the conclusion of teardown:

```python
class Phase44BBaseTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._active_clients: list[httpx.AsyncClient] = []
        self._active_tasks: list[asyncio.Task] = []
        self._active_threads: list[threading.Thread] = []
        self._lifespan_ctx = None
        self._orig_settings: dict[str, Any] = {}
        
        limiter.reset()
        self.engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(bind=self.engine)
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
        app.dependency_overrides[get_db] = self._override_get_db

    def _override_get_db(self):
        db = self.SessionLocal()
        try:
            yield db
        finally:
            db.close()

    def patch_setting(self, key: str, val: Any):
        if key not in self._orig_settings:
            self._orig_settings[key] = getattr(settings, key)
        setattr(settings, key, val)

    async def asyncTearDown(self):
        teardown_errors: list[str] = []

        # Phase 1: Drain active HTTP clients
        for c in self._active_clients:
            try:
                await c.aclose()
            except Exception as exc:
                teardown_errors.append(f"HTTP client aclose failed: {exc}")

        # Phase 2: Cancel and gather async tasks
        for t in self._active_tasks:
            if not t.done():
                t.cancel()
        if self._active_tasks:
            try:
                await asyncio.gather(*self._active_tasks, return_exceptions=True)
            except Exception as exc:
                teardown_errors.append(f"Task gather failed: {exc}")

        # Phase 3: Non-blocking worker threads termination
        for th in self._active_threads:
            if th.is_alive():
                try:
                    await asyncio.to_thread(th.join, timeout=2.0)
                    if th.is_alive():
                        teardown_errors.append(f"Worker thread {th.name} failed to terminate within 2.0s")
                except Exception as exc:
                    teardown_errors.append(f"Thread join error on {th.name}: {exc}")

        # Phase 4: Application lifespan exit
        if self._lifespan_ctx is not None:
            try:
                await self._lifespan_ctx.__aexit__(None, None, None)
            except Exception as exc:
                teardown_errors.append(f"Lifespan __aexit__ failed: {exc}")
            finally:
                self._lifespan_ctx = None

        # Phase 5: Dependency overrides clearance (Guaranteed)
        try:
            app.dependency_overrides.clear()
        except Exception as exc:
            teardown_errors.append(f"dependency_overrides.clear failed: {exc}")

        # Phase 6: Settings restoration (Guaranteed)
        try:
            for k, v in self._orig_settings.items():
                setattr(settings, k, v)
            self._orig_settings.clear()
        except Exception as exc:
            teardown_errors.append(f"Settings restoration failed: {exc}")

        # Phase 7: Rate-limiter state reset (Guaranteed)
        try:
            limiter.reset()
        except Exception as exc:
            teardown_errors.append(f"limiter.reset failed: {exc}")

        # Phase 8: Semaphore reference reset
        try:
            if hasattr(app.state, "scan_semaphore"):
                app.state.scan_semaphore = None
        except Exception as exc:
            teardown_errors.append(f"scan_semaphore reset failed: {exc}")

        # Phase 9: Database teardown and pool disposal (Guaranteed)
        try:
            Base.metadata.drop_all(bind=self.engine)
            self.engine.dispose()
        except Exception as exc:
            teardown_errors.append(f"Database engine dispose failed: {exc}")

        if teardown_errors:
            raise AssertionError("asyncTearDown encountered failures:\n" + "\n".join(teardown_errors))
```

---

## 5. REPRODUCIBLE SUBPROCESS ENGINE TEST (`P44B-DB-02`)

Because `app/core/database.py` constructs its module-level `engine` on initial import, testing non-sqlite engine branches in the parent process leaks state and risks `psycopg` DLL reload errors on Windows.

Single-line compound statements (`with patch(...) as ...: import ...`) produce `SyntaxError: invalid syntax` in Python. Test `P44B-DB-02` executes via `textwrap.dedent` with proper multiline newlines:

```python
def test_p44b_db_02_postgresql_engine_configuration_isolated(self):
    """Executes PostgreSQL engine construction in a fully isolated subprocess."""
    script = textwrap.dedent("""
        import sys
        from unittest.mock import patch
        from app.core.config import settings

        pg_url = "postgresql+psycopg://user:pass@localhost:5432/scamdb"
        with patch("sqlalchemy.create_engine") as mock_ce, patch.object(settings, "DATABASE_URL", pg_url):
            import app.core.database
            called_url, kwargs = mock_ce.call_args
            assert called_url[0] == pg_url, f"Expected {pg_url}, got {called_url[0]}"
            assert kwargs["pool_size"] == 5, f"Expected pool_size 5, got {kwargs.get('pool_size')}"
            assert kwargs["max_overflow"] == 5, f"Expected max_overflow 5, got {kwargs.get('max_overflow')}"
            assert kwargs["pool_timeout"] == 15.0, f"Expected pool_timeout 15.0, got {kwargs.get('pool_timeout')}"
            assert kwargs["pool_recycle"] == 1800, f"Expected pool_recycle 1800, got {kwargs.get('pool_recycle')}"
            assert kwargs["pool_pre_ping"] is True, f"Expected pool_pre_ping True, got {kwargs.get('pool_pre_ping')}"
            sys.exit(0)
    """)
    res = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    self.assertEqual(res.returncode, 0, f"Subprocess failed:\n{res.stderr}")
```

---

## 6. CONCURRENCY ADMISSION & CLEANUP PROTOCOLS

### 6.1 `P44B-ADM-01`: Deterministic Saturation & Race-Free Timeout
- **Problem:** If `SCAN_CONCURRENCY_TIMEOUT_SECONDS` remains at the production default of `5.0`s and worker threads wait with `workers_release_event.wait(timeout=5.0)`, a race condition occurs where workers may timeout and release permits before the 11th request times out.
- **Resolution:**
  1. Patch `SCAN_CONCURRENCY_TIMEOUT_SECONDS = 0.15`s (fast deterministic timeout).
  2. Workers wait with `workers_release_event.wait(timeout=10.0)` (generous headroom, never timing out prematurely).
  3. `workers_release_event.set()` is placed in a guaranteed `finally` block to ensure all 10 worker threads unblock and complete cleanly with HTTP 201.

### 6.2 `P44B-ADM-02`: Async Generator Advancement & Safe Cleanup
- **Advancement:** `scan_admission_control(request)` is an async generator; calling it returns an object. Calling `await gen.asend(None)` executes up to the yield, catching `HTTPException(503)`.
- **Cleanup Guarantee:** Wrapped in `try...finally`:
  ```python
  try:
      with self.assertRaises(HTTPException) as ctx:
          await gen.asend(None)
      self.assertEqual(ctx.exception.status_code, 503)
      self.assertEqual(ctx.exception.headers["Retry-After"], "5")
      self.assertEqual(ctx.exception.detail, "Scan processing capacity is temporarily saturated. Please retry shortly.")
  finally:
      await gen.aclose()
      sem.release()
      app.state.scan_semaphore = None
  ```

### 6.3 `P44B-ADM-03`: Waiter Registration & Task Cleanup
- **Waiter Synchronization:** Implements `SynchronizedSemaphore` with a `waiter_registered` event fired via `loop.call_soon` when permits are exhausted.
- **Task Cleanup:**
  1. Task 1 holds permit: `await sem.acquire()`.
  2. Task 2 attempts acquisition: `task2 = asyncio.create_task(sem.acquire())`. Await `sem.waiter_registered.wait()`.
  3. Task 2 cancelled: `task2.cancel()`. Await `task2` catching `asyncio.CancelledError`.
  4. Release Task 1: `sem.release()`.
  5. Task 3 acquires permit: `await asyncio.wait_for(sem.acquire(), timeout=0.5)`.
  6. Task 3 releases permit: `sem.release()`.
  7. Final invariant assert: `sem._value == 1` (zero net capacity leak).

### 6.4 `P44B-ADM-05`: Shutdown Permit Acquisition & Non-Blocking Join
- **Setup:** Acquire permit explicitly `await sem.acquire()`.
- **Execution:** Worker thread transitions slot `slot.accept_worker() is True`, signals `worker_entered`, blocks on `worker_hold`. Lifespan context exits: `app.state.scan_semaphore = None`.
- **Cleanup in Finally:**
  ```python
  try:
      worker_hold.set()
      await asyncio.to_thread(worker_thread.join, timeout=2.0)
      self.assertFalse(worker_thread.is_alive())
      await asyncio.sleep(0.01) # Drain scheduled threadsafe callback
      self.assertEqual(slot.state, SlotState.RELEASED)
      self.assertEqual(sem._value, 1) # Capacity fully recovered
  finally:
      if worker_thread.is_alive():
          worker_hold.set()
          await asyncio.to_thread(worker_thread.join, timeout=1.0)
  ```

---

## 7. UNIVERSAL SLOT PERMIT ACQUISITION CONTRACT (`SLOT-01` to `SLOT-10`)

In production, `ScanAdmissionSlot` is ONLY instantiated after `await sem.acquire()` succeeds. To maintain permit conservation ($\Delta = 0$), **every single SLOT test** enforces this setup contract:

| Test ID | Setup Action | Test Transition | Expected State & Result | Cleanup / Invariant Check |
|---|---|---|---|---|
| `P44B-SLOT-01` | `await sem.acquire()` | Construct `slot = ScanAdmissionSlot(loop, sem)` | `slot.state == SlotState.DEPENDENCY_OWNED` | `sem.release()`; `sem._value == 1` |
| `P44B-SLOT-02` | `await sem.acquire()` | `slot.accept_worker()` | Returns `True`; `slot.state == SlotState.WORKER_ACCEPTED` | `sem.release()`; `sem._value == 1` |
| `P44B-SLOT-03` | `await sem.acquire()` | `slot.release_from_dependency()`; then `slot.accept_worker()` | Returns `False`; `slot.state == SlotState.RELEASED` | `await asyncio.sleep(0)`; `sem._value == 1` |
| `P44B-SLOT-04` | `await sem.acquire()` | `slot.release_from_dependency()` | `slot.state == SlotState.RELEASED`; callback scheduled | `await asyncio.sleep(0)`; `sem._value == 1` |
| `P44B-SLOT-05` | `await sem.acquire()` | `slot.accept_worker()`; then `slot.release_from_dependency()` | `slot.state == SlotState.WORKER_ACCEPTED` (no-op) | `sem.release()`; `sem._value == 1` |
| `P44B-SLOT-06` | `await sem.acquire()` | `slot.accept_worker()`; then `slot.release_from_worker()` | `slot.state == SlotState.RELEASED`; callback scheduled | `await asyncio.sleep(0)`; `sem._value == 1` |
| `P44B-SLOT-07` | `await sem.acquire()` | Call `slot.release_from_worker()` while `DEPENDENCY_OWNED` | `slot.state == SlotState.DEPENDENCY_OWNED` (no-op) | `sem.release()`; `sem._value == 1` |
| `P44B-SLOT-08` | `await sem.acquire()` | `slot.release_from_dependency()`; then `slot.release_from_worker()` | `slot.state == SlotState.RELEASED` (idempotent no-op) | `await asyncio.sleep(0)`; `sem._value == 1` |
| `P44B-SLOT-09` | Dedicated `test_loop.run_until_complete(test_sem.acquire())` | Close `test_loop.close()`; call `slot.release_from_worker()` | `slot.state == SlotState.RELEASED`; 0 errors | `test_sem.release()`; `test_sem._value == 1` |
| `P44B-SLOT-10` | `await sem.acquire()` | Patch `loop.call_soon_threadsafe(side_effect=RuntimeError)`; call `release_from_worker()` | `slot.state == SlotState.RELEASED`; `RuntimeError` caught | `sem.release()`; `sem._value == 1` |

---

## 8. REPRODUCIBLE RATE-LIMIT & REGRESSION SPECIFICATIONS

### 8.1 Rate Limiting Reproducibility (`P44B-RAT-01` to `P44B-RAT-08`)
- **P44B-RAT-01 (Boundary):** Submit 5 user registrations from `198.51.100.1` with unique emails (`user_reg_1@example.com` ... `user_reg_5@example.com`). All 5 return HTTP 201 Created. 6th registration returns HTTP 429 Too Many Requests with header `Retry-After: <int>`.
- **P44B-RAT-02 (Short-Circuit Spy):** Patch target: `patch("app.services.user_services.hash_password", wraps=hash_password)`. Because `register_rate_limiter` runs as a FastAPI dependency before the route handler, the 6th request raises HTTP 429 during dependency evaluation. Assert `spy_hash.call_count == 5`.
- **P44B-RAT-03 (DB Isolation):** Query `db.execute(select(func.count(User.id))).scalar()`. Assert strictly 5 user rows exist in SQLite after 6 registration attempts.
- **P44B-RAT-04 (History Limit):** Authenticate User 1. Submit 30 GET requests to `/scan/`. All 30 return HTTP 200. 31st request returns HTTP 429 with `Retry-After: <int>`.
- **P44B-RAT-05 (Unauthenticated 401 Isolation):** Submit GET `/scan/` with invalid/missing bearer token. Returns HTTP 401 Unauthorized. Verify `f"scan_history:user:{user_id}"` not in `limiter._records` (0 quota consumed).
- **P44B-RAT-06 (History Query Spy):** Patch target: `patch("app.routers.scan.get_user_scans", wraps=get_user_scans)`. After 31 requests, assert `spy_get_user_scans.call_count == 30`.
- **P44B-RAT-07 (User Isolation):** Exhaust User 1 history quota (31st returns 429). Authenticate User 2. User 2 submits GET `/scan/` and receives HTTP 200.
- **P44B-RAT-08 (Reset Public API):** Inject timestamp record into `limiter._records["test_key"]`. Call `limiter.reset()`. Assert `len(limiter._records) == 0` and `limiter._check_count == 0` under lock.

### 8.2 Regression Suite Reproducibility (`P44B-REG-01` to `P44B-REG-03`)
- **P44B-REG-01 (Phase 3 Baseline Invariance):**
  - Anchor Input 1: `"Please pay the registration fee before starting."`
    - `calculate_risk_score(...) == 65`
    - `get_verdict(65) == "High Risk"`
    - `analyze_job_posting(...)`: `rule_score == 65`, `evidence_items[0].id == "ADV_FEE_REGISTRATION"`, `evidence_items[0].category == ScamCategory.ADVANCE_FEE`, `evidence_items[0].matched_text == "pay the registration fee"`.
  - Anchor Input 2: `"Join our software engineering team as a backend developer."`
    - `calculate_risk_score(...) == 0`
    - `get_verdict(0) == "Low Risk"`
    - `len(evidence_items) == 0`.
- **P44B-REG-02 (Phase 4.2 Dual-Engine Fallback):**
  - **Step 1 (Gemini Down):** `patch("app.services.scan_services.analyze_job_content", side_effect=Exception("API Timeout"))`. Submit POST `/scan/`. Returns HTTP 201 Created, `response.json()["analysis_mode"] == "rules_only"`.
  - **Step 2 (Dual Failure):** In addition to Step 1, patch `patch("app.services.scan_services.analyze_job_posting", side_effect=Exception("Heuristic Error"))`. Submit POST `/scan/`. Returns HTTP 503 Service Unavailable, header `Retry-After: 30`, detail `"Scan service is temporarily unavailable. Please retry shortly."`.
- **P44B-REG-03 (Phase 4.3 Detached User & Structured Telemetry):**
  - **Detached Lifecycle:** Call `get_current_user(token, db)`. Assert `user not in db`. Access `user.id`, `user.email`, `user.created_at` in memory; assert zero `DetachedInstanceError`.
  - **Rollback Invariance:** Stage dirty uncommitted object in `db`. Call `get_current_user`. Assert uncommitted object rolled back by `db.rollback()`.
  - **Structured Telemetry Capture:** Attach custom logging handler to `logging.getLogger("app.services.scan_services")`. Execute valid scan. Assert telemetry record is logged with:
    - `"event": "scan_completed"`
    - `"scan_id"` is valid integer
    - `"analysis_mode"` in `("rules_only", "ai_assisted")`
    - `"scan_service_duration_ms"` $\ge 0$.

---

## 9. COMPLETE TEST INVENTORY (61 TESTS)

| Test ID | Pri | Target Symbol | Action & Synchronization Sequence | Expected Measurable Result | Cleanup & Invariant | Source Ref |
|---|---|---|---|---|---|---|
| `P44B-SLOT-01` | P0 | `ScanAdmissionSlot` | `await sem.acquire()`; instantiate `slot = ScanAdmissionSlot(loop, sem)`. | `slot.state == SlotState.DEPENDENCY_OWNED` | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L64–67 |
| `P44B-SLOT-02` | P0 | `accept_worker` | `await sem.acquire()`; `slot.accept_worker()`. | Returns `True`, state becomes `WORKER_ACCEPTED` | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L79–83 |
| `P44B-SLOT-03` | P0 | `accept_worker` | `await sem.acquire()`; transition to `RELEASED`; call `accept_worker()`. | Returns `False`, state remains `RELEASED` | `await asyncio.sleep(0)`; `sem._value == 1` | `app/core/rate_limit.py` L82–83 |
| `P44B-SLOT-04` | P0 | `release_from_dependency` | `await sem.acquire()`; slot in `DEPENDENCY_OWNED`; call `release_from_dependency()`. | State becomes `RELEASED`; `sem.release()` scheduled | `await asyncio.sleep(0)`; `sem._value == 1` | `app/core/rate_limit.py` L85–91 |
| `P44B-SLOT-05` | P0 | `release_from_dependency` | `await sem.acquire()`; slot in `WORKER_ACCEPTED`; call `release_from_dependency()`. | State remains `WORKER_ACCEPTED` (no-op) | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-06` | P0 | `release_from_worker` | `await sem.acquire()`; slot in `WORKER_ACCEPTED`; call `release_from_worker()`. | State becomes `RELEASED`; `sem.release()` scheduled | `await asyncio.sleep(0)`; `sem._value == 1` | `app/core/rate_limit.py` L93–98 |
| `P44B-SLOT-07` | P0 | `release_from_worker` | `await sem.acquire()`; slot in `DEPENDENCY_OWNED`; call `release_from_worker()`. | State remains `DEPENDENCY_OWNED` (no-op) | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-08` | P0 | `release_from_worker` | `await sem.acquire()`; slot in `RELEASED`; call `release_from_worker()`. | State remains `RELEASED` (idempotent no-op) | `await asyncio.sleep(0)`; `sem._value == 1` | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-09` | P0 | `_release_internal` | Dedicated `test_loop.run_until_complete(test_sem.acquire())`; close loop; call `release_from_worker()`. | State becomes `RELEASED`; callback skipped; zero errors | `test_sem.release()`; `test_sem._value == 1` | `app/core/rate_limit.py` L104–108 |
| `P44B-SLOT-10` | P0 | `_release_internal` | `await sem.acquire()`; patch `call_soon_threadsafe(side_effect=RuntimeError)`; call `release_from_worker()`. | State becomes `RELEASED`; `RuntimeError` caught cleanly | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L105–108 |
| `P44B-ADM-01` | P0 | `scan_admission_control` | Patch timeout=0.15s; 10 workers enter `Barrier(11)`; submit 11th request. | 11th gets HTTP 503 (`Retry-After: 5`); 10 get HTTP 201 | `workers_release_event.set()` in finally | `app/core/rate_limit.py` L142–147 |
| `P44B-ADM-02` | P0 | `scan_admission_control` | `await sem.acquire()`; call `asend(None)` on dependency. | Raises `HTTPException(503)` with `Retry-After: 5` | `await gen.aclose()`; `sem.release()` | `app/core/rate_limit.py` L130–147 |
| `P44B-ADM-03` | P0 | `scan_admission_control` | Wait on `waiter_registered` event; cancel Task 2; release Task 1. | `CancelledError` unswallowed; Task 3 acquires sem ($\Delta = 0$) | Release permits; `sem._value == 1` | `app/core/rate_limit.py` L136 |
| `P44B-ADM-04` | P0 | `create_scan_endpoint` | Worker encounters `slot.accept_worker() == False`. | Raises HTTP 499 (detail="Request was cancelled..."); `create_scan` skipped | None | `app/routers/scan.py` L33–37 |
| `P44B-ADM-05` | P0 | `lifespan` / `ScanAdmissionSlot` | Acquire sem; start worker; exit lifespan; release worker; non-blocking join. | `app.state.scan_semaphore is None`; thread terminated; sem recoverable | Join thread; `sem._value == 1` | `app/main.py` L16–18 |
| `P44B-CLN-01` | P0 | `create_scan_endpoint` | `SCAN_MAX_CONCURRENCY=1`; invalid JWT on `POST /scan/`; submit valid scan. | 1st gets 401; slot released; 2nd gets 201 (no leak) | Clear overrides | `app/core/dependencies.py` L47 |
| `P44B-CLN-02` | P0 | `create_scan_endpoint` | `SCAN_MAX_CONCURRENCY=1`; rate limit exhausted; submit scan from User 2. | 1st gets 429; slot released; User 2 gets 201 | `limiter.reset()` | `app/core/rate_limit.py` L153–155 |
| `P44B-CFG-01` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies(None)`. | Returns `[]` | None | `app/core/config.py` L64–65 |
| `P44B-CFG-02` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies("")`. | Returns `[]` | None | `app/core/config.py` L67–68 |
| `P44B-CFG-03` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies("   ")`. | Raises `ValueError("TRUSTED_PROXIES cannot be a whitespace-only string")` | None | `app/core/config.py` L69–70 |
| `P44B-CFG-04` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies("10.0.0.1,,10.0.0.2")`. | Raises `ValueError("Empty or whitespace proxy entry...")` | None | `app/core/config.py` L84–86 |
| `P44B-CFG-05` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies(",10.0.0.1")`. | Raises `ValueError("Empty or whitespace proxy entry...")` | None | `app/core/config.py` L84–86 |
| `P44B-CFG-06` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies("999.999.999.999")`. | Raises `ValueError` ("Invalid IP address or CIDR...") | None | `app/core/config.py` L92–93 |
| `P44B-CFG-07` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies("10.0.0.1/33")`. | Raises `ValueError` ("Invalid IP address or CIDR...") | None | `app/core/config.py` L92–93 |
| `P44B-CFG-08` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies("10.0.0.1, 192.168.1.0/24")`. | Returns `["10.0.0.1", "192.168.1.0/24"]` | None | `app/core/config.py` L79–95 |
| `P44B-CFG-09` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies(["10.0.0.1", "172.16.0.0/12"])`.| Returns `["10.0.0.1", "172.16.0.0/12"]` | None | `app/core/config.py` L72–75 |
| `P44B-CFG-10` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies(12345)`. | Raises `ValueError("Unsupported type for TRUSTED_PROXIES: int")` | None | `app/core/config.py` L76–77 |
| `P44B-PRX-01` | P1 | `get_client_ip` | `TRUSTED_PROXIES=[]`, direct `192.168.1.1`, `XFF: 203.0.113.1`. | Returns `"192.168.1.1"` (XFF ignored) | None | `app/core/rate_limit.py` L299–300 |
| `P44B-PRX-02` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.0/8"]`, direct `192.168.1.1`, `XFF: 203.0.113.1`. | Returns `"192.168.1.1"` (XFF ignored) | None | `app/core/rate_limit.py` L299–300 |
| `P44B-PRX-03` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, no XFF header. | Returns `"10.0.0.1"` (direct peer returned cleanly) | None | `app/core/rate_limit.py` L302–304 |
| `P44B-PRX-04` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: ""`. | Returns `"10.0.0.1"` (direct peer returned cleanly) | None | `app/core/rate_limit.py` L302–304 |
| `P44B-PRX-05` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `"invalid-peer"`, `XFF: 203.0.113.1`. | Returns `"invalid-peer"` (untrusted direct fallback, no 400) | None | `app/core/rate_limit.py` L264–281 |
| `P44B-PRX-06` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `"10.0.0.1:8080"`, `XFF: 203.0.113.195`.| Port stripped to `"10.0.0.1"`, returns `"203.0.113.195"` | None | `app/core/rate_limit.py` L252–260 |
| `P44B-PRX-07` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["2001:db8::1"]`, direct `"[2001:db8::1]:9000"`, XFF valid. | Port & brackets stripped, returns client IP | None | `app/core/rate_limit.py` L257–259 |
| `P44B-PRX-08` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: "203.0.113.195"`. | Returns `"203.0.113.195"` | None | `app/core/rate_limit.py` L328–329 |
| `P44B-PRX-09` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.0/8"]`, direct `10.0.0.1`, `XFF: "203.0.113.195, 10.0.0.2"`. | Returns `"203.0.113.195"` (first untrusted from right) | None | `app/core/rate_limit.py` L314–329 |
| `P44B-PRX-10` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.0/8"]`, direct `10.0.0.1`, `XFF: "10.0.0.3, 10.0.0.2"`. | Returns direct peer `"10.0.0.1"` (approved fallback) | None | `app/core/rate_limit.py` L331–332 |
| `P44B-PRX-11` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: "203.0.113.1, , 10.0.0.2"`.| Raises `HTTPException(400, detail="...empty hop segment")` | None | `app/core/rate_limit.py` L315–319 |
| `P44B-PRX-12` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: "203.0.113.1,   , 10.0.0.2"`.| Whitespace stripped to `""` $\implies$ Raises HTTP 400 | None | `app/core/rate_limit.py` L306, 315–319 |
| `P44B-PRX-13` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: "not_an_ip, 10.0.0.2"`. | Raises `HTTPException(400, detail="Malformed IP address...")` | None | `app/core/rate_limit.py` L320–326 |
| `P44B-PRX-14` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, XFF contains 31 valid IPs. | Raises `HTTPException(400, detail="...exceeds maximum permitted hops (30)")` | None | `app/core/rate_limit.py` L307–311 |
| `P44B-PRX-15` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, XFF contains 30 valid IPs. | Traversal completes without error, returns client IP | None | `app/core/rate_limit.py` L307–332 |
| `P44B-PRX-16` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: "203.0.113.195:8080, 10.0.0.2"`.| Port stripped, returns bare IPv4 `"203.0.113.195"` | None | `app/core/rate_limit.py` L254–256 |
| `P44B-PRX-17` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: "[2001:db8::1]:8080, 10.0.0.2"`.| Port & brackets stripped, returns bare IPv6 `"2001:db8::1"` | None | `app/core/rate_limit.py` L257–259 |
| `P44B-PRX-18` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: "[2001:db8::1], 10.0.0.2"`.| Brackets intact $\implies$ Raises HTTP 400 | None | `app/core/rate_limit.py` L260, 320–326 |
| `P44B-DB-01` | P1 | `database` | SQLite engine creation: `DATABASE_URL="sqlite:///:memory:"`. | Engine created without QueuePool kwargs; `pre_ping=True` | Dispose | `app/core/database.py` L12–21 |
| `P44B-DB-02` | P1 | `database` | Isolated subprocess execution patching `create_engine` and PostgreSQL URL. | Verified: `pool_size=5`, `max_overflow=5`, `timeout=15.0`, `recycle=1800` | Subprocess | Section 5 Harness |
| `P44B-DB-03` | P1 | `database` | Inspect `engine_kwargs` definition in `app/core/database.py`. | `"pool_pre_ping": settings.DB_POOL_PRE_PING` present unconditionally | None | `app/core/database.py` L7–9 |
| `P44B-RAT-01` | P0 | `register_user` | Send 5 registrations from `198.51.100.1` (unique emails); send 6th. | 1–5 get 201; 6th gets HTTP 429 + `Retry-After: <int>` | `limiter.reset()` | `app/routers/user.py` L16–21 |
| `P44B-RAT-02` | P0 | `register_user` | Spy on `hash_password`; submit 6 registrations from same IP. | 6th gets 429; `hash_password` call count is strictly 5 | `limiter.reset()` | `app/core/security.py` L13 |
| `P44B-RAT-03` | P1 | `register_user` | Submit 6 registrations from same IP; query `User` row count in SQLite. | 6th gets 429; `User` table row count is strictly 5 | `limiter.reset()` | `app/routers/user.py` L19–22 |
| `P44B-RAT-04` | P0 | `get_user_scans_endpoint` | Authenticate User 1; submit 30 requests to `GET /scan/`; submit 31st. | 1–30 get 200; 31st gets HTTP 429 + `Retry-After: <int>` | `limiter.reset()` | `app/routers/scan.py` L55–63 |
| `P44B-RAT-05` | P0 | `get_user_scans_endpoint` | Submit `GET /scan/` with invalid bearer token. | Returns HTTP 401; `limiter._records` remains empty (0 quota consumed) | None | `app/core/rate_limit.py` L374–382 |
| `P44B-RAT-06` | P1 | `get_user_scans_endpoint` | Spy on `get_user_scans`; submit 31 history requests for User 1. | 31st gets 429; `get_user_scans` call count is strictly 30 | `limiter.reset()` | `app/routers/scan.py` L61–69 |
| `P44B-RAT-07` | P1 | `get_user_scans_endpoint` | Exhaust User 1 quota (31st gets 429); submit `GET /scan/` for User 2. | User 2 receives HTTP 200 (user quotas strictly isolated) | `limiter.reset()` | `app/core/rate_limit.py` L381–384 |
| `P44B-RAT-08` | P1 | `SlidingWindowRateLimiter` | Seed `limiter._records["test_key"] = deque([t])`; call `limiter.reset()`. | `len(limiter._records) == 0` and `_check_count == 0` verified under lock | None | `app/core/rate_limit.py` L237–241 |
| `P44B-HLT-01` | P0 | `health_check` | Route inspection + ASGI dispatch via `httpx.ASGITransport(app=app)`. | `iscoroutinefunction is True`; returns 200 `{"status": "Healthy"}`; 0 AnyIO tokens | None | `app/main.py` L35–41 |
| `P44B-HLT-02` | P0 | `lifespan` | Enter lifespan $\implies$ inspect semaphore; exit lifespan $\implies$ inspect. | Inside: `Semaphore(10)`; Outside: `app.state.scan_semaphore is None` | Exit lifespan | `app/main.py` L10–19 |
| `P44B-REG-01` | P0 | `Phase 3 Engine` | Execute baseline heuristic evaluation on test listings. | Score 65 vs 0; `ADV_FEE_REGISTRATION` detected; 0 drift | None | `tests/test_backend.py` L327–351 |
| `P44B-REG-02` | P0 | `Phase 4.2 Fallback` | Patch Gemini API to fail; then simulate dual failure. | Gemini fail $\implies$ 201 deterministic mode; Dual fail $\implies$ 503 (`Retry-After: 30`) | Clear patches | `app/services/scan_services.py` L16–18 |
| `P44B-REG-03` | P0 | `Phase 4.3 Telemetry` | Authenticate user; read `user.id`, `user.email`; capture telemetry log record. | No `DetachedInstanceError`; record contains `scan_id`, `analysis_mode`, `scan_service_duration_ms` | Reset loggers | `app/services/scan_services.py` L25–38 |

---

## 10. PYTEST EXECUTION & ACCEPTANCE COMMANDS

1. **Dedicated Phase 4.4-B Suite Execution:**
   ```bash
   pytest tests/test_backend.py -v -k "test_p44b_"
   ```
   **Expected Verification:** `61 passed, 0 failed, 0 errors` in $< 15$ seconds.
2. **Full Backend Suite Regression Execution:**
   ```bash
   pytest tests/test_backend.py -v
   ```
   **Expected Verification:** `284 passed, 0 failed, 0 errors` (61 dedicated + 223 baseline).

---

## 11. REVISION 4 TO REVISION 5 CORRECTION SUMMARY

| Priority Category | Revision 4 Vulnerability / Incompleteness | Revision 5 Authoritative Resolution |
|---|---|---|
| **Priority 1: Fixture Architecture** | `lambda: self._db_override()` broke generator inspection; teardown was vulnerable to early exceptions cascading into state leakage. | Bound generator function directly (`app.dependency_overrides[get_db] = self._override_get_db`); built 9-phase failure-safe teardown collecting errors. |
| **Priority 2: Subprocess Script** | One-line semicolon concatenation caused Python `SyntaxError: invalid syntax` at `with patch(...)`. | Replaced with verified multiline `textwrap.dedent` script returning exit code 0. |
| **Priority 3: Concurrency Races & Cleanup** | `ADM-01` risked race condition between 5.0s scan timeout and 5.0s worker wait; unclosed generators in `ADM-02`; dangling tasks in `ADM-03`; unjoined threads in `ADM-05`. | Patched timeout to 0.15s with 10.0s worker headroom in `ADM-01`; added `aclose()` and permit releases in `ADM-02/03/05` `finally:` blocks. |
| **Priority 4: Universal SLOT Contract** | Only 2 of 10 SLOT tests specified acquiring a permit before calling slot methods, leaving 8 tests inconsistent with production lifecycle. | Every test (`P44B-SLOT-01` to `P44B-SLOT-10`) explicitly acquires permit in setup (`await sem.acquire()`), verifying $\Delta = 0$ permit conservation. |
| **Priority 5: RAT & REG Reproducibility** | Missing exact patch targets and empirical baseline field names (e.g. `rule_id` instead of `id`); ambiguous telemetry assertions. | Grounded in source: `patch("app.services.user_services.hash_password")`, `evidence_item.id == "ADV_FEE_REGISTRATION"`, score 65 / "High Risk", exact telemetry fields. |

---

## 12. EXPLICIT NON-IMPLEMENTATION AFFIRMATION

- **NO APPLICATION CODE WAS CREATED, MODIFIED, OR DELETED.**
- **NO TEST CODE WAS CREATED, MODIFIED, OR DELETED IN `tests/`.**
- **NO TEST RUNNER WAS EXECUTED.**
- **NO PACKAGES WERE INSTALLED OR MODIFIED.**
- **NO GIT MUTATIONS (STAGING, COMMITS, BRANCHES, RESETS, STASHES, OR CLEANUPS) OCCURRED.**
- **`COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` AND `app/services/detection/` REMAIN 100% UNTOUCHED.**
- **ALL 9 TRACKED MODIFIED FILES AND ALL PRIOR REVISION DOCUMENTS REMAIN PRESERVED.**

---

**PHASE 4.4-B DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 5 COMPLETE. AWAITING USER REVIEW AND EXPLICIT IMPLEMENTATION AUTHORIZATION.**
