# AI JOB SCAM DETECTOR — PHASE 4.4-B
# DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 10

**Document Identifier:** `P44B-TEST-SPEC-REV-10`  
**Repository Working Directory:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Branch:** `main` | **HEAD:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665`  
**Target Specification File:** `PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_10.md`  
**Creation Timestamp:** `2026-11-08T16:05:00+05:30`  
**Status:** SPECIFICATION COMPLETE — AWAITING EXPLICIT USER IMPLEMENTATION AUTHORIZATION  

---

## 1. DOCUMENT CONTROL & METADATA

| Attribute | Specification Value |
|---|---|
| **Document Title** | Phase 4.4-B Dedicated Test Implementation Specification — Revision 10 |
| **Author** | Senior Backend Test Architect |
| **Target Test Location** | `tests/test_backend.py` (Class `TestPhase44BProductionStabilization`) |
| **Target Runtime Scope** | CPython 3.10+ (Design and syntax aligned with Python 3.10 through 3.14 standard library semantics; full pytest execution pending authorization) |
| **Dedicated Test Count** | **61 tests** (Method prefix `test_p44b_`) |
| **Baseline Test Count** | **223 tests** (Existing Phase 1–4.3 tests in `tests/test_backend.py`) |
| **Combined Test Count** | **284 tests** ($61 + 223 = 284$) |
| **Preceding Revisions** | Revisions 1 through 9 (All preserved intact on disk) |

---

## 2. SCOPE & ABSOLUTE AUTHORIZATION BOUNDARIES

1. **Specification Only:** Strictly zero application code modifications in `app/`, zero test implementation in `tests/`, zero test execution, and zero package installations.
2. **Git Baseline Preservation:** Zero Git staging, commits, branch operations, resets, reverts, stashes, or cleanups. Working tree retains 9 tracked modified files and 39 untracked files.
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
| `lifespan` | `app/main.py` L10–19 | Startup: `app.state.scan_semaphore = asyncio.Semaphore(settings.SCAN_MAX_CONCURRENCY)`; Shutdown: `app.state.scan_semaphore = None` |
| `Settings` Timeout | `app/core/config.py` L32–33 | `SCAN_MAX_CONCURRENCY = 10`, `SCAN_CONCURRENCY_TIMEOUT_SECONDS = 5.0` |
| `Settings` DB Pool | `app/core/config.py` L24–29 | `DB_POOL_SIZE = 5`, `DB_MAX_OVERFLOW = 5`, `DB_POOL_TIMEOUT_SECONDS = 15.0`, `DB_POOL_RECYCLE_SECONDS = 1800`, `DB_POOL_PRE_PING = True` |
| `limiter` Public API | `app/core/rate_limit.py` L237–241 | `limiter.reset()` acquires `self._lock`, clears `self._records`, resets `self._check_count = 0` |

---

## 4. GENUINELY STATE-PRESERVING & DEADLOCK-FREE FIXTURE ARCHITECTURE

### 4.1 Genuinely Bounded Task Observation & Active-Work Safety Gates
1. **Genuinely Bounded Task Draining via `asyncio.wait`:**
   - Unlike `asyncio.wait_for(gather())` (which cancels and awaits cancellation completion, risking indefinite hangs if a task suppresses cancellation), teardown uses `asyncio.wait(all_tasks, timeout=2.0)`.
   - `asyncio.wait` returns strictly when the timeout expires, dividing tasks into `done` and `pending` sets without blocking indefinitely on uncooperative cancellation.
2. **Comprehensive Task Discovery (Registered + Loop-Spawned):**
   - Teardown discovers all tasks on the current running loop:
     `current = asyncio.current_task()`
     `all_loop_tasks = {t for t in asyncio.all_tasks() if t is not current}`
     `active_tasks = set(self._active_tasks) | all_loop_tasks`
   - Guarantees both explicitly registered test tasks and un-registered background tasks spawned by the application or framework are observed and drained.
3. **Safe Lifespan Handling on Surviving Work:**
   - If any `pending_tasks` or `alive_threads` survive the timeout, **application lifespan exit is aborted**. Shutting down the lifespan while background work is active would clear `app.state.scan_semaphore = None` and destroy underlying async primitives while tasks still reference them.
4. **Complete Active-Work Gate for Shared Database Resources:**
   - Teardown checks BOTH surviving worker threads AND surviving asynchronous tasks.
   - If ANY worker thread or task remains active: **database table drop (`drop_all`) and engine pool disposal (`dispose`) are ABORTED** to prevent access violations and memory corruption.
5. **Limiter Isolation Reset Definition:**
   - `limiter.reset()` is a destructive in-memory wipe (`self._records.clear()`, `self._check_count = 0`) specifically designed to ensure per-test rate-limiting isolation. It does not snapshot or restore pre-existing records.

### 4.2 Executable Fixture Base Class
```python
class Phase44BBaseTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._orig_dependency_overrides = dict(app.dependency_overrides)
        self._orig_settings: dict[str, Any] = {}
        self._orig_scan_semaphore = getattr(app.state, "scan_semaphore", None)
        self._active_clients: list[httpx.AsyncClient] = []
        self._active_tasks: list[asyncio.Task] = []
        self._active_threads: list[threading.Thread] = []
        self._thread_unblock_callbacks: list[Callable[[], None]] = []
        self._lifespan_ctx = None
        self.engine = None
        self.SessionLocal = None

        try:
            limiter.reset()
            # Initialize application lifespan so app.state.scan_semaphore is bound to test loop
            self._lifespan_ctx = lifespan(app)
            await self._lifespan_ctx.__aenter__()

            self.engine = create_engine(
                "sqlite:///:memory:",
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )
            Base.metadata.create_all(bind=self.engine)
            self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
            app.dependency_overrides[get_db] = self._override_get_db
        except BaseException as setup_exc:
            try:
                await self._safe_teardown()
            except Exception as teardown_exc:
                raise setup_exc from teardown_exc
            raise setup_exc

    def _override_get_db(self):
        db = self.SessionLocal()
        try:
            yield db
        finally:
            db.close()

    def register_client(self, client: httpx.AsyncClient) -> httpx.AsyncClient:
        self._active_clients.append(client)
        return client

    def register_task(self, task: asyncio.Task) -> asyncio.Task:
        self._active_tasks.append(task)
        return task

    def register_thread(self, thread: threading.Thread, unblock_callback: Callable[[], None] | None = None) -> threading.Thread:
        self._active_threads.append(thread)
        if unblock_callback is not None:
            self._thread_unblock_callbacks.append(unblock_callback)
        return thread

    def register_thread_unblock(self, callback: Callable[[], None]):
        self._thread_unblock_callbacks.append(callback)

    def patch_setting(self, key: str, val: Any):
        if key not in self._orig_settings:
            self._orig_settings[key] = getattr(settings, key)
        setattr(settings, key, val)

    async def asyncTearDown(self):
        await self._safe_teardown()

    async def _safe_teardown(self):
        teardown_errors: list[str] = []

        # -------------------------------------------------------------
        # Phase 1: Signal worker unblock callbacks FIRST (Deadlock Prevention)
        # -------------------------------------------------------------
        for unblock_cb in self._thread_unblock_callbacks:
            try:
                unblock_cb()
            except Exception as exc:
                teardown_errors.append(f"Worker unblock callback error: {exc}")

        # -------------------------------------------------------------
        # Phase 2: Genuinely Bounded Task Draining via asyncio.wait (Timeout: 2.0s)
        # -------------------------------------------------------------
        current_task = asyncio.current_task()
        all_loop_tasks = {t for t in asyncio.all_tasks() if t is not current_task}
        candidate_tasks = set(self._active_tasks) | all_loop_tasks

        for t in candidate_tasks:
            if not t.done():
                t.cancel()

        pending_tasks: set[asyncio.Task] = set()
        if candidate_tasks:
            try:
                done, pending_tasks = await asyncio.wait(candidate_tasks, timeout=2.0)
                if pending_tasks:
                    names = [t.get_name() for t in pending_tasks]
                    teardown_errors.append(f"Async tasks remained un-cancelled after 2.0s timeout: {names}")
            except Exception as exc:
                teardown_errors.append(f"asyncio.wait unexpected error: {exc}")

        # -------------------------------------------------------------
        # Phase 3: Drain active HTTP clients
        # -------------------------------------------------------------
        for c in self._active_clients:
            try:
                await c.aclose()
            except Exception as exc:
                teardown_errors.append(f"HTTP client close error: {exc}")

        # -------------------------------------------------------------
        # Phase 4: Non-blocking worker threads termination
        # -------------------------------------------------------------
        for th in self._active_threads:
            if th.is_alive():
                try:
                    await asyncio.to_thread(th.join, timeout=2.0)
                    if th.is_alive():
                        teardown_errors.append(f"Worker thread {th.name} failed to terminate within 2.0s")
                except Exception as exc:
                    teardown_errors.append(f"Thread join error on {th.name}: {exc}")

        alive_threads = [th.name for th in self._active_threads if th.is_alive()]

        # -------------------------------------------------------------
        # Phase 5: SAFE GLOBAL-STATE RESTORATION
        # -------------------------------------------------------------
        # 5a. Application lifespan exit: ONLY safe if zero tasks and zero threads survive
        if self._lifespan_ctx is not None:
            if pending_tasks or alive_threads:
                teardown_errors.append(
                    "Lifespan exit aborted because active tasks or threads survived; preserving scan_semaphore."
                )
            else:
                try:
                    await self._lifespan_ctx.__aexit__(None, None, None)
                except Exception as exc:
                    teardown_errors.append(f"Lifespan exit error: {exc}")
                finally:
                    self._lifespan_ctx = None

        # 5b. Dependency overrides restoration (Preserves external overrides)
        try:
            app.dependency_overrides = self._orig_dependency_overrides
        except Exception as exc:
            teardown_errors.append(f"dependency_overrides restoration error: {exc}")

        # 5c. Settings restoration (Restored individually per key)
        for k, v in list(self._orig_settings.items()):
            try:
                setattr(settings, k, v)
            except Exception as exc:
                teardown_errors.append(f"Settings restore error for {k}: {exc}")
        self._orig_settings.clear()

        # 5d. Rate-limiter state reset (Clears in-memory keys for clean isolation)
        try:
            limiter.reset()
        except Exception as exc:
            teardown_errors.append(f"limiter.reset error: {exc}")

        # 5e. Semaphore reference restoration (Only restore if lifespan exited or not clobbered)
        if not (pending_tasks or alive_threads):
            try:
                app.state.scan_semaphore = self._orig_scan_semaphore
            except Exception as exc:
                teardown_errors.append(f"scan_semaphore restore error: {exc}")

        # -------------------------------------------------------------
        # Phase 6: COMPLETE ACTIVE-WORK GATE FOR DATABASE DISPOSAL
        # -------------------------------------------------------------
        if alive_threads or pending_tasks:
            teardown_errors.append(
                f"CRITICAL: Active work still detected (alive threads: {alive_threads}, "
                f"pending tasks: {[t.get_name() for t in pending_tasks]}). "
                f"Database engine disposal and table drop ABORTED to prevent memory corruption."
            )
        else:
            # 6a. Database table drop (Independent block)
            if self.engine is not None:
                try:
                    Base.metadata.drop_all(bind=self.engine)
                except Exception as exc:
                    teardown_errors.append(f"Database drop_all error: {exc}")

            # 6b. Database engine dispose (Independent block)
            if self.engine is not None:
                try:
                    self.engine.dispose()
                except Exception as exc:
                    teardown_errors.append(f"Database engine dispose error: {exc}")

        if teardown_errors:
            raise AssertionError("Teardown encountered failures:\n" + "\n".join(teardown_errors))
```

---

## 5. COMPLETE REPRODUCIBLE POSTGRESQL ISOLATION HARNESS (`P44B-DB-02`)

Test `P44B-DB-02` executes in an isolated Python subprocess with explicit repository working directory (`cwd`), execution timeout (10.0s), and comprehensive diagnostics (return code, stdout, stderr, and sentinel verification):

```python
def test_p44b_db_02_postgresql_engine_configuration_isolated(self):
    """Executes PostgreSQL engine construction in a fully isolated subprocess with explicit cwd and timeout."""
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
            print("OK_POSTGRESQL_ENGINE_VERIFIED")
            sys.exit(0)
    """)
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    try:
        res = subprocess.run(
            [sys.executable, "-c", script],
            cwd=repo_root,
            capture_output=True,
            text=True,
            timeout=10.0,
        )
    except subprocess.TimeoutExpired as exc:
        self.fail(f"Subprocess timed out after 10.0s. stdout: {exc.stdout}, stderr: {exc.stderr}")

    diagnostics = f"\nReturn Code: {res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    self.assertEqual(res.returncode, 0, f"Subprocess failed:{diagnostics}")
    self.assertIn("OK_POSTGRESQL_ENGINE_VERIFIED", res.stdout, f"Subprocess failed to output success sentinel:{diagnostics}")
```

---

## 6. DETERMINISTIC CONCURRENCY ADMISSION & CANCELLATION PROTOCOLS

### 6.1 `P44B-ADM-01`: Deterministic Barrier Synchronization with Bounded Task Drain
```python
async def test_p44b_adm_01_saturation_and_503_retry_after(self):
    self.patch_setting("SCAN_CONCURRENCY_TIMEOUT_SECONDS", 0.15)
    workers_entered_barrier = threading.Barrier(11) # 10 workers + 1 orchestrator
    workers_release_event = threading.Event()
    self.register_thread_unblock(workers_release_event.set)

    def blocking_create_scan(content, user_id, db):
        workers_entered_barrier.wait(timeout=10.0)
        workers_release_event.wait(timeout=10.0)
        return Scan(id=1, user_id=user_id, input_type="text", content=content, risk_score=0, verdict="Low Risk", analysis_mode="rules_only")

    token = create_access_token(user_id=1)
    headers = {"Authorization": f"Bearer {token}"}
    client = self.register_client(httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test"))

    with patch("app.routers.scan.create_scan", side_effect=blocking_create_scan):
        tasks = [
            self.register_task(asyncio.create_task(
                client.post("/scan/", json={"content": f"Valid job posting text {i} for scan testing"}, headers=headers),
                name=f"adm_01_task_{i}"
            ))
            for i in range(10)
        ]

        # FULLY UNCONDITIONAL TRY/FINALLY: Starts before barrier wait to guarantee worker unblock
        try:
            # Orchestrator synchronizes with the 10 workers via to_thread (avoids event-loop stall)
            await asyncio.to_thread(workers_entered_barrier.wait, timeout=10.0)
            # PROOF: All 10 workers have entered create_scan and hold all 10 semaphore permits

            # Dispatch 11th request: must time out in 0.15s and return HTTP 503
            resp11 = await client.post("/scan/", json={"content": "Eleventh scan request that must be rejected"}, headers=headers)
            self.assertEqual(resp11.status_code, 503)
            self.assertEqual(resp11.headers.get("Retry-After"), "5")
            self.assertEqual(resp11.json()["detail"], "Scan processing capacity is temporarily saturated. Please retry shortly.")
        finally:
            workers_release_event.set()
            # Bounded drain: wait up to 3.0s for tasks to complete cleanly without indefinite hangs
            done, pending = await asyncio.wait(tasks, timeout=3.0)
            if pending:
                for p in pending: p.cancel()
                self.fail(f"ADM-01 request tasks timed out during worker drain: {[p.get_name() for p in pending]}")

        # Inspect results handling BaseException explicitly (detects CancelledError reliably on modern Python)
        for t in done:
            r = t.result() if not t.cancelled() else None
            if r is None or isinstance(r, BaseException):
                self.fail(f"Task {t.get_name()} raised unexpected exception or was cancelled: {r}")
            self.assertEqual(r.status_code, 201)
```

### 6.2 `P44B-ADM-02`: Async Generator Advancement & Safe Cleanup
- **Advancement:** Advance generator via `await gen.asend(None)`, catching `HTTPException(503)`.
- **Cleanup Guarantee:** Wrapped in `try...finally`: executes `await gen.aclose()`, `sem.release()`, and `app.state.scan_semaphore = None`.

### 6.3 `P44B-ADM-03`: Deterministic Waiter Observation (Documented CPython Synchronization)
- **CPython Implementation Scope:** `ObservableSemaphore` delegates 100% of acquisition, release, and cancellation logic to CPython standard library `super().acquire()`. Inspection of `sem._waiters` and `sem._value` is documented as an implementation-specific synchronization verification for CPython 3.10+ runtimes:
```python
class ObservableSemaphore(asyncio.Semaphore):
    """
    Thin instrumentation subclass observing CPython asyncio.Semaphore waiter queuing.
    Delegates 100% of acquisition, release, fairness, and cancellation to super().acquire().
    """
    def __init__(self, value: int = 1):
        super().__init__(value)
        self.waiter_enqueued = asyncio.Event()

    async def acquire(self) -> bool:
        if self._value <= 0:
            # Queues event notification on next loop turn, immediately after super().acquire() registers waiter
            asyncio.get_running_loop().call_soon(self.waiter_enqueued.set)
        return await super().acquire()
```
- **Execution & Invariance Check:**
  1. Task 1 holds permit: `await sem.acquire()`. Assert `sem._value == 0`.
  2. Task 2 runs: `task2 = self.register_task(asyncio.create_task(sem.acquire()))`.
  3. Await `sem.waiter_enqueued.wait()`.
  4. Assert `sem._waiters is not None and len(sem._waiters) == 1` (verified proof that Task 2 is registered in CPython waiter queue).
  5. Cancel Task 2: `task2.cancel()`. Await `task2` catching `asyncio.CancelledError`.
  6. Assert `len(sem._waiters) == 0`.
  7. Release Task 1: `sem.release()`. Assert `sem._value == 1`.
  8. Task 3 acquires permit: `await asyncio.wait_for(sem.acquire(), timeout=0.5)`. Assert `sem._value == 0`.
  9. Release permit: `sem.release()`. Assert `sem._value == 1` (zero net permit leakage).

### 6.4 `P44B-ADM-05`: Lifespan Shutdown & Background Worker Join
- **Procedure:** Acquire permit `await sem.acquire()`. Worker transitions slot `slot.accept_worker() is True`, signals `worker_entered`, blocks on `worker_hold`. Exit lifespan context. In `finally:`, unblock worker `worker_hold.set()`, join worker non-blockingly via `await asyncio.to_thread(worker_thread.join, timeout=2.0)`, assert `not worker_thread.is_alive()`, drain loop callback `await asyncio.sleep(0.01)`, and verify `slot.state == SlotState.RELEASED` and `sem._value == 1`.

---

## 7. UNIVERSAL SLOT PERMIT ACQUISITION & PATH EXERCISE (`SLOT-01` to `SLOT-10`)

Every SLOT test acquires a permit in setup (`await sem.acquire()`). Furthermore, **`P44B-SLOT-09` and `P44B-SLOT-10` explicitly invoke `accept_worker()`** to transition state to `WORKER_ACCEPTED` prior to calling `release_from_worker()`, ensuring the worker release path is genuinely exercised:

| Test ID | Setup Action | Test Transition Sequence | Expected State & Result | Cleanup / Invariant Check |
|---|---|---|---|---|
| `P44B-SLOT-01` | `await sem.acquire()` | Construct `slot = ScanAdmissionSlot(loop, sem)` | `slot.state == SlotState.DEPENDENCY_OWNED` | `sem.release()`; `sem._value == 1` |
| `P44B-SLOT-02` | `await sem.acquire()` | `slot.accept_worker()` | Returns `True`, state becomes `WORKER_ACCEPTED` | `sem.release()`; `sem._value == 1` |
| `P44B-SLOT-03` | `await sem.acquire()` | `slot.release_from_dependency()`; then `slot.accept_worker()` | Returns `False`; `slot.state == SlotState.RELEASED` | `await asyncio.sleep(0)`; `sem._value == 1` |
| `P44B-SLOT-04` | `await sem.acquire()` | `slot.release_from_dependency()` | `slot.state == SlotState.RELEASED`; callback scheduled | `await asyncio.sleep(0)`; `sem._value == 1` |
| `P44B-SLOT-05` | `await sem.acquire()` | `slot.accept_worker()`; then `slot.release_from_dependency()` | `slot.state == SlotState.WORKER_ACCEPTED` (no-op) | `sem.release()`; `sem._value == 1` |
| `P44B-SLOT-06` | `await sem.acquire()` | `slot.accept_worker()`; then `slot.release_from_worker()` | `slot.state == SlotState.RELEASED`; callback scheduled | `await asyncio.sleep(0)`; `sem._value == 1` |
| `P44B-SLOT-07` | `await sem.acquire()` | Call `slot.release_from_worker()` while in `DEPENDENCY_OWNED` | `slot.state == SlotState.DEPENDENCY_OWNED` (no-op) | `sem.release()`; `sem._value == 1` |
| `P44B-SLOT-08` | `await sem.acquire()` | `slot.release_from_dependency()`; then `slot.release_from_worker()` | `slot.state == SlotState.RELEASED` (idempotent no-op) | `await asyncio.sleep(0)`; `sem._value == 1` |
| `P44B-SLOT-09` | `test_loop.run_until_complete(test_sem.acquire())` | `slot.accept_worker() == True`; close loop; `release_from_worker()`. | Transitions to `SlotState.RELEASED`; callback safely skipped | `test_sem.release()`; `test_sem._value == 1` |
| `P44B-SLOT-10` | `await sem.acquire()` | `slot.accept_worker() == True`; patch `call_soon_threadsafe(side_effect=RuntimeError)`; `release_from_worker()` | Transitions to `SlotState.RELEASED`; `RuntimeError` caught cleanly | `sem.release()`; `sem._value == 1` |

---

## 8. REPRODUCIBLE RATE-LIMIT & REGRESSION TEST PROCEDURES

### 8.1 Rate Limiting with Explicit ASGI Client IP (`P44B-RAT-01` to `P44B-RAT-08`)
- **Explicit ASGI Client Setup:** To test IP-based rate limiting on `198.51.100.1`, the client is instantiated with:
  ```python
  client = self.register_client(
      httpx.AsyncClient(
          transport=httpx.ASGITransport(app=app, client=("198.51.100.1", 50000)),
          base_url="http://test",
      )
  )
  ```
- **P44B-RAT-01 (Boundary):** Submit 5 POST `/users/` registrations with unique emails (`test_u1@example.com` ... `test_u5@example.com`). All 5 return HTTP 201 Created. 6th registration returns HTTP 429 with `Retry-After: <int>`.
- **P44B-RAT-02 (Short-Circuit Spy):** Patch target: `patch("app.services.user_services.hash_password", wraps=hash_password)`. Because `register_rate_limiter` runs as a FastAPI dependency, the 6th attempt raises HTTP 429 before the route handler body executes. Assert `spy_hash.call_count == 5`.
- **P44B-RAT-03 (DB Isolation):** After 6 registration attempts, query SQLite: `self.SessionLocal().execute(select(func.count(User.id))).scalar()`. Assert strictly 5 user rows exist.
- **P44B-RAT-04 (History Limit):** Authenticate User 1. Submit 30 GET `/scan/` requests. All 30 return HTTP 200. 31st returns HTTP 429 with `Retry-After: <int>`.
- **P44B-RAT-05 (Unauthenticated 401 Isolation):** Submit GET `/scan/` without token. Returns HTTP 401 Unauthorized. Verify `limiter._records` contains 0 entries for scan history quota.
- **P44B-RAT-06 (History Query Spy):** Patch target: `patch("app.routers.scan.get_user_scans", wraps=get_user_scans)`. After 31 requests, assert `spy_get_user_scans.call_count == 30`.
- **P44B-RAT-07 (User Isolation):** Exhaust User 1 history quota (31st returns 429). Authenticate User 2. User 2 submits GET `/scan/` and receives HTTP 200.
- **P44B-RAT-08 (Reset Public API):**
  ```python
  def test_p44b_rat_08_sliding_window_rate_limiter_reset(self):
      """Verifies that limiter.reset() clears all timestamp records and counter under lock."""
      now = time.monotonic()
      with limiter._lock:
          limiter._records["test_ip_key"].append(now)
          limiter._records["test_user_key"].append(now - 10.0)
          limiter._check_count = 15

      self.assertIn("test_ip_key", limiter._records)
      self.assertIn("test_user_key", limiter._records)
      self.assertEqual(limiter._check_count, 15)

      # Execute reset public API
      limiter.reset()

      # Assert completely cleared
      with limiter._lock:
          self.assertEqual(len(limiter._records), 0)
          self.assertEqual(limiter._check_count, 0)
  ```

### 8.2 Fully Executable Regression Test Procedures (`P44B-REG-01` to `P44B-REG-03`)

#### `P44B-REG-01`: Phase 3 Deterministic Engine Invariance (Empirically Verified)
```python
def test_p44b_reg_01_phase3_deterministic_engine_invariance(self):
    # Anchor Input 1: Demand for registration fee
    content_fee = "Please pay the registration fee before starting."
    score_fee = calculate_risk_score(content_fee)
    self.assertEqual(score_fee, 65)
    self.assertEqual(get_verdict(score_fee), "High Risk")

    result_fee = analyze_job_posting(content_fee)
    self.assertEqual(result_fee.rule_score, 65)
    # Empirically verified against frozen Phase 3 source: returns exactly 2 evidence items (primary + corroborated)
    self.assertEqual(len(result_fee.evidence_items), 2)
    ev0 = result_fee.evidence_items[0]
    self.assertEqual(ev0.id, "ADV_FEE_REGISTRATION")
    self.assertEqual(ev0.category, ScamCategory.ADVANCE_FEE)
    self.assertEqual(ev0.severity, FindingSeverity.CRITICAL)
    self.assertEqual(ev0.status, FindingStatus.EXPLICIT_CLAIM)
    self.assertEqual(ev0.matched_text, "pay the registration fee")
    self.assertEqual(ev0.finding_id, "ADV_FEE_REGISTRATION_1")
    self.assertEqual(ev0.explanation, "Explicit demand for candidate to pay upfront registration, document, or onboarding fees.")

    ev1 = result_fee.evidence_items[1]
    self.assertEqual(ev1.id, "ADV_FEE_REGISTRATION")
    self.assertEqual(ev1.finding_id, "ADV_FEE_REGISTRATION_7_31")
    self.assertIn("CORROBORATED occurrence", ev1.explanation)

    # Anchor Input 2: Clean content
    content_clean = "Join our software engineering team as a backend developer."
    score_clean = calculate_risk_score(content_clean)
    self.assertEqual(score_clean, 0)
    self.assertEqual(get_verdict(score_clean), "Low Risk")

    result_clean = analyze_job_posting(content_clean)
    self.assertEqual(result_clean.rule_score, 0)
    self.assertEqual(len(result_clean.evidence_items), 0)
```

#### `P44B-REG-02`: Phase 4.2 Dual-Engine Fallback
```python
async def test_p44b_reg_02_phase42_dual_engine_fallback(self):
    db = self.SessionLocal()
    try:
        user = User(email="fallback_user@example.com", password_hash="hash")
        db.add(user); db.commit(); db.refresh(user)
        token = create_access_token(user.id)
    finally:
        db.close()

    headers = {"Authorization": f"Bearer {token}"}
    client = self.register_client(httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test"))
    payload = {"content": "Urgent requirement for remote data entry operator. Pay 2000 registration fee."}

    # Step 1: Gemini down -> Fallback to rules-only deterministic mode
    with patch("app.services.scan_services.analyze_job_content", side_effect=Exception("Gemini API Error")):
        resp = await client.post("/scan/", json=payload, headers=headers)
        self.assertEqual(resp.status_code, 201)
        data = resp.json()
        self.assertEqual(data["analysis_mode"], "rules_only")
        self.assertGreater(data["risk_score"], 0)
        self.assertIn("AI contextual analysis was unavailable", data["explanation"])

    # Step 2: Dual engine failure -> HTTP 503 with Retry-After: 30
    with patch("app.services.scan_services.analyze_job_content", side_effect=Exception("Gemini API Error")), \
         patch("app.services.scan_services.analyze_job_posting", side_effect=Exception("Phase 3 Error")):
        resp = await client.post("/scan/", json=payload, headers=headers)
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(resp.headers.get("Retry-After"), "30")
        self.assertEqual(resp.json()["detail"], "Scan service is temporarily unavailable. Please retry shortly.")
```

#### `P44B-REG-03`: Phase 4.3 Detached User & Structured Telemetry
```python
class TelemetryLogHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records: list[logging.LogRecord] = []
    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

async def test_p44b_reg_03_phase43_detached_user_and_structured_telemetry(self):
    db = self.SessionLocal()
    handler = TelemetryLogHandler()
    scan_logger = logging.getLogger("app.services.scan_services")
    scan_logger.addHandler(handler)

    try:
        # 1. Setup User
        user = User(email="telemetry_user@example.com", password_hash="hash")
        db.add(user); db.commit(); db.refresh(user)
        token = create_access_token(user.id)

        # 2. Detached User Lifecycle Verification
        resolved_user = get_current_user(token=token, db=db)
        insp = sa_inspect(resolved_user)
        self.assertTrue(insp.detached, "User instance must be detached from session")
        self.assertIsNone(insp.session, "User instance must have no active session binding")
        self.assertNotIn(resolved_user, db, "User instance must not be in session identity map")
        self.assertEqual(resolved_user.id, user.id)
        self.assertEqual(resolved_user.email, "telemetry_user@example.com")
        self.assertIsNotNone(resolved_user.created_at)

        # 3. Rollback Invariance Verification
        dirty_user = User(email="dirty_user@example.com", password_hash="hash")
        db.add(dirty_user)
        self.assertIn(dirty_user, db.new)
        _ = get_current_user(token=token, db=db) # Internally executes db.rollback()
        self.assertNotIn(dirty_user, db.new)
        self.assertIsNone(db.execute(select(User).where(User.email == "dirty_user@example.com")).scalar_one_or_none())

        # 4. Structured Telemetry Capture via HTTP Scan
        client = self.register_client(httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test"))
        resp = await client.post(
            "/scan/",
            json={"content": "Please pay the registration fee before starting."},
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(resp.status_code, 201)
        scan_record = next(
            (r for r in handler.records if getattr(r, "telemetry", {}).get("event") == "scan_completed"),
            None
        )
        self.assertIsNotNone(scan_record, "scan_completed telemetry event must be emitted")
        payload = scan_record.telemetry
        self.assertEqual(payload["scan_id"], resp.json()["id"])
        self.assertIn(payload["analysis_mode"], ["rules_only", "ai_assisted"])
        self.assertIsInstance(payload["risk_score"], int)
        self.assertIsInstance(payload["scan_service_duration_ms"], int)
        self.assertGreaterEqual(payload["scan_service_duration_ms"], 0)
    finally:
        scan_logger.removeHandler(handler)
        db.close()
```

---

## 9. HEALTH & LIFESPAN SPECIFICATIONS (HLT-01, HLT-02)

### 9.1 `P44B-HLT-01`: Health Check Native Coroutine & Zero AnyIO Offloading
- **Contract:** `health_check` is declared as `async def health_check() -> dict[str, str]` in `app/main.py`. Because it is an async coroutine, FastAPI executes it directly on the event loop thread without offloading it to worker threads via AnyIO.
- **Exact Measurement Procedure:**
  1. Verify `inspect.iscoroutinefunction(health_check) is True`.
  2. Patch `anyio.to_thread.run_sync`:
     ```python
     with patch("anyio.to_thread.run_sync", wraps=anyio.to_thread.run_sync) as mock_run_sync:
         client = self.register_client(httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test"))
         resp = await client.get("/health")
         self.assertEqual(resp.status_code, 200)
         self.assertEqual(resp.json(), {"status": "Healthy"})
         self.assertEqual(mock_run_sync.call_count, 0, "Native async health_check must never invoke anyio.to_thread.run_sync")
     ```

### 9.2 `P44B-HLT-02`: Lifespan Semaphore Management with Isolated Application Instance
- **Problem Solved:** Testing `lifespan(app)` directly while the base fixture already holds an active lifespan context on `app` creates nested lifespan contexts that clobber `app.state.scan_semaphore`.
- **Resolution (Isolated Test Application):** `P44B-HLT-02` tests lifespan lifecycle using a dedicated, isolated `FastAPI` instance:
  ```python
  async def test_p44b_hlt_02_lifespan_semaphore_isolated(self):
      test_app = FastAPI(title="LifespanTestApp", lifespan=lifespan)
      self.assertFalse(hasattr(test_app.state, "scan_semaphore") and test_app.state.scan_semaphore is not None)

      # 1. Startup: Semaphore bound to settings.SCAN_MAX_CONCURRENCY
      async with lifespan(test_app):
          self.assertTrue(hasattr(test_app.state, "scan_semaphore"))
          self.assertIsInstance(test_app.state.scan_semaphore, asyncio.Semaphore)
          self.assertEqual(test_app.state.scan_semaphore._value, settings.SCAN_MAX_CONCURRENCY)

      # 2. Shutdown: Semaphore reference cleared to None
      self.assertIsNone(test_app.state.scan_semaphore)

      # 3. Dynamic Setting Configuration
      self.patch_setting("SCAN_MAX_CONCURRENCY", 7)
      async with lifespan(test_app):
          self.assertEqual(test_app.state.scan_semaphore._value, 7)
      self.assertIsNone(test_app.state.scan_semaphore)
  ```

---

## 10. COMPLETE TEST INVENTORY (61 TESTS)

| Test ID | Pri | Target Symbol | Action & Synchronization Sequence | Expected Measurable Result | Cleanup & Invariant | Source Ref |
|---|---|---|---|---|---|---|
| `P44B-SLOT-01` | P0 | `ScanAdmissionSlot` | `await sem.acquire()`; instantiate `slot = ScanAdmissionSlot(loop, sem)`. | `slot.state == SlotState.DEPENDENCY_OWNED` | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L64–67 |
| `P44B-SLOT-02` | P0 | `accept_worker` | `await sem.acquire()`; `slot.accept_worker()`. | Returns `True`, state becomes `WORKER_ACCEPTED` | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L79–83 |
| `P44B-SLOT-03` | P0 | `accept_worker` | `await sem.acquire()`; transition to `RELEASED`; call `accept_worker()`. | Returns `False`, state remains `RELEASED` | `await asyncio.sleep(0)`; `sem._value == 1` | `app/core/rate_limit.py` L82–83 |
| `P44B-SLOT-04` | P0 | `release_from_dependency` | `await sem.acquire()`; slot in `DEPENDENCY_OWNED`; call `release_from_dependency()`. | State becomes `RELEASED`; `sem.release()` scheduled | `await asyncio.sleep(0)`; `sem._value == 1` | `app/core/rate_limit.py` L85–91 |
| `P44B-SLOT-05` | P0 | `release_from_dependency` | `await sem.acquire()`; `slot.accept_worker()`; call `release_from_dependency()`. | State remains `WORKER_ACCEPTED` (no-op) | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-06` | P0 | `release_from_worker` | `await sem.acquire()`; `slot.accept_worker()`; call `release_from_worker()`. | State becomes `RELEASED`; `sem.release()` scheduled | `await asyncio.sleep(0)`; `sem._value == 1` | `app/core/rate_limit.py` L93–98 |
| `P44B-SLOT-07` | P0 | `release_from_worker` | `await sem.acquire()`; call `release_from_worker()` while in `DEPENDENCY_OWNED`. | State remains `DEPENDENCY_OWNED` (no-op) | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-08` | P0 | `release_from_worker` | `await sem.acquire()`; release slot; call `release_from_worker()`. | State remains `RELEASED` (idempotent no-op) | `await asyncio.sleep(0)`; `sem._value == 1` | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-09` | P0 | `_release_internal` | `test_loop.run_until_complete(test_sem.acquire())`; `accept_worker() == True`; close loop; `release_from_worker()`. | State becomes `RELEASED`; callback safely skipped | `test_sem.release()`; `test_sem._value == 1` | `app/core/rate_limit.py` L104–108 |
| `P44B-SLOT-10` | P0 | `_release_internal` | `await sem.acquire()`; `accept_worker() == True`; patch `call_soon_threadsafe(side_effect=RuntimeError)`; `release_from_worker()` | State becomes `RELEASED`; `RuntimeError` caught cleanly | `sem.release()`; `sem._value == 1` | `app/core/rate_limit.py` L105–108 |
| `P44B-ADM-01` | P0 | `scan_admission_control` | Patch timeout=0.15s; 10 workers enter `Barrier(11)`; submit 11th request. | 11th gets HTTP 503 (`Retry-After: 5`); 10 get HTTP 201 | `workers_release_event.set()` in try/finally | `app/core/rate_limit.py` L142–147 |
| `P44B-ADM-02` | P0 | `scan_admission_control` | `await sem.acquire()`; call `asend(None)` on dependency. | Raises `HTTPException(503)` with `Retry-After: 5` | `await gen.aclose()`; `sem.release()` | `app/core/rate_limit.py` L130–147 |
| `P44B-ADM-03` | P0 | `scan_admission_control` | Wait on `waiter_enqueued` event; verify `len(_waiters) == 1`; cancel Task 2; release Task 1. | `CancelledError` caught; Task 3 acquires sem ($\Delta = 0$) | Release permits; `sem._value == 1` | `app/core/rate_limit.py` L136 |
| `P44B-ADM-04` | P0 | `create_scan_endpoint` | Worker encounters `slot.accept_worker() == False`. | Raises HTTP 499 (detail="Request was cancelled..."); `create_scan` skipped | None | `app/routers/scan.py` L33–37 |
| `P44B-ADM-05` | P0 | `lifespan` / `ScanAdmissionSlot` | Acquire sem; start worker; exit lifespan; release worker; non-blocking join. | `app.state.scan_semaphore is None`; thread terminated; sem recoverable | Join thread; `sem._value == 1` | `app/main.py` L16–18 |
| `P44B-CLN-01` | P0 | `create_scan_endpoint` | `SCAN_MAX_CONCURRENCY=1`; invalid JWT on `POST /scan/`; submit valid scan. | 1st gets 401; slot released; 2nd gets 201 (no leak) | Restore overrides to original mapping ($\Delta = 0$) | `app/core/dependencies.py` L47 |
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
| `P44B-DB-02` | P1 | `database` | Subprocess harness with cwd, timeout, stdout sentinel. | Verified: `pool_size=5`, `max_overflow=5`, `timeout=15.0`, `recycle=1800` | Subprocess | Section 5 Harness |
| `P44B-DB-03` | P1 | `database` | Import `app.core.database`; assert `engine_kwargs` and `engine.pool._pre_ping`. | Assert `engine_kwargs["pool_pre_ping"] == True` and `getattr(pool, "_pre_ping") is True` | None | `app/core/database.py` L7–9, L21 |
| `P44B-RAT-01` | P0 | `register_user` | Send 5 registrations via `ASGITransport(client=("198.51.100.1", ...))`; send 6th. | 1–5 get 201; 6th gets HTTP 429 + `Retry-After: <int>` | `limiter.reset()` | `app/routers/user.py` L16–21 |
| `P44B-RAT-02` | P0 | `register_user` | Spy on `hash_password`; submit 6 registrations from same client IP. | 6th gets 429; `hash_password` call count is strictly 5 | `limiter.reset()` | `app/core/security.py` L13 |
| `P44B-RAT-03` | P1 | `register_user` | Submit 6 registrations from same client IP; query `User` count in SQLite. | 6th gets 429; `User` table row count is strictly 5 | `limiter.reset()` | `app/routers/user.py` L19–22 |
| `P44B-RAT-04` | P0 | `get_user_scans_endpoint` | Authenticate User 1; submit 30 requests to `GET /scan/`; submit 31st. | 1–30 get 200; 31st gets HTTP 429 + `Retry-After: <int>` | `limiter.reset()` | `app/routers/scan.py` L55–63 |
| `P44B-RAT-05` | P0 | `get_user_scans_endpoint` | Submit `GET /scan/` with invalid bearer token. | Returns HTTP 401; `limiter._records` remains empty (0 quota consumed) | None | `app/core/rate_limit.py` L374–382 |
| `P44B-RAT-06` | P1 | `get_user_scans_endpoint` | Spy on `get_user_scans`; submit 31 history requests for User 1. | 31st gets 429; `get_user_scans` call count is strictly 30 | `limiter.reset()` | `app/routers/scan.py` L61–69 |
| `P44B-RAT-07` | P1 | `get_user_scans_endpoint` | Exhaust User 1 quota (31st gets 429); submit `GET /scan/` for User 2. | User 2 receives HTTP 200 (user quotas strictly isolated) | `limiter.reset()` | `app/core/rate_limit.py` L381–384 |
| `P44B-RAT-08` | P1 | `SlidingWindowRateLimiter` | Seed `now = time.monotonic()`; call `limiter.reset()`. | `len(limiter._records) == 0` and `_check_count == 0` verified under lock | None | `app/core/rate_limit.py` L237–241 |
| `P44B-HLT-01` | P0 | `health_check` | Route inspection + ASGI dispatch wrapping `anyio.to_thread.run_sync`. | `iscoroutinefunction is True`; returns 200 `{"status": "Healthy"}`; 0 AnyIO calls | None | `app/main.py` L35–41 |
| `P44B-HLT-02` | P0 | `lifespan` | Enter lifespan on isolated `FastAPI` instance $\implies$ inspect semaphore. | Inside: `Semaphore(settings.SCAN_MAX_CONCURRENCY)`; Outside: `None` | Exit lifespan | `app/main.py` L10–19 |
| `P44B-REG-01` | P0 | `Phase 3 Engine` | Execute baseline heuristic evaluation on test listings. | Score 65 vs 0; 2 items (`ADV_FEE_REGISTRATION_1`, `_7_31`) verified; 0 drift | None | `tests/test_backend.py` L327–351 |
| `P44B-REG-02` | P0 | `Phase 4.2 Fallback` | Patch Gemini API to fail; then simulate dual failure. | Gemini fail $\implies$ 201 deterministic mode; Dual fail $\implies$ 503 (`Retry-After: 30`) | Clear patches | `app/services/scan_services.py` L16–18 |
| `P44B-REG-03` | P0 | `Phase 4.3 Telemetry` | Authenticate user; read `user.id`, `user.email`; capture telemetry log record. | No `DetachedInstanceError`; record contains `scan_id`, `analysis_mode`, `scan_service_duration_ms` | Reset loggers | `app/services/scan_services.py` L25–38 |

---

## 11. PYTEST EXECUTION & ACCEPTANCE COMMANDS

1. **Dedicated Phase 4.4-B Suite Execution:**
   ```bash
   pytest tests/test_backend.py -v -k "test_p44b_"
   ```
   **Expected Verification:** `61 passed, 0 failed, 0 errors` (target guideline: ~15–30s on local development workstation, non-normative performance target).
2. **Full Backend Suite Regression Execution:**
   ```bash
   pytest tests/test_backend.py -v
   ```
   **Expected Verification:** `284 passed, 0 failed, 0 errors` (61 dedicated + 223 baseline).

---

## 12. REVISION 9 TO REVISION 10 CORRECTION TRACEABILITY

| Issue ID | Revision 9 Vulnerability | Revision 10 Authoritative Resolution |
|---|---|---|
| **P0: `wait_for(gather())` Cancellation Hang** | `asyncio.wait_for()` cancels its child operation and waits indefinitely for cancellation completion, hanging if a task suppresses cancellation. | Replaced with `asyncio.wait(candidate_tasks, timeout=2.0)`. Guarantees immediate return at 2.0s, cleanly segregating `done` and `pending` sets without hanging. |
| **P0: ADM-01 Unbounded Gather** | In `P44B-ADM-01`, `await asyncio.gather(*tasks, return_exceptions=True)` had no bounded timeout, risking hangs before fixture teardown. | Enclosed in bounded `done, pending = await asyncio.wait(tasks, timeout=3.0)`. Immediately cancels and fails on pending tasks rather than hanging. |
| **P1: Task Tracking Comprehensiveness** | Only tracked tasks registered via `register_task()`, omitting application background tasks. | Teardown now discovers all loop tasks: `candidate_tasks = set(self._active_tasks) | {t for t in asyncio.all_tasks() if t is not current_task}`. |
| **P1: Safe Lifespan Handling on Surviving Work** | Exited lifespan even when tasks survived, destroying the active semaphore out from under running tasks. | If `pending_tasks` or `alive_threads` exist, lifespan exit is **aborted**, preserving `scan_semaphore` to prevent race conditions during crash reporting. |
| **P1: CPython Verification Scope Qualification** | Section 1 claimed CPython 3.10–3.14 was verified, contradicting Section 13 (no test runner executed). | Formally rephrased: target runtime compatibility is designed and syntax-aligned with CPython 3.10+, while test suite execution remains pending user authorization. |
| **P1: Limiter Reset Clarification** | Documented as destructive in-memory wipe specifically for per-test rate-limiting isolation. | Clarified that `limiter.reset()` wipes `_records` and `_check_count` to ensure zero cross-test quota leakage, rather than taking snapshots. |

---

## 13. EXPLICIT NON-IMPLEMENTATION AFFIRMATION

- **NO APPLICATION CODE WAS CREATED, MODIFIED, OR DELETED.**
- **NO TEST CODE WAS CREATED, MODIFIED, OR DELETED IN `tests/`.**
- **NO TEST RUNNER WAS EXECUTED.**
- **NO PACKAGES WERE INSTALLED OR MODIFIED.**
- **NO GIT MUTATIONS (STAGING, COMMITS, BRANCHES, RESETS, STASHES, OR CLEANUPS) OCCURRED.**
- **`COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` AND `app/services/detection/` REMAIN 100% UNTOUCHED.**
- **ALL 9 TRACKED MODIFIED FILES AND ALL PRIOR REVISION DOCUMENTS REMAIN PRESERVED.**

---

**PHASE 4.4-B DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 10 COMPLETE. AWAITING USER REVIEW AND EXPLICIT IMPLEMENTATION AUTHORIZATION.**
