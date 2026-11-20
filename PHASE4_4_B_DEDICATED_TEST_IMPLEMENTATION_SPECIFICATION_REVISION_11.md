# AI JOB SCAM DETECTOR — PHASE 4.4-B
# DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 11

**Document Identifier:** `P44B-TEST-SPEC-REV-11`  
**Repository Working Directory:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Branch:** `main` | **HEAD:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665`  
**Target Specification File:** `PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_11.md`  
**Creation Timestamp:** `2026-11-08T16:40:00+05:30`  
**Status:** SPECIFICATION COMPLETE — AWAITING EXPLICIT USER IMPLEMENTATION AUTHORIZATION  

---

## 1. DOCUMENT CONTROL & METADATA

| Attribute | Specification Value |
|---|---|
| **Document Title** | Phase 4.4-B Dedicated Test Implementation Specification — Revision 11 |
| **Author** | Senior Backend Test Architect |
| **Target Test Location** | `tests/test_backend.py` (Class `TestPhase44BProductionStabilization`) |
| **Target Runtime Scope** | CPython 3.10+ (Design and syntax aligned with Python 3.10 through 3.14 standard library semantics; full pytest execution pending authorization) |
| **Dedicated Test Count** | **61 tests planned** (Method prefix `test_p44b_`; planned inventory, not a freshly executed result) |
| **Baseline Test Count** | **223 tests existing** (Established Phase 1–4.3 baseline in `tests/test_backend.py`) |
| **Combined Test Count** | **284 tests target** ($61 + 223 = 284$; target arithmetic, neither number represents a newly executed test result) |
| **Preceding Revisions** | Revisions 1 through 10 (All preserved intact on disk) |

---

## 2. SCOPE & ABSOLUTE AUTHORIZATION BOUNDARIES

1. **Specification Only:** Strictly zero application code modifications in `app/`, zero test implementation in `tests/`, zero test execution, and zero package installations.
2. **Git Baseline Preservation:** Zero Git staging, commits, branch operations, resets, reverts, stashes, or cleanups. Working tree retains 9 tracked modified files and untracked revision reports intact.
3. **Protected Files Freeze:** `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` and `app/services/detection/` (Phase 3 deterministic heuristic engine) remain strictly frozen.

---

## 3. SOURCE ARCHITECTURE SUMMARY & VERIFIED CONTRACTS

Inspection of repository source files establishes the following verified production contracts:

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

## 4. ROBUST FIXTURE ARCHITECTURE & SURVIVING-WORK RECOVERY STRATEGY

### 4.1 Surviving-Work Recovery Strategy & Global State Invariants

In asynchronous integration testing with FastAPI and AnyIO, concurrency defects in a test can cause coroutine tasks or threadpool workers to survive cancellation attempts. A robust fixture must prevent deadlocks, protect shared database memory from corrupting segmentation faults, and guarantee that global singletons are not left in an inconsistent or partially torn-down state.

The Revision 11 fixture implements a three-stage teardown and recovery strategy:

```
[Phase 1: Worker Unblock] ──> Execute thread unblock callbacks (frees blocked workers)
                                  │
[Phase 2: Bounded Drain]  ──> Cancel candidate tasks; wait via asyncio.wait(timeout=2.0s)
                                  │
       ┌──────────────────────────┴──────────────────────────┐
       │ Tasks / threads completed cleanly                   │ Tasks or threads survive timeout
       ▼                                                     ▼
[Phase 3: Clean Disposal]                             [Phase 2b: Extended Drain & Quarantine]
 - aclose HTTP clients                                 - Re-signal unblock callbacks
 - join active threads                                 - Additional bounded wait (timeout=1.0s)
 - lifespan __aexit__ cleanly                          - Capture coroutine frames & task names
 - restore overrides & settings                        - Await asyncio.sleep(0.05) for finally blocks
 - reset rate limiter                                  - Full coordinated global restoration
 - drop tables & dispose engine                        - ABORT database drop/dispose (protect memory)
                                                       - Fail fast with loud diagnostic traceback
```

1. **Deterministic Worker Unblocking First (Phase 1):**
   Synchronous workers in AnyIO threadpools cannot be preemptively terminated from the outside. Therefore, teardown triggers all registered worker unblock callbacks (`workers_release_event.set()`, barrier aborts) **before** task cancellation or gathering, ensuring blocked threads can return.

2. **Genuinely Bounded Task Draining via `asyncio.wait` (Phase 2):**
   `asyncio.wait(candidate_tasks, timeout=2.0)` is used instead of `asyncio.wait_for(gather())`. `asyncio.wait` strictly returns as soon as the timeout expires, dividing tasks into `done` and `pending` without waiting indefinitely on uncooperative cancellation.

3. **Loop-Wide Candidate Task Discovery:**
   Discovers all tasks on the current running loop:
   ```python
   current = asyncio.current_task()
   all_loop_tasks = {t for t in asyncio.all_tasks() if t is not current}
   candidate_tasks = set(self._active_tasks) | all_loop_tasks
   ```

4. **Complete Recovery Strategy for Surviving Tasks (Phase 2b & Phase 5):**
   If tasks or threads survive after the initial 2.0s timeout and a subsequent 1.0s grace period:
   - **Diagnostic Capture:** The fixture inspects and logs the exact name and coroutine execution frame (`t.get_coro().cr_frame`) of each surviving task, and the thread identifier of each surviving thread.
   - **Cooperative Unwinding Yield:** The fixture awaits `await asyncio.sleep(0.05)` to allow any in-flight task that was unwinding to finish executing its local `finally:` blocks against the test-scoped dependencies and database before global state is altered.
   - **Coordinated Global State Reset (No Partial Teardown):**
     Revision 10 skipped lifespan exit and skipped semaphore restoration while mutating overrides and settings, creating an inconsistent hybrid state. Revision 11 establishes that global state must be **fully and cleanly restored to pristine baseline** before the next test runs:
     1. The lifespan context is exited (`await self._lifespan_ctx.__aexit__(None, None, None)`), setting `app.state.scan_semaphore = None`.
     2. `app.state.scan_semaphore` is restored to `self._orig_scan_semaphore`.
     3. `app.dependency_overrides` is restored to `self._orig_dependency_overrides`.
     4. `settings` are restored to `self._orig_settings`.
     5. `limiter.reset()` clears in-memory rate-limiter records.
   - **Database Resource Protection Gate:**
     The ONLY resource that must not be touched if rogue threads or tasks survive is the database engine memory/file:
     If `alive_threads` or `pending_tasks` exist, dropping tables or disposing the engine could cause a C-level access violation or segmentation fault in the background thread. Therefore, table drop (`drop_all`) and engine pool disposal (`dispose`) are strictly ABORTED, and the test immediately fails with `AssertionError`.

5. **Limiter Isolation Reset Definition:**
   `limiter.reset()` is a destructive in-memory wipe (`self._records.clear()`, `self._check_count = 0`) specifically designed to ensure per-test rate-limiting isolation. It does not snapshot or restore pre-existing records.

---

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
        # Phase 2: Bounded Task Draining via asyncio.wait (Timeout: 2.0s)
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
            except Exception as exc:
                teardown_errors.append(f"asyncio.wait unexpected error: {exc}")

        # Phase 2b: Extended drain and quarantine if tasks remain pending
        if pending_tasks:
            for unblock_cb in self._thread_unblock_callbacks:
                try: unblock_cb()
                except Exception: pass
            try:
                done2, pending_tasks = await asyncio.wait(pending_tasks, timeout=1.0)
            except Exception: pass

        if pending_tasks:
            diagnostics = []
            for t in pending_tasks:
                coro = t.get_coro()
                frame = getattr(coro, "cr_frame", None)
                loc = f"{frame.f_code.co_filename}:{frame.f_lineno}" if frame else "unknown"
                diagnostics.append(f"{t.get_name()} at {loc}")
            teardown_errors.append(f"CRITICAL: Async tasks survived cancellation: {diagnostics}")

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
        # Phase 5: COORDINATED GLOBAL-STATE RESTORATION & UNWINDING
        # -------------------------------------------------------------
        # Yield briefly so any terminating task completes local finally blocks
        await asyncio.sleep(0.05)

        # 5a. Application lifespan exit
        if self._lifespan_ctx is not None:
            try:
                await self._lifespan_ctx.__aexit__(None, None, None)
            except Exception as exc:
                teardown_errors.append(f"Lifespan exit error: {exc}")
            finally:
                self._lifespan_ctx = None

        # 5b. Semaphore reference restoration
        try:
            app.state.scan_semaphore = self._orig_scan_semaphore
        except Exception as exc:
            teardown_errors.append(f"scan_semaphore restore error: {exc}")

        # 5c. Dependency overrides restoration (Preserves external overrides)
        try:
            app.dependency_overrides = self._orig_dependency_overrides
        except Exception as exc:
            teardown_errors.append(f"dependency_overrides restoration error: {exc}")

        # 5d. Settings restoration (Restored individually per key)
        for k, v in list(self._orig_settings.items()):
            try:
                setattr(settings, k, v)
            except Exception as exc:
                teardown_errors.append(f"Settings restore error for {k}: {exc}")
        self._orig_settings.clear()

        # 5e. Rate-limiter state reset (Clears in-memory keys for clean isolation)
        try:
            limiter.reset()
        except Exception as exc:
            teardown_errors.append(f"limiter.reset error: {exc}")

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
            if self.engine is not None:
                try:
                    Base.metadata.drop_all(bind=self.engine)
                except Exception as exc:
                    teardown_errors.append(f"Database drop_all error: {exc}")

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

Test `P44B-DB-02` executes in an isolated Python subprocess with explicit repository working directory (`cwd`), execution timeout (10.0s), and comprehensive diagnostics:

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
            assert kwargs.get("pool_size") == settings.DB_POOL_SIZE
            assert kwargs.get("max_overflow") == settings.DB_MAX_OVERFLOW
            assert kwargs.get("pool_timeout") == settings.DB_POOL_TIMEOUT_SECONDS
            assert kwargs.get("pool_recycle") == settings.DB_POOL_RECYCLE_SECONDS
            assert kwargs.get("pool_pre_ping") == settings.DB_POOL_PRE_PING
            print("OK_POSTGRESQL_ENGINE_VERIFIED")
    """)
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    proc = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        cwd=repo_root,
        timeout=10.0,
    )
    self.assertEqual(proc.returncode, 0, f"Subprocess failed:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}")
    self.assertIn("OK_POSTGRESQL_ENGINE_VERIFIED", proc.stdout)
```

---

## 6. DETERMINISTIC CONCURRENCY ADMISSION & CANCELLATION PROTOCOLS

### 6.1 `P44B-ADM-01`: Deterministic Concurrency Saturation & Worker Thread Termination Verification

#### Concurrency & Worker Exit Verification Challenge
FastAPI dispatches synchronous route handlers (like `def create_scan`) to AnyIO worker threads in an internal threadpool. If request tasks are cancelled or drained on the asyncio event loop, that does **not** prove that the synchronous worker functions inside the AnyIO threadpool have exited. To guarantee that no thread is executing inside `create_scan` when database teardown occurs, `ADM-01` incorporates an explicit synchronous exit counter and completion barrier:

```python
async def test_p44b_adm_01_concurrency_saturation_and_rejection(self):
    self.patch_setting("SCAN_CONCURRENCY_TIMEOUT_SECONDS", 0.15)
    self.patch_setting("SCAN_MAX_CONCURRENCY", 10)

    workers_entered_barrier = threading.Barrier(11) # 10 AnyIO workers + 1 test orchestrator
    workers_release_event = threading.Event()
    self.register_thread_unblock(workers_release_event.set)

    # Synchronous worker exit verification tracking
    workers_completed_count = 0
    workers_count_lock = threading.Lock()
    workers_all_exited_event = threading.Event()

    def blocking_create_scan(db, user_id, content, input_type):
        try:
            workers_entered_barrier.wait()
            workers_release_event.wait()
            return Scan(id=1, user_id=user_id, input_type="text", content=content, risk_score=0, verdict="Low Risk", analysis_mode="rules_only")
        finally:
            with workers_count_lock:
                nonlocal workers_completed_count
                workers_completed_count += 1
                if workers_completed_count == 10:
                    workers_all_exited_event.set()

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

        try:
            # 1. Orchestrator synchronizes with the 10 workers via to_thread (avoids event-loop stall)
            await asyncio.to_thread(workers_entered_barrier.wait, timeout=10.0)
            # PROOF: All 10 workers have entered create_scan and hold all 10 semaphore permits

            # 2. Dispatch 11th request: must time out in 0.15s and return HTTP 503
            resp11 = await client.post("/scan/", json={"content": "Eleventh scan request that must be rejected"}, headers=headers)
            self.assertEqual(resp11.status_code, 503)
            self.assertEqual(resp11.headers.get("Retry-After"), "5")
            self.assertEqual(resp11.json()["detail"], "Scan processing capacity is temporarily saturated. Please retry shortly.")
        finally:
            # 3. Unblock the 10 synchronous workers
            workers_release_event.set()

            # 4. EXPLICIT SYNCHRONOUS WORKER EXIT VERIFICATION:
            # Await confirmation that all 10 synchronous AnyIO workers have exited blocking_create_scan
            workers_exited = await asyncio.to_thread(workers_all_exited_event.wait, timeout=5.0)
            if not workers_exited:
                self.fail(f"Only {workers_completed_count}/10 synchronous AnyIO workers exited blocking_create_scan within 5.0s!")

            # 5. Bounded drain of HTTP request tasks: wait up to 3.0s for tasks to complete cleanly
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

---

### 6.2 `P44B-ADM-02`: True Concurrency Saturation, Permit Ownership & Invariant Verification

#### Saturation Setup & Permit-Ownership Model
In `scan_admission_control`, if the active semaphore has capacity $C > 1$, acquiring a single permit does not saturate the semaphore. To demonstrably test that `scan_admission_control` times out and raises `HTTPException(503)`, the semaphore must be **fully saturated** prior to generator advancement.

Furthermore, permit ownership must be explicitly segregated between test setup and dependency:

```
[Test Setup]
  │──> Sets app.state.scan_semaphore = test_sem (capacity 1)
  │──> Acquires permit (test_sem.locked() == True; remaining permits = 0)
  │──> Setup OWNS permit #1
  │
[Dependency Execution: gen.asend(None)]
  │──> scan_admission_control runs: await asyncio.wait_for(test_sem.acquire(), timeout=0.05)
  │──> Times out: acquired == False; slot == None
  │──> Raises HTTPException(status_code=503, detail="...", headers={"Retry-After": "5"})
  │──> Dependency OWNS ZERO permits (never acquired)
  │
[Cleanup Phase: try...finally]
  │──> await gen.aclose()
  │      └── Inside scan_admission_control finally: slot is None, acquired is False => RELEASES 0 PERMITS
  │──> test_sem.release()
  │      └── Test setup releases permit #1 that IT acquired in setup
  │
[Invariant Verification]
  │──> test_sem._value == 1 and not test_sem.locked() (PROOF: Zero double-release, zero permit leakage)
```

#### Executable Test Procedure
```python
async def test_p44b_adm_02_async_generator_advancement_and_cleanup(self):
    self.patch_setting("SCAN_CONCURRENCY_TIMEOUT_SECONDS", 0.05)
    test_sem = asyncio.Semaphore(1)
    app.state.scan_semaphore = test_sem

    # 1. Setup acquires permit to fully saturate semaphore (0 permits remaining)
    await test_sem.acquire()
    self.assertTrue(test_sem.locked(), "Semaphore must be fully saturated before advancing dependency")

    mock_request = Request({"type": "http", "app": app})
    gen = scan_admission_control(mock_request)

    try:
        # 2. Advance generator: must time out and raise HTTPException(503)
        with self.assertRaises(HTTPException) as ctx:
            await gen.asend(None)
        self.assertEqual(ctx.exception.status_code, 503)
        self.assertEqual(ctx.exception.headers.get("Retry-After"), "5")
        self.assertEqual(
            ctx.exception.detail,
            "Scan processing capacity is temporarily saturated. Please retry shortly."
        )
    finally:
        # 3. Close generator: dependency acquired == False, slot is None, releases 0 permits
        await gen.aclose()
        # 4. Setup releases its acquired permit
        test_sem.release()
        # 5. Invariant verification: exactly 1 permit restored, zero leakage, zero double-release
        self.assertEqual(test_sem._value, 1)
        self.assertFalse(test_sem.locked())
        app.state.scan_semaphore = self._orig_scan_semaphore
```

---

### 6.3 `P44B-ADM-03`: Deterministic Waiter Observation (CPython-Specific Implementation Test)

#### Runtime Scope Note
Test `P44B-ADM-03` inspects `sem._waiters` and `sem._value`, which are private internal attributes of CPython's standard library `asyncio.Semaphore`. This test is deliberately designed as a **CPython 3.10+ specific white-box test** to verify that waiter registration, task cancellation, and FIFO queue drainage function without permit leakage or corruption. It is documented as an implementation-specific test, not a portable cross-runtime asyncio contract.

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
            asyncio.get_running_loop().call_soon(self.waiter_enqueued.set)
        return await super().acquire()
```

#### Execution & Invariance Check
1. Task 1 holds permit: `await sem.acquire()`. Assert `sem._value == 0`.
2. Task 2 runs: `task2 = self.register_task(asyncio.create_task(sem.acquire()))`.
3. Await `sem.waiter_enqueued.wait()`.
4. Assert `sem._waiters is not None and len(sem._waiters) == 1` (verified proof that Task 2 is registered in CPython waiter queue).
5. Cancel Task 2: `task2.cancel()`. Await `task2` catching `asyncio.CancelledError`.
6. Assert `len(sem._waiters) == 0`.
7. Release Task 1: `sem.release()`. Assert `sem._value == 1`.
8. Task 3 acquires permit: `await asyncio.wait_for(sem.acquire(), timeout=0.5)`. Assert `sem._value == 0`.
9. Release permit: `sem.release()`. Assert `sem._value == 1` (zero net permit leakage).

---

### 6.4 `P44B-ADM-05`: Lifespan Shutdown, Worker Release & Callback Execution Ordering

#### Lifecycle Ordering Specification
Test `P44B-ADM-05` validates that when application shutdown occurs while a background worker thread is still actively processing a scan, the worker can safely exit, transition its slot, and return its permit to the semaphore via event-loop callbacks, even after `app.state.scan_semaphore` has been cleared to `None`.

The test follows an explicit six-step lifecycle ordering:

```
[Step 1: Ingestion & Worker Hold]
  │──> Lifespan entered on test_app; sem = test_app.state.scan_semaphore
  │──> sem.acquire() holds permit; slot created in DEPENDENCY_OWNED
  │──> Background worker starts, executes slot.accept_worker() (state -> WORKER_ACCEPTED)
  │──> Worker signals worker_entered.set() and blocks on worker_hold.wait()
  │
[Step 2: Lifespan Context Shutdown]
  │──> Orchestrator exits lifespan: await test_lifespan.__aexit__(None, None, None)
  │──> Assert test_app.state.scan_semaphore is None
  │──> (Worker thread is STILL active and holding slot)
  │
[Step 3: Worker Release & Slot Transition]
  │──> Orchestrator unblocks worker: worker_hold.set()
  │──> Worker calls slot.release_from_worker()
  │──> Slot transitions to SlotState.RELEASED
  │──> Slot schedules loop.call_soon_threadsafe(sem.release)
  │
[Step 4: Worker Join & Non-Blocking Thread Quiescence]
  │──> Orchestrator joins worker: await asyncio.to_thread(worker_thread.join, timeout=2.0)
  │──> Assert not worker_thread.is_alive() (thread fully terminated)
  │
[Step 5: Event Loop Callback Drainage]
  │──> Orchestrator yields to loop: await asyncio.sleep(0.01)
  │──> Scheduled call_soon_threadsafe(sem.release) executes
  │
[Step 6: Semaphore & Slot Verification]
  │──> Assert slot.state == SlotState.RELEASED
  │──> Assert sem._value == 1 (permit successfully restored to original semaphore instance)
```

```python
async def test_p44b_adm_05_lifespan_shutdown_and_worker_release(self):
    test_app = FastAPI(lifespan=lifespan)
    test_lifespan = lifespan(test_app)
    await test_lifespan.__aenter__()

    sem = test_app.state.scan_semaphore
    loop = asyncio.get_running_loop()
    await sem.acquire() # Permit held for slot

    slot = ScanAdmissionSlot(loop, sem)
    worker_entered = threading.Event()
    worker_hold = threading.Event()

    def background_worker():
        if slot.accept_worker():
            worker_entered.set()
            worker_hold.wait()
            slot.release_from_worker()

    th = threading.Thread(target=background_worker, name="adm_05_worker")
    self.register_thread(th, unblock_callback=worker_hold.set)
    th.start()

    try:
        # Step 1: Wait for worker to enter WORKER_ACCEPTED
        await asyncio.to_thread(worker_entered.wait, timeout=2.0)
        self.assertEqual(slot.state, SlotState.WORKER_ACCEPTED)

        # Step 2: Lifespan shutdown occurs while worker is active
        await test_lifespan.__aexit__(None, None, None)
        self.assertIsNone(test_app.state.scan_semaphore)

        # Step 3: Unblock worker
        worker_hold.set()

        # Step 4: Non-blocking thread join
        await asyncio.to_thread(th.join, timeout=2.0)
        self.assertFalse(th.is_alive())

        # Step 5: Drain loop callback
        await asyncio.sleep(0.01)

        # Step 6: Verify slot released and permit restored
        self.assertEqual(slot.state, SlotState.RELEASED)
        self.assertEqual(sem._value, 1)
    finally:
        worker_hold.set()
        if th.is_alive():
            await asyncio.to_thread(th.join, timeout=1.0)
```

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
- **RAT-08 Direct Reset Invocation:**
  ```python
  def test_p44b_rat_08_rate_limiter_reset(self):
      now = time.monotonic()
      with limiter._lock:
          limiter._records["test_ip_key"].append(now)
          limiter._records["test_user_key"].append(now - 10.0)
          limiter._check_count = 15

      self.assertEqual(len(limiter._records), 2)
      self.assertEqual(limiter._check_count, 15)

      # Execute reset public API
      limiter.reset()

      # Assert completely cleared
      with limiter._lock:
          self.assertEqual(len(limiter._records), 0)
          self.assertEqual(limiter._check_count, 0)
  ```

---

### 8.2 Fully Executable Regression Test Procedures (`P44B-REG-01` to `P44B-REG-03`)

#### `P44B-REG-01`: Phase 3 Deterministic Engine Invariance (Specification Derived from Frozen Source Rules)
> **Note on Verification Status:** The expected values below (`rule_score == 65`, exactly 2 evidence items: primary `ADV_FEE_REGISTRATION_1` + corroborated `ADV_FEE_REGISTRATION_7_31`) are specification expectations derived directly from static analysis of the frozen Phase 3 deterministic rule engine (`app/services/detection/service.py`). They do not represent a newly executed test run during this specification phase.

```python
def test_p44b_reg_01_phase3_deterministic_engine_invariance(self):
    # Anchor Input 1: Demand for registration fee
    content_fee = "Please pay the registration fee before starting."
    score_fee = calculate_risk_score(content_fee)
    self.assertEqual(score_fee, 65)
    self.assertEqual(get_verdict(score_fee), "High Risk")

    result_fee = analyze_job_posting(content_fee)
    self.assertEqual(result_fee.rule_score, 65)
    # Specification expectation derived from frozen Phase 3 rule definitions:
    # Generates 2 evidence items (primary match + corroborated occurrence)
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
        user = User(email="telemetry_user@example.com", password_hash="hash")
        db.add(user); db.commit(); db.refresh(user)
        token = create_access_token(user.id)

        resolved_user = get_current_user(token=token, db=db)
        insp = sa_inspect(resolved_user)
        self.assertTrue(insp.detached, "User instance must be detached from session")
        self.assertIsNone(insp.session, "User instance must have no active session binding")
        self.assertNotIn(resolved_user, db, "User instance must not be in session identity map")
        self.assertEqual(resolved_user.id, user.id)
        self.assertEqual(resolved_user.email, "telemetry_user@example.com")
        self.assertIsNotNone(resolved_user.created_at)

        dirty_user = User(email="dirty_user@example.com", password_hash="hash")
        db.add(dirty_user)
        self.assertIn(dirty_user, db.new)
        _ = get_current_user(token=token, db=db) # Internally executes db.rollback()
        self.assertNotIn(dirty_user, db.new)
        self.assertIsNone(db.execute(select(User).where(User.email == "dirty_user@example.com")).scalar_one_or_none())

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
| `P44B-ADM-01` | P0 | `scan_admission_control` | Patch timeout=0.15s; 10 AnyIO workers enter `Barrier(11)`; submit 11th; confirm all 10 synchronous workers exit. | 11th gets HTTP 503 (`Retry-After: 5`); 10 get HTTP 201; 10 synchronous worker exits confirmed | `workers_release_event.set()` in try/finally | `app/core/rate_limit.py` L142–147 |
| `P44B-ADM-02` | P0 | `scan_admission_control` | Saturated `test_sem(1)` (`await test_sem.acquire()`); call `asend(None)` on dependency. | Raises `HTTPException(503)` (`Retry-After: 5`); dependency owns 0 permits | `await gen.aclose()`; `test_sem.release()`; `test_sem._value == 1` | `app/core/rate_limit.py` L130–147 |
| `P44B-ADM-03` | P0 | `scan_admission_control` | Wait on `waiter_enqueued` event; verify `len(_waiters) == 1`; cancel Task 2; release Task 1. (CPython 3.10+ specific). | `CancelledError` caught; Task 3 acquires sem ($\Delta = 0$) | Release permits; `sem._value == 1` | `app/core/rate_limit.py` L136 |
| `P44B-ADM-04` | P0 | `create_scan_endpoint` | Worker encounters `slot.accept_worker() == False`. | Raises HTTP 499 (detail="Request was cancelled..."); `create_scan` skipped | None | `app/routers/scan.py` L33–37 |
| `P44B-ADM-05` | P0 | `lifespan` / `ScanAdmissionSlot` | Ingestion & worker hold -> Lifespan shutdown -> Worker release -> Worker join -> Callback drain -> Verify. | `test_app.state.scan_semaphore is None`; thread terminated; permit restored to `sem` | Join thread; `sem._value == 1` | `app/main.py` L16–18 |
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
| `P44B-CFG-09` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies(["10.0.0.1", "172.16.0.0/12"])`.| Returns `["10.0.0.1", "172.16.0.0/12"]` | None | `app/core/config.py` L72–77 |
| `P44B-CFG-10` | P1 | `Settings` | `Settings.parse_and_validate_trusted_proxies(12345)`. | Raises `TypeError` | None | `app/core/config.py` L75–76 |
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
| `P44B-DB-01` | P0 | `get_db` | Dependency yield, commit on success, rollback on error. | Rollback invoked on exception; connection closed | None | `app/core/database.py` L35–45 |
| `P44B-DB-02` | P0 | `create_engine` | Isolated subprocess with `postgresql+psycopg` URL. | `pool_size=5`, `max_overflow=5`, `pool_pre_ping=True` verified | Subprocess clean exit | `app/core/database.py` L15–30 |
| `P44B-DB-03` | P0 | `engine_kwargs` | Runtime configuration check on `app.core.database`. | `engine_kwargs["pool_pre_ping"] == True`, `getattr(pool, "_pre_ping") is True` | None | `app/core/database.py` L25–30 |
| `P44B-RAT-01` | P0 | `register_rate_limiter` | 3 registration attempts within 1 minute from same IP. | First 3 return 201/400; 4th returns 429 (`Retry-After: 60`) | `limiter.reset()` | `app/routers/user.py` L18 |
| `P44B-RAT-02` | P0 | `register_rate_limiter` | Fast-fail: submit 4th request with missing email. | Returns 429 (rate limit checked BEFORE validation) | `limiter.reset()` | `app/routers/user.py` L18 |
| `P44B-RAT-03` | P0 | `scan_history_rate_limiter`| Authenticated user submits 11 history requests in 1 min. | First 10 return 200; 11th returns 429 (`Retry-After: 60`) | `limiter.reset()` | `app/routers/scan.py` L57 |
| `P44B-RAT-04` | P0 | `scan_history_rate_limiter`| User 1 exhausts history rate limit; User 2 submits request.| User 1 gets 429; User 2 gets 200 (isolated by user ID) | `limiter.reset()` | `app/routers/scan.py` L57 |
| `P44B-RAT-05` | P0 | `scan_history_rate_limiter`| User 1 on IP A exhausts quota; User 1 moves to IP B. | User 1 still gets 429 (keyed on user ID, not IP) | `limiter.reset()` | `app/routers/scan.py` L57 |
| `P44B-RAT-06` | P0 | `SlidingWindowRateLimiter` | Monotonic clock advance: submit 3 requests; advance 61s. | 4th request succeeds (window expired) | `limiter.reset()` | `app/core/rate_limit.py` L230–235 |
| `P44B-RAT-07` | P0 | `SlidingWindowRateLimiter` | Concurrency stress: 20 parallel requests against limit=5. | Exactly 5 succeed; 15 return 429 (threadsafe lock) | `limiter.reset()` | `app/core/rate_limit.py` L220–240 |
| `P44B-RAT-08` | P0 | `SlidingWindowRateLimiter` | Seed records with `now = time.monotonic()`; call `limiter.reset()`. | `len(limiter._records) == 0` and `_check_count == 0` verified under lock | None | `app/core/rate_limit.py` L237–241 |
| `P44B-HLT-01` | P0 | `health_check` | Route inspection + ASGI dispatch wrapping `anyio.to_thread.run_sync`. | `iscoroutinefunction is True`; returns 200 `{"status": "Healthy"}`; 0 AnyIO calls | None | `app/main.py` L35–41 |
| `P44B-HLT-02` | P0 | `lifespan` | Enter lifespan on isolated `FastAPI` instance $\implies$ inspect semaphore. | Inside: `Semaphore(settings.SCAN_MAX_CONCURRENCY)`; Outside: `None` | Exit lifespan | `app/main.py` L10–19 |
| `P44B-REG-01` | P0 | `Phase 3 Engine` | Specification-derived rule check on test listings (frozen Phase 3 rules). | Score 65 vs 0; 2 items (`ADV_FEE_REGISTRATION_1`, `_7_31`) verified; 0 drift | None | `tests/test_backend.py` L327–351 |
| `P44B-REG-02` | P0 | `Phase 4.2 Fallback` | Patch Gemini API to fail; then simulate dual failure. | Gemini fail $\implies$ 201 deterministic mode; Dual fail $\implies$ 503 (`Retry-After: 30`) | Clear patches | `app/services/scan_services.py` L16–18 |
| `P44B-REG-03` | P0 | `Phase 4.3 Telemetry` | Authenticate user; read `user.id`, `user.email`; capture telemetry log record. | No `DetachedInstanceError`; record contains `scan_id`, `analysis_mode`, `scan_service_duration_ms` | Reset loggers | `app/services/scan_services.py` L25–38 |

---

## 11. PYTEST EXECUTION & ACCEPTANCE COMMANDS

1. **Dedicated Phase 4.4-B Suite Execution (Target Specification):**
   ```bash
   pytest tests/test_backend.py -v -k "test_p44b_"
   ```
   **Expected Acceptance Verification:** `61 passed, 0 failed, 0 errors` (target guideline: ~15–30s on local development workstation, non-normative performance target).
2. **Full Backend Suite Regression Execution (Target Specification):**
   ```bash
   pytest tests/test_backend.py -v
   ```
   **Expected Acceptance Verification:** `284 passed, 0 failed, 0 errors` (61 dedicated + 223 baseline).

---

## 12. REVISION 10 TO REVISION 11 CORRECTION TRACEABILITY

| Issue ID | Revision 10 Vulnerability | Revision 11 Authoritative Resolution |
|---|---|---|
| **P0: ADM-02 Incomplete Saturation** | Revision 10 acquired 1 permit on a 10-permit semaphore, leaving 9 permits available so `gen.asend(None)` succeeded instead of timing out with 503. | Configured dedicated `test_sem(1)` bound to `app.state.scan_semaphore` and acquired its permit prior to generator advancement. Saturated state (`test_sem.locked() is True`) is verified before advancing, demonstrably producing the expected 503 timeout. |
| **P0: Surviving-Work Global State Inconsistency** | Revision 10 aborted lifespan exit and skipped semaphore restoration when tasks survived, but still restored overrides and settings and reset the limiter, leaving surviving tasks executing against a half-mutated global state. | Implemented a complete 3-stage recovery protocol: unblock workers -> bounded cancellation drain -> extended drain with diagnostics -> brief unwinding yield (`await asyncio.sleep(0.05)`) -> complete, coordinated restoration of lifespan exit, semaphore reference, overrides, settings, and limiter. The active-work gate strictly protects database memory safety (aborts drop/dispose), while teardown fails fast with full diagnostic traceback. |
| **P1: ADM-01 Synchronous Worker-Thread Exit** | Synchronous worker functions executed in AnyIO threadpool workers not tracked in `_active_threads`. Draining async tasks did not prove the 10 synchronous worker functions had exited `create_scan`. | Added explicit synchronous completion synchronization: `workers_completed_count` with `threading.Lock()` and `workers_all_exited_event = threading.Event()`. Inside `blocking_create_scan`'s `finally:` block, workers increment the counter and set the event when count reaches 10. Orchestrator explicitly awaits `workers_all_exited_event.wait(timeout=5.0)` before task drain and database teardown. |
| **P1: ADM-02 Permit Ownership Model** | Missing explicit explanation of permit ownership across setup, dependency timeout, and cleanup. | Formally documented that `scan_admission_control` takes ownership of 0 permits on timeout (`acquired == False`, `slot == None`). `gen.aclose()` releases 0 permits. Setup releases its own acquired permit, asserting `test_sem._value == 1` and `not test_sem.locked()`, proving zero leakage and zero double-release. |
| **P1: ADM-03 CPython Attributes Scope** | Private attributes `_waiters` and `_value` used without qualification. | Explicitly documented as a CPython 3.10+ specific white-box test verifying waiter queue mechanics and fairness, noting it is not a portable cross-runtime asyncio contract. |
| **P1: ADM-05 Lifecycle Ordering** | Ordering between lifespan shutdown, worker unblock, worker join, callback drain, and semaphore verification was partially ambiguous. | Established explicit 6-step lifecycle ordering: Ingestion & worker hold -> Lifespan context shutdown -> Worker unblock & release -> Non-blocking worker join -> Loop callback drain -> Semaphore & slot verification. |
| **P1: REG-01 Verification Status Grounding** | Claim of "Empirically Verified" in header could be misconstrued as an executed test run during the specification phase. | Re-titled and clarified: values are derived from static analysis of frozen Phase 3 rule definitions (`app/services/detection/service.py`), not claimed as a freshly executed test run. |
| **P1: Test Inventory Arithmetic Qualification** | Counts (61 dedicated, 223 baseline, 284 combined) presented without qualification. | Formally clarified that 61 represents the planned dedicated inventory, 223 represents the existing repository baseline, and 284 is the combined target; neither represents a freshly executed test result. |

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

**PHASE 4.4-B DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 11 COMPLETE. AWAITING USER REVIEW AND EXPLICIT IMPLEMENTATION AUTHORIZATION.**
