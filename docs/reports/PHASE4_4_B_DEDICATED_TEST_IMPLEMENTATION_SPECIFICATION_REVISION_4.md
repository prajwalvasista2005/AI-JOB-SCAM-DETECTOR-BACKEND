# AI JOB SCAM DETECTOR — PHASE 4.4-B
# DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 4

**Document Identifier:** `P44B-TEST-SPEC-REV-4`  
**Repository Working Directory:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Branch:** `main` | **HEAD:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665`  
**Target Specification File:** `PHASE4_4_B_DEDICATED_TEST_IMPLEMENTATION_SPECIFICATION_REVISION_4.md`  
**Creation Timestamp:** `2026-11-08T15:20:00+05:30`  
**Status:** SPECIFICATION COMPLETE — AWAITING EXPLICIT USER IMPLEMENTATION AUTHORIZATION  

---

## 1. DOCUMENT CONTROL & METADATA

| Attribute | Specification Value |
|---|---|
| **Document Title** | Phase 4.4-B Dedicated Test Implementation Specification — Revision 4 |
| **Author** | Senior Backend Test Architect |
| **Target Test Location** | `tests/test_backend.py` (Class `TestPhase44BProductionStabilization`) |
| **Dedicated Test Count** | **61 tests** (Method prefix `test_p44b_`) |
| **Baseline Test Count** | **223 tests** (Existing Phase 1–4.3 tests in `tests/test_backend.py`) |
| **Combined Test Count** | **284 tests** ($61 + 223 = 284$) |
| **Preceding Revisions** | Revision 1, Revision 2, Revision 3 (All preserved intact on disk) |

---

## 2. SCOPE & ABSOLUTE AUTHORIZATION BOUNDARIES

1. **Specification Only:** Strictly zero application code modifications in `app/`, zero test implementation in `tests/`, zero test execution, and zero package installations.
2. **Git Baseline Preservation:** Zero Git staging, commits, branch operations, resets, reverts, stashes, or cleanups. Working tree retains 9 tracked modified files and 33 untracked files.
3. **Protected Files Freeze:** `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` and `app/services/detection/` (Phase 3 deterministic heuristic engine) remain strictly frozen.

---

## 3. SOURCE ARCHITECTURE SUMMARY & VERIFIED CONTRACTS

Empirical inspection of repository files establishes the following verified production contracts:

| Interface / Component | Source File & Line | Verified Contract & Signature |
|---|---|---|
| `SlotState` | `app/core/rate_limit.py` L50–53 | Enum: `DEPENDENCY_OWNED = 0`, `WORKER_ACCEPTED = 1`, `RELEASED = 2` |
| `ScanAdmissionSlot` | `app/core/rate_limit.py` L64–98 | `__init__(loop, sem)`: `accept_worker() -> bool`, `release_from_dependency()`, `release_from_worker()` |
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

## 4. STANDARDIZED CONTRACTS & FIXTURE ARCHITECTURE

### 4.1 Permitted Semaphore Acquisition Contract (SLOT-01 to 10)
To eliminate capacity corruption:
- **Contract:** Any test calling `slot.release_from_dependency()` or `slot.release_from_worker()` MUST explicitly acquire the underlying semaphore permit first (`await sem.acquire()`).
- **Invariance:** Slot release schedules `sem.release()`, restoring capacity to initial state (net $\Delta = 0$).

### 4.2 Non-Invasive 11-Step Fixture Lifecycle Protocol
The base test harness inherits from `unittest.IsolatedAsyncioTestCase` and implements strict lifecycle ordering:

```python
class Phase44BBaseTestCase(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._active_clients: list[httpx.AsyncClient] = []
        self._active_tasks: list[asyncio.Task] = []
        self._active_threads: list[threading.Thread] = []
        self._lifespan_ctx = None
        self._orig_settings = {}
        
        limiter.reset()
        self.engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(bind=self.engine)
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
        app.dependency_overrides[get_db] = lambda: self._db_override()

    def _db_override(self):
        db = self.SessionLocal()
        try: yield db
        finally: db.close()

    def patch_setting(self, key: str, val: Any):
        if key not in self._orig_settings:
            self._orig_settings[key] = getattr(settings, key)
        setattr(settings, key, val)

    async def asyncTearDown(self):
        # 1. Drain active HTTP clients
        for c in self._active_clients:
            await c.aclose()
        # 2. Cancel outstanding async tasks
        for t in self._active_tasks:
            if not t.done(): t.cancel()
        # 3. Join worker threads non-blockingly without stalling the event loop
        for th in self._active_threads:
            if th.is_alive():
                await asyncio.to_thread(th.join, timeout=2.0)
                assert not th.is_alive(), f"Worker thread {th.name} failed to terminate"
        # 4. Resolve remaining async tasks
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)
        # 5. Exit application lifespan
        if self._lifespan_ctx is not None:
            await self._lifespan_ctx.__aexit__(None, None, None)
            self._lifespan_ctx = None
        # 6. Clear overrides
        app.dependency_overrides.clear()
        # 7. Restore settings
        for k, v in self._orig_settings.items():
            setattr(settings, k, v)
        # 8. Reset rate-limiter state
        limiter.reset()
        # 9. Clear global semaphore fallback
        if hasattr(app.state, "scan_semaphore"):
            app.state.scan_semaphore = None
        # 10. Dispose database engine
        Base.metadata.drop_all(bind=self.engine)
        self.engine.dispose()
```

---

## 5. ISOLATED SUBPROCESS ENGINE TEST STRATEGY (P0-2)

Because `app/core/database.py` constructs its module-level `engine = create_engine(...)` upon initial import, testing non-sqlite engine branches in the parent process leaks state and risks `psycopg` driver errors.

**Subprocess Isolation Strategy:** Test `P44B-DB-02` executes in an independent Python subprocess:
```python
def test_p44b_postgresql_engine_configuration_isolated(self):
    """Executes PostgreSQL engine construction in a fully isolated subprocess."""
    script = (
        "import sys; from unittest.mock import patch; "
        "from app.core.config import settings; "
        "pg_url = 'postgresql+psycopg://user:pass@localhost:5432/scamdb'; "
        "with patch('sqlalchemy.create_engine') as mock_ce, patch.object(settings, 'DATABASE_URL', pg_url): "
        "    import app.core.database; "
        "    called_url, kwargs = mock_ce.call_args; "
        "    assert called_url[0] == pg_url; "
        "    assert kwargs['pool_size'] == 5; "
        "    assert kwargs['max_overflow'] == 5; "
        "    assert kwargs['pool_timeout'] == 15.0; "
        "    assert kwargs['pool_recycle'] == 1800; "
        "    assert kwargs['pool_pre_ping'] is True; "
        "    sys.exit(0)"
    )
    res = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    self.assertEqual(res.returncode, 0, f"Subprocess failed:\n{res.stderr}")
```
**Isolation Guarantee:** Parent process `sys.modules`, `app.core.database`, and SQLite fixtures remain 100% clean and unpolluted.

---

## 6. CONCURRENCY ADMISSION, WAITER SYNCHRONIZATION & SHUTDOWN STRATEGY

### 6.1 Admission Generator Testing (`P44B-ADM-02`)
`scan_admission_control` is an async generator (`async def ... -> AsyncGenerator`). To unit-test it when capacity is exhausted:
```python
async def test_p44b_admission_generator_timeout(self):
    sem = asyncio.Semaphore(1)
    await sem.acquire() # Exhaust permit
    self.patch_setting("SCAN_CONCURRENCY_TIMEOUT_SECONDS", 0.05)
    request = Request(scope={"type": "http", "app": app})
    app.state.scan_semaphore = sem
    
    gen = scan_admission_control(request)
    with self.assertRaises(HTTPException) as ctx:
        await gen.asend(None)
    self.assertEqual(ctx.exception.status_code, 503)
    self.assertEqual(ctx.exception.headers["Retry-After"], "5")
    self.assertEqual(ctx.exception.detail, "Scan processing capacity is temporarily saturated. Please retry shortly.")
```

### 6.2 Deterministic Saturation Test (`P44B-ADM-01`)
Proves 10 active workers hold permits before 11th request is submitted:
1. `workers_entered_barrier = threading.Barrier(11)` (10 worker threads + main test orchestrator).
2. `workers_release_event = threading.Event()`.
3. In `patch("app.routers.scan.create_scan")`: worker calls `workers_entered_barrier.wait(timeout=5.0)`, then waits on `workers_release_event.wait(timeout=5.0)`.
4. Launch 10 requests via `httpx.AsyncClient` with `ASGITransport(app=app)`.
5. Orchestrator calls `await asyncio.to_thread(workers_entered_barrier.wait, timeout=5.0)`.
6. Verified: All 10 workers are actively executing. Submit 11th request.
7. Assert 11th request returns HTTP 503 (`Retry-After: 5`, detail="Scan processing capacity is temporarily saturated. Please retry shortly.").
8. `workers_release_event.set()`. All 10 initial requests complete with HTTP 201.

### 6.3 Deterministic Waiter Registration Synchronization (`P44B-ADM-03`)
Replaces poll loops with deterministic waiter registration:
```python
class SynchronizedSemaphore(asyncio.Semaphore):
    def __init__(self, value=1):
        super().__init__(value)
        self.waiter_registered = asyncio.Event()

    async def acquire(self):
        if self._value <= 0:
            loop = asyncio.get_running_loop()
            loop.call_soon(self.waiter_registered.set)
        return await super().acquire()
```
1. Task 1 acquires permit: `await sem.acquire()`.
2. Task 2 runs `await sem.acquire()`. Orchestrator calls `await sem.waiter_registered.wait()`. Task 2 is guaranteed queued in waiter queue.
3. Diagnostic assert: `bool(getattr(sem, "_waiters", None)) is True`.
4. Cancel Task 2: `task2.cancel()`.
5. Catch `CancelledError`. Release Task 1: `sem.release()`.
6. Capacity Recovery: Task 3 immediately executes `await asyncio.wait_for(sem.acquire(), timeout=0.5)`. Permit released ($\Delta = 0$).

### 6.4 Shutdown Test with Permit Acquisition (`P44B-ADM-05`)
1. Enter lifespan: `self._lifespan_ctx = lifespan(app); await self._lifespan_ctx.__aenter__()`.
2. **Acquire Permit:** `await app.state.scan_semaphore.acquire()`.
3. Instantiate slot: `slot = ScanAdmissionSlot(loop, app.state.scan_semaphore)`.
4. Worker thread starts: `slot.accept_worker() is True`; signals `worker_entered = threading.Event()`; blocks on `worker_hold = threading.Event()`.
5. Await `await asyncio.to_thread(worker_entered.wait, timeout=2.0)`.
6. Exit lifespan: `await self._lifespan_ctx.__aexit__(None, None, None); self._lifespan_ctx = None`.
7. Assert `app.state.scan_semaphore is None`.
8. Unblock worker: `worker_hold.set()`.
9. **Non-blocking Join & Alive Check:** `await asyncio.to_thread(worker_thread.join, timeout=2.0); self.assertFalse(worker_thread.is_alive())`.
10. Assert `slot.state == SlotState.RELEASED`.
11. Assert capacity recovery on captured semaphore: `await sem.acquire()`.

---

## 7. MOCKING AND PATCH-TARGET MAP

| Purpose | Exact Source Import Location | Correct Patch Target String |
|---|---|---|
| **Scan Execution** | `app/routers/scan.py` L16: `from app.services.scan_services import create_scan` | `patch("app.routers.scan.create_scan")` |
| **Scan History Query** | `app/routers/scan.py` L19: `from app.services.scan_services import get_user_scans` | `patch("app.routers.scan.get_user_scans")` |
| **Password Hashing Spy** | `app/core/security.py` L3: `pwd_context = CryptContext(...)` | `patch.object(pwd_context, "hash", wraps=pwd_context.hash)` |
| **Database Engine Factory** | Subprocess-isolated test harness | `patch("sqlalchemy.create_engine")` |
| **AnyIO Dispatch Spy** | Route execution dispatcher | `patch("anyio.to_thread.run_sync", wraps=anyio.to_thread.run_sync)` |
| **Event Loop Callback Spy** | Test event loop instance | `patch.object(test_loop, "call_soon_threadsafe")` |

---

## 8. COMPLETE TEST INVENTORY & UNIFIED IMPLEMENTATION MATRIX (61 TESTS)

All 61 dedicated tests are assigned stable IDs and mapped to target components, execution sequences, expected results, and source lines:

| Test ID | Pri | Target Symbol | Action & Synchronization Sequence | Expected Measurable Result | Cleanup & Teardown | Source Ref |
|---|---|---|---|---|---|---|
| `P44B-SLOT-01` | P0 | `ScanAdmissionSlot` | Instantiate `slot = ScanAdmissionSlot(loop, sem)`. | `slot.state == SlotState.DEPENDENCY_OWNED` | None | `app/core/rate_limit.py` L64–67 |
| `P44B-SLOT-02` | P0 | `accept_worker` | `slot = ScanAdmissionSlot(loop, sem); slot.accept_worker()`. | Returns `True`, state becomes `WORKER_ACCEPTED` | None | `app/core/rate_limit.py` L79–83 |
| `P44B-SLOT-03` | P0 | `accept_worker` | Transition to `RELEASED`; call `accept_worker()`. | Returns `False`, state remains `RELEASED` | None | `app/core/rate_limit.py` L82–83 |
| `P44B-SLOT-04` | P0 | `release_from_dependency` | `await sem.acquire()`; slot in `DEPENDENCY_OWNED`; call `release_from_dependency()`. | State becomes `RELEASED`; `sem.release()` scheduled | Reset sem | `app/core/rate_limit.py` L85–91 |
| `P44B-SLOT-05` | P0 | `release_from_dependency` | Slot in `WORKER_ACCEPTED`; call `release_from_dependency()`. | State remains `WORKER_ACCEPTED` (no-op) | None | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-06` | P0 | `release_from_worker` | `await sem.acquire()`; slot in `WORKER_ACCEPTED`; call `release_from_worker()`. | State becomes `RELEASED`; `sem.release()` scheduled | Reset sem | `app/core/rate_limit.py` L93–98 |
| `P44B-SLOT-07` | P0 | `release_from_worker` | Slot in `DEPENDENCY_OWNED`; call `release_from_worker()`. | State remains `DEPENDENCY_OWNED` (no-op) | None | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-08` | P0 | `release_from_worker` | Slot in `RELEASED`; call `release_from_worker()`. | State remains `RELEASED` (idempotent no-op) | None | `app/core/rate_limit.py` L102–103 |
| `P44B-SLOT-09` | P0 | `_release_internal` | `test_loop.close()`; call `slot.release_from_worker()`. | State becomes `RELEASED`; callback skipped; zero errors | None | `app/core/rate_limit.py` L104–108 |
| `P44B-SLOT-10` | P0 | `_release_internal` | Patch `call_soon_threadsafe` to raise `RuntimeError`; call `release_from_worker()`. | State becomes `RELEASED`; `RuntimeError` caught cleanly | None | `app/core/rate_limit.py` L105–108 |
| `P44B-ADM-01` | P0 | `scan_admission_control` | 10 workers enter `Barrier(11)`; submit 11th request. | 11th gets HTTP 503 (`Retry-After: 5`); 10 get HTTP 201 | Set release event | `app/core/rate_limit.py` L142–147 |
| `P44B-ADM-02` | P0 | `scan_admission_control` | `await sem.acquire()`; call `asend(None)` on dependency. | Raises `HTTPException(503)` with `Retry-After: 5` | Reset sem | `app/core/rate_limit.py` L130–147 |
| `P44B-ADM-03` | P0 | `scan_admission_control` | Wait on `waiter_registered` event; cancel Task 2; release Task 1. | `CancelledError` unswallowed; Task 3 acquires sem ($\Delta = 0$) | Release permits | `app/core/rate_limit.py` L136 |
| `P44B-ADM-04` | P0 | `create_scan_endpoint` | Worker encounters `slot.accept_worker() == False`. | Raises HTTP 499 (detail="Request was cancelled..."); `create_scan` skipped | None | `app/routers/scan.py` L33–37 |
| `P44B-ADM-05` | P0 | `lifespan` / `ScanAdmissionSlot` | Acquire sem; start worker; exit lifespan; release worker; non-blocking join. | `app.state.scan_semaphore is None`; thread terminated; sem recoverable | Join thread | `app/main.py` L16–18 |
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
| `P44B-PRX-18` | P1 | `get_client_ip` | `TRUSTED_PROXIES=["10.0.0.1"]`, direct `10.0.0.1`, `XFF: "[2001:db8::1], 10.0.0.2"`.| **RISK-02:** Brackets intact $\implies$ Raises HTTP 400 | None | `app/core/rate_limit.py` L260, 320–326 |
| `P44B-DB-01` | P1 | `database` | SQLite engine creation: `DATABASE_URL="sqlite:///:memory:"`. | Engine created without QueuePool kwargs; `pre_ping=True` | Dispose | `app/core/database.py` L12–21 |
| `P44B-DB-02` | P1 | `database` | Isolated subprocess execution patching `create_engine` and PostgreSQL URL. | Verified: `pool_size=5`, `max_overflow=5`, `timeout=15.0`, `recycle=1800` | Subprocess | Section 5 Harness |
| `P44B-DB-03` | P1 | `database` | Inspect `engine_kwargs` definition in `app/core/database.py`. | `"pool_pre_ping": settings.DB_POOL_PRE_PING` present unconditionally | None | `app/core/database.py` L7–9 |
| `P44B-RAT-01` | P0 | `register_user` | Send 5 registrations from `198.51.100.1` (unique emails); send 6th. | 1–5 get 201; 6th gets HTTP 429 + `Retry-After: <int>` | `limiter.reset()` | `app/routers/user.py` L16–21 |
| `P44B-RAT-02` | P0 | `register_user` | Spy on `pwd_context.hash`; submit 6 registrations from same IP. | 6th gets 429; `pwd_context.hash` call count is strictly 5 | `limiter.reset()` | `app/core/security.py` L13 |
| `P44B-RAT-03` | P1 | `register_user` | Submit 6 registrations from same IP; query `User` row count in SQLite. | 6th gets 429; `User` table row count is strictly 5 | `limiter.reset()` | `app/routers/user.py` L19–22 |
| `P44B-RAT-04` | P0 | `get_user_scans_endpoint` | Authenticate User 1; submit 30 requests to `GET /scan/`; submit 31st. | 1–30 get 200; 31st gets HTTP 429 + `Retry-After: <int>` | `limiter.reset()` | `app/routers/scan.py` L55–63 |
| `P44B-RAT-05` | P0 | `get_user_scans_endpoint` | Submit `GET /scan/` with invalid bearer token. | Returns HTTP 401; `limiter._records` remains empty (0 quota consumed) | None | `app/core/rate_limit.py` L374–382 |
| `P44B-RAT-06` | P1 | `get_user_scans_endpoint` | Spy on `get_user_scans`; submit 31 history requests for User 1. | 31st gets 429; `get_user_scans` call count is strictly 30 | `limiter.reset()` | `app/routers/scan.py` L61–69 |
| `P44B-RAT-07` | P1 | `get_user_scans_endpoint` | Exhaust User 1 quota (31st gets 429); submit `GET /scan/` for User 2. | User 2 receives HTTP 200 (user quotas strictly isolated) | `limiter.reset()` | `app/core/rate_limit.py` L381–384 |
| `P44B-RAT-08` | P1 | `SlidingWindowRateLimiter` | Seed `limiter._records["test_key"] = deque([t])`; call `limiter.reset()`. | `len(limiter._records) == 0` and `_check_count == 0` verified under lock | None | `app/core/rate_limit.py` L237–241 |
| `P44B-HLT-01` | P0 | `health_check` | Route inspection + ASGI dispatch via `httpx.ASGITransport(app=app)`. | `iscoroutinefunction is True`; returns 200 `{"status": "Healthy"}`; 0 AnyIO tokens | None | `app/main.py` L35–41 |
| `P44B-HLT-02` | P0 | `lifespan` | Enter lifespan $\implies$ inspect semaphore; exit lifespan $\implies$ inspect. | Inside: `Semaphore(10)`; Outside: `app.state.scan_semaphore is None` | Exit lifespan | `app/main.py` L10–19 |
| `P44B-REG-01` | P0 | `Phase 3 Engine` | Execute baseline heuristic evaluation on test listing. | Scores, matched rules, and qualification flags match baseline with 0 drift | None | `tests/test_backend.py` L4500+ |
| `P44B-REG-02` | P0 | `Phase 4.2 Fallback` | Patch Gemini API to fail; then simulate dual failure. | Gemini fail $\implies$ 201 deterministic mode; Dual fail $\implies$ 503 (`Retry-After: 30`) | Clear patches | `app/services/scan_services.py` L14–16 |
| `P44B-REG-03` | P0 | `Phase 4.3 Telemetry` | Authenticate user; read `user.id`, `user.email`; capture telemetry log record. | No `DetachedInstanceError`; record contains `scan_id`, `analysis_mode`, `latency_ms` | Reset loggers | `app/core/dependencies.py` L54–57 |

---

## 9. CONCRETE REGRESSION TEST SPECIFICATIONS (P1-8)

### 9.1 `P44B-REG-01`: Phase 3 Deterministic Engine Invariance
- **Input Payload:** `"Urgent hiring for data entry role whatsapp only contact +1234567890"`
- **Execution:** Invoke `app.services.scan_services.calculate_risk_score(content, input_type="text")`.
- **Expected Verification:** Score $\ge 70$, verdict `"High Risk"`, matched rules include `{"OFF_PLATFORM_COMMUNICATION", "URGENCY_PRESSURE"}` with zero heuristic drift against `tests/test_backend.py` baseline.

### 9.2 `P44B-REG-02`: Phase 4.2 Gemini Dual-Engine Fallback
- **Execution Step 1 (Gemini Down):** With `patch("app.services.gemini_service.analyze_job_content", side_effect=Exception("API Timeout"))`, submit valid `POST /scan/`. Assert response status 201, `analysis_mode == "deterministic"`.
- **Execution Step 2 (Dual Failure):** With both Gemini and deterministic engine patched to fail, submit `POST /scan/`. Assert HTTP 503, header `Retry-After: 30`, detail `"Scan service temporarily unavailable"`.

### 9.3 `P44B-REG-03`: Phase 4.3 Telemetry & Detached User Lifecycle
- **Execution Step 1 (Detached User):** Call `get_current_user(token, db)`. Assert `user not in db`. Access `user.id`, `user.email`, `user.created_at` in memory; assert no `DetachedInstanceError`.
- **Execution Step 2 (Rollback):** Stage dirty uncommitted User record in session prior to calling `get_current_user`. Assert uncommitted record was discarded by `db.rollback()` and does not persist.
- **Execution Step 3 (Telemetry):** Attach `LogCaptureHandler` to `app.services.scan_services`. Execute scan. Assert structured log entry contains `"scan_id"`, `"analysis_mode"`, and `"latency_ms"`.

---

## 10. PYTEST COLLECTION, ACCEPTANCE COMMANDS & EXPECTED EVIDENCE (P1-9)

### 10.1 Naming and Class Architecture
- All 61 dedicated tests reside in `class TestPhase44BProductionStabilization(Phase44BBaseTestCase)` in `tests/test_backend.py`.
- Every test method is prefixed with `test_p44b_` (e.g. `test_p44b_slot_01_initial_state`, `test_p44b_adm_01_saturation`).

### 10.2 Separate Execution Commands
1. **Dedicated Phase 4.4-B Test Suite:**
   ```bash
   pytest tests/test_backend.py -v -k "test_p44b_"
   ```
   **Expected Result:** `61 passed, 0 failed, 0 errors` in $< 15$ seconds.
2. **Complete Backend Regression Test Suite:**
   ```bash
   pytest tests/test_backend.py -v
   ```
   **Expected Result:** `284 passed, 0 failed, 0 errors` (61 dedicated + 223 baseline).

---

## 11. RISK REGISTER & KNOWN LIMITATIONS

| Risk ID | Title | Severity | Impact & Detail | Mitigation in Test Spec |
|---|---|---|---|---|
| **RISK-01** | AnyIO Threadpool Contention | Medium | Non-scan endpoints share remaining AnyIO worker pool. | Documented operational characteristic. |
| **RISK-02** | Bracketed IPv6 Without Port | Low | `XFF: "[2001:db8::1]"` fails port regex $\implies$ `ipaddress` raises `ValueError` $\implies$ HTTP 400. | `P44B-PRX-18` asserts HTTP 400; normalization documented for future code update. |
| **RISK-03** | Revision 14 Section F.2 Inventory Lag | Low | Revision 14 records 4 modified files (from 13:22), working tree has 9. | Discrepancy documented for future authorized documentation reconciliation. |
| **RISK-04** | Closed Loop TOCTOU Race | Medium | Loop closes between check and call. | `P44B-SLOT-10` verifies `RuntimeError` caught gracefully. |
| **RISK-05** | Rate-Limiter State Leakage | High | Un-cleared deques induce false 429s. | Mandatory `limiter.reset()` in base fixture `asyncSetUp` and `asyncTearDown`. |

---

## 12. REVISION 1–3 TRACEABILITY SUMMARY

| Audit Item | Preceding Revision Flaw | Revision 4 Resolution & Source Grounding |
|---|---|---|
| **P0-1: Teardown Architecture** | Documented protocol contradicted actual fixture code. | Specified exact matching 11-step protocol with non-blocking thread joins. |
| **P0-2: PostgreSQL Engine Test** | `importlib.reload` risked stale references across modules. | Specified subprocess-isolated execution (`test_p44b_db_02`). |
| **P1-1: ADM-02 Generator Execution** | Called async generator directly without advancing it. | Specified `asend(None)` advancement catching `HTTPException(503)`. |
| **P1-2: Saturation Synchronization** | Did not prove 10 workers entered section before 11th request. | Implemented `threading.Barrier(11)` proving 10 active workers. |
| **P1-3: Shutdown Thread Join** | Missing `is_alive() is False` assertion; loop stall risk. | Specified non-blocking `asyncio.to_thread` join + explicit alive check. |
| **P1-4: Permit Acquisition** | Slot release tested without prior permit acquisition. | Standardized contract requiring permit acquisition before release. |
| **P1-5: Waiter Synchronization** | Polled private `sem._waiters` without deterministic signal. | Implemented `SynchronizedSemaphore` with `waiter_registered` event. |
| **P1-6: Settings Restoration** | Modified settings risked leaking to subsequent tests. | Implemented `patch_setting` tracking and restoring original values. |
| **P1-7: Registration & Rate Limits** | Non-unique emails and ambiguous client IP mechanism. | Unique emails (`test_reg_X@example.com`) and explicit ASGI client tuples. |
| **P1-8: Concrete Regression Specs** | Objectives rather than reproducible test plans. | Derived exact payloads and assertions from existing repository fixtures. |
| **P1-9: Pytest Commands & Count** | Expression `-k "Phase44B"` ambiguous; arithmetic mismatch. | Specified `-k "test_p44b_"`; unified inventory to **61 tests** ($61 + 223 = 284$). |

---

## 13. EXPLICIT NON-IMPLEMENTATION AFFIRMATION

- **NO APPLICATION CODE WAS CREATED, MODIFIED, OR DELETED.**
- **NO TEST CODE WAS CREATED, MODIFIED, OR DELETED IN `tests/`.**
- **NO TEST RUNNER WAS EXECUTED.**
- **NO PACKAGES WERE INSTALLED OR MODIFIED.**
- **NO GIT MUTATIONS (STAGING, COMMITS, BRANCHES, RESETS, STASHES, OR CLEANUPS) OCCURRED.**
- **`COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` AND `app/services/detection/` REMAIN 100% UNTOUCHED.**
- **ALL 9 TRACKED MODIFIED FILES AND 33 UNTRACKED FILES REMAIN PRESERVED.**

---

**PHASE 4.4-B DEDICATED TEST IMPLEMENTATION SPECIFICATION — REVISION 4 COMPLETE. AWAITING USER REVIEW AND EXPLICIT IMPLEMENTATION AUTHORIZATION.**
