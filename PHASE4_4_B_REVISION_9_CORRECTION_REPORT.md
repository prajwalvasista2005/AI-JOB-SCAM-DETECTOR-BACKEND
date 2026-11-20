# PHASE 4.4-B — REVISION 9 CORRECTION REPORT

**Role:** Senior Backend Architect & Python Concurrency/Reliability Engineer  
**Date:** November 2026  
**Status:** ARCHITECTURAL CORRECTION REPORT (READ-ONLY / NO CODE IMPLEMENTATION)  
**Target Specification:** `PHASE4_4_B_PRODUCTION_STABILIZATION_SPECIFICATION_REVISION_9.md`  
**Repository HEAD:** `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665` (Branch: `main`)

---

## 1. EXECUTIVE SUMMARY & CONFIRMATIONS

This report documents the resolution of the five architectural and reliability observations identified during the review of Revision 8, finalized into **Revision 9**:

1. **Race-Safe Admission-Slot Ownership State Machine** (§B.4, §B.5, §B.6, §G.1).
2. **Portable Fallback Semaphore Storage via WeakKeyDictionary** (§B.3, §G.1).
3. **Corrected Cancellation-Before-Acquisition Semantics** (§G.1).
4. **Conditional & Contextual 30-Token Availability Statement** (§H.1).
5. **Explicit Exceptional-Lifespan-Shutdown Acceptance Testing** (§G.1).

### Mandatory Process Confirmations:
- **Zero Implementation Performed:** No application source code, configuration files, or test files were edited.
- **Zero Git State Modifications:** No branches were switched; no changes were staged, committed, or pushed; no working-tree files were reset or cleaned.
- **Seven-File Implementation Scope Preserved:** The implementation scope remains strictly bounded to exactly 7 files (`app/main.py`, `app/core/config.py`, `app/core/database.py`, `app/core/rate_limit.py`, `app/routers/user.py`, `app/routers/scan.py`, `tests/test_backend.py`).
- **Protected Baselines Maintained:** Phase 3 frozen detection heuristics under `app/services/detection/`, Phase 4.2 dual-engine failure handling (HTTP 503 / `Retry-After: 30`), Phase 4.3 structured telemetry (`_emit_scan_telemetry`), and Phase 4.3 detached-user connection lifecycle remain completely untouched.
- **Untracked Documentation Integrity:** All 15 untracked documentation files and `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` remain completely untouched.

---

## 2. DETAILED CORRECTION RECORD

### Correction A: Race-Safe Admission-Slot Ownership State Machine
- **Revision 8 Finding:** In Revision 8, `raw_request.state.scan_worker_started = True` was placed at the top of the synchronous endpoint `create_scan_endpoint`, and the dependency `scan_admission_control` inspected it in `finally:`. Because FastAPI dispatches synchronous endpoints to AnyIO via `anyio.to_thread.run_sync`, client cancellation occurring after dependency execution causes the generator's `finally:` block to execute immediately on the event loop. If the AnyIO worker thread has not yet executed `scan_worker_started = True`, the dependency would release the slot back to the semaphore while the worker thread proceeds to run. This created a race window where active workers could exceed `SCAN_MAX_CONCURRENCY` and duplicate slot releases could occur.
- **Revision 9 Sections Updated:** Section B.4 (`ScanAdmissionSlot`), Section B.5 (`scan_admission_control`), Section B.6 (`create_scan_endpoint`), Section G.1.
- **Exact Change:**
  Replaced mutable boolean flags with a threadsafe, atomic 3-state machine (`SlotState`: `DEPENDENCY_OWNED`, `WORKER_ACCEPTED`, `RELEASED`) protected by a `threading.Lock`:
  1. `accept_worker()`: Atomically transitions `DEPENDENCY_OWNED -> WORKER_ACCEPTED`. Returns `False` if state is already `RELEASED` (due to cancellation occurring before worker execution). If `False`, the worker immediately aborts and raises HTTP 499, executing zero scan payload and consuming zero Gemini/DB resources.
  2. `release_from_dependency()`: Atomically transitions `DEPENDENCY_OWNED -> RELEASED` and releases the semaphore token. If the state is already `WORKER_ACCEPTED`, it is a no-op.
  3. `release_from_worker()`: Atomically transitions `WORKER_ACCEPTED -> RELEASED` and releases the semaphore token upon actual worker termination.
- **Why Necessary:** Eliminates the dispatch race condition completely. Mathematically guarantees that at all times:
  $$\text{active scan workers} \le \text{SCAN\_MAX\_CONCURRENCY}$$
  and proves that the slot is released back to the event loop's semaphore exactly once under every possible cancellation timing.
- **Enforcing Acceptance Criteria:** Section G.1 (Tests: "Cancellation After Acquisition But Before Worker Start", "Cancellation After Worker Start").

---

### Correction B: Portable Fallback Semaphore Storage via WeakKeyDictionary
- **Revision 8 Finding:** Revision 8 attached `_scan_semaphore` directly to the running event loop instance (`current_loop._scan_semaphore = ...`). While functional in CPython, monkey-patching loop instances fails on loops with `__slots__` (such as `uvloop.Loop`) and violates standard library hygiene.
- **Revision 9 Sections Updated:** Section B.3 (`get_scan_semaphore` in `app/core/rate_limit.py`), Section G.1.
- **Exact Change:**
  Migrated fallback storage to a module-level `weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore]` guarded by a `threading.Lock`:
  - When running under lifespan, `request.app.state.scan_semaphore` has absolute precedence and is returned directly.
  - When running outside lifespan, the current loop is looked up in `_fallback_semaphores`.
  - When an event loop terminates and is garbage-collected, the dictionary automatically evicts the entry without memory leaks.
  - Zero monkey-patching and zero private attribute (`_loop`) inspection.
- **Why Necessary:** Guarantees 100% portability across standard library asyncio, uvloop, and PyPy runtimes, without coupling to loop internals or leaking memory across test cases.
- **Enforcing Acceptance Criteria:** Section G.1 ("Fallback Semaphore Isolation Test").

---

### Correction C: Corrected Cancellation-Before-Acquisition Semantics
- **Revision 8 Finding:** Revision 8's acceptance criterion stated that if a client cancels while waiting in `asyncio.wait_for`, the slot is released immediately. If cancellation occurs before acquisition completes, no slot was ever acquired; releasing a slot would increment the semaphore counter above `SCAN_MAX_CONCURRENCY`.
- **Revision 9 Sections Updated:** Section B.4 (Mathematical Proof table), Section B.5, Section G.1.
- **Exact Change:**
  Formally distinguished the three cancellation timings:
  1. **Cancellation Before Acquisition:** If cancelled while waiting in `asyncio.wait_for`, `acquired` is `False`. Zero `ScanAdmissionSlot` is created. Zero release is executed. Semaphore counter is unchanged ($\Delta = 0$).
  2. **Cancellation After Acquisition, Before Worker Acceptance:** Slot created in `DEPENDENCY_OWNED`. Dependency's `finally:` executes `release_from_dependency()`. Slot is released once back to semaphore. AnyIO worker detects `accept_worker() == False` and aborts immediately.
  3. **Cancellation After Worker Acceptance:** Slot is in `WORKER_ACCEPTED`. Dependency's `finally:` is a no-op. Worker thread runs to completion and releases slot once in `release_from_worker()`.
- **Why Necessary:** Prevents semaphore token corruption and accurately specifies event-loop synchronization semantics.
- **Enforcing Acceptance Criteria:** Section G.1 ("Cancellation Before Semaphore Acquisition").

---

### Correction D: Conditional & Contextual 30-Token Availability Statement
- **Revision 8 Finding:** Revision 8 claimed that capping scans at 10 leaves 30 tokens available for other workloads, without making clear that these tokens are conditional and shared across all synchronous endpoints.
- **Revision 9 Sections Updated:** Section H.1 ("Critical Concurrency Distinctions").
- **Exact Change:**
  Revised the resource statement to be explicitly conditional and contextual:
  - The 30 tokens are available *if and only if* other workloads are actively requesting them, up to the 40-token total capacity of AnyIO's default thread limiter.
  - These tokens are *shared* among all synchronous endpoints (`/auth/login`, `/users/`, `GET /scan/`, `/users/me`) and synchronous dependencies (e.g. `get_db`).
  - The admission gate does *not* reserve 30 tokens exclusively for other endpoints; it merely prevents scans from consuming more than `SCAN_MAX_CONCURRENCY` (10) tokens.
- **Why Necessary:** Prevents false architectural assumptions regarding reserved threadpool capacity for non-scan traffic.
- **Enforcing Acceptance Criteria:** Section H.1.

---

### Correction E: Explicit Exceptional-Lifespan-Shutdown Acceptance Testing
- **Revision 8 Finding:** Revision 8 wrapped the lifespan in `try/finally`, but lacked a dedicated acceptance test verifying that `app.state.scan_semaphore` is reset to `None` even when an unhandled exception is raised during lifespan execution.
- **Revision 9 Sections Updated:** Section G.1 ("Exceptional Lifespan Shutdown Cleanup Test").
- **Exact Change:**
  Added an explicit acceptance test to Section G.1:
  - Starts application within `async with lifespan(app):`.
  - Asserts `app.state.scan_semaphore` is an `asyncio.Semaphore`.
  - Injects an unhandled exception (`raise RuntimeError("Simulated startup failure")`).
  - Catches the exception and asserts `app.state.scan_semaphore is None`.
  - Re-executes lifespan and verifies a brand-new operational semaphore is created on the new loop.
- **Why Necessary:** Proves fault tolerance and clean component teardown under unexpected startup and runtime failures.
- **Enforcing Acceptance Criteria:** Section G.1.

---

## 3. SECTION-BY-SECTION CHANGE SUMMARY (REVISION 8 $\rightarrow$ REVISION 9)

| Section | Title | Modification Status | Summary of Specific Changes |
| :--- | :--- | :--- | :--- |
| **Header** | Metadata & Baselines | Updated | Incremented to Revision 9; retained verified 223 / 234 test baselines. |
| **Section A** | Executive Summary | Enhanced | Codified atomic 3-state admission slot machine and conditional resource framing. |
| **Section B** | Scan Concurrency Admission | **Enhanced** | Replaced mutable boolean flags with atomic 3-state machine (`SlotState`: `DEPENDENCY_OWNED`, `WORKER_ACCEPTED`, `RELEASED`) and mutex (§B.4); added formal race condition proof across 5 timings (§B.4); replaced monkey-patched fallback with `weakref.WeakKeyDictionary` (§B.3); wired immediate worker abort on pre-worker cancellation (§B.6). |
| **Section C** | Database Configuration | Preserved | Retained conditional budget formula, dialect isolation, and `pool_pre_ping` vs `pool_recycle` explanations. |
| **Section D** | Trusted Proxy Security | Preserved | Retained fail-fast startup validator, backwards-walk algorithm, fail-closed all-trusted chain rejection, and rate-limiting implications. |
| **Section E** | Rate-Limiting Coverage | Preserved | Retained in-memory process-local limitations, endpoint signatures, dependency ordering, and caching proofs. |
| **Section F** | File Manifest & Preflight | Preserved | Confirmed exact 7-file manifest, 4 tracked modified files, 15 untracked documentation files, and 223 / 234 test reconciliation. |
| **Section G** | Acceptance Criteria | **Enhanced** | Corrected cancellation-before-acquisition criterion to reflect zero release (§G.1); added explicit exceptional-lifespan-shutdown test (§G.1); updated cancellation tests to verify worker abort protocol (§G.1). |
| **Section H** | Cross-Workstream Resource Analysis | **Enhanced** | Formulated conditional and contextual nature of the 30 available AnyIO thread tokens (shared across non-scan synchronous endpoints, not reserved). |
| **Section I** | Prohibited Modifications | Preserved | Maintained strict prohibitions on Phase 3, async ORM, schema changes, and `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md`. |
| **Section J** | Authorization Checklist | **Enhanced** | Updated checklist items to reflect Revision 9 corrections (atomic state machine, weakref fallback, exceptional shutdown test, conditional capacity). |

---

## 4. PREFLIGHT VERIFICATION CONFIRMATION

Prior to delivering Revision 9, the workspace state was re-verified:
1. `git status --short`: Exactly 4 tracked modified files (`dependencies.py`, `scan.py`, `scan_services.py`, `test_backend.py`) and 15 previously untracked documentation artifacts preserved untouched.
2. `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md`: Completely untouched.
3. Test suite baselines:
   - `python -m unittest tests/test_backend.py`: **223 tests**, 0 failures, 0 errors.
   - `python -m unittest discover -s tests -p "test_*.py"`: **234 tests**, 0 failures, 0 errors.

---
*Report complete. Revision 9 specification and correction report delivered. Awaiting explicit owner authorization before proceeding to implementation.*
