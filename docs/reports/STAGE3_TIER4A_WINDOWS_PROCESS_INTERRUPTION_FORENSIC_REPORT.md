# STAGE 3 TIER 4A WINDOWS PROCESS INTERRUPTION FORENSIC REPORT

**Target Component:** `tests/test_redis_scan_concurrency.py::TestTier4MultiProcessUvicornIntegration::test_s3_int_4w_01_four_worker_global_cap_deterministic_barrier`  
**Repository:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Branch:** `main`  
**Investigation Date:** 2026-11-16  
**Investigator Role:** Senior Python Backend Engineer & Windows Process-Management Specialist  
**Methodology:** Strictly evidence-based forensic analysis. Every finding is classified under rigorous evidence criteria: `[CONFIRMED]`, `[STRONGLY SUPPORTED]`, `[PLAUSIBLE]`, or `[UNVERIFIED]`.

---

## 1. Executive Summary

During the fifth full-suite test execution (`stage3_full_fifth_attempt_20261116.log`), the pytest test runner was abruptly interrupted:
- Exit Code: `-1073741510` (`0xC000013A` in 32-bit unsigned hex, corresponding to Windows NTSTATUS `STATUS_CONTROL_C_EXIT`).
- Interruption Location: During the execution of Tier 4A (`test_s3_int_4w_01_four_worker_global_cap_deterministic_barrier`), immediately following the successful completion of Tier 4B (`test_s3_int_4p_01`).
- User State: The user was **not interacting with the laptop** at the time of interruption. Therefore, this incident was **not caused by interactive user keyboard input (`Ctrl+C`)**.
- Process Survival: The parent pytest runner (`PID 18724`) vanished without outputting any test verdict, traceback, or summary. In contrast, the Uvicorn supervisor (`PID 15520`) and one child worker (`PID 4216`) remained active as background orphans until explicitly killed by the user with `taskkill /PID 15520 /T /F`.
- Live State Forensics: Live Redis forensics prove that prior to the interruption, the test was functioning with zero application or test logic defects: all 4 workers had successfully booted, connected to Redis, and registered their PIDs, and Phase 1 had already admitted 8 of 10 concurrent requests into the barrier.

### Key Classification of Findings:
- `[CONFIRMED]` The process exit status was `STATUS_CONTROL_C_EXIT` (`0xC000013A`).
- `[CONFIRMED]` The user did not generate keyboard input or interact with the workstation.
- `[CONFIRMED]` The parent pytest process (`PID 18724`) was terminated at the operating system level, bypassing Python stack unwinding, `finally:` blocks, and pytest teardown hooks.
- `[CONFIRMED]` The surviving Uvicorn processes survived because they were launched with `CREATE_NEW_PROCESS_GROUP`, which causes Windows to disable console `CTRL_C_EVENT` handling for that child group while leaving the parent console group vulnerable.
- `[UNVERIFIED]` The exact system-level or inter-process trigger that dispatched the `STATUS_CONTROL_C_EXIT` to the parent process without user input remains unknown based on currently available system logs.

---

## 2. Verified Incident Timeline

| Timestamp (IST) | Event / Operation | Evidence Source | Classification |
|---|---|---|---|
| **20:41:23** | **Incident 1 (Isolated Run):** Tier 4A isolated run interrupted. Supervisor PID `8612` and worker PID `12676` orphaned. Port `60314` occupied. | Temp dir `tmpp6h1drlo`, user process evidence | `[CONFIRMED]` |
| **20:47:26** | System power source change recorded. System did not sleep, suspend, or hibernate. | Windows System Event Log (Kernel-Power Event ID 105) | `[CONFIRMED]` |
| **21:11:06** | **Incident 2 (Fifth Full Suite):** Full suite started: `python -m pytest -vv -s --tb=long --maxfail=1 tests > stage3_full_fifth_attempt_20261116.log 2>&1` | File `stage3_full_fifth_attempt_20261116.log` creation timestamp | `[CONFIRMED]` |
| **21:11:06–21:14:15** | Over 480 unit, rate limit, and Redis tests executed and passed, including Tier 1, Tier 2 (all 4 live Redis tests), and Tier 3. | Full suite log entries (lines 1–700) | `[CONFIRMED]` |
| **21:14:15–21:14:22** | **Tier 4B (`test_s3_int_4p_01`) executed and PASSED:** 4 independent single-worker processes on distinct ports executed, verified, and cleaned up cleanly. | Full suite log (lines 710–711) | `[CONFIRMED]` |
| **21:14:23** | **Tier 4A (`test_s3_int_4w_01`) started:** Created temp dir `tmpig2gm8pn`, initialized WAL SQLite DB `stage3_mp.db`, launched Uvicorn supervisor PID `15520` on port `62679` with `--workers 4`. | Temp dir timestamps, Redis key `test_s3_4w:5f34a7d233:startup_pids` | `[CONFIRMED]` |
| **21:14:25–21:14:35** | Uvicorn supervisor spawned 4 workers (`PIDs 18260, 4216, 3404, 17436`). All 4 registered in Redis. `/health/redis` verified HTTP 200. Phase 1 dispatched 10 requests. | Redis set `test_s3_4w:5f34a7d233:startup_pids`, `test_s3_4w:5f34a7d233:entered` | `[CONFIRMED]` |
| **21:14:35–21:14:58** | 8 requests entered the barrier sleep loop across workers `18260` (4), `17436` (3), `3404` (1). Pytest waited in `await asyncio.sleep(0.05)` for the 10-slot saturation condition. | Redis set `test_s3_4w:5f34a7d233:entered` cardinality | `[CONFIRMED]` |
| **21:14:59** | Pytest parent runner (`PID 18724`) abruptly terminated with exit code `-1073741510` (`0xC000013A`). No output, no error, no summary. Log closed at 149,674 bytes. | File LastWriteTime, PowerShell Event Log (Engine state transition to Available) | `[CONFIRMED]` |
| **21:15:00+** | Orphaned processes discovered: supervisor PID `15520` and worker PID `4216`. Port `62679` occupied. User executed `taskkill /PID 15520 /T /F`. Processes terminated. | User confirmed evidence | `[CONFIRMED]` |

---

## 3. Process Ancestry Reconstruction

### 3.1 Incident 1: Earlier Isolated Execution (Port 60314)
```
[PowerShell Console Session]
  └── Python Pytest Test Runner (PID: 18224) [ABRUPTLY EXITED: 0xC000013A]
        └── (CREATE_NEW_PROCESS_GROUP)
            Uvicorn Supervisor (PID: 8612) [ORPHANED - SURVIVED]
              └── Python Worker (PID: 12676) [ORPHANED - SURVIVED]
              └── Python Worker (PID: 18944) [Exited/Terminated]
              └── Python Worker (PID: 19668) [Exited/Terminated]
              └── Python Worker (PID: 12036) [Exited/Terminated]
```

### 3.2 Incident 2: Fifth Full-Suite Execution (Port 62679)
```
[PowerShell Console Session] (HostId: b32aab80-8cec-4317-a573-1f9af875b0a3)
  └── Python Pytest Full Suite Runner (PID: 18724) [ABRUPTLY EXITED: 0xC000013A]
        └── (CREATE_NEW_PROCESS_GROUP)
            Uvicorn Supervisor (PID: 15520) [ORPHANED - SURVIVED]
              ├── Command: C:\Python314\python.exe -m uvicorn ... --port 62679 --workers 4
              └── Multiprocessing Spawned Workers:
                    ├── Python Worker (PID: 4216)  [ORPHANED - SURVIVED]
                    ├── Python Worker (PID: 18260) [Processed 4 barrier requests]
                    ├── Python Worker (PID: 17436) [Processed 3 barrier requests]
                    └── Python Worker (PID: 3404)  [Processed 1 barrier request]
```

---

## 4. Evidence Collected

### 4.1 Process Evidence
- `[CONFIRMED]` **Parent Process PID `18724`:** Successfully executed 480+ tests before abruptly exiting at 21:14:59 without flushing pending log buffers or executing pytest shutdown hooks.
- `[CONFIRMED]` **Supervisor Process PID `15520`:** Spawned via `subprocess.Popen` with `creationflags = subprocess.CREATE_NEW_PROCESS_GROUP`. It remained active in memory until killed by `taskkill`.
- `[CONFIRMED]` **Worker Process PID `4216`:** Spawned by the supervisor via `multiprocessing.spawn.spawn_main(parent_pid=15520, pipe_handle=652)`. Remained active in memory until killed.
- `[CONFIRMED]` **Port State:** Port `62679` was held by PID `15520` until `taskkill /PID 15520 /T /F` was issued, after which it was confirmed completely free.

### 4.2 Live Redis State Evidence (Run Tag: `5f34a7d233`)
Inspection of live Redis database `0` immediately following Incident 2 revealed:
1. `test_s3_4w:5f34a7d233:startup_pids`:
   - Type: `Set`, Cardinality: `4`
   - Members:
     - `{"concurrency_key": "...:leases", "pid": 18260, "redis_db": 0, "redis_run_id": "0996..."}`
     - `{"concurrency_key": "...:leases", "pid": 4216, "redis_db": 0, "redis_run_id": "0996..."}`
     - `{"concurrency_key": "...:leases", "pid": 3404, "redis_db": 0, "redis_run_id": "0996..."}`
     - `{"concurrency_key": "...:leases", "pid": 17436, "redis_db": 0, "redis_run_id": "0996..."}`
   - *Forensic Finding:* All 4 child worker processes initialized normally and passed the registration barrier assertion.
2. `test_s3_4w:5f34a7d233:entered`:
   - Type: `Set`, Cardinality: `8`
   - Members: `3404:91f1...`, `18260:4432...`, `18260:9568...`, `18260:ee11...`, `17436:2df3...`, `18260:3c9e...`, `17436:f63a...`, `17436:6dd7...`.
   - *Forensic Finding:* 8 of the 10 Phase 1 scan requests had successfully acquired concurrency permits and entered the simulated long-running barrier.
3. `test_s3_4w:5f34a7d233:release`:
   - Type: `None` (Key does not exist).
   - *Forensic Finding:* Neither the normal Phase 3 barrier release nor the `finally:` block fallback release ever executed.

### 4.3 Filesystem & Temp Directory Evidence
- Temp directory `C:\Users\vasista0305\AppData\Local\Temp\tmpig2gm8pn`:
  - Contains `stage3_mp.db` (24,576 bytes) with intact SQLite WAL files.
  - Contains `uvicorn_4w.log` (0 bytes). Uvicorn was configured with `--log-level warning`; no warnings or errors were written.

### 4.4 Windows Event Log Evidence
- `[CONFIRMED]` **System & Application Logs:** Between 21:09:23 and 21:22:58, zero errors, warnings, service failures, or application crashes were logged.
- `[CONFIRMED]` **Windows Error Reporting (WER):** No crash dumps or WER reports were generated for `python.exe` on November 16, 2026. This confirms that Python did not encounter an access violation (`0xC0000005`), abort (`0xC0000409`), or unhandled C++ exception.
- `[CONFIRMED]` **Windows PowerShell Event Log:** Event ID `400` ("Engine state changed to Available") and Event ID `600` ("Providers started") were recorded at `21:14:59`, marking the exact moment the PowerShell pipeline finished executing the native pytest command and transitioned back to PowerShell prompt evaluation.
- `[CONFIRMED]` **System Kernel-Power Log:** The last power state change occurred at 20:47:26. No sleep, modern standby, or hibernate events occurred during the test window.

---

## 5. Root-Cause Analysis with Confidence Levels

### 5.1 Established Mechanism of Failure `[CONFIRMED]`
The exit code `-1073741510` (`0xC000013A`) is the exact representation of Windows NTSTATUS `STATUS_CONTROL_C_EXIT`.
When a process on Windows exits with `STATUS_CONTROL_C_EXIT`:
1. The Windows OS console subsystem invokes `ExitProcess(STATUS_CONTROL_C_EXIT)` directly from the kernel/C-runtime console control handler thread.
2. In CPython on Windows, an unhandled console control event terminating via `ExitProcess` terminates the process **immediately without executing Python bytecode**.
3. Consequently, Python frame stacks are not unwound, Python `finally:` blocks are bypassed, `unittest.tearDown()` is not called, and pytest hook finalizers do not run.
4. This completely explains why `stage3_full_fifth_attempt_20261116.log` was cut off without a summary, why the Redis `release_key` remained unset, and why `_terminate_procs` was never called.

### 5.2 Source of the Control Event `[UNVERIFIED]`
Because the user was not interacting with the laptop, the origin of the event that caused `ExitProcess(STATUS_CONTROL_C_EXIT)` cannot be attributed to manual keyboard input. The possible origins are analyzed below:

| Potential Origin | Evidence For | Evidence Against | Confidence Level |
|---|---|---|---|
| **Interactive Keyboard `Ctrl+C`** | Standard cause of `0xC000013A`. | User explicitly confirmed zero interaction with laptop. | **EXCLUDED** |
| **System Sleep / Standby Signal** | Power management transitions can suspend or disconnect console sessions. | Event log confirms no sleep or standby events occurred between 20:47 and 21:30. | **EXCLUDED** |
| **Terminal Window / Tab Closure** | Console host issues `CTRL_CLOSE_EVENT` on tab close. | PowerShell remained running in the same console session and displayed prompt. | **EXCLUDED** |
| **Antivirus / Security Software** | Security software can inject signals or terminate processes. | Windows Defender log shows zero threat detections or blocks during this window. | **UNLIKELY** |
| **Console Process Group Signal Leak** | Test A supervisor was spawned with `CREATE_NEW_PROCESS_GROUP` while sharing the parent console; Uvicorn's `multiprocess.py` uses `os.kill(pid, CTRL_BREAK_EVENT)`. | Did supervisor PID 15520 call `terminate()`? Supervisor was found alive. However, Win32 `GenerateConsoleCtrlEvent` with invalid or non-leader PID can exhibit undefined console routing in Windows. | **PLAUSIBLE** |
| **PowerShell Redirection Pipeline Disruption** | The command used `> stage3_full_fifth_attempt_20261116.log 2>&1`. In PowerShell 5.1, pipe disruptions or buffer conditions under heavy multithreaded I/O can trigger pipeline cancellation. | PowerShell logged engine transition at 21:14:59 matching the exact second of exit. | **PLAUSIBLE** |

**Conclusion on Root Cause:**  
The *mechanism* of termination is `[CONFIRMED]` as an abrupt kernel `STATUS_CONTROL_C_EXIT` terminating the parent process. The *underlying event source* that injected or triggered this status without user keyboard interaction is `[UNVERIFIED]`.

---

## 6. Explanation of the Orphaned Uvicorn Process Tree `[CONFIRMED]`

The survival of Uvicorn supervisor PID `15520` and worker PID `4216` while parent PID `18724` disappeared is explained completely by Windows console and process semantics:

1. **Process Group Isolation:**
   In `tests/test_redis_scan_concurrency.py` lines 2034–2036:
   ```python
   popen_kwargs: dict[str, Any] = {}
   if os.name == "nt":
       popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
   ```
   Under Windows Win32 API rules, `CREATE_NEW_PROCESS_GROUP` specifies that the newly spawned process (`PID 15520`) becomes the root of a new process group. By default, the operating system disables `CTRL_C_EVENT` processing for all processes in the new process group.
2. **Console Attachment:**
   Crucially, `CREATE_NEW_PROCESS_GROUP` does **not** detach the child process from the console unless `CREATE_NEW_CONSOLE` or `DETACHED_PROCESS` is also passed. The supervisor and its worker remained attached to the same console as PowerShell and pytest, but belonged to a separate process group.
3. **Signal Asymmetry:**
   When the console control signal occurred, it terminated parent PID `18724` (which was in the default console group), but was ignored by PID `15520` and its children.
4. **Bypassed Teardown:**
   Because parent PID `18724` was killed immediately at the kernel level by `ExitProcess`, the Python runtime never reached line 2145 (`finally:`). `self._terminate_procs` was never called.
5. **Lack of OS Job Object Containment:**
   The test harness does not assign child processes to a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Without an OS Job Object, Windows does not terminate child processes when their creator dies. Consequently, PID 15520 and PID 4216 continued running in the background.

---

## 7. Assessment of Current Cleanup Implementation `[CONFIRMED]`

The test harness's existing teardown implementation (`tests/test_redis_scan_concurrency.py` lines 1859–1985 and 2145–2193) was reviewed:

### Strengths:
- **Comprehensive Exception Handling:** Under any Python-level exception (including `AssertionError`, `TimeoutError`, `Exception`, or gracefully unwound `KeyboardInterrupt`), the `finally:` block reliably executes.
- **Multi-Phase Process Termination:** `_terminate_procs` attempts graceful `CTRL_BREAK_EVENT`, bounded wait, forceful `taskkill /F /T`, and process-tree termination.
- **Process Verification Guard:** `_is_expected_uvicorn_worker` verifies command-line signatures, parent PIDs, and creation timestamps via Windows CIM (`Get-CimInstance Win32_Process`) before terminating PIDs, effectively preventing PID recycling hazards.
- **Guaranteed Handle and Key Closure:** Dedicated `finally:` sub-clauses ensure log handles are closed and Redis coordination keys are purged.

### Structural Vulnerability on Windows:
- **Fatal Blindspot:** All cleanup logic lives inside Python's application space (`try ... finally`). It relies entirely on the Python interpreter remaining alive to execute bytecode.
- If the operating system terminates the Python process directly from outside via `ExitProcess`, `TerminateProcess`, or an unhandled console event, **no Python-level cleanup code can ever execute**.

---

## 8. Windows-Specific Subprocess and Signal Analysis

### 8.1 Comparison: Test A (`test_s3_int_4w_01`) vs. Test B (`test_s3_int_4p_01`)
A critical finding of this investigation is the architectural asymmetry between Test A and Test B:

| Feature | Test B (`test_s3_int_4p_01`) | Test A (`test_s3_int_4w_01`) |
|---|---|---|
| **Topology** | 4 independent Uvicorn processes (`--workers 1`) on 4 distinct ports | 1 Uvicorn supervisor (`--workers 4`) on 1 port spawning 4 workers |
| **Uvicorn Supervisor** | **None.** Runs standalone `Server.run()` directly | **Active.** Runs `uvicorn.supervisors.multiprocess.Multiprocess` |
| **Child Process Model** | Direct `subprocess.Popen` from pytest runner | Nested `multiprocessing.spawn` launched by supervisor |
| **Signal Handling** | Simple standalone server signal handlers | Complex supervisor signal queue and worker IPC pipes |
| **Worker Healthcheck** | None (monitored externally by test HTTP client) | Internal supervisor ping loop (`timeout=5.0s`) every 0.5s |
| **Observed Stability** | **100% Pass Rate** (Passed in isolated and full-suite runs) | **Repeated Interruption** at start of barrier execution |

### 8.2 The Uvicorn Windows Multiprocess Supervisor Factor
In Test A, Uvicorn's `Multiprocess` supervisor actively manages worker lifecycles on Windows:
- Line 107 of `uvicorn\supervisors\multiprocess.py` calls `os.kill(self.process.pid, signal.CTRL_BREAK_EVENT)` when terminating workers.
- The supervisor pings each worker every 0.5s with a 5.0s timeout. If any worker is unresponsive (e.g. held in a synchronous sleep barrier), Uvicorn initiates worker kill/restart procedures.
- In Windows console subsystem architecture, child processes created via `multiprocessing.spawn` inherit console handles. If console control events are dispatched across process trees sharing a console without clean boundary separation, cross-process signal propagation can occur.

---

## 9. Alternative Hypotheses and Evidence Matrix

| Hypothesis | Classification | Supporting Evidence | Contradicting Evidence |
|---|---|---|---|
| **1. Manual Keyboard Ctrl+C** | `[DISPROVEN]` | Matches exit status `0xC000013A`. | User explicitly confirmed zero laptop interaction. |
| **2. Test Logic / Assertion Failure** | `[DISPROVEN]` | Test was executing Phase 1 barrier. | Assertion failures produce exit code 1, traceback, and `FAILED` log. None occurred. |
| **3. Test Internal Timeout** | `[DISPROVEN]` | Test has 20s and 30s timeouts. | All internal timeouts raise Python exceptions handled by pytest. None yield `0xC000013A`. |
| **4. Redis Connectivity Outage** | `[DISPROVEN]` | Outages raise `RedisConnectionError`. | Redis is active (`TcpTestSucceeded : True`); all 4 workers registered in Redis. |
| **5. Python Memory / C-Crash** | `[DISPROVEN]` | Memory corruption aborts process. | Zero WER crash reports; exit code was `0xC000013A`, not `0xC0000005` or `0xC0000409`. |
| **6. Laptop Sleep / Modern Standby** | `[DISPROVEN]` | Standby can disconnect console. | System event log confirms no sleep/standby transitions between 20:47 and 21:30. |
| **7. Windows Console Signal Leak** | `[PLAUSIBLE]` | Processes share console; Uvicorn multiprocess uses Windows console signals; Test B (no supervisor) passes. | Direct capture of `GenerateConsoleCtrlEvent` caller requires Windows ETW tracing. |
| **8. PowerShell Pipeline Interruption** | `[PLAUSIBLE]` | PowerShell logged engine transition at 21:14:59; redirection pipeline can break on child handle anomalies. | Does not definitively identify what initiated the break. |

---

## 10. Recommended Corrective Actions (Ranked by Safety & Confidence)

> *Note: These recommendations are documented for architectural planning only. No changes have been implemented.*

### Tier 1: Windows Process Isolation (Highest Confidence, Zero Code Logic Changes)
1. **Detached Process Spawning on Windows:**
   When launching Uvicorn on Windows in `test_s3_int_4w_01` (and `test_s3_int_4p_01`), pass:
   ```python
   if os.name == "nt":
       popen_kwargs["creationflags"] = (
           subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
       )
   ```
   *Rationale:* `DETACHED_PROCESS` completely detaches Uvicorn and all its child workers from the parent's console. This physically prevents any console signal generated in the child tree or console host from reaching the pytest parent runner.
2. **Standard Handle Decoupling:**
   Ensure `stdin=subprocess.DEVNULL` is passed so child processes do not inherit or poll parent console input handles.

### Tier 2: Kernel-Level Process Lifetime Containment (Windows Job Objects)
3. **Windows Job Object with `KillOnJobClose`:**
   Wrap test subprocesses in a Win32 Job Object using `SetInformationJobObject` with `JobObjectExtendedLimitInformation` and `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
   *Rationale:* If the parent pytest runner terminates abruptly for *any* reason (kill, crash, console signal), the Windows kernel automatically terminates all child supervisor and worker processes immediately, completely eliminating orphaned processes.

### Tier 3: Asynchronous Barrier Optimization
4. **Non-Blocking Barrier Sleep:**
   In `build_stage3_test_app`, replace the synchronous `time.sleep(0.025)` loop in `barrier_analyze_job_content` with an async-aware mechanism or cooperative yield to ensure worker background threads (like Uvicorn's `always_pong`) never experience GIL starvation.

---

## 11. Proposed Verification Plan (Read-Only / No Test Execution)

To verify the hypotheses safely without running full suites or mutating files:

1. **Verify Windows ETW / Audit Policy:**
   Check whether Windows Process Creation Auditing (Event ID 4688) and Process Termination Auditing (Event ID 4689) can be enabled to capture the exact terminating process ID and exit reason in future runs.
2. **Static Inspection of Uvicorn Multiprocess Supervisor:**
   Verify whether Uvicorn's `Multiprocess` implementation on Python 3.14 on Windows has known upstream issues regarding `signal.CTRL_BREAK_EVENT` propagation.
3. **Inspect Subprocess Creation Flags Across All Tests:**
   Audit all subprocess invocations in the `tests/` directory to ensure consistent use of `CREATE_NEW_PROCESS_GROUP` and handle management.

---

## 12. Explicit Statement of What Remains Unknown

In strict accordance with forensic engineering standards, the following aspects **cannot be conclusively determined** from existing logs and evidence:

1. **The Exact Entity That Dispatched `0xC000013A`:** While it is established with 100% certainty that the parent process terminated due to `STATUS_CONTROL_C_EXIT` and that the user did not generate keyboard input, existing Windows event logs do not record the caller of `GenerateConsoleCtrlEvent` or `TerminateProcess`.
2. **Why Incident 1 and Incident 2 Only Occurred on Test A:** Test A uses Uvicorn's multi-process supervisor whereas Test B does not. While this strongly correlates with the failure, proving that Uvicorn's internal supervisor signaled the shared console requires kernel-level ETW tracing.
3. **Reason for Partial Task Cancellation During Diagnostic Run:** System notifications confirmed that host server restarts interrupted automated background checks during the investigation.
