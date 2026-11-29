# Phase 4.1 — Production Architecture Discovery & Integration Specification

**Project:** AI Job Scam Detector  
**Phase:** Phase 4.1 — Production Architecture Discovery  
**Status:** **DISCOVERY COMPLETE — AWAITING PROJECT OWNER EVALUATION & APPROVAL**  
**Date:** November 5, 2026  
**Mode:** STRICTLY READ-ONLY (No application code, tests, or database schemas modified)  

---

## 1. Executive Summary

Phase 3 established a deterministic, 6-stage detection subsystem (`app.services.detection`) featuring multi-script Hindi/Hinglish tokenization, 8-role actor classification, quotation validation, the Five-Tier contradiction resolution graph, multi-category anchor exclusion, and the approved Option B Max-Effective-Weight multi-engine reconciliation policy. This subsystem was optimized under Priority 1 (OPT-01 single-pass masking and OPT-02 bounded memoization), verified against 1,250 unique differential cases, passed 337 regression tests, and was checkpointed to GitHub on `main` at commit `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665`.

However, the live production API (`POST /scan/`) currently runs on a legacy implementation:
1. It relies on a simplistic 5-pattern dictionary (`SCAM_PATTERNS`) inside [`app/services/scan_services.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L29-L35).
2. It uses naive 60-character preceding clause negation checks without syntactic sentence-boundary parsing or multi-paragraph disclaimer handling.
3. When Gemini AI analysis fails or times out, it falls back to `RULES_ONLY` mode but outputs `explanation=None` and `indicators=None`, completely discarding forensic reasoning for the user.

**Objective of Phase 4:**
Seamlessly integrate the completed Phase 3 canonical detection subsystem (`analyze_job_posting`) into `create_scan()`, replacing the legacy 5-pattern regex scoring while strictly preserving:
- Independent, decoupled execution of Google Gemini AI.
- The approved Option B Max-Effective-Weight reconciliation policy.
- Zero-downtime database schema and API backward compatibility for frontend clients.
- Fault-tolerant fail-closed error boundaries.

---

## 2. Existing Production Architecture

The AI Job Scam Detector is structured as a modular monolith built with FastAPI, SQLAlchemy 2.0, and Pydantic v2:

```
app/
├── core/
│   ├── config.py             # Settings, timeouts, CORS, URL fetch constraints
│   ├── database.py           # Engine & SessionLocal factory
│   ├── dependencies.py       # Auth & DB dependency injection
│   ├── rate_limit.py         # In-memory sliding-window IP rate limiter
│   └── security.py           # Password hashing & JWT tokens
├── models/
│   ├── scan.py               # ORM model 'Scan' (table: scans)
│   └── user.py               # ORM model 'User' (table: users)
├── schemas/
│   ├── scan.py               # Pydantic models: ScanRequest, ScanResponse, JobDetails
│   └── user.py               # Pydantic models: UserCreate, UserResponse, Token
├── routers/
│   ├── scan.py               # Endpoints: POST, GET, DELETE /scan/
│   ├── auth.py               # Endpoints: POST /auth/register, /auth/login
│   └── users.py              # Endpoints: GET /users/me
└── services/
    ├── scan_services.py       # create_scan, reconcile_scan_findings, legacy SCAM_PATTERNS
    ├── gemini_service.py      # Google GenAI SDK wrapper (gemini-3-flash-preview)
    ├── url_fetch_service.py   # SSRF-hardened HTTP crawler for job ad URLs
    └── detection/             # PHASE 3 DETERMINISTIC DETECTION SUBSYSTEM (ISOLATED)
        ├── models.py          # EvidenceItem, CandidateEligibility, RejectionReason
        ├── patterns.py        # DETECTION_PATTERNS, COMPANY_FEE_DISCLAIMER_RE
        ├── quotation.py       # DocumentContext, Five-Tier Contradiction Graph
        ├── semantic.py        # Lexer, Tokenizer, Epistemic Framing, 20-Case Matrix
        ├── reconciliation.py  # Multi-Engine Reconciler (Option B Max-Effective-Weight)
        ├── scoring.py         # Multi-Category Anchor Exclusion & Weights
        └── service.py         # Canonical Orchestrator: analyze_job_posting()
```

---

## 3. Exact Production `/scan/` Execution Sequence

The complete runtime path for `POST /scan/` traverses the following 8 stages:

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant Router as app/routers/scan.py
    participant Service as app/services/scan_services.py
    participant Crawler as app/services/url_fetch_service.py
    participant LegacyRules as app/services/scan_services.py (Legacy)
    participant Gemini as app/services/gemini_service.py
    participant DB as Database (scans table)

    Client->>Router: POST /scan/ {content}
    Note over Router: Depends(get_db), Depends(scan_rate_limiter)
    Router->>Service: create_scan(content, user_id, db)
    
    Service->>Service: Control char validation (unicodedata.category)
    Service->>Service: detect_input_type(content)
    
    alt input_type == IMAGE
        Service-->>Router: Raise UnsupportedInputModeError (HTTP 400)
    else input_type == URL
        Service->>Crawler: fetch_job_url(original_url)
        Crawler-->>Service: (scannable_text, final_url)
    else input_type == TEXT
        Service->>Service: scannable_text = content
    end

    Service->>Service: Length & whitespace check (10 <= non_ws <= 50000)
    
    Service->>LegacyRules: calculate_risk_score(scannable_text)
    LegacyRules-->>Service: rule_score (Legacy 5-pattern match)
    
    rect rgb(240, 248, 255)
        Note over Service,Gemini: Gemini Contextual Analysis (Independent)
        Service->>Gemini: analyze_job_content(scannable_text)
        alt Gemini Succeeds
            Gemini-->>Service: {risk_score, explanation, indicators, job_details}
            Service->>Service: reconcile_scan_findings(scannable_text, gemini_score, ...)
            Note over Service: risk_score = max(rule_score, gemini_score)<br/>analysis_mode = "ai_assisted"
        else Gemini Fails (Timeout / Exception)
            Service->>Service: Fallback to rules_only<br/>risk_score = rule_score<br/>explanation = None, indicators = None
        end
    end

    Service->>DB: Scan(content, risk_score, verdict, analysis_mode, ...)
    DB-->>Service: new_scan (id, created_at)
    Service-->>Router: new_scan ORM instance
    Router-->>Client: HTTP 201 Created (ScanResponse)
```

### Detailed Trace by File & Line Number

1. **API Ingestion & Rate Limiting:**
   - [`app/routers/scan.py:19-24`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/routers/scan.py#L19-L24): `create_scan_endpoint()` receives `ScanRequest`. Evaluates `scan_rate_limiter` dependency (10 req/min per IP/user).
2. **Input Validation:**
   - [`app/schemas/scan.py:26-49`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/schemas/scan.py#L26-L49): Validates `10 <= len(content) <= 50000`, non-whitespace count $\ge 10$, and rejects forbidden ASCII control characters.
3. **Dispatch to Service:**
   - [`app/routers/scan.py:26`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/routers/scan.py#L26): Invokes `create_scan(content=scan_request.content, user_id=current_user.id, db=db)`.
4. **Input Classification & Ingestion:**
   - [`app/services/scan_services.py:228-249`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L228-L249): `detect_input_type(content)` identifies `TEXT`, `URL`, or `IMAGE`.
   - `IMAGE`: Raises `UnsupportedInputModeError` (HTTP 400).
   - `URL`: Calls `fetch_job_url()` in [`app/services/url_fetch_service.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/url_fetch_service.py) with SSRF checks, extracts text, bounds to 50,000 chars.
5. **Secondary Content Validation:**
   - [`app/services/scan_services.py:251-255`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L251-L255): Asserts scannable text has $\ge 10$ non-whitespace chars and $\le 50,000$ characters.
6. **Legacy Rule Scoring (The Phase 4 Target):**
   - [`app/services/scan_services.py:258`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L258): Calls `rule_score = calculate_risk_score(scannable_text)`.
   - Lines 29–35 match against static weights: `"registration fee": 60`, `"guaranteed job": 25`, `"no interview": 20`, `"whatsapp only": 15`, `"urgent hiring": 10`.
7. **Gemini Invocation:**
   - [`app/services/scan_services.py:267`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L267): Calls `analyze_job_content(scannable_text)`.
   - Configured in [`app/services/gemini_service.py:115-125`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/gemini_service.py#L115-L125) with `GEMINI_REQUEST_TIMEOUT_MS = 30000` (30 seconds). Returns parsed JSON dict: `{risk_score, explanation, indicators, job_details}`.
8. **Legacy Cross-Engine Reconciliation:**
   - [`app/services/scan_services.py:290-295`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L290-L295): If Gemini succeeds, calls `reconcile_scan_findings()`. Takes `risk_score = max(rule_score, gemini_score)`. If `rule_score > gemini_score`, generates elevated warning text (`_build_rule_elevated_explanation`).
   - Lines 299–309: If Gemini raises an exception (timeout, HTTP error, malformed JSON), catches exception, sets `risk_score = rule_score`, `analysis_mode = "rules_only"`, and forces `explanation = None`, `indicators = None`, `job_details = None`.
9. **Database Persistence:**
   - [`app/services/scan_services.py:318-337`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L318-L337): Creates `Scan` instance, calls `db.add()`, `db.commit()`, and `db.refresh()`. Rolls back on failure.
10. **Response Serialization:**
    - [`app/routers/scan.py:19`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/routers/scan.py#L19): FastAPI serializes the `Scan` ORM model into `ScanResponse` schema via `from_attributes=True`.

---

## 4. Phase 3 Integration Points

### 4.1 Canonical Entrypoint Call
Phase 3 exposes a single, unified entrypoint function:
```python
from app.services.detection import analyze_job_posting, DetectionResult
```
In [`app/services/scan_services.py:258`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L258), the single line:
```python
# CURRENT LEGACY CALL:
rule_score = calculate_risk_score(scannable_text)
```
will be upgraded to:
```python
# PHASE 4 CANONICAL CALL:
detection_result: DetectionResult = analyze_job_posting(scannable_text)
rule_score = detection_result.rule_score
```

### 4.2 Upgrading Cross-Engine Reconciliation
Currently, `reconcile_scan_findings()` in [`app/services/scan_services.py:188-220`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L188-L220) re-runs the legacy 5 regex patterns against `content` via `find_matched_patterns(content)`.
In Phase 4, `reconcile_scan_findings` will accept the already-computed `detection_result: DetectionResult`:
1. **Rule Score:** Derived from `detection_result.rule_score` (which already incorporates Option B Max-Effective-Weight and Multi-Category Anchor Exclusion).
2. **Indicators:** Extracted directly from `detection_result.evidence_items`:
   - Scorable and high-confidence findings are transformed into descriptive indicator strings (e.g., `"Advance Fee: Upfront registration fee demanded before onboarding"`).
   - Merged with Gemini's contextual indicators using `_combine_indicators()`.
3. **Elevated Explanation:** When `detection_result.rule_score > gemini_score`, the elevated explanation uses `detection_result.fallback_explanation` and specific finding quotes rather than static legacy phrases.

### 4.3 Remediation of the `RULES_ONLY` Fallback Bug
Currently, when Gemini fails ([`app/services/scan_services.py:305-306`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L305-L306)):
```python
explanation = None
indicators = None
```
With Phase 3 integrated:
```python
explanation = detection_result.fallback_explanation
indicators = [item.explanation for item in detection_result.evidence_items if item.explanation]
```
Even if external APIs or network connectivity fail entirely, users receive detailed, deterministic explanations of why the job posting was flagged.

---

## 5. ORM / Database Mapping Analysis

### 5.1 Existing `Scan` Table Schema ([`app/models/scan.py:8-40`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/models/scan.py#L8-L40))

| Column Name | SQL Type | Nullable | Current Usage | Phase 4 Compatibility |
| :--- | :--- | :---: | :--- | :--- |
| `id` | `INTEGER` | No | Primary Key | Unchanged |
| `user_id` | `INTEGER` | No | Foreign Key (`users.id`) | Unchanged |
| `input_type` | `VARCHAR(255)` | No | `"text"`, `"url"` | Unchanged |
| `content` | `TEXT` | No | Original scannable text | Unchanged |
| `risk_score` | `INTEGER` | No | Combined score (0–100) | Maps `max(detection_result.rule_score, gemini_score)` |
| `verdict` | `VARCHAR(255)` | No | `"Low Risk"`, `"Medium Risk"`, `"High Risk"` | Maps `get_verdict(risk_score)` |
| `explanation` | `TEXT` | Yes | Human-readable explanation | Populated from Gemini or `detection_result.fallback_explanation` |
| `indicators` | `JSON` | Yes | Array of indicator strings | Populated from `detection_result` + Gemini indicators |
| `job_details` | `JSON` | Yes | Dictionary of extracted fields | Extracted by Gemini (unchanged) |
| `analysis_mode` | `VARCHAR(50)` | No | `"ai_assisted"`, `"rules_only"`, `"legacy_unknown"` | Unchanged |
| `created_at` | `DATETIME` | No | Timestamp with timezone | Unchanged |

### 5.2 Zero-Migration Strategy (Phase 4 Default)
The existing database schema supports Phase 4 integration **without any Alembic schema migration**:
- `risk_score` holds the unified integer score.
- `explanation` holds the comprehensive explanation.
- `indicators` (JSON column) serializes the list of string indicators.
- Existing frontend clients consuming `ScanResponse` continue functioning with zero modifications.

### 5.3 Optional Structured Evidence Storage
If the project owner desires full client-side rendering of Phase 3 evidence structures (e.g., verbatim coordinate spans, contradiction links, confidence badges):
- Phase 3 `EvidenceItem` models can either be serialized into a sub-key within the existing `job_details` JSON column (zero schema migration required), OR
- An additive Alembic migration can add `evidence_items = mapped_column(JSON, nullable=True)` to `scans`.
- **Recommendation:** Keep Phase 4 zero-migration by using existing columns; evaluate additive columns in a separate decision.

---

## 6. Input-Length Compatibility Analysis

An end-to-end audit of text buffer limits across the system reveals complete alignment:

| Component | Minimum Chars | Maximum Chars | Implementation Reference |
| :--- | :---: | :---: | :--- |
| `ScanRequest.content` | 10 | 50,000 | [`app/schemas/scan.py:27-30`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/schemas/scan.py#L27-L30) |
| `create_scan` Validation | 10 (non-ws) | 50,000 | [`app/services/scan_services.py:251-255`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L251-L255) |
| URL Extracted Text | 10 | 50,000 | [`app/services/url_fetch_service.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/url_fetch_service.py) (`URL_FETCH_MAX_TEXT_LENGTH`) |
| Phase 3 Engine (`analyze_job_posting`) | 1 (non-empty) | 50,000+ (tested) | [`app/services/detection/service.py:168`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/service.py#L168) |
| Gemini API Context Buffer | 1 | ~1M tokens | Fits comfortably within Gemini context limit |

**Conclusion:** Both Phase 3 and Gemini receive the exact same 50,000-character scannable text. No truncation disparity exists between direct text paste and URL scraping.

---

## 7. Timeout and Failure-Handling Analysis

### 7.1 Timeout Profiles
- **Gemini API:** Configured via `settings.GEMINI_REQUEST_TIMEOUT_MS = 30000` (30 seconds). Operates over HTTPS; vulnerable to external network latency and rate limits.
- **Phase 3 Deterministic Engine:** Local, single-threaded synchronous Python execution.
  - Typical payload (5,000 chars): **~35.5 ms P50**.
  - Stress payload (50,000 chars): **~470.6 ms P50**.
  - Execution is negligible compared to the 30-second Gemini window.

### 7.2 Independent Engine Failure Isolation
The system must guarantee that neither engine's failure degrades the other:

```mermaid
flowchart TD
    Start["Input: scannable_text"] --> Fork["Parallel / Sequential Ingestion"]
    
    subgraph Phase3 ["Phase 3 Deterministic Engine"]
        P3_Try["analyze_job_posting(scannable_text)"]
        P3_Success["detection_result (rule_score)"]
        P3_Fail["Exception -> Fail-Closed Defensive Fallback (rule_score=0)"]
        P3_Try -->|Normal| P3_Success
        P3_Try -->|Crash/Error| P3_Fail
    end

    subgraph GeminiAI ["Gemini AI Service"]
        G_Try["analyze_job_content(scannable_text)"]
        G_Success["gemini_result (gemini_score)"]
        G_Fail["Timeout/Exception -> Fallback (analysis_mode=RULES_ONLY)"]
        G_Try -->|Normal| G_Success
        G_Try -->|Timeout/Error| G_Fail
    end

    Fork --> Phase3
    Fork --> GeminiAI

    P3_Success --> Reconcile["Reconciliation: max(rule_score, gemini_score)"]
    P3_Fail --> Reconcile
    G_Success --> Reconcile
    G_Fail --> Reconcile

    Reconcile --> Persist["Database Persistence: db.commit()"]
```

1. **Gemini Fails, Phase 3 Succeeds:**
   - Handled cleanly by existing `except Exception:` block in `scan_services.py`.
   - `analysis_mode` becomes `"rules_only"`.
   - Risk score is `detection_result.rule_score`.
   - Explanation and indicators are populated by Phase 3.
2. **Phase 3 Fails, Gemini Succeeds:**
   - To guard against unexpected exceptions in Phase 3, `analyze_job_posting()` should be wrapped defensively:
     ```python
     try:
         detection_result = analyze_job_posting(scannable_text)
     except Exception as e:
         logger.exception("Phase 3 detection engine failed defensively: %s", e)
         detection_result = None
     ```
   - If Phase 3 fails, the system logs the incident, falls back to `rule_score = 0`, and allows Gemini's contextual score to protect the user without crashing the HTTP request.
3. **Database Transaction Safety:**
   - Database interaction occurs strictly in lines 330–337 (`db.add()`, `db.commit()`), **after** all detection and reconciliation logic completes.
   - If an error occurs during detection, the DB session is never touched. If `db.commit()` fails, `db.rollback()` is executed.

---

## 8. API Compatibility Risks & Mitigation

| Endpoint / Consumer | Potential Risk | Impact | Proposed Mitigation |
| :--- | :--- | :---: | :--- |
| `POST /scan/` Client | Risk score changes due to Phase 3 accuracy | Low (Intended) | Phase 3 scores are more accurate and grounded; verdict thresholds remain unchanged (0–20 Low, 21–50 Med, 51–100 High). |
| `POST /scan/` Client | Response schema incompatibility | Zero | `ScanResponse` schema fields (`id`, `input_type`, `content`, `risk_score`, `verdict`, `analysis_mode`, `explanation`, `indicators`, `job_details`) remain identical. |
| `GET /scan/` (History) | Historical scan records with older formats | Zero | `ScanResponse.analysis_mode` already defaults to `legacy_unknown` for historical records; existing records are unaffected. |
| Legacy Unit Tests | Existing tests asserting exact legacy scores (e.g. 60 vs 65 for registration fee) | Medium | Legacy tests asserting exact rule score of 60 for "registration fee" in `test_backend.py` will see 65 (Phase 3 CRITICAL anchor = 65). Tests must be updated to assert Phase 3 canonical score. |

---

## 9. Proposed Integration Architecture

In Phase 4, `app/services/scan_services.py` will be refactored into a clean orchestrator:

1. **Remove Legacy Dictionaries:**
   - Deprecate `SCAM_PATTERNS`, `find_matched_patterns()`, `_is_negated_match()`, and `_is_pattern_present()` from `scan_services.py`.
2. **Wire Phase 3 Subsystem:**
   - Import `analyze_job_posting` and `DetectionResult` from `app.services.detection`.
   - Execute `detection_result = analyze_job_posting(scannable_text)`.
3. **Refactor `reconcile_scan_findings`:**
   - Update signature to `reconcile_scan_findings(detection_result: DetectionResult, gemini_result: dict | None)`.
   - Maintain `risk_score = max(detection_result.rule_score, gemini_score)`.
   - If `detection_result.rule_score > gemini_score`, construct an explanation that includes Phase 3 finding explanations and quotes.
   - Combine Phase 3 indicators and Gemini indicators seamlessly.
4. **Preserve Option B:**
   - Phase 3 internal engine reconciliation already implements Option B for Row 3 (`SCORABLE_AMBIGUOUS` 10 pts + `SCORABLE_ACTIVE` 65 pts $\rightarrow$ Semantic 65 pts).
   - Cross-system reconciliation between Phase 3 and Gemini respects this by taking the higher of the unified rule score and Gemini score.

---

## 10. Proposed Data Flow Diagram

```mermaid
flowchart TD
    subgraph Ingestion ["1. Input Ingestion & Normalization"]
        Req["ScanRequest.content (10-50k chars)"]
        DetectType{"detect_input_type()"}
        URL["fetch_job_url() -> visible text"]
        Text["Direct raw text"]
        Req --> DetectType
        DetectType -->|URL| URL --> Clean["scannable_text"]
        DetectType -->|Text| Text --> Clean
    end

    subgraph Phase3 ["2. Phase 3 Deterministic Subsystem (Synchronous, ~35ms)"]
        Clean --> S1["Stage 1: Regex Candidate Extraction"]
        Clean --> S2["Stage 2: Semantic Qualification Engine"]
        S1 --> S3["Stage 3: Quotation & Span Validation"]
        S2 --> S3
        S3 --> S4["Stage 4: Multi-Engine Reconciliation (Option B)"]
        S4 --> S5["Stage 5: Five-Tier Contradiction Graph"]
        S5 --> S6["Stage 6: Multi-Category Anchor Scoring"]
        S6 --> P3Result["DetectionResult (rule_score, evidence_items, fallback_explanation)"]
    end

    subgraph GeminiService ["3. Gemini AI Service (Async/Network, ~1-3s)"]
        Clean --> GCall["client.models.generate_content()"]
        GCall --> GParse["Validate & Parse JSON"]
        GParse --> GResult["gemini_result (gemini_score, explanation, indicators, job_details)"]
    end

    subgraph CrossReconciliation ["4. Production Cross-Engine Reconciliation"]
        P3Result --> XReconcile{"reconcile_scan_findings()"}
        GResult --> XReconcile
        XReconcile -->|AI + Rule| ModeAI["risk_score = max(P3, Gemini)<br/>analysis_mode = ai_assisted"]
        XReconcile -->|Gemini Failed| ModeRule["risk_score = P3 rule_score<br/>explanation = P3 fallback_explanation<br/>analysis_mode = rules_only"]
    end

    subgraph Persistence ["5. Storage & Serialization"]
        ModeAI --> DBRecord["ORM Scan Model Instance"]
        ModeRule --> DBRecord
        DBRecord --> Commit["db.commit() & db.refresh()"]
        Commit --> Resp["ScanResponse (HTTP 201 Created)"]
    end
```

---

## 11. Required Code Changes by File (Proposed Phase 4 Plan)

| Target File | Current Role | Proposed Modifications in Phase 4 |
| :--- | :--- | :--- |
| [`app/services/scan_services.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py) | Production scan orchestration | 1. Import `analyze_job_posting` from `app.services.detection`.<br/>2. Replace `calculate_risk_score()` with `analyze_job_posting()`.<br/>3. Refactor `reconcile_scan_findings()` to accept `DetectionResult`.<br/>4. Populate `explanation` and `indicators` in `RULES_ONLY` fallback using `detection_result`.<br/>5. Remove deprecated legacy `SCAM_PATTERNS` dictionary. |
| [`tests/test_backend.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_backend.py) | Backend test suite (202 tests) | 1. Update tests in `TestScanLogic` that assert hardcoded 60-point legacy scores (registration fee is now 65 under Phase 3 CRITICAL anchor).<br/>2. Add end-to-end integration tests verifying that `create_scan` triggers Phase 3 detection and correctly sets `indicators` and `explanation`. |
| `app/schemas/scan.py` | API schemas | Zero changes required (fully backward compatible). |
| `app/models/scan.py` | ORM model | Zero changes required (fully backward compatible). |
| `app/routers/scan.py` | API router | Zero changes required (continues calling `create_scan`). |
| `app/services/gemini_service.py` | Gemini integration | Zero changes required (remains completely decoupled). |
| `app/services/detection/*` | Phase 3 subsystem | Zero changes required (treated as stable imported library). |

---

## 12. Required Test Plan for Phase 4

Before Phase 4 sign-off, the following test suites must pass:
1. **Existing Phase 3 Test Suite:** All 94 tests in `test_phase3_*.py` must continue passing with zero regressions.
2. **Phase 1 & Phase 2 Invariant Suites:** All 41 tests in `test_phase1_reliability.py` and `test_phase2_fix1_regression.py` must pass.
3. **Backend Integration Suite:** All tests in `test_backend.py` must pass, verifying:
   - `create_scan()` produces expected Phase 3 scores for text input.
   - `create_scan()` produces expected Phase 3 scores for URL input.
   - Gemini success: `max(rule_score, gemini_score)` and combined explanations.
   - Gemini failure: graceful fallback to `RULES_ONLY` with non-null Phase 3 explanation and indicators.
   - Database persistence and retrieval integrity for all fields.
4. **End-to-End API Test:** `POST /scan/` via FastAPI TestClient verifying HTTP 201 response structure, headers, and status codes.

---

## 13. Risks and Unresolved Questions for Project Owner

### 13.1 Risk 1: Legacy Scoring Assertion Discrepancies in Tests
- **Condition:** In `tests/test_backend.py`, several tests assert exact legacy rule scores:
  - Line 60: `test_calculate_risk_score` asserts `score == 60` for registration fee. Under Phase 3, `ADV_FEE_REGISTRATION` has severity `CRITICAL`, which has anchor weight **65**.
  - Line 93: `test_calculate_risk_score_negation_handling` asserts mixed negated/unnegated text yields `60`. Under Phase 3, this yields **65**.
- **Impact:** When `scan_services.py` switches to Phase 3, these legacy unit tests will fail unless updated to expect 65.
- **Resolution Needed:** Confirm authorization to update these specific test assertions to reflect Phase 3 canonical anchor weights.

### 13.2 Decision 1: Deprecation vs. Retention of `calculate_risk_score()`
- **Question:** Should `calculate_risk_score(content: str)` in `scan_services.py` be:
  - **Option A (Recommended):** Kept as a backward-compatible wrapper that calls `analyze_job_posting(content).rule_score`.
  - **Option B:** Deprecated and removed entirely, updating all callers to `analyze_job_posting()`.

### 13.3 Decision 2: Indicator String Formatting
- **Question:** How should Phase 3 `evidence_items` be formatted inside the `Scan.indicators` JSON column?
  - **Option A (Recommended):** Use `item.explanation` (e.g. `"Explicit demand for candidate to pay upfront registration, document, or onboarding fees."`).
  - **Option B:** Use `f"{item.matched_text} ({item.id})"` (e.g. `"pay registration fee (ADV_FEE_REGISTRATION)"`).
  - **Option C:** Use verbatim matched text only: `item.matched_text`.

---

## 14. Recommended Implementation Sequence (Phase 4 Roadmap)

When authorized, Phase 4 should be executed in 4 strictly controlled stages:

```mermaid
graph TD
    Step1["Phase 4.1: Production Architecture Discovery (Current - Complete)"] --> Step2["Phase 4.2: scan_services.py Refactoring & Wiring"]
    Step2 --> Step3["Phase 4.3: Backend Integration Test Harmonization"]
    Step3 --> Step4["Phase 4.4: End-to-End Verification & Production Readiness Audit"]
```

1. **Phase 4.1 (Current):** Complete architectural discovery and owner alignment on design decisions.
2. **Phase 4.2:** Refactor `app/services/scan_services.py` to call `analyze_job_posting()`, update `reconcile_scan_findings()`, and enrich `RULES_ONLY` fallback.
3. **Phase 4.3:** Update legacy test assertions in `tests/test_backend.py` to match Phase 3 anchor weights; add integration test cases for URL and text workflows.
4. **Phase 4.4:** Run full regression suite (337+ tests), conduct production readiness audit, and checkpoint to GitHub with owner sign-off.
