# PHASE 3 — DETAILED IMPLEMENTATION PLAN
## Post-Architectural Approval | Specification v1.6.0-DRAFT | Corrections v1.1.0

**Status:** `READY FOR PROJECT-OWNER REVIEW — NOT AUTHORIZED FOR IMPLEMENTATION`  
**Target Specification:** [`PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md) (Version: `1.6.0-DRAFT`, SHA-256: `714e06294d9bd5f1dafc693a4a7866c2d84b3c10ebd3dea08d05facdebc70206`)  
**Architectural Review Baseline:** [`PHASE3_FORMAL_ARCHITECTURAL_REVIEW.md`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/PHASE3_FORMAL_ARCHITECTURAL_REVIEW.md) (Dated 2026-11-04, Verdict: `APPROVED FOR IMPLEMENTATION PLANNING`)  
**Corrections Applied:** v1.1.0 — Corrections F-01 through F-07 applied 2026-11-04; see `PHASE3_DOCUMENTATION_FINAL_VALIDATION_REPORT.md` for before/after record.  
**Target Repository:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Execution Notice:** This document translates the approved Phase 3 architecture into a strictly ordered, bounded, and testable engineering execution plan. **It does NOT authorize implementation, nor has any application code or test been modified.**

---

## 1. Executive Summary

This document specifies the technical implementation plan for Phase 3 (Semantic Qualification & Multi-Engine Reconciliation) in the AI Job Scam Detector backend repository. 

Phase 3 introduces high-precision deterministic semantic parsing to resolve linguistic subtleties—such as distinguishing candidate-directed payment demands from scam warnings, third-party reports, declarative company policies, and voluntary examination fees—and reconciles findings from regex and semantic engines without double counting or destroying audit provenance.

### Core Objectives of the Plan
1. **Incorporate Architectural Review Findings:**
   - **F-01 (Deterministic Recruitment Context Gating):** Formalize exact syntactic and lexical decision tables for Cases 5B and 9B to ensure that document-level keyword co-occurrence alone never qualifies an isolated payment directive as recruitment-related.
   - **F-02 (Reconciler Interface):** Standardize the top-level interface `reconcile_detection_engines(regex_items, semantic_items, raw_content) -> ReconciliationResult`, including input validation, immutability, same-occurrence matching, and asymmetric stance resolution.
   - **F-03 (New Orchestrator File):** Establish `app/services/detection/service.py` as a brand new module to be created in Step 3.7.
   - **F-04 (Contradiction Graph Interaction):** Validate that zero-weight secondary findings bypass Five-Tier contradiction edge creation in `quotation.py: reconcile_contradictions()`.
   - **F-05 (Current Schema Workaround):** Implement the dual-retention workaround with structured consensus in `ReconciliationResult.corroborations`, without modifying database models, enums, or public schemas.
2. **Protect Phase 2 Invariants:** Maintain 100% backward compatibility with Phase 1/2 enums, frozen Multi-Category Anchor Exclusion scoring (`calculate_evidence_score`), quotation validation, and Five-Tier contradiction resolution.
3. **Structured Implementation Sequence:** Define seven sequential steps (Steps 3.1 through 3.7), with explicit file targets, algorithmic contracts, fail-closed handlers, unit test specifications, and acceptance gates.

---

## 2. Approved Architecture and Scope

The architecture approved in [`PHASE3_FORMAL_ARCHITECTURAL_REVIEW.md`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/PHASE3_FORMAL_ARCHITECTURAL_REVIEW.md) operates entirely within the advanced detection subsystem:

```mermaid
flowchart TD
    subgraph SubsystemPipeline["Canonical Advanced Detection Subsystem Pipeline (service.py)"]
        RawText["Raw Document Text (str)"] --> S1["Stage 1: Regex Pattern Matching (patterns.py)"]
        RawText --> S2["Stage 2: Semantic Engine (semantic.py - 7 Internal Stages)"]
        
        S1 --> S1Candidates["Raw Regex EvidenceItems"]
        S2 --> S2Candidates["Raw Semantic EvidenceItems (via SemanticEvidenceAdapter)"]
        
        S1Candidates --> S3["Stage 3: Unified Quotation Validation (quotation.py)"]
        S2Candidates --> S3
        
        S3 --> S3Validated["Quotation-Validated EvidenceItems"]
        S3Validated --> S4["Stage 4: Multi-Engine Reconciliation (reconciliation.py)"]
        
        S4 --> S4Result["ReconciliationResult (Reconciled Evidence + Audit Records)"]
        S4Result --> S5["Stage 5: Five-Tier Contradiction Resolution (quotation.py)"]
        
        S5 --> S5Graph["Contradiction-Reconciled EvidenceItems"]
        S5Graph --> S6["Stage 6: Scoring Gate (scoring.py: calculate_evidence_score)"]
        
        S6 --> Output["DetectionResult (Rule Score, Categories, Evidence, Explanations)"]
    end
```

### Explicit Scope Boundaries
- **In-Scope (Phase 3):**
  - Refactoring and completing [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py).
  - Creating new reconciliation engine: `app/services/detection/reconciliation.py`.
  - Creating new subsystem orchestrator: `app/services/detection/service.py`.
  - Exporting public subsystem symbols via [`app/services/detection/__init__.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/__init__.py).
  - Authoring comprehensive unit, regression, and reconciliation test suites in `tests/`.
- **Strictly Out-of-Scope (Phase 4):**
  - Modifying live production route `POST /scan/` in [`app/routers/scan.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/routers/scan.py).
  - Modifying [`app/services/scan_services.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py) or `create_scan()`.
  - Modifying external Gemini LLM workflows in [`app/services/gemini_service.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/gemini_service.py).
  - Database schema changes, Alembic migrations, or SQLAlchemy model updates.

---

## 3. Repository Baseline and Existing Dependencies

### 3.1 Repository State
- **Branch:** `main` (observed via `git branch --show-current`).
- **Commit HEAD:** `24871eb7f71bdd1b26ffb397646d225020aebab2`.
- **Working Tree Baseline:** 5 tracked files modified from Phase 2; 12 untracked files strictly preserved.
- **Empirical Baseline:** 264 passed tests (+ 66 subtests) across `test_phase1_reliability.py` (8), `test_phase2_fix1_regression.py` (33), `test_phase3_semantic.py` (21), and `test_backend.py` (202).

### 3.2 Existing Detection Modules & Roles
1. [`app/services/detection/models.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py): Defines frozen enums and [`EvidenceItem`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L91-L114) model. Declares `context_required` (L99) and `contradicts_finding_ids` (L101). Implements model validator `_validate_eligibility_and_provenance` (L187–276).
2. [`app/services/detection/patterns.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/patterns.py): Defines regex rules (`DETECTION_PATTERNS`), company disclaimer regex (`COMPANY_FEE_DISCLAIMER_RE`), and immune pattern IDs (`DISCLAIMER_IMMUNE_IDS`).
3. [`app/services/detection/quotation.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/quotation.py): Defines `validate_evidence_quotation()` (verbatim span verification) and `reconcile_contradictions()` (Five-Tier contradiction graph).
4. [`app/services/detection/scoring.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/scoring.py): Implements frozen `get_effective_weight()` and `calculate_evidence_score()`.
5. [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py): Prototype containing tokenization, sub-clause partitioning, competing object binding, and prototype qualification decisions.

---

## 4. Phase 2 Invariants to Preserve

The implementation plan enforces twelve non-negotiable invariants:

| # | Phase 2 Invariant | Enforcement Mechanism in Implementation | Verification Strategy |
|:---:|:---|:---|:---|
| **I-01** | **Fail-Closed `REJECTED` Default** | Any semantic candidate lacking complete valid provenance or failing qualification defaults to `CandidateEligibility.REJECTED`. | Tested via `_validate_eligibility_and_provenance` schema enforcement. |
| **I-02** | **Provenance Completeness** | Semantic items must populate `category`, `source`, `severity`, `status` in constructor to satisfy Pydantic `model_fields_set`. | Schema validator unit tests in Step 3.5. |
| **I-03** | **Closed Enum Taxonomies** | No new enum values added to `CandidateEligibility`, `ScamCategory`, `FindingSeverity`, `FindingStatus`, `DetectionSource`, `RejectionReason`. | Static enum inspection and model validation tests. |
| **I-04** | **Frozen Scoring Formula** | `calculate_evidence_score()` in `scoring.py` is invoked unchanged. | Assertion tests comparing output scores with Phase 2 baselines. |
| **I-05** | **Ambiguous Scoring Cap (10 pts)** | `get_effective_weight()` applies a LOW-cap (10 pts) under three distinct conditions: (1) `eligibility == SCORABLE_AMBIGUOUS` — always capped at LOW regardless of severity or status (Branch B1 and B2 from `_validate_eligibility_and_provenance`); (2) `eligibility == SCORABLE_ACTIVE` with `status == AMBIGUOUS_SIGNAL` — capped at LOW because benign interpretation exists; (3) `source == DetectionSource.UNKNOWN` — capped at LOW because provenance is untrusted. **Crucially, `SCORABLE_ACTIVE` with `status == EXPLICIT_CLAIM` and a trusted source (`DETERMINISTIC_RULE`, `RULE_AND_AI`, or `AI_INFERENCE`) is NOT capped — it receives the full severity weight (65/45/25/10).** The plan must not conflate eligibility and status: `AMBIGUOUS_SIGNAL` is a `FindingStatus` value, while `SCORABLE_AMBIGUOUS` is a `CandidateEligibility` value; both independently trigger the cap but via separate branches in `get_effective_weight()`. (Verified by direct inspection of `scoring.py` lines 47–53.) | Tested across Cases 5B and 9B (which are `SCORABLE_AMBIGUOUS` → 10 pts), and against Case 1 (which is `SCORABLE_ACTIVE` / `EXPLICIT_CLAIM` → 65 pts). |
| **I-06** | **Five-Tier Contradiction Graph** | `reconcile_contradictions()` in `quotation.py` is executed downstream (Stage 5) unchanged. | Graph symmetry and edge consistency tests. |
| **I-07** | **Tier 3 Statutory Fee Immunity** | Statutory exam fees (`id == "ADV_FEE_EXAM"`) never link to company no-fee disclaimers. | Tested in Case 8.2 regression test. |
| **I-08** | **Tier 5 Unverified Entity Uncertainty** | Demands with unverified recipients remain unlinked from disclaimers (`contradicts_finding_ids == []`). | Tested in Cases 1, 6.2, 9B. |
| **I-09** | **Quotation Validation Precedence** | All candidate items from regex and semantic engines must pass `validate_evidence_quotation()` before reconciliation. | Pipeline sequence integration tests in Step 3.7. |
| **I-10** | **Caller Object Immutability** | No function in `semantic.py`, `reconciliation.py`, or `service.py` may mutate caller-owned objects in place; all operations work on deep copies. | Tested via `assert original_item == caller_copy`. |
| **I-11** | **Bounded Regex Execution** | Token lexers and sub-clause splitters must use non-nested expressions adhering to the 20 ms execution budget. | Benchmark tests on 10k, 25k, and 50k character payloads. |
| **I-12** | **Zero Database Migrations** | Memory-only operation; zero changes to `app/models/` or `app/schemas/`. | Verified via `git status` and Alembic check. |

---

## 5. Ordered Implementation Steps (3.1 to 3.7)

### Step 3.1 — Semantic Data Structures & Lexer Tokenization
- **1. Objective:** Extend `MASTER_TOKEN_RE` and lexical tagger in `semantic.py` to identify actor roles (`SCAMMER`, `EMPLOYER`, `AGENCY`), reporting verbs (`said`, `claims`), denial verbs (`denies`, `refutes`), and obligation types, while preserving exact character coordinates.
- **2. Exact Files:**
  - Modify: [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py)
  - Modify: [`tests/test_phase3_semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase3_semantic.py)
- **3. Existing Dependencies:** `Token`, `TextSegment` in `models.py` / `semantic.py`.
- **4. Proposed Functions & Classes:**
  - `ActorRole(str, Enum)`: `CANDIDATE`, `EMPLOYER`, `RECRUITER`, `AGENCY`, `GOVERNMENT`, `SCAMMER`, `THIRD_PARTY`, `UNKNOWN`.
  - Extend `TAG_*` constants: `TAG_ACTOR_EMPLOYER`, `TAG_ACTOR_AGENCY`, `TAG_ACTOR_SCAMMER`, `TAG_ACTOR_RECRUITER`, `TAG_VERB_REPORTING`, `TAG_VERB_DENIAL`.
  - `tokenize_and_tag(segment: TextSegment) -> list[Token]` (enhanced lexer).
- **5. Input/Output Contracts:**
  - In: `TextSegment(text, source_intervals, raw_start, raw_end, segment_index, script)`
  - Out: `list[Token]` where each token has verified `(raw_start, raw_end)` coordinates.
- **6. Algorithmic Responsibilities:**
  - Match regex tokens using non-nested atomic groups.
  - Map match spans from segment-local coordinates back to document raw coordinates via `segment.source_intervals`.
  - Enforce candidate caps: max 200 tokens per segment.
- **7. Error Handling & Fail-Closed:**
  - On regex failure or Unicode decode anomaly: return empty token list with diagnostic logging.
- **8. Unit Tests:**
  - `test_tokenize_actor_tags()`: Verify `"scammers"`, `"our company"`, `"the agency"`, `"recruiter"` tags.
  - `test_tokenize_reporting_and_denial_verbs()`: Verify `"said"`, `"claims"`, `"denies"`, `"refutes"`.
  - `test_token_coordinate_preservation_multiscript()`: Verify Hindi/Hinglish and English offset accuracy.
- **9. Regression Tests:** Execute existing 21 tests in `tests/test_phase3_semantic.py`.
- **10. Acceptance Criteria:** All tokens carry accurate `raw_start` and `raw_end` matching `raw_content[raw_start:raw_end]`.
- **11. Exclusions:** Role binding and sub-clause splitting.
- **12. Dependencies:** None (foundational step).

---

### Step 3.2 — Sub-Clause Partitioning & Sentence Scoping
- **1. Objective:** Partition token sequences into isolated sub-clause windows across sentence boundaries (`.!?;`) and coordinating/adversative conjunctions (`but`, `however`, `and`), preventing role bleeding across clauses.
- **2. Exact Files:**
  - Modify: [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py)
  - Modify: [`tests/test_phase3_semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase3_semantic.py)
- **3. Existing Dependencies:** Step 3.1 tokens, `CLAUSE_BOUNDARY_RE`.
- **4. Proposed Functions & Classes:**
  - `SubClause(NamedTuple)`: `tokens: list[Token]`, `start_pos: int`, `end_pos: int`, `has_adversative: bool`.
  - `partition_subclauses(tokens: list[Token]) -> list[SubClause]`.
- **5. Input/Output Contracts:**
  - In: `list[Token]`
  - Out: `list[SubClause]`
- **6. Algorithmic Responsibilities:**
  - Split stream when encountering hard boundary (`Token.is_hard_boundary`) or clause boundary conjunctions (`Token.is_subclause_boundary`).
  - Isolate coordinated clauses: e.g. `"Our company asks candidates to submit documents"` is partitioned separately from `"and pay a registration fee"`.
- **7. Error Handling & Fail-Closed:**
  - If no boundaries are detected, entire token stream constitutes a single sub-clause.
- **8. Unit Tests:**
  - `test_clause_partition_adversative()`: Verify splitting on `", but the company denies it"`.
  - `test_clause_partition_multi_predicate_coordination()`: Verify splitting on `"submit documents and pay fee"`.
- **9. Regression Tests:** Existing tests T1, T2, T10 in `tests/test_phase3_semantic.py`.
- **10. Acceptance Criteria:** Tokens in separate clauses are never grouped in the same `SubClause`.
- **11. Exclusions:** Epistemic stance analysis and qualification.
- **12. Dependencies:** Step 3.1.

---

### Step 3.3 — Epistemic Framing & Predicate Role Binding (Incorporating F-01)
- **1. Objective:** Classify clause epistemic stance and bind 8 predicate roles (`instruction_source`, `action_performer`, `collection_actor`, `payment_recipient`, etc.) while enforcing the deterministic context-gating decision table (F-01).
- **2. Exact Files:**
  - Modify: [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py)
  - Modify: [`tests/test_phase3_semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase3_semantic.py)
- **3. Existing Dependencies:** Steps 3.1 and 3.2.
- **4. Proposed Functions & Classes:**
  - `EpistemicFrame(str, Enum)`: `DIRECT_INSTRUCTION`, `SCAM_WARNING`, `REPORTED_CLAIM`, `DENIAL_REPUDIATION`, `DESCRIPTIVE_FACT`, `HYPOTHETICAL`, `UNKNOWN`.
  - `PredicateAssociation(NamedTuple)`: Binds `governing_verb`, `anchor_noun`, the 8 `ActorRole` fields, `EpistemicFrame`, and `ModalityType`.
  - `identify_epistemic_frame(subclause: SubClause) -> EpistemicFrame`.
  - `evaluate_recruitment_context_gating(subclause: SubClause, doc_tokens: list[Token]) -> bool`: Implements deterministic context gating.
  - `associate_tokens_scoped(...) -> list[PredicateAssociation]`.
- **5. Input/Output Contracts:**
  - In: `SubClause`, full token stream, raw text.
  - Out: `list[PredicateAssociation]`
- **6. Algorithmic Responsibilities:**
  - Evaluate warning framing (`CLAUSE_WARNING_FRAMING_RE`), reporting verbs, and denial verbs.
  - Apply non-inference rules: `instruction_source != payment_recipient`, `collection_actor != payment_recipient`, negated collection sets `collection_actor = UNKNOWN`.
  - Evaluate recruitment context gating using Section 8 decision table: require explicit prepositional attachment, prerequisite clauses, or direct nominal modification. Reject independent sentence-level conjunctions.
  - **Coordinated-Predicate Role Inheritance (F-01):** When a sentence contains two or more coordinated predicates sharing a common subject NP (e.g., `"Our company asks candidates to submit documents and pay a registration fee"`), syntactic roles that are unambiguously supplied by the shared subject (`instruction_source`, `action_performer`) **MAY be inherited** across coordinated predicates within the same syntactic sentence and joined by a *coordinating* (non-adversative) conjunction (`and`, `or`). Inheritance rules:
    1. **Permitted inherited roles:** `instruction_source` and `action_performer` only — these are anchored by the shared subject NP.
    2. **Non-inherited roles:** `collection_actor`, `payment_recipient`, `affected_patient`, `information_recipient`, `reporting_source`, `claim_subject` — these must be re-bound from each predicate's own direct and prepositional objects. If they cannot be bound from the predicate span, they default to `ActorRole.UNKNOWN`.
    3. **Offset preservation:** Inherited roles carry the offsets of their own predicate span (`raw_start`, `raw_end`), never the offsets of the antecedent predicate span. Each `PredicateAssociation` must have coordinates that map to its own governing verb's span.
    4. **Adversative blocking:** Role inheritance MUST NOT carry across adversative conjunctions (`but`, `however`, `yet`, `whereas`, `although`) or sentence boundaries (`.`, `!`, `?`, `;`). Encountering an adversative conjunction during partitioning resets the inheritance context.
    5. **Fail-closed:** When syntactic inheritance cannot be deterministically established (e.g., ambiguous subject NP, indirect relative clause, adversative ambiguity), do NOT inherit. Default to `ActorRole.UNKNOWN` for all undetermined roles in the second predicate.
- **7. Error Handling & Fail-Closed:**
  - If roles or context cannot be established with certainty, default role to `ActorRole.UNKNOWN` and gating to `False` (fail closed).
- **8. Unit Tests:**
  - `test_epistemic_framing_scam_warning()`: Verify `"Do not pay anyone who promises a guaranteed job"`.
  - `test_epistemic_framing_reported_claim_and_denial()`: Verify Cases 9 and 12.
  - `test_context_gating_accepted_prepositional()`: `"pay the agency for application processing"` $\rightarrow$ `True`.
  - `test_context_gating_rejected_sentence_conjunction()`: `"pay the agency, and the company is hiring"` $\rightarrow$ `False`.
  - `test_coordinated_predicate_inheritance_shared_subject()`: `"Our company asks candidates to submit documents and pay a registration fee"` — verify `instruction_source` is inherited to the `pay` predicate, `payment_recipient` is bound from `"registration fee"` span (not inherited), and both `PredicateAssociation` instances carry distinct `raw_start`/`raw_end` offsets mapping to their own governing verbs (`submit`, `pay`).
  - `test_coordinated_predicate_inheritance_blocked_by_adversative()`: `"Candidates must submit documents, but the company denies collecting fees"` — verify that `instruction_source` from the first predicate is NOT inherited to `denies` (adversative block), and `instruction_source` defaults to `ActorRole.UNKNOWN` in the second clause.
  - `test_coordinated_predicate_inheritance_fail_closed_ambiguous_subject()`: Sentence with ambiguous subject NP (indirect relative clause) — verify all roles in the second predicate default to `ActorRole.UNKNOWN`.
- **9. Regression Tests:** Verify competing-object binders (`attention`, `salary`) remain uncorrupted.
- **10. Acceptance Criteria:** Cases 5A and 9A evaluate to context `False`; Cases 5B and 9B evaluate to context `True`.
- **11. Exclusions:** Pydantic model creation.
- **12. Dependencies:** Steps 3.1 and 3.2.

---

### Step 3.4 — Pure Semantic Qualification Engine
- **1. Objective:** Translate `PredicateAssociation` instances into pure in-memory `QualificationDecision` tuples across all 20 matrix cases, completely decoupled from Pydantic model side effects.
- **2. Exact Files:**
  - Modify: [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py)
  - Modify: [`tests/test_phase3_semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase3_semantic.py)
- **3. Existing Dependencies:** Step 3.3 associations, `models.py` enums.
- **4. Proposed Functions & Classes:**
  - `QualificationDecision(NamedTuple)`: `is_qualified`, `pattern_id`, `category`, `severity`, `eligibility`, `status`, `explanation`, `rejection_reason`, `raw_start`, `raw_end`.
  - `qualify_semantic_association(assoc: PredicateAssociation, has_recruitment_context: bool) -> QualificationDecision`.
- **5. Input/Output Contracts:**
  - In: `PredicateAssociation`, `has_recruitment_context: bool`
  - Out: `QualificationDecision`
- **6. Algorithmic Responsibilities:**
  - Implement decision branches matching Section 12 matrix:
    - Case 1: `SCORABLE_ACTIVE`, CRITICAL, EXPLICIT_CLAIM, weight 65.
    - Case 2, 3.1, 4, 8.1, 8.2, 9.2, 10, 12.1, 12.2: `NON_SCORABLE_INFORMATIONAL`, weight 0.
    - Case 5A, 6.1, 7.1, 7.2, 9A, 11: `REJECTED`, weight 0.
    - Case 5B, 9B: `SCORABLE_AMBIGUOUS`, LOW, AMBIGUOUS_SIGNAL, weight 10.
- **7. Error Handling & Fail-Closed:**
  - Any unrecognized predicate or incomplete association yields `is_qualified=False`, `eligibility=REJECTED`, `rejection_reason=UNVERIFIED_PROVENANCE`.
- **8. Unit Tests:**
  - Complete 20-row unit test suite validating each acceptance case in isolation.
- **9. Regression Tests:** Run full `tests/test_phase3_semantic.py`.
- **10. Acceptance Criteria:** All 20 acceptance matrix cases match expected qualification, eligibility, and weight exactly.
- **11. Exclusions:** `EvidenceItem` instantiation.
- **12. Dependencies:** Steps 3.1–3.3.

---

### Step 3.5 — Hardened `SemanticEvidenceAdapter`
- **1. Objective:** Convert pure `QualificationDecision` tuples into Phase 2 compliant `EvidenceItem` models with verified provenance, deterministic IDs, exact quotation slices, and diagnostic logging.
- **2. Exact Files:**
  - Modify: [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py)
  - Modify: [`app/services/detection/__init__.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/__init__.py)
  - Modify: [`tests/test_phase3_semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase3_semantic.py)
- **3. Existing Dependencies:** Step 3.4 decisions, `models.py: EvidenceItem`.
- **4. Proposed Functions & Classes:**
  - `class SemanticEvidenceAdapter`:
    - `adapt(decision: QualificationDecision, raw_content: str) -> EvidenceItem | None`.
    - `adapt_batch(decisions: list[QualificationDecision], raw_content: str) -> list[EvidenceItem]`.
- **5. Input/Output Contracts:**
  - In: `QualificationDecision`, `raw_content: str`
  - Out: Validated `EvidenceItem` instance or `None`
- **6. Algorithmic Responsibilities:**
  - Extract verbatim matched text: `raw_content[decision.raw_start:decision.raw_end]`.
  - Populate all 4 required provenance fields: `category`, `source=DetectionSource.DETERMINISTIC_RULE`, `severity`, `status`.
  - Assign deterministic IDs: `finding_id = f"{decision.pattern_id}_{decision.raw_start}_{decision.raw_end}"`.
  - Populate metadata in declared field `context_required`.
  - Pass through `models.py: EvidenceItem` constructor to trigger `_validate_eligibility_and_provenance`.
- **7. Error Handling & Fail-Closed:**
  - Catch Pydantic `ValidationError` or indexing errors; log explicit warning; return fail-closed `None` or `REJECTED` item.
- **8. Unit Tests:**
  - `test_adapter_provenance_completeness()`: Verify `model_fields_set` contains all 4 fields.
  - `test_adapter_deterministic_finding_id()`: Verify collision-free IDs across multiple occurrences.
  - `test_adapter_fail_closed_on_invalid_bounds()`: Out-of-bounds coords fail closed.
- **9. Regression Tests:** Verify zero caller object mutation.
- **10. Acceptance Criteria:** Emitted `EvidenceItem` instances never fail closed to unexpected `REJECTED` due to adapter omission.
- **11. Exclusions:** Multi-engine reconciliation.
- **12. Dependencies:** Steps 3.1–3.4.

---

### Step 3.6 — Multi-Engine Reconciliation Engine (Incorporating F-02, F-04, F-05)
- **1. Objective:** Implement `reconcile_detection_engines()` in dedicated module `reconciliation.py` to reconcile quotation-validated findings from regex and semantic engines conservatively.
- **2. Exact Files:**
  - Create: `app/services/detection/reconciliation.py`
  - Modify: [`app/services/detection/__init__.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/__init__.py)
  - Create: `tests/test_phase3_reconciliation.py`
- **3. Existing Dependencies:** Step 3.5, `models.py: EvidenceItem`, `scoring.py: get_effective_weight`.
- **4. Proposed Functions & Classes:**
  - `@dataclass(frozen=True) class EngineCorroborationRecord`
  - `@dataclass(frozen=True) class EngineConflictRecord`
  - `@dataclass class ReconciliationResult`: `reconciled_evidence: list[EvidenceItem]`, `corroborations: list[...]`, `conflicts: list[...]`.
  - Standardized function signature (F-02):
    ```python
    def reconcile_detection_engines(
        regex_items: list[EvidenceItem],
        semantic_items: list[EvidenceItem],
        raw_content: str,
    ) -> ReconciliationResult:
        ...
    ```
- **5. Input/Output Contracts:**
  - In: `list[EvidenceItem]` (regex), `list[EvidenceItem]` (semantic), `raw_content: str`.
  - Out: `ReconciliationResult`.
- **6. Algorithmic Responsibilities:**
  - Deep-copy inputs to enforce caller immutability.
  - Same-occurrence evaluation: `span_intersection > 0` AND `same predicate` AND `compatible category`.
  - **Asymmetric Stance Resolution (Max-Weight Policy):** Designate the finding with the higher effective weight as primary scorable finding; emit secondary copy with `eligibility = NON_SCORABLE_INFORMATIONAL` (weight 0).
  - Capture original semantic qualification in `EngineCorroborationRecord` and secondary item metadata (`context_required`, `explanation`) *before* modifying eligibility.
  - Log conflicting stances in `EngineConflictRecord`; preserve both items (regex scorable, semantic advisory wt=0).
  - **Full Secondary-Item Transformation Contract (F-03):** When a finding is designated as secondary in a corroborated pair, the emitted copy in `reconciled_evidence` MUST be transformed as follows — these are complete and exhaustive rules; no field may be modified except as stated here:
    1. `eligibility` → `NON_SCORABLE_INFORMATIONAL` (explicitly set via constructor keyword; this is the only eligibility field that changes).
    2. `severity` → **PRESERVED** from the original finding (severity is NOT changed to `INFORMATIONAL` and is NOT zeroed out).
    3. `status` → **PRESERVED** from the original finding.
    4. `rejection_reason` → `None` (the secondary item is NOT a rejected finding; it is a corroborated advisory).
    5. `source` → **PRESERVED** from the original finding.
    6. `category` → **PRESERVED** from the original finding.
    7. `context_required` → Set to `f"corroborated_with:{primary.finding_id};original_eligibility:{original_eligibility.value}"` where `original_eligibility` is the eligibility value **before** transformation.
    8. All other fields (`matched_text`, `start_pos`, `end_pos`, `explanation`, `finding_id`, `contradicts_finding_ids`) → **PRESERVED** unchanged.
    9. The original `EvidenceItem` (pre-transformation) MUST be captured in `EngineCorroborationRecord.secondary_engine_original_qualification` and in the `EngineCorroborationRecord` audit record **before** the transformation is applied. The original object must never be mutated.
- **7. Error Handling & Fail-Closed:**
  - Input validation: reject non-list or invalid items fail-closed; catch any exceptions; preserve regex findings as fallback.
  - **Durable Rejected Candidate Provenance (F-04):** A diagnostic log entry alone is insufficient for rejected semantic candidates, because log entries are unavailable to downstream tests and to production observability pipelines without special tooling. The reconciler MUST extend `ReconciliationResult` with a `rejected_candidates: list[RejectedCandidateRecord]` field. Each `RejectedCandidateRecord` (a `@dataclass(frozen=True)`) MUST carry: `engine: str` (literal `"REGEX"` or `"SEMANTIC"`), `finding_id: str | None` (may be None if ID was not generated), `occurrence_span: tuple[int, int] | None`, `rejection_reason: str` (human-readable explanation of why the candidate was rejected), `original_eligibility: CandidateEligibility | None`, `rejection_context: str` (the pipeline stage at which rejection occurred, e.g., `"quotation_validation"`, `"input_type_check"`, `"span_bounds_check"`). Tests must assert: (1) a rejected semantic candidate does NOT suppress a valid regex finding for the same span; (2) the `rejected_candidates` list is non-empty when a candidate is rejected; (3) provenance from `RejectedCandidateRecord` is recoverable independently of log output.
- **8. Unit Tests:**
  - Implement full 10-row reconciliation matrix (Section 9).
  - Verify all 7 reconciliation provenance criteria (Section 10.5 of specification).
- **9. Regression Tests (F-04):** Pass `reconciled_evidence` into `quotation.py: reconcile_contradictions()` to prove secondary informational findings bypass disclaimer linking.
- **10. Acceptance Criteria:** Corroborated findings contribute exactly one score; zero score inflation; structured audit records match emitted metadata.
- **11. Exclusions:** Pipeline wiring.
- **12. Dependencies:** Steps 3.1–3.5.

---

### Step 3.7 — Internal Detection Orchestrator & Canonical Integration (Incorporating F-03)
- **1. Objective:** Create `app/services/detection/service.py` (brand new file) to wire the canonical 6-stage sequence into `analyze_job_posting()`.
- **2. Exact Files:**
  - Create: `app/services/detection/service.py`
  - Modify: [`app/services/detection/__init__.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/__init__.py)
  - Create: `tests/test_phase3_pipeline.py`
- **3. Existing Dependencies:** Steps 3.1–3.6, `patterns.py`, `quotation.py`, `scoring.py`.
- **4. Proposed Functions & Classes:**
  - `analyze_job_posting(raw_content: str) -> DetectionResult`:
    - Stage 1: Generate regex candidates (`patterns.py`).
    - Stage 2: Generate semantic candidates (`semantic.py`).
    - Stage 3: Pass both candidate lists through `validate_evidence_quotation()`.
    - Stage 4: Reconcile validated items via `reconcile_detection_engines()`.
    - Stage 5: Resolve contradiction graph via `reconcile_contradictions()`.
    - Stage 6: Compute unified risk score via `calculate_evidence_score()`.
    - Return `DetectionResult`.
- **5. Input/Output Contracts:**
  - In: `raw_content: str`
  - Out: `DetectionResult`
- **6. Algorithmic Responsibilities:**
  - Enforce quotation validation strictly prior to reconciliation.
  - Fail-closed exception isolation: if semantic engine throws, log exception and complete pipeline using regex findings alone.
  - Guarantee zero modifications to live `app/services/scan_services.py` (Phase 4).
- **7. Error Handling & Fail-Closed:**
  - Top-level try/except wraps semantic stage; failure falls back safely to regex-only execution mode.
  - **Precise Failure-Boundary Taxonomy (F-06):** The orchestrator MUST distinguish the following seven failure categories — each has a distinct response and MUST be tested independently:
    1. **Individual invalid candidate** → Reject that single candidate (emit a `RejectedCandidateRecord` via reconciler), continue processing remaining candidates. Do NOT abort the pipeline.
    2. **Semantic sub-step returns empty list** (e.g., tokenizer yields no tokens, qualifier yields no decisions) → Continue with zero semantic candidates. This is NOT an error; regex findings proceed normally to reconciliation.
    3. **Invalid `raw_content` input** (`None`, non-string, or empty string) → Raise `ValueError` immediately at the pipeline entry point before any stage begins. Do NOT swallow or log-only.
    4. **Quotation validation failure on a specific candidate** → Mark that candidate as `REJECTED` (emit `RejectedCandidateRecord` with `rejection_context="quotation_validation"`), continue with remaining validated candidates.
    5. **Unexpected programming error in the semantic engine** (unhandled exception from `semantic.py` stages) → Log `ERROR` with full traceback; return empty semantic candidates list; allow regex engine findings to proceed through the pipeline. This is the **ONLY** permitted silent-fallback: regex-only completion. All other unexpected errors MUST surface.
    6. **Phase 2 invariant violation detected** (e.g., a finding reaches scoring with `model_fields_set` incomplete, or `calculate_evidence_score()` receives a mutated item) → Raise `RuntimeError` immediately. NEVER continue silently with a violated invariant.
    7. **Orphaned unvalidated item reaches the reconciler** (item not present in `validate_evidence_quotation()` output but somehow passed to `reconcile_detection_engines()`) → Log `ERROR` identifying the orphaned item; reject that item (emit `RejectedCandidateRecord`); continue with the validated items. The pipeline MUST NOT raise an exception for this case — it must degrade gracefully while preserving evidence of the anomaly.
- **8. Unit Tests:**
  - Pipeline integration tests verifying end-to-end flow from raw text to `DetectionResult`.
  - **Failure boundary tests (F-06):** One test per failure category listed in the taxonomy above:
    - `test_pipeline_invalid_raw_content_raises_value_error()`: Pass `None` and `""` — assert `ValueError` raised before any stage executes.
    - `test_pipeline_semantic_exception_falls_back_to_regex_only()`: Inject a mock semantic engine that raises `RuntimeError`; assert the pipeline completes with regex-only findings and zero raised exception at the pipeline level.
    - `test_pipeline_invalid_candidate_rejected_does_not_abort()`: Inject a malformed `EvidenceItem` into the candidate list; assert it appears in `RejectedCandidateRecord` list and pipeline completes with valid candidates.
    - `test_pipeline_phase2_invariant_violation_raises_runtime_error()`: Inject a finding with incomplete `model_fields_set` into the scoring stage; assert `RuntimeError` is raised.
    - `test_pipeline_orphaned_item_in_reconciler_logged_and_rejected()`: Pass an item to `reconcile_detection_engines()` that was not in the quotation-validated set; assert it appears in `rejected_candidates` and the pipeline completes with the other valid items.
- **9. Regression Tests:** Full regression execution: `test_phase1_reliability.py`, `test_phase2_fix1_regression.py`, `test_backend.py`.
- **10. Acceptance Criteria:** Subsystem executes in <20 ms target; 100% of existing tests pass with zero regressions.
- **11. Exclusions:** Production `/scan/` route integration.
- **12. Dependencies:** Steps 3.1–3.6.

---

## 6. Detailed File Creation / Modification Matrix

| File Path | Action | Step | Exact Purpose & Changes | Safety Constraints |
|:---|:---:|:---:|:---|:---|
| [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py) | **MODIFY** | 3.1–3.5 | Implement `ActorRole`, extend `MASTER_TOKEN_RE`, implement `identify_epistemic_frame()`, 8-role `associate_tokens_scoped()`, context gating, and `SemanticEvidenceAdapter`. | Preserve existing 21 unit tests; fail closed on anomalies. |
| `app/services/detection/reconciliation.py` | **CREATE** | 3.6 | Implement `reconcile_detection_engines()`, `ReconciliationResult`, `EngineCorroborationRecord`, and `EngineConflictRecord`. | Treat inputs as immutable (`deep=True`); zero score double counting. |
| `app/services/detection/service.py` | **CREATE** | 3.7 | Implement canonical orchestrator `analyze_job_posting()`. | Brand new file (F-03); do not touch `app/services/scan_services.py`. |
| [`app/services/detection/__init__.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/__init__.py) | **MODIFY** | 3.5–3.7 | Export new classes and functions: `ActorRole`, `EpistemicFrame`, `SemanticEvidenceAdapter`, `reconcile_detection_engines`, `analyze_job_posting`. | Add exports to `__all__`; do not remove existing exports. |
| [`tests/test_phase3_semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase3_semantic.py) | **MODIFY** | 3.1–3.5 | Expand unit tests to cover 20 acceptance matrix cases, context gating, and adapter validation. | Retain existing 21 prototype tests (T1–T10). |
| `tests/test_phase3_reconciliation.py` | **CREATE** | 3.6 | Implement 10-row reconciliation matrix tests and 7 provenance criteria tests. | Verify caller immutability and anti-double-counting. |
| `tests/test_phase3_pipeline.py` | **CREATE** | 3.7 | End-to-end integration tests for canonical 6-stage pipeline. | Verify fail-closed fallback and performance benchmark. |
| [`app/services/detection/models.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py) | **PROTECTED** | — | **DO NOT MODIFY.** Frozen Phase 2 schema. | Zero additions or edits permitted. |
| [`app/services/detection/patterns.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/patterns.py) | **PROTECTED** | — | **DO NOT MODIFY.** Frozen Phase 1 regexes. | Zero edits permitted. |
| [`app/services/detection/quotation.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/quotation.py) | **PROTECTED** | — | **DO NOT MODIFY.** Frozen Five-Tier contradiction logic. | Zero edits permitted. |
| [`app/services/detection/scoring.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/scoring.py) | **PROTECTED** | — | **DO NOT MODIFY.** Frozen Anchor Exclusion formula. | Zero edits permitted. |
| [`app/services/scan_services.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py) | **PROTECTED** | — | **DO NOT MODIFY.** Production scan integration is Phase 4. | Zero edits permitted. |
| [`app/routers/scan.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/routers/scan.py) | **PROTECTED** | — | **DO NOT MODIFY.** Production router is Phase 4. | Zero edits permitted. |

---

## 7. Function and Class Interface Contracts

### 7.1 Core Data Structures (`semantic.py`)

```python
class ActorRole(str, Enum):
    CANDIDATE = "CANDIDATE"
    EMPLOYER = "EMPLOYER"
    RECRUITER = "RECRUITER"
    AGENCY = "AGENCY"
    GOVERNMENT = "GOVERNMENT"
    SCAMMER = "SCAMMER"
    THIRD_PARTY = "THIRD_PARTY"
    UNKNOWN = "UNKNOWN"

class EpistemicFrame(str, Enum):
    DIRECT_INSTRUCTION = "DIRECT_INSTRUCTION"
    SCAM_WARNING = "SCAM_WARNING"
    REPORTED_CLAIM = "REPORTED_CLAIM"
    DENIAL_REPUDIATION = "DENIAL_REPUDIATION"
    DESCRIPTIVE_FACT = "DESCRIPTIVE_FACT"
    HYPOTHETICAL = "HYPOTHETICAL"
    UNKNOWN = "UNKNOWN"

class PredicateAssociation(NamedTuple):
    governing_verb: Token
    anchor_noun: Token | None
    instruction_source: ActorRole
    action_performer: ActorRole
    collection_actor: ActorRole
    payment_recipient: ActorRole
    affected_patient: ActorRole
    information_recipient: ActorRole
    reporting_source: ActorRole
    claim_subject: ActorRole
    epistemic_frame: EpistemicFrame
    modality: ModalityType
    participating_tokens: list[Token]
    raw_start: int
    raw_end: int

class QualificationDecision(NamedTuple):
    is_qualified: bool
    pattern_id: str | None
    category: ScamCategory | None
    severity: FindingSeverity | None
    eligibility: CandidateEligibility | None
    status: FindingStatus | None
    explanation: str | None
    rejection_reason: RejectionReason | None
    raw_start: int
    raw_end: int
```

### 7.2 Semantic Evidence Adapter (`semantic.py`)

```python
class SemanticEvidenceAdapter:
    @staticmethod
    def adapt(decision: QualificationDecision, raw_content: str) -> EvidenceItem | None:
        """
        Transforms a QualificationDecision into a Phase 2 compliant EvidenceItem.
        Guarantees:
          - Populate all 4 required provenance fields (model_fields_set).
          - Sets source = DetectionSource.DETERMINISTIC_RULE.
          - Deterministic finding_id: f"{pattern_id}_{raw_start}_{raw_end}".
          - Verbatim matched_text: raw_content[raw_start:raw_end].
          - Fail-closed on bounds error or Pydantic validation failure.
        """
        ...
```

### 7.3 Multi-Engine Reconciler Interface (`reconciliation.py` — Incorporating F-02)

```python
@dataclass(frozen=True)
class EngineCorroborationRecord:
    primary_finding_id: str
    secondary_finding_id: str
    occurrence_span: tuple[int, int]
    primary_engine: str                  # "REGEX" or "SEMANTIC"
    secondary_engine: str                # "SEMANTIC" or "REGEX"
    primary_engine_qualification: CandidateEligibility
    secondary_engine_original_qualification: CandidateEligibility
    resolution_action: str              # "CORROBORATED_DUAL_RETENTION_SCORING_WORKAROUND"
    scoring_weight_assigned: int        # 0 for secondary item

@dataclass(frozen=True)
class EngineConflictRecord:
    regex_finding_id: str
    semantic_finding_id: str
    occurrence_span: tuple[int, int]
    regex_qualification: CandidateEligibility
    semantic_qualification: CandidateEligibility
    conflict_type: str                  # e.g. "ACTIVE_DIRECTIVE_VS_SCAM_WARNING"
    resolution_action: str              # "PRESERVE_BOTH_EMIT_ADVISORY"

@dataclass(frozen=True)
class RejectedCandidateRecord:
    engine: str                         # "REGEX" or "SEMANTIC"
    finding_id: str | None              # None if ID was not yet generated at rejection point
    occurrence_span: tuple[int, int] | None
    rejection_reason: str               # Human-readable explanation
    original_eligibility: CandidateEligibility | None
    rejection_context: str              # Pipeline stage name, e.g. "quotation_validation", "span_bounds_check"

@dataclass
class ReconciliationResult:
    reconciled_evidence: list[EvidenceItem]
    corroborations: list[EngineCorroborationRecord]
    conflicts: list[EngineConflictRecord]
    rejected_candidates: list[RejectedCandidateRecord]  # F-04: durable rejected candidate provenance

def reconcile_detection_engines(
    regex_items: list[EvidenceItem],
    semantic_items: list[EvidenceItem],
    raw_content: str,
) -> ReconciliationResult:
    """
    Standardized multi-engine reconciliation interface.
    Guarantees:
      - Operates strictly on quotation-validated input items.
      - Caller-owned object immutability (deep copy inputs).
      - Same-occurrence evaluation (span overlap + same predicate + compatible category).
      - Max-weight primary selection (preserves stronger qualification).
      - Anti-double-counting (secondary item emitted with NON_SCORABLE_INFORMATIONAL, wt=0).
      - Lossless audit trail in corroborations and conflicts.
    """
    ...
```

### 7.4 Subsystem Orchestrator Interface (`service.py` — Incorporating F-03)

```python
def analyze_job_posting(raw_content: str) -> DetectionResult:
    """
    Canonical detection subsystem orchestrator.
    Executes the 6-stage detection pipeline:
      Stage 1: Regex Pattern Matching (patterns.py)
      Stage 2: Semantic Qualification Engine (semantic.py)
      Stage 3: Unified Quotation Validation (quotation.py: validate_evidence_quotation)
      Stage 4: Multi-Engine Reconciliation (reconciliation.py: reconcile_detection_engines)
      Stage 5: Contradiction Resolution Graph (quotation.py: reconcile_contradictions)
      Stage 6: Scoring Gate (scoring.py: calculate_evidence_score)
    Returns complete DetectionResult.
    """
    ...
```

---

## 8. Recruitment Context-Gating Decision Table (Incorporating F-01, F-02)

To strictly enforce that document-level keyword co-occurrence alone never qualifies an elided directive (Cases 5B and 9B), the implementation plan defines the exact deterministic syntax gates. Each gate entry specifies the governing verb, the payment action, the recruitment event or object, and the exact syntactic relationship that links the payment to recruitment. The system MUST fail closed if the gate cannot be deterministically established.

| Gate | Gate Category | Governing Verb | Payment Action | Recruitment Event / Object | Syntactic Relationship | Concrete Example | Context Eval | Engine Decision |
|:---:|:---|:---|:---|:---|:---|:---|:---:|:---:|
| **A1** | **Prepositional Purpose Attachment** | `must pay`, `pay` | fee payment | `application processing`, `registration`, `interview` | Immediate PP: `pay [NP] for [recruitment_noun]` | *"Candidates must pay the agency for application processing"* | **ACCEPTED** | **5B / 9B** (`SCORABLE_AMBIGUOUS`, wt=10) |
| **A2** | **Prepositional Purpose Attachment** | `must pay`, `pay` | fee payment | `attending interview` | Infinitive purpose: `pay to [recruitment_verb]` | *"Candidates must pay to attend the interview"* | **ACCEPTED** | **5B / 9B** (`SCORABLE_AMBIGUOUS`, wt=10) |
| **B1** | **Conditional Prerequisite Clause** | `must pay`, `pay` | fee payment | `offer letter`, `hiring stage` | Adverbial clause: `before / prior to [hiring_stage]` | *"Before receiving the offer letter, candidates must pay the agency"* | **ACCEPTED** | **5B / 9B** (`SCORABLE_AMBIGUOUS`, wt=10) |
| **B2** | **Conditional Prerequisite Clause** | `must pay`, `pay` | fee payment | `placement`, `employment` | Conditional: `as a condition of [employment_noun]` | *"Candidates must pay the agency as a condition of placement"* | **ACCEPTED** | **5B / 9B** (`SCORABLE_AMBIGUOUS`, wt=10) |
| **C1** | **Attributive Nominal Modification** | `must pay`, `pay` | fee payment (attributively modified) | `onboarding`, `training`, `recruitment` | Direct nominal compound: `pay [recruitment_compound_noun]` | *"Candidates must pay the agency an onboarding fee"* | **ACCEPTED** | **5B / 9B** (`SCORABLE_AMBIGUOUS`, wt=10) |
| **C2** | **Agency Designated as Employer Intermediary** | `must pay`, `pay` | fee payment | employer-designated agency | Explicit intermediary designation: `agency designated by [employer]` or `employer's agency` | *"Candidates must pay the employer's designated agency a processing fee"* | **ACCEPTED** | **5B / 9B** (`SCORABLE_AMBIGUOUS`, wt=10) |
| **C3** | **Payment as Prerequisite for Offer Letter** | `must pay`, `pay` | fee payment | offer letter or employment contract | Explicit offer conditionality: `pay [NP] to receive [offer/contract]` | *"Candidates must pay to receive their offer letter"* | **ACCEPTED** | **5B / 9B** (`SCORABLE_AMBIGUOUS`, wt=10) |
| **D1** | **Independent Sentence Conjunction** | `must pay`, `pay` | fee payment | generic hiring claim | Parallel clause coordination via `and` with no syntactic dependency | *"Candidates must pay the agency, and the company is hiring engineers"* | **REJECTED** | **5A / 9A** (`REJECTED`, wt=0) |
| **E1** | **Cross-Paragraph Proximity** | `must pay`, `pay` | fee payment | recruitment keywords elsewhere in document | Payment clause is structurally unlinked from recruitment clause; proximity only | Header: *"Hiring Analyst"*; Body: *"Candidates must pay the agency"* | **REJECTED** | **5A / 9A** (`REJECTED`, wt=0) |
| **F1** | **Unrelated Commercial Service** | `must pay`, `pay` | fee payment | non-recruitment commercial or educational service | PP attachment to commercial service noun | *"Candidates must pay the agency for resume coaching"* | **REJECTED** | **5A / 9A** (`REJECTED`, wt=0) |
| **G1** | **Ambiguous Anaphora — Sentence-Spanning** | `must pay`, `pay` | fee payment | ambiguous antecedent across sentence boundary | Pronoun antecedent spans two sentences; unresolvable within single clause | *"The agency provides tests. Candidates must pay for this."* | **AMBIGUOUS → FAIL-CLOSED** | **5A / 9A** (`REJECTED`, wt=0) |
| **G2** | **Ambiguous Anaphora — Same-Sentence** | `must pay`, `pay` | fee payment | ambiguous pronoun within single sentence | Pronoun present but antecedent cannot be deterministically resolved | *"They told candidates to pay for it"* (unclear antecedents) | **AMBIGUOUS → FAIL-CLOSED** | **5A / 9A** (`REJECTED`, wt=0) |

> [!IMPORTANT]
> **Architectural Limitation — Fail-Closed Mandate:**
> The system MUST fail closed if the recruitment context gate cannot be deterministically established. "Cannot be deterministically established" means: (1) the antecedent of an anaphor spans a sentence boundary, (2) the governing NP resolves to `ActorRole.UNKNOWN`, (3) the syntactic attachment is structurally ambiguous between two or more gate categories, or (4) the clause is adversative and inheritance is blocked. In all such cases, `evaluate_recruitment_context_gating()` returns `False`, and the finding is treated as Case 5A / 9A (`REJECTED`, wt=0). **Semantic plausibility alone — including document-level co-occurrence of recruitment keywords — MUST NOT override fail-closed behavior.**

---

## 9. Reconciliation Behavior Matrix (Mandatory 10 Combinations)

The reconciler handles all 10 required combinations using the **Max-Effective-Weight Primary Selection Policy**:

| # | Regex Finding | Semantic Finding | Occurrence Overlap & Predicate | Reconciler Primary Selection | Secondary Item Treatment | Total Score Contribution | Audit Record Created |
|:---:|:---|:---|:---:|:---|:---|:---:|:---|
| **1** | Active (65) | Active (65) | Same occurrence | Regex is Primary (`SCORABLE_ACTIVE`, 65) | Emitted as `NON_SCORABLE_INFORMATIONAL` (wt=0) | **65** (Scored once) | `EngineCorroborationRecord` |
| **2** | Active (65) | Ambiguous (10) | Same occurrence | Regex is Primary (`SCORABLE_ACTIVE`, 65) | Emitted as `NON_SCORABLE_INFORMATIONAL` (wt=0) | **65** (Scored once) | `EngineCorroborationRecord` |
| **3** | Ambiguous (10) | Active (65) | Same occurrence | **Semantic is Primary (`SCORABLE_ACTIVE`, 65)** | Regex emitted as `NON_SCORABLE_INFORMATIONAL` (wt=0) | **65** (Stronger qualification preserved) | `EngineCorroborationRecord` (`primary_engine="SEMANTIC"`) |
| **4** | Active (65) | Informational Warning (0) | Same occurrence | Conflict: Preserve Regex as `SCORABLE_ACTIVE` (65) | Semantic emitted as `NON_SCORABLE_INFORMATIONAL` (0) | **65** (Regex scored; handed to Stage 5) | `EngineConflictRecord` (`ACTIVE_VS_WARNING`) |
| **5** | Active (65) | Rejected (0) | Same occurrence | Regex is Retained (`SCORABLE_ACTIVE`, 65) | Semantic rejected candidate preserved in audit log | **65** (No silent suppression) | Logged diagnostic record |
| **6** | Active (65) | Active (25) | Different predicate (e.g. Doc vs Fee) | Both findings retained independently | Both retain original scorable eligibility | **Scored independently** (compounded) | None (Independent findings) |
| **7** | Active (65) | Active (45) | Different category | Both findings retained independently | Both retain original scorable eligibility | **Scored independently** (compounded) | None (Independent findings) |
| **8** | Active (65) | Active (65) | No span overlap ($\text{Intersection} = 0$) | Both findings retained independently | Both retain original scorable eligibility | **Scored independently** (compounded) | None (Independent findings) |
| **9** | None | Semantic Only (Active/Ambiguous) | Semantic finding only | Semantic finding retained with original eligibility | N/A | **Full semantic weight** | None |
| **10** | Regex Only (Active) | None | Regex finding only | Regex finding retained with original eligibility | N/A | **Full regex weight** | None |

> [!IMPORTANT]
> **Resolution of Asymmetric Stance (Row 3):**
> Designating regex as primary blindly would downgrade a verified active semantic finding (65 pts) to an ambiguous regex match (10 pts). The implementation uses the **Max-Effective-Weight Rule**: the candidate with the highest effective weight is designated as primary scorable, while the other is emitted with `NON_SCORABLE_INFORMATIONAL` (wt=0). This preserves the stronger qualification without score inflation.

---

## 10. Test Strategy and Acceptance Criteria

### 10.1 Test Layer Separation
1. **Existing Baseline Regressions (ReadOnly):** `test_phase1_reliability.py` (8), `test_phase2_fix1_regression.py` (33), `test_backend.py` (202). Must pass 100% on every commit.
2. **Phase 3 Unit Tests (`test_phase3_semantic.py`):**
   - Retain existing 21 prototype tests.
   - Add 20 tests for the Adversarial Acceptance Matrix (Cases 1–12.2).
   - Add 12 tests for the Recruitment Context-Gating Decision Table (Gates A1–G2, including coordinated-predicate inheritance — see Step 3.3 and Section 8).
   - Add 6 tests for `SemanticEvidenceAdapter` schema conformance.
3. **Multi-Engine Reconciliation Tests (`test_phase3_reconciliation.py`):**
   - 10 tests for the Reconciliation Behavior Matrix (Combinations 1–10).
   - 7 tests for the Reconciliation Provenance Acceptance Criteria (Section 10.5 of spec).
   - 3 tests for Five-Tier contradiction graph interaction (proving zero-weight secondary items do not trigger false disclaimer links).
   - 3 tests for `RejectedCandidateRecord` durable provenance (F-04): rejected semantic candidate does not suppress valid regex finding; `rejected_candidates` list is non-empty; provenance is recoverable without log access.
4. **End-to-End Pipeline Tests (`test_phase3_pipeline.py`):**
   - End-to-end execution of `analyze_job_posting()`.
   - Fail-closed fallback test: simulate semantic engine exception and verify clean regex-only completion.
   - See failure boundary tests listed in Step 3.7, item 8 above.
5. **Performance & ReDoS Benchmark Tests (F-07):**
   - Execute the reproducible benchmark protocol specified in Section 11 against all four standard payload sizes.
   - **Performance targets are design goals, not verified guarantees.** Results must be recorded and reported to the project owner for empirical validation.

---

## 11. Performance and Security Strategy

1. **ReDoS Defense:**
   - All extended regexes in `MASTER_TOKEN_RE` must use non-nested, bounded token patterns with possessive or atomic groups where available and strict word boundaries (`\b`).
   - Zero catastrophic backtracking patterns (`(a+)+`) permitted.
2. **Memory Bounds & Candidate Caps:**
   - Enforce hard ceiling: max 200 tokens per sub-clause, max 200 total candidates per scan, max 50 candidates per pattern ID.
   - Discard excess candidate tokens fail-closed with warning log.
3. **Execution Latency Budget — Reproducible Benchmark Protocol (F-07):**

   > [!NOTE]
   > **All performance targets below are DESIGN TARGETS, not verified guarantees.** They are based on typical CPython 3.12 performance on modern hardware. Actual results depend on hardware, OS scheduling, and Python runtime state. The implementing engineer MUST run this protocol and report empirical results to the project owner before sign-off.

   **Environment:**
   - Runtime: CPython 3.12+ (must NOT use PyPy or native-compiled paths for this benchmark).
   - Platform: Windows (matching the project's development environment).
   - Execution model: single-threaded; no concurrent requests during measurement.
   - Timing mechanism: `timeit.perf_counter()` or `timeit.timeit()` with explicit iteration count.

   **Payload Sizes:**
   | Label | Character Count | Representative Content |
   |:---|:---:|:---|
   | Small | 2,000 chars | Short job posting (title, 3 bullet sections) |
   | Standard | 5,000 chars | Typical job posting (full description) |
   | Large | 15,000 chars | Detailed posting with extensive requirements |
   | Stress | 50,000 chars | Synthetic stress payload (longest realistic input) |

   **Measurement Protocol:**
   1. Run 3 warm-up iterations (results discarded) to stabilize JIT caches and import state.
   2. Run 50 measured iterations per payload size per component under test.
   3. Record all 50 raw measurements (do NOT average only — report P50 and P95).
   4. Measure the following two components separately:
      - **Semantic engine alone** (`semantic.py` stages 1–5, from raw text to `list[EvidenceItem]`).
      - **Full 6-stage pipeline** (`analyze_job_posting()`, from raw text to `DetectionResult`).

   **Performance Targets (Design Goals Only):**
   | Component | Payload | P50 Target | P95 Target |
   |:---|:---:|:---:|:---:|
   | Semantic engine | 5,000 chars (Standard) | < 10 ms | < 20 ms |
   | Full 6-stage pipeline | 5,000 chars (Standard) | < 20 ms | < 40 ms |
   | Full 6-stage pipeline | 50,000 chars (Stress) | < 100 ms | (not specified) |

   **Required Output:** The benchmark test must write a machine-readable results table (JSON or Markdown) to the scratch directory. This report must include: Python version, platform, payload sizes, raw P50/P95 per component, and pass/fail against targets.

4. **Input Sanitization & Offset Protection:**
   - Raw character slicing exclusively using integer coordinate offsets.
   - Bounds validation: `0 <= raw_start < raw_end <= len(raw_content)`.
   - Any out-of-range offset triggers `RejectionReason.BOUNDS_OUT_OF_RANGE`.

---

## 12. Risks, Trade-offs, and Unresolved Decisions

| Risk / Decision Item | Severity | Technical Trade-off | Mitigation in Plan | Status |
|:---|:---:|:---|:---|:---:|
| **Asymmetric Stance Primary Selection (Reconciliation Row 3)** | MEDIUM | The specification (Section 10.2) designates regex as primary. For the asymmetric case — regex AMBIGUOUS (10 pts), semantic ACTIVE (65 pts) — strict regex-primary policy would score only 10 pts, under-scoring a verified active claim. The plan adopts the Max-Effective-Weight rule (semantic becomes primary at 65 pts). These two policies conflict for this case. | **⚠️ OPEN — OWNER DECISION REQUIRED.** Two options: (A) **Regex-Primary Policy:** Always designate regex as primary. Semantic ACTIVE (65) becomes secondary at wt=0. Conservative; may under-score. (B) **Max-Weight Policy (current plan):** Stronger qualification becomes primary. Semantic ACTIVE (65) is primary. Better reflects evidence; deviates from spec design. **Do NOT begin implementation of Row 3 behavior without an explicit owner decision.** | **OPEN** |
| **Context-Gating Boundary Heuristics** | MEDIUM | Natural language has edge cases where anaphoric pronouns span multiple sentences. | Fail closed: anaphora across sentence boundaries evaluates to `REJECTED` (wt=0). | **Resolved in Plan** (Needs PO Sign-off) |
| **Current Schema Foreign Key Absence** | LOW | `EvidenceItem` lacks `corroborating_finding_ids`. Relies on `ReconciliationResult.corroborations`. | Audit trail preserved in structured result and `context_required` string metadata. | **Resolved in Plan** |
| **Downstream Contradiction Bypass** | LOW | Secondary items emitted as `NON_SCORABLE_INFORMATIONAL` might theoretically interact with Stage 5. | Verified: `quotation.py:537` explicitly skips non-scorable items during demand checks. | **Verified by Inspection** |

---

## 13. Dependency Graph

```mermaid
flowchart TD
    Step31["Step 3.1: Lexer Extension & Token Models"] --> Step32["Step 3.2: Sub-Clause Partitioning"]
    Step32 --> Step33["Step 3.3: Epistemic Framing & Role Binding (Context Gating)"]
    Step33 --> Step34["Step 3.4: Pure Semantic Qualification"]
    Step34 --> Step35["Step 3.5: Hardened SemanticEvidenceAdapter"]
    Step35 --> Step36["Step 3.6: Multi-Engine Reconciliation Engine"]
    ExistingStage3["Quotation Validation (quotation.py)"] --> Step36
    Step36 --> Step37["Step 3.7: Canonical Subsystem Orchestrator (service.py)"]
    ExistingStage5["Five-Tier Contradictions (quotation.py)"] --> Step37
    ExistingStage6["Scoring Formula (scoring.py)"] --> Step37
```

---

## 14. Implementation Sequencing and Stop Conditions

The implementation must be executed across seven strictly sequential checkpoints. **Work on a step must NOT begin until the previous step passes 100% of its acceptance criteria and full regression suite.**

```
Checkpoint 1: Step 3.1 Completed -> Lexer & Token tests pass -> Regressions pass
Checkpoint 2: Step 3.2 Completed -> Sub-clause tests pass -> Regressions pass
Checkpoint 3: Step 3.3 Completed -> Role binding & Context gating tests pass -> Regressions pass
Checkpoint 4: Step 3.4 Completed -> 20 Acceptance Matrix tests pass -> Regressions pass
Checkpoint 5: Step 3.5 Completed -> Adapter tests pass -> Regressions pass
Checkpoint 6: Step 3.6 Completed -> 10 Reconciliation Matrix tests pass -> Regressions pass
Checkpoint 7: Step 3.7 Completed -> Pipeline integration & Benchmark pass -> Full Sign-off
```

**MANDATORY CHECKPOINT RULE:** If any regression occurs in `tests/test_phase1_reliability.py`, `tests/test_phase2_fix1_regression.py`, or `tests/test_backend.py` at any checkpoint, code execution must halt immediately.

---

## 15. Explicit Implementation Authorization Boundary

> [!CAUTION]
> ### STRICT GOVERNANCE AND AUTHORIZATION BOUNDARY
> 
> 1. **This Document Is a Plan, Not Implementation Authorization:**
>    Authoring this implementation plan does **NOT** authorize the creation of implementation files (`reconciliation.py`, `service.py`), modifications to existing source files (`semantic.py`), or the running of automated code generators.
> 2. **Project-Owner Approval Required:**
>    Beginning Step 3.1 implementation requires an explicit, separate directive from the project owner approving this implementation plan and granting permission to begin code execution.
> 3. **Non-Implementation Guarantee:**
>    During the preparation of this plan, zero application source files in `app/`, zero tests in `tests/`, zero database models, and zero configuration files were created or modified. All existing working-tree files remain unaltered.
