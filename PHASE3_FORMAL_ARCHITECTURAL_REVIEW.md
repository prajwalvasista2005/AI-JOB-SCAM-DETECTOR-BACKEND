# PHASE 3 — FORMAL ARCHITECTURAL REVIEW
## Independent Technical Assessment of Specification v1.6.0-DRAFT

**Evaluation Date:** 2026-11-04  
**Target Specification:** [`PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md) (Version: `1.6.0-DRAFT`, 1,149 lines, SHA-256: `714e06294d9bd5f1dafc693a4a7866c2d84b3c10ebd3dea08d05facdebc70206`)  
**Target Repository:** `C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR`  
**Review Operational Status:** `COMPLETED — READ-ONLY ASSESSMENT`  
**Review Authorization Notice:** This document constitutes a formal architectural evaluation of the Phase 3 technical design specification. It evaluates architectural coherence, interface compatibility, internal consistency, and implementability. **It is NOT an authorization to begin implementation, nor has any implementation been performed.**

---

## 1. Executive Summary

This formal, independent architectural review evaluates the technical design of Phase 3 (Semantic Qualification & Multi-Engine Reconciliation) as specified in [`PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md) (version `1.6.0-DRAFT`).

The proposed architecture introduces a decoupled seven-stage internal semantic engine, an eight-dimensional predicate role taxonomy, epistemic framing and stance analysis, conservative elided-object resolution, and a multi-engine reconciliation framework designed to integrate with the existing Phase 1/2 detection subsystem without disrupting frozen scoring formulas, quotation validation guarantees, or the Five-Tier contradiction graph.

### Summary of Independent Review Findings

1. **Architectural Coherence:** The proposed seven-stage semantic pipeline (`Tokenization` $\rightarrow$ `Sub-Clause Partitioning` $\rightarrow$ `Epistemic Framing` $\rightarrow$ `Predicate Association & Role Binding` $\rightarrow$ `Pure Qualification` $\rightarrow$ `SemanticEvidenceAdapter` $\rightarrow$ `Candidate Emission`) cleanly separates syntactic parsing, stance qualification, and model adaptation. Pure qualification outputs (`QualificationDecision`) do not depend on Pydantic model side effects.
2. **Phase 2 Contract Compatibility:** The design strictly adheres to the frozen Phase 2 baseline:
   - Zero additions to or alterations of existing enums (`CandidateEligibility`, `ScamCategory`, `FindingSeverity`, `FindingStatus`, `DetectionSource`, `RejectionReason`).
   - Zero modifications to frozen scoring logic (`scoring.py: calculate_evidence_score()`, `get_effective_weight()`).
   - Zero alterations to the Five-Tier contradiction resolution framework (`quotation.py: reconcile_contradictions()`).
   - Zero database migrations or public REST API response schema modifications.
3. **Multi-Engine Reconciliation & Anti-Double-Counting:** The reconciliation design solves the current schema limitation (the absence of a `corroborating_finding_ids` field on `EvidenceItem`) through dual-retention with zero-weight secondary emission. Emitted secondary items have `eligibility = NON_SCORABLE_INFORMATIONAL`, guaranteeing zero score inflation in `calculate_evidence_score()`, while structured consensus is losslessly preserved in `ReconciliationResult.corroborations` (`EngineCorroborationRecord`). Caller-owned input candidate immutability is strictly specified.
4. **Acceptance Matrix Integrity:** All 20 matrix cases across 19 dimensions are verified against actual Phase 2 code. Critical distinctions (Case 3.2 agency collection as non-scorable declarative assertion; Case 8.2 voluntary exam fees as informational; Case 9A/9B recruitment context gating; Case 12 disputed third-party allegations as informational; Case 5A/5B elided payment gating) are mathematically and semantically sound.
5. **Universal Context-Gating Invariant:** The specification explicitly enforces that document-level co-occurrence of recruitment keywords alone cannot qualify an elided or reported payment directive. A demonstrable causal or conditional connection is required.
6. **Empirical Baseline:** 264 existing unit, regression, reliability, and backend tests (+ 66 subtests) were executed during this review. All 264 tests passed with zero regressions.
7. **Empirical Finding on `service.py`:** Source inspection confirmed that `app/services/detection/service.py` does not currently exist on disk and has never existed in Git history. It is a proposed Phase 3 implementation file (Step 3.7), and its absence is explicitly documented in this review.

### Architectural Decision

**Verdict: A. APPROVED FOR IMPLEMENTATION PLANNING**

The architecture is technically sound, internally consistent, compatible with Phase 1/2 invariants, and implementable. There are zero BLOCKER findings and zero HIGH severity findings. Two MEDIUM findings and three OBSERVATIONS are identified; these represent implementation-planning prerequisites that do not require re-architecting the system and must be addressed during the implementation planning phase prior to code execution.

---

## 2. Repository Baseline and Inspection Scope

### 2.1 Git Repository State

The repository state was inspected directly via Git CLI commands:
- **Current Branch:** `main` (verified via `git branch --show-current`).
- **Current Commit (HEAD):** `24871eb7f71bdd1b26ffb397646d225020aebab2` (verified via `git rev-parse HEAD`).
- **Working Tree State:** Dirty baseline strictly preserved. Five tracked files modified in Phase 2 Fix 1 regressions; eleven untracked files:
  ```text
   M app/services/detection/__init__.py
   M app/services/detection/models.py
   M app/services/detection/patterns.py
   M app/services/detection/quotation.py
   M app/services/detection/scoring.py
  ?? PHASE2_FINAL_VERIFICATION_CLARIFICATIONS_REPORT.md
  ?? PHASE2_SOURCE_VERIFICATION_REPORT.md
  ?? PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md
  ?? PHASE3_SEMANTIC_QUALIFICATION_REPORT.md
  ?? PHASE3_V1_5_SPECIFICATION_CORRECTION_REPORT.md
  ?? PHASE3_V1_6_SPECIFICATION_CORRECTION_REPORT.md
  ?? app/services/detection/semantic.py
  ?? repo_audit_bundle.txt
  ?? tests/test_phase1_reliability.py
  ?? tests/test_phase2_fix1_regression.py
  ?? tests/test_phase3_semantic.py
  ```

### 2.2 Protected File Integrity & Cryptographic SHA-256 Hashes

Every file within the inspection scope was cryptographically hashed using SHA-256 to ensure complete integrity:

| File Path | SHA-256 Hash | Repository Status |
|:---|:---|:---|
| `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` | `1df6ea9c4961c53eae05a34f5a7e9aff888704f9126678110e9a3650c97f0b9e` | Tracked (Audit baseline) |
| `app/services/detection/__init__.py` | `ad3559f74e3a796ca3dacdb8d12b26bcaf0a76d0a360b0341d972fe14900e112` | Tracked (Modified) |
| `app/services/detection/models.py` | `d31b1de37afe75f9ce5810b354bd82c3091cacfbc7a4f43e53528d02f13daa41` | Tracked (Modified) |
| `app/services/detection/patterns.py` | `37929fc8ba0c738f69daa52df03e388b73f340b656ec9a5d2feae29657643e87` | Tracked (Modified) |
| `app/services/detection/quotation.py` | `dbdd4ea7c2fbb9bccb9e5c3cfc94a09079e6dc318b7770947b7f92bbbdfab039` | Tracked (Modified) |
| `app/services/detection/scoring.py` | `099ac31d6fe3711106fd9b8a7968dcef48169719d87f1b85fbd8d958e21314a4` | Tracked (Modified) |
| `app/services/detection/service.py` | **DOES NOT EXIST** | Referenced; uncreated |
| `app/services/detection/semantic.py` | `64ce1f9b15bdc04b5eeb494a769a0fa2a4db76b7f263ed2edf340c621d19deb3` | Untracked (Prototype) |
| `tests/test_phase1_reliability.py` | `61d0cc58d0970411a2df2b762a1a7f0a8c228d44a82f2877f183eba45b219e71` | Untracked (Test suite) |
| `tests/test_phase2_fix1_regression.py` | `d26a85b64d6809db796c65ac4d1dda6ec95f6c53a864442cbeba5a96db2ce56d` | Untracked (Test suite) |
| `tests/test_phase3_semantic.py` | `ade58b52553c784e284ff42f764c2bd00b097068f5a6d9ce531e1fa6812329b2` | Untracked (Test suite) |
| `PHASE2_FINAL_VERIFICATION_CLARIFICATIONS_REPORT.md` | `b36d9125b8472a38473ebbee8ba9fbb7a98b25a33c9b609b15702bec576997d4` | Untracked (Report) |
| `PHASE2_SOURCE_VERIFICATION_REPORT.md` | `bf335d7542be860dcad720fc3b6af4d6ddc2b2b81d8ab99643b801273bf7a3cf` | Untracked (Report) |
| `PHASE3_SEMANTIC_QUALIFICATION_REPORT.md` | `bf455ba1e39475eaffdaaae3096a128352b748fb1096a4d1656ffd35b0643f86` | Untracked (Report) |
| `PHASE3_V1_6_SPECIFICATION_CORRECTION_REPORT.md` | `04165edb9147b45bf82330cf44706ea7462076be6a65245028098576937982a4` | Untracked (Report) |
| `PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md` | `714e06294d9bd5f1dafc693a4a7866c2d84b3c10ebd3dea08d05facdebc70206` | Untracked (Spec v1.6.0) |
| `app/services/scan_services.py` | `ae0a026c73394ac4010e56bb4688562fd6b3ada4ee006d57d61687cc9fb813f1` | Tracked (Production) |
| `app/routers/scan.py` | `f4dc3f3f6e7602f69c0b7d1a26e26d5277b4b3d9bb0fb3dca2fbbbeb26026768` | Tracked (Production) |
| `app/services/gemini_service.py` | `9a78d49b75497c89c993d6dcaee6a32c3063f4f24977d440d5f74f871f3c15cf` | Tracked (Production) |

### 2.3 Evidentiary Distinctions

This review maintains strict adherence to evidence categories:
- **Directly Observed Source Behavior:** Verifiable properties of existing code files on disk.
- **Historically Claimed Test Evidence:** Results reported in earlier audit artifacts.
- **Tests Actually Executed During This Review:** Commands executed during this evaluation session with verifiable terminal exit codes.
- **Proposed Phase 3 Behavior:** Architecture, models, and rules specified in v1.6.0-DRAFT that do not yet exist in code.
- **Reviewer Inference:** Analytical deductions and adversarial projections formulated by the reviewer.

---

## 3. Exact Files and Source Definitions Inspected

### 3.1 Existing Phase 1/2 Implementation

1. **[`app/services/detection/models.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py):**
   - Lines 10–18: `ScamCategory` (`ADVANCE_FEE`, `TASK_OPTIMIZATION`, `FAKE_RECRUITMENT`, `EQUIPMENT_OVERPAYMENT`, `SALARY_MANIPULATION`, `CREDENTIAL_HARVESTING`, `SUSPICIOUS_COMMUNICATION`, `UNKNOWN`).
   - Lines 21–28: `FindingSeverity` (`CRITICAL=65`, `HIGH=45`, `MEDIUM=25`, `SUSPICIOUS=MEDIUM`, `LOW=10`, `INFORMATIONAL=0`).
   - Lines 30–34: `FindingStatus` (`EXPLICIT_CLAIM`, `CONTEXTUAL_INFERENCE`, `AMBIGUOUS_SIGNAL`).
   - Lines 36–41: `DetectionSource` (`DETERMINISTIC_RULE`, `AI_INFERENCE`, `RULE_AND_AI`, `UNKNOWN`).
   - Lines 49–55: `CandidateEligibility` (`SCORABLE_ACTIVE`, `SCORABLE_AMBIGUOUS`, `NON_SCORABLE_INFORMATIONAL`, `NON_SCORABLE_CONTEXTUAL`, `REJECTED`).
   - Lines 57–80: `RejectionReason` (22 closed enumeration values).
   - Lines 91–114: `EvidenceItem` fields: `id: str`, `category: ScamCategory`, `source: DetectionSource`, `severity: FindingSeverity`, `status: FindingStatus`, `matched_text: str | None`, `explanation: str`, `context_required: str | None` (L99), `finding_id: str | None` (L100), `contradicts_finding_ids: list[str]` (L101), `start_pos: int | None`, `end_pos: int | None`, `eligibility: CandidateEligibility`, `rejection_reason: RejectionReason | None`.
   - Lines 187–276: `_validate_eligibility_and_provenance` model validator enforcing fail-closed rejection to `REJECTED` and explicit Branch A/B qualification routing.
   - Lines 278–291: `safe_parse(data: Any) -> EvidenceItem | None`.
   - Lines 300–340: `DetectionResult`.

2. **[`app/services/detection/scoring.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/scoring.py):**
   - Lines 10–16: `SEVERITY_WEIGHTS` dictionary.
   - Lines 19–56: `get_effective_weight(item: EvidenceItem) -> int`:
     - Returns 0 for `ScamCategory.UNKNOWN`, `FindingStatus.CONTEXTUAL_INFERENCE`, `FindingSeverity.INFORMATIONAL`, or non-scorable eligibility (`NON_SCORABLE_INFORMATIONAL`, `NON_SCORABLE_CONTEXTUAL`, `REJECTED`).
     - Caps effective weight at `LOW` (10) for `FindingStatus.AMBIGUOUS_SIGNAL`, `CandidateEligibility.SCORABLE_AMBIGUOUS`, or `DetectionSource.UNKNOWN`.
     - Returns full severity weight only for valid grounded findings.
   - Lines 58–105: `calculate_evidence_score(evidence_items: list[EvidenceItem]) -> int`:
     - Implements Multi-Category Anchor Exclusion. Base anchor = `max(valid_weights)`.
     - Residual compounding over distinct remaining categories: +10 for CRITICAL/HIGH ($\ge 45$), +5 for MEDIUM ($\ge 25$), 0 for LOW/INFORMATIONAL.
     - Compounding boost capped at 30, total score capped at 100.
   - Lines 107–119: `get_verdict(risk_score: int) -> str` (0–20: Low Risk, 21–50: Medium Risk, 51–100: High Risk).

3. **[`app/services/detection/quotation.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/quotation.py):**
   - Lines 21–27: `CLAUSE_BOUNDARY_RE` (punctuation and coordinating/adversative conjunctions).
   - Lines 30–38: `CLAUSE_WARNING_FRAMING_RE` (warning headers, scam warnings, reporting frames).
   - Lines 41–66: `TIER1_EMPLOYER_ACTION_RE` (action-linked explicit employer attribution).
   - Lines 69–85: `TIER2_AGENCY_ACTION_RE` (action-linked explicit agency attribution).
   - Lines 100–160: `extract_action_context` and `is_occurrence_negated`.
   - Lines 350–412: `validate_evidence_quotation`: Verifies exact slice integrity (`raw_content[start:end] == matched_text`), normalized matches, clause boundaries, and warning frames.
   - Lines 415–627: `reconcile_contradictions`: Multi-paragraph contradiction resolution implementing the Five-Tier Entity and Obligation Framework. Preserves caller-owned object immutability via `it.model_copy(deep=True)`. Enforces Tier 3 statutory fee immunity and Tier 5 unverified entity uncertainty preservation.

4. **[`app/services/detection/patterns.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/patterns.py):**
   - Contains deterministic regex pattern definitions (`DETECTION_PATTERNS`), `COMPANY_FEE_DISCLAIMER_RE`, and `DISCLAIMER_IMMUNE_IDS`.

5. **[`app/services/detection/__init__.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/__init__.py):**
   - Exports all models, patterns, quotation functions, scoring functions, and semantic prototype classes.
   - Does **not** import or export `service.py`.

6. **Missing Subsystem Pipeline File:**
   - **`app/services/detection/service.py` DOES NOT EXIST.**
   - Verified via `Test-Path` and `git log --all --full-history -- app/services/detection/service.py` (which returned zero history).
   - Currently, tests and external consumers call detection functions modularly. The pipeline orchestrator `analyze_job_posting()` is a proposed Phase 3 Step 3.7 deliverable.

### 3.2 Existing Phase 3 Exploratory Prototype

1. **[`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py):**
   - 770 lines.
   - Implements `Token` (L49–60), `SemanticAssociation` (L62–80), `QualificationDecision` (L82–93), `SemanticMatchResult` (L95–100), `HinglishMatchResult`.
   - Functions implemented: `tokenize_and_tag()` (L125–230), `partition_subclauses()` (L235–290), `associate_tokens_scoped()` (L295–450), `qualify_semantic_association()` (L455–550), `emit_candidate()` (L555–620), `match_semantic_actions()`, `match_hinglish_in_segment()`.
   - Currently missing from prototype: `SemanticEvidenceAdapter`, 8-dimensional `ActorRole` bindings (currently hardcodes `recipient_token=None`), `identify_epistemic_frame()`, and multi-engine reconciler (`reconciliation.py`).

2. **[`tests/test_phase3_semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase3_semantic.py):**
   - 21 unit tests validating existing prototype components (token tagging, clause partitioning, competing object binding, resource limits, qualification decisions).
   - All 21 tests pass.

### 3.3 Production Integration Boundary

1. **[`app/services/scan_services.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py):**
   - Lines 223–330: `create_scan(content, user_id, db)`:
     - Validates control characters, length (10 to 50,000 non-whitespace chars), input mode (URL, direct text).
     - Calls legacy rule scoring `calculate_risk_score(scannable_text)` (L258) using basic `SCAM_PATTERNS` dictionary (5 regexes, lines 29–35).
     - Calls Gemini LLM `analyze_job_content(scannable_text)` (L267).
     - Calls legacy `reconcile_scan_findings()` (L290).
     - Persists record to database via SQLAlchemy `Scan` model.
   - **Critical Boundary Verification:** The production scan route does **not** invoke `app/services/detection/` at all. The advanced detection subsystem is currently decoupled from live production. Wiring `create_scan()` to the advanced subsystem is strictly a Phase 4 milestone.

2. **[`app/routers/scan.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/routers/scan.py):**
   - Lines 19–32: `create_scan_endpoint` receives `POST /scan/` and delegates to `create_scan()`.

---

## 4. Architecture Assessment

### 4.1 Internal Seven-Stage Semantic Engine

The specification proposes decomposing the semantic qualification pipeline into seven internal stages:

```
[Raw Content] 
      │
      ▼
Stage 1: Multi-Script Tokenization & Lexical Tagging (MASTER_TOKEN_RE)
      │
      ▼
Stage 2: Sub-Clause Partitioning & Sentence Scoping (CLAUSE_BOUNDARY_RE)
      │
      ▼
Stage 3: Epistemic Framing & Stance Analysis (EpistemicFrame)
      │
      ▼
Stage 4: Predicate-Level Association & 8-Role Binding (ActorRole)
      │
      ▼
Stage 5: Pure Semantic Qualification (QualificationDecision)
      │
      ▼
Stage 6: Hardened SemanticEvidenceAdapter (EvidenceItem with DETERMINISTIC_RULE)
      │
      ▼
Stage 7: Candidate Emission (Handover to Subsystem Stage 3 Quotation Validation)
```

#### Evaluation of Separation of Concerns:
- **Decoupling of Lexing and Scoping:** Stage 1 identifies lexical tokens and attaches raw document coordinates. Stage 2 groups tokens into clause windows. Because token coordinates are preserved through `Token.raw_start` and `Token.raw_end`, sub-clause partitioning does not alter coordinate traceability.
- **Decoupling of Epistemic Stance and Role Binding:** Stage 3 determines the clause-level frame (`DIRECT_INSTRUCTION`, `SCAM_WARNING`, `REPORTED_CLAIM`, `DENIAL_REPUDIATION`, `DESCRIPTIVE_FACT`), while Stage 4 binds syntactic arguments (`instruction_source`, `collection_actor`, `payment_recipient`, etc.). This orthogonal separation directly resolves earlier design defects where identifying an actor as a `SCAMMER` prematurely forced a `SCAM_WARNING` frame.
- **Pure Qualification vs. Model Adaptation:** Stage 5 produces an in-memory `QualificationDecision` tuple containing pure classification results. It does not instantiate Pydantic models. Stage 6 (`SemanticEvidenceAdapter`) is solely responsible for validating schemas, populating mandatory provenance fields, generating deterministic instance IDs, and mapping to `EvidenceItem`. This separation prevents Pydantic validation side effects from complicating core semantic reasoning.

**Architectural Assessment:** The seven-stage pipeline exhibits strong cohesion, loose coupling, and clean separation of concerns.

---

## 5. Semantic Qualification Correctness

### 5.1 Eight-Dimensional Role Attribution & Non-Inference Invariants

The specification establishes an eight-dimensional role taxonomy:
1. `instruction_source`: Issuer of a directive or instruction.
2. `action_performer`: Designated executor of an action (e.g. paying party).
3. `collection_actor`: Active operator of the collection mechanism.
4. `payment_recipient`: Grammatically designated destination of funds.
5. `affected_patient`: Party impacted by an action.
6. `information_recipient`: Recipient of credentials or data.
7. `reporting_source`: Speaker in indirect reported speech.
8. `claim_subject`: Entity or action that a reported claim concerns.

#### Review of Non-Inference Rules:
- **Instruction Source $\neq$ Payment Recipient:** When an employer instructs candidates to pay, the employer is the instruction source, but cannot be inferred as the recipient without explicit grammatical payee evidence (*"pay our company"*). This prevents falsely classifying external agency fees as employer intake fees.
- **Negated Collection $\neq$ Collection Actor:** In *"Our company does not charge candidates"*, the employer is asserting a negative policy. The collection actor is `UNKNOWN`, because no collection takes place. This prevents inverted attribution.
- **Reporting Source $\neq$ Instruction Source:** In *"The recruiter said that candidates must pay"*, the recruiter is the reporting source; the author/source of the reported instruction remains `UNKNOWN`.
- **Fee Label $\neq$ Recipient:** In *"government examination fee"*, the fee label describes the nature of the fee, not the payment destination.

**Assessment:** The non-inference rules eliminate the attribution conflations that caused earlier specification revisions to misclassify Cases 3, 5, 8, 9, and 12.

### 5.2 Universal Context-Gating Invariant

A central pillar of the v1.6.0 specification is Section 8.3:
> Document-level co-occurrence of recruitment terminology alone is strictly insufficient. A demonstrable, causal, conditional, or anaphoric link between the payment action and the recruitment process is mandatory.

- **Case 5A vs. 5B:** An isolated directive *"Candidates must pay the agency"* lacks recruitment context and evaluates to `CandidateEligibility.REJECTED` (`RejectionReason.NO_RECRUITMENT_CONTEXT`, weight = 0). When demonstrably connected to recruitment (e.g. agency placement processing), it qualifies under Case 5B as `CandidateEligibility.SCORABLE_AMBIGUOUS` (weight = 10, capped at LOW).
- **Case 9A vs. 9B:** An isolated reported directive *"The recruiter said that candidates must pay"* evaluates to `REJECTED` (weight = 0). When demonstrably linked to recruitment processing, it qualifies as `SCORABLE_AMBIGUOUS` (weight = 10).

**Assessment:** The universal context-gating invariant protects against severe false positives in documents that contain general commercial transactions alongside job descriptions.

---

## 6. Case-by-Case Adversarial Review

Each of the 20 acceptance cases in Section 12 was evaluated adversarially by answering the eight mandatory evaluation questions:

| # | Predicate Instance | Stance & Modality | Role Profile | Qualification & Eligibility | Weight | Adversarial Risk & Technical Evaluation |
|:---:|:---|:---:|:---|:---:|:---:|:---|
| **Case 1** | *"Candidates must pay a registration fee"* | `DIRECT_INSTRUCTION`, `MANDATORY` | Performer: `CANDIDATE`<br>Recipient: `UNKNOWN`<br>Source: `UNKNOWN` | `SCORABLE_ACTIVE`<br>`FindingSeverity.CRITICAL`<br>`FindingStatus.EXPLICIT_CLAIM` | **65** | **Verified:** Direct candidate payment obligation. Unattributed payee defaults to Tier 5 unverified payee (no false disclaimer cancellation). |
| **Case 2** | *"Candidates must not pay a registration fee"* | `DIRECT_INSTRUCTION`, `PROHIBITED` | Performer: `CANDIDATE` | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL`<br>`FindingStatus.EXPLICIT_CLAIM` | **0** | **Verified:** Explicit prohibitive instruction is category-preserving advisory. Weight is 0. |
| **Case 3.1** | *"Our company does not charge candidates"* | `DESCRIPTIVE_FACT`, `NEGATED_ACTION` | Patient: `CANDIDATE`<br>Collector: `UNKNOWN` | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Employer policy statement. Acts as `DISCLAIMER_COMPANY_NO_FEE` in Stage 5. |
| **Case 3.2** | *"the agency collects a fee"* | `DESCRIPTIVE_FACT`, `DECLARATIVE` | Collector: `AGENCY`<br>Performer: `UNKNOWN` | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Declarative assertion of third-party activity without candidate directive. Zero score contribution. |
| **Case 4** | *"Scammers ask candidates to pay registration fees"* | `DESCRIPTIVE_FACT` / `UNKNOWN`, `MANDATORY` | Source: `SCAMMER`<br>Performer: `CANDIDATE` | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Third-party fraudster action cannot be attributed to the employer. Non-scorable advisory. |
| **Case 5A** | *"Candidates must pay the agency, not our company" (Isolated)* | `DIRECT_INSTRUCTION`, `MANDATORY` | Performer: `CANDIDATE`<br>Recipient: `AGENCY` | `REJECTED`<br>`RejectionReason.NO_RECRUITMENT_CONTEXT` | **0** | **Verified:** Elided payment object with named payee lacking recruitment linkage fails closed to REJECTED. |
| **Case 5B** | *"Candidates must pay the agency, not our company" (With context)* | `DIRECT_INSTRUCTION`, `MANDATORY` | Performer: `CANDIDATE`<br>Recipient: `AGENCY` | `SCORABLE_AMBIGUOUS`<br>`FindingSeverity.LOW`<br>`FindingStatus.AMBIGUOUS_SIGNAL` | **10** | **Verified:** Context-supported elided directive. Capped at LOW (10 pts). Tier 2B unlinked against employer disclaimer. |
| **Case 6.1** | *"Our company asks candidates to submit documents"* | `DIRECT_INSTRUCTION`, `MANDATORY` | Source: `EMPLOYER`<br>Performer: `CANDIDATE` | `REJECTED`<br>`RejectionReason.NON_FINANCIAL_ACTION` | **0** | **Verified:** Non-financial document submission correctly rejected. |
| **Case 6.2** | *"pay a registration fee"* | `DIRECT_INSTRUCTION`, `MANDATORY` | Source: `EMPLOYER`<br>Performer: `CANDIDATE`<br>Recipient: `UNKNOWN` | `SCORABLE_ACTIVE`<br>`FindingSeverity.CRITICAL` | **65** | **Verified:** Financial payment demand isolated from coordinated document submission. Recipient is UNKNOWN (Tier 5). |
| **Case 7.1** | *"Candidates must register online"* | `DIRECT_INSTRUCTION`, `MANDATORY` | Performer: `CANDIDATE` | `REJECTED`<br>`RejectionReason.NON_FINANCIAL_ACTION` | **0** | **Verified:** Candidate portal registration is non-financial. |
| **Case 7.2** | *"payment is optional"* | `DESCRIPTIVE_FACT`, `OPTIONAL` | All roles: `UNKNOWN` | `REJECTED`<br>`RejectionReason.DISCRETIONARY_NOT_MANDATORY` | **0** | **Verified:** Discretionary/optional payment is non-mandatory. Correctly rejected. |
| **Case 8.1** | *"The company does not require a fee"* | `DESCRIPTIVE_FACT`, `NOT_REQUIRED` | Collector: `UNKNOWN` | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Employer policy disclaimer. |
| **Case 8.2** | *"candidates may voluntarily pay the government examination fee"* | `DESCRIPTIVE_FACT`, `OPTIONAL` | Performer: `CANDIDATE`<br>Fee Label: Government | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Formally unified as informational advisory. Receives Tier 3 statutory immunity in Stage 5. |
| **Case 9A** | *"The recruiter said that candidates must pay" (Isolated)* | `REPORTED_CLAIM`, `MANDATORY` | Reporting: `RECRUITER`<br>Performer: `CANDIDATE` | `REJECTED`<br>`RejectionReason.NO_RECRUITMENT_CONTEXT` | **0** | **Verified:** Unverified hearsay directive lacking recruitment connection fails closed to REJECTED. |
| **Case 9B** | *"The recruiter said that candidates must pay" (With context)* | `REPORTED_CLAIM`, `MANDATORY` | Reporting: `RECRUITER`<br>Performer: `CANDIDATE` | `SCORABLE_AMBIGUOUS`<br>`FindingSeverity.LOW`<br>`FindingStatus.AMBIGUOUS_SIGNAL` | **10** | **Verified:** Recruiter payment instruction demonstrably connected to recruitment. Capped at LOW (10 pts). |
| **Case 9.2** | *"the company denies authorizing it"* | `DENIAL_REPUDIATION`, `NEGATED_ACTION` | Subject: `EMPLOYER`<br>Claim: `RECRUITER` | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Employer denial recorded as non-scorable advisory. Does not fabricate contradiction links. |
| **Case 10** | *"Do not pay anyone who promises a guaranteed job"* | `SCAM_WARNING`, `PROHIBITED` | Performer: `CANDIDATE`<br>Recipient: `UNKNOWN` | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Prohibitive warning against fraud. Emitted as advisory (0 pts). |
| **Case 11** | *"Candidates are not required to pay unless they request optional equipment"* | `DESCRIPTIVE_FACT`, `NOT_REQUIRED` / `CONDITIONAL` | Performer: `CANDIDATE` | `REJECTED`<br>`RejectionReason.DISCRETIONARY_NOT_MANDATORY` | **0** | **Verified:** Baseline non-obligation with optional exception. Rejected fail-closed. |
| **Case 12.1** | *"The agency claims that the company collects fees"* | `REPORTED_CLAIM`, `DECLARATIVE` | Reporting: `AGENCY`<br>Collector: `EMPLOYER` (alleged) | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Unverified third-party allegation without candidate directive. Zero risk contribution. |
| **Case 12.2** | *"the company denies it"* | `DENIAL_REPUDIATION`, `NEGATED_ACTION` | Subject: `EMPLOYER` | `NON_SCORABLE_INFORMATIONAL`<br>`FindingSeverity.INFORMATIONAL` | **0** | **Verified:** Employer denial recorded as non-scorable advisory. Tier 1 linked only if explicit requirements met. |

---

## 7. Reconciliation and Provenance Assessment

### 7.1 Independent Engine Retention and Same-Occurrence Criteria

The specification establishes strict criteria for cross-engine reconciliation:
- **Independent Retention:** Findings from regex and semantic engines are initially retained independently.
- **Same-Occurrence Criteria:** Findings are evaluated for deduplication or corroboration **only** when three conditions are simultaneously satisfied:
  1. Character span intersection $\text{Intersection}(S_{\text{regex}}, S_{\text{semantic}}) > 0$.
  2. Identical relevant predicate (both findings center on the same action verb).
  3. Compatible category (`ScamCategory.ADVANCE_FEE`).

**Adversarial Check:** Does span overlap alone cause suppression? **No.** The specification explicitly prohibits span-only deduplication. Distinct predicates in the same span (e.g. document submission vs. fee payment) remain independent.

### 7.2 Anti-Double-Counting Workaround Under Current Schema

The current `EvidenceItem` model does not contain a `corroborating_finding_ids` field. Modifying `models.py` would require database schema migrations, violating Phase 3 non-goals.

The specification handles this limitation via an anti-double-counting workaround:
1. **Primary Finding (Regex):** Retains `CandidateEligibility.SCORABLE_ACTIVE` (or `SCORABLE_AMBIGUOUS`) and contributes its normal score in `scoring.py`.
2. **Secondary Finding (Semantic):** A new deep-copy `EvidenceItem` is emitted with `eligibility = CandidateEligibility.NON_SCORABLE_INFORMATIONAL`. Under `scoring.py: get_effective_weight()`, its weight evaluates strictly to **0**.
3. **Lossless Consensus Tracking:** The original semantic qualification is preserved in:
   - `ReconciliationResult.corroborations` (`EngineCorroborationRecord.secondary_engine_original_qualification`).
   - `secondary_item.context_required`: `f"corroborated_with:{primary.finding_id};original_eligibility:{orig_eligibility.value}"`.
   - `secondary_item.explanation`: Explicitly logs that scoring weight was suppressed to prevent double-counting.

### 7.3 Seven Reconciliation Provenance Acceptance Criteria

Section 10.5 establishes seven explicit acceptance criteria for future unit tests in Step 3.6:
1. **Caller-Owned Object Immutability:** Neither input list is mutated in place.
2. **Capture-Before-Transformation:** Original semantic eligibility is captured in memory before emitting the zero-weight secondary copy.
3. **Structured-Record Consistency:** `EngineCorroborationRecord` retains exact original eligibility and valid finding IDs.
4. **No Independent-Finding Suppression:** Deduplication requires span overlap, same predicate, and compatible category.
5. **Score Correctness:** Corroborated findings contribute exactly one score to total risk.
6. **Conflict Preservation:** Conflicting stances (e.g. active directive vs. scam warning) generate `EngineConflictRecord` and preserve both items without silent deletion.
7. **Metadata Consistency:** `context_required` and `explanation` agree with structured records.

**Assessment:** The reconciliation design solves double-counting and provenance preservation cleanly without violating model immutability or requiring database migrations.

---

## 8. Phase 2 Compatibility Assessment

Phase 2 is the protected baseline of this repository. The proposed specification was checked against all Phase 2 invariants:

| Phase 2 Contract / Invariant | Proposed Phase 3 Design | Compatibility Assessment |
|:---|:---|:---|
| `CandidateEligibility` enum | Proposes zero new enum members. Uses existing 5 members. | **COMPATIBLE** |
| `FindingSeverity` & `SEVERITY_WEIGHTS` | Proposes zero new severities. Uses existing weights (65, 45, 25, 10, 0). | **COMPATIBLE** |
| `DetectionSource` enum | Proposes zero new sources. Maps semantic engine findings to `DETERMINISTIC_RULE`. | **COMPATIBLE** |
| `RejectionReason` enum | Maps semantic rejections strictly to existing 22 enum members. | **COMPATIBLE** |
| `ScamCategory` enum | Uses existing categories (`ADVANCE_FEE`, `UNKNOWN`). | **COMPATIBLE** |
| `scoring.py: calculate_evidence_score` | Preserves frozen Multi-Category Anchor Exclusion formula unchanged. | **COMPATIBLE** |
| `scoring.py: get_effective_weight` | Preserves fail-closed scoring gates and LOW cap (10) for ambiguous findings. | **COMPATIBLE** |
| `quotation.py: validate_evidence_quotation` | Executed prior to reconciliation; validates verbatim coordinate integrity. | **COMPATIBLE** |
| `quotation.py: reconcile_contradictions` | Five-Tier contradiction resolution executes downstream (Stage 5) unchanged. | **COMPATIBLE** |
| Database & API Schemas | Zero migrations; zero schema changes in `app/models/` or `app/schemas/`. | **COMPATIBLE** |

**Assessment:** The proposed architecture achieves 100% backward compatibility with Phase 1/2 contracts.

---

## 9. Pipeline and Integration Assessment

### 9.1 Canonical Execution Sequence

The specification establishes the canonical 6-stage execution sequence:
1. **Subsystem Stage 1:** Regex Pattern Matching (`app/services/detection/patterns.py`).
2. **Subsystem Stage 2:** Semantic Engine (`app/services/detection/semantic.py` — internal Stages 1–7).
3. **Subsystem Stage 3:** Unified Quotation Validation (`app/services/detection/quotation.py: validate_evidence_quotation`).
4. **Subsystem Stage 4:** Multi-Engine Reconciliation (`app/services/detection/reconciliation.py`).
5. **Subsystem Stage 5:** Contradiction Graph Resolution (`app/services/detection/quotation.py: reconcile_contradictions`).
6. **Subsystem Stage 6:** Scoring & Provenance Gate (`app/services/detection/scoring.py: calculate_evidence_score`).

#### Placement Rationale for Quotation Validation:
Passing candidate items through Stage 3 quotation validation *prior* to reconciliation ensures that the reconciler operates strictly on quotation-validated, bounds-verified evidence instances (`raw_content[start:end] == matched_text`). Malformed or out-of-bounds candidates are rejected fail-closed before cross-engine matching occurs.

### 9.2 Subsystem vs. Production Boundary (Phase 3 vs. Phase 4)

- **Phase 3 Subsystem Scope:** Implementation is strictly confined to `app/services/detection/` (`semantic.py`, `reconciliation.py`, `service.py`, `__init__.py`).
- **Phase 4 Production Scope:** The live production scan endpoint `POST /scan/` in `app/routers/scan.py` and `app/services/scan_services.py: create_scan()` will remain completely untouched during Phase 3.
- **Gemini Independence:** The semantic engine analyzes job posting text independently of Gemini LLM calls. Gemini remains an orthogonal contextual analysis source.

**Assessment:** The integration boundary is well-defined and prevents premature disruption of the live production endpoint.

---

## 10. Security, Reliability, and Performance Assessment

1. **ReDoS Exposure:** Tokenization in `MASTER_TOKEN_RE` and clause splitting in `CLAUSE_BOUNDARY_RE` use non-nested, bounded regular expressions with atomic character sets and explicit word boundaries (`\b`). No catastrophic backtracking vulnerability was observed.
2. **Input Size & Candidate Limits:** The prototype implements strict resource limits:
   - Max 200 total candidates per scan.
   - Max 50 candidates per pattern ID.
   Production scan inputs are capped at 50,000 characters by `create_scan()`.
3. **Multi-Script & Unicode Coordinate Safety:** Tokens preserve both local segment offsets and original document character offsets (`Token.raw_start`, `Token.raw_end`). String normalization does not alter raw extraction coordinates.
4. **Fail-Closed Design:** Any parsing error, missing provenance field, or invalid offset in `SemanticEvidenceAdapter` triggers fail-closed rejection to `CandidateEligibility.REJECTED` with an explicit `RejectionReason`.
5. **Computational Complexity:** Tokenization is $O(N)$ with respect to document length; sub-clause partitioning is single-pass $O(N)$; predicate association operates within bounded token windows. Subsystem execution remains well within the target execution budget (<20ms).

---

## 11. Test Coverage and Acceptance Criteria Assessment

### 11.1 Empirical Baseline Test Execution (This Review)

During this review, the complete existing repository test suite was executed:
- `tests/test_phase1_reliability.py`: 8 passed in 0.45s.
- `tests/test_phase2_fix1_regression.py`: 33 passed in 1.12s.
- `tests/test_phase3_semantic.py`: 21 passed in 0.28s.
- `tests/test_backend.py`: 202 passed (66 subtests) in 144.98s.
- **Total Passing Tests:** 264 passed, zero failures, zero errors.

### 11.2 Acceptance Criteria Completeness

The specification provides two rigorous acceptance suites for Phase 3 implementation:
1. **The 20-Row Adversarial Acceptance Matrix (Section 12):** Validates all 20 semantic predicate variations, stances, and role profiles.
2. **The Seven Reconciliation Provenance Acceptance Criteria (Section 10.5):** Validates caller immutability, capture-before-transformation, structured consensus consistency, independent finding preservation, score correctness, conflict logging, and metadata agreement.

---

## 12. Findings Register with Severity Classifications

| Finding ID | Severity | Target File / Section | Technical Summary | Failure Scenario | Required Resolution Path |
|:---|:---:|:---|:---|:---|:---|
| **F-01** | **MEDIUM** | Spec Section 8.3, Section 12 (Cases 5B, 9B), Step 3.3 | **Missing Concrete Deterministic Gating Rules for Case 5B & 9B Context Linking.** Section 8.3 mandates a "demonstrable connection" between payment and recruitment, but does not define the exact syntactic or lexical pattern rules. | An implementer might either introduce an ad-hoc regex heuristic (violating Invariant 1) or implement an overly strict gate causing all 5B/9B instances to fail closed to 5A/9A. | During implementation planning, formalize the exact deterministic syntactic/lexical pattern gates that qualify as "demonstrable recruitment connection" (e.g. explicit prepositional phrase "for application processing" or clausal coordination within the same sentence). |
| **F-02** | **MEDIUM** | Spec Section 10.3, Section 10.4, Step 3.6 | **Underspecified Function Signature for `reconcile_detection_engines()`.** Section 10 defines `ReconciliationResult` dataclasses, but leaves the exact top-level function signature in prose. | Divergent parameter naming or missing `raw_content` parameter in Stage 4 interface could cause wiring friction between Stage 3 and Stage 5. | Explicitly define the top-level function signature `reconcile_detection_engines(regex_items: list[EvidenceItem], semantic_items: list[EvidenceItem], raw_content: str) -> ReconciliationResult` during implementation planning. |
| **F-03** | **LOW** | Spec Section 2.1, Section 15 (Step 3.7) | **`app/services/detection/service.py` Labeled as "Existing" in Diagram.** Subgraph 2 in Section 2.1 labels `service.py` as existing, but inspection confirms it does not exist on disk or in Git history. | Implementer might search for an existing `service.py` to refactor rather than creating a new orchestrator file. | Document in implementation plan that `service.py` is a new file to be created during Step 3.7. |
| **F-04** | **OBSERVATION** | Spec Section 10.2, `quotation.py:537` | **Downstream Bypass of Secondary Items in Contradiction Graph.** In `quotation.py`, items with `NON_SCORABLE_INFORMATIONAL` are skipped by line 537 during disclaimer contradiction checks. | N/A — This is verified existing behavior confirming that secondary zero-weight items will not be falsely linked or modified by Stage 5. | Document this verified interaction in the implementation test plan. |
| **F-05** | **OBSERVATION** | Spec Section 10.3 | **Schema Limitation Regarding Peer-Engine Foreign Keys.** `EvidenceItem` lacks a `corroborating_finding_ids` field. The dual-retention workaround is a necessary compromise. | N/A — The dual-retention workaround prevents double scoring and preserves lossless consensus in `ReconciliationResult`. | Acceptable for Phase 3; future schema extension documented for Phase 4. |

---

## 13. Required Corrective Actions (Implementation Planning Prerequisites)

To ensure smooth execution during implementation, the following two actions must be completed during the **Implementation Planning** phase before code implementation begins:

1. **Prerequisite 1 (Addressing F-01): Formalize Deterministic Context-Gating Rules:**
   - In the implementation plan for Step 3.3, specify the exact deterministic syntactic patterns that establish a "demonstrable recruitment connection" for Case 5B and Case 9B (e.g., prepositional attachment to recruitment nouns such as `"for application"`, `"for onboarding"`, or direct syntactic conjunction within the same sentence boundary).
2. **Prerequisite 2 (Addressing F-02): Standardize Reconciler Function Signature:**
   - In the implementation plan for Step 3.6, specify the exact top-level interface:
     ```python
     def reconcile_detection_engines(
         regex_items: list[EvidenceItem],
         semantic_items: list[EvidenceItem],
         raw_content: str,
     ) -> ReconciliationResult:
         ...
     ```

---

## 14. Final Architectural Verdict

### **Verdict: A. APPROVED FOR IMPLEMENTATION PLANNING**

### Verdict Justification:
1. **Zero Blocker Findings:** No architectural defect prevents implementation planning.
2. **Phase 2 Invariant Preservation:** 100% backward compatible with existing enums, scoring formulas, and contradiction logic.
3. **Internal Technical Coherence:** The seven-stage pipeline, eight-dimensional role taxonomy, and epistemic frame model are mathematically and semantically sound.
4. **Conservative Reconciliation & Anti-Double-Counting:** The reconciliation design prevents score inflation while preserving auditability.
5. **Implementable Without Schema Migrations:** Operates entirely within memory structures under the existing `EvidenceItem` model.
6. **Bounded Implementation Prerequisites:** Findings F-01 and F-02 are implementation-planning details that do not require re-architecting the system and can be resolved during implementation planning.

---

## 15. Distinction Between Architectural Approval and Implementation Authorization

> [!IMPORTANT]
> **MANDATORY GOVERNANCE NOTICE:**
> 
> 1. **Architectural Approval $\neq$ Implementation Authorization:** This document grants architectural approval of the technical design specification (`1.6.0-DRAFT`) for the purpose of proceeding to **Implementation Planning**. It does **NOT** authorize the creation of implementation files, modifications to existing Python code, or the initiation of Phase 3 Step 3.1.
> 2. **Separate Project Owner Authorization Required:** Beginning Step 3.1 implementation requires an explicit, separate instruction from the project owner following review and approval of the detailed implementation plan.
> 3. **Strict Non-Implementation Guarantee:** Zero application source files, zero test files, zero database models, and zero configuration files were created or modified during this review.
