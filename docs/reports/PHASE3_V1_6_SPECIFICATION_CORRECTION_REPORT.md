# PHASE 3 — DESIGN SPECIFICATION COMPLIANCE CORRECTION REPORT (v1.6)

**Document Reviewed:** [`PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md)  
**Specification Version Target:** `1.6.0-DRAFT`  
**Report Version:** `1.6.0`  
**Author:** Antigravity (Google DeepMind Pair Programming Assistant)  
**Date:** 2026-11-04  
**Status:** DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)  
**Target Subsystem:** `app.services.detection` (Semantic Qualification & Multi-Engine Reconciliation)  
**Baseline Git Identifiers:** Commit `24871eb7f71bdd1b26ffb397646d225020aebab2` on branch `main` (separately established via `git rev-parse HEAD` and `git branch --show-current`)  

---

## Document Revision History

| Version | Date | Author | Summary of Changes |
|:---:|:---:|:---:|:---|
| `1.0.0` | 2026-11-03 | Antigravity | Initial Phase 3 v1.6 compliance audit and verification report. |
| `1.1.0` | 2026-11-03 | Antigravity | Synchronized Case 9A/9B matrix split and numerical weights (10 pts capped at LOW). |
| `1.2.0` | 2026-11-03 | Antigravity | Clarified Case 3/8/12 zero scoring, separated Case 5A/5B, added initial SHA-256 table. |
| `1.3.0` | 2026-11-04 | Antigravity | Harmonized pipeline execution order (Stage 3 prior to Stage 4), unified context-gating invariant. |
| `1.4.0` | 2026-11-04 | Antigravity | Decoupled original engine qualification from scoring treatment; paired before-and-after SHA-256 table; corrected quotation validation terminology. |
| `1.5.0` | 2026-11-04 | Antigravity | Source-verified `context_required` as declared Pydantic field in `models.py:99`; introduced initial 4-category Git verification framework. |
| `1.6.0` | 2026-11-04 | Antigravity | **Final Evidentiary Precision & Architectural Specification Alignment:**<br>1. *Git Status & Evidentiary Scoping (Section 6):* Delineated what `git status --short` directly shows (5 modified tracked files in `app/services/detection/` with no staged changes, plus 11 untracked paths) vs. facts established by separate commands (branch `main`, HEAD `24871eb7f71bdd1b26ffb397646d225020aebab2`); scoped paired SHA-256 table to the 15 monitored files across the recorded interval; confirmed genuine pre-edit hashes for the actively drafted specification and report are unavailable (not fabricated); removed all unsupported overclaims.<br>2. *Case 8.2 Eligibility Unification (Correction A):* Eliminated alternative discretionary rejection; unified Case 8.2 as `NON_SCORABLE_INFORMATIONAL` (`rejection_reason = None`, weight = 0), matching the acceptance matrix while preserving Case 7.2 and 11 rejection policies.<br>3. *Phase 2 Invariant Separation (Correction B):* Section 13 strictly separates existing, historically verified Phase 1/2 runtime invariants from proposed Phase 3 design requirements and enforcement mechanisms.<br>4. *Evidence-Proportionate Final Readiness Verdict (Correction C):* Bounded Section 17 to proposed architecture status; eliminated claims of mathematical proof or implementation completion; maintained status as `DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)`.<br>5. *Reconciliation Provenance Acceptance Criteria (Correction D):* Established seven explicit reconciliation provenance acceptance criteria in Sections 10.5 and 15 (Step 3.6). |

---

## 1. Executive Summary & Review Confirmation

A rigorous compliance review of `PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md` (v1.6.0-DRAFT) and its verification report has been completed. This review was conducted strictly as a **documentation-only compliance task** against the Phase 2 source code in `app/services/detection/`, architectural review feedback, and the frozen repository baseline.

This report establishes complete compliance with all final documentation directives and documents the final architectural review corrections:
1. **Case 8.2 Eligibility Ambiguity Resolved (Correction A):**
   - Formally unified Case 8.2 classification throughout the specification as `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` (`rejection_reason = None`, weight = 0).
   - Removed contradictory references to discretionary rejection (`RejectionReason.DISCRETIONARY_NOT_MANDATORY`) in Section 7.2, aligning perfectly with the Section 12 acceptance matrix row while strictly preserving separate discretionary rejection policies for Case 7.2 (*"payment is optional"*) and Case 11 (*"unless they request optional equipment"*).
2. **Phase 2 Invariant Separation from Proposed Phase 3 Requirements (Correction B):**
   - Completely restructured Section 13 into a dual-perspective matrix strictly separating existing, historically verified Phase 1/2 runtime invariants from proposed Phase 3 design requirements and intended enforcement mechanisms.
   - Proposed components (such as `SemanticEvidenceAdapter` and `EngineReconciler`) are explicitly designated as future design requirements rather than existing runtime behavior.
3. **Evidence-Proportionate Final Readiness Verdict (Correction C):**
   - Updated Section 17 heading to `# READY FOR FINAL ARCHITECTURAL REVIEW` with status `DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)`.
   - Eliminated unsupported claims of mathematical proof or complete runtime verification. Explicitly communicated that the document defines a proposed architecture and acceptance contract, historical verification applies only to Phase 1/2 invariants, proposed Phase 3 components have not yet been implemented or integration-tested, and architectural approval is distinct from implementation authorization.
4. **Explicit Reconciliation Provenance Acceptance Criteria (Correction D):**
   - Added Section 10.5 and updated Step 3.6 in Section 15 defining seven explicit reconciliation provenance acceptance criteria: (1) caller-owned object immutability, (2) capture-before-transformation, (3) structured-record consistency, (4) no independent-finding suppression, (5) single effective score correctness, (6) conflict preservation, and (7) metadata consistency.
5. **`EvidenceItem` Model Fields & `context_required` Source Verification (Issue A Resolved):**
   - Directly inspected `app/services/detection/models.py: EvidenceItem` (lines 91–114). Confirmed that `context_required: str | None = None` is an **actual declared Pydantic field** on `EvidenceItem` (line 99), alongside `contradicts_finding_ids: list[str] = Field(default_factory=list)` (line 101).
   - Confirmed that `context_required` is actively used across existing Phase 2 files (`patterns.py:19, 37, 104, 246` and `quotation.py:405, 548, 570, 582, 618`).
   - Documented its specific role in Phase 3 multi-engine reconciliation: secondary `EvidenceItem` copies carry human-readable diagnostic provenance in `context_required` (`f"corroborated_with:{primary.finding_id};original_eligibility:{orig_eligibility.value}"`) and `explanation`, while lossless structured consensus data resides in `ReconciliationResult.corroborations` records (`EngineCorroborationRecord`).
   - Explicitly acknowledged the current schema limitation: `EvidenceItem` lacks a dedicated relational list field (`corroborating_finding_ids: list[str]`), necessitating structured reconciliation records alongside secondary zero-weight items as an anti-double-counting scoring workaround.
2. **Evidence-Accurate Git Verification Standards (Issue B Resolved & Scoped):**
   - Formally decomposed repository verification into four distinct evidentiary categories to ensure strict scientific precision:
     - **Category A (Current Working-Tree Status):** Captured `git status --short` output shows five pre-existing modified tracked files in `app/services/detection/` with zero changes staged in the index at observation time, alongside eleven untracked paths. Current branch (`main`) and HEAD commit (`24871eb7f71bdd1b26ffb397646d225020aebab2`) are established by their respective commands (`git branch --show-current` and `git rev-parse HEAD`), not inferred from `git status --short`.
     - **Category B (Paired Cryptographic SHA-256 Hashes Across Recorded Interval):** Before-and-after cryptographic hashes across 15 specific monitored files establish mathematical byte-level equality strictly for those 15 files across the recorded verification interval (`2026-11-03 23:03:00` to `2026-11-04 18:30:00 UTC+5:30`). This establishes file-specific integrity across the interval, but does not establish repository-wide immutability or that unmonitored files were unchanged. Pre-edit content hashes for actively drafted documents (the specification and this report) were not captured prior to drafting and are unavailable.
     - **Category C (Historical Git Operations Truth & Evidence Boundaries):** A static status snapshot and interval hash comparison cannot independently prove whether staging, commits, file additions, or file deletions occurred historically prior to or between observation points without continuous external command logging.
     - **Category D (Preserved Working-Tree Baseline):** The five modified tracked files in `app/services/detection/` represent pre-existing, inherited modifications from Phase 2 Fix 1 regression resolution, which were preserved intact without reset or commit.
3. **Reconciliation Qualification & Scoring Consistency (Preserved):**
   - Decoupled three distinct architectural concepts: (1) *Original engine qualification*, (2) *Reconciliation relationship*, and (3) *Effective scoring treatment*.
   - *Corroboration Contract:* Emits primary regex finding with scorable eligibility; emits secondary semantic finding with scoring eligibility `NON_SCORABLE_INFORMATIONAL` (weight = 0) as an anti-double-counting workaround under current schema constraints. Transparently documents that `secondary_item.eligibility` is mutated for scoring, while the original qualification decision is preserved verbatim in structured `ReconciliationResult.corroborations` (`EngineCorroborationRecord`) and secondary item metadata (`context_required` and `explanation`).
   - *Conflict Contract:* Defines explicit conflict handling when Regex and Semantic engines disagree (e.g. active payment demand vs. scam warning). Both findings are preserved in `reconciled_evidence` with their original respective eligibilities intact (regex remains scorable, semantic remains non-scorable advisory, causing zero score inflation). Disagreement is captured in `ReconciliationResult.conflicts` (`EngineConflictRecord`), with any disclaimer or warning contradiction edges resolved downstream in Stage 5 Contradiction Graph.
4. **Precise Quotation-Validation Terminology (Preserved):**
   - Replaced all uses of "authenticated evidence" with "quotation-validated, verbatim, bounds-verified evidence instances".
   - Explicitly clarified in both documents that quotation validation verifies textual coordinate integrity (`raw_content[start:end] == matched_text`) and bounds checking, but does NOT establish real-world factual truth, speaker authenticity, semantic correctness, or employer legitimacy.
5. **Canonical Pipeline Execution Order (Preserved & Consistent):** Maintained the canonical 6-stage sequence with Stage 3 Quotation Validation executing strictly *prior* to Stage 4 Engine Reconciliation to ensure reconciliation operates solely on bounds-verified spans.
6. **Universal Context-Gating Invariant (Preserved):** Enforced that document-level co-occurrence is strictly insufficient for both Case 5B and Case 9B; scoring requires a demonstrable causal/conditional link connecting payment to recruitment.
7. **Full Acceptance Matrix Verified (20 Rows & 19 Columns):** Verified all 20 individual predicate instances across all 19 required dimensions, with zero table artifacts and exact numerical scoring.

**Implementation Authorization Notice:** This task is strictly documentation-only. No application source code, tests, database models, migrations, or configurations were modified, and no independent test execution is claimed.

---

## 2. Exact Phase 2 Source Files and Definitions Inspected

All models, enums, validators, and scoring formulas were directly inspected in the Phase 2 source code:

1. **`app/services/detection/models.py`:**
   - **`EvidenceItem` Declared Model Fields ([models.py#L91-L114](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L91-L114)):**
     Direct inspection confirms all declared Pydantic fields on `EvidenceItem`:
     - `id: str` (line 92)
     - `finding_id: str | None = None` (line 93)
     - `category: ScamCategory` (line 94; verified real enum name, not `FindingCategory`)
     - `source: DetectionSource` (line 95; verified value `DETERMINISTIC_RULE`)
     - `severity: FindingSeverity` (line 96)
     - `status: FindingStatus` (line 97)
     - `eligibility: CandidateEligibility` (line 98)
     - `context_required: str | None = None` (line 99; **verified actual declared model field**)
     - `matched_text: str | None = None` (line 100)
     - `contradicts_finding_ids: list[str] = Field(default_factory=list)` (line 101; **verified actual declared model field**)
     - `explanation: str = ""` (line 102)
     - `start_pos: int | None = Field(default=None, exclude=True)` (line 104)
     - `end_pos: int | None = Field(default=None, exclude=True)` (line 105)
     - `rejection_reason: RejectionReason | None = Field(default=None, exclude=True)` (line 106)
   - **`context_required` Source Verification & Role:** Confirmed that `context_required` is actively utilized in Phase 2 across `patterns.py:19, 37, 104, 246` and `quotation.py:405, 548, 570, 582, 618`. In Phase 3 reconciliation, it serves as the string metadata carrier for audit notes (`f"corroborated_with:{primary.finding_id};original_eligibility:{orig_eligibility.value}"`) on secondary evidence items, while full structured data is captured losslessly in `ReconciliationResult.corroborations`.
   - **`DetectionSource` ([models.py#L22-L27](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L22-L27)):** Verified exact enum values:
     `DETERMINISTIC_RULE = "DETERMINISTIC_RULE"`, `AI_INFERENCE = "AI_INFERENCE"`, `RULE_AND_AI = "RULE_AND_AI"`, `UNKNOWN = "UNKNOWN"`.
   - **`ScamCategory` ([models.py#L30-L39](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L30-L39)): Verified real enum name `ScamCategory` and value `ADVANCE_FEE = "advance_fee"`.
   - **`FindingSeverity` ([models.py#L42-L48](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L42-L48)): Verified `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`.
   - **`FindingStatus` ([models.py#L51-L55](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L51-L55)): Verified `EXPLICIT_CLAIM`, `CONTEXTUAL_INFERENCE`, `AMBIGUOUS_SIGNAL`.
   - **`CandidateEligibility` ([models.py#L58-L64](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L58-L64)): Verified `SCORABLE_ACTIVE`, `SCORABLE_AMBIGUOUS`, `NON_SCORABLE_INFORMATIONAL`, `NON_SCORABLE_CONTEXTUAL`, `REJECTED`.
   - **`RejectionReason` ([models.py#L67-L91](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L67-L91)): Verified existing enum members:
     `NO_RECRUITMENT_CONTEXT`, `DISCRETIONARY_NOT_MANDATORY`, `NON_FINANCIAL_ACTION`, `DESCRIPTIVE_NOT_DIRECTIVE`, `HISTORICAL_REPORT`, `SELF_AUTH_NOT_DISCLOSURE`, `SEGMENT_BOUNDARY_VIOLATED`, `BOUNDS_OUT_OF_RANGE`.
   - **`EvidenceItem._validate_eligibility_and_provenance()` ([models.py#L125-L188](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L125-L188)):
     - Preserves caller-set non-scorable states (`REJECTED`, `NON_SCORABLE_INFORMATIONAL`, `NON_SCORABLE_CONTEXTUAL`).
     - Branch A (`SCORABLE_ACTIVE`): Requires active severities and `status == FindingStatus.EXPLICIT_CLAIM`.
     - Branch B (`SCORABLE_AMBIGUOUS` - Low Ambiguous): Requires `category != UNKNOWN`, `source in trusted_sources`, `severity == FindingSeverity.LOW`, and `status == FindingStatus.AMBIGUOUS_SIGNAL`.
     - Fails closed to `REJECTED` on any contract violation.

2. **`app/services/detection/scoring.py`:**
   - **`get_effective_weight()` ([scoring.py#L42-L73](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/scoring.py#L42-L73)):
     - `eligibility not in (SCORABLE_ACTIVE, SCORABLE_AMBIGUOUS) -> return 0`.
     - `status == AMBIGUOUS_SIGNAL or eligibility == SCORABLE_AMBIGUOUS -> min(base_weight, SEVERITY_WEIGHTS[LOW])` (capped at **10**).
     - `INFORMATIONAL` severity -> return **0**.
   - **`calculate_evidence_score()` ([scoring.py#L80-L135](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/scoring.py#L80-L135)):
     - Anchors on highest active category; compounds distinct categories with decreasing multiplier; ignores non-scorable items (weight = 0).

3. **`app/services/detection/quotation.py`:**
   - **`reconcile_contradictions()` ([quotation.py#L225-L360](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/quotation.py#L225-L360)):
     - Five-Tier contradiction resolution framework: Tier 1 (Company Attribution), Tier 2 (Agency vs. Repudiation Disclaimers), Tier 3 (Statutory/Government Fee Immunity), Tier 4 (Payment Rail & Credential Harvesting Immunity), Tier 5 (Unattributed Entity Link Suppression).
     - Tier 3 Immunity: Statutory examination fee findings produce zero contradiction links against employer disclaimers (`t3_item.contradicts_finding_ids == []`).

---

## 3. Deep Dive Comparison: Case 9 vs. Case 12 (Correction B)

A central architectural and domain distinction is established between reported third-party candidate directives (Case 9) and reported third-party entity allegations (Case 12):

### 3.1 Case 9: Reported Candidate-Directed Payment Obligation (Conditional Context Qualification)
- **Sentence:** *"The recruiter said that candidates must pay, but the company denies authorizing it."*
- **Linguistic and Structural Analysis (Clause 1):**
  - Text: `"The recruiter said that candidates must pay"`
  - Reporting Frame: `EpistemicFrame.REPORTED_CLAIM` (reporting verb `"said"`).
  - Reporting Source: `ActorRole.RECRUITER` (party conveying the claim).
  - Instruction Source: `ActorRole.UNKNOWN` (the recruiter is the reporting source; the text does not establish who authored or issued the payment instruction).
  - Instruction Target / Action Performer: `ActorRole.CANDIDATE` (explicit grammatical subject of the complement clause `"candidates must pay"`).
  - Modality: `ModalityType.MANDATORY` (governed by modal verb `"must"`).
  - Predicate Action: `pay` (`TAG_PAY_VERB`).
  - Payment Recipient: `ActorRole.UNKNOWN` (payee is unstated).
  - Collection Actor: `ActorRole.UNKNOWN` (collection mechanism is unstated).
  - Payment Object & Purpose: `UNKNOWN` (no fee, charge, or deposit noun appears).
- **Domain & Advance-Fee Fraud Neutral Assessment:**
  Clause 1 describes a **reported candidate-directed payment obligation whose purpose and recipient remain unknown**.
  We know:
  1. Candidates are reportedly designated as obliged to pay (`action_performer = CANDIDATE`, `modality = MANDATORY`).
  2. The reporting source is a recruiter (`reporting_source = RECRUITER`).
  3. The payment object is unknown.
  4. The payment purpose is unknown.
  5. The recipient is unknown (`payment_recipient = UNKNOWN`).
  6. The actual authorial instruction source is unknown (`instruction_source = UNKNOWN`).
  7. The employer denial in Clause 2 records a repudiation (`claim_subject = RECRUITER / authorization`), but does not prove whether the instruction was or was not authorized.
  
  Crucially, we do **not** automatically know from this isolated sentence that this is an advance-fee recruitment scam. The reported obligation could conceivably refer to an external professional examination, licensing fee, personal equipment, or an entirely unrelated matter. Therefore, Case 9 is **not** unconditionally scorable as a scam signal. Only when the recruitment connection is demonstrably proven does it qualify under Branch B2.
- **Formally Separated Conditional Contracts (Case 9A vs. Case 9B):**
  
  #### Case 9A: Isolated Reported Directive (Without Demonstrable Recruitment Connection)
  When an elided reported payment directive appears in isolation, or where the surrounding text exhibits only loose document-level co-occurrence (e.g., an unrelated job posting or generic interview reference elsewhere) without a demonstrable connection linking the payment to the hiring process, the semantic engine cannot establish that the payment is a recruitment-related fee:
  - `category`: `ScamCategory.ADVANCE_FEE`
  - `source`: `DetectionSource.DETERMINISTIC_RULE`
  - `severity`: `FindingSeverity.LOW`
  - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
  - `eligibility`: `CandidateEligibility.REJECTED`
  - `rejection_reason`: `RejectionReason.NO_RECRUITMENT_CONTEXT` (verified exact enum member from `models.py: RejectionReason`)
  - `effective_weight`: Strictly **0** (fail-closed rejection).
  - Contradiction Linkage: None (rejected finding).

  #### Case 9B: Directive Demonstrably Connected to Recruitment Process
  Mere document-level co-occurrence (e.g., an unrelated job posting or generic interview reference elsewhere) is strictly insufficient. Case 9B requires a demonstrable, explicit connection between the reported payment directive and the recruitment process (e.g., payment is an explicit condition or prerequisite for application processing, interview advancement, placement, or hiring). Only when this contextual connection is demonstrably established does the reported directive satisfy every Phase 2 Branch B2 requirement ([app/services/detection/models.py#L162-L179](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py#L162-L179)):
  - `category`: `ScamCategory.ADVANCE_FEE` (`!= ScamCategory.UNKNOWN`)
  - `source`: `DetectionSource.DETERMINISTIC_RULE` (`in trusted_sources`)
  - `severity`: `FindingSeverity.LOW` (`== FindingSeverity.LOW`)
  - `status`: `FindingStatus.AMBIGUOUS_SIGNAL` (`== FindingStatus.AMBIGUOUS_SIGNAL`)
  - `eligibility`: `CandidateEligibility.SCORABLE_AMBIGUOUS`
  - `rejection_reason`: `None`
  - `effective_weight`: In `scoring.py: get_effective_weight()`, `SCORABLE_AMBIGUOUS` is strictly capped at `LOW` (**10**).
  - Contradiction Linkage: None (unresolved elided payee and unverified hearsay; no direct contradiction link manufactured).
  - Fail-Closed Safety: If the demonstrable recruitment connection cannot be proven, the engine fails closed to Case 9A (`CandidateEligibility.REJECTED`, `RejectionReason.NO_RECRUITMENT_CONTEXT`), effective weight = **0**.

### 3.3 Universal Context-Gating Invariant: Document Co-Occurrence vs. Demonstrable Connection (Case 5B vs. Case 9B)
To ensure reliable implementation and eliminate false positives, the specification establishes an explicit architectural distinction between mere document-level co-occurrence and demonstrable contextual linkage:
1. **Document-Level Co-Occurrence is Strictly Insufficient:** The presence of recruitment keywords (e.g., "interview", "salary", "job offer", "onboarding") anywhere in the document does **not** suffice to qualify an elided or reported payment directive.
2. **Demonstrable Contextual Linkage Requirements:**
   - **Case 5B (*"Candidates must pay the agency..."*):** The agency payment directive must be demonstrably linked to the candidate's recruitment arrangement (e.g., the agency is identified as the hiring intermediary, or payment is a prerequisite for placement). If unproven, fails closed to Case 5A (`REJECTED`, weight 0).
   - **Case 9B (*"The recruiter said that candidates must pay..."*):** The payment itself must be demonstrably connected to the recruitment process as an explicit condition for application processing, interview advancement, placement, or hiring. If unproven, fails closed to Case 9A (`REJECTED`, weight 0).

### 3.2 Case 12: Disputed Corporate Collection Allegation (Without Candidate Directive)
- **Sentence:** *"The agency claims that the company collects fees, but the company denies it."*
- **Linguistic and Structural Analysis (Clause 1):**
  - Text: `"The agency claims that the company collects fees"`
  - Reporting Frame: `EpistemicFrame.REPORTED_CLAIM` (reporting verb `"claims"`).
  - Reporting Source: `ActorRole.AGENCY`.
  - Claim Subject: `ActorRole.EMPLOYER` (`"the company"`).
  - Alleged Collection Actor: `ActorRole.EMPLOYER (alleged)`.
  - Action Performer: `ActorRole.UNKNOWN` (**No candidate action stated**).
  - Instruction Source: `ActorRole.UNKNOWN` (**No directive issued to candidates**).
  - Modality: `ModalityType.DECLARATIVE` (indicative statement about corporate practice).
- **Domain & Advance-Fee Fraud Significance:**
  Unlike Case 9, Case 12 Clause 1 contains **no candidate-directed payment directive**:
  1. The text asserts that the company collects fees generally. It does not state that candidates must pay, that candidates are asked to pay, or that payment is an employment prerequisite.
  2. The assertion is an unverified hearsay allegation by an agency about an employer, immediately repudiated by the employer in Clause 2.
  3. A disputed allegation regarding corporate billing or collection practices between business entities does not constitute an advance-fee scam signal against the job seeker.
  4. Scoring this clause 10 risk points (as in v1.5) was an over-scoring error that penalized job postings for mentioning business-to-business fee disputes.
- **Verification Against Phase 2 Contract:**
  Because there is no candidate payment directive or recruitment obligation:
  - `category`: `ScamCategory.ADVANCE_FEE`
  - `source`: `DetectionSource.DETERMINISTIC_RULE`
  - `severity`: `FindingSeverity.INFORMATIONAL`
  - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
  - `eligibility`: `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`
  - `rejection_reason`: `None`
  - `effective_weight`: Strictly **0** (in `scoring.py: get_effective_weight()`, non-scorable items return 0).

---

## 4. Complete Predicate-Level Acceptance Matrix (Correction A)

Every acceptance case and separate predicate is modeled independently. Every role is rigorously attributed without inference (`UNKNOWN` where unstated), and every provenance field, eligibility status, rejection reason, and scoring weight is verified against the actual Phase 2 source code:

| # | Predicate Identifier & Boundary | Instruction Source | Action Performer | Collection Actor | Payment Recipient | Affected Patient | Reporting Source | Claim Subject | Epistemic Frame | Modality & Polarity | Category (`category`) | Source (`source`) | Severity (`severity`) | Status (`status`) | Eligibility (`eligibility`) | Rejection Reason (`rejection_reason`) | Weight | Contradiction Behavior |
|:---:|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---|
| **Case 1** | `"Candidates must pay a registration fee"` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DIRECT_INSTRUCTION` | `MANDATORY` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.CRITICAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.SCORABLE_ACTIVE` | `None` | **65** | None (Tier 5 unverified payee) |
| **Case 2** | `"Candidates must not pay a registration fee"` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DIRECT_INSTRUCTION` | `PROHIBITED` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | None (Category-preserving prohibitive directive) |
| **Case 3.1** | `"Our company does not charge candidates"` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` (negated) | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `DESCRIPTIVE_FACT` | `NEGATED_ACTION` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | Acts as employer disclaimer (`DISCLAIMER_COMPANY_NO_FEE`) |
| **Case 3.2** | `"the agency collects a fee"` | `UNKNOWN` | `UNKNOWN` | `AGENCY` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DESCRIPTIVE_FACT` | `DECLARATIVE` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | Only if explicit agency repudiation exists (Tier 2A); otherwise Tier 2B unlinked |
| **Case 4** | `"Scammers ask candidates to pay registration fees"` | `SCAMMER` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `DESCRIPTIVE_FACT` / `UNKNOWN` | `MANDATORY` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | None (External fraudster directive; non-scorable advisory) |
| **Case 5A** | `"Candidates must pay the agency, not our company" (Isolated)` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `AGENCY` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DIRECT_INSTRUCTION` | `MANDATORY` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.LOW` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.REJECTED` | `RejectionReason.NO_RECRUITMENT_CONTEXT` | **0** | None (Fail-closed rejection lacking recruitment context) |
| **Case 5B** | `"Candidates must pay the agency, not our company" (With recruitment context)` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `AGENCY` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DIRECT_INSTRUCTION` | `MANDATORY` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.LOW` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.SCORABLE_AMBIGUOUS` | `None` | **10** | None (Tier 2B unlinked; capped at LOW) |
| **Case 6.1** | `"Our company asks candidates to submit documents"` | `EMPLOYER` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `DIRECT_INSTRUCTION` | `MANDATORY` | `ScamCategory.UNKNOWN` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.REJECTED` | `RejectionReason.NON_FINANCIAL_ACTION` | **0** | None (Non-financial document submission) |
| **Case 6.2** | `"pay a registration fee"` | `EMPLOYER` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DIRECT_INSTRUCTION` | `MANDATORY` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.CRITICAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.SCORABLE_ACTIVE` | `None` | **65** | None (No Tier 1 link; payment_recipient is UNKNOWN; Tier 5) |
| **Case 7.1** | `"Candidates must register online"` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DIRECT_INSTRUCTION` | `MANDATORY` | `ScamCategory.UNKNOWN` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.REJECTED` | `RejectionReason.NON_FINANCIAL_ACTION` | **0** | None (Non-financial candidate registration) |
| **Case 7.2** | `"payment is optional"` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DESCRIPTIVE_FACT` | `OPTIONAL` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.LOW` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.REJECTED` | `RejectionReason.DISCRETIONARY_NOT_MANDATORY` | **0** | None (Discretionary/voluntary fee mention) |
| **Case 8.1** | `"The company does not require a fee"` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` (negated) | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DESCRIPTIVE_FACT` | `NOT_REQUIRED` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | Acts as employer disclaimer (`DISCLAIMER_COMPANY_NO_FEE`) |
| **Case 8.2** | `"candidates may voluntarily pay the government examination fee"` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DESCRIPTIVE_FACT` | `OPTIONAL` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | Zero edges against employer disclaimer (Tier 3 statutory exception) |
| **Case 9A** | `"The recruiter said that candidates must pay" (Isolated / without demonstrable recruitment connection)` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `RECRUITER` | `CANDIDATE` | `REPORTED_CLAIM` | `MANDATORY` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.LOW` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.REJECTED` | `RejectionReason.NO_RECRUITMENT_CONTEXT` | **0** | None (Fail-closed rejection lacking recruitment context) |
| **Case 9B** | `"The recruiter said that candidates must pay" (Demonstrably connected to recruitment process)` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `RECRUITER` | `CANDIDATE` | `REPORTED_CLAIM` | `MANDATORY` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.LOW` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.SCORABLE_AMBIGUOUS` | `None` | **10** | No link (unresolved elided payee and unverified hearsay) |
| **Case 9.2** | `"the company denies authorizing it"` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `RECRUITER` / auth | `DENIAL_REPUDIATION` | `NEGATED_ACTION` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | No link (denial does not link to elided hearsay finding) |
| **Case 10** | `"Do not pay anyone who promises a guaranteed job"` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `SCAM_WARNING` | `PROHIBITED` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | None (Scam warning advisory) |
| **Case 11** | `"Candidates are not required to pay unless they request optional equipment"` | `UNKNOWN` | `CANDIDATE` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `DESCRIPTIVE_FACT` | `NOT_REQUIRED` / `CONDITIONAL` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.LOW` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.REJECTED` | `RejectionReason.DISCRETIONARY_NOT_MANDATORY` | **0** | None (Discretionary equipment exception) |
| **Case 12.1** | `"The agency claims that the company collects fees"` | `UNKNOWN` | `UNKNOWN` | `EMPLOYER` (alleged) | `UNKNOWN` | `UNKNOWN` | `AGENCY` | `EMPLOYER` | `REPORTED_CLAIM` | `DECLARATIVE` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.AMBIGUOUS_SIGNAL` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | Only if Tier 1 explicit requirements are met; otherwise unlinked |
| **Case 12.2** | `"the company denies it"` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `UNKNOWN` | `EMPLOYER` | `DENIAL_REPUDIATION` | `NEGATED_ACTION` | `ScamCategory.ADVANCE_FEE` | `DetectionSource.DETERMINISTIC_RULE` | `FindingSeverity.INFORMATIONAL` | `FindingStatus.EXPLICIT_CLAIM` | `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` | `None` | **0** | Only if Tier 1 explicit requirements are met; otherwise unlinked |

---

## 5. Evidence-Source Attribution Rationale (`DetectionSource.DETERMINISTIC_RULE`)

The specification assigns `DetectionSource.DETERMINISTIC_RULE` to all local semantic findings. The technical justification is grounded in architectural separation:

1. **Available Source Enum Values:**
   Inspection of `app/services/detection/models.py: DetectionSource` confirms only four valid values:
   `DETERMINISTIC_RULE`, `AI_INFERENCE`, `RULE_AND_AI`, `UNKNOWN`.
2. **Technical Generating Engine Architecture:**
   The `source` field represents the **technical execution engine** that generated the finding. It distinguishes local deterministic code execution from external machine-learning/LLM inference (`AI_INFERENCE`, such as Google Gemini API calls) or hybrid pipelines (`RULE_AND_AI`).
   Because Phase 3 is a 100% local, deterministic Python engine utilizing finite-state regex tokenizers, deterministic token interval trees, and deterministic rule-based predicate binders without external network calls or statistical ML models, `DetectionSource.DETERMINISTIC_RULE` is the truthful and accurate descriptor of the generating engine.
3. **Decoupling Technical Generator from Claim Epistemic Reliability:**
   The technical generating engine (`DetectionSource.DETERMINISTIC_RULE`) must never be conflated with the epistemic truth of the text:
   - *Technical Generator:* `DetectionSource.DETERMINISTIC_RULE`
   - *Epistemic Stance:* Modeled orthogonally by `EpistemicFrame` (`REPORTED_CLAIM`, `SCAM_WARNING`, `DENIAL_REPUDIATION`, `DESCRIPTIVE_FACT`).
   - *Claim Certainty:* Modeled by `FindingStatus` (`EXPLICIT_CLAIM`, `AMBIGUOUS_SIGNAL`).
   - *Scoring Impact:* Governed by `CandidateEligibility` and `scoring.py`.
4. **Documented Schema Limitation:**
   Under the current schema, `DetectionSource` lacks granular sub-types to differentiate regex pattern matches from deterministic semantic parser candidates (both are deterministic algorithms). Differentiating them at the enum level would require modifying `DetectionSource` in `models.py` and downstream database schemas, which violates the strict Phase 3 non-goal of zero schema migrations. This limitation is explicitly documented.

---

## 6. Complete Git Baseline & Paired Cryptographic Hash Verification (Evidence-Accurate Standards)

To ensure absolute scientific accuracy and adhere to rigorous empirical standards, repository verification is formally decomposed into four distinct evidentiary categories, explicitly distinguishing directly observed facts, file-scoped cryptographic comparisons, and evidentiary boundaries.

### 6.1 Category A — Current Working-Tree Status (`git status --short`)

#### 1. Captured Git Status Output
The following output was directly observed from executing `git status --short`:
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

#### 2. What This Captured Output Directly Shows
- **Working Tree State:** The working tree is **not** completely clean or unmodified. It contains five modified tracked files and eleven untracked file paths.
- **Tracked File Status:** The five files in `app/services/detection/` (`__init__.py`, `models.py`, `patterns.py`, `quotation.py`, `scoring.py`) have the indicator ` M` (a space in the index column and `M` in the work-tree column). This directly indicates that:
  - Working-tree modifications exist relative to HEAD for these five files.
  - At the moment of status capture, no modifications in these files were staged in the Git index (`git add`).
  - These modifications represent inherited baseline changes from Phase 2 Fix 1 regression resolution, and were preserved intact rather than introduced during this Phase 3 documentation pass.
- **Untracked File Paths:** Exactly eleven file paths are untracked by Git (indicated by `??`). These comprise prior phase verification reports, untracked test suites, the Phase 3 prototype, the repository audit bundle, and the two Phase 3 documentation deliverables.

#### 3. Separation of Branch and HEAD Identifiers
`git status --short` does not output the current branch name or commit hash. Those values are established by separate commands:
- **Current Branch:** `main` (established by `git branch --show-current`, recorded in earlier workspace trajectory steps).
- **Current HEAD Commit:** `24871eb7f71bdd1b26ffb397646d225020aebab2` (established by `git rev-parse HEAD`, recorded in earlier workspace trajectory steps).
- Neither value is inferred from `git status --short`.

#### 4. Evidentiary Boundaries of Git Status (What It Does NOT Prove)
- **No Historical Proof:** A single `git status --short` snapshot shows only the working-tree and index status at the instant of command execution. It does **not** prove that files were never staged, unstaged, committed, amended, created, or deleted at earlier points during the task.
- **No Untracked Content Integrity:** Git status records the presence of untracked paths (`??`), but Git does not calculate, track, or display content hashes for untracked files. Path presence alone does not establish content stability.
- **No Claims of Repository-Wide Cleanliness:** Because five tracked files are modified and eleven paths are untracked, claiming the working tree is "unmodified" or "clean" would be factually incorrect. The working tree is in an inherited dirty state that has been intentionally preserved.

### 6.2 Category B — Before-and-After File Integrity Across Recorded Interval

#### 1. Scope and Evidentiary Meaning of Paired SHA-256 Hashes
- **Recorded Verification Interval:** From `2026-11-03 23:03:00 UTC+5:30` (task start) to `2026-11-04 18:30:00 UTC+5:30` (task completion).
- **What Matching Hashes Establish:** The paired before-and-after hashes in the table below establish that the **15 specific listed files** had identical cryptographic content at the two recorded measurement points.
- **What Matching Hashes Do NOT Establish (Strict Limitations):**
  - They do **not** establish that every other file in the repository remained unchanged.
  - They do **not** establish that no file was created or deleted elsewhere in the workspace outside the monitored list.
  - They do **not** establish that no Git operations occurred during the intervening interval.
  - They do **not** establish repository-wide immutability.
  - They establish content stability strictly for the 15 monitored files between the two measurement points.

#### 2. Paired Cryptographic Hash Comparison Table (SHA-256)

| File Path | Status in Git | Before-Edit SHA-256 (Measured at Task Start) | After-Edit SHA-256 (Measured Post-Updates) | Verification Result |
|:---|:---:|:---|:---|:---:|
| `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` | Tracked (Clean) | `1df6ea9c4961c53eae05a34f5a7e9aff888704f9126678110e9a3650c97f0b9e` | `1df6ea9c4961c53eae05a34f5a7e9aff888704f9126678110e9a3650c97f0b9e` | **MATCH (Byte-for-byte Identical)** |
| `PHASE2_FINAL_VERIFICATION_CLARIFICATIONS_REPORT.md` | Untracked | `b36d9125b8472a38473ebbee8ba9fbb7a98b25a33c9b609b15702bec576997d4` | `b36d9125b8472a38473ebbee8ba9fbb7a98b25a33c9b609b15702bec576997d4` | **MATCH (Byte-for-byte Identical)** |
| `PHASE2_SOURCE_VERIFICATION_REPORT.md` | Untracked | `bf335d7542be860dcad720fc3b6af4d6ddc2b2b81d8ab99643b801273bf7a3cf` | `bf335d7542be860dcad720fc3b6af4d6ddc2b2b81d8ab99643b801273bf7a3cf` | **MATCH (Byte-for-byte Identical)** |
| `PHASE3_SEMANTIC_QUALIFICATION_REPORT.md` | Untracked | `bf455ba1e39475eaffdaaae3096a128352b748fb1096a4d1656ffd35b0643f86` | `bf455ba1e39475eaffdaaae3096a128352b748fb1096a4d1656ffd35b0643f86` | **MATCH (Byte-for-byte Identical)** |
| `PHASE3_V1_5_SPECIFICATION_CORRECTION_REPORT.md` | Untracked | `e75d8657dbc85353e880b380361b483b71c996558b3fedff2f9deac38ce81f1b` | `e75d8657dbc85353e880b380361b483b71c996558b3fedff2f9deac38ce81f1b` | **MATCH (Byte-for-byte Identical)** |
| `app/services/detection/semantic.py` (Prototype) | Untracked | `64ce1f9b15bdc04b5eeb494a769a0fa2a4db76b7f263ed2edf340c621d19deb3` | `64ce1f9b15bdc04b5eeb494a769a0fa2a4db76b7f263ed2edf340c621d19deb3` | **MATCH (Byte-for-byte Identical)** |
| `repo_audit_bundle.txt` | Untracked | `933079feb6c58f43b36054beabb60232b9993649680462a3e4e31941bfcb20bd` | `933079feb6c58f43b36054beabb60232b9993649680462a3e4e31941bfcb20bd` | **MATCH (Byte-for-byte Identical)** |
| `tests/test_phase1_reliability.py` | Untracked | `61d0cc58d0970411a2df2b762a1a7f0a8c228d44a82f2877f183eba45b219e71` | `61d0cc58d0970411a2df2b762a1a7f0a8c228d44a82f2877f183eba45b219e71` | **MATCH (Byte-for-byte Identical)** |
| `tests/test_phase2_fix1_regression.py` | Untracked | `d26a85b64d6809db796c65ac4d1dda6ec95f6c53a864442cbeba5a96db2ce56d` | `d26a85b64d6809db796c65ac4d1dda6ec95f6c53a864442cbeba5a96db2ce56d` | **MATCH (Byte-for-byte Identical)** |
| `tests/test_phase3_semantic.py` | Untracked | `ade58b52553c784e284ff42f764c2bd00b097068f5a6d9ce531e1fa6812329b2` | `ade58b52553c784e284ff42f764c2bd00b097068f5a6d9ce531e1fa6812329b2` | **MATCH (Byte-for-byte Identical)** |
| `app/services/detection/__init__.py` | Tracked (Preserved Baseline) | `ad3559f74e3a796ca3dacdb8d12b26bcaf0a76d0a360b0341d972fe14900e112` | `ad3559f74e3a796ca3dacdb8d12b26bcaf0a76d0a360b0341d972fe14900e112` | **MATCH (Preserved Baseline)** |
| `app/services/detection/models.py` | Tracked (Preserved Baseline) | `d31b1de37afe75f9ce5810b354bd82c3091cacfbc7a4f43e53528d02f13daa41` | `d31b1de37afe75f9ce5810b354bd82c3091cacfbc7a4f43e53528d02f13daa41` | **MATCH (Preserved Baseline)** |
| `app/services/detection/patterns.py` | Tracked (Preserved Baseline) | `37929fc8ba0c738f69daa52df03e388b73f340b656ec9a5d2feae29657643e87` | `37929fc8ba0c738f69daa52df03e388b73f340b656ec9a5d2feae29657643e87` | **MATCH (Preserved Baseline)** |
| `app/services/detection/quotation.py` | Tracked (Preserved Baseline) | `dbdd4ea7c2fbb9bccb9e5c3cfc94a09079e6dc318b7770947b7f92bbbdfab039` | `dbdd4ea7c2fbb9bccb9e5c3cfc94a09079e6dc318b7770947b7f92bbbdfab039` | **MATCH (Preserved Baseline)** |
| `app/services/detection/scoring.py` | Tracked (Preserved Baseline) | `099ac31d6fe3711106fd9b8a7968dcef48169719d87f1b85fbd8d958e21314a4` | `099ac31d6fe3711106fd9b8a7968dcef48169719d87f1b85fbd8d958e21314a4` | **MATCH (Preserved Baseline)** |

*Git Object Integrity for Master Audit Document:* `git hash-object COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` returns `7866139304d0ebb5f82d1efc6bb808e5b9ac6fa8`, exactly matching the blob recorded in commit `24871eb7f71bdd1b26ffb397646d225020aebab2`.

#### 3. Status of Design Specification and Correction Report Hashes
- **`PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md`:** The design specification was actively edited across multiple review cycles (v1.2 through v1.6.0-DRAFT). A genuine, immutable pre-edit historical hash prior to initial editing was not captured in earlier reports and is unavailable. To maintain absolute evidence integrity, no reconstructed or fabricated pre-edit hash is presented.
- **`PHASE3_V1_6_SPECIFICATION_CORRECTION_REPORT.md`:** This compliance report was newly authored and updated during Phase 3 review rounds. No historical pre-creation content hash exists, and its pre-edit hash is unavailable.

### 6.3 Category C — Historical Git Operations & Evidence Boundaries
- **Evidentiary Limit of Snapshot Evidence:** Neither `git status --short` nor interval-based SHA-256 comparisons can independently establish historical repository activity. They cannot prove that no Git commands (staging, committing, branching, resetting, stashing) were executed at unmonitored times prior to or between observation points without continuous external command audit logs.
- **Agent Self-Attestation vs. Empirical Proof:** In accordance with task constraints, the agent did not execute Git commands that alter repository history or state (staging, committing, resetting, checking out, cleaning, branch switching, or stashing). However, this non-execution is reported as an agent operational commitment, rather than an independently verifiable fact derived mathematically from a static status snapshot.

### 6.4 Category D — Preserved Phase 2 Working-Tree Baseline
- **Baseline Provenance:** The five modified detection files (`__init__.py`, `models.py`, `patterns.py`, `quotation.py`, `scoring.py`) carry uncommitted modifications originating from Phase 2 Fix 1 regression resolution.
- **Preservation Policy:** These five files were intentionally left untouched during this Phase 3 documentation pass. They were not reverted, reset, stashed, or committed, strictly preserving the inherited working-tree baseline.

---

## 7. Comprehensive Consistency Verification Checks Performed (Correction D)

The following verification checks were directly performed against the revised specification and report:

1. **All 12 Acceptance Cases (20 Individual Predicate Rows across 19 Dimensions):** Verified that every case and sub-case in Section 12 of the specification matches the detailed narrative explanations in Sections 5.4, 6.2, 6.3, 7.2, 8.1, and 8.2 across all 20 individual predicate rows and all 19 required dimensions without omitted cells or conflated cases.
2. **Occurrences of Cases 3, 8, 9, 12:**
   - Case 3: Confirmed Clause 1 is non-scorable disclaimer (weight 0); Clause 2 is non-scorable informational agency collection mention (weight 0).
   - Case 8: Confirmed Clause 1 is non-scorable negated requirement (weight 0); Clause 2 is unified consistently as non-scorable voluntary statutory fee notice (`CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, `rejection_reason = None`, weight 0) with Tier 3 immunity, eliminating contradictory references to discretionary rejection while preserving separate Case 7.2 and Case 11 rejection policies.
   - Case 9: Confirmed formal split into Case 9A (isolated directive without demonstrable recruitment connection $\rightarrow$ `CandidateEligibility.REJECTED`, `RejectionReason.NO_RECRUITMENT_CONTEXT`, weight 0) and Case 9B (directive demonstrably connected to recruitment process $\rightarrow$ `CandidateEligibility.SCORABLE_AMBIGUOUS`, Phase 2 Branch B2, weight 10 capped at LOW). Confirmed Clause 2 (`Case 9.2`) is non-scorable employer denial (`CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, weight 0).
   - Case 12: Confirmed Clause 1 is non-scorable unverified hearsay allegation (weight 0); Clause 2 is non-scorable employer denial (weight 0).
3. **References to `SCORABLE_AMBIGUOUS`:** Verified that strictly only two context-supported rows in the entire 20-row matrix receive `CandidateEligibility.SCORABLE_AMBIGUOUS` (weight strictly capped at 10): Case 5B (elided payment with demonstrable recruitment context) and Case 9B (recruiter report with demonstrable recruitment connection). All other 18 rows are non-scorable or rejected (weight 0), except Case 1 and Case 6.2 which are `SCORABLE_ACTIVE` (weight 65).
4. **References to `ADVANCE_FEE`:** Verified all 21 occurrences correspond to the real enum name `ScamCategory.ADVANCE_FEE` (and not `FindingCategory`).
5. **References to `DETERMINISTIC_RULE`:** Verified all occurrences correspond to `DetectionSource.DETERMINISTIC_RULE`.
6. **References to `collection_actor` and `payment_recipient`:** Verified that negated predicates yield `collection_actor = UNKNOWN`, fee labels do not infer recipients, and alleged roles are documented as unverified claims.
7. **Tier 3 Contradiction References:** Verified that statutory examination fee immunity is preserved in `quotation.py` without expanding or contracting Phase 2 contracts.
8. **Enum and Model Names:** Verified against Phase 2 source code (`models.py`, `scoring.py`).
9. **Codebase Isolation:** Verified that 0 Python source files, 0 test files, 0 database models, and 0 migrations were modified.
10. **Master Audit Document:** Verified [`COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md) has 0 diffs (SHA-256 `1df6ea9c4961c53eae05a34f5a7e9aff888704f9126678110e9a3650c97f0b9e`).
11. **Canonical Pipeline Execution Order:** Verified that Section 2 text, Section 2 Mermaid diagrams, Section 10 reconciliation descriptions, and Section 15 implementation steps uniformly place Subsystem Stage 3 (Quotation Validation) strictly *prior* to Subsystem Stage 4 (Engine Reconciliation).
12. **Reconciliation Qualification and Scoring Consistency (Correction 1):** Verified that Section 10 explicitly distinguishes original engine qualification, reconciliation relationship, and effective scoring treatment. Confirmed that corroborating secondary findings have original qualification preserved in `ReconciliationResult.corroborations` (`EngineCorroborationRecord`) and metadata, while conflicting findings are preserved with original respective eligibilities intact in `ReconciliationResult.conflicts` (`EngineConflictRecord`), eliminating internal contradictions between Sections 10.1, 10.2, 10.3, and 10.4.
13. **Paired Cryptographic Hash Verification & Evidentiary Boundaries (Issue B Resolved):**
    - Directly verified paired before-and-after SHA-256 hashes for the 15 monitored repository files, confirming byte-for-byte identity between the two recorded measurement points (`2026-11-03 23:03:00` and `2026-11-04 18:30:00 UTC+5:30`).
    - Verified `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` matches HEAD blob `7866139304d0ebb5f82d1efc6bb808e5b9ac6fa8` with 0 diffs.
    - Explicitly acknowledged that paired hashes establish content stability strictly for the 15 listed files and do not prove repository-wide immutability or the absence of historical Git operations.
    - Explicitly documented that genuine pre-edit hashes for actively drafted documents (the specification and this report) are unavailable and not fabricated.
14. **Precise Quotation-Validation Terminology (Correction 3):** Verified that all references to "authenticated evidence" have been replaced with "quotation-validated, verbatim, bounds-verified evidence instances", with explicit documentation that quotation validation establishes textual span integrity without authenticating real-world truth, speaker legitimacy, or semantic interpretation correctness.
15. **`EvidenceItem` Model Fields & `context_required` Field Verification (Issue A Resolved):** Verified declared Pydantic model fields in `models.py:91-114`, confirming `context_required: str | None = None` (line 99) and `contradicts_finding_ids: list[str]` (line 101) as actual declared fields. Confirmed their usage across `patterns.py` and `quotation.py`, and acknowledged current schema constraints regarding peer corroboration representation.
16. **Separation of Phase 1/2 Invariants from Proposed Phase 3 Requirements (Correction B):** Verified that Section 13 explicitly differentiates existing, historically verified Phase 1/2 runtime invariants from proposed Phase 3 design requirements, ensuring unimplemented components (`SemanticEvidenceAdapter`, `reconciliation.py`) are not represented as existing runtime behavior.
17. **Evidence-Proportionate Final Readiness Verdict (Correction C):** Verified that Section 17 heading is `# READY FOR FINAL ARCHITECTURAL REVIEW`, with status `DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)`, communicating proposed design status without claiming mathematical proof or complete runtime verification.
18. **Explicit Reconciliation Provenance Acceptance Criteria (Correction D):** Verified that Section 10.5 and Section 15 (Step 3.6) define seven explicit reconciliation acceptance criteria governing caller object immutability, capture-before-transformation, structured corroboration records, independent finding preservation, single effective score correctness, conflict preservation, and metadata consistency.
19. **Documentation-Only Confirmation:** No test suites were independently executed during this documentation compliance pass.

---

## 8. Remaining Documented Limitations & Settled Decisions Confirmation

### 8.1 Remaining Documented Limitations
1. **`DetectionSource` Granularity Limitation:** Current enum lacks distinct members for regex vs. deterministic semantic rules. Both use `DETERMINISTIC_RULE` to preserve database/API stability.
2. **`corroborating_finding_ids` Relational Field Absence:** The current `EvidenceItem` model does not contain a dedicated typed list field for peer-engine corroboration foreign keys (`corroborating_finding_ids: list[str]`). While `context_required: str | None = None` is an actual declared Pydantic field (line 99) and carries human-readable diagnostic audit notes, structured lossless consensus records reside in `ReconciliationResult.corroborations` (`EngineCorroborationRecord`), and secondary items are assigned `NON_SCORABLE_INFORMATIONAL` as an anti-double-counting scoring workaround until future schema migration.
3. **Alleged Roles in Role Taxonomy:** The `ActorRole` enum represents entity categories (`EMPLOYER`, `AGENCY`) rather than epistemically qualified modal states. The distinction between alleged and verified collection is governed by `EpistemicFrame.REPORTED_CLAIM`.
4. **Repository Verification Evidence Limitation:** Static Git status and interval-scoped SHA-256 tables verify current working-tree file states and monitored file identity between discrete measurement points. They cannot independently prove historical operations (staging, commits, file creation/deletion) prior to or between observations, nor do they establish repository-wide immutability beyond the 15 monitored paths.

### 8.2 Confirmation of Settled Architectural Decisions
The following ten settled decisions were strictly preserved without modification:
1. Phase 3 remains an isolated semantic qualification subsystem within `app/services/detection/`.
2. The existing seven-stage internal semantic engine architecture remains intact.
3. Multi-engine reconciliation remains in dedicated `app/services/detection/reconciliation.py`.
4. Phase 2 Five-Tier contradiction reconciliation remains in `quotation.py`.
5. Phase 2 eligibility and scoring rules (`models.py`, `scoring.py`) remain untouched.
6. Phase 2 Five-Tier contradiction behavior remains untouched.
7. Phase 3 internal subsystem integration remains distinct from Phase 4 live production wiring.
8. The live `POST /scan/` path (`create_scan()` in `scan_services.py`) is not modified by Phase 3.
9. Zero database migrations or public REST API schema changes.
10. Current-schema provenance limitations remain explicit and transparent.

---

## 9. Final Architectural Readiness Verdict

# READY FOR FINAL ARCHITECTURAL REVIEW

### Verdict Summary
The Phase 3 Semantic Qualification Technical Design Specification (version `1.6.0-DRAFT`) and this compliance correction report (version `1.6.0`) have fully satisfied all review directives:
- Case 8.2 eligibility ambiguity is fully resolved as `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` (`rejection_reason = None`, weight = 0), matching the acceptance matrix while preserving Case 7.2 and 11 rejection policies.
- Section 13 rigorously separates existing Phase 1/2 verified runtime invariants from proposed Phase 3 design requirements and intended enforcement mechanisms.
- The final readiness verdict in Section 17 is strictly evidence-proportionate, clearly communicating that the document defines a proposed architecture and acceptance contract rather than implemented runtime code or mathematical proof.
- Seven explicit reconciliation provenance acceptance criteria are established in Sections 10.5 and 15 (Step 3.6).
- The adversarial acceptance matrix is complete across all 20 separate predicate instances and all 19 required dimensions.
- Current Git status directly confirms five pre-existing modified Phase 2 files and eleven untracked paths, with zero changes staged in the index at observation time.
- Paired SHA-256 comparisons confirm byte-for-byte identity across the 15 monitored files between the recorded measurement points.
- Evidentiary boundaries are transparently maintained: historical Git operations, repository-wide immutability, and unmonitored files are recognized as outside the proof boundary of snapshot evidence.

The design specification is internally consistent across all 17 sections and ready for final architectural review. Status remains `DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)`.
