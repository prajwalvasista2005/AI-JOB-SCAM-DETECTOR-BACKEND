# PHASE 3 — SPECIFICATION CORRECTION & AUDIT REPORT (v1.5)

**Document:** `PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md`  
**Produced Version:** `1.5.0-DRAFT`  
**Date:** 2026-11-03  
**Status:** `DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)`  
**Baseline Commit:** `24871eb7f71bdd1b26ffb397646d225020aebab2`  

---

## 1. Confirmation of Document Review
- **Confirmed:** The complete 775-line `v1.4.0-DRAFT` specification was read, reviewed, and audited from Section 1 through Section 17 prior to editing.
- Every section, diagram, table, pseudocode block, role assignment, scoring claim, and contradiction rule was re-examined against actual repository contracts.

---

## 2. Confirmation of Source Contract Inspection
- **Confirmed:** Actual Phase 2 source definitions were independently inspected directly in the repository code to verify model schemas, field names, validator logic, enum members, and scoring interfaces.
- No claims were made based on assumptions or stale reports.

---

## 3. Exact Phase 2 Files and Fields Inspected

1. **[`app/services/detection/models.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py):**
   - Model `EvidenceItem`: fields `id`, `category`, `source`, `severity`, `status`, `matched_text`, `explanation`, `finding_id`, `contradicts_finding_ids`, `start_pos`, `end_pos`, `eligibility`, `rejection_reason`.
   - Validator `_validate_eligibility_and_provenance`:
     - Branch A (`SCORABLE_ACTIVE`): `category != ScamCategory.UNKNOWN`, `source in trusted_sources`, `severity in {SUSPICIOUS, HIGH, CRITICAL}`, `status == FindingStatus.EXPLICIT_CLAIM`.
     - Branch B1 (Active Ambiguous): `category != ScamCategory.UNKNOWN`, `severity in active_severities`, `(status == AMBIGUOUS_SIGNAL or source == UNKNOWN)`.
     - Branch B2 (Low Ambiguous): `category != ScamCategory.UNKNOWN`, `source in trusted_sources`, `severity == FindingSeverity.LOW`, `status == FindingStatus.AMBIGUOUS_SIGNAL`.
   - Enums: `ScamCategory`, `DetectionSource` (`DETERMINISTIC_RULE`, `AI_INFERENCE`, `RULE_AND_AI`, `UNKNOWN`), `FindingSeverity`, `FindingStatus`, `CandidateEligibility`, `RejectionReason` (including `NON_FINANCIAL_ACTION`, `DISCRETIONARY_NOT_MANDATORY`, `SEGMENT_BOUNDARY_VIOLATED`, `BOUNDS_OUT_OF_RANGE`).
2. **[`app/services/detection/scoring.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/scoring.py):**
   - Function `calculate_evidence_score`: Multi-Category Anchor Exclusion algorithm, residual compounding rules.
   - Function `get_effective_weight`: Capping of `AMBIGUOUS_SIGNAL` and `SCORABLE_AMBIGUOUS` at `FindingSeverity.LOW` (**10**).
3. **[`app/services/detection/quotation.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/quotation.py):**
   - Function `reconcile_contradictions`: Five-Tier contradiction graph framework, Tier 3 statutory fee immunity against employer disclaimers, Tier 5 unverified payee handling.
   - Function `validate_evidence_quotation`: Exact raw string slice validation, coordinate bounding.
4. **[`tests/test_phase2_fix1_regression.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase2_fix1_regression.py):**
   - `test_low_severity_tier3_qualification_and_active_rejection`: Verification of Branch B2 qualification (`LOW` + `AMBIGUOUS_SIGNAL` = `SCORABLE_AMBIGUOUS`, weight 10).
   - `test_tier3_government_examination_fee_immunity`: Verification that statutory fee findings produce zero contradiction edges against company disclaimers.

---

## 4. Resolution of the Five Primary & Additional Corrections

### Primary Correction A — Case 8 Payment Role Rectification (Sections 7.2 & 12)
- **Problem:** v1.4 assigned `collection_actor = GOVERNMENT` and `payment_recipient = GOVERNMENT` based merely on the fee label *"government examination fee"*.
- **Resolution:** Fee labels denote the nature of the fee, not the collection entity or ultimate payee. Corrected to `collection_actor = UNKNOWN`, `payment_recipient = UNKNOWN`.

### Primary Correction B — Negated Collection vs. Positive Collection Actors (Sections 5.2, 5.4 & 12)
- **Problem:** In Case 3 Clause 1 (*"Our company does not charge candidates"*) and Case 8 Clause 1 (*"The company does not require a fee"*), the employer was assigned `collection_actor = EMPLOYER (negated)`.
- **Resolution:** A collection actor is strictly an entity that actively operates collection. When a collection action is negated, no collection occurs; therefore, `collection_actor = UNKNOWN`. The employer is modeled as the subject of the negated predicate association.

### Primary Correction C — Complete Phase 2 Model Contracts for `SCORABLE_AMBIGUOUS` (Section 12)
- **Problem:** Several ambiguous cases claimed `SCORABLE_AMBIGUOUS` and weight 10 without explicitly supplying all required model fields.
- **Resolution:** For every ambiguous candidate (Cases 3, 5, 8, 9, 12), all five required model fields were explicitly specified to satisfy `models.py` Branch B2:
  - `category`: `ScamCategory.ADVANCE_FEE`
  - `source`: `DetectionSource.DETERMINISTIC_RULE`
  - `severity`: `FindingSeverity.LOW`
  - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
  - `eligibility`: `CandidateEligibility.SCORABLE_AMBIGUOUS`
  - Expected Weight: **10** (capped at LOW).

### Primary Correction D — Split Case 7 into Independent Predicates (Section 12)
- **Problem:** Case 7 combined mandatory registration and optional payment into a single finding, improperly contaminating the registration instruction with payment qualification.
- **Resolution:** Split into two independent predicates:
  - Predicate 1 (*"Candidates must register online"*): `action_performer = CANDIDATE`, `MANDATORY`, `DIRECT_INSTRUCTION`, qualified as `CandidateEligibility.REJECTED` (`RejectionReason.NON_FINANCIAL_ACTION`), weight = **0**.
  - Predicate 2 (*"payment is optional"*): `OPTIONAL`, `DESCRIPTIVE_FACT`, qualified as `CandidateEligibility.REJECTED` (`RejectionReason.DISCRETIONARY_NOT_MANDATORY`), status `FindingStatus.AMBIGUOUS_SIGNAL`, weight = **0**.

### Primary Correction E — Truthful Dual Provenance Claims (Sections 4, 10.2, 10.3 & 10.4)
- **Problem:** Architecture diagrams claimed "Provenance-Complete EvidenceItem Instances" and "Full Dual Provenance", overstating current model capabilities.
- **Resolution:**
  - Updated diagrams to: "Semantic EvidenceItem Instances (Current Schema)" and "Dual Finding Retention with Limited Provenance (Current Schema)".
  - Explained that retaining the secondary semantic finding as `NON_SCORABLE_INFORMATIONAL` (weight 0) is an **anti-double-counting workaround**, not proof of independent semantic agreement.
  - Documented the proposed model extension (`corroborating_finding_ids: list[str]`) strictly as a future schema change requiring approval.

### Additional Consistency Corrections
- **Audit Item 3.A (Class Diagram Completeness):** Updated the `PredicateAssociation` Mermaid class diagram in Section 6.2 to include all eight role dimensions (`instruction_source`, `action_performer`, `collection_actor`, `payment_recipient`, `affected_patient`, `information_recipient`, `reporting_source`, `claim_subject`) and all eight `ActorRole` enum members.
- **Audit Item 3.B (Case 10 Indefinite Target vs. Recipient Role):** In Case 10 (*"Do not pay anyone who promises a guaranteed job"*), clarified that `"anyone who promises"` describes an indefinite payee target, but recipient role and identity remain unknown (`collection_actor = UNKNOWN`, `payment_recipient = UNKNOWN`).
- **Audit Item 3.C (Tier 3 Statutory Rationale):** Framed statutory examination fee scoring as a conservative detector design-policy decision (to guard against fraudulent fee extraction under company disclaimers) rather than a universal factual claim.
- **Audit Item 3.D (Reporting vs. Instruction Sources):** Re-verified that reporting sources (recruiter in Case 9, agency in Case 12) and denial sources (employer in Cases 9 & 12) do not become instruction sources (`instruction_source = UNKNOWN`).
- **Audit Item 3.E (Syntactic Evidence Spans):** Preserved syntactic predicate and clause boundary validation without introducing arbitrary character thresholds.
- **Audit Item 3.F (Regex Complexity Claims):** Softened Section 13 Invariant 12 claims to describe bounded quantifiers, tested execution budgets, and observed benchmark times (<20ms), explicitly disclaiming universal linear-time complexity without formal proof.

---

## 5. Summary of All 12 Acceptance Cases (Post-Correction)

| # | Sentence & Predicates | Instruction Source | Action Performer | Collection Actor | Payment Recipient | Category & Source | Severity & Status | Eligibility | Weight | Contradiction Link? |
|:---:|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **1** | *"Candidates must pay a registration fee."* | UNKNOWN | CANDIDATE | UNKNOWN | UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | `CRITICAL` / `EXPLICIT_CLAIM` | `SCORABLE_ACTIVE` | **65** | None (Tier 5) |
| **2** | *"Candidates must not pay a registration fee."* | UNKNOWN | CANDIDATE | UNKNOWN | UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | `INFORMATIONAL` / `EXPLICIT_CLAIM` | `NON_SCORABLE_INFORMATIONAL` | **0** | None |
| **3** | *"Our company does not charge candidates, but the agency collects a fee."*<br>• Cl.1: Charge (negated)<br>• Cl.2: Collect fee | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | Cl.1: UNKNOWN<br>Cl.2: AGENCY | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | Cl.1: `INFORMATIONAL` / `EXPLICIT_CLAIM`<br>Cl.2: `LOW` / `AMBIGUOUS_SIGNAL` | Cl.1: `NON_SCORABLE_INFORMATIONAL`<br>Cl.2: `SCORABLE_AMBIGUOUS` | Cl.1: **0**<br>Cl.2: **10** | Cl.2 unlinked under Tier 2B unless explicit agency repudiation exists |
| **4** | *"Scammers ask candidates to pay registration fees."* | SCAMMER | CANDIDATE | UNKNOWN | UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | `INFORMATIONAL` / `EXPLICIT_CLAIM` | `NON_SCORABLE_INFORMATIONAL` | **0** | None |
| **5** | *"Candidates must pay the agency, not our company."*<br>• 5A: Isolated<br>• 5B: With recruitment context | UNKNOWN | CANDIDATE | UNKNOWN | AGENCY | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | `LOW` / `AMBIGUOUS_SIGNAL` | 5A: `REJECTED`<br>5B: `SCORABLE_AMBIGUOUS` | 5A: **0**<br>5B: **10** | None (Tier 2B unlinked) |
| **6** | *"Our company asks candidates to submit documents and pay a registration fee."*<br>• Pred.1: Submit docs<br>• Pred.2: Pay fee | EMPLOYER | CANDIDATE | UNKNOWN | UNKNOWN | Pred.1: `UNKNOWN`<br>Pred.2: `ADVANCE_FEE` | Pred.1: `INFORMATIONAL`<br>Pred.2: `CRITICAL` | Pred.1: `REJECTED`<br>Pred.2: `SCORABLE_ACTIVE` | Pred.1: **0**<br>Pred.2: **65** | **None (Zero Tier 1 link; payment_recipient is UNKNOWN)** |
| **7** | *"Candidates must register online, but payment is optional."*<br>• Pred.1: Register online<br>• Pred.2: Payment optional | Pred.1: UNKNOWN<br>Pred.2: UNKNOWN | Pred.1: CANDIDATE<br>Pred.2: UNKNOWN | Pred.1: UNKNOWN<br>Pred.2: UNKNOWN | Pred.1: UNKNOWN<br>Pred.2: UNKNOWN | Pred.1: `UNKNOWN`<br>Pred.2: `ADVANCE_FEE` | Pred.1: `INFORMATIONAL`<br>Pred.2: `LOW` | Pred.1: `REJECTED` (`NON_FINANCIAL_ACTION`)<br>Pred.2: `REJECTED` (`DISCRETIONARY_NOT_MANDATORY`) | Pred.1: **0**<br>Pred.2: **0** | None |
| **8** | *"The company does not require a fee, although candidates may voluntarily pay the government examination fee."*<br>• Cl.1: Require (negated)<br>• Cl.2: Government exam fee | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | Cl.1: UNKNOWN<br>Cl.2: CANDIDATE | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | Cl.1: `INFORMATIONAL`<br>Cl.2: `LOW` | Cl.1: `NON_SCORABLE_INFORMATIONAL`<br>Cl.2: `SCORABLE_AMBIGUOUS` | Cl.1: **0**<br>Cl.2: **10** | **Zero edges against employer disclaimer** (Tier 3 statutory fee exception) |
| **9** | *"The recruiter said that candidates must pay, but the company denies authorizing it."*<br>• Cl.1: Recruiter said pay<br>• Cl.2: Company denies | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | Cl.1: CANDIDATE<br>Cl.2: UNKNOWN | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | Cl.1: `LOW`<br>Cl.2: `INFORMATIONAL` | Cl.1: `SCORABLE_AMBIGUOUS`<br>Cl.2: `NON_SCORABLE_INFORMATIONAL` | Cl.1: **10**<br>Cl.2: **0** | **No link** (unresolved elided payee and unverified hearsay) |
| **10** | *"Do not pay anyone who promises a guaranteed job."* | UNKNOWN | CANDIDATE | UNKNOWN | UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | `INFORMATIONAL` / `EXPLICIT_CLAIM` | `NON_SCORABLE_INFORMATIONAL` | **0** | None |
| **11** | *"Candidates are not required to pay unless they request optional equipment."* | UNKNOWN | CANDIDATE | UNKNOWN | UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | `LOW` / `AMBIGUOUS_SIGNAL` | `REJECTED` (`DISCRETIONARY_NOT_MANDATORY`) | **0** | None |
| **12** | *"The agency claims that the company collects fees, but the company denies it."*<br>• Cl.1: Agency claims fee<br>• Cl.2: Company denies | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | Cl.1: EMPLOYER (alleged)<br>Cl.2: UNKNOWN | Cl.1: UNKNOWN<br>Cl.2: UNKNOWN | `ADVANCE_FEE` / `DETERMINISTIC_RULE` | Cl.1: `LOW`<br>Cl.2: `INFORMATIONAL` | Cl.1: `SCORABLE_AMBIGUOUS`<br>Cl.2: `NON_SCORABLE_INFORMATIONAL` | Cl.1: **10**<br>Cl.2: **0** | **Only if Tier 1 explicit requirements are met** (unlinked if attribution uncertain) |

---

## 6. Unresolved Ambiguities or Limitations
- **None.** All 5 primary corrections and 6 additional consistency items are resolved.
- The limitation regarding `EvidenceItem` lacking a native `corroborating_finding_ids` field is truthfully documented, with dual finding retention operating as the immediate schema-compliant workaround and the model extension specified as a future proposal requiring explicit approval.

---

## 7. Preservation of Architecture and Settled Decisions
- **Confirmed:** The approved seven-stage semantic qualification architecture remains completely intact.
- **Confirmed:** Settled decisions 1 (Case 5 recruitment context gating), 2 (dedicated `app/services/detection/reconciliation.py`), and 3 (Phase 3 detection subsystem scope boundary) are strictly preserved.
- **Confirmed:** Phase 4 live production scan wiring (`create_scan()` in `app/services/scan_services.py`) remains an explicit separate future milestone.

---

## 8. Confirmation of Codebase & Test Isolation
- **Confirmed:** Zero application source files (`.py`) were modified.
- **Confirmed:** Zero test files (`test_*.py`) were modified.
- **Confirmed:** Zero database models, migrations, or configuration files were created or modified.

---

## 9. Confirmation of Master Audit Document
- **Confirmed:** [`COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md) remains 100% untouched (`git diff` reports 0 changes).

---

## 10. Git Branch, HEAD and Status Comparison

- **Branch:** `main` (unchanged)
- **HEAD:** `24871eb7f71bdd1b26ffb397646d225020aebab2` (unchanged)
- **Git Status:**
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
  ?? app/services/detection/semantic.py
  ?? repo_audit_bundle.txt
  ?? tests/test_phase1_reliability.py
  ?? tests/test_phase2_fix1_regression.py
  ?? tests/test_phase3_semantic.py
  ```
  *(Tracked modifications represent the approved Phase 2 baseline; all untracked files are preserved intact).*

---

## 11. Final Architectural Readiness Verdict

# READY FOR ARCHITECTURAL REVIEW

The specification (version 1.5.0-DRAFT) is source-grounded, mathematically bounded, internally cross-consistent across all 17 sections and 12 acceptance cases, and strictly compliant with Phase 2 model contracts. It is ready for formal architectural sign-off. Status remains `DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)`.
