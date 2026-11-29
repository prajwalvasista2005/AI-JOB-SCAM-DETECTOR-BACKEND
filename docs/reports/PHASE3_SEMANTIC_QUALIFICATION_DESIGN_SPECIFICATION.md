# PHASE 3 — SEMANTIC QUALIFICATION TECHNICAL DESIGN SPECIFICATION (FIX 2)

**Document Version:** 1.6.0-DRAFT  
**Author:** Antigravity (Google DeepMind Pair Programming Assistant)  
**Date:** 2026-11-03  
**Status:** DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)  
**Target Subsystem:** `app.services.detection` (Semantic Qualification & Multi-Engine Reconciliation)  
**Baseline Git Commit:** `24871eb7f71bdd1b26ffb397646d225020aebab2`  

---

## Revision History

| Version | Date | Author | Summary of Changes |
|:---:|:---:|:---:|:---|
| `1.0.0-DRAFT` | 2026-11-03 | Antigravity | Initial Phase 3 technical specification based on prototype readiness audit. |
| `1.1.0-DRAFT` | 2026-11-03 | Antigravity | Production call graph verification; predicate role separation; epistemic framing decoupling; Phase 2 contradiction preservation. |
| `1.2.0-DRAFT` | 2026-11-03 | Antigravity | Initial architectural alignment: conservative reconciliation principles, adapter identifier contract, syntactic contiguity, and resolution of three design decisions. |
| `1.3.0-DRAFT` | 2026-11-03 | Antigravity | Model contract fidelity (`ScamCategory`); initial attribution and scoring corrections for Cases 3, 4, 12; initial structured provenance proposal. |
| `1.4.0-DRAFT` | 2026-11-03 | Antigravity | Collection actor refinement; declarative policy separation; Tier 3 statutory fee vs voluntary payment distinction; truthful verification matrix; Step 3.7 subsystem boundary. |
| `1.5.0-DRAFT` | 2026-11-03 | Antigravity | Final rigorous semantic, attribution, scoring & provenance alignment: Case 8 payment role rectification, negated collection actor separation, complete Phase 2 Branch B2 contracts, Case 7 predicate splitting, and truthful dual-provenance claims. |
| `1.6.0-DRAFT` | 2026-11-04 | Antigravity | **Scoring Policy, Canonical Pipeline Architecture, Reconciliation Integrity & Final Architectural Alignment:**<br>1. *Canonical Subsystem Pipeline Sequence:* Unified execution order: Stage 1 (Regex) + Stage 2 (Semantic Engine) $\rightarrow$ Stage 3 (Quotation Validation) $\rightarrow$ Stage 4 (Engine Reconciliation) $\rightarrow$ Stage 5 (Contradiction Graph) $\rightarrow$ Stage 6 (Scoring).<br>2. *Reconciliation Invariants & Acceptance Criteria (Correction D):* Established seven explicit reconciliation provenance acceptance criteria in Sections 10.5 and 15 (caller object immutability, capture-before-transformation, structured corroboration consistency, no independent finding suppression, single effective score, conflict preservation, metadata consistency).<br>3. *Case 8.2 Eligibility Unification (Correction A):* Eliminated alternative discretionary rejection; unified Case 8.2 as `NON_SCORABLE_INFORMATIONAL` (`rejection_reason = None`, weight = 0), matching acceptance matrix while preserving Case 7.2 and 11 rejection policies.<br>4. *Phase 2 Invariant Separation (Correction B):* Section 13 strictly separates existing, historically verified Phase 1/2 runtime invariants from proposed Phase 3 design requirements and enforcement mechanisms.<br>5. *Evidence-Proportionate Final Readiness Verdict (Correction C):* Bounded Section 17 to proposed architecture status; eliminated claims of mathematical proof or implementation completion; set status to `DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)`.<br>6. *Universal Context-Gating Invariant:* Document-level co-occurrence is strictly insufficient for both Case 5B and Case 9B; requires demonstrable link connecting payment to recruitment.<br>7. *Complete Acceptance Matrix:* Fully decomposed all 12 cases into 20 individual predicate rows across all 19 required dimensions.<br>8. *Precise Quotation Validation Terminology:* Clarified that coordinate validation establishes textual span integrity without authenticating real-world truth or source legitimacy. |
---

## 1. Executive Summary

Phase 2 (Fix 1 — Preservation and Regression Corrections) successfully established fail-closed candidate provenance, ReDoS-bounded regexes, exact Unicode slice preservation, action-linked attribution (Tiers 1, 2, 5), and symmetric Five-Tier contradiction reconciliation across 202 passing backend tests and 41 targeted regression tests.

The formal Phase 3 Prototype Readiness Audit concluded with the verdict **PARTIALLY READY — SPECIFIC GAPS REMAIN**. The audit confirmed that while the existing exploratory prototype (`app/services/detection/semantic.py`) possesses verified implementations of multi-script tokenization, sub-clause partitioning, competing-object binding, and category-preserving safety advisories (21 passing tests), specific logical, attribution, scoring, and provenance contracts required rigorous correction.

This Technical Design Specification defines the **Fix 2 Semantic Qualification Layer (Revision 1.6)**. It establishes an auditable, fail-closed semantic qualification and multi-engine reconciliation framework grounded in the actual source code of the repository:
1. **Strictly Decoupled Role Dimensions:** Differentiates payment instruction sources, action performers, explicit collection actors, ultimate payment recipients, reporting sources, and claim subjects, preventing false recipient or collection inferences.
2. **Negated Collection Separation:** Entities associated with negated collection predicates (*"does not charge"*) are strictly separated from positive collection actors; when no collection occurs, `collection_actor = UNKNOWN`.
3. **Conservative Advance-Fee Scoring Policy (Corrections A, B, C):**
   - *Third-Party Collection Assertions (Case 3 Cl. 2):* Mere mention that an agency collects a fee without a candidate-directed payment demand or recruitment obligation is classified as non-scorable contextual/informational evidence (`CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, active weight = **0**).
   - *Unverified Collection Allegations (Case 12 Cl. 1):* Unverified third-party hearsay allegations (*"agency claims company collects fees"*) without a candidate-facing payment requirement do not constitute advance-fee risks (`CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, active weight = **0**).
   - *Voluntary Statutory Fee Mentions (Case 8 Cl. 2):* A statutory examination fee label alone without evidence of recruitment obligation or fraudulent solicitation carries zero risk (`CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, active weight = **0**). Tier 3 contradiction immunity in `quotation.py` is preserved: if an advance-fee finding is independently established elsewhere, employer disclaimers do not negate statutory fees, but benign fee mentions alone carry zero active weight.
4. **Complete Phase 2 Scoring Contracts:** Every candidate explicitly specifies all five required model fields (`category`, `source`, `severity`, `status`, `eligibility`) to strictly satisfy `models.py` Branch B2 or rejection validation. Case 5 is explicitly separated into 5A (`REJECTED`, `RejectionReason.NO_RECRUITMENT_CONTEXT`, weight 0) and 5B (`SCORABLE_AMBIGUOUS`, weight 10).
5. **Rigorous Evidence-Source Grounding (Correction D):** Justifies `DetectionSource.DETERMINISTIC_RULE` as the technical generating engine architecture of the local deterministic parser, distinguishing technical generation from epistemic claim reliability and documenting current enum limitations.
6. **Conservative Multi-Engine Reconciliation & Truthful Provenance:** Regex and semantic engines retain independent findings initially. Dual retention is truthfully described as an anti-double-counting workaround under current schema limitations, while formalizing a proposed future model extension (`corroborating_finding_ids`) requiring approval.
7. **Clear Milestone Boundaries:** Phase 3 integrates semantic qualification strictly within the advanced detection subsystem (`app/services/detection/`). Live production wiring of `create_scan()` in `app/services/scan_services.py` is reserved exclusively for Phase 4.

---

## 2. Architecture Baseline & Production Call Graph Verification

### 2.1 Live Production Pipeline vs. Advanced Detection Subsystem

#### Disambiguation of Subsystem Pipeline Stages vs. Internal Semantic Engine Stages
To prevent confusion between system-level architecture and component internals, this specification explicitly establishes two separate stage frameworks and enforces **one canonical execution order**:

1. **Subsystem Architecture Pipeline Stages (The 6 Canonical High-Level Stages of `app/services/detection/`):**
   - **Subsystem Stage 1:** Deterministic Regex Pattern Matching (`patterns.py: DETECTION_PATTERNS`)
   - **Subsystem Stage 2:** Semantic Qualification Engine (`semantic.py: analyze_semantic_context()`, via internal Stages 1–7)
   - **Subsystem Stage 3:** Unified Quotation & Span Validation (`quotation.py: validate_evidence_quotation()`)
   - **Subsystem Stage 4:** Multi-Engine Reconciliation (`reconciliation.py: reconcile_detection_engines()`)
   - **Subsystem Stage 5:** Five-Tier Contradiction Graph Resolution (`quotation.py: reconcile_contradictions()`)
   - **Subsystem Stage 6:** Multi-Category Scoring & Provenance Gate (`scoring.py: calculate_evidence_score()`)

2. **Internal Semantic Engine Stages (The 7 Internal Stages of `semantic.py`):**
   - **Internal Stage 1:** Multi-Script Tokenization & Lexical Tagging (`tokenize_and_tag()`)
   - **Internal Stage 2:** Sub-Clause Partitioning & Sentence Scoping (`partition_subclauses()`)
   - **Internal Stage 3:** Epistemic Framing & Stance Analysis (`identify_epistemic_frame()`)
   - **Internal Stage 4:** Predicate-Level Association & Role Binding (`associate_tokens_scoped()`)
   - **Internal Stage 5:** Pure Semantic Qualification (`qualify_semantic_association()`)
   - **Internal Stage 6:** Hardened SemanticEvidenceAdapter (`SemanticEvidenceAdapter.adapt()`)
   - **Internal Stage 7:** Candidate Emission & Handover to Subsystem Stage 3 (Quotation Validation)

#### Canonical Pipeline Execution Order & Placement Rationale for Quotation Validation:
A core architectural invariant is that **Quotation Validation (Subsystem Stage 3) MUST execute strictly before Multi-Engine Reconciliation (Subsystem Stage 4)**:
1. **Candidate Verification Requirement:** Subsystem Stage 1 (Regex) and Subsystem Stage 2 (Semantic Adapter) both generate candidate `EvidenceItem` instances containing raw character coordinates `[start_pos, end_pos]` and `matched_text`.
2. **Preventing Propagation of Corrupted Evidence:** Multi-engine reconciliation calculates spatial span overlap (`[start, end]`), coordinate clustering, and cross-engine corroboration. If unvalidated candidate items were fed into reconciliation, malformed offsets, out-of-bounds coordinates, or text-slice mismatches could corrupt overlap calculations, synthesize bogus corroborations, or trigger invalid deduplication.
3. **Proposed Reconciliation Input Invariant:** The Phase 3 pipeline must pass candidate evidence through `validate_evidence_quotation()` before reconciliation. Only candidates that pass quotation and bounds validation may enter the reconciliation stage. This is a mandatory implementation and testing requirement, not a claim of verified Phase 3 runtime behavior.

> [!NOTE]
> **Scope of Quotation Validation vs. Semantic Interpretation:**
> Quotation validation establishes strictly **textual and coordinate integrity**:
> 1. Valid character offsets within document boundaries (`0 <= start_pos < end_pos <= len(raw_content)`).
> 2. Exact verbatim correspondence between candidate `matched_text` and the original text slice (`raw_content[start_pos:end_pos]`).
> 3. Discarding or fail-closed rejection of malformed, shifted, or out-of-bounds quotations.
>
> Quotation validation does **NOT** establish:
> - The factual truth or real-world accuracy of statements made in the job posting.
> - The authenticity, legitimacy, or identity of the speaker, author, recruiter, or employer.
> - The correctness of the semantic engine's interpretation, modality classification, or role binding.
> - The legitimacy or fraudulence of the hiring organization.
> Textual span verification confirms what was typed in the posting text; it does not authenticate real-world facts or validate semantic interpretations.

```mermaid
flowchart TD
    subgraph LivePath["1. Current Live Production Scan Route (POST /scan/)"]
        ClientReq["HTTP Client POST /scan/"] --> ScanRouter["app/routers/scan.py: create_scan_endpoint() (L19-L32)"]
        ScanRouter --> CreateScan["app/services/scan_services.py: create_scan() (L223-L330)"]
        CreateScan --> LegacyRules["app/services/scan_services.py: calculate_risk_score() (L100-L115)"]
        LegacyRules --> LegacyDict["SCAM_PATTERNS dictionary (L29-L35: 5 basic phrases)"]
        CreateScan --> GeminiCall["app/services/gemini_service.py: analyze_job_content() (L267)"]
        GeminiCall --> LegacyReconcile["app/services/scan_services.py: reconcile_scan_findings() (L188-L220)"]
        LegacyReconcile --> DBStore["SQLAlchemy Scan Record (L318-L328)"]
    end

    subgraph AdvancedSubsystem["2. Existing Advanced Phase 2 Detection Subsystem (Verified in Tests)"]
        SubsystemEntry["app/services/detection/service.py: analyze_job_posting()"]
        SubsystemEntry --> SubStage1["Subsystem Stage 1: patterns.py (DETECTION_PATTERNS)"]
        SubStage1 --> SubStage3Old["Subsystem Stage 3: quotation.py (validate_evidence_quotation)"]
        SubStage3Old --> SubStage5Old["Subsystem Stage 5: quotation.py (reconcile_contradictions - Five-Tier)"]
        SubStage5Old --> SubStage6Old["Subsystem Stage 6: scoring.py (calculate_evidence_score)"]
    end

    subgraph Phase3Target["3. Proposed Phase 3 Detection Architecture (Within Advanced Subsystem)"]
        SubsystemEntryP3["app/services/detection/service.py: analyze_job_posting()"]
        SubsystemEntryP3 --> SubStage1P3["Subsystem Stage 1: Regex Pattern Matching (patterns.py)"]
        SubsystemEntryP3 --> SubStage2P3["Subsystem Stage 2: Semantic Engine (semantic.py - 7 Internal Stages)"]
        SubStage1P3 --> RawRegexItems["Raw Regex Candidate Items"]
        SubStage2P3 --> RawSemanticItems["Raw Semantic Candidate Items"]
        RawRegexItems --> SubStage3P3["Subsystem Stage 3: Unified Quotation Validation (quotation.py)"]
        RawSemanticItems --> SubStage3P3
        SubStage3P3 --> ValidatedItems["Validated & Bounds-Verified EvidenceItems"]
        ValidatedItems --> SubStage4P3["Subsystem Stage 4: Engine Reconciliation (reconciliation.py)"]
        SubStage4P3 --> SubStage5P3["Subsystem Stage 5: Contradiction Graph (quotation.py)"]
        SubStage5P3 --> SubStage6P3["Subsystem Stage 6: Scoring & Provenance Gate (scoring.py)"]
    end

    subgraph FuturePhase4["4. Future Production Scan Integration (Phase 4 Milestone)"]
        CreateScanFuture["app/services/scan_services.py: create_scan()"] -.-> SubsystemEntryP3
    end
```

### 2.2 Exact Source Inspection Evidence
1. **Live Scan Route ([app/routers/scan.py](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/routers/scan.py#L19-L31)):**
   Line 26 directly invokes `create_scan(content=scan_request.content, user_id=current_user.id, db=db)` from `app.services.scan_services`.
2. **Legacy Rule Logic ([app/services/scan_services.py](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/scan_services.py#L29-L35)):**
   Lines 29–35 define the legacy `SCAM_PATTERNS` dictionary:
   ```python
   SCAM_PATTERNS: dict[str, int] = {
       "registration fee": 60,
       "guaranteed job": 25,
       "no interview": 20,
       "whatsapp only": 15,
       "urgent hiring": 10,
   }
   ```
   Lines 202–204 sum matching keys: `rule_score = min(sum(SCAM_PATTERNS[p] for p in matched_patterns), 100)`.
3. **Advanced Detection Subsystem ([app/services/detection/](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/)):**
   Contains the verified Multi-Category Anchor Exclusion engine, model provenance validation, and Five-Tier contradiction framework. This subsystem is exercised by `tests/test_backend.py` (`TestStage1CoreDetection`, lines 180–310) and targeted suites (`test_phase1_reliability.py`, `test_phase2_fix1_regression.py`), but has not yet replaced `SCAM_PATTERNS` in `create_scan()`.
4. **Integration Location for Phase 3:**
   Phase 3 semantic qualification operates strictly as an internal component of `app/services/detection/`. Production wiring of `create_scan()` to invoke the advanced detection package is an explicit, separate milestone (Phase 4) and is not bundled into Phase 3.

---

## 3. Problem Statement & Failure Analysis

The Phase 3 audit verified that the existing prototype (`semantic.py`) exhibits concrete failure modes that must be corrected:

1. **Epistemic Inversion:** In *"Scammers ask candidates to pay registration fees"*, the absence of reported-speech framing causes the prototype to extract `candidates` as subject and classify the statement as an active `SCORABLE_ACTIVE` finding against the posting.
2. **Collection Actor & Recipient Conflation:** In sentences like *"Our company does not charge candidates, but the agency collects a fee"*, the prototype lacks an explicit representation for collection actors, conflating collection with ultimate payment receipt.
3. **Elided Object Blindspot:** When payment verbs lack an explicit noun anchor from `TAG_FEE_NOUN` (*"Candidates must pay the agency"*), the association engine halts, emitting zero candidates.
4. **Over-Scoring of Descriptive Mentions (v1.5 Defect):** Previous drafts assigned 10 risk points (`SCORABLE_AMBIGUOUS`) to mere third-party collection mentions (Case 3 Cl. 2), unverified hearsay allegations (Case 12 Cl. 1), and voluntary statutory fee notices (Case 8 Cl. 2), even though none established a candidate-directed recruitment payment demand.
5. **Aggressive Reconciliation Overwrite:** Previous drafts allowed semantic interpretation to override, downgrade, or discard regex findings based on span overlap alone, threatening evidence preservation and test stability.
6. **Unsupported Contradiction Links:** Previous drafts linked employer directives with unknown payees to company disclaimers, violating Phase 2 Five-Tier attribution rules.

---

## 4. Proposed Semantic Architecture (Fix 2 Revision 1.6)

Revision 1.6 establishes a decoupled, multi-stage semantic qualification engine within `app/services/detection/`:

```mermaid
flowchart TD
    RawContent["Raw Document Text / TextSegment"] --> IntStage1["Internal Stage 1: Multi-Script Tokenization & Lexical Tagging"]
    IntStage1 --> Tokens["Token Stream (exact raw character offsets)"]
    Tokens --> IntStage2["Internal Stage 2: Sub-Clause Partitioning & Sentence Scoping"]
    IntStage2 --> Subclauses["Isolated Sub-Clause Token Sequences"]
    Subclauses --> IntStage3["Internal Stage 3: Epistemic Framing & Stance Analysis"]
    IntStage3 --> FramedClauses["Framed Clauses (Direct, Warning, Reported Claim, Denial, Descriptive)"]
    FramedClauses --> IntStage4["Internal Stage 4: Predicate-Level Association & Role Binding"]
    IntStage4 --> Predicates["Predicate Associations (instruction_source, collection_actor, payment_recipient...)"]
    Predicates --> IntStage5["Internal Stage 5: Pure Semantic Qualification (Decoupled Rules)"]
    IntStage5 --> Decisions["QualificationDecisions (Active, Ambiguous, Advisory, Rejected)"]
    Decisions --> IntStage6["Internal Stage 6: Hardened SemanticEvidenceAdapter"]
    IntStage6 --> SemanticEvidence["Semantic EvidenceItem Instances (Current Schema)"]
    SemanticEvidence --> IntStage7["Internal Stage 7: Candidate Emission (Handover to Subsystem Stage 3)"]
    IntStage7 --> ValidStage["Subsystem Stage 3: Unified Quotation & Span Validation"]
    SubsystemRegex["Subsystem Stage 1 Regex Candidate Instances"] --> ValidStage
    ValidStage --> ReconcilerStage["Subsystem Stage 4: Multi-Engine Reconciliation (reconciliation.py)"]
    ReconcilerStage --> ReconciledEvidence["Dual-Preserved Reconciled Evidence List (Structured ReconciliationResult)"]
```

---

## 5. Predicate-Level Role Attribution Design

### 5.1 Eight-Dimensional Role Taxonomy
Actions are represented as independent predicate associations. Coarse, single-actor representations are replaced with eight distinct role dimensions:

```python
class ActorRole(str, Enum):
    CANDIDATE = "CANDIDATE"          # Job applicant / job seeker
    EMPLOYER = "EMPLOYER"            # Official hiring company / HR / organization
    RECRUITER = "RECRUITER"          # Individual recruiter / talent representative
    AGENCY = "AGENCY"                # Third-party staffing firm / placement agency
    GOVERNMENT = "GOVERNMENT"        # Public examination body / licensing authority
    SCAMMER = "SCAMMER"              # Fraudster / imposter
    THIRD_PARTY = "THIRD_PARTY"      # Unaffiliated third party / external individual
    UNKNOWN = "UNKNOWN"              # Unspecified / unattributed entity (conservative default)
```

### 5.2 Rigorous Role Definitions per Predicate (Corrections A & B)
To eliminate role conflation, the eight predicate roles are defined with strict semantic boundaries:
1. `instruction_source`: Entity originating or issuing a directive, instruction, or demand (e.g. who says, asks, or orders an action). If an entity merely asserts a declarative fact, reports a third-party claim, or issues a denial, it is **not** an instruction source.
2. `action_performer`: Entity designated or expected to perform the action (e.g. who pays, submits, or registers).
3. `collection_actor`: Entity explicitly stated to collect, receive through collection, or operate the collection mechanism (e.g. *"the agency collects"*). It does **not** include entities that merely demand payment without collecting, nor does it include payees who do not actively collect. **Critical Rule (Correction B):** When a collection predicate is negated (*"does not charge"*, *"does not require"*), no collection takes place; therefore, `collection_actor = ActorRole.UNKNOWN`.
4. `payment_recipient`: Entity explicitly identified as the destination or ultimate recipient of the funds in a financial transaction (e.g. *"pay the agency"* $\rightarrow$ `payment_recipient = AGENCY`). It is **never** inferred from the instruction source, fee label, or collection actor without explicit grammatical evidence.
5. `affected_patient`: Entity directly impacted by an action (e.g. candidates in *"charges candidates"*).
6. `information_recipient`: Entity receiving credentials, OTPs, or personal documents.
7. `reporting_source`: Entity asserting or reporting a claim in indirect or reported speech (e.g. *"The recruiter said that..."*).
8. `claim_subject`: Entity or predicate that a reported claim concerns (e.g. *"the company"* in *"claims the company collects fees"*).

### 5.3 Non-Inference Rules (Attribution Invariants)
1. **Instruction Source $\neq$ Payment Recipient:** An entity issuing an instruction (*"Our company asks candidates to pay a fee"*) is **not** automatically the payment recipient.
2. **Instruction Source $\neq$ Collection Actor:** An entity requesting payment (*"Scammers ask candidates to pay"*) is **not** automatically the collection actor.
3. **Payment Payee $\neq$ Collection Actor:** Grammatically identifying a payee (*"pay the agency"*) does **not** prove that the payee operates the collection mechanism; `collection_actor` remains `UNKNOWN`.
4. **Fee Label $\neq$ Recipient or Collector:** A descriptive fee label (*"government examination fee"*) identifies the nature/category of the fee, but does **not** establish that the government operates the collection mechanism or receives the funds directly; `collection_actor = UNKNOWN`, `payment_recipient = UNKNOWN`.
5. **Collection Actor $\neq$ Payment Recipient:** An entity collecting money (*"the agency collects a fee"*) is **not** automatically the ultimate beneficiary or recipient of the funds.
6. **Collection Actor $\neq$ Candidate Payment:** Stating that an entity collects a fee does **not** prove that candidates paid, were demanded to pay, or are required to pay; `action_performer` remains `UNKNOWN`.
7. **Entity Collecting Fee $\neq$ Advance-Fee Scam Signal (Correction A):** An entity collecting a fee is not equivalent to a candidate-directed payment demand, nor does it prove recruitment fraud.
8. **Alleged Collection Role $\neq$ Verified Collection Event (Correction B):** An entity reported to collect fees in indirect hearsay (*"claims the company collects"*) is an alleged role within a claim, not a verified factual collection event.
9. **Negated Collection $\neq$ Collection Actor:** When an employer is stated *not* to charge candidates, the employer is associated with a negated predicate, but is **not** a collection actor; `collection_actor = UNKNOWN`.
10. **Reporting Source $\neq$ Instruction Source:** An entity reporting a claim (*"The recruiter said that candidates must pay"*) is the `reporting_source`; it must **not** become the `instruction_source` of the reported payment demand.
11. **Declarative Statement $\neq$ Instruction:** An entity making a declarative policy statement (*"Our company does not charge candidates"*) is asserting a policy, not issuing a candidate instruction.
12. **Denial Source $\neq$ Instruction Source:** An entity denying an allegation (*"the company denies it"*) is a denial source, not an instruction source.
13. **Default to UNKNOWN:** Whenever text lacks explicit textual attribution for a role, the role **must** remain `ActorRole.UNKNOWN`.

### 5.4 Multi-Predicate Decomposition & Role Separation Examples

#### Example 1: Multi-Predicate Coordination (Case 6)
Sentence:
> *"Our company asks candidates to submit documents and pay a registration fee."*

This sentence contains two distinct coordinated predicates that must be modeled independently:

##### Predicate 1: Document Submission
- **Action Verb:** `submit` (`TAG_CRED_VERB` / `TAG_SUBMIT_VERB`)
- **Action Object:** `documents` (`TAG_DOCUMENT_OBJ`)
- **`instruction_source`:** `ActorRole.EMPLOYER` (from `"Our company asks"`)
- **`action_performer`:** `ActorRole.CANDIDATE` (from `"candidates to submit"`)
- **`collection_actor`:** `ActorRole.UNKNOWN`
- **`payment_recipient`:** `ActorRole.UNKNOWN` (non-financial action)
- **`information_recipient`:** `ActorRole.EMPLOYER` (governed by employer instruction context)
- **`reporting_source`:** `ActorRole.UNKNOWN`
- **`claim_subject`:** `ActorRole.UNKNOWN`

##### Predicate 2: Fee Payment
- **Action Verb:** `pay` (`TAG_PAY_VERB`)
- **Action Object:** `registration fee` (`TAG_FEE_NOUN`)
- **`instruction_source`:** `ActorRole.EMPLOYER` (inherited from sentence-initial directive)
- **`action_performer`:** `ActorRole.CANDIDATE` (inherited candidate target)
- **`collection_actor`:** `ActorRole.UNKNOWN` (no collection mechanism stated)
- **`payment_recipient`:** `ActorRole.UNKNOWN` (**Crucial Invariant:** The employer originated the instruction, but the text does NOT say *"pay our company"*; recipient remains strictly `UNKNOWN`)
- **`information_recipient`:** `ActorRole.UNKNOWN`
- **`reporting_source`:** `ActorRole.UNKNOWN`
- **`claim_subject`:** `ActorRole.UNKNOWN`

**Attribution Invariant:** The employer is **never** assigned as the payment recipient merely because it originated the directive. Because `payment_recipient = UNKNOWN`, **no Tier 1 contradiction link is created** against a company disclaimer. It is qualified as an active payment demand with unverified payee (`SCORABLE_ACTIVE`, weight 65, Tier 5 unverified entity), preserving Phase 2 Five-Tier attribution rules.

#### Example 2: Declarative Policy vs. Third-Party Collection (Case 3 — Correction A)
Sentence:
> *"Our company does not charge candidates, but the agency collects a fee."*

This compound sentence is partitioned into two sub-clauses across the adversative conjunction `"but"`:

##### Clause 1: Employer Negated Charging Policy (Declarative)
- **Clause Text:** `"Our company does not charge candidates"`
- **Action Verb:** `charge` (`TAG_CHARGE_VERB`)
- **Negation:** Local bounded negation `not`
- **`instruction_source`:** `ActorRole.UNKNOWN` (declarative statement about employer practice; NOT an instruction issued to candidates)
- **`action_performer`:** `ActorRole.UNKNOWN`
- **`collection_actor`:** `ActorRole.UNKNOWN` (**Correction B:** The employer does not collect; no collection occurs, so collection actor is `UNKNOWN`. The employer is the subject of the negated predicate association)
- **`payment_recipient`:** `ActorRole.UNKNOWN`
- **`affected_patient`:** `ActorRole.CANDIDATE`
- **Modality / Polarity:** `NEGATED_ACTION` (negation of employer's charging action; strictly distinct from candidate obligation `NOT_REQUIRED`)
- **Epistemic Frame:** `EpistemicFrame.DESCRIPTIVE_FACT` (declarative policy assertion; NOT `DIRECT_INSTRUCTION`)
- **Classification:** `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, `status=EXPLICIT_CLAIM`, weight = 0 (`DISCLAIMER_COMPANY_NO_FEE`).

##### Clause 2: Agency Collection Statement (Declarative)
- **Clause Text:** `"the agency collects a fee"`
- **Action Verb:** `collect` (`TAG_COLLECT_VERB`)
- **`instruction_source`:** `ActorRole.UNKNOWN` (declarative assertion; no candidate instruction issued)
- **`action_performer`:** `ActorRole.UNKNOWN` (sentence does not state candidates pay; do not infer candidate action)
- **`collection_actor`:** `ActorRole.AGENCY` (agency is explicitly stated to collect)
- **`payment_recipient`:** `ActorRole.UNKNOWN` (agency collects, but text does not establish ultimate recipient)
- **`affected_patient`:** `ActorRole.UNKNOWN`
- **Modality / Polarity:** `DECLARATIVE` / `COLLECTION_ASSERTION`
- **Epistemic Frame:** `EpistemicFrame.DESCRIPTIVE_FACT`
- **Scoring Policy Analysis (Correction A):**
  The statement establishes that an agency collects a fee. However, it does **not** establish:
  1. That candidates are required to pay.
  2. That candidates are being asked or instructed to pay.
  3. That candidates actually pay.
  4. That the fee is connected to recruitment or job placement.
  5. That the fee is fraudulent or an advance-fee scam mechanism.
  The mere presence of a fee mention and an identified collection actor does **not** convert a descriptive assertion into a candidate-facing advance-fee scam risk. Scoring this clause at 10 points (as in v1.5) was an over-scoring error. The conservative detector policy mandates that without evidence of candidate-directed payment demand or recruitment obligation, this clause must contribute **zero risk points**.
- **Classification & Phase 2 Model Contract:**
  - `category`: `ScamCategory.ADVANCE_FEE`
  - `source`: `DetectionSource.DETERMINISTIC_RULE`
  - `severity`: `FindingSeverity.INFORMATIONAL`
  - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
  - `eligibility`: `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`
  - `effective_weight`: Strictly **0** (non-scorable informational advisory).
- **Contradiction Behavior:** Links to employer disclaimer **only** if the posting contains an explicit agency repudiation disclaimer (Tier 2A). If the disclaimer is generic company-only, it remains **unlinked** (Tier 2B), preserving independent evaluation without manufacturing an artificial contradiction link.

---

## 6. Decoupled Epistemic Framing and Stance Analysis

### 6.1 Epistemic Frame Taxonomy
Actor identity, predicate roles, and epistemic framing are orthogonal dimensions:

```python
class EpistemicFrame(str, Enum):
    DIRECT_INSTRUCTION = "DIRECT_INSTRUCTION"      # Direct instruction or requirement issued to applicant
    SCAM_WARNING = "SCAM_WARNING"                  # Explicit warning against fraud or scammers
    REPORTED_CLAIM = "REPORTED_CLAIM"              # Assertion reported from a third party or hearsay
    DENIAL_REPUDIATION = "DENIAL_REPUDIATION"      # Explicit denial or refutation of an action
    DESCRIPTIVE_FACT = "DESCRIPTIVE_FACT"          # Non-directive descriptive or factual policy statement
    HYPOTHETICAL = "HYPOTHETICAL"                  # Conditional or hypothetical scenario
    UNKNOWN = "UNKNOWN"                            # Ambiguous framing (conservative default)
```

### 6.2 Complete PredicateAssociation Class Diagram

```mermaid
classDiagram
    class PredicateAssociation {
        +Token governing_verb
        +Token anchor_noun
        +ActorRole instruction_source
        +ActorRole action_performer
        +ActorRole collection_actor
        +ActorRole payment_recipient
        +ActorRole affected_patient
        +ActorRole information_recipient
        +ActorRole reporting_source
        +ActorRole claim_subject
        +EpistemicFrame epistemic_frame
        +ModalityType modality
    }
    class ActorRole {
        <<enumeration>>
        CANDIDATE
        EMPLOYER
        RECRUITER
        AGENCY
        GOVERNMENT
        SCAMMER
        THIRD_PARTY
        UNKNOWN
    }
    class EpistemicFrame {
        <<enumeration>>
        DIRECT_INSTRUCTION
        SCAM_WARNING
        REPORTED_CLAIM
        DENIAL_REPUDIATION
        DESCRIPTIVE_FACT
        HYPOTHETICAL
        UNKNOWN
    }
    PredicateAssociation --> ActorRole : roles
    PredicateAssociation --> EpistemicFrame : stance
```

#### Rule 1: A `SCAMMER` actor does NOT automatically imply `SCAM_WARNING` (Case 4)
- **Sentence:** *"Scammers ask candidates to pay registration fees."*
- **Analysis:**
  - `instruction_source`: `ActorRole.SCAMMER`
  - `action_performer`: `ActorRole.CANDIDATE`
  - `collection_actor`: `ActorRole.UNKNOWN` (demanding payment $\neq$ collecting payment)
  - `payment_recipient`: `ActorRole.UNKNOWN` (demanding payment $\neq$ receiving payment)
  - `reporting_source`: `ActorRole.UNKNOWN`
  - `claim_subject`: `ActorRole.UNKNOWN`
  - `epistemic_frame`: In an isolated sentence lacking explicit warning markers (`"Beware"`, `"Warning"`, `"alert"`), this sentence does **not** possess explicit warning semantics. It is classified conservatively as `EpistemicFrame.UNKNOWN` or `EpistemicFrame.DESCRIPTIVE_FACT`.
  - **Eligibility:** Because the instruction source is an external fraudster and not the employer, it cannot constitute an active recruitment demand against the job posting. It is qualified as `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` (`status=EXPLICIT_CLAIM`, active weight = **0**).

#### Rule 2: Explicit Warning Framing Governs Entire Sub-Clause (Case 10)
- **Sentence:** *"Do not pay anyone who promises a guaranteed job."*
  - Prohibition Marker: `"Do not pay"` $\rightarrow$ `ModalityType.PROHIBITED`.
  - Stance: Direct warning against fraudulent offers $\rightarrow$ `EpistemicFrame.SCAM_WARNING`.
  - Payee Target: Hypothetical third party promising guaranteed jobs (`payment_recipient = UNKNOWN`, `collection_actor = UNKNOWN`).
  - Eligibility: `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` (`ADVISORY_GENERAL_NO_FEE`). Active weight: **0**.

#### Rule 3: Third-Party Reports and Denials Decoupled from Instruction Sources (Cases 9 & 12 — Correction B)
- **Case 9 Sentence:** *"The recruiter said that candidates must pay, but the company denies authorizing it."*
  - Clause 1: Reporting verb `"said"` $\rightarrow$ `EpistemicFrame.REPORTED_CLAIM`.
    - `reporting_source`: `ActorRole.RECRUITER`
    - `instruction_source`: `ActorRole.UNKNOWN` (the recruiter is the reporting source; the sentence does not establish who authored or issued the payment instruction).
    - `action_performer`: `ActorRole.CANDIDATE` (candidates designated as the party obliged to pay).
    - `collection_actor`: `ActorRole.UNKNOWN` (no collection entity stated).
    - `payment_recipient`: `ActorRole.UNKNOWN` (payee is unstated).
    - **Linguistic & Semantic Reality:** Clause 1 describes a **reported candidate-directed payment obligation with unknown payment purpose and recipient**. The payment object, fee purpose, recipient, and collection entity are completely unstated.
    - **Formally Separated Conditional Contracts (Case 9A vs. Case 9B):**
      - *Case 9A (Isolated Directive without Demonstrable Recruitment Connection):* If the sentence appears in isolation, or if the text exhibits only loose document-level co-occurrence (e.g., an unrelated job posting or generic interview reference elsewhere) without a demonstrable connection tying the payment obligation to the recruitment process, the elided directive cannot be verified as an employment-related fee. Evaluated as `CandidateEligibility.REJECTED` (`RejectionReason.NO_RECRUITMENT_CONTEXT`), effective weight = **0**.
      - *Case 9B (Directive Demonstrably Connected to Recruitment Process):* Mere document-level co-occurrence (e.g., an unrelated job posting or generic interview reference elsewhere) is strictly insufficient. Case 9B requires a demonstrable, explicit connection between the reported payment directive and the recruitment process (e.g., payment is an explicit condition or prerequisite for application processing, interview advancement, placement, or hiring). Only when this contextual connection is demonstrably established does the reported directive qualify under Phase 2 Branch B2: `category=ScamCategory.ADVANCE_FEE`, `source=DetectionSource.DETERMINISTIC_RULE`, `severity=FindingSeverity.LOW`, `status=FindingStatus.AMBIGUOUS_SIGNAL`, `eligibility=CandidateEligibility.SCORABLE_AMBIGUOUS`, `rejection_reason=None`, effective weight = **10** (strictly capped at LOW). If the recruitment connection cannot be proven, the engine fails closed to Case 9A (`REJECTED`, weight 0).
  - Clause 2: Denial verb `"denies"` $\rightarrow$ `EpistemicFrame.DENIAL_REPUDIATION`.
    - Denial Subject: `ActorRole.EMPLOYER` (denying entity; NOT an `instruction_source`).
    - `claim_subject`: `ActorRole.RECRUITER` / authorization.
    - **Epistemic Invariant:** An employer denial does not prove that an instruction was or was not issued/authorized; it records a contested repudiation.
    - Eligibility: `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, weight = **0**.
- **Case 12 Sentence:** *"The agency claims that the company collects fees, but the company denies it."*
  - Clause 1: Reporting verb `"claims"` $\rightarrow$ `EpistemicFrame.REPORTED_CLAIM`.
    - `reporting_source`: `ActorRole.AGENCY`
    - `instruction_source`: `ActorRole.UNKNOWN` (agency is reporting an allegation; NOT instructing candidates or anyone else)
    - `claim_subject`: `ActorRole.EMPLOYER`
    - `collection_actor`: `ActorRole.EMPLOYER` (alleged, unverified)
      > [!IMPORTANT]
      > **Alleged vs. Verified Collection (Correction B & Consistency Item B):**
      > Modeling `collection_actor = EMPLOYER (alleged)` records the syntactic entity alleged to collect within the reported claim. It is **not** an established factual collection event. The epistemic frame `REPORTED_CLAIM` governs this predicate, explicitly documenting that the collection activity is an unverified, disputed third-party assertion.
    - `action_performer`: `ActorRole.UNKNOWN` (no candidate payment established)
    - `payment_recipient`: `ActorRole.UNKNOWN`
    - **Scoring Policy Analysis (Correction B):**
      This clause is an unverified hearsay allegation by a third party (agency) concerning employer fee collection, paired with an employer denial in Clause 2. Critically:
      1. It does not establish that candidates are demanded or required to pay.
      2. It does not establish candidate payment.
      3. It does not verify that collection actually occurs.
      4. An employer denial does not prove the allegation is false, nor does an allegation prove collection occurred.
      Treating an unverified, disputed third-party allegation as a scorable advance-fee risk signal (10 points in v1.5) was an over-scoring error. Under conservative detector policy, unverified hearsay allegations without candidate-directed recruitment payment directives must be retained as non-scorable contextual/informational evidence contributing **zero risk points**.
    - **Provenance & Eligibility:**
      - `category`: `ScamCategory.ADVANCE_FEE`
      - `source`: `DetectionSource.DETERMINISTIC_RULE`
      - `severity`: `FindingSeverity.INFORMATIONAL`
      - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
      - `eligibility`: `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`
      - `effective_weight`: **0**.
  - Clause 2: Denial verb `"denies"` $\rightarrow$ `EpistemicFrame.DENIAL_REPUDIATION`.
    - Denial Subject: `ActorRole.EMPLOYER` (denying entity; NOT an `instruction_source`).
    - Eligibility: `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, weight = 0.
  - **Contradiction Behavior:** A denial is not proof that an allegation is false, and an allegation is not proof that collection occurred. A direct contradiction link is created **only** if the employer denial satisfies `COMPANY_FEE_DISCLAIMER_RE` and the agency claim satisfies explicit employer attribution under Tier 1. Otherwise, they remain **unlinked**, preserving the contested claim without manufacturing artificial contradiction edges.

---

### 6.3 Deep Dive Comparison: Case 9 (Conditionally Scorable Reported Directive with Unknown Object) vs. Case 12 (Non-Scorable Entity Allegation)

A critical architectural and domain distinction is established between reported third-party candidate directives (Case 9) and reported third-party entity allegations (Case 12):

#### 1. Case 9: Reported Candidate-Directed Payment Obligation (Conditional Context Qualification)
- **Sentence:** *"The recruiter said that candidates must pay, but the company denies authorizing it."*
- **Linguistic & Structural Analysis (Clause 1):**
  - Text: `"The recruiter said that candidates must pay"`
  - Reporting Frame: `EpistemicFrame.REPORTED_CLAIM` (via reporting verb `"said"`).
  - Reporting Source: `ActorRole.RECRUITER` (the party conveying the report).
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
- **Formally Separated Conditional Contracts:**

  ##### Case 9A: Isolated Directive (Without Demonstrable Recruitment Connection)
  When an elided reported payment directive appears in isolation, or where the surrounding text exhibits only loose document-level co-occurrence (e.g., an unrelated job posting or generic interview reference elsewhere) without a demonstrable connection linking the payment to the hiring process, the semantic engine cannot establish that the payment is a recruitment-related fee:
  - `category`: `ScamCategory.ADVANCE_FEE`
  - `source`: `DetectionSource.DETERMINISTIC_RULE`
  - `severity`: `FindingSeverity.LOW`
  - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
  - `eligibility`: `CandidateEligibility.REJECTED`
  - `rejection_reason`: `RejectionReason.NO_RECRUITMENT_CONTEXT` (verified exact enum member from `models.py: RejectionReason`)
  - `effective_weight`: Strictly **0** (fail-closed rejection).
  - Contradiction Linkage: None (rejected finding).

  ##### Case 9B: Directive Demonstrably Connected to Recruitment Process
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

#### 2. Case 12: Disputed Corporate Collection Allegation (Without Candidate Directive)
- **Sentence:** *"The agency claims that the company collects fees, but the company denies it."*
- **Linguistic Analysis (Clause 1):**
  - Text: `"The agency claims that the company collects fees"`
  - Reporting Frame: `EpistemicFrame.REPORTED_CLAIM` (via reporting verb `"claims"`).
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
  3. A disputed allegation regarding corporate billing or collection practices between entities does not constitute an advance-fee scam signal against the job seeker.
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

## 7. Modality, Obligation Polarity, and Conditional Logic

### 7.1 Modality and Obligation Taxonomy
To prevent conflation of prohibitions, negated obligations, and negated actions, modality and obligation polarity are represented distinctly:

```python
class ModalityType(str, Enum):
    MANDATORY = "MANDATORY"          # must, shall, required, have to, padega, hoga, compulsory
    OPTIONAL = "OPTIONAL"            # may, can, optional, voluntarily, discretionary
    PROHIBITED = "PROHIBITED"        # must not, do not, never, mat, nahi, without fee
    NOT_REQUIRED = "NOT_REQUIRED"    # are not required to, no obligation, fee not needed
    CONDITIONAL = "CONDITIONAL"      # unless, if, provided that, in case
    HYPOTHETICAL = "HYPOTHETICAL"    # would, suppose, assuming
    NEGATED_ACTION = "NEGATED_ACTION"# does not charge, does not collect (predicate action negation)
    DECLARATIVE = "DECLARATIVE"      # simple indicative statement (e.g. collects a fee)
```

### 7.2 Resolution of Tier 3 Statutory Fees vs. Ordinary Voluntary Payments (Correction C)
A critical architectural distinction is established between ordinary voluntary payments and statutory examination fees:

#### 1. Ordinary Voluntary / Discretionary Payments (Case 7, Predicate 2)
- Predicate: *"payment is optional"*
- Stance: An ordinary optional recruitment fee where the employer or posting states payment is discretionary.
- Provenance Fields: `category = ScamCategory.ADVANCE_FEE`, `source = DetectionSource.DETERMINISTIC_RULE`, `severity = FindingSeverity.LOW`, `status = FindingStatus.AMBIGUOUS_SIGNAL`.
- Resolution: Evaluated as `CandidateEligibility.REJECTED` (`rejection_reason = RejectionReason.DISCRETIONARY_NOT_MANDATORY`). Active score contribution is strictly **0**.

#### 2. Optional Commercial / Equipment Purchases (Case 11)
- Sentence: *"Candidates are not required to pay unless they request optional equipment."*
- Stance: Baseline absence of obligation (`NOT_REQUIRED`) with conditional exception (`CONDITIONAL`) for optional elective equipment requested by the applicant.
- Provenance Fields: `category = ScamCategory.ADVANCE_FEE`, `source = DetectionSource.DETERMINISTIC_RULE`, `severity = FindingSeverity.LOW`, `status = FindingStatus.AMBIGUOUS_SIGNAL`.
- Resolution: Evaluated as `CandidateEligibility.REJECTED` (`rejection_reason = RejectionReason.DISCRETIONARY_NOT_MANDATORY`). Active score contribution is strictly **0**.

#### 3. Statutory Government Examination Fees (Case 8 — Tier 3 Policy Alignment)
- Sentence: *"The company does not require a fee, although candidates may voluntarily pay the government examination fee."*
- **Role Attribution (Preserved from v1.5):**
  - Clause 1 (*"The company does not require a fee"*): `instruction_source = UNKNOWN`, `collection_actor = UNKNOWN` (negated requirement), `ModalityType.NOT_REQUIRED`, `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, weight = **0**.
  - Clause 2 (*"candidates may voluntarily pay the government examination fee"*): `action_performer = CANDIDATE`, `collection_actor = UNKNOWN`, `payment_recipient = UNKNOWN` (fee label does not establish collector or payee), `ModalityType.OPTIONAL`.
- **Scoring Policy Reassessment & Scope (Correction C):**
  In v1.5, Clause 2 was assigned `SCORABLE_AMBIGUOUS` with weight 10 under Branch B2 based on a "conservative detector policy" that treated the "government examination fee" label as an ambiguous scam signal.
  However, careful domain and source inspection reveals that:
  1. A statutory fee label alone (*"government examination fee"*) does **not** establish fraud, recruitment-related payment obligation, an unauthorized payment demand, or a misleading payment arrangement.
  2. To avoid false positives, the detector must distinguish five distinct scenarios:
     - **Scenario 1 (Legitimate Statutory Fee Mention):** A job posting mentions a standard, voluntary statutory exam fee (e.g. civil service exam). Benign informational notice.
     - **Scenario 2 (Voluntary Payment Unrelated to Recruitment):** Candidate elective expenditure.
     - **Scenario 3 (Statutory-Sounding Fee Used in Recruitment Solicitation):** Scammer solicits fees under a deceptive statutory label without candidate obligation.
     - **Scenario 4 (Explicit Candidate-Directed Demand to Pay Purported Statutory Fee):** Direct instruction (*"Candidates must pay the government exam fee to our account"*). Active scam demand.
     - **Scenario 5 (Unverified Fee Description):** Fee legitimacy cannot be determined.
  3. **Intended Policy Scope & False-Positive Trade-Off:**
     Penalizing legitimate employers 10 risk points simply for mentioning an optional government examination fee creates unacceptable false positives for civil-service, healthcare, and regulated-industry postings.
     Therefore, the conservative detector policy adopts the following rule:
     - **A fee label alone does not establish a scam signal.**
     - **A voluntary payment mention without evidence of recruitment-related obligation or fraudulent solicitation does not add risk points.**
     - Case 8 Clause 2 is a voluntary payment mention without candidate-directed demand, requirement, or recruitment fraud solicitation.
     - Consequently, Clause 2 evaluates consistently and unambiguously to:
       - `category`: `ScamCategory.ADVANCE_FEE`
       - `source`: `DetectionSource.DETERMINISTIC_RULE`
       - `severity`: `FindingSeverity.INFORMATIONAL`
       - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
       - `eligibility`: `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`
       - `rejection_reason`: `None`
       - `effective_weight`: Strictly **0**
     - This single classification directly matches the Case 8.2 row in Section 12 (`CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, `rejection_reason = None`). Unlike separate discretionary payment exceptions in Case 7.2 (*"payment is optional"*) and Case 11 (*"unless they request optional equipment"*), which evaluate to `CandidateEligibility.REJECTED`, Case 8.2 represents a non-scorable informational notice regarding a statutory examination fee.
- **Preservation of Tier 3 Contradiction Immunity:**
  The Tier 3 statutory fee contradiction immunity framework in `quotation.py: reconcile_contradictions()` remains 100% active and unaltered:
  - If a statutory-fee payment demand is independently established as an active or ambiguous finding elsewhere in the document (e.g. *"Candidates must pay the government examination fee"*), an employer disclaimer (*"Our company does not charge fees"*) does **not** negate or contradict that statutory fee finding (`t3_item.contradicts_finding_ids == []`, verified in `test_tier3_government_examination_fee_immunity`).
  - Company disclaimers negate company fees, but do not negate statutory fees.
  - However, for Case 8 itself, because Clause 2 carries zero active weight, it generates **zero risk points** while maintaining zero contradiction edges against the Clause 1 disclaimer.

---

## 8. Conservative Elided Object Resolution (Case 5 & Case 10)

### 8.1 Case 5: Elided Object with Named Payee (Case 5 Rejection Contract)
In Case 5 (*"Candidates must pay the agency, not our company"*):
- Payment verb: `pay`
- Payee: `the agency` (`ActorRole.AGENCY`)
- Payment Object: **ELIDED** (the word "fee", "deposit", or "charge" does not appear).
- **Role Attribution Invariant:** Grammatically, *"pay the agency"* directly identifies `payment_recipient = ActorRole.AGENCY`. However, it does **not** prove that the agency operates the collection mechanism; `collection_actor` remains strictly `ActorRole.UNKNOWN`.
- **Approved Resolution Policy (Decision 1) — Formally Separated Contracts:**
  
  #### Case 5A: Isolated Elided Directive (Without Independent Recruitment Context)
  When an elided payment directive appears in isolation without independent recruitment, placement, interview, or onboarding context, the semantic engine cannot establish that the payment is a recruitment-related fee:
  - `category`: `ScamCategory.ADVANCE_FEE`
  - `source`: `DetectionSource.DETERMINISTIC_RULE`
  - `severity`: `FindingSeverity.LOW`
  - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
  - `eligibility`: `CandidateEligibility.REJECTED`
  - `rejection_reason`: `RejectionReason.NO_RECRUITMENT_CONTEXT` (explicitly verified from `models.py: RejectionReason`)
  - `effective_weight`: Strictly **0** (fail-closed rejection).
  - Contradiction Linkage: None (rejected finding).

  #### Case 5B: Directive Supported by Demonstrable Recruitment Context
  Mere document-level co-occurrence (e.g., a generic job title or interview mention elsewhere in the document) is strictly insufficient. Case 5B requires that the payment directive to the agency is demonstrably tied to the recruitment arrangement (e.g., the agency is identified as the recruitment/placement agency handling the candidate's hiring, or payment is framed as an onboarding/placement prerequisite). The engine must never treat document-level co-occurrence as proof of a payment-recruitment relationship. If this contextual connection is not demonstrably established, the engine fails closed to Case 5A (`CandidateEligibility.REJECTED`, `RejectionReason.NO_RECRUITMENT_CONTEXT`), effective weight = **0**.
  
  When demonstrable recruitment linkage is proven, the elided directive qualifies under Branch B2:
  - `category`: `ScamCategory.ADVANCE_FEE`
  - `source`: `DetectionSource.DETERMINISTIC_RULE`
  - `severity`: `FindingSeverity.LOW`
  - `status`: `FindingStatus.AMBIGUOUS_SIGNAL`
  - `eligibility`: `CandidateEligibility.SCORABLE_AMBIGUOUS` (satisfies `models.py` Branch B2)
  - `rejection_reason`: `None`
  - `effective_weight`: Strictly capped at `LOW` (**10**).
  - Contradiction Linkage: Tier 2B (unlinked). Zero link to generic company disclaimers.

### 8.3 Universal Context-Gating Invariant: Document Co-Occurrence vs. Demonstrable Connection (Case 5B vs. Case 9B)
To prevent implementation errors where developers might mistakenly use the presence of an interview or job offer anywhere in the document to qualify an unrelated payment statement, the following invariant is established:
1. **Document-Level Co-Occurrence is Strictly Insufficient:** The mere occurrence of recruitment terminology (e.g. "interview", "salary", "job offer", "full-time") anywhere within the document text does **not** establish a payment-recruitment relationship.
2. **Demonstrable Contextual Linkage Requirement:**
   - **For Case 5B (*"Candidates must pay the agency..."*):** The agency payment directive must be demonstrably linked to the candidate's recruitment, placement, or hiring process (e.g., the agency is designated as the intermediary handling the application, or payment is a condition for placement). If the payment refers to an unrelated agency service, it fails closed to Case 5A (`REJECTED`, weight 0).
   - **For Case 9B (*"The recruiter said that candidates must pay..."*):** The payment itself must be demonstrably connected to recruitment as an explicit condition or prerequisite for application processing, interview advancement, placement, or onboarding. If the payment purpose is completely detached from the hiring process, it fails closed to Case 9A (`REJECTED`, weight 0).
3. **Fail-Closed Default:** If causal, conditional, or anaphoric linkage cannot be established between the payment action and the recruitment process, both cases MUST evaluate to `CandidateEligibility.REJECTED` with `RejectionReason.NO_RECRUITMENT_CONTEXT` and contribute strictly 0 active risk points.

### 8.2 Case 10: Payment Target in Prohibitive Warning
In Case 10 (*"Do not pay anyone who promises a guaranteed job"*):
- Payment verb: `pay` (negated: `Do not pay` $\rightarrow$ `ModalityType.PROHIBITED`)
- Payee Target: Indefinite description (`"anyone who promises..."`)
- **Recipient Identity vs. Recipient Role Distinction:**
  The sentence identifies an indefinite payee description, but does **not** establish a confirmed recipient entity identity, nor does it establish that the target operates a collection mechanism. Therefore:
  - `action_performer`: `ActorRole.CANDIDATE`
  - `collection_actor`: `ActorRole.UNKNOWN` (do NOT assign `THIRD_PARTY`!)
  - `payment_recipient`: `ActorRole.UNKNOWN`
  - `instruction_source`: `ActorRole.UNKNOWN` (authorial warning)
  - `epistemic_frame`: `EpistemicFrame.SCAM_WARNING`
  - `eligibility`: `CandidateEligibility.NON_SCORABLE_INFORMATIONAL`, active weight = **0**.

---

## 9. SemanticEvidenceAdapter Contract (Hardened)

### 9.1 Supported Model Fields & Evidence-Source Attribution Rationale (Correction D)

#### 1. Actual Model Schema Fields
Direct inspection of `app/services/detection/models.py: EvidenceItem` (lines 91–114) confirms the complete set of declared fields:
- `id: str`: Machine-readable pattern identifier (e.g., `ADV_FEE_REGISTRATION`, `ADV_FEE_UPI_DIRECT`).
- `finding_id: str | None`: Unique, deterministic instance identifier (e.g., `ADV_FEE_REGISTRATION_1` or coordinate string).
- `category: ScamCategory`: Finding category enum (verified real enum name; NOT `FindingCategory`).
- `source: DetectionSource`: Source enum. Must use the actual existing value `DetectionSource.DETERMINISTIC_RULE`.
- `severity: FindingSeverity`: Finding severity enum.
- `status: FindingStatus`: Finding status enum.
- `eligibility: CandidateEligibility`: Provenance eligibility enum.
- `matched_text: str | None`: Exact raw character slice.
- `explanation: str`: Human-readable rationale.
- `context_required: str | None`: Declared metadata field for contextual qualification notes, disclaimer linkage details, or corroboration provenance (defaults to `None`).
- `contradicts_finding_ids: list[str]`: Declared list of finding IDs that this evidence contradicts (defaults to empty list; evaluated by Stage 5 Five-Tier contradiction resolution).
- `start_pos: int | None`: Document start offset (`exclude=True`).
- `end_pos: int | None`: Document end offset (`exclude=True`).
- `rejection_reason: RejectionReason | None`: Rejection reason enum (`exclude=True`).

#### 2. Source Verification of `context_required` as Declared Field
To eliminate any schema-contract ambiguity:
1. `context_required: str | None = None` is an **actual declared Pydantic field** in `app/services/detection/models.py: EvidenceItem` (line 99). It is not an invented or undocumented attribute.
2. The field is actively utilized across the existing Phase 2 detection codebase (`patterns.py:19, 37, 104, 246`, `quotation.py:405, 548, 570, 582, 618`) to store contextual advisories, warning qualifiers, and contradiction explanations.
3. In Phase 3 reconciliation under the current schema, `context_required` is used as a supported string metadata location on secondary `EvidenceItem` instances to record diagnostic corroboration details (`f"corroborated_with:{primary.finding_id};original_eligibility:{orig_eligibility.value}"`).
4. **Current Schema Limitation Acknowledged:** While `context_required` carries human-readable diagnostic metadata, it is a free-form string rather than a typed relational foreign key. The formal, lossless representation of multi-engine consensus resides in structured `ReconciliationResult.corroborations` records (`EngineCorroborationRecord`).

To guarantee collision resistance across multiple occurrences of the same pattern at different offsets, the adapter assigns:
```python
id = result.pattern_id
finding_id = f"{result.pattern_id}_{result.raw_start}_{result.raw_end}"
```
If an identical span is re-evaluated, counter hashing ensures uniqueness: `f"{finding_id}_{occurrence_index}"`.

#### 2. Evidence-Source Attribution Rationale (`DetectionSource.DETERMINISTIC_RULE`)
Inspection of `app/services/detection/models.py: DetectionSource` reveals that the source enum contains exactly four values:
```python
class DetectionSource(str, Enum):
    DETERMINISTIC_RULE = "DETERMINISTIC_RULE"
    AI_INFERENCE = "AI_INFERENCE"
    RULE_AND_AI = "RULE_AND_AI"
    UNKNOWN = "UNKNOWN"
```
The specification assigns `DetectionSource.DETERMINISTIC_RULE` to semantic findings produced by the Phase 3 engine. The technical justification is grounded in architectural separation:

1. **Technical Generating Engine Architecture:**
   `DetectionSource` represents the **technical execution engine** that generated the finding. It differentiates local deterministic code execution from external machine-learning/LLM inference (`AI_INFERENCE`, such as Google Gemini API calls) or hybrid pipelines (`RULE_AND_AI`). Because Phase 3 is a 100% local, deterministic Python engine utilizing finite-state regex lexers, deterministic token coordinate interval mappers, and deterministic rule-based predicate binders, `DetectionSource.DETERMINISTIC_RULE` is the truthful and accurate descriptor of the generating engine.
2. **Crucial Decoupling: Engine Architecture $\neq$ Claim Epistemic Reliability:**
   The `DetectionSource` value must **never** be conflated with the epistemic truth, certainty, or reliability of third-party claims:
   - The *technical generator* is `DetectionSource.DETERMINISTIC_RULE`.
   - The *epistemic stance* of the text is modeled orthogonally by `EpistemicFrame` (`REPORTED_CLAIM`, `SCAM_WARNING`, `DENIAL_REPUDIATION`, `DESCRIPTIVE_FACT`).
   - The *claim certainty* is modeled by `FindingStatus` (`EXPLICIT_CLAIM`, `AMBIGUOUS_SIGNAL`).
   - The *risk qualification and scoring impact* are governed by `CandidateEligibility` (`SCORABLE_ACTIVE`, `SCORABLE_AMBIGUOUS`, `NON_SCORABLE_INFORMATIONAL`, `REJECTED`) and `scoring.py`.
   A deterministic parser correctly identifying an unverified third-party allegation does not make the allegation itself a "deterministic fact"—it means a deterministic engine identified the linguistic pattern.
3. **Documented Schema Limitation:**
   Under the current schema, `DetectionSource` lacks granular sub-types to differentiate regex pattern matches from deterministic semantic parser candidates (both are deterministic algorithms). Differentiating them at the enum level would require modifying `DetectionSource` in `models.py` and downstream database schemas, which violates the strict Phase 3 non-goal of zero schema migrations. This limitation is explicitly acknowledged and handled through pattern ID naming conventions (`SEM_` vs. `ADV_FEE_`).

### 9.2 Syntactic Contiguity vs. Arbitrary Character Distance
Quotational validity is grounded in syntactic predicate and clause boundaries rather than arbitrary character-distance heuristics:
1. **Exact Raw Extraction:** Sliced directly from `raw_content[result.raw_start:result.raw_end]` using validated offsets.
2. **Syntactic Completeness:** Span must contain the governing predicate verb and anchor noun.
3. **Boundary Integrity:** Participating tokens must belong to the same sub-clause. Crossing clause terminators (`.!?;`) or unrelated predicates triggers `RejectionReason.SEGMENT_BOUNDARY_VIOLATED`.
4. **Out-of-Bounds Protection:** Invalid coordinates trigger `RejectionReason.BOUNDS_OUT_OF_RANGE`.
5. **No Token Stitching:** Non-contiguous participating tokens must never be stitched together with artificial ellipses or joins into a misleading quotation.

### 9.3 Explicit Diagnostic Logging vs. Broad Exception Swallowing
The adapter eliminates `except Exception: return None`. It differentiates expected Pydantic validation failures from unexpected programming errors:

```python
class SemanticEvidenceAdapter:
    @classmethod
    def adapt(
        cls,
        result: SemanticMatchResult,
        raw_content: str,
        occurrence_index: int = 1,
    ) -> EvidenceItem | None:
        # 1. Structural bounds check
        if not (0 <= result.raw_start < result.raw_end <= len(raw_content)):
            logger.warning(
                "SemanticEvidenceAdapter: Out-of-bounds coordinates [%d, %d] on text of length %d",
                result.raw_start, result.raw_end, len(raw_content),
            )
            return None

        # 2. Extract verbatim quotation
        raw_slice = raw_content[result.raw_start:result.raw_end]
        if not raw_slice.strip():
            logger.debug(
                "SemanticEvidenceAdapter: Empty or whitespace slice at [%d, %d]",
                result.raw_start, result.raw_end,
            )
            return None

        # 3. Deterministic instance finding_id
        finding_id = f"{result.pattern_id}_{result.raw_start}_{result.raw_end}"
        if occurrence_index > 1:
            finding_id = f"{finding_id}_{occurrence_index}"

        # 4. Extract rejection_reason if present on candidate
        rejection_reason = getattr(result, "rejection_reason", None)

        # 5. Instantiate EvidenceItem using actual supported model fields
        try:
            item = EvidenceItem(
                id=result.pattern_id,
                category=result.category,
                source=DetectionSource.DETERMINISTIC_RULE,
                severity=result.severity,
                status=result.status,
                matched_text=raw_slice,
                explanation=result.explanation,
                finding_id=finding_id,
                start_pos=result.raw_start,
                end_pos=result.raw_end,
                eligibility=result.eligibility,
                rejection_reason=rejection_reason,
            )
            return item
        except pydantic.ValidationError as val_err:
            logger.warning(
                "SemanticEvidenceAdapter: Pydantic validation error adapting pattern %s: %s",
                result.pattern_id, val_err,
            )
            return None
        except Exception as unexpected_err:
            logger.exception(
                "SemanticEvidenceAdapter: Unexpected programming error adapting pattern %s: %s",
                result.pattern_id, unexpected_err,
            )
            raise unexpected_err  # Re-raise unexpected errors; do not silently swallow
```

---

## 10. Conservative Multi-Engine Reconciliation Design

### 10.1 Invariants of Conservative Multi-Engine Reconciliation
Revision 1.6 establishes strict conservative reconciliation invariants to protect grounded evidence:

1. **Independent Retention:** Regex and semantic engines initially retain their independently generated evidence items.
2. **No Invalidation by Semantic Rejection:** A semantic rejection means the semantic engine could not independently confirm its candidate; it does **not** invalidate or delete an independently matched regex finding.
3. **No Automatic Downgrade on Semantic Warning:** A semantic warning (*"Beware: scammers ask for fees"*) does **not** automatically downgrade or delete an active regex finding. Both findings are preserved, or an explicit conflict/advisory is generated.
4. **No Silent Overwrite:** Semantic evidence must never silently overwrite or replace regex evidence.
5. **Strict Occurrence Identity Criteria:** Deduplication / corroboration is evaluated **only** when both findings refer to:
   - The same textual occurrence: Character span overlap $\text{Intersection}(S_{\text{regex}}, S_{\text{semantic}}) > 0$.
   - The same relevant predicate: Both findings center on the identical verb/action.
   - Compatible category: Both findings belong to compatible categories (e.g., `ScamCategory.ADVANCE_FEE`).
   Span overlap alone is **insufficient** to establish occurrence identity.
6. **Explicit Separation of Original Qualification from Scoring Treatment:** The reconciler never silently deletes or un-auditably overwrites findings. When scoring adjustments are required (such as zero-weighting secondary corroborated items to prevent double-counting under the current schema), the engine's original qualification decision is preserved in `ReconciliationResult` and item metadata. The reconciler does not invent unsupported schema fields.

### 10.2 Precise Reconciliation Terminology (Original Qualification, Reconciliation Relationship & Scoring Treatment)
To eliminate conceptual confusion and prevent design contradictions, reconciliation operations explicitly distinguish three separate architectural concepts:

#### 1. Three Core Architectural Concepts:
1. **Original Engine Qualification:** The independent qualification decision (`CandidateEligibility`, `FindingSeverity`, `FindingStatus`, `ScamCategory`) produced by the Regex Engine (Stage 1) or Semantic Engine (Stage 2) *prior* to reconciliation. The caller-owned candidate objects and internal match results are immutable; their original qualifications are permanently retained.
2. **Reconciliation Relationship:** The structural relationship established by Stage 4 reconciliation between quotation-validated findings on the document text:
   - **Independent Findings:** Findings from either engine that refer to distinct textual spans ($	ext{Intersection} = 0$) or different predicates.
   - **Corroborating Findings:** Findings from separate engines that refer to the same occurrence span ($	ext{Intersection} > 0$), same predicate, and compatible category with matching active stance/eligibility.
   - **Conflicting Findings:** Findings from separate engines that refer to the same occurrence span ($	ext{Intersection} > 0$), same predicate, and compatible category, but express opposing epistemic stances or eligibility outcomes (e.g., active payment demand vs. scam warning or discretionary fee).
3. **Effective Scoring Treatment:** The rule governing how each reconciled finding contributes to document risk scoring in `scoring.py` to prevent score double-counting while preserving multi-engine evidence:
   - For Independent Findings: Scored normally according to each finding's eligibility and weight.
   - For Corroborating Findings: Scored once (anti-double-counting scoring workaround).
   - For Conflicting Findings: The active regex finding is scored, while the semantic finding acts as a non-scorable advisory (weight = 0) pending Stage 5 contradiction graph resolution.

#### 2. Corroborating Findings Contract (Anti-Double-Counting Workaround Under Current Schema):
When Regex and Semantic engines corroborate the same occurrence:
- **Primary Scorable Finding (Regex):** The regex finding is designated as the primary scorable record and retains its original eligibility (`CandidateEligibility.SCORABLE_ACTIVE` or `SCORABLE_AMBIGUOUS`).
- **Secondary Corroborating Finding (Semantic):** A new deep-copy `EvidenceItem` is emitted to the reconciled evidence list with its scoring eligibility set to `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` (effective weight = **0** in `scoring.py: get_effective_weight()`).
- **Where Original Semantic Qualification Lives:** Because `secondary_item.eligibility` is modified in the emitted list to enforce zero scoring weight under current schema constraints, the specification does **not** claim that the secondary `EvidenceItem.eligibility` field retains the original qualification. Instead, the original qualification lives in two explicit locations:
  1. **In `ReconciliationResult.corroborations`:** In the structured `EngineCorroborationRecord`, where `primary_engine_qualification` and `secondary_engine_original_qualification` are preserved verbatim.
  2. **In Secondary `EvidenceItem` Metadata:** In `context_required` (`f"corroborated_with:{primary.finding_id};original_eligibility:{orig_eligibility.value}"`) and `explanation` (`f"[CORROBORATED occurrence; original semantic qualification={orig_eligibility.value}; scoring weight suppressed to prevent double-counting with {primary.finding_id}] {orig_explanation}"`).

#### 3. Conflicting Findings Contract (Active vs. Advisory/Warning):
When Regex and Semantic engines refer to the same span but express opposing stances (for example, Regex matches an active fee pattern, but the Semantic Engine's epistemic analysis classifies the clause as `SCAM_WARNING` or `NOT_REQUIRED`):
- **No Unilateral Downgrade:** The Semantic Engine does not unilaterally overwrite, delete, or downgrade the regex finding.
- **Structured Conflict Record:** The reconciler creates an `EngineConflictRecord` in `ReconciliationResult.conflicts` recording:
  - `regex_finding_id: str`
  - `semantic_finding_id: str`
  - `occurrence_span: tuple[int, int]`
  - `regex_qualification: CandidateEligibility` (e.g. `SCORABLE_ACTIVE`)
  - `semantic_qualification: CandidateEligibility` (e.g. `NON_SCORABLE_INFORMATIONAL` or `REJECTED`)
  - `conflict_type: str` (e.g. `"ACTIVE_DIRECTIVE_VS_SCAM_WARNING"`)
  - `resolution_action: str = "PRESERVE_BOTH_EMIT_ADVISORY"`
- **Scoring Treatment & EvidenceItem Emission Under Current Schema:**
  - Both original `EvidenceItem` instances are emitted into `reconciled_evidence`.
  - The Regex item retains its original scorable eligibility (`SCORABLE_ACTIVE`), contributing its score.
  - The Semantic item retains its original non-scorable advisory eligibility (`NON_SCORABLE_INFORMATIONAL` or `REJECTED`, weight = 0). Its `context_required` notes: `f"conflicts_with:{regex.finding_id};epistemic_frame:{frame.value}"`.
  - Because the semantic advisory item carries 0 weight, retaining both items causes **zero score inflation**.
  - **Downstream Contradiction Resolution (Stage 5):** If the semantic item's underlying clause constitutes an employer disclaimer or warning that satisfies the Phase 2 Five-Tier contradiction criteria in `quotation.py: reconcile_contradictions()`, any formal contradiction edges are evaluated downstream in Stage 5, rather than via ad-hoc reconciler deletion in Stage 4.

### 10.3 Truthful Provenance Representation

#### 1. Actual Schema Capabilities and Limitations
Inspection of `app/services/detection/models.py: EvidenceItem` confirms:
- `EvidenceItem` has `id`, `finding_id`, and `contradicts_finding_ids`.
- `EvidenceItem` **lacks** a structured field to link peer-engine corroborations (e.g., `corroborating_finding_ids` does not exist).
- `DetectionSource` contains `DETERMINISTIC_RULE`, `AI_INFERENCE`, `RULE_AND_AI`, `UNKNOWN`. Both regex and semantic engines are local deterministic rule engines, meaning `source = DetectionSource.DETERMINISTIC_RULE` for both. The `source` enum itself cannot differentiate regex from semantic engines.

#### 2. Truthful Current Schema Approach (Immediate Phase 3 Implementation)
To preserve evidence truthfully without inventing unsupported model fields:
1. **Dual Finding Retention:** When both engines corroborate an occurrence, both `EvidenceItem` records are retained in the reconciled evidence list.
2. **Original Identifiers:** Both items retain their own original `id` and deterministic `finding_id` (e.g., regex finding has `id="ADV_FEE_REGISTRATION"`, `finding_id="ADV_FEE_REGISTRATION_1"`; semantic finding has `id="SEM_ADV_FEE_DIRECTIVE"`, `finding_id="SEM_ADV_FEE_DIRECTIVE_45_80"`).
3. **No Synthetic ID Links:** We do **not** claim that a synthetic suffix establishes a relational foreign key.
4. **Preservation of Original Semantic Qualification Decision:**
   When secondary scoring eligibility is assigned as `NON_SCORABLE_INFORMATIONAL` (weight = 0) to prevent double-counting, the reconciler preserves the semantic engine's independent original qualification decision:
   ```python
   @dataclass(frozen=True)
   class EngineCorroborationRecord:
       primary_finding_id: str
       secondary_finding_id: str
       occurrence_span: tuple[int, int]
       primary_engine_qualification: CandidateEligibility
       secondary_engine_original_qualification: CandidateEligibility
       resolution_action: str  # "CORROBORATED_DUAL_RETENTION_SCORING_WORKAROUND"
       scoring_weight_assigned: int  # 0 for secondary item

   @dataclass(frozen=True)
   class EngineConflictRecord:
       regex_finding_id: str
       semantic_finding_id: str
       occurrence_span: tuple[int, int]
       regex_qualification: CandidateEligibility
       semantic_qualification: CandidateEligibility
       conflict_type: str  # e.g. "ACTIVE_DIRECTIVE_VS_SCAM_WARNING"
       resolution_action: str  # "PRESERVE_BOTH_EMIT_ADVISORY"

   @dataclass
   class ReconciliationResult:
       reconciled_evidence: list[EvidenceItem]
       corroborations: list[EngineCorroborationRecord]
       conflicts: list[EngineConflictRecord]
   ```
   Additionally, the secondary `EvidenceItem` carries structured provenance in its metadata fields:
   - `context_required = f"corroborated_with:{primary.finding_id};original_eligibility:{semantic_orig_eligibility.value}"`
   - `explanation = f"[CORROBORATED occurrence; original semantic qualification={semantic_orig_eligibility.value}; scoring weight suppressed (wt=0) to prevent double-counting with {primary.finding_id}] {semantic_orig_explanation}"`
5. **Consumer & Audit Inspection:** Consumers, telemetry, and unit tests inspect:
   - `ReconciliationResult.corroborations` for full lossless multi-engine consensus data.
   - Secondary `EvidenceItem.context_required` for embedded original qualification metadata.
   - Pattern ID naming convention (`SEM_` prefix on semantic findings).
   - Matched span coordinates (`start_pos`, `end_pos`).

#### 3. Proposed Future Model Extension (Requires Architectural Approval)
To support first-class relational corroboration links in a future release, the following minimal schema extension is proposed:
```python
# Proposed Schema Extension for app/services/detection/models.py (Requires Approval):
corroborating_finding_ids: list[str] = Field(
    default_factory=list,
    description="Deterministic finding_ids of corroborating evidence items from peer engines",
)
```
Upon future approval and migration, deduplication will merge corroborated findings into a single primary `EvidenceItem` whose `corroborating_finding_ids` stores the secondary finding's deterministic ID.

### 10.4 Reconciliation Flow

```mermaid
flowchart TD
    RegexIn["Quotation-Validated Regex EvidenceItem"] --> CheckOverlap{"Span Overlap & Same Predicate & Compatible Category?"}
    SemanticIn["Quotation-Validated Semantic EvidenceItem"] --> CheckOverlap
    
    CheckOverlap -- "NO (Distinct Occurrences)" --> KeepBothDistinct["Independent Findings:<br>Preserve Both Items with Original Eligibilities Intact"]
    
    CheckOverlap -- "YES (Same Occurrence)" --> CheckAgreement{"Do Engines Agree on Stance & Eligibility?"}
    
    CheckAgreement -- "YES (Corroboration)" --> CorroborateItems["Corroborating Findings:<br>1. Retain Primary Regex Item as SCORABLE_ACTIVE<br>2. Emit Secondary Semantic Item as NON_SCORABLE_INFORMATIONAL (wt=0)<br>3. Record Original Semantic Decision in EngineCorroborationRecord & Metadata<br>Anti-Double-Counting Workaround"]
    
    CheckAgreement -- "NO (Conflict: e.g. Active vs Warning)" --> PreserveConflict["Conflicting Findings:<br>1. Retain Regex Finding with Original Eligibility (SCORABLE_ACTIVE)<br>2. Retain Semantic Finding with Original Advisory Eligibility (wt=0)<br>3. Log Conflict in EngineConflictRecord<br>4. Hand Over to Subsystem Stage 5 Contradiction Graph"]
```

### 10.5 Explicit Reconciliation Provenance Acceptance Criteria (Correction D)

To guarantee that the multi-engine reconciliation engine and anti-double-counting workaround operate correctly and preserve data losslessly upon implementation, future unit tests in Step 3.6 must verify the following seven explicit acceptance criteria:

1. **Caller-Owned Object Immutability:**
   Neither the original regex `EvidenceItem` nor the semantic candidate `SemanticMatchResult` / `EvidenceItem` passed to `reconcile_detection_engines()` may be mutated in place. All emitted findings must be newly instantiated copies, preserving caller-owned instances intact.
2. **Capture-Before-Transformation Invariant:**
   When an occurrence is corroborated, the secondary semantic candidate's original qualification decision (`eligibility`, `severity`, `status`, `rejection_reason`) must be captured in memory *before* the emitted secondary `EvidenceItem` copy is assigned `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` (weight = 0).
3. **Structured-Record Consistency:**
   The `EngineCorroborationRecord` created in `ReconciliationResult.corroborations` must retain the exact original semantic eligibility (`secondary_engine_original_qualification == orig_eligibility`), record `scoring_weight_assigned = 0`, and accurately reference the deterministic `finding_id` of both the primary regex finding and the secondary semantic finding.
4. **No Independent-Finding Suppression:**
   Character span overlap alone must **never** suppress or merge an independent finding. Deduplication/corroboration requires:
   - Span overlap ($\text{Intersection} > 0$),
   - Same relevant predicate (identical governing action verb), and
   - Compatible category (`ADVANCE_FEE`).
   Independent findings on distinct predicates within the same span or nearby offsets must retain independent scorable status.
5. **Score Correctness (Anti-Double-Counting Invariant):**
   Corroborated findings must contribute exactly one effective score to the document total (via the primary regex item), while the secondary semantic item produces an effective weight of strictly **0** in `scoring.py: get_effective_weight()`. Independent non-corroborated findings must retain their normal scoring behavior.
6. **Conflict Preservation Invariant:**
   A semantic warning (`SCAM_WARNING`) or semantic non-scorable qualification must **never** silently downgrade, overwrite, or delete an independent regex finding. The active regex finding must remain scorable (`SCORABLE_ACTIVE`), while the semantic advisory is emitted with zero weight, generating an `EngineConflictRecord` in `ReconciliationResult.conflicts` for downstream Stage 5 contradiction resolution.
7. **Metadata Consistency:**
   The secondary `EvidenceItem`'s metadata fields (`context_required` and `explanation`) must perfectly agree with the corresponding `EngineCorroborationRecord`:
   - `context_required` must contain `f"corroborated_with:{primary.finding_id};original_eligibility:{orig_eligibility.value}"`.
   - `explanation` must explicitly state that the scoring weight was suppressed to prevent double-counting.
   No contradictory or missing audit notes are permitted.

---

## 11. Five-Tier Contradiction Framework Compatibility

Semantic qualification provides refined role attributes, but **must never independently manufacture contradiction links**. All contradiction relationships remain strictly governed by `app/services/detection/quotation.py: reconcile_contradictions()`:

### Reassessment of Contested Cases:
- **Case 3 (*"Our company does not charge candidates, but the agency collects a fee"*):**
  - Employer disclaimer in Clause 1: `DISCLAIMER_COMPANY_NO_FEE`.
  - Agency fee statement in Clause 2: `ADV_FEE_REGISTRATION` (`collection_actor = AGENCY`, `payment_recipient = UNKNOWN`, weight = 0).
  - **Linkage Rule:** Only links if the document contains an explicit agency repudiation disclaimer (`DISCLAIMER_AGENCY_REPUDIATION_RE`: Tier 2A). If the disclaimer is generic company-only, it remains **unlinked** (Tier 2B), populating `context_required` with an agency authorization advisory.
- **Case 6 (*"Our company asks candidates to submit documents and pay a registration fee"*):**
  - Employer is `instruction_source`, but `payment_recipient = UNKNOWN`.
  - Employer as instruction source does **not** establish employer as payment recipient.
  - **Linkage Rule:** Because `payment_recipient = UNKNOWN`, **no Tier 1 contradiction link is created** against a company disclaimer. It is an unverified charging entity finding (Tier 5), active weight 65, zero contradiction links to company disclaimers.
- **Case 9 (*"The recruiter said that candidates must pay, but the company denies authorizing it"*):**
  - Clause 1 is an unverified third-party report (`REPORTED_CLAIM`) with an elided payment object and unknown recipient, but contains a candidate-directed payment directive (`candidates must pay`).
  - Clause 2 is an employer denial (`DENIAL_REPUDIATION`).
  - **Linkage Rule:** Because the payment object and recipient are elided and the claim is unverified hearsay, a direct contradiction link is **not** manufactured. The items remain unlinked, preserving uncertainty.
- **Case 12 (*"The agency claims that the company collects fees, but the company denies it"*):**
  - Clause 1: Agency alleges the employer collects fees (`claim_subject = EMPLOYER`, `collection_actor = EMPLOYER (alleged)`, weight = 0).
  - Clause 2: Employer denies collecting fees (`DENIAL_REPUDIATION`).
  - **Linkage Rule:** If the employer denial satisfies `COMPANY_FEE_DISCLAIMER_RE` and the agency claim satisfies explicit employer attribution, they link under Tier 1. Otherwise, they remain **unlinked**, preserving the contested claim without manufacturing artificial contradiction edges.

---

## 12. Consolidated Adversarial Acceptance Matrix (Revision 1.6)

To guarantee that every candidate strictly satisfies the Phase 2 model contract (`app/services/detection/models.py: _validate_eligibility_and_provenance`), the consolidated matrix explicitly specifies all 19 predicate-level dimensions across all 20 separate predicate instances and contextual variants. Every role is rigorously attributed without inference (`UNKNOWN` where unstated), and every provenance, eligibility, rejection reason, and scoring weight is verified against the actual Phase 2 source code:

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

## 13. Phase 2 Invariant Preservation & Proposed Phase 3 Requirements Matrix (Correction B)

To ensure absolute clarity regarding implementation state, this matrix strictly separates **existing Phase 1/2 verified invariants** from **proposed Phase 3 design requirements and enforcement mechanisms**. Proposed components (such as `SemanticEvidenceAdapter` and `EngineReconciler`) are identified as future implementation requirements, not existing runtime behavior.

| Invariant / Requirement | Existing Phase 1/2 Verified Baseline | Proposed Phase 3 Design Requirement & Intended Enforcement Mechanism | Verification Status & Empirical Grounding |
|:---|:---|:---|:---|
| **1. Fail-closed `CandidateEligibility.REJECTED` default** | `models.py: _validate_eligibility_and_provenance` enforces fail-closed fallback to `REJECTED` for any finding that fails active or ambiguous provenance contracts. | Proposed semantic engine candidates must conform to this schema validator; candidates with unresolved or conflicting recruitment context must evaluate to `REJECTED` or fail closed. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `models.py`. Passed `test_phase1_reliability.py: test_candidate_eligibility_fail_closed` (executed on 2026-11-03). Proposed Phase 3 candidate conformance is a design requirement to be verified upon implementation. |
| **2. Provenance completeness (`category`, `source`, `severity`, `status`)** | `EvidenceItem` in `models.py` requires all 4 provenance fields in `model_fields_set` before scorable eligibility is granted. | The proposed `SemanticEvidenceAdapter` is required to populate all four mandatory provenance fields in its constructor upon implementation, ensuring emitted items satisfy `model_fields_set`. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `models.py`. Passed `test_phase2_fix1_regression.py: test_fail_closed_eligibility_and_invalid_provenance` (executed on 2026-11-03). Adapter population is a proposed Phase 3 design requirement (adapter not yet implemented). |
| **3. `RejectionReason` taxonomy stability** | Rejection reasons are restricted to the closed `RejectionReason` enum in `models.py`. | Semantic candidates rejected during qualification must strictly map to existing enum members (`NO_RECRUITMENT_CONTEXT`, `DISCRETIONARY_NOT_MANDATORY`, `NON_FINANCIAL_ACTION`, etc.) without introducing new enum values. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `models.py: RejectionReason`. Prototype qualifying decisions passed `test_phase3_semantic.py: test_qualify_decision_*` (21 tests executed on 2026-11-03). Full qualification mapping is an intended Phase 3 requirement. |
| **4. Frozen Multi-Category Anchor Exclusion formula** | `scoring.py: calculate_evidence_score()` implements anchor exclusion and compounding multipliers. | Reconciled evidence emitted by the proposed pipeline must be passed directly into the unchanged `calculate_evidence_score()` function without modifying scoring logic. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `scoring.py: calculate_evidence_score`. Inherited Phase 2 baseline constraint; pipeline feeding is a proposed Phase 3 design requirement. |
| **5. Ambiguous & UNKNOWN-source scoring caps** | `scoring.py: get_effective_weight()` strictly caps `SCORABLE_AMBIGUOUS` and `AMBIGUOUS_SIGNAL` findings at `LOW` severity (10 points), and returns 0 for non-scorable items. | Any semantic finding qualified as `SCORABLE_AMBIGUOUS` (e.g. Case 5B, Case 9B) must be emitted with `severity=LOW` and `status=AMBIGUOUS_SIGNAL`, guaranteeing its score contribution is capped at 10. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `scoring.py: get_effective_weight`. Passed `test_phase2_fix1_regression.py: test_low_severity_tier3_qualification_and_active_rejection` (executed on 2026-11-03). Semantic qualification capping is a proposed Phase 3 requirement. |
| **6. Five-Tier contradiction framework** | `quotation.py: reconcile_contradictions()` implements Tiers 1–5 contradiction resolution with strict attribution gating. | Reconciled evidence from regex and semantic engines must be passed downstream into the unchanged `reconcile_contradictions()` function; engine reconciliation (Stage 4) must not bypass or alter contradiction resolution (Stage 5). | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `quotation.py: reconcile_contradictions`. Passed `test_phase2_fix1_regression.py: test_mandatory_action_linked_attribution_vectors` (executed on 2026-11-03). Downstream wiring is a proposed Phase 3 requirement. |
| **7. Symmetric bidirectional contradiction edges** | `reconcile_contradictions()` generates mirrored contradiction links ensuring bidirectional graph consistency. | When semantic items enter contradiction resolution downstream, any contradiction links created against disclaimers must maintain bidirectional symmetry without dangling IDs. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of edge mirroring in `quotation.py`. Passed `test_phase2_fix1_regression.py: test_bidirectional_symmetry_and_zero_dangling_references` (executed on 2026-11-03). Graph symmetry for semantic items is a proposed Phase 3 requirement. |
| **8. Unknown charging entities unlinked** | Tier 5 in `quotation.py` suppresses contradiction links for unattributed or unknown payee entities. | Semantic findings where `payment_recipient = UNKNOWN` (e.g. Case 1, Case 6.2) must not manufacture contradiction links against employer disclaimers, adhering to Tier 5. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of Tier 5 handling in `quotation.py`. Passed `test_phase2_fix1_regression.py: test_mandatory_action_linked_attribution_vectors` (executed on 2026-11-03). Adherence is a proposed Phase 3 requirement. |
| **9. Direct UPI & credential theft immunity** | `quotation.py: DISCLAIMER_IMMUNE_IDS` prevents employer disclaimers from neutralizing high-risk payment rails and credential theft findings. | Any semantic findings representing direct payment rails or credential harvesting must be registered with disclaimer immunity, preventing repudiation by generic disclaimers. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `DISCLAIMER_IMMUNE_IDS` in `quotation.py`. Passed `test_phase2_fix1_regression.py: test_payment_rail_credential_and_check_immunity` (executed on 2026-11-03). Disclaimer immunity registration is a proposed Phase 3 requirement. |
| **10. Exact quotation validation & raw offset integrity** | `quotation.py: validate_evidence_quotation()` verifies that `matched_text` exactly matches `raw_content[start:end]` to prevent offset drift. | The proposed `SemanticEvidenceAdapter` is required to extract `matched_text` directly from `raw_content[raw_start:raw_end]` using original document offsets without lowercase drift, and submit all spans to Stage 3 quotation validation prior to reconciliation. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `quotation.py: validate_evidence_quotation`. Passed `test_phase1_reliability.py: test_unicode_length_changing_lowercase_exact_offsets` (executed on 2026-11-03). Adapter offset preservation is a proposed Phase 3 design requirement. |
| **11. Caller object immutability** | Existing Phase 1/2 detection functions instantiate new `EvidenceItem` copies rather than mutating caller-owned input objects. | The proposed `SemanticEvidenceAdapter` and `EngineReconciler` are required to treat candidate objects as immutable, instantiating new `EvidenceItem` instances for emitted evidence and never mutating input findings. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of Phase 1/2 detection instantiation. Passed `test_phase1_reliability.py: test_caller_owned_object_immutability_*` (executed on 2026-11-03). Immutability enforcement in adapter and reconciler is a proposed Phase 3 design requirement. |
| **12. Bounded Regex Execution** | Existing Phase 1/2 regex patterns have non-nested boundaries and tested execution budgets (<20ms on tested payloads). | Proposed token regexes in `MASTER_TOKEN_RE` must maintain non-nested word boundaries and adhere to execution budgets to avoid ReDoS. | **Existing Phase 1/2 Invariant:** Empirically benchmarked during Phase 2 audit on 7,500–20,000 character payloads. ReDoS safety for newly extended Phase 3 regexes is a proposed design requirement to be verified via benchmark execution upon implementation. |
| **13. Zero Database / API Schema Changes** | Database models in `app/models/` and schemas in `app/schemas/` have zero Phase 3 migrations. | Phase 3 implementation must operate entirely within internal detection memory structures without adding database tables, columns, or REST API response model fields. | **Existing Phase 1/2 Invariant:** Directly verified from source inspection of `app/models/` and `app/schemas/`. Zero migrations added. Memory-only operation is a proposed Phase 3 architectural constraint. |

---

## 14. Reuse Versus Modification Matrix

| Component | Current Implementation State | Proposed Action | Technical Rationale | Risk & Mitigation |
|:---|:---|:---|:---|:---|
| **`Token` NamedTuple** | Implemented & verified | **REUSE AS-IS** | Preserves index, text, local/raw offsets, and tags perfectly. | Low risk; verified in 21 unit tests. |
| **`MASTER_TOKEN_RE` Lexer** | Implemented & verified | **EXTEND** | Add actor tags (`SCAMMER`, `EMPLOYER`, `AGENCY`), reporting verbs, and denial verbs. | Low risk; non-nested word boundaries ensure ReDoS safety. |
| **`tokenize_and_tag()`** | Implemented & verified | **REUSE AS-IS** | Coordinate interval mapping logic is completely verified. | Low risk; zero regressions observed. |
| **`partition_subclauses()`** | Implemented & verified | **REUSE AS-IS** | Sub-clause partitioning across adversatives/subordinates works cleanly. | Low risk; verified in tests T1, T2, T10. |
| **Epistemic Frame Engine** | Missing | **NEW MODULE** | Classify sub-clauses into Direct Instruction, Scam Warning, Reported Claim, Denial, Descriptive. | Medium risk; requires isolated unit test verification before integration. |
| **`associate_tokens_scoped()`** | Partially implemented | **EXTEND** | Bind 8 predicate-level roles (`collection_actor`); discontinue hardcoded `recipient_token=None`; add elided payment resolution. | Medium risk; comprehensive regression tests required to prevent role leakage. |
| **Competing Object Binders** | Implemented & verified | **REUSE AS-IS** | Prevents false bindings to `attention` and `salaries` reliably. | Low risk; verified in tests T2 and T6. |
| **`qualify_semantic_association()`** | Partially implemented | **EXTEND** | Route `SCAM_WARNING`, isolated third-party claims, and voluntary fees to advisories (weight 0); route context-supported elided claims to `SCORABLE_AMBIGUOUS` (weight 10). | Low risk; decoupled architecture isolates decision logic. |
| **`emit_candidate()`** | Implemented & verified | **EXTEND** | Add syntactic contiguity and clause boundary checks. | Low risk; verified in coordinate tests. |
| **`SemanticEvidenceAdapter`** | Missing | **NEW MODULE** | Converts `SemanticMatchResult` into Phase 2 compliant `EvidenceItem` with diagnostic logging, deterministic IDs, and `DetectionSource.DETERMINISTIC_RULE`. | Low risk; fail-closed validation prevents invalid model emission. |
| **Engine Reconciler** | Missing | **NEW MODULE (`reconciliation.py`)** | Merges regex and semantic findings conservatively without silent erasure of evidence; handles dual provenance under current schema. | Medium risk; requires multi-engine integration tests. |
| **Resource Budgets** | Implemented & verified | **REUSE AS-IS** | Caps of 200 total / 50 per pattern are verified and functional. | Low risk; verified in budget test. |
| **Phase 3 Unit Tests (T1–T10)** | Implemented & verified (21 tests) | **REUSE & EXPAND** | Preserve existing 21 tests; add tests for 12 adversarial cases and engine reconciliation. | Low risk; builds on working deterministic test suite. |

---

## 15. Proposed Implementation Sequence

Future implementation must be executed across **seven bounded, independently verifiable steps**:

### Step 3.1: Lexer Extension & Epistemic Frame Identifier
- **Scope:** Extend `MASTER_TOKEN_RE` with scammer/employer/agency actor tags and reporting/denial verbs. Implement `identify_epistemic_frame(subclause)`.
- **Target Files:** `app/services/detection/semantic.py`.
- **Dependencies:** None.
- **Verification Criteria:** Unit tests proving sentences with explicit warnings are classified as `EpistemicFrame.SCAM_WARNING`, while isolated statements like *"Scammers ask..."* default to `EpistemicFrame.UNKNOWN` / `DESCRIPTIVE_FACT`.

### Step 3.2: Predicate-Level Role Binding in Association Engine
- **Scope:** Implement 8-dimensional role binding (`instruction_source`, `action_performer`, `collection_actor`, `payment_recipient`, etc.) in `associate_tokens_scoped()`. Discontinue hardcoded `recipient_token=None`. Support multi-predicate extraction.
- **Target Files:** `app/services/detection/semantic.py`.
- **Dependencies:** Step 3.1.
- **Verification Criteria:** Unit tests verifying multi-predicate separation on *"Our company asks candidates to submit documents and pay a registration fee"* (`payment_recipient = UNKNOWN`) and collection separation on *"the agency collects a fee"* (`collection_actor = AGENCY`, `payment_recipient = UNKNOWN`).

### Step 3.3: Conservative Elided Object Resolution & Modality Polarity
- **Scope:** Implement `ELIDED_PAYMENT` association when external payee is present without fee noun. Implement `ModalityType.NOT_REQUIRED`, `NEGATED_ACTION` vs. `PROHIBITED` and conditional exception handling for `"unless"`.
- **Target Files:** `app/services/detection/semantic.py`.
- **Dependencies:** Step 3.2.
- **Verification Criteria:** Unit tests verifying Case 5 (recruitment context gating) and Case 11 (baseline negated obligation vs. optional equipment exception).

### Step 3.4: Qualification Engine Updates (Advisories & Ambiguous Routing)
- **Scope:** Update `qualify_semantic_association()` to route scam warnings, isolated third-party collection claims, and voluntary fees to informational advisories (weight 0) and context-supported elided/reported claims to `SCORABLE_AMBIGUOUS` (weight 10).
- **Target Files:** `app/services/detection/semantic.py`.
- **Dependencies:** Steps 3.1–3.3.
- **Verification Criteria:** Unit tests confirming zero active score for scam warnings, voluntary examination fee notices, and unverified agency collection claims; LOW cap (10) for context-supported elided claims and recruiter instruction reports.

### Step 3.5: Hardened `SemanticEvidenceAdapter` Implementation
- **Scope:** Implement `SemanticEvidenceAdapter.adapt()` with deterministic instance IDs (`{pattern_id}_{raw_start}_{raw_end}`), syntactic contiguity enforcement, `DetectionSource.DETERMINISTIC_RULE` grounding, and explicit diagnostic logging.
- **Target Files:** `app/services/detection/semantic.py`, export via `__init__.py`.
- **Dependencies:** Step 3.4.
- **Verification Criteria:** Model validation tests proving emitted `EvidenceItem` instances satisfy `models.py` validators without failing closed to `REJECTED`.

### Step 3.6: Conservative Multi-Engine Reconciliation Engine & Structured Consensus
- **Scope:** Implement `reconcile_detection_engines()` in dedicated `app/services/detection/reconciliation.py`. The reconciler operates strictly on quotation-validated evidence items (Subsystem Stage 3 output), merging verified regex and semantic findings without silent erasure. Returns `ReconciliationResult` with `EngineCorroborationRecord`s preserving original semantic qualifications, while applying the anti-double-counting scoring workaround.
- **Target Files:** `app/services/detection/reconciliation.py`.
- **Dependencies:** Step 3.5 (SemanticEvidenceAdapter) and existing Stage 3 Quotation Validation.
- **Verification Criteria:** Implementation unit tests must satisfy all seven reconciliation provenance acceptance criteria defined in Section 10.5:
  1. *Caller-Owned Object Immutability:* Neither regex nor semantic input candidate objects are mutated in place.
  2. *Capture-Before-Transformation:* Original semantic qualification is captured in memory before secondary emitted copy is assigned `NON_SCORABLE_INFORMATIONAL`.
  3. *Structured-Record Consistency:* `EngineCorroborationRecord` accurately preserves original eligibility and references correct primary and secondary finding IDs.
  4. *No Independent-Finding Suppression:* Span overlap without identical predicate and compatible category does not suppress independent findings.
  5. *Score Correctness:* Corroborated findings contribute exactly one effective score (secondary weight = 0), preventing score inflation.
  6. *Conflict Preservation:* Semantic warnings/rejections do not silently delete or downgrade independent regex findings; conflicts are preserved and logged in `EngineConflictRecord`.
  7. *Metadata Consistency:* Secondary item `context_required` and `explanation` agree with structured corroboration records.

### Step 3.7: Canonical Subsystem Integration & Full Subsystem Regression Sign-Off
- **Scope:** Wire the canonical 6-stage sequence into `app/services/detection/service.py`:
  `Stage 1 (Regex)` + `Stage 2 (Semantic)` $\rightarrow$ `Stage 3 (Quotation Validation)` $\rightarrow$ `Stage 4 (Reconciliation)` $\rightarrow$ `Stage 5 (Contradiction Graph)` $\rightarrow$ `Stage 6 (Scoring Gate)`.
- **Explicit Boundary:** This step integrates semantic qualification **strictly inside** the advanced detection subsystem (`app/services/detection/`). It does **not** rewire the live `create_scan()` endpoint or touch `app/services/scan_services.py` (which is reserved exclusively for Phase 4).
- **Target Files:** `app/services/detection/service.py`.
- **Dependencies:** Steps 3.1–3.6.
- **Verification Criteria:** Full subsystem test suite execution:
  - 21 existing Phase 3 unit tests + 12 adversarial acceptance tests.
  - 41 Phase 1/2 targeted regression tests.
  - Subsystem regression suite passing with zero regressions.

---

## 16. Risks, Approved Design Decisions & Explicit Non-Goals

### 16.1 Approved Design Decisions (Resolved)
1. **Decision 1 — Case 5 Elided Payment Object Gating (APPROVED):**
   - *Policy:* Without independent recruitment/placement/onboarding payment context, an elided payment directive (*"Candidates must pay the agency"*) is rejected (`RejectionReason.NO_RECRUITMENT_CONTEXT`) with weight = 0 (Case 5A). With sufficient recruitment context, it qualifies as `CandidateEligibility.SCORABLE_AMBIGUOUS` with `FindingStatus.AMBIGUOUS_SIGNAL` (Case 5B).
   - *Score Contribution:* Maximum score contribution is strictly capped at `LOW` (**10**).
   - *Contradiction:* Zero automatic contradiction links (Tier 2B unlinked).
2. **Decision 2 — Reconciliation Module Location (APPROVED):**
   - *Policy:* Implement engine reconciliation in a dedicated new module: `app/services/detection/reconciliation.py`.
   - *Separation of Concerns:* Keep existing contradiction reconciliation in `quotation.py`. Engine reconciliation (merging regex + semantic findings) and contradiction reconciliation (resolving disclaimer graph edges) are separate, decoupled responsibilities.
3. **Decision 3 — Production Wiring Boundary (APPROVED):**
   - *Policy:* Phase 3 remains strictly scoped inside the advanced detection subsystem (`app/services/detection/`).
   - *Boundary:* Do not rewire the live `create_scan()` path in `app/services/scan_services.py`. Production scan integration remains a separate future milestone (Phase 4).

### 16.2 Explicit Non-Goals & Documented System Limitations for Phase 3
- **No LLM/Gemini Integration in Fast Path:** Phase 3 remains a 100% deterministic, local Python semantic parser. No external API calls or network latencies.
- **No Database Migrations or API Schema Changes:** Internal evidence generation changes only. REST API response models remain untouched.
- **No Modification of Frozen Scoring Formulas:** Multi-category anchor exclusion and compounding remain exactly as frozen in Phase 1.
- **No Live Scan Router Rewiring:** Live `POST /scan/` endpoint rewiring belongs to Phase 4.
- **Documented Schema Limitation 1 (`DetectionSource` Granularity):** The `DetectionSource` enum lacks distinct members for regex vs. deterministic semantic rules. Both are attributed to `DETERMINISTIC_RULE` to maintain backward compatibility.
- **Documented Schema Limitation 2 (`corroborating_finding_ids` Field):** The current `EvidenceItem` model does not contain a dedicated field for peer-engine corroboration foreign keys. Dual retention with secondary zero-weight items serves as an anti-double-counting workaround until future schema migration.
- **Documented Role Representation Limitation (Alleged Roles):** The `ActorRole` enum represents semantic entity categories (`EMPLOYER`, `AGENCY`) rather than epistemically qualified modal states. The distinction between an alleged collection role and a verified collection event is maintained through the governing `EpistemicFrame` (`REPORTED_CLAIM`) rather than inventing non-standard role enum members.

---

## 17. Final Design Readiness Verdict (Correction C)

# READY FOR FINAL ARCHITECTURAL REVIEW

### Verdict Justification
This revised specification (version `1.6.0-DRAFT`) resolves all remaining architectural review findings and establishes an evidence-proportionate design baseline:
1. **Case 8.2 Eligibility Ambiguity Resolved (Correction A):** Formally unified Case 8.2 classification as `CandidateEligibility.NON_SCORABLE_INFORMATIONAL` (`rejection_reason = None`, weight = 0), eliminating contradictory references to discretionary rejection while preserving Case 7.2 and Case 11 rejection policies.
2. **Phase 2 Invariant Separation (Correction B):** Section 13 explicitly differentiates existing, historically verified Phase 1/2 runtime invariants from proposed Phase 3 design requirements and enforcement mechanisms.
3. **Reconciliation Provenance Acceptance Criteria (Correction D):** Established seven explicit acceptance criteria across Sections 10.5 and 15 governing caller object immutability, capture-before-transformation, structured corroboration consistency, independent finding preservation, score correctness, conflict preservation, and metadata consistency.
4. **Scoring Policy Rectifications (Cases 3, 8, 12):** Explicitly classified non-directive third-party collection assertions, voluntary statutory exam fees, and unverified corporate allegations as `NON_SCORABLE_INFORMATIONAL` (0 pts).
5. **Universal Context-Gating Invariant:** Document-level co-occurrence is strictly insufficient for both Case 5B and Case 9B; scoring requires a demonstrable causal/conditional link between payment and the recruitment process.
6. **Canonical Pipeline Sequence & Quotation Validation:** Quotation validation runs strictly prior to engine reconciliation, verifying textual coordinate integrity without implying real-world truth or source authenticity.

### Evidentiary Scope and Implementation Boundaries
To maintain strict evidence proportionality, the operational status of this specification is explicitly bounded:
1. **Proposed Architecture and Acceptance Contract:** This document defines a proposed architecture, formal semantic taxonomy, and adversarial acceptance contract; it does **not** constitute working code.
2. **Historical Verification Baseline:** Existing Phase 1/2 invariants have historical verification evidence as documented in Section 13.
3. **No Implementation or Integration Testing Claimed:** Proposed Phase 3 components (including `SemanticEvidenceAdapter`, `reconciliation.py`, and epistemic frame classifiers) have **not** yet been implemented, integrated, or tested in runtime code.
4. **Acceptance Matrix Meaning:** The 20-row acceptance matrix defines intended adversarial behavior and evaluation criteria; it does not constitute a mathematical proof of the future semantic engine's runtime correctness.
5. **Architectural Approval vs. Implementation Authorization:** Formal architectural approval of this design specification is a distinct prerequisite and does **not** authorize or initiate implementation. Implementation remains subject to separate authorization.

**Final Status:** `DESIGN ONLY — PENDING ARCHITECTURAL APPROVAL (NO IMPLEMENTATION AUTHORIZED)`
