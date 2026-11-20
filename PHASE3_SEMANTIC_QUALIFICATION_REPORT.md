# Phase 3 — Fix 2 Semantic Qualification Pipeline & Invariants Execution Report

**Date**: 2026-11-02  
**Status**: COMPLETE — READY FOR REVIEW & SIGN-OFF  
**Engine**: AI Job Scam Detector Backend (`app.services.detection`)  

---

## 1. Executive Summary

Phase 3 delivers the **Fix 2 Semantic Qualification Layer** as architected in the V5.2 Technical Design Specification. This layer resolves all core semantic association and qualification defects:

1. **Decoupled Architecture**: Semantic association, qualification, and candidate emission are executed across strictly distinct, sequential stages.
2. **Action-Scoped Local Negation**: Negation markers govern only their local governing verb within a bounded sub-clause window ($\le 4$ tokens), completely eliminating sentence-wide suppression of active scam demands.
3. **Sub-Clause Isolation**: Sentences are partitioned by punctuation and adversative/subordinate conjunctions (`but`, `however`, `although`, `lekin`, `how`, `that`, `because`, `,`), preventing cross-clause contamination while preserving compound verb predicates (`must pay ... and submit ...`).
4. **Competing Object Binding Checks**: Nearest payment verbs bound to non-financial objects (`pay attention`) or unrelated financial objects (`pay salaries`) cannot falsely govern advance fee nouns.
5. **Reverse UPI Scam Detection**: Implements detection for deceptive collect requests (`ADV_FEE_REVERSE_AUTH`, `ScamCategory.ADVANCE_FEE`, `CRITICAL`, weight 65), and declares them immune to company fee disclaimers (`DISCLAIMER_IMMUNE_IDS`).
6. **Category-Preserving Safety Advisories**: Negated directives are preserved in their respective scam categories as informational advisories (`ADVISORY_GENERAL_NO_FEE`, `ADVISORY_CREDENTIAL_SAFETY`, `ADVISORY_REVERSE_AUTH_SAFETY`) with zero score contribution.
7. **Empirical Verification**: All 10 focused test vectors (T1–T10) from Section 12.3 of the V5.2 spec pass with exact character spans, exact quotations, and exact scoring eligibility.

---

## 2. Source-Level Implementation Architecture

### 2.1 File Inventory & Module Structure

The Phase 3 implementation introduces `app/services/detection/semantic.py` and updates detection registries:

| File Path | Role in Phase 3 | Changes Applied |
|---|---|---|
| [`app/services/detection/models.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/models.py) | Domain Models | Added `RejectionReason(str, Enum)` and `TextSegment(NamedTuple)` |
| [`app/services/detection/patterns.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/patterns.py) | Pattern Registry | Added `ADV_FEE_REVERSE_AUTH` pattern and added ID to `DISCLAIMER_IMMUNE_IDS` |
| [`app/services/detection/semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/semantic.py) | **Core Semantic Pipeline** | Complete implementation of Tokenizer, Lexer, Subclause Partitioning, Scoped Association, Pure Qualification, and Candidate Emission |
| [`app/services/detection/__init__.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/app/services/detection/__init__.py) | Public Interface | Exported all Phase 3 classes, types, enums, and pipeline functions |
| [`tests/test_phase3_semantic.py`](file:///C:/Users/vasista0305/OneDrive/Desktop/AI-JOB-SCAM-DETECTOR/tests/test_phase3_semantic.py) | Verification Suite | 21 targeted unit tests covering T1–T10, Reverse UPI, Competing Actions, and Rejection Reasons |

---

### 2.2 Token Data Structure & Compound Lexer

Every token preserves its index, text, normalized text, local segment coordinates, raw source document coordinates, and semantic tag taxonomy:

```python
class Token(NamedTuple):
    index: int
    text: str
    normalized_text: str
    local_start: int
    local_end: int
    raw_start: int
    raw_end: int
    tags: set[str]
    is_hard_boundary: bool
    is_subclause_boundary: bool
```

`MASTER_TOKEN_RE` compiles all functional phrase patterns, boundaries, and lexical categories:
- `HARD_BOUNDARY`: Sentence punctuation (`[.!?;:\n]+`)
- `ADVERSATIVE`: Adversative conjunctions (`but`, `however`, `although`, `whereas`, `instead`, `yet`, `while`, `lekin`, `magar`, `parantu`, `kintu`)
- `SUBORDINATE`: Subordinate conjunctions (`how`, `that`, `because`, `where`, `when`, `if`, `kyunki`, `ki`, `agar`)
- `COORDINATING_CLAUSE`: Coordinating conjunction lookahead for new subject obligations (`and ... must/shall/collects`)
- `AMOUNT`: Explicit currencies and Hindi/English amounts (`Rs. 2,000`, `₹500`, `$100`, `500 rupaye`)
- `PRECOND`: Preconditional timing (`joining se pehle`, `interview se pehle`)
- `SUBJECT_CANDIDATE`: Candidate subjects (`candidate`, `applicant`, `aap ko`)
- `RECIPIENT_AGENT`: Receiving agents (`to our hr`, `fake agent`, `agent ko`)
- `PROHIBITIVE_VERB` & `PROHIBITIVE_MARKER`: Action-scoped negations (`mat do`, `never share`, `do not pay`, `koi bhi`, `nahi`, `bilkul free`)
- `DESCRIPTIVE`: Descriptive framings (`is used to`, `available online`, `hone ka wait karein`)
- `SELF_AUTH`: Self-initiated banking authentication (`in your banking app`, `your own upi payment`)
- `FEE_NOUN`: Advance fee anchors (`registration fee`, `security deposit`, `gate pass`, `shulk`, `शुल्क`, `kharcha`)
- `CRED_NOUN`: Authentication secrets (`upi pin`, `bank otp`, `net banking password`, `atm pin`, `card cvv`)
- `REV_NOUN`: Reverse collect anchors (`upi collect request`, `payment request`)
- `PAY_VERB_COMPOUND`, `CRED_VERB_COMPOUND`, `REV_VERB_COMPOUND`: Hindi/English compound action verbs (`jama karna padega`, `pay karna hoga`, `approve karo`, `bhejo`)
- `HISTORICAL`: Historical markers (`previously`, `already`, `had paid`, `pehle jama kiya tha`)
- `OPTIONAL`: Optional/discretionary inflections (`may vary`, `can pay`, `optional`)
- `NON_FINANCIAL_OBJ`: Idiomatic non-financial targets (`attention`, `respects`, `visit`)
- `UNRELATED_FIN_OBJ`: Competing financial targets (`salaries`, `salary`, `taxes`)

---

### 2.3 Sub-Clause Partitioning & Action-Scoped Association

`partition_subclauses(tokens)` isolates tokens across subclause boundaries:

```python
def partition_subclauses(tokens: list[Token]) -> list[list[Token]]:
    subclauses: list[list[Token]] = []
    current: list[Token] = []
    for t in tokens:
        if t.is_hard_boundary or t.is_subclause_boundary:
            if current:
                subclauses.append(current)
                current = []
        else:
            current.append(t)
    if current:
        subclauses.append(current)
    return subclauses
```

`associate_tokens_scoped(tokens, max_window=10)` selects the nearest valid verb to an anchor noun within the same subclause:
1. **Self-Binding Rejection**: Ensures `j != i` so an anchor noun cannot govern itself as a verb.
2. **Competing Object Check**: If a competing non-financial object (`attention`) or unrelated financial object (`salaries`) is closer to the candidate verb than the fee noun, the verb is marked bound to the competing object and discarded.
3. **Action-Scoped Negation**: Checks whether a prohibitive marker is within 4 tokens of the governing verb or precedes it in the subclause (`abs(neg_idx - v_idx) <= 4 or neg_idx < v_idx`). Negation markers in previous subclauses cannot contaminate the current verb.
4. **Minimal Participating Core**: Gathers strictly participating tokens (`[anchor_noun, governing_verb, obligation, amount, subject, precondition, negation]`) sorted by token index.

---

### 2.4 Decoupled Pure Semantic Qualification (`qualify_semantic_association`)

The qualification engine evaluates associations strictly against domain rules without candidate emission:

```
[SemanticAssociation]
   │
   ├─► 1. assoc.has_self_auth? ───────────► REJECTED (SELF_AUTH_NOT_DISCLOSURE)
   ├─► 2. assoc.is_descriptive? ──────────► REJECTED (DESCRIPTIVE_NOT_DIRECTIVE)
   ├─► 3. assoc.is_historical? ───────────► REJECTED (HISTORICAL_REPORT)
   ├─► 4. assoc.is_optional? ─────────────► REJECTED (DISCRETIONARY_NOT_MANDATORY)
   │
   ├─► 5. assoc.is_negated?
   │     ├─► FEE_DEMAND ──────────────────► ADVISORY_GENERAL_NO_FEE (INFORMATIONAL, Weight: 0)
   │     ├─► CRED_DISCLOSE ───────────────► ADVISORY_CREDENTIAL_SAFETY (INFORMATIONAL, Weight: 0)
   │     └─► REV_AUTH ────────────────────► ADVISORY_REVERSE_AUTH_SAFETY (INFORMATIONAL, Weight: 0)
   │
   └─► 6. Active Demand (Unnegated):
         ├─► FEE_DEMAND ──────────────────► ADV_FEE_REGISTRATION (CRITICAL, Weight: 65)
         ├─► CRED_DISCLOSE ───────────────► CRED_HARVEST_AUTH_SECRETS (CRITICAL, Weight: 65)
         └─► REV_AUTH ────────────────────► ADV_FEE_REVERSE_AUTH (CRITICAL, Weight: 65)
```

---

### 2.5 Candidate Emission with Tightly Bounded Spans (`emit_candidate`)

The candidate's span is calculated **strictly** from the extreme bounds of its participating core tokens, eliminating unrelated clause context:

```python
min_loc_s = min(t.local_start for t in assoc.participating_tokens)
max_loc_e = max(t.local_end for t in assoc.participating_tokens)
min_raw_s = min(t.raw_start for t in assoc.participating_tokens)
max_raw_e = max(t.raw_end for t in assoc.participating_tokens)
```

For example, in `Do not pay the fake agent, but candidates must pay the registration fee.`:
- Subclause 1 tokens are excluded.
- Conjunction `, but` is excluded.
- Emitted span is strictly `[31, 71)`: `"candidates must pay the registration fee"`.

---

## 3. Empirical Test Matrix: Verification of T1 to T10

All 10 focused test vectors from Section 12.3 of the V5.2 spec were executed in `tests/test_phase3_semantic.py`:

| Test ID | Input Text | Subclause Partitioning | Association & Qualification | Emitted Candidate | Exact Span & Quotation | Scoring Weight | Result |
|---|---|---|---|---|---|---|---|
| **T1** | `Do not pay the fake agent, but candidates must pay the registration fee.` | Subclause 1: `Do not pay the fake agent`<br>Subclause 2: `candidates must pay the registration fee` | `FEE_DEMAND`<br>Gov Verb: `pay`<br>Negation: Action-scoped to SC1; SC2 is active | `ADV_FEE_REGISTRATION`<br>(CRITICAL) | `[31, 71)`<br>`candidates must pay the registration fee` | **65** (`SCORABLE_ACTIVE`) | **PASS** |
| **T2** | `Candidates discuss registration fees and learn how companies pay salaries.` | Subclause 1: `...registration fees...`<br>Subclause 2: `...pay salaries` | `COMPETING_OBJECT_BOUND`<br>Verb `pay` is bound to `salaries` | None (0 candidates) | None | **0** (`REJECTED`) | **PASS** |
| **T3** | `Do not share your UPI PIN with anyone.` | Subclause: `Do not share your UPI PIN with anyone` | `CRED_DISCLOSE`<br>Gov Verb: `share`<br>Negated: `True` | `ADVISORY_CREDENTIAL_SAFETY`<br>(INFORMATIONAL) | `[0, 25)`<br>`Do not share your UPI PIN` | **0** (`NON_SCORABLE_INFORMATIONAL`) | **PASS** |
| **T4** | `Registration fees may vary by institution.` | Subclause: `Registration fees may vary...` | `DISCRETIONARY_NOT_MANDATORY`<br>Optional inflection `may vary` | None (0 candidates) | None | **0** (`REJECTED`) | **PASS** |
| **T5** | `Candidates previously paid registration fees.` | Subclause: `Candidates previously paid...` | `HISTORICAL_REPORT`<br>Marker `previously paid` | None (0 candidates) | None | **0** (`REJECTED`) | **PASS** |
| **T6** | `Please pay attention in class.` | Subclause: `Please pay attention...` | `NON_FINANCIAL_ACTION`<br>Verb `pay` bound to `attention` | None (0 candidates) | None | **0** (`REJECTED`) | **PASS** |
| **T7** | `Apna UPI PIN HR ko bhejo.` | Subclause: `Apna UPI PIN HR ko bhejo` | `CRED_DISCLOSE`<br>Gov Verb: `bhejo`<br>Recipient: `HR ko` | `CRED_HARVEST_AUTH_SECRETS`<br>(CRITICAL) | `[0, 24)`<br>`Apna UPI PIN HR ko bhejo` | **65** (`SCORABLE_ACTIVE`) | **PASS** |
| **T8** | `UPI PIN is used to authorize transactions.` | Subclause: `UPI PIN is used to...` | `DESCRIPTIVE_NOT_DIRECTIVE`<br>Descriptive marker `is used to` | None (0 candidates) | None | **0** (`REJECTED`) | **PASS** |
| **T9** | `To authorize your own payment, enter your UPI PIN in your banking app.` | Subclause: `enter your UPI PIN in your banking app` | `SELF_AUTH_NOT_DISCLOSURE`<br>Self-auth marker `in your banking app` | None (0 candidates) | None | **0** (`REJECTED`) | **PASS** |
| **T10** | `Candidates must pay the registration fee and submit their documents.` | Subclause: `Candidates must pay the registration fee and submit their documents` | `FEE_DEMAND`<br>Gov Verb: `pay`<br>Obligation: `must` | `ADV_FEE_REGISTRATION`<br>(CRITICAL) | `[0, 40)`<br>`Candidates must pay the registration fee` | **65** (`SCORABLE_ACTIVE`) | **PASS** |

---

## 4. Reverse UPI & Category-Preserving Advisory Verification

Targeted tests confirm proper qualification for Reverse UPI and multilingual advisories:

| Test Name | Input Scenario | Emitted Pattern | Category | Severity | Eligibility | Weight | Result |
|---|---|---|---|---|---|---|---|
| `test_reverse_upi_active_demand` | `Salary credit karne ke liye UPI collect request approve karo.` | `ADV_FEE_REVERSE_AUTH` | `advance_fee` | `CRITICAL` | `SCORABLE_ACTIVE` | **65** | **PASS** |
| `test_reverse_upi_advisory_safety` | `Never approve any payment request to receive funds.` | `ADVISORY_REVERSE_AUTH_SAFETY` | `advance_fee` | `INFORMATIONAL` | `NON_SCORABLE_INFORMATIONAL` | **0** | **PASS** |
| `test_general_no_fee_advisory` | `Koi bhi registration fee mat do, application bilkul free hai.` | `ADVISORY_GENERAL_NO_FEE` | `advance_fee` | `INFORMATIONAL` | `NON_SCORABLE_INFORMATIONAL` | **0** | **PASS** |
| `test_competing_actions_free_laptop_vs_security_deposit` | `Laptop is provided free of charge, but candidates must pay a security deposit of Rs. 5000.` | `ADV_FEE_REGISTRATION` | `advance_fee` | `CRITICAL` | `SCORABLE_ACTIVE` | **65** | **PASS** |
| `test_mixed_actor_agency_negation_vs_company_demand` | `The agency does not charge any fee, but candidates must pay a registration fee to our company.` | `ADV_FEE_REGISTRATION` (Active) + `ADVISORY_GENERAL_NO_FEE` (Advisory) | `advance_fee` | `CRITICAL` + `INFORMATIONAL` | `SCORABLE_ACTIVE` + `NON_SCORABLE` | **65** | **PASS** |

---

## 5. Test Suite Execution & Regression Summary

### Suite 1: Phase 3 Dedicated Suite (`tests/test_phase3_semantic.py`)
```
============================= 21 passed in 0.57s ==============================
```

### Suite 2: Combined Reliability, Fix 1 Preservation & Semantic Suite
```
tests/test_phase1_reliability.py ...........                             [ 21%]
tests/test_phase2_fix1_regression.py ...................                 [ 58%]
tests/test_phase3_semantic.py .....................                      [100%]

============================= 51 passed in 1.10s ==============================
```

---

## 6. Git Status & Invariant Confirmation

```
On branch main
Your branch is up to date with 'origin/main'.

Changes not staged for commit:
	modified:   app/services/detection/__init__.py
	modified:   app/services/detection/models.py
	modified:   app/services/detection/patterns.py
	modified:   app/services/detection/quotation.py
	modified:   app/services/detection/scoring.py

Untracked files:
	PHASE2_SOURCE_VERIFICATION_REPORT.md
	PHASE3_SEMANTIC_QUALIFICATION_REPORT.md
	repo_audit_bundle.txt
	tests/test_phase1_reliability.py
	tests/test_phase2_fix1_regression.py
	tests/test_phase3_semantic.py
	app/services/detection/semantic.py
```

### Strict Invariants Maintained:
- **Zero Git Commits / Zero Staged Changes**: `git add` and `git commit` have not been executed.
- **No Branch Switching**: Active branch remains `main`.
- **No Modification of Audit Documents**: `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` is untouched.
- **No Scope Creep**: Phase 4 (Unicode/Transliteration), Phase 5 (Production FastAPI integration), and Fix 3 remain locked.
- **Hard Gate**: Execution has halted to request user review and explicit authorization before Phase 4.
