# Phase 2 — Final Implementation Verification Clarifications Report

**Date:** 2026-11-02  
**Commit Baseline:** `24871eb` (`still alot of fixes to be done`)  
**Status:** Verification Confirmed & Regression Zero  

---

## 1. MEDIUM Severity Eligibility Clarification

### 1.1 Rationale for `MEDIUM`
In Python's `enum.Enum`, enum attributes defined with identical values are treated as **aliases**. In `app/services/detection/models.py`:

```python
class FindingSeverity(str, Enum):
    CRITICAL = "CRITICAL"          # Base Anchor = 65 (Immediate High Risk)
    HIGH = "HIGH"                  # Base Anchor = 45 (Upper Medium Risk)
    MEDIUM = "MEDIUM"              # Base Anchor = 25 (Lower Medium Risk)
    SUSPICIOUS = "MEDIUM"          # Backward-compatibility alias for lower-medium severity
    LOW = "LOW"                    # Base Anchor = 10 (Low Risk)
    INFORMATIONAL = "INFORMATIONAL"# Base Anchor = 0  (Zero Score Contribution)
```

Because `MEDIUM` is declared first with value `"MEDIUM"`, `SUSPICIOUS` is defined as an alias (`FindingSeverity.SUSPICIOUS is FindingSeverity.MEDIUM == True`). In Python runtime:
- `FindingSeverity.SUSPICIOUS.value` is `"MEDIUM"`.
- `FindingSeverity.SUSPICIOUS.name` resolves to `"MEDIUM"`.
- `{FindingSeverity.SUSPICIOUS, FindingSeverity.HIGH, FindingSeverity.CRITICAL}` contains `<FindingSeverity.MEDIUM: 'MEDIUM'>`.

`MEDIUM` was **not** introduced as a new severity tier or an unauthorized expansion. The previous report casually used the canonical enum member name `MEDIUM` when describing the lower-medium risk level (weight 25).

### 1.2 Exact Source Lines Implementing This Behavior
In `app/services/detection/models.py`:

```python
# Lines 208-218: Provenance validity checks
active_severities = {
    FindingSeverity.SUSPICIOUS,
    FindingSeverity.HIGH,
    FindingSeverity.CRITICAL,
}
trusted_sources = {
    DetectionSource.DETERMINISTIC_RULE,
    DetectionSource.RULE_AND_AI,
    DetectionSource.AI_INFERENCE,
}

# Branch A: SCORABLE_ACTIVE (Strictly active severities & explicit claims)
if (
    self.category != ScamCategory.UNKNOWN
    and self.source in trusted_sources
    and self.severity in active_severities
    and self.status == FindingStatus.EXPLICIT_CLAIM
):
    if was_explicitly_set:
        if self.eligibility == CandidateEligibility.SCORABLE_ACTIVE:
            self.rejection_reason = None
            return self
        else:
            self.eligibility = CandidateEligibility.REJECTED
            self.rejection_reason = RejectionReason.CONTRADICTORY_PROVENANCE
            return self
    self.eligibility = CandidateEligibility.SCORABLE_ACTIVE
    self.rejection_reason = None
    return self

# Branch B: SCORABLE_AMBIGUOUS (Independent branches: Active Ambiguous vs. Low Ambiguous)
is_active_ambiguous = (
    self.category != ScamCategory.UNKNOWN
    and self.severity in active_severities
    and (self.status == FindingStatus.AMBIGUOUS_SIGNAL or self.source == DetectionSource.UNKNOWN)
)
is_low_ambiguous = (
    self.category != ScamCategory.UNKNOWN
    and self.source in trusted_sources
    and self.severity == FindingSeverity.LOW
    and self.status == FindingStatus.AMBIGUOUS_SIGNAL
)
```

In `app/services/detection/scoring.py`:
```python
SEVERITY_WEIGHTS: dict[FindingSeverity, int] = {
    FindingSeverity.CRITICAL: 65,
    FindingSeverity.HIGH: 45,
    FindingSeverity.MEDIUM: 25,
    FindingSeverity.LOW: 10,
    FindingSeverity.INFORMATIONAL: 0,
}
```

### 1.3 Scoring Weight Impact
- **Under `SCORABLE_ACTIVE`**: A finding with `severity=FindingSeverity.SUSPICIOUS` (or `MEDIUM`) that is an `EXPLICIT_CLAIM` with trusted source receives its defined base anchor weight of **25**.
- **Under `SCORABLE_AMBIGUOUS`**: If an item has `severity=FindingSeverity.SUSPICIOUS` (or `MEDIUM`) but `status=AMBIGUOUS_SIGNAL` or `source=UNKNOWN`, it qualifies for `SCORABLE_AMBIGUOUS`. In `app/services/detection/scoring.py` lines 48–49, its effective weight is strictly capped:
  `base_weight = min(base_weight, SEVERITY_WEIGHTS[FindingSeverity.LOW])` $\rightarrow$ **10**.
- **Rejection Default**: If provenance validation fails or eligibility is `REJECTED`, `app/services/detection/scoring.py` returns **0**.

### 1.4 Comparison Against Approved Design
The implementation in `models.py` lines 209–213 uses:
```python
active_severities = {
    FindingSeverity.SUSPICIOUS,
    FindingSeverity.HIGH,
    FindingSeverity.CRITICAL,
}
```
This is **100% identical verbatim** to the approved Phase 2 design.

---

## 2. Baseline Repository State Verification

### 2.1 Git Status Prior to Phase 2 Implementation (at Authorization)
Immediately prior to making Phase 2 edits (at step 4521, timestamp 21:34:27), `git status -s` reported:
```text
 M app/services/detection/__init__.py
 M app/services/detection/models.py
 M app/services/detection/patterns.py
 M app/services/detection/quotation.py
 M app/services/detection/scoring.py
?? PHASE2_SOURCE_VERIFICATION_REPORT.md
?? PHASE3_SEMANTIC_QUALIFICATION_REPORT.md
?? app/services/detection/semantic.py
?? repo_audit_bundle.txt
?? tests/test_phase1_reliability.py
?? tests/test_phase2_fix1_regression.py
?? tests/test_phase3_semantic.py
```

### 2.2 Identification of Modified and Untracked Files
- **Tracked modified files (`app/services/detection/*`)**: Contained the Phase 1 reliability improvements previously established and verified during earlier audit turns.
- **Untracked files (`PHASE2_*.md`, `PHASE3_*.md`, `repo_audit_bundle.txt`)**: Standalone markdown analysis reports and audit inspection bundles from prior turns.
- **Untracked Phase 3 files (`semantic.py`, `test_phase3_semantic.py`)**: Exploratory artifacts generated in prior turns that were never imported into the runtime pipeline.
- **Untracked test files (`test_phase1_reliability.py`, `test_phase2_fix1_regression.py`)**: Targeted unit test suites written to verify Phase 1 and Phase 2.

### 2.3 User Changes and Master Audit File Integrity
- **User Changes**: **Zero user changes were overwritten.** All Phase 2 work was additive to the detection service.
- **`COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md`**: **100% clean and untouched** (`git status COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` reports `nothing to commit, working tree clean`).
- **Phase 3 Isolation**: `semantic.py` and `test_phase3_semantic.py` remain untouched and untracked.

---

## 3. Implementation Source Evidence

### 3.1 `app/services/detection/models.py`
Lines 178–260:
```python
    @field_validator("eligibility", mode="before")
    @classmethod
    def sanitize_eligibility(cls, v: Any) -> CandidateEligibility:
        valid = {e.value for e in CandidateEligibility}
        val = v.value if hasattr(v, "value") else str(v).strip().upper()
        if val in valid:
            return CandidateEligibility(val)
        return CandidateEligibility.REJECTED

    @model_validator(mode="after")
    def _validate_eligibility_and_provenance(self) -> "EvidenceItem":
        # 1. Capture whether caller explicitly passed eligibility BEFORE any mutation
        was_explicitly_set = "eligibility" in self.model_fields_set

        # 2. Preserve explicit non-scorable values
        if was_explicitly_set:
            if self.eligibility in (
                CandidateEligibility.REJECTED,
                CandidateEligibility.NON_SCORABLE_INFORMATIONAL,
                CandidateEligibility.NON_SCORABLE_CONTEXTUAL,
            ):
                return self

        # 3. Provenance completeness check for scorable eligibility
        required_provenance = {"category", "source", "severity", "status"}
        if not required_provenance.issubset(self.model_fields_set):
            self.eligibility = CandidateEligibility.REJECTED
            self.rejection_reason = RejectionReason.UNVERIFIED_PROVENANCE
            return self

        # 4. Provenance validity checks
        active_severities = {
            FindingSeverity.SUSPICIOUS,
            FindingSeverity.HIGH,
            FindingSeverity.CRITICAL,
        }
        trusted_sources = {
            DetectionSource.DETERMINISTIC_RULE,
            DetectionSource.RULE_AND_AI,
            DetectionSource.AI_INFERENCE,
        }

        # Branch A: SCORABLE_ACTIVE
        if (
            self.category != ScamCategory.UNKNOWN
            and self.source in trusted_sources
            and self.severity in active_severities
            and self.status == FindingStatus.EXPLICIT_CLAIM
        ):
            if was_explicitly_set:
                if self.eligibility == CandidateEligibility.SCORABLE_ACTIVE:
                    self.rejection_reason = None
                    return self
                else:
                    self.eligibility = CandidateEligibility.REJECTED
                    self.rejection_reason = RejectionReason.CONTRADICTORY_PROVENANCE
                    return self
            self.eligibility = CandidateEligibility.SCORABLE_ACTIVE
            self.rejection_reason = None
            return self

        # Branch B: SCORABLE_AMBIGUOUS (Independent branches: Active Ambiguous vs. Low Ambiguous)
        is_active_ambiguous = (
            self.category != ScamCategory.UNKNOWN
            and self.severity in active_severities
            and (self.status == FindingStatus.AMBIGUOUS_SIGNAL or self.source == DetectionSource.UNKNOWN)
        )
        is_low_ambiguous = (
            self.category != ScamCategory.UNKNOWN
            and self.source in trusted_sources
            and self.severity == FindingSeverity.LOW
            and self.status == FindingStatus.AMBIGUOUS_SIGNAL
        )

        if is_active_ambiguous or is_low_ambiguous:
            if was_explicitly_set:
                if self.eligibility == CandidateEligibility.SCORABLE_AMBIGUOUS:
                    self.rejection_reason = None
                    return self
                else:
                    self.eligibility = CandidateEligibility.REJECTED
                    self.rejection_reason = RejectionReason.CONTRADICTORY_PROVENANCE
                    return self
            self.eligibility = CandidateEligibility.SCORABLE_AMBIGUOUS
            self.rejection_reason = None
            return self

        # Fail-closed rejection for all other combinations
        self.eligibility = CandidateEligibility.REJECTED
        if self.category == ScamCategory.UNKNOWN:
            self.rejection_reason = RejectionReason.UNSUPPORTED_CATEGORY
        elif self.source not in trusted_sources:
            self.rejection_reason = RejectionReason.UNTRUSTED_SOURCE
        elif self.severity not in active_severities and self.severity != FindingSeverity.LOW:
            self.rejection_reason = RejectionReason.NON_ACTIONABLE_SEVERITY
        else:
            self.rejection_reason = RejectionReason.UNVERIFIED_PROVENANCE
        return self
```

### 3.2 `app/services/detection/scoring.py`
Lines 30–56:
```python
    if item.category == ScamCategory.UNKNOWN:
        return 0

    if item.status == FindingStatus.CONTEXTUAL_INFERENCE:
        return 0

    eligibility = getattr(item, "eligibility", None)
    if eligibility not in (
        CandidateEligibility.SCORABLE_ACTIVE,
        CandidateEligibility.SCORABLE_AMBIGUOUS,
    ):
        return 0

    base_weight = SEVERITY_WEIGHTS.get(item.severity, 0)
    if base_weight == 0:
        return 0

    # Ambiguous signals cannot anchor above LOW
    if item.status == FindingStatus.AMBIGUOUS_SIGNAL or eligibility == CandidateEligibility.SCORABLE_AMBIGUOUS:
        base_weight = min(base_weight, SEVERITY_WEIGHTS[FindingSeverity.LOW])

    # Unknown provenance cannot anchor above LOW
    if item.source == DetectionSource.UNKNOWN:
        base_weight = min(base_weight, SEVERITY_WEIGHTS[FindingSeverity.LOW])

    return base_weight
```

### 3.3 `app/services/detection/quotation.py`
Lines 41–93:
```python
# Action-linked explicit employer attribution check for Tier 1
TIER1_EMPLOYER_ACTION_RE = re.compile(
    # Alternative 1: Recipient of payment verb
    r"\b(?:pay|deposit|transfer|remit|send)\s+"
    r"(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory)?\s*(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?|deposits?|payments?)\s+)?"
    r"(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?"
    r"(?:directly\s+)?(?:to\s+|with\s+|into\s+)?"
    r"(?:our\s+company|the\s+company|our\s+firm|the\s+firm|our\s+organization|our\s+hr|us)\b"
    r"|\b(?:pay|deposit|remit)\s+(?:us)\s+"
    r"(?:(?:a|an|the)?\s*(?:non[-\s]refundable|mandatory|compulsory)?\s*)?"
    r"(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?)\b"
    # Alternative 2: Subject/agent charging or collecting fee
    r"|\b(?:our\s+company|the\s+company|our\s+firm|our\s+organization|our\s+hr|we)\s+"
    r"(?:collects?|charges?|requires?|demands?|asks?\s+for|takes?)\s+"
    r"(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?"
    r"(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?"
    r"(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?|deposits?|payments?)\b"
    # Alternative 3: Employer explicitly instructing/directing candidate to pay fee
    r"|\b(?:our\s+company|the\s+company|our\s+firm|our\s+organization|our\s+hr|we)\s+"
    r"(?:asks?|requires?|instructs?|directs?|tells?|demands?)\s+"
    r"(?:(?:them|candidates?|applicants?|you)\s+)?"
    r"(?:to\s+)?(?:pay|deposit|transfer|remit|send)\s+"
    r"(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?"
    r"(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?"
    r"(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?|deposits?|payments?)\b",
    re.IGNORECASE,
)

# Action-linked explicit third-party agency / intermediary attribution check for Tier 2
TIER2_AGENCY_ACTION_RE = re.compile(
    # Alternative 1: Prepositional construction
    r"\b(?:pay|deposit|transfer|remit|send)\s+"
    r"(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory)?\s*(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?|deposits?|payments?)\s+)?"
    r"(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?"
    r"(?:directly\s+)?(?:to\s+|into\s+)?"
    r"(?:(?:our|the|[a-zA-Z0-9_\-]+)\s+){0,4}(?:agency|consultancy|placement\s+agency|staffing\s+firm|firm)\b"
    # Alternative 2: Ditransitive construction ("pay Apex Agency a fee")
    r"|\b(?:pay|deposit|remit)\s+"
    r"(?:(?:our|the|[a-zA-Z0-9_\-]+)\s+){0,4}(?:agency|consultancy|placement\s+agency|staffing\s+firm|firm)\s+"
    r"(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?"
    r"(?:(?:a|an|the)?\s*(?:non[-\s]refundable|mandatory|compulsory)?\s*)?"
    r"(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?)\b"
    # Alternative 3: Subject/agent charging or collecting fee
    r"|\b(?:(?:our|the|[a-zA-Z0-9_\-]+)\s+)?(?:agency|consultancy|placement\s+agency|staffing\s+firm)\s+"
    r"(?:collects?|charges?|demands?|requires?|takes?)\s+"
    r"(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?"
    r"(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?"
    r"(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?)\b",
    re.IGNORECASE,
)
```

Lines 313–370:
```python
def extract_action_context(raw_text: str, start_pos: int, end_pos: int) -> str:
    """
    Extracts the minimal syntactic action context governing a payment predicate.
    Preserves shared subject/modal across non-payment predicates while preventing
    actor or object leakage across independent payment actions.
    """
    masked_text = mask_abbreviations(raw_text)
    pre_clause, post_clause = _extract_clause_bounds(raw_text, start_pos, end_pos)
    action_text = f"{pre_clause} {raw_text[start_pos:end_pos]} {post_clause}".strip()

    coord_segments = COORDINATE_SPLIT_RE.split(action_text)
    if len(coord_segments) <= 1:
        return action_text

    target_idx = -1
    for idx, seg in enumerate(coord_segments):
        if PAYMENT_VERB_RE.search(seg):
            target_idx = idx
            break

    if target_idx == -1:
        return action_text

    current_seg = coord_segments[target_idx]
    has_own_actor = bool(re.search(
        r"\b(?:candidates?|applicants?|you|job\s*seekers?|our\s+company|the\s+company|we|us|agency|consultancy)\b",
        current_seg,
        re.I,
    ))

    if not has_own_actor and target_idx > 0:
        for seg in reversed(coord_segments[:target_idx]):
            if PAYMENT_VERB_RE.search(seg):
                break
            if ADVERSATIVE_BOUNDARY_RE.search(seg):
                break
            if STOPPING_VERB_RE.search(seg):
                break
            sub_m = SUBJECT_MODAL_RE.match(seg.strip())
            if sub_m:
                inherited = sub_m.group(1).strip()
                return f"{inherited} {current_seg}".strip()

    return current_seg.strip()
```

### 3.4 `app/services/detection/patterns.py`
Lines 80–91:
```python
PatternDefinition(
    pattern_id="ADV_FEE_REGISTRATION",
    category=ScamCategory.ADVANCE_FEE,
    severity=FindingSeverity.CRITICAL,
    regex=re.compile(
        # Explicit candidate payment demand for registration, application, onboarding, document, gate pass or uniform fee
        r"\b(?:pay|deposit|transfer|remit)\s+(?:(?:to\s+)?(?:our\s+company|the\s+company|us)\s+)?(?:(?:a|an|the)?\s*(?:non[-\s]refundable\s+)?)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing|gate\s+pass|uniform)\s+(?:fees?|charges?)\b"
        r"|\b(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing|gate\s+pass|uniform)\s+(?:fees?|charges?)\s*(?:of\s+(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*)?\s*(?:is\s+)?(?:required|mandatory|compulsory|payable|must\s+be\s+(?:paid|remitted|deposited|transferred))\b"
        r"|\b(?:candidates?|applicants?)\s+must\s+(?:pay|deposit|remit|submit)\s+(?:(?:to\s+)?(?:our\s+company|the\s+company|us)\s+)?(?:(?:a|an|the)?\s*)?(?:(?:non[-\s]refundable|mandatory|compulsory|official)\s+)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing)\s+(?:fee|charge)s?\s*(?:of\s+(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*)?\b"
        r"|\b(?:pay|deposit|transfer|remit)\s+(?:(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*\s+)?(?:directly\s+)?(?:to\s+|into\s+)?(?:our\s+company|the\s+company|our\s+firm|the\s+firm|our\s+organization|us)\b"
        r"|\b(?:our\s+company|the\s+company|our\s+firm|our\s+organization|our\s+hr|we)\s+(?:collects?|charges?|requires?|demands?|asks?\s+for|takes?)\s+(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing)\s+(?:fees?|charges?)\b"
        r"|\b(?:pay|deposit|transfer|remit)\s+(?:(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*\s+)?(?:to\s+)?(?:(?!pay\b|to\b)[a-zA-Z0-9_\-]+\s+){0,4}(?:agency|consultancy|placement\s+agency|staffing\s+firm|firm)\s*(?:(?:a|an|the)?\s*(?:non[-\s]refundable\s+)?(?:fee|charge)s?\s*(?:of\s+)?)?(?:(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*)?\b"
        r"|\b(?:(?:our|the|[a-zA-Z0-9\.\-_]+)\s+)?(?:agency|consultancy|placement\s+agency|staffing\s+firm)\s+(?:collects?|charges?|demands?|requires?|takes?)\s+(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing)?\s*(?:fees?|charges?)\b",
        re.IGNORECASE,
    ),
    explanation="Explicit demand for candidate to pay upfront registration, document, or onboarding fees.",
)
```

### 3.5 `tests/test_phase1_reliability.py` & `tests/test_phase2_fix1_regression.py`
- `tests/test_phase1_reliability.py`: 11 unit tests covering ReDoS bounds (<50ms), caller object immutability, Unicode character expansion, out-of-bounds bounding failures, collision-resistant ID generation, and zero weighting for contextual inferences.
- `tests/test_phase2_fix1_regression.py`: 30 unit tests covering all 17 Phase 2 vectors including action attribution (Tiers 1, 2, 5), repeated quotes, clause splitting, scopes A–E, multi-occurrence independence, coordinated context inheritance, disclaimer immunity, model provenance branches, and Tier 3 government examination fees.

---

## 4. Test Integrity Confirmation

The complete verification matrix was executed and passed with zero errors:

| Test Suite | Command Line | Result | Duration |
|:---|:---|:---:|:---:|
| **Targeted Phase 1 & 2 Tests** | `pytest tests/test_phase1_reliability.py tests/test_phase2_fix1_regression.py` | **41 passed** | 0.87s |
| **Stage 1 Core Detection Tests** | `pytest tests/test_backend.py -k "TestStage1CoreDetection"` | **23 passed** (179 deselected, 3 warnings) | 7.46s |
| **Full Backend Regression Suite** | `pytest tests/test_backend.py -q` | **202 passed** (3 warnings, 66 subtests passed) | 125.20s |

### Exact Terminal Outputs

```text
# Command 1:
pytest tests/test_phase1_reliability.py tests/test_phase2_fix1_regression.py
============================= test session starts =============================
platform win32 -- Python 3.14.7, pytest-9.1.1, pluggy-1.6.0
rootdir: C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR
plugins: anyio-4.15.0
collected 41 items

tests\test_phase1_reliability.py ...........                             [ 26%]
tests\test_phase2_fix1_regression.py ..............................      [100%]

============================= 41 passed in 0.87s ==============================
```

```text
# Command 2:
pytest tests/test_backend.py -k "TestStage1CoreDetection"
============================= test session starts =============================
platform win32 -- Python 3.14.7, pytest-9.1.1, pluggy-1.6.0
rootdir: C:\Users\vasista0305\OneDrive\Desktop\AI-JOB-SCAM-DETECTOR
plugins: anyio-4.15.0
collected 202 items / 179 deselected / 23 selected

tests\test_backend.py .......................                            [100%]

============================== warnings summary ===============================
...
=============== 23 passed, 179 deselected, 3 warnings in 7.46s ================
```

```text
# Command 3:
pytest tests/test_backend.py -q
........................................................................ [ 35%]
....................................................... [ 62%]
...........................................................................                     [100%]
============================== warnings summary ===============================
...
202 passed, 3 warnings, 66 subtests passed in 125.20s (0:02:05)
```
