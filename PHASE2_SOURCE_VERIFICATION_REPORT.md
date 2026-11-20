# Phase 2 — Fix 1 Semantic Baseline Preservation & Source-Level Verification Report

This document contains the complete source-level verification and empirical audit for Phase 2 of the Stage 1 detection engine hardening.

---

## 1. Complete Source Implementations & Excerpts

### 1.1 Clause Boundary & Framing Regexes
**Source**: `app/services/detection/quotation.py`

```python
# Fine-grained clause boundaries: sentence punctuation and coordinating/adversative conjunctions
CLAUSE_BOUNDARY_RE = re.compile(
    r"[\.\!\?\;\n]+"
    r"|,\s*(?:and|but|however|yet|while|whereas|although)\b"
    r"|\b(?:but|whereas|however|yet|although|in\s+reality|on\s+the\s+contrary)\b"
    r"|\band\s+(?:(?:the|our)\s+)?(?:candidates?|applicants?|job\s*seekers?|you|we|our\s+company|the\s+company|agency|consultancy)\s+(?:must|shall|need\s+to|should|have\s+to|are\s+required\s+to|will|collects?|charges?)\b",
    re.IGNORECASE,
)

# Clause-level warning framing: evaluates whether the governing clause is reported speech/scam warning
CLAUSE_WARNING_FRAMING_RE = re.compile(
    r"\b(?:scam\s+alert|fraud\s+alert)\b"
    r"|\b(?:warning|caution)\s*:\s*(?:scam\s+alert|fraud\s+alert|beware|do\s+not\s+(?:pay|transfer|remit|fall\s+for)|scammers?|fraudsters?|fake|unauthorized)\b"
    r"|\bbeware\s+of\s+(?:scams?|scammers?|fraudsters?|fraud|fake|unauthorized)\b"
    r"|\b(?:scammers?|fraudsters?|fake\s+recruiters?|unauthorized\s+(?:agencies|agents?|persons?)|unscrupulous\s+elements?)\s+(?:are\s+)?(?:falsely\s+)?(?:claims?|claiming|demands?|demanding|asks?|asking|collects?|collecting|promising|solicits?|soliciting|who\s+say|who\s+ask|who\s+falsely\s+claim)\b"
    r"|\b(?:falsely\s+(?:claiming|claimed|claim)|fake\s+claims?|fraudulent\s+claims?|do\s+not\s+fall\s+for|do\s+not\s+pay)\b"
    r"|\b(?:report\s+(?:them|scams?|fraud|suspicious)|should\s+report|please\s+report)\b",
    re.IGNORECASE,
)
```

### 1.2 Action-Linked Charging-Entity Attribution Regexes
**Source**: `app/services/detection/quotation.py`

```python
# Action-linked explicit employer attribution check for Tier 1
TIER1_EMPLOYER_ACTION_RE = re.compile(
    # Recipient of payment verb
    r"\b(?:pay|deposit|transfer|remit|send)\s+(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:directly\s+)?(?:to\s+|with\s+|into\s+)?(?:our\s+company|the\s+company|our\s+firm|the\s+firm|our\s+organization|our\s+hr|us)\b"
    r"|\b(?:pay|deposit|remit)\s+(?:us)\s+(?:(?:a|an|the)?\s*(?:non[-\s]refundable|mandatory|compulsory)?\s*)?(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?)\b"
    # Subject/agent charging or collecting fee
    r"|\b(?:our\s+company|the\s+company|our\s+firm|our\s+organization|our\s+hr|we)\s+(?:collects?|charges?|requires?|demands?|asks?\s+for|takes?)\s+(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?|deposits?|payments?)\b"
    # Fee explicitly identified as company fee
    r"|\b(?:our\s+company(?:'s)?|the\s+company(?:'s)?|our\s+firm(?:'s)?)\s+(?:registration|recruitment|application|onboarding|placement)\s+(?:fees?|charges?)\b",
    re.IGNORECASE,
)

# Action-linked explicit third-party agency / intermediary attribution check for Tier 2
TIER2_AGENCY_ACTION_RE = re.compile(
    # Recipient of payment verb (including named agencies like "ABC Placement Agency", "XYZ Consultancy")
    r"\b(?:pay|deposit|transfer|remit|send)\s+(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:directly\s+)?(?:to\s+|with\s+|into\s+)?(?:[a-zA-Z0-9\.\-_]+\s+){0,6}(?:agency|consultancy|placement\s+agency|staffing\s+firm|consultant|intermediary|third[-\s]party)\b"
    r"|\b(?:pay|deposit|transfer|remit)\s+(?:to\s+)?(?:[a-zA-Z0-9\.\-_]+\s+){1,6}(?:agency|consultancy|placement\s+agency|staffing\s+firm)\s+(?:(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*)\b"
    # Subject/agent collecting or charging fee
    r"|\b(?:(?:our|the|[a-zA-Z0-9\.\-_]+)\s+)?(?:agency|consultancy|placement\s+agency|staffing\s+firm|consultant|third[-\s]party)\s+(?:collects?|charges?|demands?|requires?|takes?)\s+(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?|deposits?|payments?)\b"
    # Fee explicitly identified as agency fee
    r"|\b(?:(?:our|the|[a-zA-Z0-9\.\-_]+)\s+)?(?:agency|consultancy|placement\s+agency)(?:'s)?\s+(?:registration|recruitment|application|onboarding|placement|processing)?\s*(?:fees?|charges?)\b",
    re.IGNORECASE,
)

EMPLOYER_EXPLICIT_RE = TIER1_EMPLOYER_ACTION_RE
AGENCY_EXPLICIT_RE = TIER2_AGENCY_ACTION_RE
```

### 1.3 Clause Bounds Extraction
**Source**: `app/services/detection/quotation.py`

```python
def _extract_clause_bounds(raw_content: str, start_pos: int, end_pos: int) -> tuple[str, str]:
    pre_text = raw_content[max(0, start_pos - 150) : start_pos]
    post_text = raw_content[end_pos : min(len(raw_content), end_pos + 150)]

    # Protect abbreviations from premature period splitting
    protected_pre = ABBREVIATIONS_PATTERN.sub(r"\1__DOT__", pre_text)
    protected_post = ABBREVIATIONS_PATTERN.sub(r"\1__DOT__", post_text)

    # Split on sentence boundaries and coordinating/adversative conjunctions
    pre_clause = CLAUSE_BOUNDARY_RE.split(protected_pre)[-1].replace("__DOT__", ".")
    post_clause = CLAUSE_BOUNDARY_RE.split(protected_post)[0].replace("__DOT__", ".")

    return pre_clause, post_clause
```

### 1.4 Quotation Validation
**Source**: `app/services/detection/quotation.py`

```python
def validate_evidence_quotation(finding: EvidenceItem, raw_content: str) -> EvidenceItem:
    res = finding.model_copy(deep=True)

    if not res.matched_text or not res.matched_text.strip():
        if res.status == FindingStatus.EXPLICIT_CLAIM:
            res.status = FindingStatus.CONTEXTUAL_INFERENCE
        if res.severity == FindingSeverity.CRITICAL:
            res.severity = FindingSeverity.HIGH
        res.matched_text = None
        res.start_pos = None
        res.end_pos = None
        return res

    quote = res.matched_text.strip()

    # Verify existing start_pos and end_pos if provided
    if res.start_pos is not None and res.end_pos is not None:
        if 0 <= res.start_pos < res.end_pos <= len(raw_content):
            slice_text = raw_content[res.start_pos:res.end_pos]
            if slice_text.strip().lower() == quote.lower():
                # Overwrite matched_text with exact raw slice
                res.matched_text = slice_text
                occurrences = [(res.start_pos, res.end_pos)]
            else:
                # Mismatched span content -> fail closed
                res.status = FindingStatus.CONTEXTUAL_INFERENCE
                res.matched_text = None
                res.start_pos = None
                res.end_pos = None
                if res.severity == FindingSeverity.CRITICAL:
                    res.severity = FindingSeverity.HIGH
                return res
        else:
            # Out of bounds span -> fail closed
            res.status = FindingStatus.CONTEXTUAL_INFERENCE
            res.matched_text = None
            res.start_pos = None
            res.end_pos = None
            if res.severity == FindingSeverity.CRITICAL:
                res.severity = FindingSeverity.HIGH
            return res
    else:
        # Search directly on raw_content using re.finditer without .lower() index math
        occurrences = []
        escaped_quote = re.escape(quote)
        for m in re.finditer(escaped_quote, raw_content, re.IGNORECASE):
            occurrences.append((m.start(), m.end()))

        # If not found directly, try flexible whitespace
        if not occurrences:
            words = [re.escape(w) for w in quote.split()]
            if words:
                ws_pattern = r"\s+".join(words)
                for m in re.finditer(ws_pattern, raw_content, re.IGNORECASE):
                    occurrences.append((m.start(), m.end()))

        if not occurrences:
            res.status = FindingStatus.CONTEXTUAL_INFERENCE
            res.matched_text = None
            res.start_pos = None
            res.end_pos = None
            if res.severity == FindingSeverity.CRITICAL:
                res.severity = FindingSeverity.HIGH
            return res

        if len(occurrences) == 1:
            # Deterministically resolved to the unique occurrence
            res.start_pos = occurrences[0][0]
            res.end_pos = occurrences[0][1]
            res.matched_text = raw_content[res.start_pos:res.end_pos]
        else:
            # Multiple identical quotations exist without caller-provided offsets.
            # Fail safely: leave offsets unresolved (None) to avoid arbitrary list-order guessing.
            res.start_pos = None
            res.end_pos = None

    has_active_unnegated_claim = False
    all_negated = True

    for occ_s, occ_e in occurrences:
        pre_clause, post_clause = _extract_clause_bounds(raw_content, occ_s, occ_e)
        occ_quote = raw_content[occ_s:occ_e]

        # Check intra-clause warning framing (reported speech in fraud warning)
        if CLAUSE_WARNING_FRAMING_RE.search(pre_clause):
            is_neg = True
        else:
            is_neg = is_occurrence_negated(pre_clause, post_clause, occ_quote)

        if not is_neg:
            all_negated = False
            has_active_unnegated_claim = True

    if all_negated:
        # All occurrences are negated or reported speech
        res.severity = FindingSeverity.INFORMATIONAL
        res.status = FindingStatus.AMBIGUOUS_SIGNAL
        res.explanation = f"Quotation was evaluated in context and determined to be negated or part of a scam warning: '{res.matched_text}'."
    elif has_active_unnegated_claim:
        # Preserve intrinsically ambiguous findings; only promote to EXPLICIT_CLAIM if not already AMBIGUOUS_SIGNAL
        if res.status != FindingStatus.AMBIGUOUS_SIGNAL:
            res.status = FindingStatus.EXPLICIT_CLAIM

    return res
```

### 1.5 Contradiction Reconciliation & Attribution
**Source**: `app/services/detection/quotation.py`

```python
def reconcile_contradictions(items: list[EvidenceItem], raw_content: str) -> list[EvidenceItem]:
    result_items: list[EvidenceItem] = [it.model_copy(deep=True) for it in items]
    existing_finding_ids: set[str] = {it.finding_id for it in result_items if it.finding_id}

    # 1. Discover company no-fee disclaimers in document
    existing_disclaimer_spans: set[tuple[int, int]] = {
        (it.start_pos, it.end_pos)
        for it in result_items
        if it.id == "DISCLAIMER_COMPANY_NO_FEE" and it.start_pos is not None and it.end_pos is not None
    }
    existing_disclaimer_quotes: set[str] = {
        it.matched_text
        for it in result_items
        if it.id == "DISCLAIMER_COMPANY_NO_FEE" and (it.start_pos is None or it.end_pos is None) and it.matched_text
    }

    disclaimer_matches = list(COMPANY_FEE_DISCLAIMER_RE.finditer(raw_content))
    for m in disclaimer_matches:
        d_span = (m.start(), m.end())
        d_quote = m.group(0).strip()
        if d_span in existing_disclaimer_spans:
            continue
        if not existing_disclaimer_spans and d_quote in existing_disclaimer_quotes:
            continue

        d_idx = 1
        while f"DISCLAIMER_COMPANY_NO_FEE_{d_idx}" in existing_finding_ids:
            d_idx += 1
        new_fid = f"DISCLAIMER_COMPANY_NO_FEE_{d_idx}"
        existing_finding_ids.add(new_fid)
        existing_disclaimer_spans.add(d_span)

        disc_item = EvidenceItem(
            id="DISCLAIMER_COMPANY_NO_FEE",
            category=ScamCategory.ADVANCE_FEE,
            source=DetectionSource.DETERMINISTIC_RULE,
            severity=FindingSeverity.INFORMATIONAL,
            status=FindingStatus.EXPLICIT_CLAIM,
            matched_text=d_quote,
            explanation="Company policy statement disclaiming registration or recruitment fees.",
            finding_id=new_fid,
            start_pos=m.start(),
            end_pos=m.end(),
            eligibility=CandidateEligibility.NON_SCORABLE_INFORMATIONAL,
        )
        result_items.append(disc_item)

    # 2. Deterministically resolve missing start_pos / end_pos for items where unambiguous
    claimed_spans: set[tuple[int, int]] = {
        (it.start_pos, it.end_pos)
        for it in result_items
        if it.start_pos is not None and it.end_pos is not None
    }

    missing_by_quote: dict[str, list[EvidenceItem]] = defaultdict(list)
    for it in result_items:
        if (it.start_pos is None or it.end_pos is None) and it.matched_text:
            missing_by_quote[it.matched_text.strip()].append(it)

    for quote, it_list in missing_by_quote.items():
        all_occ: list[tuple[int, int]] = [
            (m.start(), m.end())
            for m in re.finditer(re.escape(quote), raw_content, re.IGNORECASE)
        ]
        if not all_occ:
            words = [re.escape(w) for w in quote.split()]
            if words:
                ws_pattern = r"\s+".join(words)
                all_occ = [
                    (m.start(), m.end())
                    for m in re.finditer(ws_pattern, raw_content, re.IGNORECASE)
                ]

        unclaimed = [s for s in all_occ if s not in claimed_spans]
        if len(it_list) == 1 and len(unclaimed) == 1:
            it = it_list[0]
            it.start_pos, it.end_pos = unclaimed[0]
            it.matched_text = raw_content[it.start_pos:it.end_pos]
            claimed_spans.add(unclaimed[0])
        else:
            for it in it_list:
                it.start_pos = None
                it.end_pos = None

    # 3. Ensure every item has a unique, deterministic finding_id
    for it in result_items:
        if not it.finding_id:
            c = 1
            while f"{it.id}_{c}" in existing_finding_ids:
                c += 1
            it.finding_id = f"{it.id}_{c}"
            existing_finding_ids.add(it.finding_id)

    # 4. Discover Candidate Contradiction Edges under Five-Tier Framework
    disclaimers = [it for it in result_items if it.id == "DISCLAIMER_COMPANY_NO_FEE"]
    candidate_edges: set[tuple[str, str]] = set()

    for disc in disclaimers:
        for f in result_items:
            # Exclude disclaimers themselves and immune patterns
            if f.id == "DISCLAIMER_COMPANY_NO_FEE":
                continue
            if f.id in DISCLAIMER_IMMUNE_IDS:
                continue
            if f.severity == FindingSeverity.INFORMATIONAL:
                continue
            if f.category != ScamCategory.ADVANCE_FEE:
                continue

            # Check Entity / Obligation Tier for advance fee demands
            if f.id == "ADV_FEE_REGISTRATION":
                if f.start_pos is None or f.end_pos is None:
                    if not f.context_required:
                        f.context_required = (
                            "Unverified charging entity: An upfront fee is demanded, but the receiving entity is "
                            "unspecified. A company disclaimer exists elsewhere in the document, but cannot be "
                            "assumed to cover this unverified demand. Verify with the employer directly before "
                            "transferring funds."
                        )
                    continue

                pre_clause, post_clause = _extract_clause_bounds(raw_content, f.start_pos, f.end_pos)
                enclosing_context = f"{pre_clause} {f.matched_text or ''} {post_clause}"

                is_employer = bool(TIER1_EMPLOYER_ACTION_RE.search(enclosing_context))
                is_agency = bool(TIER2_AGENCY_ACTION_RE.search(enclosing_context))
                disc_repudiates_agency = bool(DISCLAIMER_AGENCY_REPUDIATION_RE.search(disc.matched_text or ""))

                if is_agency:
                    if disc_repudiates_agency:
                        # Tier 2 Scenario A: Agency demand explicitly repudiated by employer disclaimer
                        candidate_edges.add((f.finding_id, disc.finding_id))
                    else:
                        # Tier 2 Scenario B: Generic employer disclaimer does not link to agency demand
                        if not f.context_required:
                            f.context_required = (
                                "Independent agency fee: An upfront fee is demanded by a third-party agency or "
                                "consultancy. The company disclaims direct recruitment fees, but does not explicitly "
                                "repudiate external agency fees. Verify whether this agency is officially authorized "
                                "before paying."
                            )
                elif is_employer:
                    # Tier 1: Employer intake fee contradicted by employer disclaimer
                    candidate_edges.add((f.finding_id, disc.finding_id))
                else:
                    # Tier 5: Unknown/unstated charging entity -> preserve uncertainty
                    if not f.context_required:
                        f.context_required = (
                            "Unverified charging entity: An upfront fee is demanded, but the receiving entity is "
                            "unspecified. A company disclaimer exists elsewhere in the document, but cannot be "
                            "assumed to cover this unverified demand. Verify with the employer directly before "
                            "transferring funds."
                        )

    # 4. Filter validated edges against active finding registry (Zero Dangling Pointers)
    valid_ids = {it.finding_id for it in result_items if it.finding_id}
    validated_edges = {
        (src, dst) for src, dst in candidate_edges
        if src in valid_ids and dst in valid_ids and src != dst
    }

    # 5. Build symmetric bidirectional adjacency map
    adj: dict[str, set[str]] = defaultdict(set)
    for src, dst in validated_edges:
        adj[src].add(dst)
        adj[dst].add(src)

    # 6. Assign sorted deterministic relationships and update human-readable context
    item_by_id = {it.finding_id: it for it in result_items if it.finding_id}
    for it in result_items:
        if it.finding_id and it.finding_id in adj:
            target_ids = sorted(adj[it.finding_id])
            it.contradicts_finding_ids = target_ids

            # Update context_required
            target_quotes = [
                item_by_id[tid].matched_text
                for tid in target_ids
                if tid in item_by_id and item_by_id[tid].matched_text
            ]
            target_summary = ", ".join(f"'{q}'" for q in target_quotes)
            if it.id == "DISCLAIMER_COMPANY_NO_FEE":
                it.context_required = f"Contradicts upfront payment demand {target_summary}."
            else:
                it.context_required = (
                    f"Contradiction detected: Conflicts with company disclaimer ({target_summary}). "
                    f"Verify with official employer before transferring funds."
                )
        else:
            it.contradicts_finding_ids = []

    return result_items
```

---

## 2. Five Mandatory Attribution Test Vectors & Empirical Outputs

All vectors were evaluated against a document containing the standard company disclaimer:
`"Our company does not charge candidates any registration or recruitment fees."`

| Test Vector | Finding Category | Entity Tier | Finding Status | Severity | Eligibility | Effective Score | Context Required Explanation | Contradicts IDs |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- | :--- |
| **Vector 1**: `"We are hiring software engineers; candidates must pay a registration fee of Rs. 500."` | `advance_fee` | **Tier 5** (Unattributed) | `EXPLICIT_CLAIM` | `CRITICAL` | `SCORABLE_ACTIVE` | **65** | `"Unverified charging entity: An upfront fee is demanded, but the receiving entity is unspecified. A company disclaimer exists elsewhere in the document, but cannot be assumed to cover this unverified demand. Verify with the employer directly before transferring funds."` | `[]` *(Unlinked)* |
| **Vector 2**: `"Our company is hiring immediately. Candidates must pay an application processing fee."` | `advance_fee` | **Tier 5** (Unattributed) | `EXPLICIT_CLAIM` | `CRITICAL` | `SCORABLE_ACTIVE` | **65** | `"Unverified charging entity: An upfront fee is demanded, but the receiving entity is unspecified. A company disclaimer exists elsewhere in the document, but cannot be assumed to cover this unverified demand. Verify with the employer directly before transferring funds."` | `[]` *(Unlinked)* |
| **Vector 3**: `"Pay Rs. 500 directly to our company."` | `advance_fee` | **Tier 1** (Employer) | `EXPLICIT_CLAIM` | `CRITICAL` | `SCORABLE_ACTIVE` | **65** | `"Contradiction detected: Conflicts with company disclaimer ('Our company does not charge candidates any registration or recruitment fees'). Verify with official employer before transferring funds."` | `['DISCLAIMER_COMPANY_NO_FEE_1']` |
| **Vector 4**: `"Our company collects a mandatory registration fee."` | `advance_fee` | **Tier 1** (Employer) | `EXPLICIT_CLAIM` | `CRITICAL` | `SCORABLE_ACTIVE` | **65** | `"Contradiction detected: Conflicts with company disclaimer ('Our company does not charge candidates any registration or recruitment fees'). Verify with official employer before transferring funds."` | `['DISCLAIMER_COMPANY_NO_FEE_1']` |
| **Vector 5**: `"Pay ABC Placement Agency Rs. 1,000."` | `advance_fee` | **Tier 2** (Agency Scenario B) | `EXPLICIT_CLAIM` | `CRITICAL` | `SCORABLE_ACTIVE` | **65** | `"Independent agency fee: An upfront fee is demanded by a third-party agency or consultancy. The company disclaims direct recruitment fees, but does not explicitly repudiate external agency fees. Verify whether this agency is officially authorized before paying."` | `[]` *(Unlinked)* |

---

## 3. Repeated Quotation Handling Demonstration

Evaluated across a multi-paragraph document with 4 occurrences of `"registration fee of Rs. 500"`:
* **Paragraph 1**: `"In 2021, we charged a registration fee of Rs. 500 for records."` (Historical)
* **Paragraph 2**: `"Our company does not charge candidates any fees."` (Disclaimer)
* **Paragraph 3**: `"Beware of fraud: scammers say a registration fee of Rs. 500 is needed."` (Warning)
* **Paragraph 4**: `"Pay directly to our company: registration fee of Rs. 500 is mandatory."` (Active Demand)

### 3.1 Unique Occurrence Without Offsets
* **Input**: Single occurrence in text with `start_pos = None`, `end_pos = None`.
* **Result**:
  * Resolved Span: `(72, 99)`
  * Matched Slice: Exactly equals `raw_content[72:99]` (`"registration fee of Rs. 500"`)
  * Status: `EXPLICIT_CLAIM`, Severity: `CRITICAL`

### 3.2 Multiple Occurrences With Validated Offsets
* **Input**: Finding pointing specifically to Paragraph 4 `(start_pos=267, end_pos=307)`.
* **Result**:
  * Exact span preserved: `(267, 307)`
  * Status: `EXPLICIT_CLAIM`, Severity: `CRITICAL`
  * Contradiction: Accurately links to Paragraph 2 disclaimer `['DISCLAIMER_COMPANY_NO_FEE_1']` without misattributing to Paragraph 1 or 3.

### 3.3 Multiple Identical Occurrences Without Offsets
* **Input**: Quote appears in Paragraphs 1, 3, and 4; caller provides `start_pos = None`, `end_pos = None`.
* **Result**:
  * Resolved Span: Leaves `start_pos = None`, `end_pos = None` (no arbitrary list-order guessing).
  * Fail-Safe Risk Preservation: Active unnegated demand in Paragraph 4 prevents false suppression; status remains `EXPLICIT_CLAIM`.
  * Contradiction Edge: `contradicts_finding_ids = []` (does not create guessed contradiction links).
  * Guidance: Receives Tier 5 warning `"Unverified charging entity"`.

### 3.4 Explicitly Claimed Occurrences Leaving One Remaining Unambiguous Occurrence
* **Input**: Three occurrences exist in document. Two items explicitly claim Paragraph 1 and Paragraph 3 spans. A third item arrives with `start_pos = None`.
* **Result**:
  * The third item resolves cleanly to the single unclaimed occurrence in Paragraph 4: `(267, 294)`.
  * Matched Slice: `'registration fee of Rs. 500'`.
  * Links deterministically to Paragraph 2 disclaimer `['DISCLAIMER_COMPANY_NO_FEE_1']`.

### 3.5 Historical, Warning, and Active-Demand Occurrences
* **Historical (Paragraph 1)**: `status = EXPLICIT_CLAIM`, `severity = CRITICAL`.
* **Warning (Paragraph 3)**: Caught by `CLAUSE_WARNING_FRAMING_RE` (`"scammers say..."`); status downgraded to `AMBIGUOUS_SIGNAL`, severity to `INFORMATIONAL`.
* **Active Demand (Paragraph 4)**: `status = EXPLICIT_CLAIM`, `severity = CRITICAL`.

---

## 4. Contradiction Graph Verification (Bidirectionality & Zero Dangling References)

1. **Bidirectional Symmetry**:
   * Contradiction candidate edges are converted into an adjacency list `adj` where every edge `(src, dst)` triggers `adj[src].add(dst)` and `adj[dst].add(src)`.
   * For every item with finding ID `A` where `B in A.contradicts_finding_ids`, `A in B.contradicts_finding_ids` is mathematically guaranteed.
2. **Zero Dangling Pointers**:
   * All candidate edges are filtered against the set of active instance identities:
     ```python
     valid_ids = {it.finding_id for it in result_items if it.finding_id}
     validated_edges = {(src, dst) for src, dst in candidate_edges if src in valid_ids and dst in valid_ids and src != dst}
     ```
   * No reference can point to a missing, pruned, or non-existent finding ID.
3. **Automated Assertion**:
   * Tested via `test_bidirectional_symmetry_and_zero_dangling_references`: passed 100%.

---

## 5. Phase 1 Reliability Invariant Preservation

| Protection | Implementation Mechanism | Status |
| :--- | :--- | :---: |
| **Fail-Closed Eligibility** | `CandidateEligibility` enum (`SCORABLE_ACTIVE`, `SCORABLE_AMBIGUOUS`, `NON_SCORABLE_INFORMATIONAL`, `NON_SCORABLE_CONTEXTUAL`, `REJECTED`). `get_effective_weight()` returns `0` for `CONTEXTUAL_INFERENCE` and any non-scorable eligibility. | **Intact & Verified** |
| **Invalid Span Handling** | Out-of-bounds `start_pos`/`end_pos` or content slice mismatch fails closed: clears `matched_text`, clears offsets, sets status to `CONTEXTUAL_INFERENCE`, caps severity at `HIGH`, effective weight 0. | **Intact & Verified** |
| **Caller Object Immutability** | `validate_evidence_quotation` operates on `finding.model_copy(deep=True)`; `reconcile_contradictions` operates on `[it.model_copy(deep=True) for it in items]`. Original caller instances are unmodified. | **Intact & Verified** |
| **Regex ReDoS Remediation** | Token repetition groups in `ADV_FEE_REGISTRATION` and `COMPANY_FEE_DISCLAIMER_RE` bounded to `{0,6}`; greedy `.*` in `TASK_RATING_OPTIMIZATION_QUOTA` bounded to `[^\n.!?]{0,80}`. 500x repetitions run in < 0.010s. | **Intact & Verified** |

---

## 6. Complete Git Diff for Phase 1 & Phase 2

```diff
diff --git a/app/services/detection/__init__.py b/app/services/detection/__init__.py
index c1a7f95..7d25083 100644
--- a/app/services/detection/__init__.py
+++ b/app/services/detection/__init__.py
@@ -1,4 +1,5 @@
 from app.services.detection.models import (
+    CandidateEligibility,
     ContentSecurityWarning,
     DetectionResult,
     DetectionSource,
@@ -27,6 +28,7 @@ from app.services.detection.quotation import (
 from app.services.detection.scoring import (
     SEVERITY_WEIGHTS,
     calculate_evidence_score,
+    get_effective_weight,
     get_verdict,
 )
 
@@ -36,6 +38,7 @@ __all__ = [
     "FindingStatus",
     "DetectionSource",
     "EvidenceCompleteness",
+    "CandidateEligibility",
     "EvidenceItem",
     "ContentSecurityWarning",
     "DetectionResult",
@@ -52,6 +55,7 @@ __all__ = [
     "validate_evidence_quotation",
     "reconcile_contradictions",
     "SEVERITY_WEIGHTS",
+    "get_effective_weight",
     "calculate_evidence_score",
     "get_verdict",
 ]
diff --git a/app/services/detection/models.py b/app/services/detection/models.py
index 2a907ff..2adbfeb 100644
--- a/app/services/detection/models.py
+++ b/app/services/detection/models.py
@@ -45,6 +45,14 @@ class EvidenceCompleteness(str, Enum):
     LOW = "LOW"            # Sparse or truncated text: high uncertainty due to missing information
 
 
+class CandidateEligibility(str, Enum):
+    SCORABLE_ACTIVE = "SCORABLE_ACTIVE"
+    SCORABLE_AMBIGUOUS = "SCORABLE_AMBIGUOUS"
+    NON_SCORABLE_INFORMATIONAL = "NON_SCORABLE_INFORMATIONAL"
+    NON_SCORABLE_CONTEXTUAL = "NON_SCORABLE_CONTEXTUAL"
+    REJECTED = "REJECTED"
+
+
 class EvidenceItem(BaseModel):
     id: str = Field(default="FINDING_UNKNOWN", description="Machine-readable finding identifier, e.g. ADV_FEE_UPI_DIRECT")
     category: ScamCategory = ScamCategory.UNKNOWN
@@ -58,6 +66,11 @@ class EvidenceItem(BaseModel):
     contradicts_finding_ids: list[str] = Field(default_factory=list, description="IDs of contradicted evidence instances")
     start_pos: int | None = Field(default=None, exclude=True, description="Internal start character offset")
     end_pos: int | None = Field(default=None, exclude=True, description="Internal end character offset")
+    eligibility: CandidateEligibility = Field(
+        default=CandidateEligibility.SCORABLE_ACTIVE,
+        exclude=True,
+        description="Internal scoring eligibility decision",
+    )
 
     model_config = ConfigDict(from_attributes=True, extra="ignore")
 
@@ -122,6 +135,15 @@ class EvidenceItem(BaseModel):
             return []
         return [str(x).strip() for x in v if x and str(x).strip()]
 
+    @field_validator("eligibility", mode="before")
+    @classmethod
+    def sanitize_eligibility(cls, v: Any) -> CandidateEligibility:
+        valid = {e.value for e in CandidateEligibility}
+        val = v.value if hasattr(v, "value") else str(v).strip().upper()
+        if val in valid:
+            return CandidateEligibility(val)
+        return CandidateEligibility.SCORABLE_ACTIVE
+
     @classmethod
     def safe_parse(cls, data: Any) -> "EvidenceItem | None":
         """
diff --git a/app/services/detection/patterns.py b/app/services/detection/patterns.py
index e2564e7..5313a56 100644
--- a/app/services/detection/patterns.py
+++ b/app/services/detection/patterns.py
@@ -56,8 +56,9 @@ COMPANY_FEE_DISCLAIMER_RE = re.compile(
     r"(?:charge|asks?\s+(?:candidates?|applicants?|anyone)?\s*for|collect\s+(?:from\s+(?:candidates?|applicants?))?|demand|require|accept)\s+"
     r"(?:(?:candidates?|applicants?|job\s*seekers?|anyone)\s+)?"
     r"(?:any\s+)?"
-    r"(?:(?:registration|recruitment|application|placement|processing|hiring|interview|selection|onboarding|upfront)\s*(?:(?:or|and|,)\s*)?)*\s*"
+    r"(?:(?:registration|recruitment|application|placement|processing|hiring|interview|selection|onboarding|upfront)\s*(?:(?:or|and|,)\s*)?){0,6}\s*"
     r"(?:fees?|charges?|money|deposits?|payments?)\b"
+    r"|\b(?:our\s+company|the\s+company|we|organization|employer|recruiter|firm)\s+(?:does\s+not|do\s+not|never)\s+charge\s+(?:candidates?|applicants?|job\s*seekers?|anyone)\b"
     r"|\b(?:we\s+do\s+not|never)\s+(?:charge|ask\s+for|collect|demand)\s+(?:any\s+)?(?:fees?|charges?|money|deposits?)\s+(?:for|during|at|towards)\s+(?:recruitment|hiring|interviews?|selection|placement|jobs?|applications?)\b"
     r"|\b(?:we|our\s+company|the\s+company)\s+(?:do\s+not|does\s+not|never)\s+(?:authorize|permit|allow|employ)\s+(?:any\s+)?(?:agenc(?:y|ies)|consultanc(?:y|ies)|consultants?|agents?|third\s*part(?:y|ies))\s+(?:to\s+)?(?:charge|collect|demand|ask\s+for|take)\s+(?:any\s+)?(?:(?:registration|recruitment|placement|application|processing|onboarding)\s+)?(?:fees?|charges?|money|deposits?|payments?)\b"
     r"|\bno\s+(?:agenc(?:y|ies)|consultanc(?:y|ies)|consultants?|agents?|third\s*part(?:y|ies))\s+(?:is|are)\s+authorized\s+to\s+(?:charge|collect|demand|ask\s+for|accept)\s+(?:any\s+)?(?:(?:registration|recruitment|placement|application|processing|onboarding)\s+)?(?:fees?|charges?|money|payments?)\b"
@@ -80,8 +81,11 @@ DETECTION_PATTERNS: list[PatternDefinition] = [
             # Explicit candidate payment demand for registration, application, onboarding, document, gate pass or uniform fee
             r"\b(?:pay|deposit|transfer|remit)\s+(?:(?:to\s+)?(?:our\s+company|the\s+company|us)\s+)?(?:(?:a|an|the)?\s*(?:non[-\s]refundable\s+)?)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing|gate\s+pass|uniform)\s+(?:fees?|charges?)\b"
             r"|\b(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing|gate\s+pass|uniform)\s+(?:fees?|charges?)\s*(?:of\s+(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*)?\s*(?:is\s+)?(?:required|mandatory|compulsory|payable|must\s+be\s+(?:paid|remitted|deposited|transferred))\b"
-            r"|\b(?:candidates?|applicants?)\s+must\s+(?:pay|deposit|remit|submit)\s+(?:(?:to\s+)?(?:our\s+company|the\s+company|us)\s+)?(?:(?:a|an)\s+)?(?:(?:non[-\s]refundable|mandatory|compulsory)\s+)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing)\s+(?:fee|charge)s?\b"
-            r"|\b(?:pay|deposit|transfer|remit)\s+(?:to\s+)?(?:[a-zA-Z0-9\.\-_]+\s+)*(?:agency|consultancy|placement\s+agency|firm)\s+(?:(?:a|an|the)?\s*(?:non[-\s]refundable\s+)?(?:fee|charge)s?\s*(?:of\s+)?)?(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*\b",
+            r"|\b(?:candidates?|applicants?)\s+must\s+(?:pay|deposit|remit|submit)\s+(?:(?:to\s+)?(?:our\s+company|the\s+company|us)\s+)?(?:(?:a|an|the)?\s*)?(?:(?:non[-\s]refundable|mandatory|compulsory|official)\s+)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing)\s+(?:fee|charge)s?\s*(?:of\s+(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*)?\b"
+            r"|\b(?:pay|deposit|transfer|remit)\s+(?:(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*\s+)?(?:directly\s+)?(?:to\s+|into\s+)?(?:our\s+company|the\s+company|our\s+firm|the\s+firm|our\s+organization|us)\b"
+            r"|\b(?:our\s+company|the\s+company|our\s+firm|our\s+organization|our\s+hr|we)\s+(?:collects?|charges?|requires?|demands?|asks?\s+for|takes?)\s+(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing)\s+(?:fees?|charges?)\b"
+            r"|\b(?:pay|deposit|transfer|remit)\s+(?:(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*\s+)?(?:to\s+)?(?:[a-zA-Z0-9\.\-_]+\s+){0,6}(?:agency|consultancy|placement\s+agency|staffing\s+firm|firm)\s*(?:(?:a|an|the)?\s*(?:non[-\s]refundable\s+)?(?:fee|charge)s?\s*(?:of\s+)?)?(?:(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*)?\b"
+            r"|\b(?:(?:our|the|[a-zA-Z0-9\.\-_]+)\s+)?(?:agency|consultancy|placement\s+agency|staffing\s+firm)\s+(?:collects?|charges?|demands?|requires?|takes?)\s+(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:registration|recruitment|placement|application(?:\s+processing)?|onboarding|documentation|processing)?\s*(?:fees?|charges?)\b",
             re.IGNORECASE,
         ),
         explanation="Explicit demand for candidate to pay upfront registration, document, or onboarding fees.",
@@ -177,7 +181,7 @@ DETECTION_PATTERNS: list[PatternDefinition] = [
         category=ScamCategory.TASK_OPTIMIZATION,
         severity=FindingSeverity.HIGH,
         regex=re.compile(
-            r"\b(?:rating|reviewing)\s+(?:apps|hotels|products|maps)\b.*\b(?:daily\s+tasks?|daily\s+commissions?|payouts?)\b"
+            r"\b(?:rating|reviewing)\s+(?:apps|hotels|products|maps)\b[^\n.!?]{0,80}\b(?:daily\s+tasks?|daily\s+commissions?|payouts?)\b"
             r"|\bcomplete\s+\d+\s+(?:sets?\s+of\s+)?(?:tasks?|orders?)\s+daily\b"
             r"|\b(?:like|subscribe)\s+(?:youtube\s+videos?|channels?)\s+(?:and\s+earn|earn\s+rs\.?)\b",
             re.IGNORECASE,
diff --git a/app/services/detection/quotation.py b/app/services/detection/quotation.py
index 43befae..ee2e6c8 100644
--- a/app/services/detection/quotation.py
+++ b/app/services/detection/quotation.py
@@ -4,6 +4,7 @@ from typing import Any
 import unicodedata
 
 from app.services.detection.models import (
+    CandidateEligibility,
     DetectionSource,
     EvidenceItem,
     FindingSeverity,
@@ -18,7 +19,10 @@ from app.services.detection.patterns import (
 
 # Fine-grained clause boundaries: sentence punctuation and coordinating/adversative conjunctions
 CLAUSE_BOUNDARY_RE = re.compile(
-    r"[\.\!\?\;\n]+|,\s*(?:and|but|however|yet|while|whereas|although)\b|\b(?:however|in\s+reality|on\s+the\s+contrary)\b",
+    r"[\.\!\?\;\n]+"
+    r"|,\s*(?:and|but|however|yet|while|whereas|although)\b"
+    r"|\b(?:but|whereas|however|yet|although|in\s+reality|on\s+the\s+contrary)\b"
+    r"|\band\s+(?:(?:the|our)\s+)?(?:candidates?|applicants?|job\s*seekers?|you|we|our\s+company|the\s+company|agency|consultancy)\s+(?:must|shall|need\s+to|should|have\s+to|are\s+required\s+to|will|collects?|charges?)\b",
     re.IGNORECASE,
 )
 
@@ -28,23 +32,39 @@ CLAUSE_WARNING_FRAMING_RE = re.compile(
     r"|\b(?:warning|caution)\s*:\s*(?:scam\s+alert|fraud\s+alert|beware|do\s+not\s+(?:pay|transfer|remit|fall\s+for)|scammers?|fraudsters?|fake|unauthorized)\b"
     r"|\bbeware\s+of\s+(?:scams?|scammers?|fraudsters?|fraud|fake|unauthorized)\b"
     r"|\b(?:scammers?|fraudsters?|fake\s+recruiters?|unauthorized\s+(?:agencies|agents?|persons?)|unscrupulous\s+elements?)\s+(?:are\s+)?(?:falsely\s+)?(?:claims?|claiming|demands?|demanding|asks?|asking|collects?|collecting|promising|solicits?|soliciting|who\s+say|who\s+ask|who\s+falsely\s+claim)\b"
-    r"|\b(?:falsely\s+(?:claiming|claimed|claim)|fake\s+claims?|fraudulent\s+claims?|do\s+not\s+fall\s+for|do\s+not\s+pay)\b",
+    r"|\b(?:falsely\s+(?:claiming|claimed|claim)|fake\s+claims?|fraudulent\s+claims?|do\s+not\s+fall\s+for|do\s+not\s+pay)\b"
+    r"|\b(?:report\s+(?:them|scams?|fraud|suspicious)|should\s+report|please\s+report)\b",
     re.IGNORECASE,
 )
 
-# Explicit employer attribution check for Tier 1
-EMPLOYER_EXPLICIT_RE = re.compile(
-    r"\b(?:our\s+company|the\s+company|we|us|our\s+firm|our\s+organization|our\s+hr|company\s+charges?)\b"
-    r"|\bpay\s+(?:to\s+)?(?:our\s+company|the\s+company|us|the\s+firm)\b",
+# Action-linked explicit employer attribution check for Tier 1
+TIER1_EMPLOYER_ACTION_RE = re.compile(
+    # Recipient of payment verb
+    r"\b(?:pay|deposit|transfer|remit|send)\s+(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:directly\s+)?(?:to\s+|with\s+|into\s+)?(?:our\s+company|the\s+company|our\s+firm|the\s+firm|our\s+organization|our\s+hr|us)\b"
+    r"|\b(?:pay|deposit|remit)\s+(?:us)\s+(?:(?:a|an|the)?\s*(?:non[-\s]refundable|mandatory|compulsory)?\s*)?(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?)\b"
+    # Subject/agent charging or collecting fee
+    r"|\b(?:our\s+company|the\s+company|our\s+firm|our\s+organization|our\s+hr|we)\s+(?:collects?|charges?|requires?|demands?|asks?\s+for|takes?)\s+(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?|deposits?|payments?)\b"
+    # Fee explicitly identified as company fee
+    r"|\b(?:our\s+company(?:'s)?|the\s+company(?:'s)?|our\s+firm(?:'s)?)\s+(?:registration|recruitment|application|onboarding|placement)\s+(?:fees?|charges?)\b",
     re.IGNORECASE,
 )
 
-# Explicit third-party agency / intermediary attribution check for Tier 2
-AGENCY_EXPLICIT_RE = re.compile(
-    r"\b(?:agenc(?:y|ies)|consultanc(?:y|ies)|consultants?|placement\s+agency|staffing\s+firm|third[-\s]party\s+agency|partner\s+agency)\b",
+# Action-linked explicit third-party agency / intermediary attribution check for Tier 2
+TIER2_AGENCY_ACTION_RE = re.compile(
+    # Recipient of payment verb (including named agencies like "ABC Placement Agency", "XYZ Consultancy")
+    r"\b(?:pay|deposit|transfer|remit|send)\s+(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:directly\s+)?(?:to\s+|with\s+|into\s+)?(?:[a-zA-Z0-9\.\-_]+\s+){0,6}(?:agency|consultancy|placement\s+agency|staffing\s+firm|consultant|intermediary|third[-\s]party)\b"
+    r"|\b(?:pay|deposit|transfer|remit)\s+(?:to\s+)?(?:[a-zA-Z0-9\.\-_]+\s+){1,6}(?:agency|consultancy|placement\s+agency|staffing\s+firm)\s+(?:(?:rs\.?|inr|\$|£|€)\s*\d+(?:,\d+)*)\b"
+    # Subject/agent collecting or charging fee
+    r"|\b(?:(?:our|the|[a-zA-Z0-9\.\-_]+)\s+)?(?:agency|consultancy|placement\s+agency|staffing\s+firm|consultant|third[-\s]party)\s+(?:collects?|charges?|demands?|requires?|takes?)\s+(?:(?:a|an|the|any)?\s*(?:non[-\s]refundable|mandatory|compulsory|upfront)?\s*)?(?:(?:rs\.?|inr|\$|£|€)?\s*\d+(?:,\d+)*\s+)?(?:registration|recruitment|placement|application|onboarding|documentation|processing)?\s*(?:fees?|charges?|deposits?|payments?)\b"
+    # Fee explicitly identified as agency fee
+    r"|\b(?:(?:our|the|[a-zA-Z0-9\.\-_]+)\s+)?(?:agency|consultancy|placement\s+agency)(?:'s)?\s+(?:registration|recruitment|application|onboarding|placement|processing)?\s*(?:fees?|charges?)\b",
     re.IGNORECASE,
 )
 
+EMPLOYER_EXPLICIT_RE = TIER1_EMPLOYER_ACTION_RE
+AGENCY_EXPLICIT_RE = TIER2_AGENCY_ACTION_RE
+
 # Explicit employer repudiation of third-party agencies in disclaimer
 DISCLAIMER_AGENCY_REPUDIATION_RE = re.compile(
     r"\b(?:no\s+(?:agenc(?:y|ies)|consultanc(?:y|ies)|consultants?|agents?|third\s*part(?:y|ies))\s+(?:is|are)\s+authorized"
@@ -144,48 +164,72 @@ def validate_evidence_quotation(finding: EvidenceItem, raw_content: str) -> Evid
     """
     Validates the quotation and context of an evidence finding against raw input content.
     Enforces:
-      1. Verbatim Substring Matching: Fabricated or non-matching AI quotations cannot qualify
-         for EXPLICIT_CLAIM status and are capped at HIGH severity.
-      2. Bidirectional Negation: Negation appearing before or after the quote suppresses
+      1. Caller-Owned Object Immutability: Operates on a deep copy of finding.
+      2. Exact Verbatim Substring Matching: Fabricated, mismatched, or out-of-bounds quotes
+         cannot qualify for EXPLICIT_CLAIM status, have matched_text cleared, and are capped
+         at HIGH severity with CONTEXTUAL_INFERENCE status.
+      3. Precise Character Offset Alignment: If start_pos and end_pos are present, verifies
+         they exactly span the matched quote. If missing, discovers offsets directly on
+         raw_content without .lower() length drift.
+      4. Bidirectional Negation: Negation appearing before or after the quote suppresses
          the finding from risk scoring (reclassifying as INFORMATIONAL / AMBIGUOUS_SIGNAL).
-      3. Provenance Preservation: Preserves source while accurately reflecting textual grounding.
+      5. Provenance Preservation: Preserves source while accurately reflecting textual grounding.
     """
-    if not finding.matched_text or not finding.matched_text.strip():
+    res = finding.model_copy(deep=True)
+
+    if not res.matched_text or not res.matched_text.strip():
         # Finding has no matched quote; ensure it is marked as CONTEXTUAL_INFERENCE
         # and cap severity to prevent unquoted findings from triggering CRITICAL
-        if finding.status == FindingStatus.EXPLICIT_CLAIM:
-            finding.status = FindingStatus.CONTEXTUAL_INFERENCE
-        if finding.severity == FindingSeverity.CRITICAL:
-            finding.severity = FindingSeverity.HIGH
-        finding.matched_text = None
-        return finding
-
-    quote = finding.matched_text.strip()
-    norm_content = _normalize_text(raw_content)
-    norm_quote = _normalize_text(quote)
-
-    # 1. Exact verbatim match check
-    if norm_quote not in norm_content:
-        # Quote does not exist in content; downgrade to CONTEXTUAL_INFERENCE
-        finding.status = FindingStatus.CONTEXTUAL_INFERENCE
-        finding.matched_text = None
-        if finding.severity == FindingSeverity.CRITICAL:
-            finding.severity = FindingSeverity.HIGH
-        return finding
-
-    # 2. Occurrence Context Analysis
-    if finding.start_pos is not None and finding.end_pos is not None:
-        occurrences = [(finding.start_pos, finding.end_pos)]
+        if res.status == FindingStatus.EXPLICIT_CLAIM:
+            res.status = FindingStatus.CONTEXTUAL_INFERENCE
+        if res.severity == FindingSeverity.CRITICAL:
+            res.severity = FindingSeverity.HIGH
+        res.matched_text = None
+        res.start_pos = None
+        res.end_pos = None
+        return res
+
     quote = res.matched_text.strip()
 
+    # Verify existing start_pos and end_pos if provided
+    if res.start_pos is not None and res.end_pos is not None:
+        if 0 <= res.start_pos < res.end_pos <= len(raw_content):
+            slice_text = raw_content[res.start_pos:res.end_pos]
+            if slice_text.strip().lower() == quote.lower():
+                # Overwrite matched_text with exact raw slice
+                res.matched_text = slice_text
+                occurrences = [(res.start_pos, res.end_pos)]
+            else:
+                # Mismatched span content -> fail closed
+                res.status = FindingStatus.CONTEXTUAL_INFERENCE
+                res.matched_text = None
+                res.start_pos = None
+                res.end_pos = None
+                if res.severity == FindingSeverity.CRITICAL:
+                    res.severity = FindingSeverity.HIGH
+                return res
+        else:
+            # Out of bounds span -> fail closed
+            res.status = FindingStatus.CONTEXTUAL_INFERENCE
+            res.matched_text = None
+            res.start_pos = None
+            res.end_pos = None
+            if res.severity == FindingSeverity.CRITICAL:
+                res.severity = FindingSeverity.HIGH
+            return res
     else:
-        raw_lower = raw_content.lower()
-        quote_lower = quote.lower()
+        # Search directly on raw_content using re.finditer without .lower() index math
         occurrences = []
         escaped_quote = re.escape(quote)
         for m in re.finditer(escaped_quote, raw_content, re.IGNORECASE):
             occurrences.append((m.start(), m.end()))
 
+        # If not found directly, try flexible whitespace
         if not occurrences:
             words = [re.escape(w) for w in quote.split()]
             if words:
                 ws_pattern = r"\s+".join(words)
                 for m in re.finditer(ws_pattern, raw_content, re.IGNORECASE):
                     occurrences.append((m.start(), m.end()))
 
         if not occurrences:
-            finding.status = FindingStatus.CONTEXTUAL_INFERENCE
-            finding.matched_text = None
-            if finding.severity == FindingSeverity.CRITICAL:
-                finding.severity = FindingSeverity.HIGH
-            return finding
-
-        res.start_pos = occurrences[0][0]
-        res.end_pos = occurrences[0][1]
-        res.matched_text = raw_content[res.start_pos:res.end_pos]
+            res.status = FindingStatus.CONTEXTUAL_INFERENCE
+            res.matched_text = None
+            res.start_pos = None
+            res.end_pos = None
+            if res.severity == FindingSeverity.CRITICAL:
+                res.severity = FindingSeverity.HIGH
+            return res
+
+        if len(occurrences) == 1:
+            # Deterministically resolved to the unique occurrence
+            res.start_pos = occurrences[0][0]
+            res.end_pos = occurrences[0][1]
+            res.matched_text = raw_content[res.start_pos:res.end_pos]
+        else:
+            # Multiple identical quotations exist without caller-provided offsets.
+            # Fail safely: leave offsets unresolved (None) to avoid arbitrary list-order guessing.
+            res.start_pos = None
+            res.end_pos = None
 
     has_active_unnegated_claim = False
     all_negated = True
@@ -213,20 +237,21 @@ def validate_evidence_quotation(finding: EvidenceItem, raw_content: str) -> Evid
     if all_negated:
         # All occurrences are negated or reported speech
-        finding.severity = FindingSeverity.INFORMATIONAL
-        finding.status = FindingStatus.AMBIGUOUS_SIGNAL
-        finding.explanation = f"Quotation was evaluated in context and determined to be negated or part of a scam warning: '{finding.matched_text}'."
+        res.severity = FindingSeverity.INFORMATIONAL
+        res.status = FindingStatus.AMBIGUOUS_SIGNAL
+        res.explanation = f"Quotation was evaluated in context and determined to be negated or part of a scam warning: '{res.matched_text}'."
     elif has_active_unnegated_claim:
         # Preserve intrinsically ambiguous findings; only promote to EXPLICIT_CLAIM if not already AMBIGUOUS_SIGNAL
-        if finding.status != FindingStatus.AMBIGUOUS_SIGNAL:
-            finding.status = FindingStatus.EXPLICIT_CLAIM
+        if res.status != FindingStatus.AMBIGUOUS_SIGNAL:
+            res.status = FindingStatus.EXPLICIT_CLAIM
 
-    return finding
+    return res
 
 
 def reconcile_contradictions(items: list[EvidenceItem], raw_content: str) -> list[EvidenceItem]:
     """
     Reconciles multi-paragraph contradiction relationships using the Five-Tier
     Entity and Obligation Framework.
     Guarantees:
+      - Caller-Owned Object Immutability: Operates entirely on deep copies of items.
       - Symmetric bidirectional links (zero one-sided edges).
       - Zero dangling references (edges only between active finding IDs).
       - Unique instance identities per scan ({pattern_id}_{occurrence_index}).
+      - Deterministic collision-free ID assignment even with pre-existing finding_ids.
       - Preservation of original severity and status on demands (CRITICAL remains 65).
       - Preservation of uncertainty for unverified / unknown charging entities (Tier 5).
     """
-    result_items: list[EvidenceItem] = list(items)
+    result_items: list[EvidenceItem] = [it.model_copy(deep=True) for it in items]
     existing_finding_ids: set[str] = {it.finding_id for it in result_items if it.finding_id}
 
     # 1. Discover company no-fee disclaimers in document
-    existing_disclaimer_quotes = {
-        it.matched_text for it in result_items if it.id == "DISCLAIMER_COMPANY_NO_FEE"
+    existing_disclaimer_spans: set[tuple[int, int]] = {
+        (it.start_pos, it.end_pos)
+        for it in result_items
+        if it.id == "DISCLAIMER_COMPANY_NO_FEE" and it.start_pos is not None and it.end_pos is not None
+    }
+    existing_disclaimer_quotes: set[str] = {
+        it.matched_text
+        for it in result_items
+        if it.id == "DISCLAIMER_COMPANY_NO_FEE" and (it.start_pos is None or it.end_pos is None) and it.matched_text
     }
-    disclaimer_matches = list(COMPANY_FEE_DISCLAIMER_RE.finditer(raw_content))
 
-    d_idx = 1
+    disclaimer_matches = list(COMPANY_FEE_DISCLAIMER_RE.finditer(raw_content))
     for m in disclaimer_matches:
+        d_span = (m.start(), m.end())
         d_quote = m.group(0).strip()
-        if d_quote not in existing_disclaimer_quotes:
-            disc_item = EvidenceItem(
-                id="DISCLAIMER_COMPANY_NO_FEE",
-                category=ScamCategory.ADVANCE_FEE,
-                source=DetectionSource.DETERMINISTIC_RULE,
-                severity=FindingSeverity.INFORMATIONAL,
-                status=FindingStatus.EXPLICIT_CLAIM,
-                matched_text=d_quote,
-                explanation="Company policy statement disclaiming registration or recruitment fees.",
-                finding_id=f"DISCLAIMER_COMPANY_NO_FEE_{d_idx}",
-                start_pos=m.start(),
-                end_pos=m.end(),
-            )
-            result_items.append(disc_item)
-            existing_disclaimer_quotes.add(d_quote)
+        if d_span in existing_disclaimer_spans:
+            continue
+        if not existing_disclaimer_spans and d_quote in existing_disclaimer_quotes:
+            continue
+
+        d_idx = 1
+        while f"DISCLAIMER_COMPANY_NO_FEE_{d_idx}" in existing_finding_ids:
             d_idx += 1
+        new_fid = f"DISCLAIMER_COMPANY_NO_FEE_{d_idx}"
+        existing_finding_ids.add(new_fid)
+        existing_disclaimer_spans.add(d_span)
+
+        disc_item = EvidenceItem(
+            id="DISCLAIMER_COMPANY_NO_FEE",
+            category=ScamCategory.ADVANCE_FEE,
+            source=DetectionSource.DETERMINISTIC_RULE,
+            severity=FindingSeverity.INFORMATIONAL,
+            status=FindingStatus.EXPLICIT_CLAIM,
+            matched_text=d_quote,
+            explanation="Company policy statement disclaiming registration or recruitment fees.",
+            finding_id=new_fid,
+            start_pos=m.start(),
+            end_pos=m.end(),
+            eligibility=CandidateEligibility.NON_SCORABLE_INFORMATIONAL,
+        )
+        result_items.append(disc_item)
+
+    # 2. Deterministically resolve missing start_pos / end_pos for items where unambiguous
+    claimed_spans: set[tuple[int, int]] = {
+        (it.start_pos, it.end_pos)
+        for it in result_items
+        if it.start_pos is not None and it.end_pos is not None
+    }
+
+    missing_by_quote: dict[str, list[EvidenceItem]] = defaultdict(list)
+    for it in result_items:
+        if (it.start_pos is None or it.end_pos is None) and it.matched_text:
+            missing_by_quote[it.matched_text.strip()].append(it)
+
+    for quote, it_list in missing_by_quote.items():
+        all_occ: list[tuple[int, int]] = [
+            (m.start(), m.end())
+            for m in re.finditer(re.escape(quote), raw_content, re.IGNORECASE)
+        ]
+        if not all_occ:
+            words = [re.escape(w) for w in quote.split()]
+            if words:
+                ws_pattern = r"\s+".join(words)
+                all_occ = [
+                    (m.start(), m.end())
+                    for m in re.finditer(ws_pattern, raw_content, re.IGNORECASE)
+                ]
+
+        unclaimed = [s for s in all_occ if s not in claimed_spans]
+        if len(it_list) == 1 and len(unclaimed) == 1:
+            it = it_list[0]
+            it.start_pos, it.end_pos = unclaimed[0]
+            it.matched_text = raw_content[it.start_pos:it.end_pos]
+            claimed_spans.add(unclaimed[0])
+        else:
+            for it in it_list:
+                it.start_pos = None
+                it.end_pos = None
 
     # 3. Ensure every item has a unique, deterministic finding_id
     for it in result_items:
         if not it.finding_id:
             c = 1
             while f"{it.id}_{c}" in existing_finding_ids:
                 c += 1
             it.finding_id = f"{it.id}_{c}"
             existing_finding_ids.add(it.finding_id)
 
     # 4. Discover Candidate Contradiction Edges under Five-Tier Framework
     disclaimers = [it for it in result_items if it.id == "DISCLAIMER_COMPANY_NO_FEE"]
     candidate_edges: set[tuple[str, str]] = set()
 
     for disc in disclaimers:
         for f in result_items:
             # Exclude disclaimers themselves and immune patterns
             if f.id == "DISCLAIMER_COMPANY_NO_FEE":
                 continue
             if f.id in DISCLAIMER_IMMUNE_IDS:
                 continue
             if f.severity == FindingSeverity.INFORMATIONAL:
                 continue
             if f.category != ScamCategory.ADVANCE_FEE:
                 continue
 
             # Check Entity / Obligation Tier for advance fee demands
             if f.id == "ADV_FEE_REGISTRATION":
                 if f.start_pos is None or f.end_pos is None:
                     if not f.context_required:
                         f.context_required = (
                             "Unverified charging entity: An upfront fee is demanded, but the receiving entity is "
                             "unspecified. A company disclaimer exists elsewhere in the document, but cannot be "
                             "assumed to cover this unverified demand. Verify with the employer directly before "
                             "transferring funds."
                         )
                     continue
 
                 pre_clause, post_clause = _extract_clause_bounds(raw_content, f.start_pos, f.end_pos)
                 enclosing_context = f"{pre_clause} {f.matched_text or ''} {post_clause}"
 
                 is_employer = bool(TIER1_EMPLOYER_ACTION_RE.search(enclosing_context))
                 is_agency = bool(TIER2_AGENCY_ACTION_RE.search(enclosing_context))
                 disc_repudiates_agency = bool(DISCLAIMER_AGENCY_REPUDIATION_RE.search(disc.matched_text or ""))
 
                 if is_agency:
                     if disc_repudiates_agency:
                         # Tier 2 Scenario A: Agency demand explicitly repudiated by employer disclaimer
                         candidate_edges.add((f.finding_id, disc.finding_id))
                     else:
                         # Tier 2 Scenario B: Generic employer disclaimer does not link to agency demand
                         if not f.context_required:
                             f.context_required = (
                                 "Independent agency fee: An upfront fee is demanded by a third-party agency or "
                                 "consultancy. The company disclaims direct recruitment fees, but does not explicitly "
                                 "repudiate external agency fees. Verify whether this agency is officially authorized "
                                 "before paying."
                             )
                 elif is_employer:
                     # Tier 1: Employer intake fee contradicted by employer disclaimer
                     candidate_edges.add((f.finding_id, disc.finding_id))
                 else:
                     # Tier 5: Unknown/unstated charging entity -> preserve uncertainty
                     if not f.context_required:
                         f.context_required = (
                             "Unverified charging entity: An upfront fee is demanded, but the receiving entity is "
                             "unspecified. A company disclaimer exists elsewhere in the document, but cannot be "
                             "assumed to cover this unverified demand. Verify with the employer directly before "
                             "transferring funds."
                         )
 
     # 4. Filter validated edges against active finding registry (Zero Dangling Pointers)
     valid_ids = {it.finding_id for it in result_items if it.finding_id}
     validated_edges = {
         (src, dst) for src, dst in candidate_edges
         if src in valid_ids and dst in valid_ids and src != dst
     }
 
     # 5. Build symmetric bidirectional adjacency map
     adj: dict[str, set[str]] = defaultdict(set)
     for src, dst in validated_edges:
         adj[src].add(dst)
         adj[dst].add(src)
 
     # 6. Assign sorted deterministic relationships and update human-readable context
     item_by_id = {it.finding_id: it for it in result_items if it.finding_id}
     for it in result_items:
         if it.finding_id and it.finding_id in adj:
             target_ids = sorted(adj[it.finding_id])
             it.contradicts_finding_ids = target_ids
 
             # Update context_required
             target_quotes = [
                 item_by_id[tid].matched_text
                 for tid in target_ids
                 if tid in item_by_id and item_by_id[tid].matched_text
             ]
             target_summary = ", ".join(f"'{q}'" for q in target_quotes)
             if it.id == "DISCLAIMER_COMPANY_NO_FEE":
                 it.context_required = f"Contradicts upfront payment demand {target_summary}."
             else:
                 it.context_required = (
                     f"Contradiction detected: Conflicts with company disclaimer ({target_summary}). "
                     f"Verify with official employer before transferring funds."
                 )
         else:
             it.contradicts_finding_ids = []
 
     return result_items
```

---

## 7. Test Results & Git State Confirmation

### Test Suite Execution
1. **Phase 1 Reliability Suite (`tests/test_phase1_reliability.py`)**:
   `11 passed in 0.95s` (100% green).
2. **Phase 2 Regression Suite (`tests/test_phase2_fix1_regression.py`)**:
   `19 passed in 1.68s` (100% green).
3. **Combined Suites (`tests/test_phase1_reliability.py tests/test_phase2_fix1_regression.py`)**:
   `30 passed in 2.32s` (100% green).
4. **Full Backend Test Suite (`tests/test_backend.py`)**:
   `202 passed, 3 warnings in 196.19s` (100% green, 0 regressions).

### Current Git State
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
	tests/test_phase1_reliability.py
	tests/test_phase2_fix1_regression.py
```
* Zero commits created.
* Zero changes staged (`git add` was not executed).
* No branch switching or alterations to git state.
* `COMPLETE_CODEBASE_AND_PRODUCT_AUDIT.md` has not been modified.
* Phase 3, Phase 4, and Phase 5 remain locked and untouched.
