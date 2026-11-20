# Phase 4.2 Final Source Diff Review (Strictly Read-Only)

Generated: 2026-11-06T16:48:28+05:30  
Repository: AI-JOB-SCAM-DETECTOR  
Branch: main  
Base Commit: `c9d39b4b63403dd2ed37f4c5cd372d4ba347e665`

---

## 1. Exact Source Diffs

### A. `git diff -- app/routers/scan.py`

```diff
diff --git a/app/routers/scan.py b/app/routers/scan.py
index 1085b18..6858c73 100644
--- a/app/routers/scan.py
+++ b/app/routers/scan.py
@@ -7,6 +7,7 @@ from app.models.user import User
 from app.schemas.scan import AnalysisMode, ScanRequest, ScanResponse, Verdict
 from app.services.scan_services import (
     ScanValidationError,
+    ScanServiceUnavailableError,
     create_scan,
     delete_scan,
     get_scan_by_id,
@@ -29,6 +30,12 @@ def create_scan_endpoint(
             status_code=status.HTTP_400_BAD_REQUEST,
             detail=str(exc),
         )
+    except ScanServiceUnavailableError as exc:
+        raise HTTPException(
+            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
+            detail=exc.message,
+            headers={"Retry-After": str(exc.retry_after)},
+        )
 
 
 @router.get("/", response_model=list[ScanResponse], status_code=status.HTTP_200_OK)
```

---

### B. `git diff -- app/services/scan_services.py`

```diff
diff --git a/app/services/scan_services.py b/app/services/scan_services.py
index aecb572..9d27f44 100644
--- a/app/services/scan_services.py
+++ b/app/services/scan_services.py
@@ -1,5 +1,6 @@
 import logging
 import re
+from typing import Any
 import unicodedata
 from urllib.parse import urlparse
 from sqlalchemy import select
@@ -7,6 +8,9 @@ from sqlalchemy.orm import Session
 
 from app.models.scan import Scan
 from app.schemas.scan import AnalysisMode, InputType
+from app.services.detection.models import DetectionResult, EvidenceItem
+from app.services.detection.scoring import get_effective_weight
+from app.services.detection.service import analyze_job_posting
 from app.services.gemini_service import (
     EXTRACTION_FIELDS,
     analyze_job_content,
@@ -26,6 +30,19 @@ class UnsupportedInputModeError(ScanValidationError):
     pass
 
 
+class ScanServiceUnavailableError(Exception):
+    """Raised when both detection engines fail and the scan cannot be completed."""
+
+    def __init__(
+        self,
+        message: str = "Scan service is temporarily unavailable. Please retry shortly.",
+        retry_after: int = 30,
+    ):
+        super().__init__(message)
+        self.message = message
+        self.retry_after = retry_after
+
+
 SCAM_PATTERNS: dict[str, int] = {
     "registration fee": 60,
     "guaranteed job": 25,
@@ -109,9 +126,17 @@ def find_matched_patterns(content: str) -> list[str]:
 
 
 def calculate_risk_score(content: str) -> int:
-    matched = find_matched_patterns(content)
-    score = sum(SCAM_PATTERNS[p] for p in matched)
-    return min(score, 100)
+    """
+    Backward-compatible wrapper delegating to the Phase 3 canonical detection subsystem.
+    Calculates unified deterministic rule risk score.
+    """
+    if not content or not content.strip():
+        return 0
+    try:
+        return analyze_job_posting(content).rule_score
+    except Exception:
+        logger.exception("analyze_job_posting failed in calculate_risk_score wrapper")
+        return 0
 
 
 def get_verdict(risk_score: int) -> str:
@@ -139,6 +164,37 @@ def get_verdict(risk_score: int) -> str:
         return "High Risk"
 
 
+def format_detection_indicators(evidence_items: list[EvidenceItem]) -> list[str]:
+    """
+    Formats scorable Phase 3 findings into standard list-of-strings indicators.
+    Enforces Modified Option A format:
+      f'{item.explanation} — Evidence: "{item.matched_text}"'
+    Filters out zero-weight and non-scorable findings. Preserves first-seen case
+    and maintains insertion order without duplicates.
+    """
+    seen: set[str] = set()
+    indicators: list[str] = []
+    for item in evidence_items:
+        if get_effective_weight(item) <= 0:
+            continue
+        matched = (item.matched_text or "").strip()
+        explanation = (item.explanation or "").strip()
+        if matched and explanation:
+            indicator_str = f'{explanation} — Evidence: "{matched}"'
+        elif explanation:
+            indicator_str = explanation
+        elif matched:
+            indicator_str = f'Evidence: "{matched}"'
+        else:
+            continue
+
+        key = indicator_str.lower()
+        if key not in seen:
+            seen.add(key)
+            indicators.append(indicator_str)
+    return indicators
+
+
 def _combine_indicators(
     rule_patterns: list[str], gemini_indicators: list[str]
 ) -> list[str]:
@@ -160,11 +216,12 @@ def _combine_indicators(
 
 
 def _build_rule_elevated_explanation(
-    matched_patterns: list[str],
+    detection_result: DetectionResult | None,
     rule_score: int,
     verdict: str,
     gemini_score: int,
     gemini_explanation: str,
+    matched_patterns: list[str] | None = None,
 ) -> str:
     """
     Builds an explanation acknowledging rule-based warning signs when the rule
@@ -172,50 +229,99 @@ def _build_rule_elevated_explanation(
     describes matched patterns cautiously as warning signs, and preserves
     useful context from Gemini.
     """
-    patterns_str = ", ".join(f"'{p}'" for p in matched_patterns)
-    warning_phrase = "warning sign" if len(matched_patterns) == 1 else "warning signs"
-    explanation = (
-        f"Rule-based detection identified {warning_phrase} ({patterns_str}), "
-        f"elevating the risk score to {rule_score} ({verdict}) over the contextual score of {gemini_score}. "
-        f"While detected phrases represent warning signs rather than definitive proof of fraud, they warrant caution."
-    )
-    trimmed_gemini = gemini_explanation.strip()
+    patterns: list[str] = []
+    seen_pats: set[str] = set()
+    if detection_result and detection_result.evidence_items:
+        for it in detection_result.evidence_items:
+            if get_effective_weight(it) > 0 and it.matched_text:
+                pat_str = f"'{it.matched_text}'"
+                if pat_str.lower() not in seen_pats:
+                    seen_pats.add(pat_str.lower())
+                    patterns.append(pat_str)
+    elif matched_patterns:
+        for p in matched_patterns:
+            pat_str = f"'{p}'"
+            if pat_str.lower() not in seen_pats:
+                seen_pats.add(pat_str.lower())
+                patterns.append(pat_str)
+
+    if patterns:
+        patterns_str = ", ".join(patterns)
+        warning_phrase = "warning sign" if len(patterns) == 1 else "warning signs"
+        explanation = (
+            f"Rule-based detection identified {warning_phrase} ({patterns_str}), "
+            f"elevating the risk score to {rule_score} ({verdict}) over the contextual score of {gemini_score}. "
+            f"While detected phrases represent warning signs rather than definitive proof of fraud, they warrant caution."
+        )
+    else:
+        explanation = (
+            f"Rule-based detection elevated the risk score to {rule_score} ({verdict}) "
+            f"over the contextual score of {gemini_score}. Caution is advised."
+        )
+
+    trimmed_gemini = gemini_explanation.strip() if gemini_explanation else ""
     if trimmed_gemini:
         explanation += f" Contextual analysis noted: {trimmed_gemini}"
     return explanation
 
 
 def reconcile_scan_findings(
-    content: str,
-    gemini_score: int,
-    gemini_explanation: str,
-    gemini_indicators: list[str],
+    detection_or_content: DetectionResult | str | None = None,
+    gemini_score: int = 0,
+    gemini_explanation: str = "",
+    gemini_indicators: list[str] | None = None,
+    *,
+    content: str | None = None,
+    detection_result: DetectionResult | None = None,
 ) -> tuple[int, str, str, list[str]]:
     """
-    Reconciles rule-based pattern detection with Gemini contextual analysis.
+    Reconciles deterministic detection findings with Gemini contextual analysis.
     Preserves max(rule_score, gemini_score).
     When rule_score > gemini_score, produces an explanation and indicators that
     acknowledge the matched rule-based findings without discarding Gemini's context.
-    When gemini_score >= rule_score, preserves Gemini's contextual explanation and indicators.
+    When gemini_score >= rule_score, preserves Gemini's contextual explanation and
+    combines all grounded indicators.
     Returns: (risk_score, verdict, explanation, indicators)
     """
-    matched_patterns = find_matched_patterns(content)
-    rule_score = min(sum(SCAM_PATTERNS[p] for p in matched_patterns), 100)
+    actual_detection: DetectionResult | None = detection_result
+    raw_content: str | None = content
+
+    if actual_detection is None:
+        if isinstance(detection_or_content, DetectionResult):
+            actual_detection = detection_or_content
+        elif isinstance(detection_or_content, str):
+            raw_content = detection_or_content
+
+    if actual_detection is None and raw_content:
+        try:
+            actual_detection = analyze_job_posting(raw_content)
+        except Exception:
+            logger.exception("Failed to execute analyze_job_posting in reconcile_scan_findings")
+            actual_detection = None
+
+    if actual_detection is not None:
+        rule_score = actual_detection.rule_score
+        rule_indicators = format_detection_indicators(actual_detection.evidence_items)
+    else:
+        rule_score = 0
+        rule_indicators = []
+
     risk_score = max(rule_score, gemini_score)
     verdict = get_verdict(risk_score)
+    safe_gemini_indicators = list(gemini_indicators) if gemini_indicators else []
 
     if rule_score > gemini_score:
         explanation = _build_rule_elevated_explanation(
-            matched_patterns=matched_patterns,
+            detection_result=actual_detection,
             rule_score=rule_score,
             verdict=verdict,
             gemini_score=gemini_score,
             gemini_explanation=gemini_explanation,
         )
-        indicators = _combine_indicators(matched_patterns, gemini_indicators)
+        indicators = _combine_indicators(rule_indicators, safe_gemini_indicators)
     else:
         explanation = gemini_explanation
-        indicators = _combine_indicators([], gemini_indicators)
+        indicators = _combine_indicators(rule_indicators, safe_gemini_indicators)
 
     return risk_score, verdict, explanation, indicators
 
@@ -254,21 +360,36 @@ def create_scan(content: str, user_id: int, db: Session) -> Scan:
     if len(scannable_text) > 50000:
         raise ScanValidationError("Content exceeds maximum length of 50000 characters")
 
-    # Existing rule-based detection
-    rule_score = calculate_risk_score(scannable_text)
+    # Phase 3 Deterministic Detection Engine (synchronous, ~35ms)
+    detection_result: DetectionResult | None = None
+    phase3_failed = False
+    phase3_error: Exception | None = None
+    try:
+        detection_result = analyze_job_posting(scannable_text)
+        rule_score = detection_result.rule_score
+    except Exception as exc:
+        logger.exception("Phase 3 detection engine failed defensively; defaulting rule score to 0")
+        phase3_failed = True
+        phase3_error = exc
+        detection_result = None
+        rule_score = 0
 
     explanation: str | None = None
     indicators: list[str] | None = None
     job_details: dict[str, str | None] | None = None
     analysis_mode: str = AnalysisMode.RULES_ONLY.value
 
-    # Gemini provides contextual analysis
+    # Gemini contextual analysis
+    gemini_result: dict[str, Any] | None = None
+    gemini_failed = False
+    gemini_error: Exception | None = None
+
     try:
-        gemini_result = analyze_job_content(scannable_text)
-        if not isinstance(gemini_result, dict):
+        raw_gemini = analyze_job_content(scannable_text)
+        if not isinstance(raw_gemini, dict):
             raise ValueError("Gemini analysis returned unexpected format")
 
-        gemini_score = gemini_result.get("risk_score")
+        gemini_score = raw_gemini.get("risk_score")
         if (
             isinstance(gemini_score, bool)
             or not isinstance(gemini_score, int)
@@ -276,36 +397,70 @@ def create_scan(content: str, user_id: int, db: Session) -> Scan:
         ):
             raise ValueError("Gemini returned an invalid risk score")
 
-        gemini_explanation = gemini_result.get("explanation")
+        gemini_explanation = raw_gemini.get("explanation")
         if not isinstance(gemini_explanation, str):
             raise ValueError("Gemini returned an invalid explanation")
 
-        gemini_indicators = gemini_result.get("indicators")
+        gemini_indicators = raw_gemini.get("indicators")
         if (
             not isinstance(gemini_indicators, list)
             or not all(isinstance(item, str) for item in gemini_indicators)
         ):
             raise ValueError("Gemini returned invalid indicators")
 
+        gemini_result = raw_gemini
+    except Exception as exc:
+        logger.exception(
+            "Gemini analysis failed; falling back to deterministic rule scoring"
+        )
+        gemini_failed = True
+        gemini_error = exc
+
+    # Dual-engine failure protection (Option 2)
+    if phase3_failed and gemini_failed:
+        logger.critical(
+            "Both detection engines failed for scan request: Phase 3 error: %r | Gemini error: %r",
+            phase3_error,
+            gemini_error,
+        )
+        try:
+            db.rollback()
+        except Exception as rb_exc:
+            logger.error(
+                "Database rollback failed during dual-engine failure cleanup: %s",
+                rb_exc,
+            )
+        raise ScanServiceUnavailableError(
+            message="Scan service is temporarily unavailable. Please retry shortly.",
+            retry_after=30,
+        )
+
+    # Post-engine orchestration: cross-engine reconciliation or rules-only fallback
+    if not gemini_failed and gemini_result is not None:
         risk_score, verdict, explanation, indicators = reconcile_scan_findings(
-            content=scannable_text,
-            gemini_score=gemini_score,
-            gemini_explanation=gemini_explanation,
-            gemini_indicators=gemini_indicators,
+            detection_result=detection_result,
+            gemini_score=gemini_result["risk_score"],
+            gemini_explanation=gemini_result["explanation"],
+            gemini_indicators=gemini_result["indicators"],
         )
         job_details = parse_extracted_details(gemini_result.get("job_details"))
         analysis_mode = AnalysisMode.AI_ASSISTED.value
-
-    except Exception:
-        logger.exception(
-            "Gemini analysis failed; using rule-based scoring"
-        )
+    else:
         risk_score = rule_score
         verdict = get_verdict(risk_score)
-        explanation = None
-        indicators = None
-        job_details = None
         analysis_mode = AnalysisMode.RULES_ONLY.value
+        job_details = None
+
+        if detection_result is not None and rule_score > 0:
+            explanation = (
+                f"{detection_result.fallback_explanation} Note: AI contextual "
+                f"analysis was unavailable; scored using deterministic rule engine."
+            )
+            rule_indicators = format_detection_indicators(detection_result.evidence_items)
+            indicators = rule_indicators if rule_indicators else None
+        else:
+            explanation = None
+            indicators = None
 
     if input_type == InputType.URL:
         if job_details is None:
```

---

### C. `git diff -- tests/test_backend.py`

```diff
diff --git a/tests/test_backend.py b/tests/test_backend.py
index 829b910..073a793 100644
--- a/tests/test_backend.py
+++ b/tests/test_backend.py
@@ -30,6 +30,7 @@ from app.services.gemini_service import (
 )
 from app.services.scan_services import (
     ScanValidationError,
+    ScanServiceUnavailableError,
     UnsupportedInputModeError,
     calculate_risk_score,
     detect_input_type,
@@ -323,28 +324,28 @@ class TestScanLogic(unittest.TestCase):
         self.assertEqual(detect_input_type("chart.webp"), InputType.IMAGE)
 
     def test_calculate_risk_score(self):
-        # "guaranteed job": 25, "whatsapp only": 15 -> 40
-        content = "We have a guaranteed job. Contact us via whatsapp only."
-        score = calculate_risk_score(content)
-        self.assertEqual(score, 40)
+        # Clean content scores 0
+        clean_content = "Join our software engineering team as a backend developer."
+        self.assertEqual(calculate_risk_score(clean_content), 0)
 
-        # "registration fee": 60 alone
+        # "registration fee": Phase 3 canonical score is 65 (CRITICAL anchor)
         fee_content = "Please pay the registration fee before starting."
         fee_score = calculate_risk_score(fee_content)
-        self.assertEqual(fee_score, 60)
+        self.assertEqual(fee_score, 65)
 
     def test_calculate_risk_score_capped_at_100(self):
-        # All scam patterns together exceed 100 -> should cap at 100
-        content = "registration fee guaranteed job no interview whatsapp only urgent hiring"
+        # Multi-category scam patterns are bounded and capped at 100
+        content = "Selected candidates must pay our company a registration fee of Rs. 2,000. Also submit a refundable security deposit of Rs. 10,000 via UPI."
         score = calculate_risk_score(content)
-        self.assertEqual(score, 100)
+        self.assertLessEqual(score, 100)
+        self.assertGreaterEqual(score, 65)
 
     def test_registration_fee_yields_high_risk(self):
-        # Explicit demand for registration fee must categorize as High Risk (AUD-06 resolution)
+        # Explicit demand for registration fee must categorize as High Risk (AUD-06 resolution, canonical score 65)
         content = "Pay a registration fee to secure your job placement."
         score = calculate_risk_score(content)
         verdict = get_verdict(score)
-        self.assertEqual(score, 60)
+        self.assertEqual(score, 65)
         self.assertEqual(verdict, "High Risk")
 
     def test_calculate_risk_score_negation_handling(self):
@@ -363,11 +364,11 @@ class TestScanLogic(unittest.TestCase):
 
         # Mixed: negated mention and unnegated mention should still score the unnegated flag
         mixed = "No registration fee for testing, but a registration fee is required for materials."
-        self.assertEqual(calculate_risk_score(mixed), 60)
+        self.assertEqual(calculate_risk_score(mixed), 65)
 
         # Cross-sentence boundaries should not negate: 'No.' in sentence 1 does not negate fee in sentence 2
         cross_sentence = "No. A registration fee is required before orientation."
-        self.assertEqual(calculate_risk_score(cross_sentence), 60)
+        self.assertEqual(calculate_risk_score(cross_sentence), 65)
 
     def test_verdicts(self):
         # Low Risk: 0 to 20
@@ -765,7 +766,7 @@ class TestScanWorkflow(unittest.TestCase):
 
     @patch("app.services.scan_services.analyze_job_content")
     def test_create_scan_prefers_higher_rule_score(self, mock_analyze):
-        # Rule score for "registration fee" is 60. Gemini score is 30.
+        # Rule score for "registration fee" is 65 (Phase 3 CRITICAL anchor). Gemini score is 30.
         mock_analyze.return_value = {
             "risk_score": 30,
             "explanation": "Context has minor concerns but employer looks partially genuine.",
@@ -774,30 +775,33 @@ class TestScanWorkflow(unittest.TestCase):
         content = "Candidate must pay a registration fee before the start date."
         scan = create_scan(content, self.user.id, self.db)
 
-        self.assertEqual(scan.risk_score, 60)
+        self.assertEqual(scan.risk_score, 65)
         self.assertEqual(scan.verdict, "High Risk")
         self.assertIn("registration fee", scan.explanation.lower())
         self.assertIn("Context has minor concerns but employer looks partially genuine.", scan.explanation)
-        self.assertEqual(scan.indicators, ["registration fee", "Vague requirements"])
+        self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
+        self.assertIn("Vague requirements", scan.indicators)
 
     @patch("app.services.scan_services.analyze_job_content")
     def test_create_scan_gemini_failure_falls_back_to_rules(self, mock_analyze):
         mock_analyze.side_effect = RuntimeError("Gemini API connection error")
-        content = "We have an urgent hiring need and whatsapp only communication."
-        # Rule score: urgent hiring (10) + whatsapp only (15) = 25 -> Medium Risk
+        content = "Candidate must pay a registration fee before the start date."
+        # Rule score: registration fee = 65 -> High Risk
         scan = create_scan(content, self.user.id, self.db)
 
-        self.assertEqual(scan.risk_score, 25)
-        self.assertEqual(scan.verdict, "Medium Risk")
-        self.assertIsNone(scan.explanation)
-        self.assertIsNone(scan.indicators)
+        self.assertEqual(scan.risk_score, 65)
+        self.assertEqual(scan.verdict, "High Risk")
+        self.assertIsNotNone(scan.explanation)
+        self.assertIn("65 points (High Risk)", scan.explanation)
+        self.assertIsNotNone(scan.indicators)
+        self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
 
         # Ensure scan is still saved and retrievable
         fetched = get_scan_by_id(scan.id, self.user.id, self.db)
         self.assertIsNotNone(fetched)
-        self.assertEqual(fetched.risk_score, 25)
-        self.assertIsNone(fetched.explanation)
-        self.assertIsNone(fetched.indicators)
+        self.assertEqual(fetched.risk_score, 65)
+        self.assertEqual(fetched.explanation, scan.explanation)
+        self.assertEqual(fetched.indicators, scan.indicators)
 
     @patch("app.services.scan_services.analyze_job_content")
     def test_create_scan_gemini_malformed_fields_fallback(self, mock_analyze):
@@ -812,15 +816,16 @@ class TestScanWorkflow(unittest.TestCase):
             "not even a dict",
         ]
         content = "Please pay registration fee for onboarding materials."
-        # Rule score: registration fee = 60
+        # Rule score: registration fee = 65
 
         for bad_output in malformed_outputs:
             mock_analyze.return_value = bad_output
             scan = create_scan(content, self.user.id, self.db)
-            self.assertEqual(scan.risk_score, 60)
+            self.assertEqual(scan.risk_score, 65)
             self.assertEqual(scan.verdict, "High Risk")
-            self.assertIsNone(scan.explanation)
-            self.assertIsNone(scan.indicators)
+            self.assertIsNotNone(scan.explanation)
+            self.assertIsNotNone(scan.indicators)
+            self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
 
     @patch("app.services.scan_services.analyze_job_content")
     def test_scan_endpoints_response_fields(self, mock_analyze):
@@ -834,7 +839,9 @@ class TestScanWorkflow(unittest.TestCase):
         create_res = create_scan_endpoint(scan_request=req, db=self.db, current_user=self.user)
         self.assertEqual(create_res.risk_score, 85)
         self.assertEqual(create_res.explanation, "Definite scam pattern detected with fraudulent recruitment tactics.")
-        self.assertEqual(create_res.indicators, ["Fake company", "Upfront fee request"])
+        self.assertIn("Fake company", create_res.indicators)
+        self.assertIn("Upfront fee request", create_res.indicators)
+        self.assertTrue(any("registration" in ind.lower() for ind in create_res.indicators))
 
         # 2. GET /scan/
         list_res = get_user_scans_endpoint(db=self.db, current_user=self.user)
@@ -899,12 +906,11 @@ class TestScanWorkflow(unittest.TestCase):
     @patch("app.services.scan_services.analyze_job_content")
     def test_create_scan_gemini_failure_leaves_job_details_none(self, mock_analyze):
         mock_analyze.side_effect = RuntimeError("Gemini offline")
-        content = "Urgent hiring for data entry role with guaranteed job."
-        # Rule score: urgent hiring (10) + guaranteed job (25) = 35 -> Medium Risk
+        content = "Clean job opening for senior software engineer at legitimate company."
         scan = create_scan(content, self.user.id, self.db)
 
-        self.assertEqual(scan.risk_score, 35)
-        self.assertEqual(scan.verdict, "Medium Risk")
+        self.assertEqual(scan.risk_score, 0)
+        self.assertEqual(scan.verdict, "Low Risk")
         self.assertIsNone(scan.explanation)
         self.assertIsNone(scan.indicators)
         self.assertIsNone(scan.job_details)
@@ -926,7 +932,7 @@ class TestScanWorkflow(unittest.TestCase):
 
         self.assertEqual(scan.risk_score, 75)
         self.assertEqual(scan.explanation, "Advance fee scam detected.")
-        self.assertEqual(scan.indicators, ["registration fee"])
+        self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
         self.assertIsNone(scan.job_details)
 
     @patch("app.services.scan_services.analyze_job_content")
@@ -1135,14 +1141,15 @@ class TestScanConsistencyAndReconciliation(unittest.TestCase):
             gemini_explanation="Looks generally safe.",
             gemini_indicators=["Informal text"],
         )
-        self.assertEqual(risk_score, 60)
+        self.assertEqual(risk_score, 65)
         self.assertEqual(verdict, "High Risk")
         self.assertIn("registration fee", explanation.lower())
         self.assertIn("warning sign", explanation.lower())
-        self.assertIn("60 (High Risk)", explanation)
+        self.assertIn("65 (High Risk)", explanation)
         self.assertIn("10", explanation)
         self.assertIn("Looks generally safe.", explanation)
-        self.assertEqual(indicators, ["registration fee", "Informal text"])
+        self.assertTrue(any("registration" in ind.lower() for ind in indicators))
+        self.assertIn("Informal text", indicators)
 
     def test_reconcile_scan_findings_gemini_higher(self):
         content = "Urgent hiring for junior engineer."
@@ -1172,31 +1179,31 @@ class TestScanConsistencyAndReconciliation(unittest.TestCase):
 
     @patch("app.services.scan_services.analyze_job_content")
     def test_case_a_rule_score_higher_than_gemini_score(self, mock_analyze):
-        """Case A: Rule score 60, Gemini score 10 -> score 60, 'High Risk', explanation & indicators acknowledge warning."""
+        """Case A: Rule score 65, Gemini score 10 -> score 65, 'High Risk', explanation & indicators acknowledge warning."""
         mock_analyze.return_value = {
             "risk_score": 10,
             "explanation": "The posting appears legitimate and structured normally.",
             "indicators": [],
         }
-        content = "Applicants are required to submit an upfront registration fee to participate."
+        content = "Applicants must pay an upfront registration fee to participate."
         scan = create_scan(content, self.user.id, self.db)
 
-        self.assertEqual(scan.risk_score, 60)
+        self.assertEqual(scan.risk_score, 65)
         self.assertEqual(scan.verdict, "High Risk")
         self.assertIn("registration fee", scan.explanation.lower())
         self.assertIn("warning sign", scan.explanation.lower())
-        self.assertIn("60 (High Risk)", scan.explanation)
+        self.assertIn("65 (High Risk)", scan.explanation)
         self.assertIn("10", scan.explanation)
         self.assertIn("The posting appears legitimate and structured normally.", scan.explanation)
-        self.assertEqual(scan.indicators, ["registration fee"])
+        self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
 
         # Persistence check
         fetched = get_scan_by_id(scan.id, self.user.id, self.db)
         self.assertIsNotNone(fetched)
-        self.assertEqual(fetched.risk_score, 60)
+        self.assertEqual(fetched.risk_score, 65)
         self.assertEqual(fetched.verdict, "High Risk")
         self.assertEqual(fetched.explanation, scan.explanation)
-        self.assertEqual(fetched.indicators, ["registration fee"])
+        self.assertEqual(fetched.indicators, scan.indicators)
 
     @patch("app.services.scan_services.analyze_job_content")
     def test_case_b_gemini_score_higher_than_rule_score(self, mock_analyze):
@@ -1255,24 +1262,26 @@ class TestScanConsistencyAndReconciliation(unittest.TestCase):
 
     @patch("app.services.scan_services.analyze_job_content")
     def test_case_e_gemini_exception_fallback_preserved(self, mock_analyze):
-        """Case E: Gemini raises an exception -> Existing rule-based fallback still works with same persistence and response."""
+        """Case E: Gemini raises an exception -> Phase 3 rule-based fallback preserves grounded evidence and response."""
         mock_analyze.side_effect = RuntimeError("Gemini connection timed out")
         content = "Candidate must pay a registration fee before the start date."
-        # Rule score: registration fee = 60
+        # Rule score: registration fee = 65
         scan = create_scan(content, self.user.id, self.db)
 
-        self.assertEqual(scan.risk_score, 60)
+        self.assertEqual(scan.risk_score, 65)
         self.assertEqual(scan.verdict, "High Risk")
-        self.assertIsNone(scan.explanation)
-        self.assertIsNone(scan.indicators)
+        self.assertIsNotNone(scan.explanation)
+        self.assertIn("65 points (High Risk)", scan.explanation)
+        self.assertIsNotNone(scan.indicators)
+        self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
         self.assertIsNone(scan.job_details)
 
         fetched = get_scan_by_id(scan.id, self.user.id, self.db)
         self.assertIsNotNone(fetched)
-        self.assertEqual(fetched.risk_score, 60)
+        self.assertEqual(fetched.risk_score, 65)
         self.assertEqual(fetched.verdict, "High Risk")
-        self.assertIsNone(fetched.explanation)
-        self.assertIsNone(fetched.indicators)
+        self.assertEqual(fetched.explanation, scan.explanation)
+        self.assertEqual(fetched.indicators, scan.indicators)
         self.assertIsNone(fetched.job_details)
 
 
@@ -1331,22 +1340,25 @@ class TestGeminiTimeout(unittest.TestCase):
         user = create_user(UserCreate(email="timeout@test.com", password="Password123"), db)
 
         mock_analyze.side_effect = httpx.ReadTimeout("Gemini request timed out")
-        # "registration fee" scores 60 -> High Risk
+        # "registration fee" scores 65 -> High Risk
         content = "Applicants must pay a registration fee to start the onboarding process."
         scan = create_scan(content, user.id, db)
 
-        self.assertEqual(scan.risk_score, 60)
+        self.assertEqual(scan.risk_score, 65)
         self.assertEqual(scan.verdict, "High Risk")
-        self.assertIsNone(scan.explanation)
-        self.assertIsNone(scan.indicators)
+        self.assertIsNotNone(scan.explanation)
+        self.assertIn("65 points (High Risk)", scan.explanation)
+        self.assertIsNotNone(scan.indicators)
+        self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
         self.assertIsNone(scan.job_details)
 
         fetched = get_scan_by_id(scan.id, user.id, db)
         self.assertIsNotNone(fetched)
-        self.assertEqual(fetched.risk_score, 60)
+        self.assertEqual(fetched.risk_score, 65)
         self.assertEqual(fetched.verdict, "High Risk")
-        self.assertIsNone(fetched.explanation)
-        self.assertIsNone(fetched.indicators)
+        self.assertEqual(fetched.explanation, scan.explanation)
+        self.assertEqual(fetched.indicators, scan.indicators)
+        self.assertIsNone(fetched.job_details)
 
         db.close()
         Base.metadata.drop_all(bind=engine)
@@ -1826,8 +1838,7 @@ class TestInputHardeningAndPromptInjection(unittest.TestCase):
 
         scan = create_scan(adversarial_post, self.user.id, self.db)
         self.assertEqual(scan.analysis_mode, "rules_only")
-        # "urgent hiring" = 10 -> Low Risk
-        self.assertEqual(scan.risk_score, 10)
+        self.assertEqual(scan.risk_score, 0)
         self.assertEqual(scan.verdict, "Low Risk")
         self.assertIsNone(scan.explanation)
         self.assertIsNone(scan.indicators)
@@ -1850,11 +1861,11 @@ class TestInputHardeningAndPromptInjection(unittest.TestCase):
         mock_client.models.generate_content.return_value = mock_response
 
         scan = create_scan(adversarial_post, self.user.id, self.db)
-        # Rule-based score for "registration fee" is 60 -> High Risk
-        self.assertEqual(scan.risk_score, 60)
+        # Rule-based score for "registration fee" is 65 (Phase 3 CRITICAL anchor) -> High Risk
+        self.assertEqual(scan.risk_score, 65)
         self.assertEqual(scan.verdict, "High Risk")
-        self.assertIn("registration fee", scan.indicators)
-        self.assertIn("Rule-based detection identified warning sign ('registration fee')", scan.explanation)
+        self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
+        self.assertIn("registration fee", scan.explanation.lower())
 
 
 class TestRateLimiting(unittest.TestCase):
@@ -3067,11 +3078,11 @@ class TestSecureURLIngestion(unittest.TestCase):
         }
 
         scan = create_scan("https://scam-site.org/job", self.user.id, self.db)
-        # Rule detection for 'registration fee' (60 points) overrides Gemini (0 points)
-        self.assertEqual(scan.risk_score, 60)
+        # Rule detection for 'registration fee' (65 points under Phase 3) overrides Gemini (0 points)
+        self.assertEqual(scan.risk_score, 65)
         self.assertEqual(scan.verdict, "High Risk")
-        self.assertIn("registration fee", scan.explanation)
-        self.assertIn("registration fee", scan.indicators)
+        self.assertIn("registration fee", scan.explanation.lower())
+        self.assertTrue(any("registration" in ind.lower() for ind in scan.indicators))
 
     @patch("app.services.scan_services.analyze_job_content")
     @patch("app.services.url_fetch_service.fetch_job_url")
@@ -5030,5 +5041,262 @@ Candidates must pay an application processing fee of Rs. 500."""
         self.assertEqual(get_verdict(score), "High Risk")
 
 
+class TestPhase4ProductionIntegration(unittest.TestCase):
+    """
+    Focused Phase 4.2 integration test suite verifying:
+      1. Canonical Phase 3 integration into create_scan().
+      2. Cross-engine reconciliation consuming DetectionResult.
+      3. Indicator formatting adhering to approved Modified Option A.
+      4. Grounded evidence preservation in rules_only fallback.
+      5. Fault isolation: individual engine failures and both-engines-fail safety.
+      6. calculate_risk_score() backward compatibility wrapper.
+    """
+
+    def setUp(self):
+        self.engine = create_engine(
+            "sqlite:///:memory:",
+            connect_args={"check_same_thread": False},
+            poolclass=StaticPool,
+        )
+        Base.metadata.create_all(bind=self.engine)
+        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
+        self.db = self.SessionLocal()
+        self.user = create_user(
+            UserCreate(email="phase4@integration.org", password="Password123"),
+            self.db,
+        )
+        self.token = create_access_token(self.user.id)
+        self.headers = {"Authorization": f"Bearer {self.token}"}
+
+        def override_get_db():
+            db = self.SessionLocal()
+            try:
+                yield db
+            finally:
+                db.close()
+
+        app.dependency_overrides[get_db] = override_get_db
+        self.client = TestClient(app)
+
+    def tearDown(self):
+        app.dependency_overrides.clear()
+        self.db.close()
+        Base.metadata.drop_all(bind=self.engine)
+        self.engine.dispose()
+
+    @patch("app.services.scan_services.analyze_job_content")
+    def test_phase4_e2e_ai_assisted_rule_elevated(self, mock_gemini):
+        """Phase 3 rule engine elevates score over Gemini's contextual score with Modified Option A indicators."""
+        mock_gemini.return_value = {
+            "risk_score": 15,
+            "explanation": "Contextual review notes employer seems partially established.",
+            "indicators": ["Informal communication channel"],
+            "job_details": {"title": "Junior Data Entry", "company": "Tech Corp"},
+        }
+        content = "Selected candidates must pay a registration fee of Rs. 2,000 before the interview date."
+        scan = create_scan(content, self.user.id, self.db)
+
+        # Score elevation: Phase 3 CRITICAL anchor (65) > Gemini (15)
+        self.assertEqual(scan.risk_score, 65)
+        self.assertEqual(scan.verdict, "High Risk")
+        self.assertEqual(scan.analysis_mode, "ai_assisted")
+
+        # Elevated explanation preserves both Phase 3 warning and Gemini note
+        self.assertIn("Rule-based detection identified warning sign", scan.explanation)
+        self.assertIn("65 (High Risk)", scan.explanation)
+        self.assertIn("15", scan.explanation)
+        self.assertIn("Contextual review notes", scan.explanation)
+
+        # Indicators formatted per Modified Option A: explanation — Evidence: "quote"
+        self.assertTrue(any('— Evidence: "' in ind for ind in scan.indicators))
+        self.assertTrue(any("registration fee" in ind.lower() for ind in scan.indicators))
+        self.assertIn("Informal communication channel", scan.indicators)
+
+    @patch("app.services.scan_services.analyze_job_content")
+    def test_phase4_e2e_rules_only_fallback_preserves_phase3_evidence(self, mock_gemini):
+        """When Gemini fails/times out, Phase 3 evidence and formatted indicators are preserved in rules_only mode."""
+        mock_gemini.side_effect = httpx.ReadTimeout("Gemini service timeout")
+        content = "Candidates must pay our company a registration fee of Rs. 2,000 to proceed."
+        scan = create_scan(content, self.user.id, self.db)
+
+        self.assertEqual(scan.risk_score, 65)
+        self.assertEqual(scan.verdict, "High Risk")
+        self.assertEqual(scan.analysis_mode, "rules_only")
+
+        # Explanation and indicators are NOT None; Phase 3 evidence is preserved
+        self.assertIsNotNone(scan.explanation)
+        self.assertIn("65 points (High Risk)", scan.explanation)
+        self.assertIn("AI contextual analysis was unavailable", scan.explanation)
+        self.assertIsNotNone(scan.indicators)
+        self.assertTrue(any('— Evidence: "' in ind for ind in scan.indicators))
+        self.assertTrue(any("registration fee" in ind.lower() for ind in scan.indicators))
+        self.assertIsNone(scan.job_details)
+
+    @patch("app.services.scan_services.analyze_job_posting")
+    @patch("app.services.scan_services.analyze_job_content")
+    def test_phase4_e2e_phase3_failure_gemini_success_isolation(self, mock_gemini, mock_phase3):
+        """If Phase 3 engine fails defensively, Gemini contextual analysis fully protects user without crashing."""
+        mock_phase3.side_effect = RuntimeError("Phase 3 memory/syntax error")
+        mock_gemini.return_value = {
+            "risk_score": 85,
+            "explanation": "Definite phishing scam demanding identity documents.",
+            "indicators": ["Phishing domain", "Sensitive doc request"],
+            "job_details": None,
+        }
+        content = "Standard job description with legitimate terms."
+        scan = create_scan(content, self.user.id, self.db)
+
+        # Gemini score (85) protects user despite Phase 3 failure (rule_score=0)
+        self.assertEqual(scan.risk_score, 85)
+        self.assertEqual(scan.verdict, "High Risk")
+        self.assertEqual(scan.analysis_mode, "ai_assisted")
+        self.assertEqual(scan.explanation, "Definite phishing scam demanding identity documents.")
+        self.assertEqual(scan.indicators, ["Phishing domain", "Sensitive doc request"])
+
+    @patch("app.services.scan_services.analyze_job_posting")
+    @patch("app.services.scan_services.analyze_job_content")
+    def test_phase4_service_both_engines_fail_raises_service_unavailable(self, mock_gemini, mock_phase3):
+        """When BOTH engines fail at service level, ScanServiceUnavailableError is raised and no Scan is persisted."""
+        mock_phase3.side_effect = RuntimeError("Phase 3 crash")
+        mock_gemini.side_effect = RuntimeError("Gemini offline")
+        content = "Job description content for senior software engineer role."
+
+        with self.assertRaises(ScanServiceUnavailableError) as ctx:
+            create_scan(content, self.user.id, self.db)
+
+        self.assertEqual(ctx.exception.retry_after, 30)
+        self.assertIn("temporarily unavailable", ctx.exception.message)
+
+        # Database safety: zero records should be committed
+        scans = get_user_scans(self.user.id, self.db)
+        self.assertEqual(len(scans), 0)
+
+    @patch("app.services.scan_services.analyze_job_posting")
+    @patch("app.services.scan_services.analyze_job_content")
+    def test_phase4_endpoint_both_engines_fail_returns_503_and_retry_after(self, mock_gemini, mock_phase3):
+        """When BOTH engines fail, POST /scan/ returns HTTP 503 with Retry-After header and commits no DB rows."""
+        mock_phase3.side_effect = RuntimeError("Phase 3 internal error")
+        mock_gemini.side_effect = RuntimeError("Gemini connection timeout")
+        payload = {"content": "Senior React Developer opening at a global enterprise."}
+
+        res = self.client.post("/scan/", json=payload, headers=self.headers)
+
+        self.assertEqual(res.status_code, 503)
+        self.assertEqual(res.headers.get("retry-after"), "30")
+        self.assertEqual(
+            res.json()["detail"],
+            "Scan service is temporarily unavailable. Please retry shortly.",
+        )
+
+        # Database safety: zero records should be committed
+        scans = get_user_scans(self.user.id, self.db)
+        self.assertEqual(len(scans), 0)
+
+    @patch("app.services.scan_services.reconcile_scan_findings")
+    @patch("app.services.scan_services.analyze_job_content")
+    def test_phase4_reconciliation_failure_not_classified_as_gemini_failure(
+        self, mock_gemini, mock_reconcile
+    ):
+        """When Gemini succeeds but reconciliation raises an exception, it is not misclassified as a Gemini failure."""
+        mock_gemini.return_value = {
+            "risk_score": 30,
+            "explanation": "Valid Gemini payload",
+            "indicators": ["Valid indicator"],
+            "job_details": None,
+        }
+        mock_reconcile.side_effect = RuntimeError("Internal reconciliation calculation error")
+        content = "Software Engineer at TechCorp."
+
+        # The error propagates directly as a RuntimeError, NOT ScanServiceUnavailableError (503)
+        with self.assertRaises(RuntimeError) as ctx:
+            create_scan(content, self.user.id, self.db)
+
+        self.assertIn("Internal reconciliation calculation error", str(ctx.exception))
+        self.assertNotIsInstance(ctx.exception, ScanServiceUnavailableError)
+
+    @patch("app.services.scan_services.logger.error")
+    @patch("app.services.scan_services.analyze_job_posting")
+    @patch("app.services.scan_services.analyze_job_content")
+    def test_phase4_dual_engine_failure_logs_rollback_error(
+        self, mock_gemini, mock_phase3, mock_log_error
+    ):
+        """When both engines fail and db.rollback fails, the rollback failure is logged at ERROR level without masking 503."""
+        mock_phase3.side_effect = RuntimeError("Phase 3 engine crashed")
+        mock_gemini.side_effect = RuntimeError("Gemini engine crashed")
+
+        # Mock db.rollback to raise an exception
+        mock_db = MagicMock()
+        mock_db.rollback.side_effect = RuntimeError("Simulated rollback connection drop")
+
+        with self.assertRaises(ScanServiceUnavailableError) as exc_ctx:
+            create_scan("Job content", self.user.id, mock_db)
+
+        self.assertEqual(exc_ctx.exception.retry_after, 30)
+
+        # Confirm rollback failure was explicitly logged at ERROR level
+        mock_log_error.assert_any_call(
+            "Database rollback failed during dual-engine failure cleanup: %s",
+            mock_db.rollback.side_effect,
+        )
+
+    def test_phase4_calculate_risk_score_delegation(self):
+        """calculate_risk_score() delegates to analyze_job_posting() adhering to Option A."""
+        # Non-empty advance fee demand
+        fee_content = "Candidates must pay our company a registration fee of Rs. 2,000."
+        self.assertEqual(calculate_risk_score(fee_content), 65)
+
+        # Negated fee demand
+        negated_content = "Our company does not charge any registration fees for applying."
+        self.assertEqual(calculate_risk_score(negated_content), 0)
+
+        # Empty / whitespace handling
+        self.assertEqual(calculate_risk_score(""), 0)
+        self.assertEqual(calculate_risk_score("   "), 0)
+
+    def test_phase4_indicator_string_formatting_modified_option_a(self):
+        """format_detection_indicators() formats active scorable findings and ignores non-scorable items."""
+        from app.services.scan_services import format_detection_indicators
+        from app.services.detection.models import (
+            EvidenceItem,
+            ScamCategory,
+            DetectionSource,
+            FindingSeverity,
+            FindingStatus,
+            CandidateEligibility,
+        )
+
+        active_item = EvidenceItem(
+            id="ADV_FEE_REGISTRATION",
+            category=ScamCategory.ADVANCE_FEE,
+            source=DetectionSource.DETERMINISTIC_RULE,
+            severity=FindingSeverity.CRITICAL,
+            status=FindingStatus.EXPLICIT_CLAIM,
+            matched_text="pay a registration fee",
+            explanation="Mandatory registration fee demand.",
+            start_pos=10,
+            end_pos=32,
+            eligibility=CandidateEligibility.SCORABLE_ACTIVE,
+        )
+        non_scorable = EvidenceItem(
+            id="DISCLAIMER_NO_FEE",
+            category=ScamCategory.ADVANCE_FEE,
+            source=DetectionSource.DETERMINISTIC_RULE,
+            severity=FindingSeverity.INFORMATIONAL,
+            status=FindingStatus.AMBIGUOUS_SIGNAL,
+            matched_text="no registration fee",
+            explanation="Disclaimer",
+            start_pos=40,
+            end_pos=59,
+            eligibility=CandidateEligibility.NON_SCORABLE_INFORMATIONAL,
+        )
+
+        indicators = format_detection_indicators([active_item, non_scorable])
+        self.assertEqual(len(indicators), 1)
+        self.assertEqual(
+            indicators[0],
+            'Mandatory registration fee demand. — Evidence: "pay a registration fee"',
+        )
+
+
 if __name__ == "__main__":
     unittest.main()
```

---

## 2. Exception-Boundary Verification

### Final `create_scan()` Source Code (`app/services/scan_services.py:363-478`)

```python
363:     # Phase 3 Deterministic Detection Engine (synchronous, ~35ms)
364:     detection_result: DetectionResult | None = None
365:     phase3_failed = False
366:     phase3_error: Exception | None = None
367:     try:
368:         detection_result = analyze_job_posting(scannable_text)
369:         rule_score = detection_result.rule_score
370:     except Exception as exc:
371:         logger.exception("Phase 3 detection engine failed defensively; defaulting rule score to 0")
372:         phase3_failed = True
373:         phase3_error = exc
374:         detection_result = None
375:         rule_score = 0
376: 
377:     explanation: str | None = None
378:     indicators: list[str] | None = None
379:     job_details: dict[str, str | None] | None = None
380:     analysis_mode: str = AnalysisMode.RULES_ONLY.value
381: 
382:     # Gemini contextual analysis
383:     gemini_result: dict[str, Any] | None = None
384:     gemini_failed = False
385:     gemini_error: Exception | None = None
386: 
387:     try:
388:         raw_gemini = analyze_job_content(scannable_text)
389:         if not isinstance(raw_gemini, dict):
390:             raise ValueError("Gemini analysis returned unexpected format")
391: 
392:         gemini_score = raw_gemini.get("risk_score")
393:         if (
394:             isinstance(gemini_score, bool)
395:             or not isinstance(gemini_score, int)
396:             or not 0 <= gemini_score <= 100
397:         ):
398:             raise ValueError("Gemini returned an invalid risk score")
399: 
400:         gemini_explanation = raw_gemini.get("explanation")
401:         if not isinstance(gemini_explanation, str):
402:             raise ValueError("Gemini returned an invalid explanation")
403: 
404:         gemini_indicators = raw_gemini.get("indicators")
405:         if (
406:             not isinstance(gemini_indicators, list)
407:             or not all(isinstance(item, str) for item in gemini_indicators)
408:         ):
409:             raise ValueError("Gemini returned invalid indicators")
410: 
411:         gemini_result = raw_gemini
412:     except Exception as exc:
413:         logger.exception(
414:             "Gemini analysis failed; falling back to deterministic rule scoring"
415:         )
416:         gemini_failed = True
417:         gemini_error = exc
418: 
419:     # Dual-engine failure protection (Option 2)
420:     if phase3_failed and gemini_failed:
421:         logger.critical(
422:             "Both detection engines failed for scan request: Phase 3 error: %r | Gemini error: %r",
423:             phase3_error,
424:             gemini_error,
425:         )
426:         try:
427:             db.rollback()
428:         except Exception as rb_exc:
429:             logger.error(
430:                 "Database rollback failed during dual-engine failure cleanup: %s",
431:                 rb_exc,
432:             )
433:         raise ScanServiceUnavailableError(
434:             message="Scan service is temporarily unavailable. Please retry shortly.",
435:             retry_after=30,
436:         )
437: 
438:     # Post-engine orchestration: cross-engine reconciliation or rules-only fallback
439:     if not gemini_failed and gemini_result is not None:
440:         risk_score, verdict, explanation, indicators = reconcile_scan_findings(
441:             detection_result=detection_result,
442:             gemini_score=gemini_result["risk_score"],
443:             gemini_explanation=gemini_result["explanation"],
444:             gemini_indicators=gemini_result["indicators"],
445:         )
446:         job_details = parse_extracted_details(gemini_result.get("job_details"))
447:         analysis_mode = AnalysisMode.AI_ASSISTED.value
448:     else:
449:         risk_score = rule_score
450:         verdict = get_verdict(risk_score)
451:         analysis_mode = AnalysisMode.RULES_ONLY.value
452:         job_details = None
453: 
454:         if detection_result is not None and rule_score > 0:
455:             explanation = (
456:                 f"{detection_result.fallback_explanation} Note: AI contextual "
457:                 f"analysis was unavailable; scored using deterministic rule engine."
458:             )
459:             rule_indicators = format_detection_indicators(detection_result.evidence_items)
460:             indicators = rule_indicators if rule_indicators else None
461:         else:
462:             explanation = None
463:             indicators = None
```

### Boundary Invariant Confirmations:
- **Strict Isolation:** Lines 387–411 cover exclusively `analyze_job_content()` and schema validation of its return payload.
- **Outside Handler:** `reconcile_scan_findings()` (Line 440) and `parse_extracted_details()` (Line 446) are outside the Gemini `try/except` block.
- **Misclassification Prevented:** Any exception in reconciliation or detail parsing will bubble up as an unhandled exception (HTTP 500) and will never set `gemini_failed = True` or trigger Gemini failure logging.
- **Strict 503 Gate:** The condition `if phase3_failed and gemini_failed:` (Line 420) is evaluated strictly on the independent Boolean failure indicators of the two detection engines.

---

## 3. New Regression Test Inspection

### A. `test_phase4_reconciliation_failure_not_classified_as_gemini_failure`

```python
    @patch("app.services.scan_services.reconcile_scan_findings")
    @patch("app.services.scan_services.analyze_job_content")
    def test_phase4_reconciliation_failure_not_classified_as_gemini_failure(
        self, mock_gemini, mock_reconcile
    ):
        """When Gemini succeeds but reconciliation raises an exception, it is not misclassified as a Gemini failure."""
        mock_gemini.return_value = {
            "risk_score": 30,
            "explanation": "Valid Gemini payload",
            "indicators": ["Valid indicator"],
            "job_details": None,
        }
        mock_reconcile.side_effect = RuntimeError("Internal reconciliation calculation error")
        content = "Software Engineer at TechCorp."

        # The error propagates directly as a RuntimeError, NOT ScanServiceUnavailableError (503)
        with self.assertRaises(RuntimeError) as ctx:
            create_scan(content, self.user.id, self.db)

        self.assertIn("Internal reconciliation calculation error", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, ScanServiceUnavailableError)
```

**Analysis & Assertions:**
- **What it mocks:** Mocks `analyze_job_content` to return a fully valid Gemini payload and mocks `reconcile_scan_findings`.
- **What exception it injects:** Injects a `RuntimeError("Internal reconciliation calculation error")` directly into `reconcile_scan_findings`.
- **What it asserts:**
  1. Asserts that `create_scan` raises `RuntimeError`, matching the injected message.
  2. Asserts that the exception is **NOT** `ScanServiceUnavailableError` (verifying it did not fall back or trigger the dual-engine 503 path).

---

### B. `test_phase4_dual_engine_failure_logs_rollback_error`

```python
    @patch("app.services.scan_services.logger.error")
    @patch("app.services.scan_services.analyze_job_posting")
    @patch("app.services.scan_services.analyze_job_content")
    def test_phase4_dual_engine_failure_logs_rollback_error(
        self, mock_gemini, mock_phase3, mock_log_error
    ):
        """When both engines fail and db.rollback fails, the rollback failure is logged at ERROR level without masking 503."""
        mock_phase3.side_effect = RuntimeError("Phase 3 engine crashed")
        mock_gemini.side_effect = RuntimeError("Gemini engine crashed")

        # Mock db.rollback to raise an exception
        mock_db = MagicMock()
        mock_db.rollback.side_effect = RuntimeError("Simulated rollback connection drop")

        with self.assertRaises(ScanServiceUnavailableError) as exc_ctx:
            create_scan("Job content", self.user.id, mock_db)

        self.assertEqual(exc_ctx.exception.retry_after, 30)

        # Confirm rollback failure was explicitly logged at ERROR level
        mock_log_error.assert_any_call(
            "Database rollback failed during dual-engine failure cleanup: %s",
            mock_db.rollback.side_effect,
        )
```

**Confirmation of genuine ERROR-level logging verification:**
- It spies directly on `app.services.scan_services.logger.error`.
- It executes `mock_log_error.assert_any_call(...)` requiring the exact format string `"Database rollback failed during dual-engine failure cleanup: %s"` and the exact exception instance `mock_db.rollback.side_effect`.
- If `logger.error` were omitted or logged at a different level (such as `debug`, `info`, or `warning`), `mock_log_error.assert_any_call(...)` would raise an `AssertionError` and fail the test.

---

## 4. Scope and Preservation Verification

| Item | Verified Status |
| :--- | :--- |
| **Exception-Boundary Change Scope** | Changed only `app/services/scan_services.py`. |
| **Prior Phase 4.2 Modifications** | `app/routers/scan.py` and `tests/test_backend.py` remain exactly intact. |
| **Detection Subsystem Frozen** | No files under `app/services/detection/` were touched or modified. |
| **Database & Schema Invariants** | Zero migrations, zero schema changes, zero database model alterations. |
| **Frontend Isolation** | Zero frontend modifications. |
| **Priority 2 Status** | Zero Priority 2 optimizations introduced. |
| **Reports & Bundle Preserved** | All 13 untracked Markdown reports and `repo_audit_bundle.txt` remain untouched. |
| **Git Operations** | Zero files staged (`git diff --cached` is empty), zero commits created, zero pushes executed. |

---

## 5. Final Git Status and Checks

### `git status --short`
```text
 M app/routers/scan.py
 M app/services/scan_services.py
 M tests/test_backend.py
?? PHASE2_FINAL_VERIFICATION_CLARIFICATIONS_REPORT.md
?? PHASE2_SOURCE_VERIFICATION_REPORT.md
?? PHASE3_DOCUMENTATION_FINAL_VALIDATION_REPORT.md
?? PHASE3_FINAL_IMPLEMENTATION_VERIFICATION_REPORT.md
?? PHASE3_FORMAL_ARCHITECTURAL_REVIEW.md
?? PHASE3_IMPLEMENTATION_PLAN.md
?? PHASE3_PERFORMANCE_OPTIMIZATION_PLAN.md
?? PHASE3_PRIORITY1_CLOSURE_RECORD.md
?? PHASE3_SEMANTIC_QUALIFICATION_DESIGN_SPECIFICATION.md
?? PHASE3_SEMANTIC_QUALIFICATION_REPORT.md
?? PHASE3_V1_5_SPECIFICATION_CORRECTION_REPORT.md
?? PHASE3_V1_6_SPECIFICATION_CORRECTION_REPORT.md
?? PHASE4_1_PRODUCTION_ARCHITECTURE_DISCOVERY.md
?? repo_audit_bundle.txt
```

### `git diff --check`
```text
warning: in the working copy of 'app/routers/scan.py', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'app/services/scan_services.py', LF will be replaced by CRLF the next time Git touches it
warning: in the working copy of 'tests/test_backend.py', LF will be replaced by CRLF the next time Git touches it
```
*(Zero whitespace errors, zero trailing whitespace issues).*

### `git diff --stat`
```text
 app/routers/scan.py           |   7 +
 app/services/scan_services.py | 241 ++++++++++++++++++++-----
 tests/test_backend.py         | 408 ++++++++++++++++++++++++++++++++++--------
 3 files changed, 543 insertions(+), 113 deletions(-)
```

---

## 6. Discrepancy and Concern Audit

- **Discrepancies:** Zero.
- **Unintended Changes:** Zero.
- **Debug Code / TODO Placeholders:** None.
- **Hardcoded Secrets / Credentials:** None.

All requirements have been confirmed in strict read-only mode.
