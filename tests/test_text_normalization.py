import logging
import unicodedata
import unittest

from app.services.text_normalization import (
    CANONICAL_MAX_TEXT_LENGTH,
    CANONICAL_MIN_TEXT_LENGTH,
    count_non_whitespace,
    has_disallowed_control_chars,
    is_disallowed_control_char,
    normalize_direct_text,
    normalize_extracted_text,
    normalize_line_endings,
    strip_disallowed_control_chars,
    validate_positive_int,
    validate_text_length_bounds,
)


class CustomExtractionError(ValueError):
    """Custom domain error class for testing error_cls propagation."""


class TestBoundsValidation(unittest.TestCase):
    def test_canonical_constants(self):
        self.assertEqual(CANONICAL_MIN_TEXT_LENGTH, 10)
        self.assertEqual(CANONICAL_MAX_TEXT_LENGTH, 50000)

    def test_validate_positive_int_accepts_valid_values(self):
        self.assertEqual(validate_positive_int("limit", 1), 1)
        self.assertEqual(validate_positive_int("limit", 50000), 50000)

    def test_validate_positive_int_rejects_bool_non_int_and_non_positive(self):
        invalid_values = [True, False, 0, -1, -100, 1.5, "10", None, [], {}]
        for bad in invalid_values:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_positive_int("param", bad)

    def test_validate_text_length_bounds_accepts_valid_ranges(self):
        self.assertEqual(validate_text_length_bounds(10, 50000), (10, 50000))
        self.assertEqual(validate_text_length_bounds(1, 1), (1, 1))
        self.assertEqual(
            validate_text_length_bounds(5, 100, max_allowed=100),
            (5, 100),
        )

    def test_validate_text_length_bounds_rejects_invalid_bounds(self):
        invalid_cases = [
            (True, 100),
            (10, False),
            (0, 100),
            (-5, 100),
            (10, 0),
            (10, -1),
            (10, CANONICAL_MAX_TEXT_LENGTH + 1),
            (101, 100),
            ("10", 100),
            (10, "100"),
            (None, 100),
            (10, None),
        ]
        for min_len, max_len in invalid_cases:
            with self.subTest(min_len=min_len, max_len=max_len):
                with self.assertRaises(ValueError):
                    validate_text_length_bounds(min_len, max_len)

    def test_validate_text_length_bounds_rejects_invalid_max_allowed(self):
        for bad_allowed in (True, False, 0, -10, "50000", None):
            with self.subTest(max_allowed=bad_allowed):
                with self.assertRaises(ValueError):
                    validate_text_length_bounds(10, 100, max_allowed=bad_allowed)


class TestControlCharactersAndWhitespace(unittest.TestCase):
    def test_allowed_whitespace_control_chars_permitted(self):
        for ch in ("\n", "\r", "\t"):
            with self.subTest(ch=repr(ch)):
                self.assertFalse(is_disallowed_control_char(ch))
        text = "Title:\tBackend Engineer\r\nLocation:\tRemote\n"
        self.assertFalse(has_disallowed_control_chars(text))
        self.assertEqual(strip_disallowed_control_chars(text), text)

    def test_disallowed_control_chars_detected_and_stripped(self):
        disallowed = ["\x00", "\x01", "\x07", "\x08", "\x0b", "\x0c", "\x1b", "\x7f", "\x85", "\x9f"]
        for ch in disallowed:
            with self.subTest(ch=repr(ch)):
                self.assertTrue(is_disallowed_control_char(ch))
                sample = f"Senior{ch}Engineer"
                self.assertTrue(has_disallowed_control_chars(sample))
                self.assertEqual(strip_disallowed_control_chars(sample), "SeniorEngineer")

    def test_count_non_whitespace(self):
        self.assertEqual(count_non_whitespace(""), 0)
        self.assertEqual(count_non_whitespace("   \t\r\n\u00a0\u2003  "), 0)
        self.assertEqual(count_non_whitespace("Job\tOffer\n123"), 11)


class TestLineEndings(unittest.TestCase):
    def test_normalize_line_endings_handles_crlf_cr_and_unicode_separators(self):
        raw = "Line 1\r\nLine 2\rLine 3\u2028Line 4\u2029Line 5\nLine 6"
        expected = "Line 1\nLine 2\nLine 3\nLine 4\nLine 5\nLine 6"
        self.assertEqual(normalize_line_endings(raw), expected)

    def test_normalize_line_endings_rejects_non_string(self):
        for bad in (None, 123, b"bytes", ["line"]):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    normalize_line_endings(bad)  # type: ignore[arg-type]


class TestNormalizeExtractedText(unittest.TestCase):
    def test_paragraph_preserving_mode_strips_control_chars_and_preserves_tabs_and_paragraphs(self):
        raw = (
            "  Senior Backend Engineer\x00\x07  \r\n"
            "  Salary:\t$120,000/yr  \r"
            "\r\n\r\n\r\n"
            "  Apply via official careers portal.\x1b  \n"
        )
        normalized = normalize_extracted_text(raw, preserve_paragraphs=True)
        self.assertEqual(
            normalized,
            "Senior Backend Engineer\nSalary:\t$120,000/yr\n\nApply via official careers portal.",
        )
        self.assertFalse(has_disallowed_control_chars(normalized))

    def test_url_compatibility_mode_removes_blank_lines_and_trims_lines(self):
        raw = (
            "  \u00a0Senior Backend Engineer\x00  \r\n"
            "\n\n"
            "\tLocation: Remote\u2028"
            "   \n"
            "  Apply online today.\u2029  \r"
        )
        normalized = normalize_extracted_text(raw, preserve_paragraphs=False)
        self.assertEqual(
            normalized,
            "Senior Backend Engineer\nLocation: Remote\nApply online today.",
        )
        self.assertFalse(has_disallowed_control_chars(normalized))

    def test_nfc_normalization_applied_by_default_for_extracted_text(self):
        # NFD decomposed "Café Développeur — Ingénieur"
        nfd_text = unicodedata.normalize("NFD", "Café Développeur — Ingénieur Logiciel")
        nfc_expected = unicodedata.normalize("NFC", nfd_text)
        self.assertNotEqual(nfd_text, nfc_expected)

        # Omit apply_nfc to verify the default argument enables NFC
        normalized = normalize_extracted_text(nfd_text)
        self.assertEqual(normalized, nfc_expected)
        self.assertTrue(unicodedata.is_normalized("NFC", normalized))

    def test_nfc_can_be_disabled_when_requested(self):
        nfd_text = unicodedata.normalize("NFD", "Café Développeur — Ingénieur Logiciel")
        normalized = normalize_extracted_text(nfd_text, apply_nfc=False)
        self.assertEqual(normalized, nfd_text)

    def test_truncation_rstrip_and_count_only_warning_log(self):
        secret_marker = "PRIVATE_PHONE_555_0199_DO_NOT_LOG"
        # Place trailing spaces across index 15..25 so slicing at max_text_length=22 ends in spaces
        raw = "Hiring Engineer" + (" " * 10) + secret_marker + " extra details"
        test_logger = logging.getLogger("tests.text_normalization.truncation")

        with self.assertLogs(test_logger.name, level="WARNING") as log_ctx:
            result = normalize_extracted_text(
                raw,
                min_text_length=10,
                max_text_length=22,
                truncation_logger=test_logger,
                source_label="URL",
            )

        # Slicing at 22 leaves 7 trailing spaces; rstrip() must trim them to "Hiring Engineer" (len 15)
        self.assertEqual(result, "Hiring Engineer")
        self.assertLess(len(result), 22)
        self.assertGreaterEqual(count_non_whitespace(result), 10)

        combined_logs = "\n".join(log_ctx.output)
        self.assertIn("URL extracted text exceeded limit", combined_logs)
        self.assertIn("22", combined_logs)
        self.assertNotIn(secret_marker, combined_logs)
        self.assertNotIn("Hiring Engineer", combined_logs)

    def test_truncation_without_logger_succeeds(self):
        raw = "Backend Engineer   " + ("X" * 50)
        result = normalize_extracted_text(
            raw,
            min_text_length=10,
            max_text_length=19,
            truncation_logger=None,
        )
        self.assertEqual(result, "Backend Engineer")

    def test_post_truncation_minimum_length_enforced(self):
        # First 20 chars have only 5 non-whitespace chars; remaining text is after max_text_length
        raw = "Title" + (" " * 40) + "Full job description after boundary"
        with self.assertRaises(CustomExtractionError) as ctx:
            normalize_extracted_text(
                raw,
                min_text_length=10,
                max_text_length=20,
                preserve_paragraphs=True,
                error_cls=CustomExtractionError,
                error_message="Insufficient readable text after truncation.",
            )
        self.assertEqual(str(ctx.exception), "Insufficient readable text after truncation.")

    def test_custom_error_class_and_message_on_empty_or_short_text(self):
        for short_text in ("", "   \n\t  ", "Hi!", "123456789", "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b"):
            with self.subTest(short_text=repr(short_text)):
                with self.assertRaises(CustomExtractionError) as ctx:
                    normalize_extracted_text(
                        short_text,
                        min_text_length=10,
                        error_cls=CustomExtractionError,
                        error_message="Custom insufficient text error.",
                    )
                self.assertEqual(str(ctx.exception), "Custom insufficient text error.")

    def test_exact_boundary_lengths_succeed(self):
        exact_min = "A" * CANONICAL_MIN_TEXT_LENGTH
        self.assertEqual(normalize_extracted_text(exact_min), exact_min)

        exact_max = "B" * CANONICAL_MAX_TEXT_LENGTH
        self.assertEqual(normalize_extracted_text(exact_max), exact_max)

    def test_invalid_input_types_and_bounds_raise_value_error(self):
        for bad_raw in (None, 123, b"job posting text here", ["text"]):
            with self.subTest(bad_raw=bad_raw):
                with self.assertRaises(ValueError) as ctx:
                    normalize_extracted_text(
                        bad_raw,  # type: ignore[arg-type]
                        error_cls=CustomExtractionError,
                        error_message="Should not use custom extraction error",
                    )
                self.assertNotIsInstance(ctx.exception, CustomExtractionError)

        with self.assertRaises(ValueError) as ctx:
            normalize_extracted_text(
                "Valid job posting description.",
                min_text_length=20,
                max_text_length=10,
                error_cls=CustomExtractionError,
                error_message="Should not use custom extraction error",
            )
        self.assertNotIsInstance(ctx.exception, CustomExtractionError)

        with self.assertRaises(ValueError) as ctx:
            normalize_extracted_text(
                "Valid job posting description.",
                max_text_length=CANONICAL_MAX_TEXT_LENGTH + 1,
                error_cls=CustomExtractionError,
                error_message="Should not use custom extraction error",
            )
        self.assertNotIsInstance(ctx.exception, CustomExtractionError)

    def test_multilingual_and_emoji_preserved(self):
        samples = [
            "Ingénieur Logiciel Sénior — Télétravail complet, salaire compétitif de 80 000 € / an.",
            "Senior Entwickler (m/w/d) für Cloud-Lösungen gesucht! Vollzeit in Berlin.",
            "ソフトウェアエンジニア募集！リモートワーク可能、年収800万円〜。",
            "वरिष्ठ सॉफ्टवेयर इंजीनियर की आवश्यकता है। घर से काम (Remote), वेतन ₹25,00,000 प्रति वर्ष।",
            "🚀 Exciting opportunity! 👨‍👩‍👧‍👦 Family-friendly benefits & 401(k)™.",
            "\u0130LK: Candidates must pay registration fee of Rs. 500.",
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                out_para = normalize_extracted_text(sample, preserve_paragraphs=True)
                out_compact = normalize_extracted_text(sample, preserve_paragraphs=False)
                self.assertEqual(out_para, unicodedata.normalize("NFC", sample))
                self.assertEqual(out_compact, unicodedata.normalize("NFC", sample))


class TestNormalizeDirectText(unittest.TestCase):
    def test_preserves_verbatim_unicode_with_nfc_disabled_by_default(self):
        nfd_text = unicodedata.normalize("NFD", "  Café Engineer\r\n\r\n\r\n\tSalary: €90,000  ")
        normalized = normalize_direct_text(nfd_text)
        expected = unicodedata.normalize("NFD", "  Café Engineer\n\n\n\tSalary: €90,000  ")
        self.assertEqual(normalized, expected)
        self.assertFalse(unicodedata.is_normalized("NFC", normalized))

    def test_direct_text_nfc_opt_in(self):
        nfd_text = unicodedata.normalize("NFD", "Café Engineer\r\n\r\n\r\nRole")
        normalized = normalize_direct_text(nfd_text, apply_nfc=True)
        expected = unicodedata.normalize("NFC", "Café Engineer\n\n\nRole")
        self.assertEqual(normalized, expected)
        self.assertTrue(unicodedata.is_normalized("NFC", normalized))

    def test_normalizes_unicode_line_and_paragraph_separators(self):
        raw = "Line 1\r\nLine 2\rLine 3\u2028Line 4\u2029Line 5"
        self.assertEqual(
            normalize_direct_text(raw),
            "Line 1\nLine 2\nLine 3\nLine 4\nLine 5",
        )

    def test_does_not_strip_control_chars_or_truncate(self):
        raw = "Job\x00Text " + ("A" * (CANONICAL_MAX_TEXT_LENGTH + 50))
        normalized = normalize_direct_text(raw)
        self.assertIn("\x00", normalized)
        self.assertEqual(len(normalized), len(raw))

    def test_preserves_multilingual_and_emoji(self):
        sample = "🚀 Senior Entwickler (m/w/d) — ₹25,00,000 — ソフトウェアエンジニア 👨‍👩‍👧‍👦"
        self.assertEqual(normalize_direct_text(sample), sample)

    def test_rejects_non_string_input(self):
        for bad in (None, 42, b"raw bytes", {"content": "x"}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    normalize_direct_text(bad)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
