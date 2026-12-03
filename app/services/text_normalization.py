"""
Shared text normalization and validation utilities for canonical scan ingestion.

Standard-library-only module with zero application imports so schemas,
extraction services, and the canonical scan pipeline can share consistent
bounds, control-character rules, and normalization logic without circular imports.
"""

import logging
import re
from typing import Any
import unicodedata

CANONICAL_MIN_TEXT_LENGTH: int = 10
CANONICAL_MAX_TEXT_LENGTH: int = 50000

_EXCESS_NEWLINES_RE = re.compile(r"\n{3,}")


def validate_positive_int(name: str, value: Any) -> int:
    """Validates that a runtime integer parameter is a non-boolean int >= 1."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    if value < 1:
        raise ValueError(f"{name} must be at least 1")
    return value


def validate_text_length_bounds(
    min_text_length: Any,
    max_text_length: Any,
    *,
    max_allowed: int = CANONICAL_MAX_TEXT_LENGTH,
) -> tuple[int, int]:
    """Validates min/max text length bounds against canonical scan-pipeline limits."""
    validated_max_allowed = validate_positive_int("max_allowed", max_allowed)
    validated_min = validate_positive_int("min_text_length", min_text_length)
    validated_max = validate_positive_int("max_text_length", max_text_length)
    if validated_max > validated_max_allowed:
        raise ValueError(
            f"max_text_length cannot exceed {validated_max_allowed} characters"
        )
    if validated_min > validated_max:
        raise ValueError("min_text_length cannot exceed max_text_length")
    return validated_min, validated_max


def is_disallowed_control_char(char: str) -> bool:
    """Returns True for Unicode Cc control characters other than \\n, \\r, and \\t."""
    return unicodedata.category(char) == "Cc" and char not in ("\n", "\r", "\t")


def has_disallowed_control_chars(text: str) -> bool:
    """Returns True if text contains any disallowed Unicode Cc control character."""
    return any(is_disallowed_control_char(c) for c in text)


def strip_disallowed_control_chars(text: str) -> str:
    """Removes disallowed Unicode Cc control characters while preserving \\n, \\r, and \\t."""
    return "".join(c for c in text if not is_disallowed_control_char(c))


def count_non_whitespace(text: str) -> int:
    """Counts characters in text that are not Unicode whitespace."""
    return sum(1 for c in text if not c.isspace())


def normalize_line_endings(text: str) -> str:
    """Normalizes CRLF, CR, and Unicode line/paragraph separators to LF (\\n)."""
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    return (
        text.replace("\r\n", "\n")
        .replace("\r", "\n")
        .replace("\u2028", "\n")
        .replace("\u2029", "\n")
    )


def normalize_extracted_text(
    raw_text: str,
    *,
    min_text_length: int = CANONICAL_MIN_TEXT_LENGTH,
    max_text_length: int = CANONICAL_MAX_TEXT_LENGTH,
    preserve_paragraphs: bool = True,
    apply_nfc: bool = True,
    error_cls: type[Exception] = ValueError,
    error_message: str = "Extracted text did not meet minimum length requirements.",
    truncation_logger: logging.Logger | None = None,
    source_label: str = "Extracted",
) -> str:
    """
    Normalizes extracted text (from URLs or image OCR) for canonical scanning:
    1. Validates min/max text length bounds against canonical limits
    2. Validates raw_text is a str
    3. Normalizes line endings to LF
    4. Strips disallowed Unicode Cc control characters
    5. Optionally applies Unicode NFC normalization
    6. Applies line-level whitespace normalization (paragraph-preserving or compact)
    7. Truncates safely to max_text_length with rstrip() and count-only WARNING log
    8. Enforces post-truncation minimum non-whitespace character count
    """
    validated_min, validated_max = validate_text_length_bounds(
        min_text_length,
        max_text_length,
    )
    if not isinstance(raw_text, str):
        raise ValueError("raw_text must be a string")

    normalized = normalize_line_endings(raw_text)
    normalized = strip_disallowed_control_chars(normalized)

    if apply_nfc:
        normalized = unicodedata.normalize("NFC", normalized)

    if preserve_paragraphs:
        lines = [line.strip(" \t") for line in normalized.split("\n")]
        normalized = "\n".join(lines).strip()
        normalized = _EXCESS_NEWLINES_RE.sub("\n\n", normalized)
    else:
        lines = [line.strip() for line in normalized.split("\n")]
        normalized = "\n".join(line for line in lines if line)

    if len(normalized) > validated_max:
        original_len = len(normalized)
        normalized = normalized[:validated_max].rstrip()
        if truncation_logger is not None:
            truncation_logger.warning(
                "%s extracted text exceeded limit (%d chars > %d); truncated safely.",
                source_label,
                original_len,
                validated_max,
            )

    if count_non_whitespace(normalized) < validated_min:
        raise error_cls(error_message)

    return normalized


def normalize_direct_text(
    raw_text: str,
    *,
    apply_nfc: bool = False,
) -> str:
    """
    Minimal, non-destructive normalizer for direct text input:
    normalizes line endings to LF and optionally applies Unicode NFC.
    Does not strip disallowed control characters and does not truncate.
    """
    if not isinstance(raw_text, str):
        raise ValueError("raw_text must be a string")

    normalized = normalize_line_endings(raw_text)
    if apply_nfc:
        normalized = unicodedata.normalize("NFC", normalized)
    return normalized
