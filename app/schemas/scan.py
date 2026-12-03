from datetime import datetime
from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.services.text_normalization import (
    CANONICAL_MAX_TEXT_LENGTH,
    CANONICAL_MIN_TEXT_LENGTH,
    count_non_whitespace,
    has_disallowed_control_chars,
)


class InputType(str, Enum):
    TEXT = "text"
    URL = "url"
    IMAGE = "image"


class AnalysisMode(str, Enum):
    AI_ASSISTED = "ai_assisted"
    RULES_ONLY = "rules_only"
    LEGACY_UNKNOWN = "legacy_unknown"


class Verdict(str, Enum):
    LOW_RISK = "Low Risk"
    MEDIUM_RISK = "Medium Risk"
    HIGH_RISK = "High Risk"


class ScanRequest(BaseModel):
    content: str = Field(
        min_length=CANONICAL_MIN_TEXT_LENGTH,
        max_length=CANONICAL_MAX_TEXT_LENGTH,
    )

    @field_validator("content")
    @classmethod
    def validate_content_not_whitespace(cls, v: str) -> str:
        non_whitespace_count = count_non_whitespace(v)
        if non_whitespace_count == 0:
            raise ValueError("Content cannot be empty or whitespace only")
        if non_whitespace_count < CANONICAL_MIN_TEXT_LENGTH:
            raise ValueError(
                f"Content must contain at least {CANONICAL_MIN_TEXT_LENGTH} non-whitespace characters"
            )
        return v

    @field_validator("content")
    @classmethod
    def validate_control_characters(cls, v: str) -> str:
        if has_disallowed_control_chars(v):
            raise ValueError("Content contains invalid control characters")
        return v


class JobDetails(BaseModel):
    company_name: str | None = None
    job_title: str | None = None
    salary: str | None = None
    location: str | None = None
    employment_type: str | None = None
    experience_required: str | None = None
    education_required: str | None = None
    application_method: str | None = None
    application_url: str | None = None
    scanned_url: str | None = None

    model_config = ConfigDict(from_attributes=True)


class ScanResponse(BaseModel):
    id: int
    input_type: InputType
    content: str
    risk_score: int
    verdict: str
    analysis_mode: AnalysisMode = AnalysisMode.LEGACY_UNKNOWN
    created_at: datetime
    explanation: str | None = None
    indicators: list[str] | None = None
    job_details: JobDetails | None = None

    @field_validator("analysis_mode", mode="before")
    @classmethod
    def default_legacy_unknown(cls, v: Any) -> Any:
        if v is None:
            return AnalysisMode.LEGACY_UNKNOWN
        return v

    model_config = ConfigDict(from_attributes=True)
