
import ipaddress
import math
import urllib.parse
from typing import Any
from pydantic import ValidationInfo, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
import redis.connection


class Settings(BaseSettings):
    DATABASE_URL: str
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    GEMINI_API_KEY: str
    GEMINI_MODEL: str = "gemini-3-flash-preview"
    # Timeout for Gemini API requests in milliseconds. Must be >= 1.
    # Default: 30000 ms (30 seconds).
    GEMINI_REQUEST_TIMEOUT_MS: int = 30000

    # Explicit list of trusted proxy IP addresses or CIDR ranges.
    # If empty, X-Forwarded-For is ignored and direct client IP is used.
    TRUSTED_PROXIES: list[str] = []

    # Database Connection Pool Settings
    DB_POOL_SIZE: int = 5
    DB_MAX_OVERFLOW: int = 5
    DB_POOL_TIMEOUT_SECONDS: float = 15.0
    DB_POOL_RECYCLE_SECONDS: int = 1800  # Default 30m; deployment-configurable
    DB_POOL_PRE_PING: bool = True

    # Redis Connection Settings
    REDIS_URL: str = "redis://localhost:6379/0"
    # Maximum connections in the Redis connection pool per individual worker process.
    # In a 4-worker Uvicorn deployment (uvicorn --workers 4), each worker maintains
    # its own isolated pool, resulting in up to 80 total configured connections (4 x 20)
    # to the Redis 7 server.
    REDIS_MAX_CONNECTIONS: int = 20
    REDIS_SOCKET_TIMEOUT_SECONDS: float = 2.0
    REDIS_CONNECT_TIMEOUT_SECONDS: float = 2.0
    REDIS_SOCKET_KEEPALIVE: bool = True
    REDIS_HEALTH_TIMEOUT_SECONDS: float = 1.0

    # Scan Concurrency Admission Settings
    SCAN_MAX_CONCURRENCY: int = 10
    SCAN_CONCURRENCY_TIMEOUT_SECONDS: float = 5.0
    SCAN_CONCURRENCY_REDIS_ENABLED: bool = False
    SCAN_CONCURRENCY_REDIS_KEY: str = "scan:concurrency:leases"
    SCAN_LEASE_TTL_SECONDS: float = 30.0
    SCAN_LEASE_RENEWAL_INTERVAL_SECONDS: float = 10.0

    # Rate Limiting Settings
    LOGIN_RATE_LIMIT_MAX_REQUESTS: int = 5
    LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = 60
    REGISTER_RATE_LIMIT_MAX_REQUESTS: int = 5
    REGISTER_RATE_LIMIT_WINDOW_SECONDS: int = 60
    USER_ME_RATE_LIMIT_MAX_REQUESTS: int = 60
    USER_ME_RATE_LIMIT_WINDOW_SECONDS: int = 60
    SCAN_RATE_LIMIT_MAX_REQUESTS: int = 10
    SCAN_RATE_LIMIT_WINDOW_SECONDS: int = 60
    SCAN_HISTORY_RATE_LIMIT_MAX_REQUESTS: int = 30
    SCAN_HISTORY_RATE_LIMIT_WINDOW_SECONDS: int = 60
    SCAN_DETAIL_RATE_LIMIT_MAX_REQUESTS: int = 60
    SCAN_DETAIL_RATE_LIMIT_WINDOW_SECONDS: int = 60
    SCAN_DELETE_RATE_LIMIT_MAX_REQUESTS: int = 30
    SCAN_DELETE_RATE_LIMIT_WINDOW_SECONDS: int = 60

    # Distributed Redis Rate Limiting Settings
    ENVIRONMENT: str = "development"
    RATE_LIMIT_REDIS_ENABLED: bool = False
    RATE_LIMIT_HMAC_SECRET: str = ""

    # Configurable allowed origins for CORS
    CORS_ORIGINS: list[str] = [
        "http://localhost:3000",
        "http://localhost:5173",
        "http://127.0.0.1:3000",
        "http://127.0.0.1:5173",
    ]

    # URL Ingestion Settings
    URL_FETCH_TIMEOUT_SECONDS: float = 10.0
    URL_FETCH_CONNECT_TIMEOUT_SECONDS: float = 3.0
    URL_FETCH_READ_TIMEOUT_SECONDS: float = 5.0
    URL_FETCH_MAX_BYTES: int = 2 * 1024 * 1024  # 2 MiB
    URL_FETCH_MAX_REDIRECTS: int = 3
    URL_FETCH_MAX_TEXT_LENGTH: int = 50000
    URL_FETCH_MIN_TEXT_LENGTH: int = 10

    # Image Ingestion Settings
    IMAGE_MAX_BYTES: int = 5 * 1024 * 1024  # 5 MiB
    IMAGE_MAX_PIXELS: int = 25_000_000  # 25 megapixels
    IMAGE_MAX_DIMENSION: int = 8192  # 8192 px max width or height
    IMAGE_OCR_MIN_TEXT_LENGTH: int = 10
    IMAGE_OCR_MAX_TEXT_LENGTH: int = 50000
    IMAGE_OCR_MAX_OUTPUT_TOKENS: int = 4096

    @field_validator(
        "IMAGE_MAX_BYTES",
        "IMAGE_MAX_PIXELS",
        "IMAGE_MAX_DIMENSION",
        "IMAGE_OCR_MIN_TEXT_LENGTH",
        "IMAGE_OCR_MAX_TEXT_LENGTH",
        "IMAGE_OCR_MAX_OUTPUT_TOKENS",
        mode="before",
    )
    @classmethod
    def validate_image_limits(cls, v: Any, info: ValidationInfo) -> int:
        field_name = info.field_name
        if isinstance(v, bool):
            raise ValueError(f"{field_name} must be an integer, not a boolean")
        if isinstance(v, str):
            try:
                int_val = int(v.strip())
            except ValueError:
                raise ValueError(f"{field_name} must be an integer")
            if int_val < 1:
                raise ValueError(f"{field_name} must be at least 1")
            return int_val
        if isinstance(v, int):
            if v < 1:
                raise ValueError(f"{field_name} must be at least 1")
            return v
        raise ValueError(f"{field_name} must be an integer")

    @model_validator(mode="after")
    def validate_image_ocr_bounds(self) -> "Settings":
        if self.IMAGE_OCR_MAX_TEXT_LENGTH > 50000:
            raise ValueError(
                "IMAGE_OCR_MAX_TEXT_LENGTH cannot exceed 50000 characters"
            )
        if self.IMAGE_OCR_MIN_TEXT_LENGTH > self.IMAGE_OCR_MAX_TEXT_LENGTH:
            raise ValueError(
                "IMAGE_OCR_MIN_TEXT_LENGTH cannot exceed IMAGE_OCR_MAX_TEXT_LENGTH"
            )
        return self

    @field_validator(
        "URL_FETCH_MIN_TEXT_LENGTH",
        "URL_FETCH_MAX_TEXT_LENGTH",
        mode="before",
    )
    @classmethod
    def validate_url_text_limits(cls, v: Any, info: ValidationInfo) -> int:
        field_name = info.field_name
        if isinstance(v, bool):
            raise ValueError(f"{field_name} must be an integer, not a boolean")
        if isinstance(v, str):
            try:
                int_val = int(v.strip())
            except ValueError:
                raise ValueError(f"{field_name} must be an integer")
            if int_val < 1:
                raise ValueError(f"{field_name} must be at least 1")
            return int_val
        if isinstance(v, int):
            if v < 1:
                raise ValueError(f"{field_name} must be at least 1")
            return v
        raise ValueError(f"{field_name} must be an integer")

    @model_validator(mode="after")
    def validate_url_text_bounds(self) -> "Settings":
        if self.URL_FETCH_MAX_TEXT_LENGTH > 50000:
            raise ValueError(
                "URL_FETCH_MAX_TEXT_LENGTH cannot exceed 50000 characters"
            )
        if self.URL_FETCH_MIN_TEXT_LENGTH > self.URL_FETCH_MAX_TEXT_LENGTH:
            raise ValueError(
                "URL_FETCH_MIN_TEXT_LENGTH cannot exceed URL_FETCH_MAX_TEXT_LENGTH"
            )
        return self

    @field_validator("TRUSTED_PROXIES", mode="before")
    @classmethod
    def parse_and_validate_trusted_proxies(cls, v: Any) -> list[str]:
        # Allow None, empty string, or empty list as valid 'no proxies configured' (direct client)
        if v is None:
            return []
        if isinstance(v, str):
            if not v:
                return []
            if not v.strip():
                raise ValueError("TRUSTED_PROXIES cannot be a whitespace-only string")
            raw_items = v.split(",")
        elif isinstance(v, (list, tuple, set)):
            if len(v) == 0:
                return []
            raw_items = list(v)
        else:
            raise ValueError(f"Unsupported type for TRUSTED_PROXIES: {type(v).__name__}")

        validated: list[str] = []
        for raw in raw_items:
            if not isinstance(raw, str):
                raise ValueError(f"Elements in TRUSTED_PROXIES must be strings, got {type(raw).__name__}")
            cleaned = raw.strip()
            if not cleaned:
                # Reject empty segments between commas, e.g. "10.0.0.1,,10.0.0.2"
                raise ValueError("Empty or whitespace proxy entry found in TRUSTED_PROXIES")
            try:
                if "/" in cleaned:
                    ipaddress.ip_network(cleaned, strict=False)
                else:
                    ipaddress.ip_address(cleaned)
            except ValueError as exc:
                raise ValueError(f"Invalid IP address or CIDR in TRUSTED_PROXIES: '{cleaned}'") from exc
            validated.append(cleaned)
        return validated

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: Any) -> list[str]:
        raw_items: list[Any]
        if isinstance(v, str):
            raw_items = v.split(",")
        elif isinstance(v, (list, tuple, set)):
            raw_items = list(v)
        else:
            return []

        cleaned: list[str] = []
        for item in raw_items:
            s = str(item).strip().rstrip("/")
            if s and s not in cleaned:
                cleaned.append(s)
        return cleaned

    @field_validator("GEMINI_REQUEST_TIMEOUT_MS")
    @classmethod
    def validate_gemini_timeout(cls, v: int) -> int:
        if v < 1:
            raise ValueError(
                "GEMINI_REQUEST_TIMEOUT_MS must be a positive integer (milliseconds)"
            )
        return v

    @field_validator("REDIS_URL")
    @classmethod
    def validate_redis_url(cls, v: str) -> str:
        clean = v.strip()
        if not clean:
            raise ValueError("REDIS_URL cannot be empty or whitespace")

        parsed = urllib.parse.urlparse(clean)
        if parsed.scheme not in ("redis", "rediss", "unix"):
            raise ValueError("REDIS_URL must start with 'redis://', 'rediss://', or 'unix://'")

        if parsed.scheme in ("redis", "rediss"):
            if not parsed.hostname:
                raise ValueError("REDIS_URL must specify a valid hostname")
            try:
                port = parsed.port
            except ValueError as exc:
                raise ValueError(f"REDIS_URL contains an invalid port specification: {exc}") from None
            if port is not None and not (1 <= port <= 65535):
                raise ValueError(f"REDIS_URL port {port} is out of valid range (1-65535)")
        elif parsed.scheme == "unix":
            query_dict = urllib.parse.parse_qs(parsed.query)
            socket_path = parsed.path or query_dict.get("path", [None])[0]
            if not socket_path or socket_path == "/":
                raise ValueError("REDIS_URL with unix:// scheme must specify a socket path")

        try:
            redis.connection.parse_url(clean)
        except Exception as exc:
            raise ValueError(f"Invalid REDIS_URL configuration: {type(exc).__name__}") from None

        return clean

    @field_validator("REDIS_MAX_CONNECTIONS", mode="before")
    @classmethod
    def validate_redis_max_connections(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("REDIS_MAX_CONNECTIONS must be an integer, not a boolean")
        if isinstance(v, str):
            try:
                int_val = int(v.strip())
            except ValueError:
                raise ValueError("REDIS_MAX_CONNECTIONS must be an integer")
            if int_val < 1:
                raise ValueError("REDIS_MAX_CONNECTIONS must be at least 1")
            return int_val
        if isinstance(v, int):
            if v < 1:
                raise ValueError("REDIS_MAX_CONNECTIONS must be at least 1")
            return v
        raise ValueError("REDIS_MAX_CONNECTIONS must be an integer")

    @field_validator(
        "REDIS_SOCKET_TIMEOUT_SECONDS",
        "REDIS_CONNECT_TIMEOUT_SECONDS",
        "REDIS_HEALTH_TIMEOUT_SECONDS",
        "SCAN_LEASE_TTL_SECONDS",
        "SCAN_LEASE_RENEWAL_INTERVAL_SECONDS",
        "SCAN_CONCURRENCY_TIMEOUT_SECONDS",
        mode="before",
    )
    @classmethod
    def reject_boolean_timeouts(cls, v: Any) -> Any:
        """
        Rejects boolean values prior to Pydantic coercing them to 1.0 or 0.0.
        """
        if isinstance(v, bool):
            raise ValueError("Timeout / lease duration cannot be a boolean value")
        return v

    @field_validator(
        "REDIS_SOCKET_TIMEOUT_SECONDS",
        "REDIS_CONNECT_TIMEOUT_SECONDS",
        "REDIS_HEALTH_TIMEOUT_SECONDS",
        "SCAN_LEASE_TTL_SECONDS",
        "SCAN_LEASE_RENEWAL_INTERVAL_SECONDS",
        mode="after",
    )
    @classmethod
    def validate_positive_finite_timeout(cls, v: float) -> float:
        """
        Ensures parsed float is strictly positive and finite (rejecting NaN, +inf, -inf, <= 0).
        """
        if not math.isfinite(v) or v <= 0.0:
            raise ValueError("Timeout / lease duration must be a strictly positive, finite number (> 0)")
        return v

    @field_validator("SCAN_CONCURRENCY_TIMEOUT_SECONDS", mode="after")
    @classmethod
    def validate_scan_concurrency_timeout(cls, v: float) -> float:
        if not math.isfinite(v) or v < 0.0:
            raise ValueError("SCAN_CONCURRENCY_TIMEOUT_SECONDS must be a non-negative, finite number (>= 0)")
        return v

    @field_validator("SCAN_MAX_CONCURRENCY", mode="before")
    @classmethod
    def validate_scan_max_concurrency(cls, v: Any) -> Any:
        if isinstance(v, bool):
            raise ValueError("SCAN_MAX_CONCURRENCY must be an integer, not a boolean")
        if isinstance(v, str):
            try:
                int_val = int(v.strip())
            except ValueError:
                raise ValueError("SCAN_MAX_CONCURRENCY must be an integer")
            if int_val < 1:
                raise ValueError("SCAN_MAX_CONCURRENCY must be at least 1")
            return int_val
        if isinstance(v, int):
            if v < 1:
                raise ValueError("SCAN_MAX_CONCURRENCY must be at least 1")
            return v
        raise ValueError("SCAN_MAX_CONCURRENCY must be an integer")

    @field_validator("SCAN_CONCURRENCY_REDIS_KEY")
    @classmethod
    def validate_scan_concurrency_redis_key(cls, v: str) -> str:
        clean = v.strip()
        if not clean:
            raise ValueError("SCAN_CONCURRENCY_REDIS_KEY cannot be empty or whitespace")
        return clean

    @model_validator(mode="after")
    def validate_scan_concurrency_settings(self) -> "Settings":
        """
        Validates lease-renewal timing safety margin and production distributed enforcement:
        1. SCAN_LEASE_TTL_SECONDS >= 2 * SCAN_LEASE_RENEWAL_INTERVAL_SECONDS
           + REDIS_CONNECT_TIMEOUT_SECONDS + REDIS_SOCKET_TIMEOUT_SECONDS
        2. Production environments forbid explicit SCAN_CONCURRENCY_REDIS_ENABLED=False
           and default omitted SCAN_CONCURRENCY_REDIS_ENABLED to True.
        """
        min_ttl = (
            2.0 * self.SCAN_LEASE_RENEWAL_INTERVAL_SECONDS
            + self.REDIS_CONNECT_TIMEOUT_SECONDS
            + self.REDIS_SOCKET_TIMEOUT_SECONDS
        )
        if self.SCAN_LEASE_TTL_SECONDS < min_ttl:
            raise ValueError(
                f"SCAN_LEASE_TTL_SECONDS ({self.SCAN_LEASE_TTL_SECONDS}) must be >= "
                f"2 * SCAN_LEASE_RENEWAL_INTERVAL_SECONDS + REDIS_CONNECT_TIMEOUT_SECONDS + "
                f"REDIS_SOCKET_TIMEOUT_SECONDS ({min_ttl})"
            )

        normalized_env = self.ENVIRONMENT.strip().lower()
        if normalized_env in ("production", "prod"):
            if "SCAN_CONCURRENCY_REDIS_ENABLED" in self.model_fields_set:
                if not self.SCAN_CONCURRENCY_REDIS_ENABLED:
                    raise ValueError(
                        "Production environment requires SCAN_CONCURRENCY_REDIS_ENABLED=True "
                        "to enforce global scan concurrency across multiple workers."
                    )
            else:
                self.SCAN_CONCURRENCY_REDIS_ENABLED = True
        return self

    @model_validator(mode="after")
    def validate_rate_limit_hmac_secret(self) -> "Settings":
        """
        Validates HMAC secret and environment constraints for distributed rate limiting.
        Requires >= 32 UTF-8 bytes of non-whitespace secret material (after trimming
        surrounding whitespace) when Redis rate limiting is enabled.
        In production environments (ENVIRONMENT normalized to 'production' or 'prod'),
        requires RATE_LIMIT_REDIS_ENABLED=True to prevent accidental worker-local quotas
        across multiple Uvicorn workers.
        Never logs or exposes the secret in exception messages.
        """
        normalized_env = self.ENVIRONMENT.strip().lower()
        if normalized_env in ("production", "prod"):
            if not self.RATE_LIMIT_REDIS_ENABLED:
                raise ValueError(
                    "Production environment requires RATE_LIMIT_REDIS_ENABLED=True with a valid 32-byte "
                    "RATE_LIMIT_HMAC_SECRET to prevent accidental worker-local quotas across multiple workers."
                )

        if self.RATE_LIMIT_REDIS_ENABLED:
            secret = self.RATE_LIMIT_HMAC_SECRET
            trimmed_secret = secret.strip() if secret else ""
            if not trimmed_secret:
                raise ValueError(
                    "RATE_LIMIT_HMAC_SECRET cannot be empty or whitespace when RATE_LIMIT_REDIS_ENABLED is True"
                )
            if len(trimmed_secret.encode("utf-8")) < 32:
                raise ValueError(
                    "RATE_LIMIT_HMAC_SECRET must contain at least 32 bytes of secret material "
                    "(after trimming surrounding whitespace) when RATE_LIMIT_REDIS_ENABLED is True"
                )
        return self

    @model_validator(mode="after")
    def validate_jwt_secret_key(self) -> "Settings":
        """
        Validates JWT SECRET_KEY strength and placeholder rejection in production.
        In production environments (ENVIRONMENT normalized to 'production' or 'prod'),
        requires >= 32 UTF-8 bytes of non-whitespace secret material (after trimming
        surrounding whitespace) and rejects known placeholder/example values.
        Assigns the trimmed secret back to self.SECRET_KEY so JWT signing and
        verification use the exact validated value.
        Never logs or exposes the secret in exception messages.
        """
        normalized_env = self.ENVIRONMENT.strip().lower()
        if normalized_env not in ("production", "prod"):
            return self

        trimmed_secret = self.SECRET_KEY.strip() if self.SECRET_KEY else ""
        if not trimmed_secret:
            raise ValueError(
                "SECRET_KEY cannot be empty or whitespace in production"
            )
        if len(trimmed_secret.encode("utf-8")) < 32:
            raise ValueError(
                "SECRET_KEY must contain at least 32 bytes of secret material "
                "(after trimming surrounding whitespace) in production"
            )

        placeholder_secrets = {
            "change_this_to_a_secure_random_secret_key",
            "replace_with_a_secure_random_secret_key",
            "your_secret_key",
            "changeme",
            "secret",
        }
        if trimmed_secret.lower() in placeholder_secrets:
            raise ValueError(
                "SECRET_KEY cannot use a default or placeholder value in production"
            )

        self.SECRET_KEY = trimmed_secret
        return self

    model_config = SettingsConfigDict(
        env_file=".env",
        extra="ignore"
    )


settings = Settings()
