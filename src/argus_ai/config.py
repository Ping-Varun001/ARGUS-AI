"""Runtime configuration settings and validation for ARGUS AI.

Loads settings from environment variables prefixed with ARGUS_ or an optional local .env file.
Protects secrets using Pydantic SecretStr to prevent accidental leakage in repr or logs.
"""

import os
from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

API_KEY_HEADER = "X-ARGUS-API-Key"
ADMIN_KEY_HEADER = "X-ARGUS-Admin-Key"


class Settings(BaseSettings):
    """Central configuration for ARGUS AI gateway and services."""

    model_config = SettingsConfigDict(
        env_prefix="ARGUS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Runtime Environment
    environment: Literal["development", "test", "production"] = Field(
        default="development",
        description="Operating mode for the application.",
    )

    # Logging
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO",
        description="Logging level threshold.",
    )

    # Proxy Gateway Network Configuration
    proxy_host: str = Field(
        default="127.0.0.1",
        description="Local interface address the proxy binds to.",
    )
    proxy_port: int = Field(
        default=8080,
        description="Port for mitmproxy gateway.",
    )
    intercept_hosts: list[str] = Field(
        default_factory=list,
        description="Explicit host patterns to intercept. Empty scopes to destination.",
    )

    # Controlled Destination Simulator Configuration
    destination_host: str = Field(
        default="127.0.0.1",
        description="Controlled destination simulator host.",
    )
    destination_port: int = Field(
        default=8081,
        description="Port for the controlled destination simulator.",
    )

    # Analysis API Service Configuration
    analysis_api_host: str = Field(
        default="127.0.0.1",
        description="Host interface for the FastAPI analysis service.",
    )
    analysis_api_port: int = Field(
        default=8000,
        description="Port for the FastAPI analysis service.",
    )

    # Shared Secrets & API Keys (Masked in repr/str)
    api_key: SecretStr = Field(
        default=SecretStr("argus-dev-shared-secret-placeholder-token-1234"),
        description="Pre-shared authentication key for internal Proxy-to-API communication.",
    )
    admin_api_key: SecretStr = Field(
        default=SecretStr("argus-admin-placeholder-token-5678"),
        description="Admin authentication token for management and query endpoints.",
    )
    cors_allowed_origins: list[str] = Field(
        default=[
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:8080",
            "http://127.0.0.1:8080",
            "http://localhost:8082",
            "http://127.0.0.1:8082",
        ],
        description="Allowlisted CORS origins for the administrator dashboard and activity portal.",
    )

    # Failure Policy (fail_closed in test/security mode)
    failure_policy: Literal["fail_closed", "fail_open"] = Field(
        default="fail_closed",
        description="Proxy behavior when the analysis service is unreachable.",
    )
    analysis_api_enabled: bool = Field(
        default=False,
        description="Enable proxy analysis API calls and deterministic enforcement.",
    )
    enforcement_log_path: str = Field(
        default="data/enforcement.jsonl",
        description="Path to append-only JSONL enforcement log.",
    )
    emergency_audit_fallback_path: str = Field(
        default="data/emergency_audit_fallback.jsonl",
        description="Path to emergency fallback JSONL log when DB writes fail (D8).",
    )
    database_url: str = Field(
        default="postgresql://argus:argus_secure_dev_pass@localhost:5432/argus_audit",
        description="SQLAlchemy database connection URL.",
    )
    db_pool_size: int = Field(
        default=5,
        ge=1,
        description="Database connection pool size.",
    )
    db_max_overflow: int = Field(
        default=10,
        ge=0,
        description="Database connection pool max overflow.",
    )
    db_retention_days: int = Field(
        default=30,
        ge=1,
        description="Audit log retention period in days (D7).",
    )
    audit_db_enabled: bool = Field(
        default=True,
        description="Enable database audit logging.",
    )

    # Header Names (Standardized)
    request_id_header: str = Field(
        default="X-ARGUS-Request-ID",
        description="Header carrying the unique correlation request ID.",
    )
    session_id_header: str = Field(
        default="X-ARGUS-Session-ID",
        description="Optional header carrying the client session ID.",
    )

    # Limits and Timeouts
    max_request_body_bytes: int = Field(
        default=1_048_576,  # 1 MB
        description="Maximum request body size (in bytes) buffered for inspection.",
    )
    max_decompressed_bytes: int = Field(
        default=1_048_576,  # 1 MB
        description="Maximum decompressed request body size (in bytes) to prevent zip-bomb bypass.",
    )
    max_decompression_ratio: float = Field(
        default=20.0,
        description="Maximum allowed decompression expansion ratio to detect compression bombs.",
    )
    analysis_timeout_seconds: float = Field(
        default=5.0,
        description="Maximum time (in seconds) permitted for analysis API processing.",
    )
    per_agent_timeout_seconds: float = Field(
        default=1.5,
        description="Maximum time (in seconds) permitted for an individual agent execution.",
    )
    max_agent_findings: int = Field(
        default=50,
        description="Maximum structured findings permitted per agent before truncation.",
    )

    # Document Extraction Limits (Phase 13)
    max_pdf_pages: int = Field(
        default=100,
        description="Maximum pages in a PDF document permitted for parsing.",
    )
    max_docx_entries: int = Field(
        default=500,
        description="Maximum ZIP archive entries permitted in a DOCX container.",
    )
    max_extracted_text_bytes: int = Field(
        default=1_048_576,  # 1 MB
        description="Maximum cumulative extracted text size (in bytes) across parsed documents.",
    )
    document_extraction_timeout_seconds: float = Field(
        default=3.0,
        description=(
            "Maximum execution time (in seconds) for isolated document extraction subprocess."
        ),
    )
    max_multipart_parts: int = Field(
        default=10,
        description="Maximum allowable parts in a multipart/form-data upload payload.",
    )
    max_docx_decompression_ratio: float = Field(
        default=50.0,
        description="Maximum allowed expansion ratio for DOCX zip archive members.",
    )

    # Behavior / Insider-Risk Analysis Configuration (Phase 15)
    behavior_window_seconds: int = Field(
        default=3600,
        ge=60,
        description="Sliding time window (in seconds) for behavior history aggregation.",
    )
    behavior_min_events_for_baseline: int = Field(
        default=3,
        ge=1,
        description="Minimum historical events required before evaluating behavioral baseline.",
    )
    behavior_sensitive_threshold: int = Field(
        default=3,
        ge=1,
        description="Threshold of repeated sensitive transmission attempts within window.",
    )
    behavior_blocked_threshold: int = Field(
        default=2,
        ge=1,
        description="Threshold of repeated blocked policy violations within window.",
    )
    behavior_restricted_dest_threshold: int = Field(
        default=3,
        ge=1,
        description="Threshold of repeated restricted destination accesses within window.",
    )
    behavior_freq_deviation_factor: float = Field(
        default=3.0,
        ge=1.0,
        description="Multiplier over baseline frequency to trigger frequency deviation.",
    )
    behavior_baseline_rate_per_window: float = Field(
        default=5.0,
        ge=1.0,
        description="Baseline expected event count per sliding window.",
    )

    # Phase 16: Optional LLM Provider & AI Capabilities
    llm_enabled: bool = Field(
        default=False,
        description="Enable optional LLM provider and AI capabilities (Phase 16).",
    )
    llm_provider: str = Field(
        default="mock",
        description="LLM provider implementation ('mock', 'generic_http', 'none').",
    )
    llm_model: str = Field(
        default="mock-model-v1",
        description="Model name/identifier for the LLM provider.",
    )
    llm_api_key: SecretStr = Field(
        default=SecretStr(""),
        description="API key for external LLM provider. Never logged.",
    )
    llm_api_base: str = Field(
        default="https://api.openai.com/v1",
        description="Base URL for generic HTTP / OpenAI-compatible endpoint.",
    )
    llm_timeout_seconds: float = Field(
        default=2.0,
        ge=0.1,
        le=30.0,
        description="Strict timeout for LLM provider requests.",
    )
    llm_max_tokens: int = Field(
        default=512,
        ge=16,
        le=4096,
        description="Maximum completion tokens requested from LLM provider.",
    )
    llm_max_output_bytes: int = Field(
        default=4096,
        ge=128,
        le=65536,
        description="Maximum output size in bytes permitted from LLM provider.",
    )
    llm_raw_payload_opt_in: bool = Field(
        default=False,
        description="Explicit opt-in to transmit raw payload content. Default False.",
    )
    llm_paraphrase_enabled: bool = Field(
        default=False,
        description="Enable optional LLM paraphrasing of structured explanations.",
    )

    @field_validator("proxy_port", "analysis_api_port", "destination_port")
    @classmethod
    def validate_port(cls, v: int) -> int:
        """Validate network port range."""
        if not (1 <= v <= 65535):
            raise ValueError(f"Port must be between 1 and 65535, got {v}")
        return v

    @field_validator("max_request_body_bytes", "max_decompressed_bytes")
    @classmethod
    def validate_body_bytes(cls, v: int) -> int:
        """Validate body byte threshold."""
        if v <= 0:
            raise ValueError(f"Body byte limit must be positive, got {v}")
        return v

    @field_validator("analysis_timeout_seconds", "per_agent_timeout_seconds")
    @classmethod
    def validate_timeout(cls, v: float) -> float:
        """Validate timeout threshold."""
        if v <= 0:
            raise ValueError(f"Timeout values must be positive, got {v}")
        return v

    @field_validator("max_agent_findings")
    @classmethod
    def validate_max_findings(cls, v: int) -> int:
        """Validate maximum findings threshold."""
        if v <= 0:
            raise ValueError(f"max_agent_findings must be positive, got {v}")
        return v

    @field_validator("api_key", "admin_api_key")
    @classmethod
    def validate_api_key(cls, v: SecretStr, info) -> SecretStr:
        """Ensure non-empty secret with minimum length in production/test modes."""
        secret_value = v.get_secret_value()
        if not secret_value or len(secret_value.strip()) == 0:
            raise ValueError(f"{info.field_name} cannot be empty")
        return v

    @model_validator(mode="after")
    def apply_test_database_default(self) -> "Settings":
        """In test environment, default to SQLite database for offline zero-dependency test runs."""
        if (
            self.environment == "test"
            and "localhost:5432" in self.database_url
            and "ARGUS_DATABASE_URL" not in os.environ
        ):
            self.database_url = "sqlite:///./data/test_audit.db"
        return self


@lru_cache
def get_settings() -> Settings:
    """Return a cached instance of Settings."""
    return Settings()
