"""NormalizedEvent contract for ARGUS AI.

Carries request metadata and the transient, in-memory-only inspectable_content field.
Guarantees that inspectable_content NEVER appears in logs, __repr__, __str__,
error messages, JSON serialization, or persistence-facing models.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator

from argus_ai.core.decisions import InspectionStatus


class StoredEventRecord(BaseModel):
    """Persistence-facing projection of a NormalizedEvent.

    Strictly lacks inspectable_content to guarantee zero raw payload storage in audit DB.
    """

    event_id: str
    correlation_id: str
    schema_version: str
    timestamp_utc: str
    source_type: str
    method: str
    scheme: str
    destination_host: str
    destination_port: int
    sanitized_path: str
    content_type: str
    content_length: int
    inspection_status: InspectionStatus
    extraction_status: str
    pseudonymous_session_id: str | None = None
    content_fingerprint: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class NormalizedEvent(BaseModel):
    """Standardized representation of an intercepted request for analysis."""

    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique UUID for this specific event.",
    )
    correlation_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Correlation ID linking proxy flow, analysis, audit, and destination receipts.",
    )
    schema_version: str = Field(
        default="1.0",
        description="Event contract schema version.",
    )
    timestamp_utc: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(),
        description="UTC ISO 8601 timestamp when request was normalized.",
    )
    source_type: str = Field(
        default="proxy",
        description="Origin of the event (e.g. proxy, test_client).",
    )
    method: str = Field(
        default="POST",
        description="HTTP request method in uppercase.",
    )
    scheme: str = Field(
        default="http",
        description="Protocol scheme (http or https).",
    )
    destination_host: str = Field(
        description="Target destination hostname, domain, or IP address.",
    )
    destination_port: int = Field(
        default=80,
        ge=1,
        le=65535,
        description="Target destination port.",
    )
    sanitized_path: str = Field(
        default="/",
        description="URL path stripped of sensitive query parameters and auth tokens.",
    )
    content_type: str = Field(
        default="text/plain",
        description="MIME type of the request payload.",
    )
    content_length: int = Field(
        default=0,
        ge=0,
        description="Byte size of the request payload.",
    )
    inspection_status: InspectionStatus = Field(
        default=InspectionStatus.NOT_ATTEMPTED,
        description="Factual payload visibility state.",
    )
    extraction_status: str = Field(
        default="none",
        description="State of document or text extraction (none, success, failed).",
    )
    pseudonymous_session_id: str | None = Field(
        default=None,
        description="Optional policy-approved pseudonymous session ID.",
    )
    content_fingerprint: str | None = Field(
        default=None,
        description="Cryptographic hash or fingerprint of inspectable content.",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Allowlisted event metadata.",
    )

    # TRANSIENT FIELD: In-memory only!
    # Strictly excluded from standard serialization and repr.
    inspectable_content: str | None = Field(
        default=None,
        exclude=True,
        repr=False,
        description="Transient in-memory text payload for inspection. Never logged or persisted.",
    )

    @field_validator("method")
    @classmethod
    def validate_method(cls, v: str) -> str:
        """Normalize method to uppercase."""
        return v.upper()

    def __repr__(self) -> str:
        """Safe repr that excludes inspectable_content completely."""
        fields = [
            f"event_id={self.event_id!r}",
            f"correlation_id={self.correlation_id!r}",
            f"method={self.method!r}",
            f"destination={self.destination_host}:{self.destination_port}",
            f"inspection_status={self.inspection_status.value!r}",
        ]
        return f"NormalizedEvent({', '.join(fields)})"

    def __str__(self) -> str:
        """Safe str that excludes inspectable_content completely."""
        return self.__repr__()

    def to_persistence_model(self) -> StoredEventRecord:
        """Convert into a StoredEventRecord with transient content stripped."""
        return StoredEventRecord(
            event_id=self.event_id,
            correlation_id=self.correlation_id,
            schema_version=self.schema_version,
            timestamp_utc=self.timestamp_utc,
            source_type=self.source_type,
            method=self.method,
            scheme=self.scheme,
            destination_host=self.destination_host,
            destination_port=self.destination_port,
            sanitized_path=self.sanitized_path,
            content_type=self.content_type,
            content_length=self.content_length,
            inspection_status=self.inspection_status,
            extraction_status=self.extraction_status,
            pseudonymous_session_id=self.pseudonymous_session_id,
            content_fingerprint=self.content_fingerprint,
            metadata=self.metadata,
        )
