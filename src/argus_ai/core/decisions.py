"""Final immutable status enums and enforcement models for ARGUS AI.

These enum names and values are fixed in Phase 3 and must not be altered
by later phases.
Includes the tripartite status dimensions: policy_decision, inspection_status,
and enforcement_status.
"""

from datetime import UTC, datetime
from enum import Enum

from pydantic import BaseModel, Field


class PolicyDecision(str, Enum):
    """Authoritative decision produced by the Deterministic Decision Engine."""

    ALLOW = "ALLOW"
    WARN = "WARN"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"


class InspectionStatus(str, Enum):
    """Factual state of request body content visibility and inspection.

    Definition of analysis_unavailable:
    Indicates that the analysis service could not be reached or returned nothing usable,
    so inspection never took place.
    Note: An individual failed agent is NOT analysis_unavailable; individual agent
    failures are recorded in AgentResult and set analysis_complete=false.
    """

    INSPECTED = "inspected"
    METADATA_ONLY = "metadata_only"
    UNSUPPORTED_CONTENT_TYPE = "unsupported_content_type"
    UNSUPPORTED_PROTOCOL = "unsupported_protocol"
    BODY_TOO_LARGE = "body_too_large"
    EXTRACTION_FAILED = "extraction_failed"
    NOT_ATTEMPTED = "not_attempted"
    ANALYSIS_UNAVAILABLE = "analysis_unavailable"


class EnforcementStatus(str, Enum):
    """Actual network action taken by the proxy adapter."""

    FORWARDED = "forwarded"
    BLOCKED = "blocked"
    WARNING_RETURNED = "warning_returned"
    FORWARDED_WITH_WARNING = "forwarded_with_warning"
    ESCALATED = "escalated"
    ENFORCEMENT_FAILED = "enforcement_failed"
    NOT_APPLICABLE = "not_applicable"


class AgentStatus(str, Enum):
    """Execution status of an individual analysis agent."""

    COMPLETED = "completed"
    SKIPPED = "skipped"
    FAILED = "failed"
    TIMED_OUT = "timed_out"


class RiskLevel(str, Enum):
    """Calibrated risk level classification."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EnforcementResult(BaseModel):
    """Record of actual proxy network enforcement outcome."""

    event_id: str = Field(description="UUID of the corresponding normalized event.")
    correlation_id: str = Field(description="Unique correlation ID spanning proxy, API, and audit.")
    policy_decision: PolicyDecision = Field(description="Policy decision intended to be enforced.")
    enforcement_status: EnforcementStatus = Field(description="Actual network enforcement outcome.")
    enforcement_action: str = Field(description="Description of the network action executed.")
    enforcement_error_code: str | None = Field(
        default=None, description="Sanitized error code if enforcement failed."
    )
    proxy_response_status: int | None = Field(
        default=None, description="HTTP status code returned to client (e.g. 403, 200)."
    )
    destination_test_receipt_id: str | None = Field(
        default=None, description="Request ID recorded by destination simulator in test mode."
    )
    enforced_at: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(),
        description="UTC timestamp when enforcement occurred.",
    )
