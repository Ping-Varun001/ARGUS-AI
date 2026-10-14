"""Finding and AgentResult data contracts for ARGUS AI analysis pipeline.

Agents return structured findings and execution metadata, never raw payloads.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from argus_ai.core.decisions import AgentStatus, RiskLevel


class Finding(BaseModel):
    """Structured evidence finding emitted by an analysis agent or detector."""

    finding_id: str = Field(
        default_factory=lambda: f"fnd-{uuid.uuid4().hex[:12]}",
        description="Unique identifier for this specific finding.",
    )
    detector_name: str = Field(description="Name of the detector or rule producing this finding.")
    rule_id: str | None = Field(
        default=None,
        description="Rule identifier producing this finding (e.g. RULE-SYN-SEC-001).",
    )
    detector_version: str = Field(
        default="1.0.0",
        description="Version of the detector emitting this finding.",
    )
    category: str = Field(
        description="Category of sensitive data (e.g., pii, credential, secret, proprietary)."
    )
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Confidence score between 0.0 and 1.0.",
    )
    severity: RiskLevel = Field(
        default=RiskLevel.MEDIUM,
        description="Severity level of the finding.",
    )
    redacted_evidence: str = Field(
        description="Sanitized and redacted excerpt demonstrating match. Never raw secret payload.",
    )
    start_offset: int | None = Field(
        default=None,
        description="Character start offset in transient inspectable content (if available).",
    )
    end_offset: int | None = Field(
        default=None,
        description="Character end offset in transient inspectable content (if available).",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Allowlisted metadata describing the finding.",
    )


class AgentResult(BaseModel):
    """Execution output and findings from a specialized analysis agent."""

    agent_name: str = Field(description="Identifier of the executing agent.")
    status: AgentStatus = Field(
        description="Execution status: completed | skipped | failed | timed_out."
    )
    schema_version: str = Field(
        default="1.0",
        description="Contract schema version.",
    )
    started_at: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(),
        description="UTC ISO timestamp when agent execution started.",
    )
    completed_at: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(),
        description="UTC ISO timestamp when agent execution finished.",
    )
    latency_ms: float = Field(
        default=0.0,
        ge=0.0,
        description="Execution latency in milliseconds.",
    )
    findings: list[Finding] = Field(
        default_factory=list,
        description="Structured findings returned by this agent.",
    )
    reason_codes: list[str] = Field(
        default_factory=list,
        description="Reason codes explaining agent conclusions.",
    )
    limitations: list[str] = Field(
        default_factory=list,
        description="Known limitations or caveats for this execution.",
    )
    error_code: str | None = Field(
        default=None,
        description="Sanitized error code if status is failed or timed_out.",
    )
