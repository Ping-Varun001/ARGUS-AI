"""AnalysisResponse and policy contract types for ARGUS AI.

Defines the stable response shape returned by the Analysis API to the proxy gateway.
"""

from enum import Enum

from pydantic import BaseModel, Field

from argus_ai.core.decisions import InspectionStatus, PolicyDecision, RiskLevel
from argus_ai.core.findings import AgentResult
from argus_ai.core.normalized_event import NormalizedEvent


class DestinationClass(str, Enum):
    """Destination classification category for policy evaluation."""

    APPROVED = "approved"
    INTERNAL = "internal"
    SANCTIONED_AI = "sanctioned_ai"
    EXTERNAL_UNTRUSTED = "external_untrusted"
    UNKNOWN = "unknown"


class AnalysisRequest(BaseModel):
    """API request payload sent to /api/v1/analyze."""

    event: NormalizedEvent = Field(description="Normalized intercepted event with metadata.")


class AnalysisResponse(BaseModel):
    """Authoritative analysis response returned by the analysis service to the proxy."""

    event_id: str = Field(description="UUID of the analyzed event.")
    correlation_id: str = Field(description="Correlation ID linking proxy, API, and audit log.")
    schema_version: str = Field(
        default="1.0",
        description="Analysis response contract schema version.",
    )
    policy_decision: PolicyDecision = Field(
        description="Final deterministic decision (ALLOW | WARN | BLOCK | ESCALATE).",
    )
    risk_score: float | None = Field(
        default=None,
        ge=0.0,
        le=100.0,
        description="Calibrated composite risk score (0–100). Null if assessment failed.",
    )
    risk_level: RiskLevel = Field(
        default=RiskLevel.LOW,
        description="Risk level tier (low | medium | high | critical).",
    )
    matched_rule_ids: list[str] = Field(
        default_factory=list,
        description="Identifiers of all policy rules matched during evaluation.",
    )
    reason_codes: list[str] = Field(
        default_factory=list,
        description="Reason codes justifying the deterministic decision and actions.",
    )
    agent_results: list[AgentResult] = Field(
        default_factory=list,
        description="Structured execution outputs from all executed agents.",
    )
    inspection_status: InspectionStatus = Field(
        description="Factual payload visibility state recorded for the event.",
    )
    analysis_complete: bool = Field(
        description="True if all eligible agents completed without failure or timeout.",
    )
    explanation: str = Field(
        description="Auditable explanation grounded in actual evidence.",
    )
    policy_version: str = Field(
        default="1.0",
        description="Version of policy rules applied.",
    )
    detector_version: str = Field(
        default="1.0",
        description="Version of detector signatures applied.",
    )
    scoring_version: str = Field(
        default="1.0",
        description="Version of risk scoring rubric applied.",
    )
    analysis_latency_ms: float = Field(
        default=0.0,
        ge=0.0,
        description="Total analysis pipeline latency in milliseconds.",
    )
    is_placeholder: bool = Field(
        default=False,
        description="True if response is an early-phase placeholder (never fake analysis).",
    )
