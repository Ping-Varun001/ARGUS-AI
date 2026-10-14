"""Agent input contract data models for the ARGUS AI multi-agent analysis pipeline."""

from pydantic import BaseModel, Field

from argus_ai.core.findings import Finding
from argus_ai.core.normalized_event import NormalizedEvent


class AgentInput(BaseModel):
    """Normalized input bundle passed to every specialized analysis agent."""

    event_id: str = Field(description="Unique UUID of the event being analyzed.")
    correlation_id: str = Field(
        description="Correlation ID linking proxy, API, and audit log entries."
    )
    normalized_event: NormalizedEvent = Field(
        description="Normalized intercepted HTTP event including transient inspectable content."
    )
    relevant_prior_findings: list[Finding] = Field(
        default_factory=list,
        description="Structured findings produced by upstream agents in the staged pipeline.",
    )
    policy_version: str = Field(
        default="1.0.0",
        description="Version string of the active security policy configuration.",
    )
    timeout_seconds: float = Field(
        default=2.0,
        ge=0.05,
        le=30.0,
        description="Strict execution timeout budget for this individual agent.",
    )
