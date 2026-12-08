"""API Schemas for Audit Event Query and Management (Phase 14).

Guarantees:
- Inspectable raw bodies and secret strings are NEVER exposed in any response schema.
- Redacted evidence excerpts only.
- Tripartite statuses (policy_decision, inspection_status, enforcement_status)
  are distinctly separated.
"""

from typing import Any

from pydantic import BaseModel, Field


class FindingDetail(BaseModel):
    """Sanitized evidence finding detail."""

    finding_id: str
    agent_run_id: str | None = None
    detector_name: str
    rule_id: str | None = None
    detector_version: str = "1.0.0"
    category: str
    confidence: float
    severity: str
    redacted_evidence: str
    start_offset: int | None = None
    end_offset: int | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class AgentRunDetail(BaseModel):
    """Audit detail of individual agent execution."""

    run_id: str
    agent_name: str
    status: str
    schema_version: str = "1.0"
    started_at: str
    completed_at: str
    latency_ms: float
    reason_codes: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    error_code: str | None = None


class PolicyDecisionDetail(BaseModel):
    """Audit detail of deterministic policy decision."""

    decision_id: str
    policy_decision: str
    risk_score: float | None = None
    risk_level: str
    matched_rule_ids: list[str] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)
    analysis_complete: bool = True
    explanation: str
    policy_version: str = "1.0"
    decided_at: str


class EnforcementResultDetail(BaseModel):
    """Audit detail of actual network enforcement action."""

    result_id: str
    policy_decision: str
    enforcement_status: str
    enforcement_action: str
    enforcement_error_code: str | None = None
    proxy_response_status: int | None = None
    destination_test_receipt_id: str | None = None
    enforced_at: str
    is_failure_policy: bool = False
    failure_reason: str | None = None


class EventSummaryResponse(BaseModel):
    """Compact summary of a normalized event for list queries."""

    event_id: str
    correlation_id: str
    schema_version: str = "1.0"
    timestamp_utc: str
    source_type: str = "proxy"
    method: str
    scheme: str
    destination_host: str
    destination_port: int
    sanitized_path: str
    content_type: str
    content_length: int
    inspection_status: str
    extraction_status: str
    pseudonymous_session_id: str | None = None
    content_fingerprint: str | None = None
    policy_decision: str | None = None
    enforcement_status: str | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    findings_count: int = 0


class EventDetailResponse(BaseModel):
    """Full auditable event detail with complete evidence relationships."""

    event_id: str
    correlation_id: str
    schema_version: str = "1.0"
    timestamp_utc: str
    source_type: str = "proxy"
    method: str
    scheme: str
    destination_host: str
    destination_port: int
    sanitized_path: str
    content_type: str
    content_length: int
    inspection_status: str
    extraction_status: str
    pseudonymous_session_id: str | None = None
    content_fingerprint: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    policy_decision: PolicyDecisionDetail | None = None
    enforcement_result: EnforcementResultDetail | None = None
    agent_runs: list[AgentRunDetail] = Field(default_factory=list)
    findings: list[FindingDetail] = Field(default_factory=list)


class EventQueryResponse(BaseModel):
    """Paginated event query results."""

    total: int
    limit: int
    offset: int
    events: list[EventSummaryResponse]


class RetentionPurgeRequest(BaseModel):
    """Retention purge request parameters."""

    retention_days: int = Field(default=30, ge=1, le=365)


class RetentionPurgeResponse(BaseModel):
    """Retention purge execution outcome."""

    status: str = "purged"
    deleted_count: int
    retention_days: int


class BehaviorSummaryResponse(BaseModel):
    """Auditable session-level behavioral aggregate summary (Phase 15).

    Restricted strictly to authorized administrators.
    Never exposes raw payload content.
    """

    session_id: str
    window_seconds: int
    window_start_utc: str
    window_end_utc: str
    total_window_events: int
    total_history_events: int
    sensitive_events_count: int
    blocked_events_count: int
    restricted_dest_count: int
    min_events_required: int
    is_sufficient_history: bool
    active_signals: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)


# =============================================================================
# Phase 18: Policy Management & Admin Safety Schemas
# =============================================================================


class PolicyVersionSummaryResponse(BaseModel):
    """Summary of a stored policy version."""

    version_string: str
    is_active: bool
    description: str | None = None
    created_by: str
    created_at_utc: str
    activated_at_utc: str | None = None


class PolicyActivateRequest(BaseModel):
    """Request payload to activate a policy version."""

    reason: str = Field(min_length=3, max_length=512, description="Reason for policy activation.")
    actor: str | None = Field(default=None, description="Optional actor identifier.")


class PolicyRollbackRequest(BaseModel):
    """Request payload to rollback to a policy version."""

    target_version: str = Field(description="Target version string to activate.")
    reason: str = Field(min_length=3, max_length=512, description="Reason for rollback.")
    actor: str | None = Field(default=None, description="Optional actor identifier.")


class PolicyAuditLogResponse(BaseModel):
    """Immutable policy lifecycle audit entry."""

    id: str
    action: str
    actor: str
    role: str
    timestamp_utc: str
    before_version: str | None = None
    after_version: str
    diff_summary: dict[str, Any]
    reason: str


class PolicyAuditLogListResponse(BaseModel):
    """Paginated list of immutable policy audit logs."""

    items: list[PolicyAuditLogResponse]
    total: int


class PolicyValidationResponse(BaseModel):
    """Outcome of a dry-run policy validation."""

    valid: bool
    safeguards_intact: bool
    issues: list[str] = Field(default_factory=list)


# =============================================================================
# Web Application -> Live mitmproxy Gateway Client Relay Schemas
# =============================================================================


class GatewayHealthResponse(BaseModel):
    """Live availability probe across proxy gateway, analysis API, and destination."""

    gateway_available: bool
    gateway_host: str
    gateway_port: int
    gateway_status: str
    destination_available: bool
    destination_host: str
    destination_port: int
    analysis_api_status: str = "healthy"
    failure_policy: str
    error_detail: str | None = None
    timestamp_utc: str


class GatewaySubmitRequest(BaseModel):
    """Web application user activity submission routed through the mitmproxy gateway."""

    request_id: str | None = Field(default=None, max_length=128)
    session_id: str | None = Field(default=None, max_length=64)
    destination_host: str = Field(default="127.0.0.1", min_length=1, max_length=253)
    path: str = Field(default="/destination/synthetic", min_length=1, max_length=256)
    method: str = Field(default="POST")
    content_type: str = Field(default="application/json", max_length=128)
    payload: str = Field(default="")


class GatewayFileSubmitRequest(BaseModel):
    """Web application file upload routed as multipart/form-data through mitmproxy."""

    request_id: str | None = Field(default=None, max_length=128)
    session_id: str | None = Field(default=None, max_length=64)
    destination_host: str = Field(default="127.0.0.1", min_length=1, max_length=253)
    filename: str = Field(min_length=1, max_length=255)
    file_mime_type: str = Field(default="application/octet-stream", max_length=128)
    content_base64: str = Field(min_length=1)


class GatewaySubmitResponse(BaseModel):
    """Sanitized real-time proxy enforcement outcome and receipt verification."""

    correlation_id: str
    event_id: str | None = None
    destination_host: str
    proxy_http_status: int
    policy_decision: str | None = None
    inspection_status: str | None = None
    enforcement_status: str | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    matched_rule_ids: list[str] = Field(default_factory=list)
    reason_codes: list[str] = Field(default_factory=list)
    explanation: str | None = None
    warning_header: str | None = None
    destination_receipt_status: str
    destination_receipt_sha256: str | None = None
    destination_receipt_bytes: int | None = None
    gateway_response_detail: dict[str, Any] = Field(default_factory=dict)
    timestamp_utc: str
