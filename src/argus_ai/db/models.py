"""SQLAlchemy 2.x audit database models for ARGUS AI (Phase 14).

All 7 required tables per Section 7 of docs/blueprint.md:
1. events
2. agent_runs
3. findings
4. policy_decisions
5. enforcement_results
6. policy_versions
7. destination_categories

Key Invariants:
- All timestamps stored in UTC.
- Inspectable raw payloads are strictly forbidden and excluded from models.
- Tripartite statuses (policy_decision, inspection_status, enforcement_status)
  are strictly maintained across distinct tables/columns.
- Indexed on event_id, correlation_id, timestamp_utc / enforced_at,
  policy_decision, and enforcement_status.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from argus_ai.db.base import Base


class EventModel(Base):
    """Normalized request metadata stored for audit and compliance.

    Strictly lacks inspectable body or raw tokens.
    """

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4()), index=True
    )
    correlation_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), default="1.0", nullable=False)
    timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )
    source_type: Mapped[str] = mapped_column(String(32), default="proxy", nullable=False)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    scheme: Mapped[str] = mapped_column(String(16), default="http", nullable=False)
    destination_host: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    destination_port: Mapped[int] = mapped_column(Integer, default=80, nullable=False)
    sanitized_path: Mapped[str] = mapped_column(String(2048), default="/", nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), default="text/plain", nullable=False)
    content_length: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    inspection_status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    extraction_status: Mapped[str] = mapped_column(String(32), default="none", nullable=False)
    pseudonymous_session_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    content_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    # Relationships
    agent_runs: Mapped[list["AgentRunModel"]] = relationship(
        "AgentRunModel", back_populates="event", cascade="all, delete-orphan", lazy="selectin"
    )
    findings: Mapped[list["FindingModel"]] = relationship(
        "FindingModel", back_populates="event", cascade="all, delete-orphan", lazy="selectin"
    )
    policy_decision: Mapped["PolicyDecisionModel | None"] = relationship(
        "PolicyDecisionModel",
        back_populates="event",
        uselist=False,
        cascade="all, delete-orphan",
        lazy="selectin",
    )
    enforcement_result: Mapped["EnforcementResultModel | None"] = relationship(
        "EnforcementResultModel",
        back_populates="event",
        uselist=False,
        cascade="all, delete-orphan",
        lazy="selectin",
    )

    __table_args__ = (
        Index("ix_events_corr_time", "correlation_id", "timestamp_utc"),
        Index("ix_events_dest_time", "destination_host", "timestamp_utc"),
    )


class AgentRunModel(Base):
    """Audit record of an individual agent execution within the analysis pipeline."""

    __tablename__ = "agent_runs"

    run_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("events.event_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    agent_name: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), default="1.0", nullable=False)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    completed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    reason_codes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    limitations: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Relationships
    event: Mapped["EventModel"] = relationship("EventModel", back_populates="agent_runs")
    findings: Mapped[list["FindingModel"]] = relationship(
        "FindingModel", back_populates="agent_run", cascade="all, delete-orphan", lazy="selectin"
    )

    __table_args__ = (Index("ix_agent_runs_event_agent", "event_id", "agent_name"),)


class FindingModel(Base):
    """Structured evidence finding emitted by detectors or analysis agents."""

    __tablename__ = "findings"

    finding_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: f"fnd-{uuid.uuid4().hex[:12]}"
    )
    event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("events.event_id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    agent_run_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("agent_runs.run_id", ondelete="CASCADE"),
        index=True,
        nullable=True,
    )
    detector_name: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    detector_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    category: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    redacted_evidence: Mapped[str] = mapped_column(Text, nullable=False)
    start_offset: Mapped[int | None] = mapped_column(Integer, nullable=True)
    end_offset: Mapped[int | None] = mapped_column(Integer, nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    # Relationships
    event: Mapped["EventModel"] = relationship("EventModel", back_populates="findings")
    agent_run: Mapped["AgentRunModel | None"] = relationship(
        "AgentRunModel", back_populates="findings"
    )


class PolicyDecisionModel(Base):
    """Authoritative decision output by the Deterministic Decision Engine."""

    __tablename__ = "policy_decisions"

    decision_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("events.event_id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    correlation_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    policy_decision: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str] = mapped_column(String(32), nullable=False)
    matched_rule_ids: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    reason_codes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    analysis_complete: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    detector_version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    scoring_version: Mapped[str] = mapped_column(String(32), default="1.0", nullable=False)
    analysis_latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )

    # Relationships
    event: Mapped["EventModel"] = relationship("EventModel", back_populates="policy_decision")

    __table_args__ = (Index("ix_policy_decision_time", "policy_decision", "decided_at"),)


class EnforcementResultModel(Base):
    """Actual network action taken by the proxy adapter."""

    __tablename__ = "enforcement_results"

    result_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    event_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("events.event_id", ondelete="CASCADE"),
        unique=True,
        index=True,
        nullable=False,
    )
    correlation_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    policy_decision: Mapped[str] = mapped_column(String(32), nullable=False)
    enforcement_status: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    enforcement_action: Mapped[str] = mapped_column(String(128), nullable=False)
    enforcement_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    proxy_response_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    destination_test_receipt_id: Mapped[str | None] = mapped_column(
        String(64), nullable=True, index=True
    )
    enforced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )
    is_failure_policy: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Relationships
    event: Mapped["EventModel"] = relationship("EventModel", back_populates="enforcement_result")

    __table_args__ = (
        Index("ix_enforce_status_time", "enforcement_status", "enforced_at"),
        Index("ix_enforce_corr_time", "correlation_id", "enforced_at"),
    )


class PolicyVersionModel(Base):
    """Versioned audit history of security policy definitions."""

    __tablename__ = "policy_versions"

    version_id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    version_string: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    policy_yaml: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    description: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_by: Mapped[str] = mapped_column(String(128), default="system", nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class PolicyAuditLogModel(Base):
    """Immutable audit log of policy lifecycle events (create, activate, deactivate, rollback)."""

    __tablename__ = "policy_audit_logs"

    id: Mapped[str] = mapped_column(
        String(36), primary_key=True, default=lambda: str(uuid.uuid4())
    )
    action: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # create, activate, deactivate, rollback
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="admin", nullable=False)
    timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )
    before_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    after_version: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    diff_summary: Mapped[str] = mapped_column(Text, nullable=False)
    reason: Mapped[str] = mapped_column(String(512), nullable=False)


class DestinationCategoryModel(Base):
    """Destination classification mapping rules."""

    __tablename__ = "destination_categories"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    host_pattern: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    category: Mapped[str] = mapped_column(
        String(32), nullable=False
    )  # approved, restricted, unknown, prohibited
    source: Mapped[str] = mapped_column(String(64), default="local_config", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        index=True,
        nullable=False,
    )


class BehaviorAggregateModel(Base):
    """Aggregated historical session metrics for insider-risk and behavioral analysis (Phase 15).

    Stores ONLY coarse event counters over a sliding time window.
    Strictly lacks inspectable body, raw tokens, or surveillance data.
    """

    __tablename__ = "behavior_aggregates"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    session_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    window_start_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    window_end_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    total_events: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sensitive_events_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    blocked_events_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    restricted_dest_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    aggregates_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    updated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )

    __table_args__ = (
        Index("ix_behavior_aggregates_session_window", "session_id", "window_end_utc"),
        Index("ix_behavior_aggregates_window_end_utc", "window_end_utc"),
    )
