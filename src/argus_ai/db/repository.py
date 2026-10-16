"""Audit Database Repository for ARGUS AI (Phase 14).

Provides isolated data access layer for persisting and querying normalized events,
agent runs, structured findings, policy decisions, and enforcement outcomes.
Guarantees:
- Timestamps stored strictly in UTC.
- Inspectable raw bodies and secret strings are NEVER persisted.
- Tripartite statuses are separated into distinct tables/columns.
- Safe parameterized queries with pagination, filtering, and SQL injection defense.
- Retention cleanup and test-mode database reset (D7).
"""

import json
import logging
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from argus_ai.config import Settings, get_settings
from argus_ai.core.decisions import EnforcementStatus, InspectionStatus, PolicyDecision
from argus_ai.core.findings import Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import AnalysisResponse
from argus_ai.db.models import (
    AgentRunModel,
    BehaviorAggregateModel,
    EnforcementResultModel,
    EventModel,
    FindingModel,
    PolicyAuditLogModel,
    PolicyDecisionModel,
    PolicyVersionModel,
)
from argus_ai.policy.loader import load_policy_from_json
from argus_ai.policy.schema import (
    PolicyConfig,
    compute_policy_diff,
    validate_mandatory_safeguards,
)
from argus_ai.proxy.enforcement_logger import EnforcementLogEntry

logger = logging.getLogger("argus_ai.db.repository")

# Allowlist for safe sorting columns to prevent SQL injection
ALLOWED_SORT_COLUMNS: dict[str, Any] = {
    "timestamp_utc": EventModel.timestamp_utc,
    "event_id": EventModel.event_id,
    "correlation_id": EventModel.correlation_id,
    "destination_host": EventModel.destination_host,
    "inspection_status": EventModel.inspection_status,
}


def parse_utc_datetime(dt_val: str | datetime | None) -> datetime:
    """Safely parse string or datetime into a UTC-aware datetime."""
    if dt_val is None:
        return datetime.now(UTC)
    if isinstance(dt_val, datetime):
        if dt_val.tzinfo is None:
            return dt_val.replace(tzinfo=UTC)
        return dt_val.astimezone(UTC)
    parsed = datetime.fromisoformat(str(dt_val).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


class EventRepository:
    """Repository managing audit database persistence and querying."""

    def __init__(self, session: Session, settings: Settings | None = None) -> None:
        self.session = session
        self._settings = settings

    def save_event(
        self,
        event: NormalizedEvent,
        analysis_response: AnalysisResponse | None = None,
        enforcement_result: EnforcementLogEntry | None = None,
    ) -> EventModel:
        """Persist a normalized event and its linked analysis and enforcement results.

        Guarantees that raw inspectable content is never persisted.
        """
        # 1. Upsert or create EventModel
        event_record = self.session.get(EventModel, event.event_id)
        if not event_record:
            event_record = EventModel(
                event_id=event.event_id,
                correlation_id=event.correlation_id,
                schema_version=event.schema_version,
                timestamp_utc=parse_utc_datetime(event.timestamp_utc),
                source_type=event.source_type,
                method=event.method,
                scheme=event.scheme,
                destination_host=event.destination_host,
                destination_port=event.destination_port,
                sanitized_path=event.sanitized_path,
                content_type=event.content_type,
                content_length=event.content_length,
                inspection_status=event.inspection_status.value
                if isinstance(event.inspection_status, InspectionStatus)
                else str(event.inspection_status),
                extraction_status=event.extraction_status,
                pseudonymous_session_id=event.pseudonymous_session_id,
                content_fingerprint=event.content_fingerprint,
                metadata_json=event.metadata,
            )
            self.session.add(event_record)
        else:
            # Update mutable fields if previously created as stub
            event_record.correlation_id = event.correlation_id
            event_record.method = event.method
            event_record.scheme = event.scheme
            event_record.destination_host = event.destination_host
            event_record.destination_port = event.destination_port
            event_record.sanitized_path = event.sanitized_path
            event_record.content_type = event.content_type
            event_record.content_length = event.content_length
            event_record.inspection_status = (
                event.inspection_status.value
                if isinstance(event.inspection_status, InspectionStatus)
                else str(event.inspection_status)
            )
            event_record.extraction_status = event.extraction_status

        # 2. Persist Analysis Decision, Agent Runs, and Structured Findings
        if analysis_response is not None:
            # Remove any existing decision/runs/findings if re-analyzed
            if event_record.policy_decision:
                self.session.delete(event_record.policy_decision)

            decision_model = PolicyDecisionModel(
                decision_id=str(uuid.uuid4()),
                event_id=event.event_id,
                correlation_id=analysis_response.correlation_id,
                policy_decision=analysis_response.policy_decision.value
                if isinstance(analysis_response.policy_decision, PolicyDecision)
                else str(analysis_response.policy_decision),
                risk_score=analysis_response.risk_score,
                risk_level=analysis_response.risk_level.value
                if hasattr(analysis_response.risk_level, "value")
                else str(analysis_response.risk_level),
                matched_rule_ids=analysis_response.matched_rule_ids,
                reason_codes=analysis_response.reason_codes,
                analysis_complete=analysis_response.analysis_complete,
                explanation=analysis_response.explanation,
                policy_version=analysis_response.policy_version,
                detector_version=analysis_response.detector_version,
                scoring_version=analysis_response.scoring_version,
                analysis_latency_ms=analysis_response.analysis_latency_ms,
                decided_at=datetime.now(UTC),
            )
            self.session.add(decision_model)

            # Persist Agent Runs
            for agent_res in analysis_response.agent_results:
                run_model = AgentRunModel(
                    run_id=str(uuid.uuid4()),
                    event_id=event.event_id,
                    agent_name=agent_res.agent_name,
                    status=agent_res.status.value
                    if hasattr(agent_res.status, "value")
                    else str(agent_res.status),
                    schema_version=agent_res.schema_version,
                    started_at=parse_utc_datetime(agent_res.started_at),
                    completed_at=parse_utc_datetime(agent_res.completed_at),
                    latency_ms=agent_res.latency_ms,
                    reason_codes=agent_res.reason_codes,
                    limitations=agent_res.limitations,
                    error_code=agent_res.error_code,
                )
                self.session.add(run_model)
                self.session.flush()  # assign run_id for findings

                # Persist Findings
                for fnd in agent_res.findings:
                    finding_model = FindingModel(
                        finding_id=fnd.finding_id
                        if isinstance(fnd, Finding)
                        else fnd.get("finding_id", f"fnd-{uuid.uuid4().hex[:12]}"),
                        event_id=event.event_id,
                        agent_run_id=run_model.run_id,
                        detector_name=fnd.detector_name
                        if isinstance(fnd, Finding)
                        else fnd.get("detector_name", "unknown"),
                        rule_id=fnd.rule_id if isinstance(fnd, Finding) else fnd.get("rule_id"),
                        detector_version=fnd.detector_version
                        if isinstance(fnd, Finding)
                        else fnd.get("detector_version", "1.0.0"),
                        category=fnd.category
                        if isinstance(fnd, Finding)
                        else fnd.get("category", "unknown"),
                        confidence=fnd.confidence
                        if isinstance(fnd, Finding)
                        else fnd.get("confidence", 1.0),
                        severity=fnd.severity.value
                        if isinstance(fnd, Finding) and hasattr(fnd.severity, "value")
                        else str(getattr(fnd, "severity", "medium")),
                        redacted_evidence=fnd.redacted_evidence
                        if isinstance(fnd, Finding)
                        else fnd.get("redacted_evidence", ""),
                        start_offset=fnd.start_offset
                        if isinstance(fnd, Finding)
                        else fnd.get("start_offset"),
                        end_offset=fnd.end_offset
                        if isinstance(fnd, Finding)
                        else fnd.get("end_offset"),
                        metadata_json=fnd.metadata
                        if isinstance(fnd, Finding)
                        else fnd.get("metadata", {}),
                    )
                    self.session.add(finding_model)

        # 3. Persist Enforcement Outcome
        if enforcement_result is not None:
            self._save_enforcement_result(event.event_id, enforcement_result)

        self.session.commit()
        self.session.refresh(event_record)
        return event_record

    def _save_enforcement_result(
        self, event_id: str, entry: EnforcementLogEntry
    ) -> EnforcementResultModel:
        """Helper to create or update EnforcementResultModel."""
        existing = (
            self.session.query(EnforcementResultModel).filter_by(event_id=event_id).one_or_none()
        )
        if existing:
            existing.enforcement_status = (
                entry.enforcement_status.value
                if isinstance(entry.enforcement_status, EnforcementStatus)
                else str(entry.enforcement_status)
            )
            existing.enforcement_action = entry.enforcement_action
            existing.enforcement_error_code = entry.enforcement_error_code
            existing.proxy_response_status = entry.proxy_response_status
            existing.destination_test_receipt_id = entry.destination_test_receipt_id
            existing.enforced_at = parse_utc_datetime(entry.enforced_at)
            existing.is_failure_policy = entry.is_failure_policy
            existing.failure_reason = entry.failure_reason
            return existing

        model = EnforcementResultModel(
            result_id=str(uuid.uuid4()),
            event_id=event_id,
            correlation_id=entry.correlation_id,
            policy_decision=entry.policy_decision.value
            if isinstance(entry.policy_decision, PolicyDecision)
            else str(entry.policy_decision),
            enforcement_status=entry.enforcement_status.value
            if isinstance(entry.enforcement_status, EnforcementStatus)
            else str(entry.enforcement_status),
            enforcement_action=entry.enforcement_action,
            enforcement_error_code=entry.enforcement_error_code,
            proxy_response_status=entry.proxy_response_status,
            destination_test_receipt_id=entry.destination_test_receipt_id,
            enforced_at=parse_utc_datetime(entry.enforced_at),
            is_failure_policy=entry.is_failure_policy,
            failure_reason=entry.failure_reason,
        )
        self.session.add(model)
        return model

    def record_enforcement(self, entry: EnforcementLogEntry) -> EnforcementResultModel:
        """Record an enforcement action directly, creating a stub EventModel if not present."""
        event_record = self.session.get(EventModel, entry.event_id)
        if not event_record:
            # Create minimal placeholder event to satisfy foreign key constraint
            event_record = EventModel(
                event_id=entry.event_id,
                correlation_id=entry.correlation_id,
                schema_version="1.0",
                timestamp_utc=parse_utc_datetime(entry.enforced_at),
                source_type="proxy",
                method="UNKNOWN",
                scheme="http",
                destination_host="unknown",
                destination_port=80,
                sanitized_path="/",
                content_type="application/octet-stream",
                content_length=0,
                inspection_status=entry.inspection_status.value
                if isinstance(entry.inspection_status, InspectionStatus)
                else str(entry.inspection_status),
                extraction_status="none",
                metadata_json={},
            )
            self.session.add(event_record)
            self.session.flush()

        result_model = self._save_enforcement_result(entry.event_id, entry)
        self.session.commit()
        return result_model

    def get_event_by_id(self, event_id: str) -> EventModel | None:
        """Retrieve single EventModel by event_id with all relationships eagerly loaded."""
        stmt = select(EventModel).where(EventModel.event_id == event_id)
        return self.session.scalars(stmt).unique().one_or_none()

    def get_event_by_correlation_id(self, correlation_id: str) -> EventModel | None:
        """Retrieve single EventModel by correlation_id."""
        stmt = select(EventModel).where(EventModel.correlation_id == correlation_id)
        return self.session.scalars(stmt).unique().first()

    def query_events(
        self,
        limit: int = 50,
        offset: int = 0,
        policy_decision: str | None = None,
        enforcement_status: str | None = None,
        inspection_status: str | None = None,
        destination_host: str | None = None,
        correlation_id: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        sort_by: str = "timestamp_utc",
        sort_order: str = "desc",
    ) -> tuple[list[EventModel], int]:
        """Query events with parameterized filtering, sorting, and SQL injection protection."""
        # Cap pagination bounds
        safe_limit = max(1, min(limit, 200))
        safe_offset = max(0, offset)

        # Base query for counting total matching
        base_query = select(EventModel)

        # Joins if filtering on joined table columns
        if policy_decision:
            base_query = base_query.outerjoin(EventModel.policy_decision)
        if enforcement_status:
            base_query = base_query.outerjoin(EventModel.enforcement_result)

        # Filters
        if policy_decision:
            base_query = base_query.where(
                PolicyDecisionModel.policy_decision == policy_decision.upper()
            )
        if enforcement_status:
            base_query = base_query.where(
                EnforcementResultModel.enforcement_status == enforcement_status.lower()
            )
        if inspection_status:
            base_query = base_query.where(EventModel.inspection_status == inspection_status.lower())
        if destination_host:
            host_filter = f"%{destination_host}%"
            base_query = base_query.where(EventModel.destination_host.ilike(host_filter))
        if correlation_id:
            base_query = base_query.where(EventModel.correlation_id == correlation_id)
        if start_time:
            utc_start = parse_utc_datetime(start_time)
            base_query = base_query.where(EventModel.timestamp_utc >= utc_start)
        if end_time:
            utc_end = parse_utc_datetime(end_time)
            base_query = base_query.where(EventModel.timestamp_utc <= utc_end)

        # Count total matches
        count_stmt = select(func.count()).select_from(base_query.subquery())
        total_count = self.session.scalar(count_stmt) or 0

        # Safe sorting column resolution (protection against arbitrary column names)
        sort_column = ALLOWED_SORT_COLUMNS.get(sort_by, EventModel.timestamp_utc)
        if sort_order.lower() == "asc":
            order_expr = sort_column.asc()
        else:
            order_expr = sort_column.desc()

        # Final paginated query
        stmt = base_query.order_by(order_expr).offset(safe_offset).limit(safe_limit)

        records = self.session.scalars(stmt).unique().all()
        return list(records), total_count

    def purge_expired_records(self, days: int = 30) -> int:
        """Purge records older than specified retention period (D7).

        Returns number of deleted Event records (cascading deletes dependent rows)
        and deletes expired behavioral aggregates.
        """
        cutoff_date = datetime.now(UTC) - timedelta(days=days)
        events_to_delete = (
            self.session.query(EventModel).filter(EventModel.timestamp_utc < cutoff_date).all()
        )
        count = len(events_to_delete)
        for ev in events_to_delete:
            self.session.delete(ev)

        # Also purge expired behavior aggregates
        self.session.query(BehaviorAggregateModel).filter(
            BehaviorAggregateModel.window_end_utc < cutoff_date
        ).delete(synchronize_session=False)

        self.session.commit()
        logger.info("Purged %d expired audit records older than %d days", count, days)
        return count

    def reset_test_database(self) -> None:
        """Reset database tables for clean test state (D7). Only allowed in test environment."""
        settings = self._settings or get_settings()
        if settings.environment != "test":
            raise PermissionError("Database reset is only permitted when ENVIRONMENT=test")

        # Delete in order of dependencies if not dropping
        self.session.query(FindingModel).delete()
        self.session.query(AgentRunModel).delete()
        self.session.query(PolicyDecisionModel).delete()
        self.session.query(EnforcementResultModel).delete()
        self.session.query(BehaviorAggregateModel).delete()
        self.session.query(EventModel).delete()
        self.session.commit()
        logger.info("Reset test database: all audit records cleared.")

    def get_session_behavior_summary(
        self,
        session_id: str,
        window_seconds: int = 3600,
        reference_time: datetime | None = None,
        restricted_hosts: set[str] | None = None,
    ) -> dict[str, Any]:
        """Aggregate behavioral metrics for an authorized pseudonymous session.

        Guarantees:
        - Evaluates event metadata, policy decisions, and finding categories ONLY.
        - NEVER accesses or inspects raw content or payloads.
        - Bounds query to [ref_time - window_seconds, ref_time].
        """
        ref_time = parse_utc_datetime(reference_time)
        window_start = ref_time - timedelta(seconds=window_seconds)

        # 1. Total historical count ever for this session
        # (to distinguish cold start from active window)
        total_history_count = (
            self.session.query(func.count(EventModel.event_id))
            .filter(EventModel.pseudonymous_session_id == session_id)
            .scalar()
            or 0
        )

        # 2. Query events in the active sliding window
        window_events = (
            self.session.query(EventModel)
            .filter(
                EventModel.pseudonymous_session_id == session_id,
                EventModel.timestamp_utc >= window_start,
                EventModel.timestamp_utc <= ref_time,
            )
            .all()
        )

        total_window_events = len(window_events)
        sensitive_events_count = 0
        blocked_events_count = 0
        restricted_dest_count = 0

        # Known sensitive categories from detector library
        sensitive_categories = {"synthetic_secret", "synthetic_pii", "email"}

        for ev in window_events:
            # Check sensitive findings in event
            has_sensitive = any(f.category in sensitive_categories for f in ev.findings)
            if has_sensitive:
                sensitive_events_count += 1

            # Check if event was blocked
            is_blocked = False
            if (
                ev.policy_decision
                and ev.policy_decision.policy_decision == PolicyDecision.BLOCK.value
            ):
                is_blocked = True
            elif (
                ev.enforcement_result
                and ev.enforcement_result.enforcement_status == EnforcementStatus.BLOCKED.value
            ):
                is_blocked = True
            if is_blocked:
                blocked_events_count += 1

            # Check if destination was restricted
            if restricted_hosts and ev.destination_host.lower() in restricted_hosts:
                restricted_dest_count += 1
            elif ev.metadata_json and ev.metadata_json.get("destination_class") == "restricted":
                restricted_dest_count += 1

        return {
            "session_id": session_id,
            "window_seconds": window_seconds,
            "window_start_utc": window_start.isoformat(),
            "window_end_utc": ref_time.isoformat(),
            "total_window_events": total_window_events,
            "total_history_events": total_history_count,
            "sensitive_events_count": sensitive_events_count,
            "blocked_events_count": blocked_events_count,
            "restricted_dest_count": restricted_dest_count,
        }

    def save_behavior_aggregate(
        self,
        session_id: str,
        window_start_utc: datetime | str,
        window_end_utc: datetime | str,
        total_events: int,
        sensitive_events_count: int,
        blocked_events_count: int,
        restricted_dest_count: int,
        aggregates_json: dict[str, Any] | None = None,
    ) -> BehaviorAggregateModel:
        """Persist behavioral aggregate metrics for a session window."""
        aggregate = BehaviorAggregateModel(
            session_id=session_id,
            window_start_utc=parse_utc_datetime(window_start_utc),
            window_end_utc=parse_utc_datetime(window_end_utc),
            total_events=total_events,
            sensitive_events_count=sensitive_events_count,
            blocked_events_count=blocked_events_count,
            restricted_dest_count=restricted_dest_count,
            aggregates_json=aggregates_json or {},
        )
        self.session.add(aggregate)
        self.session.commit()
        return aggregate

    def get_behavior_aggregates(
        self,
        session_id: str,
        limit: int = 50,
    ) -> list[BehaviorAggregateModel]:
        """Query stored behavioral aggregates for a specific session ordered by
        window_end_utc desc.
        """
        stmt = (
            select(BehaviorAggregateModel)
            .where(BehaviorAggregateModel.session_id == session_id)
            .order_by(BehaviorAggregateModel.window_end_utc.desc())
            .limit(limit)
        )
        return list(self.session.scalars(stmt).all())

    # =========================================================================
    # Phase 18: Policy Management, Versioning, Activation & Audit
    # =========================================================================

    def create_policy_version(
        self,
        policy: PolicyConfig,
        actor: str = "system",
        role: str = "admin",
        description: str | None = None,
    ) -> PolicyVersionModel:
        """Create and persist a validated, draft policy version (is_active=False).

        Enforces:
        - Unique version string.
        - Mandatory safeguards validation.
        - Immutable audit log entry for creation.
        """
        existing = self.get_policy_version(policy.policy_version)
        if existing is not None:
            raise ValueError(
                f"Policy version '{policy.policy_version}' already exists. "
                "Version strings must be unique."
            )

        validate_mandatory_safeguards(policy)

        json_text = policy.model_dump_json(indent=2)
        desc = description or policy.description or f"Policy version {policy.policy_version}"

        version_model = PolicyVersionModel(
            version_string=policy.policy_version,
            policy_yaml=json_text,
            is_active=False,
            description=desc[:255] if desc else None,
            created_by=actor,
        )
        self.session.add(version_model)

        audit_entry = PolicyAuditLogModel(
            action="create",
            actor=actor,
            role=role,
            before_version=None,
            after_version=policy.policy_version,
            diff_summary=json.dumps({"description": desc, "rule_count": len(policy.rules)}),
            reason=f"Created policy version {policy.policy_version}",
        )
        self.session.add(audit_entry)
        self.session.commit()
        return version_model

    def get_policy_version(self, version_string: str) -> PolicyVersionModel | None:
        """Retrieve a specific policy version by its version string."""
        stmt = select(PolicyVersionModel).where(
            PolicyVersionModel.version_string == version_string
        )
        return self.session.scalars(stmt).first()

    def list_policy_versions(self) -> list[PolicyVersionModel]:
        """List all policy versions ordered by created_at desc."""
        stmt = select(PolicyVersionModel).order_by(PolicyVersionModel.created_at.desc())
        return list(self.session.scalars(stmt).all())

    def get_active_policy_version(self) -> PolicyVersionModel | None:
        """Retrieve the currently active policy version, or None if none activated in DB."""
        stmt = select(PolicyVersionModel).where(PolicyVersionModel.is_active == True)  # noqa: E712
        return self.session.scalars(stmt).first()

    def activate_policy_version(
        self,
        version_string: str,
        actor: str,
        role: str,
        reason: str,
    ) -> tuple[PolicyVersionModel, PolicyConfig, PolicyAuditLogModel]:
        """Explicitly activate a policy version into the live gateway.

        Enforces:
        - Target version exists.
        - Target policy satisfies all mandatory safeguards.
        - Atomic deactivation of current active version.
        - Immutable audit entry recording actor, time, before/after version, diff, and reason.
        """
        target_model = self.get_policy_version(version_string)
        if target_model is None:
            raise ValueError(f"Policy version '{version_string}' does not exist.")

        target_policy = load_policy_from_json(target_model.policy_yaml, enforce_safeguards=True)

        current_active = self.get_active_policy_version()
        before_version_str = current_active.version_string if current_active else None

        if current_active is not None:
            current_active.is_active = False
            before_policy = load_policy_from_json(
                current_active.policy_yaml, enforce_safeguards=False
            )
            diff_dict = compute_policy_diff(before_policy, target_policy)
        else:
            diff_dict = {
                "initial_activation": True,
                "after_version": version_string,
                "rule_count": len(target_policy.rules),
            }

        target_model.is_active = True
        target_model.activated_at = datetime.now(UTC)

        audit_entry = PolicyAuditLogModel(
            action="activate",
            actor=actor,
            role=role,
            before_version=before_version_str,
            after_version=version_string,
            diff_summary=json.dumps(diff_dict),
            reason=reason,
        )
        self.session.add(audit_entry)
        self.session.commit()
        return target_model, target_policy, audit_entry

    def rollback_policy(
        self,
        target_version: str,
        actor: str,
        role: str,
        reason: str,
    ) -> tuple[PolicyVersionModel, PolicyConfig, PolicyAuditLogModel]:
        """Rollback active policy to an earlier version with immutable audit record."""
        target_model = self.get_policy_version(target_version)
        if target_model is None:
            raise ValueError(
                f"Cannot rollback to version '{target_version}': version does not exist."
            )

        target_policy = load_policy_from_json(target_model.policy_yaml, enforce_safeguards=True)

        current_active = self.get_active_policy_version()
        before_version_str = current_active.version_string if current_active else None

        if current_active is not None:
            current_active.is_active = False
            before_policy = load_policy_from_json(
                current_active.policy_yaml, enforce_safeguards=False
            )
            diff_dict = compute_policy_diff(before_policy, target_policy)
        else:
            diff_dict = {
                "rollback_from": None,
                "target_version": target_version,
            }

        target_model.is_active = True
        target_model.activated_at = datetime.now(UTC)

        audit_entry = PolicyAuditLogModel(
            action="rollback",
            actor=actor,
            role=role,
            before_version=before_version_str,
            after_version=target_version,
            diff_summary=json.dumps(diff_dict),
            reason=reason,
        )
        self.session.add(audit_entry)
        self.session.commit()
        return target_model, target_policy, audit_entry

    def get_policy_audit_logs(
        self,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[PolicyAuditLogModel], int]:
        """Retrieve paginated immutable policy audit logs ordered by timestamp_utc desc."""
        total = self.session.scalar(select(func.count(PolicyAuditLogModel.id))) or 0
        stmt = (
            select(PolicyAuditLogModel)
            .order_by(PolicyAuditLogModel.timestamp_utc.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list(self.session.scalars(stmt).all())
        return items, total

