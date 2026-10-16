"""FastAPI Analysis and Audit Query Service for ARGUS AI (Phases 3–14).

Exposes:
- POST /api/v1/analyze: Core multi-agent orchestration and deterministic policy evaluation.
- GET /api/v1/events: Authenticated, paginated, filtered, injection-protected audit events.
- GET /api/v1/events/{event_id}: Complete auditable event detail with linked evidence.
- POST /api/v1/admin/reset: Test database reset (D7, enabled only when ENVIRONMENT=test).
- POST /api/v1/admin/purge: Audit data retention cleanup (D7).
- POST /api/v1/admin/import-enforcement-log: Imports JSONL enforcement log into database.
"""

import logging
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from argus_ai.agents.behavior_agent import (
    SIG_BLOCKED_ATTEMPTS,
    SIG_FREQ_DEVIATION,
    SIG_RESTRICTED_DEST,
    SIG_SENSITIVE_ATTEMPTS,
    validate_pseudonymous_session_id,
)
from argus_ai.api.schemas import (
    AgentRunDetail,
    BehaviorSummaryResponse,
    EnforcementResultDetail,
    EventDetailResponse,
    EventQueryResponse,
    EventSummaryResponse,
    FindingDetail,
    PolicyDecisionDetail,
    RetentionPurgeRequest,
    RetentionPurgeResponse,
)
from argus_ai.config import Settings, get_settings
from argus_ai.core.decisions import InspectionStatus, PolicyDecision, RiskLevel
from argus_ai.core.policy_types import AnalysisRequest, AnalysisResponse
from argus_ai.db.audit_service import AuditService
from argus_ai.db.models import EventModel
from argus_ai.db.repository import EventRepository
from argus_ai.db.session import get_db_session, init_db
from argus_ai.logging_config import set_request_id_context
from argus_ai.orchestrator.orchestrator import AnalysisOrchestrator
from argus_ai.policy.loader import get_active_policy
from argus_ai.policy.schema import PolicyConfig

logger = logging.getLogger("argus_ai.api")
API_KEY_HEADER = "X-ARGUS-API-Key"
ADMIN_KEY_HEADER = "X-ARGUS-Admin-Key"


def _model_to_summary(m: EventModel) -> EventSummaryResponse:
    decision = m.policy_decision.policy_decision if m.policy_decision else None
    enforce = m.enforcement_result.enforcement_status if m.enforcement_result else None
    risk_score = m.policy_decision.risk_score if m.policy_decision else None
    risk_level = m.policy_decision.risk_level if m.policy_decision else None
    findings_count = len(m.findings) if m.findings else 0
    return EventSummaryResponse(
        event_id=m.event_id,
        correlation_id=m.correlation_id,
        schema_version=m.schema_version,
        timestamp_utc=m.timestamp_utc.isoformat(),
        source_type=m.source_type,
        method=m.method,
        scheme=m.scheme,
        destination_host=m.destination_host,
        destination_port=m.destination_port,
        sanitized_path=m.sanitized_path,
        content_type=m.content_type,
        content_length=m.content_length,
        inspection_status=m.inspection_status,
        extraction_status=m.extraction_status,
        pseudonymous_session_id=m.pseudonymous_session_id,
        content_fingerprint=m.content_fingerprint,
        policy_decision=decision,
        enforcement_status=enforce,
        risk_score=risk_score,
        risk_level=risk_level,
        findings_count=findings_count,
    )


def _model_to_detail(m: EventModel) -> EventDetailResponse:
    summary = _model_to_summary(m)
    policy_detail = None
    if m.policy_decision:
        policy_detail = PolicyDecisionDetail(
            decision_id=m.policy_decision.decision_id,
            policy_decision=m.policy_decision.policy_decision,
            risk_score=m.policy_decision.risk_score,
            risk_level=m.policy_decision.risk_level,
            matched_rule_ids=m.policy_decision.matched_rule_ids or [],
            reason_codes=m.policy_decision.reason_codes or [],
            analysis_complete=m.policy_decision.analysis_complete,
            explanation=m.policy_decision.explanation,
            policy_version=m.policy_decision.policy_version,
            decided_at=m.policy_decision.decided_at.isoformat(),
        )

    enforce_detail = None
    if m.enforcement_result:
        enforce_detail = EnforcementResultDetail(
            result_id=m.enforcement_result.result_id,
            policy_decision=m.enforcement_result.policy_decision,
            enforcement_status=m.enforcement_result.enforcement_status,
            enforcement_action=m.enforcement_result.enforcement_action,
            enforcement_error_code=m.enforcement_result.enforcement_error_code,
            proxy_response_status=m.enforcement_result.proxy_response_status,
            destination_test_receipt_id=m.enforcement_result.destination_test_receipt_id,
            enforced_at=m.enforcement_result.enforced_at.isoformat(),
            is_failure_policy=m.enforcement_result.is_failure_policy,
            failure_reason=m.enforcement_result.failure_reason,
        )

    agent_runs = [
        AgentRunDetail(
            run_id=ar.run_id,
            agent_name=ar.agent_name,
            status=ar.status,
            schema_version=ar.schema_version,
            started_at=ar.started_at.isoformat(),
            completed_at=ar.completed_at.isoformat(),
            latency_ms=ar.latency_ms,
            reason_codes=ar.reason_codes or [],
            limitations=ar.limitations or [],
            error_code=ar.error_code,
        )
        for ar in (m.agent_runs or [])
    ]

    findings = [
        FindingDetail(
            finding_id=f.finding_id,
            agent_run_id=f.agent_run_id,
            detector_name=f.detector_name,
            rule_id=f.rule_id,
            detector_version=f.detector_version,
            category=f.category,
            confidence=f.confidence,
            severity=f.severity,
            redacted_evidence=f.redacted_evidence,
            start_offset=f.start_offset,
            end_offset=f.end_offset,
            metadata=f.metadata_json or {},
        )
        for f in (m.findings or [])
    ]

    return EventDetailResponse(
        event_id=summary.event_id,
        correlation_id=summary.correlation_id,
        schema_version=summary.schema_version,
        timestamp_utc=summary.timestamp_utc,
        source_type=summary.source_type,
        method=summary.method,
        scheme=summary.scheme,
        destination_host=summary.destination_host,
        destination_port=summary.destination_port,
        sanitized_path=summary.sanitized_path,
        content_type=summary.content_type,
        content_length=summary.content_length,
        inspection_status=summary.inspection_status,
        extraction_status=summary.extraction_status,
        pseudonymous_session_id=summary.pseudonymous_session_id,
        content_fingerprint=summary.content_fingerprint,
        metadata=m.metadata_json or {},
        policy_decision=policy_detail,
        enforcement_result=enforce_detail,
        agent_runs=agent_runs,
        findings=findings,
    )


def create_analysis_app(
    settings: Settings | None = None,
    orchestrator: AnalysisOrchestrator | None = None,
    policy: PolicyConfig | None = None,
    audit_service: AuditService | None = None,
) -> FastAPI:
    """Create and configure the Analysis and Audit API application."""
    cfg = settings or get_settings()
    pol = policy or get_active_policy()
    orch = orchestrator or AnalysisOrchestrator(policy=pol, settings=cfg)
    audit = audit_service or AuditService(settings=cfg)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        if cfg.audit_db_enabled:
            try:
                init_db()
                logger.info("Initialized audit database tables.")
            except Exception as err:
                logger.warning("Could not auto-initialize DB tables on startup: %s", err)
        yield
        orch.shutdown()

    app = FastAPI(
        title="ARGUS AI — Analysis & Audit Service",
        description="Core analysis service, multi-agent orchestration, and audit event query API.",
        version="0.3.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.orchestrator = orch
    app.state.policy = pol
    app.state.audit_service = audit

    if cfg.cors_allowed_origins:
        from fastapi.middleware.cors import CORSMiddleware

        app.add_middleware(
            CORSMiddleware,
            allow_origins=cfg.cors_allowed_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    def verify_admin_key(
        x_argus_admin_key: str | None = Header(default=None, alias=ADMIN_KEY_HEADER),
    ) -> str:
        """Verify dedicated Admin API key per Owner Decision D9."""
        expected_key = cfg.admin_api_key.get_secret_value()
        if not x_argus_admin_key or x_argus_admin_key != expected_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized: invalid or missing Admin API key.",
            )
        return x_argus_admin_key

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Sanitized validation error handler that prevents raw payload exposure."""
        sanitized_errors = []
        for err in exc.errors():
            sanitized_errors.append(
                {
                    "type": err.get("type"),
                    "loc": err.get("loc"),
                    "msg": err.get("msg"),
                }
            )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "detail": "Request validation failed.",
                "errors": sanitized_errors,
            },
        )

    @app.get("/health", tags=["Monitoring"])
    async def health_check() -> dict[str, Any]:
        """Liveness health check endpoint."""
        return {
            "status": "healthy",
            "service": "analysis_api",
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.get("/health/ready", tags=["Monitoring"])
    async def readiness_check() -> dict[str, Any]:
        """Readiness check endpoint."""
        return {
            "status": "ready",
            "service": "analysis_api",
            "environment": cfg.environment,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    @app.post("/api/v1/analyze", response_model=AnalysisResponse, tags=["Analysis"])
    async def analyze_event(
        request_body: AnalysisRequest,
        x_argus_api_key: str | None = Header(default=None, alias=API_KEY_HEADER),
    ) -> AnalysisResponse:
        """Authenticated analysis endpoint.

        Validates normalized event, checks size limits, executes multi-agent orchestration
        pipeline and deterministic decision engine, and persists event to audit DB.
        """
        # Step 1: Shared-Secret Authentication
        expected_key = cfg.api_key.get_secret_value()
        if not x_argus_api_key or x_argus_api_key != expected_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized: invalid or missing API key.",
            )

        event = request_body.event
        set_request_id_context(event.correlation_id)

        # Step 2: Request Size Limits Check
        max_bytes = cfg.max_request_body_bytes
        if (
            event.content_length > max_bytes
            and event.inspection_status != InspectionStatus.BODY_TOO_LARGE
        ):
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=(
                    f"Payload content_length ({event.content_length}) "
                    f"exceeds maximum limit ({max_bytes} bytes)."
                ),
            )
        if event.inspectable_content and len(event.inspectable_content.encode("utf-8")) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"inspectable_content exceeds maximum limit ({max_bytes} bytes).",
            )

        # Step 3: Multi-Agent Orchestration & Decision Engine Execution
        logger.info(
            "Executing multi-agent analysis for event=%s dest=%s:%s status=%s",
            event.event_id,
            event.destination_host,
            event.destination_port,
            event.inspection_status.value,
        )

        try:
            analysis_result = orch.analyze(event)
        except Exception as err:
            logger.exception("Analysis pipeline encountered unexpected fault: %s", err)
            outage_decision = pol.failure_policy.outage_decision if pol else PolicyDecision.BLOCK
            analysis_result = AnalysisResponse(
                event_id=event.event_id,
                correlation_id=event.correlation_id,
                schema_version="1.0.0",
                policy_decision=outage_decision,
                risk_score=None,
                risk_level=RiskLevel.HIGH,
                matched_rule_ids=[],
                reason_codes=[
                    "API_ORCHESTRATOR_INTERNAL_ERROR",
                    "DECISION_ROW_1_INTERNAL_ERROR",
                ],
                agent_results=[],
                inspection_status=event.inspection_status,
                analysis_complete=False,
                explanation=(
                    "Analysis pipeline encountered an internal processing error; "
                    "fail-closed decision applied."
                ),
                policy_version=pol.schema_version if pol else "1.0.0",
                detector_version="1.0.0",
                scoring_version="1.0.0",
                analysis_latency_ms=0.0,
                is_placeholder=False,
            )

        # Step 4: Audit Persistence (Phase 14) with D8 fallback
        audit.record_event(event, analysis_result)

        return analysis_result

    # ------------------------------------------------------------------
    # Event Query API Endpoints (Phase 14)
    # ------------------------------------------------------------------

    @app.get(
        "/api/v1/events",
        response_model=EventQueryResponse,
        tags=["Audit Events"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def list_events(
        limit: int = Query(default=50, ge=1, le=200, description="Page limit (max 200)"),
        offset: int = Query(default=0, ge=0, description="Page offset"),
        policy_decision: str | None = Query(
            default=None, description="Filter by policy decision (ALLOW, WARN, BLOCK, ESCALATE)"
        ),
        enforcement_status: str | None = Query(
            default=None, description="Filter by enforcement status"
        ),
        inspection_status: str | None = Query(
            default=None, description="Filter by inspection status"
        ),
        destination_host: str | None = Query(
            default=None, description="Filter by destination hostname substring"
        ),
        correlation_id: str | None = Query(default=None, description="Filter by correlation ID"),
        start_time: str | None = Query(
            default=None, description="Filter events after UTC timestamp (ISO 8601)"
        ),
        end_time: str | None = Query(
            default=None, description="Filter events before UTC timestamp (ISO 8601)"
        ),
        sort_by: str = Query(
            default="timestamp_utc",
            pattern="^(timestamp_utc|event_id|correlation_id|destination_host|inspection_status)$",
            description="Field to sort by (allowlisted)",
        ),
        sort_order: str = Query(
            default="desc",
            pattern="^(asc|desc)$",
            description="Sort direction (asc or desc)",
        ),
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> EventQueryResponse:
        """Query audited events with filtering, pagination, and SQL injection protection."""
        parsed_start = None
        if start_time:
            try:
                parsed_start = datetime.fromisoformat(start_time.replace("Z", "+00:00"))
            except ValueError as err:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid start_time format. Must be ISO 8601 string.",
                ) from err

        parsed_end = None
        if end_time:
            try:
                parsed_end = datetime.fromisoformat(end_time.replace("Z", "+00:00"))
            except ValueError as err:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid end_time format. Must be ISO 8601 string.",
                ) from err

        repo = EventRepository(db, settings=cfg)
        records, total = repo.query_events(
            limit=limit,
            offset=offset,
            policy_decision=policy_decision,
            enforcement_status=enforcement_status,
            inspection_status=inspection_status,
            destination_host=destination_host,
            correlation_id=correlation_id,
            start_time=parsed_start,
            end_time=parsed_end,
            sort_by=sort_by,
            sort_order=sort_order,
        )

        summaries = [_model_to_summary(m) for m in records]
        return EventQueryResponse(
            total=total,
            limit=limit,
            offset=offset,
            events=summaries,
        )

    @app.get(
        "/api/v1/events/{event_id}",
        response_model=EventDetailResponse,
        tags=["Audit Events"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def get_event_detail(
        event_id: str,
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> EventDetailResponse:
        """Retrieve complete auditable event detail by event ID."""
        repo = EventRepository(db, settings=cfg)
        record = repo.get_event_by_id(event_id)
        if not record:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Event with ID '{event_id}' not found.",
            )
        return _model_to_detail(record)

    @app.get(
        "/api/v1/policy",
        tags=["Policy"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def get_active_policy_config() -> dict[str, Any]:
        """Read-only view of active deterministic policy configuration."""
        return {
            "schema_version": pol.schema_version,
            "policy_version": pol.schema_version,
            "rules": [r.model_dump() for r in pol.rules],
            "failure_policy": pol.failure_policy.model_dump(),
            "destination_categories": pol.destination_categories.model_dump(),
        }

    @app.get(
        "/api/v1/admin/status",
        tags=["Administration"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def get_system_status(
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> dict[str, Any]:
        """System status including DB health, pipeline registration, and environment info."""
        event_count = 0
        if db is not None:
            try:
                repo = EventRepository(db, settings=cfg)
                _, event_count = repo.query_events(limit=1, offset=0)
            except Exception:
                event_count = 0

        return {
            "status": "operational",
            "environment": cfg.environment,
            "database_connected": db is not None,
            "audit_db_enabled": cfg.audit_db_enabled,
            "total_persisted_events": event_count,
            "registered_agents_count": orch.registry.registered_count,
            "registered_agents": [
                {
                    "name": reg.name,
                    "stage": reg.stage,
                    "is_optional": reg.is_optional,
                    "status": "configured" if reg.agent_instance is not None else "unconfigured",
                }
                for reg in orch.registry.get_all_agents()
            ],
            "timestamp_utc": datetime.now(UTC).isoformat(),
        }

    @app.post(
        "/api/v1/admin/reset",
        tags=["Administration"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def reset_test_data(
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> dict[str, str]:
        """Reset test database (D7). Allowed strictly when ENVIRONMENT=test."""
        if cfg.environment != "test":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Database reset is only permitted when ENVIRONMENT=test.",
            )
        repo = EventRepository(db, settings=cfg)
        repo.reset_test_database()
        return {"status": "reset", "message": "Test database successfully reset."}

    @app.post(
        "/api/v1/admin/purge",
        response_model=RetentionPurgeResponse,
        tags=["Administration"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def purge_expired_audit_data(
        req: RetentionPurgeRequest | None = None,
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> RetentionPurgeResponse:
        """Purge records older than specified retention period (D7)."""
        repo = EventRepository(db, settings=cfg)
        purge_days = req.retention_days if req else cfg.db_retention_days
        deleted = repo.purge_expired_records(days=purge_days)
        return RetentionPurgeResponse(
            status="purged",
            deleted_count=deleted,
            retention_days=purge_days,
        )

    @app.post(
        "/api/v1/admin/import-enforcement-log",
        tags=["Administration"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def import_legacy_log() -> dict[str, Any]:
        """Import legacy Phase 11 JSONL records into audit database without losing correlation."""
        count = audit.import_enforcement_jsonl()
        return {"status": "imported", "count": count}

    @app.get(
        "/api/v1/admin/behavior/{session_id}",
        response_model=BehaviorSummaryResponse,
        tags=["Administration"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def get_session_behavior(
        session_id: str,
        window_seconds: int = Query(default=3600, ge=60, le=86400),
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> BehaviorSummaryResponse:
        """Query aggregated behavioral metrics for a session.

        Restricted to administrators and audited.
        """
        is_valid, err_reason = validate_pseudonymous_session_id(session_id)
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Invalid pseudonymous session ID ({err_reason}). "
                    "Must be 8-64 characters and contain zero PII."
                ),
            )

        # Mandatory audit trail for user/session history access
        logger.info("AUDIT: Admin access to behavioral history for session_id='%s'", session_id)

        repo = EventRepository(db, settings=cfg)
        summary = repo.get_session_behavior_summary(
            session_id=session_id,
            window_seconds=window_seconds,
            reference_time=datetime.now(UTC),
        )

        min_req = cfg.behavior_min_events_for_baseline
        total_hist = summary["total_history_events"]
        is_sufficient = total_hist >= min_req

        active_signals: list[str] = []
        limitations: list[str] = [
            f"Deterministic aggregation over {window_seconds}s window.",
            "Aggregated event metadata only; inspectable content excluded.",
            "Restricted administrator access (audited).",
        ]

        if not is_sufficient:
            limitations.append(
                f"Insufficient historical events (observed {total_hist} < required {min_req}); "
                "missing history is not treated as normal."
            )
        else:
            if summary["sensitive_events_count"] >= cfg.behavior_sensitive_threshold:
                active_signals.append(SIG_SENSITIVE_ATTEMPTS)
            if summary["blocked_events_count"] >= cfg.behavior_blocked_threshold:
                active_signals.append(SIG_BLOCKED_ATTEMPTS)
            if summary["restricted_dest_count"] >= cfg.behavior_restricted_dest_threshold:
                active_signals.append(SIG_RESTRICTED_DEST)
            freq_thresh = cfg.behavior_baseline_rate_per_window * cfg.behavior_freq_deviation_factor
            if summary["total_window_events"] >= freq_thresh:
                active_signals.append(SIG_FREQ_DEVIATION)

        return BehaviorSummaryResponse(
            session_id=session_id,
            window_seconds=window_seconds,
            window_start_utc=summary["window_start_utc"],
            window_end_utc=summary["window_end_utc"],
            total_window_events=summary["total_window_events"],
            total_history_events=total_hist,
            sensitive_events_count=summary["sensitive_events_count"],
            blocked_events_count=summary["blocked_events_count"],
            restricted_dest_count=summary["restricted_dest_count"],
            min_events_required=min_req,
            is_sufficient_history=is_sufficient,
            active_signals=active_signals,
            limitations=limitations,
        )

    return app


# Default module-level instance
app = create_analysis_app()
