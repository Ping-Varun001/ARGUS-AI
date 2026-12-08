"""FastAPI Analysis and Audit Query Service for ARGUS AI (Phases 3–14).

Exposes:
- POST /api/v1/analyze: Core multi-agent orchestration and deterministic policy evaluation.
- GET /api/v1/events: Authenticated, paginated, filtered, injection-protected audit events.
- GET /api/v1/events/{event_id}: Complete auditable event detail with linked evidence.
- POST /api/v1/admin/reset: Test database reset (D7, enabled only when ENVIRONMENT=test).
- POST /api/v1/admin/purge: Audit data retention cleanup (D7).
- POST /api/v1/admin/import-enforcement-log: Imports JSONL enforcement log into database.
"""

import asyncio
import base64
import json
import logging
import re
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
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
    GatewayFileSubmitRequest,
    GatewayHealthResponse,
    GatewaySubmitRequest,
    GatewaySubmitResponse,
    PolicyActivateRequest,
    PolicyAuditLogListResponse,
    PolicyAuditLogResponse,
    PolicyDecisionDetail,
    PolicyRollbackRequest,
    PolicyValidationResponse,
    PolicyVersionSummaryResponse,
    RetentionPurgeRequest,
    RetentionPurgeResponse,
)
from argus_ai.config import Settings, get_settings
from argus_ai.core.decisions import InspectionStatus, PolicyDecision, RiskLevel
from argus_ai.core.policy_types import AnalysisRequest, AnalysisResponse
from argus_ai.db.audit_service import AuditService
from argus_ai.db.models import EventModel
from argus_ai.db.repository import EventRepository
from argus_ai.db.session import get_db_session, get_engine, init_db
from argus_ai.logging_config import set_request_id_context
from argus_ai.orchestrator.orchestrator import AnalysisOrchestrator
from argus_ai.policy.loader import (
    PolicyLoadError,
    get_active_policy,
    load_policy_from_dict,
    load_policy_from_json,
)
from argus_ai.policy.schema import (
    MandatorySafeguardError,
    PolicyConfig,
    validate_mandatory_safeguards,
)

logger = logging.getLogger("argus_ai.api")
_HOSTNAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}[a-zA-Z0-9]?$")


async def _probe_http_health(url: str) -> tuple[bool, str | None]:
    """Probe an HTTP health endpoint with a short bounded timeout."""
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(0.6)) as client:
            resp = await client.get(url)
        if resp.status_code == 200:
            return True, None
        return False, f"HTTP {resp.status_code}"
    except Exception as exc:
        return False, type(exc).__name__


def _validate_gateway_target(destination_host: str, path: str) -> tuple[str, str]:
    """Validate and normalize target host and path to prevent SSRF or URL injection."""
    clean_host = destination_host.strip().lower()
    if not _HOSTNAME_RE.match(clean_host) or ".." in clean_host:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid destination_host format.",
        )

    clean_path = path.strip()
    if not clean_path.startswith("/"):
        clean_path = "/" + clean_path
    if not (clean_path.startswith("/destination/") or clean_path.startswith("/static/")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Gateway target path must begin with '/destination/' or '/static/'.",
        )
    return clean_host, clean_path
API_KEY_HEADER = "X-ARGUS-API-Key"
ADMIN_KEY_HEADER = "X-ARGUS-Admin-Key"
ADMIN_ROLE_HEADER = "X-ARGUS-Admin-Role"
ADMIN_ACTOR_HEADER = "X-ARGUS-Actor"


class AdminIdentity(BaseModel):
    """Authenticated administrator identity with role per D9 / Phase 18."""

    authenticated: bool
    role: str = "admin"  # "admin", "auditor", "viewer"
    actor: str = "admin-user"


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
                # Ensure baseline policy version is seeded if DB is empty
                with Session(get_engine(cfg.database_url)) as session:
                    repo = EventRepository(session, settings=cfg)
                    active_ver = repo.get_active_policy_version()
                    if active_ver is None:
                        repo.create_policy_version(
                            policy=pol,
                            actor="system",
                            role="admin",
                            description="Baseline security policy (v1.0.0)",
                        )
                        repo.activate_policy_version(
                            version_string=pol.policy_version,
                            actor="system",
                            role="admin",
                            reason="System initialization: activating baseline policy",
                        )
                    else:
                        db_pol = load_policy_from_json(
                            active_ver.policy_yaml, enforce_safeguards=True
                        )
                        app_instance.state.policy = db_pol
                        orch.set_policy(db_pol)
            except Exception as err:
                logger.warning("Could not auto-initialize DB tables or policy: %s", err)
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
        x_argus_admin_role: str | None = Header(default=None, alias=ADMIN_ROLE_HEADER),
        x_argus_actor: str | None = Header(default=None, alias=ADMIN_ACTOR_HEADER),
    ) -> AdminIdentity:
        """Verify dedicated Admin API key per Owner Decision D9 with multi-role support."""
        expected_key = cfg.admin_api_key.get_secret_value()
        if not x_argus_admin_key or x_argus_admin_key != expected_key:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Unauthorized: invalid or missing Admin API key.",
            )
        role = (x_argus_admin_role or "admin").strip().lower()
        if role not in ("admin", "auditor", "viewer"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Invalid administrator role '{role}'. Permitted roles: admin, auditor, viewer."
                ),
            )
        actor = (x_argus_actor or "admin-user").strip()
        return AdminIdentity(authenticated=True, role=role, actor=actor)

    def require_admin_mutation_role(
        identity: Annotated[AdminIdentity, Depends(verify_admin_key)],
    ) -> AdminIdentity:
        """Enforce that mutations require the 'admin' role (rejects 'viewer' and 'auditor')."""
        if identity.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Forbidden: role '{identity.role}' is not authorized to modify policies. "
                    "Requires 'admin' role."
                ),
            )
        return identity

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

    # =========================================================================
    # Phase 18: Policy Management, Versioning, Explicit Activation & Audit
    # =========================================================================

    @app.get(
        "/api/v1/policy",
        tags=["Policy"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def get_active_policy_config() -> dict[str, Any]:
        """Read-only view of active deterministic policy configuration."""
        active_pol = app.state.policy
        return {
            "schema_version": active_pol.schema_version,
            "policy_version": getattr(active_pol, "policy_version", active_pol.schema_version),
            "policy_id": active_pol.policy_id,
            "description": active_pol.description,
            "rules": [r.model_dump(mode="json") for r in active_pol.rules],
            "failure_policy": active_pol.failure_policy.model_dump(mode="json"),
            "destination_categories": active_pol.destination_categories.model_dump(mode="json"),
            "inspection_policy": active_pol.inspection_policy.model_dump(mode="json"),
            "precedence_table": active_pol.precedence_table.model_dump(mode="json"),
            "risk_thresholds": active_pol.risk_thresholds.model_dump(mode="json"),
            "is_active": True,
            "created_by": getattr(active_pol, "created_by", "system"),
            "created_at": getattr(active_pol, "created_at", datetime.now(UTC)).isoformat()
            if isinstance(getattr(active_pol, "created_at", None), datetime)
            else str(getattr(active_pol, "created_at", "")),
        }

    @app.get(
        "/api/v1/policy/versions",
        tags=["Policy"],
        dependencies=[Depends(verify_admin_key)],
        response_model=list[PolicyVersionSummaryResponse],
    )
    async def list_policy_versions(
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> list[PolicyVersionSummaryResponse]:
        """List all stored policy versions and their activation status."""
        if db is not None:
            repo = EventRepository(db, settings=cfg)
            versions = repo.list_policy_versions()
            return [
                PolicyVersionSummaryResponse(
                    version_string=v.version_string,
                    is_active=v.is_active,
                    description=v.description,
                    created_by=v.created_by,
                    created_at_utc=v.created_at.isoformat(),
                    activated_at_utc=v.activated_at.isoformat() if v.activated_at else None,
                )
                for v in versions
            ]

        # In-memory fallback
        cur = app.state.policy
        return [
            PolicyVersionSummaryResponse(
                version_string=getattr(cur, "policy_version", "1.0.0"),
                is_active=True,
                description=cur.description,
                created_by=getattr(cur, "created_by", "system"),
                created_at_utc=getattr(cur, "created_at", datetime.now(UTC)).isoformat(),
                activated_at_utc=datetime.now(UTC).isoformat(),
            )
        ]

    @app.get(
        "/api/v1/policy/versions/{version_string}",
        tags=["Policy"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def get_policy_version_detail(
        version_string: str,
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> dict[str, Any]:
        """Retrieve full validated policy configuration for a specific version."""
        if db is not None:
            repo = EventRepository(db, settings=cfg)
            v = repo.get_policy_version(version_string)
            if not v:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Policy version '{version_string}' not found.",
                )
            parsed = load_policy_from_json(v.policy_yaml, enforce_safeguards=False)
            data = parsed.model_dump(mode="json")
            data["is_active"] = v.is_active
            data["created_at"] = v.created_at.isoformat()
            data["activated_at"] = v.activated_at.isoformat() if v.activated_at else None
            return data

        cur = app.state.policy
        if getattr(cur, "policy_version", "1.0.0") == version_string:
            data = cur.model_dump(mode="json")
            data["is_active"] = True
            return data
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Policy version '{version_string}' not found.",
        )

    @app.post(
        "/api/v1/policy/versions",
        tags=["Policy"],
        status_code=status.HTTP_201_CREATED,
    )
    async def create_policy_version(
        raw_policy: dict[str, Any],
        identity: Annotated[AdminIdentity, Depends(require_admin_mutation_role)],
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> dict[str, Any]:
        """Create and draft a new policy version (is_active=False).

        Enforces:
        - Server-side authorization (admin role required).
        - Mandatory safeguards validation.
        - Declarative rules and condition operators only.
        - Immutable audit entry.
        """
        try:
            new_policy = load_policy_from_dict(raw_policy, enforce_safeguards=True)
        except (PolicyLoadError, MandatorySafeguardError, ValueError) as err:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Policy validation failed: {err}",
            ) from err

        if db is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database is not enabled; policy versions cannot be persisted.",
            )

        repo = EventRepository(db, settings=cfg)
        existing = repo.get_policy_version(new_policy.policy_version)
        if existing is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Policy version '{new_policy.policy_version}' already exists. "
                    "Version strings must be unique."
                ),
            )

        v_model = repo.create_policy_version(
            policy=new_policy,
            actor=identity.actor,
            role=identity.role,
            description=new_policy.description,
        )
        return {
            "status": "created",
            "version_string": v_model.version_string,
            "is_active": False,
            "created_by": v_model.created_by,
            "created_at_utc": v_model.created_at.isoformat(),
        }

    @app.post(
        "/api/v1/policy/versions/{version_string}/activate",
        tags=["Policy"],
    )
    async def activate_policy_version(
        version_string: str,
        request_body: PolicyActivateRequest,
        identity: Annotated[AdminIdentity, Depends(require_admin_mutation_role)],
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> dict[str, Any]:
        """Explicitly activate a policy version into the live runtime gateway.

        Enforces:
        - Server-side authorization (admin role required).
        - Mandatory safeguards check before activation.
        - Immutable audit entry with before/after version, reason, and diff.
        - Hot-swap of runtime gateway policy.
        """
        if db is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database is not enabled; cannot activate policy.",
            )

        repo = EventRepository(db, settings=cfg)
        v = repo.get_policy_version(version_string)
        if not v:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Policy version '{version_string}' not found.",
            )

        actor_name = request_body.actor or identity.actor
        try:
            target_model, target_policy, audit_entry = repo.activate_policy_version(
                version_string=version_string,
                actor=actor_name,
                role=identity.role,
                reason=request_body.reason,
            )
        except (MandatorySafeguardError, PolicyLoadError) as err:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Cannot activate policy: mandatory safeguards violated: {err}",
            ) from err

        # Hot-swap runtime orchestrator and app state policy
        app.state.policy = target_policy
        orch.set_policy(target_policy)

        return {
            "status": "activated",
            "version_string": target_model.version_string,
            "is_active": True,
            "activated_at_utc": target_model.activated_at.isoformat()
            if target_model.activated_at
            else None,
            "audit_id": audit_entry.id,
            "diff_summary": json.loads(audit_entry.diff_summary),
        }

    @app.post(
        "/api/v1/policy/rollback",
        tags=["Policy"],
    )
    async def rollback_policy(
        request_body: PolicyRollbackRequest,
        identity: Annotated[AdminIdentity, Depends(require_admin_mutation_role)],
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> dict[str, Any]:
        """Rollback active policy to an earlier version with immutable audit entry."""
        if db is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database is not enabled; cannot rollback policy.",
            )

        repo = EventRepository(db, settings=cfg)
        v = repo.get_policy_version(request_body.target_version)
        if not v:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=(
                    f"Target policy version '{request_body.target_version}' not found for rollback."
                ),
            )

        actor_name = request_body.actor or identity.actor
        try:
            target_model, target_policy, audit_entry = repo.rollback_policy(
                target_version=request_body.target_version,
                actor=actor_name,
                role=identity.role,
                reason=request_body.reason,
            )
        except (MandatorySafeguardError, PolicyLoadError) as err:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Cannot rollback policy: mandatory safeguards violated: {err}",
            ) from err

        # Hot-swap runtime orchestrator and app state policy
        app.state.policy = target_policy
        orch.set_policy(target_policy)

        return {
            "status": "rolled_back",
            "version_string": target_model.version_string,
            "is_active": True,
            "activated_at_utc": target_model.activated_at.isoformat()
            if target_model.activated_at
            else None,
            "audit_id": audit_entry.id,
            "diff_summary": json.loads(audit_entry.diff_summary),
        }

    @app.get(
        "/api/v1/policy/audit",
        tags=["Policy"],
        dependencies=[Depends(verify_admin_key)],
        response_model=PolicyAuditLogListResponse,
    )
    async def get_policy_audit_logs(
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> PolicyAuditLogListResponse:
        """Retrieve paginated immutable audit logs of policy activations, edits, and rollbacks."""
        if db is not None:
            repo = EventRepository(db, settings=cfg)
            items, total = repo.get_policy_audit_logs(limit=limit, offset=offset)
            entries = []
            for item in items:
                try:
                    diff_data = json.loads(item.diff_summary)
                except Exception:
                    diff_data = {"raw": item.diff_summary}
                entries.append(
                    PolicyAuditLogResponse(
                        id=item.id,
                        action=item.action,
                        actor=item.actor,
                        role=item.role,
                        timestamp_utc=item.timestamp_utc.isoformat(),
                        before_version=item.before_version,
                        after_version=item.after_version,
                        diff_summary=diff_data,
                        reason=item.reason,
                    )
                )
            return PolicyAuditLogListResponse(items=entries, total=total)

        return PolicyAuditLogListResponse(items=[], total=0)

    @app.post(
        "/api/v1/policy/validate",
        tags=["Policy"],
        dependencies=[Depends(verify_admin_key)],
        response_model=PolicyValidationResponse,
    )
    async def validate_policy_candidate(
        candidate: dict[str, Any],
    ) -> PolicyValidationResponse:
        """Dry-run validate a candidate policy schema and mandatory safeguards."""
        try:
            parsed = load_policy_from_dict(candidate, enforce_safeguards=False)
        except Exception as err:
            return PolicyValidationResponse(
                valid=False,
                safeguards_intact=False,
                issues=[f"Schema validation error: {err}"],
            )

        try:
            validate_mandatory_safeguards(parsed)
        except MandatorySafeguardError as err:
            return PolicyValidationResponse(
                valid=True,
                safeguards_intact=False,
                issues=[f"Mandatory safeguard violation: {err}"],
            )

        return PolicyValidationResponse(
            valid=True,
            safeguards_intact=True,
            issues=[],
        )

    async def _dispatch_via_gateway(
        *,
        db: Session | None,
        request_id: str | None,
        session_id: str | None,
        destination_host: str,
        path: str,
        method: str,
        headers: dict[str, str],
        content: bytes | None = None,
        files: dict[str, Any] | None = None,
    ) -> GatewaySubmitResponse:
        """Send an HTTP request from a web client strictly through the mitmproxy gateway."""
        clean_host, clean_path = _validate_gateway_target(destination_host, path)
        clean_method = method.strip().upper()
        if clean_method not in ("GET", "POST"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Gateway submission method must be GET or POST.",
            )

        correlation_id = (
            request_id.strip()
            if request_id and request_id.strip()
            else f"web-{uuid.uuid4().hex[:10]}"
        )
        proxy_url = f"http://{cfg.proxy_host}:{cfg.proxy_port}"
        target_url = f"http://{clean_host}:{cfg.destination_port}{clean_path}"

        req_headers = dict(headers)
        req_headers[cfg.request_id_header] = correlation_id
        if session_id and session_id.strip():
            req_headers[cfg.session_id_header] = session_id.strip()
        if clean_host not in ("127.0.0.1", "localhost"):
            req_headers["X-ARGUS-Route-Simulator"] = "true"

        timeout = httpx.Timeout(max(cfg.analysis_timeout_seconds + 3.0, 10.0))
        try:
            async with httpx.AsyncClient(proxy=proxy_url, timeout=timeout) as client:
                if files is not None:
                    proxy_resp = await client.post(
                        target_url, headers=req_headers, files=files
                    )
                elif clean_method == "GET":
                    proxy_resp = await client.get(target_url, headers=req_headers)
                else:
                    proxy_resp = await client.post(
                        target_url, headers=req_headers, content=content or b""
                    )
        except (
            httpx.ConnectError,
            httpx.ProxyError,
            httpx.ConnectTimeout,
            httpx.TimeoutException,
        ) as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    f"ARGUS mitmproxy Gateway at {proxy_url} is unavailable "
                    f"({type(exc).__name__}). Ensure the proxy gateway process is running."
                ),
            ) from exc

        proxy_json: dict[str, Any] = {}
        try:
            parsed_body = proxy_resp.json()
            if isinstance(parsed_body, dict):
                proxy_json = parsed_body
        except Exception:
            proxy_json = {}

        # Verify independent Destination Simulator receipt log
        receipt_status = "unknown"
        receipt_sha256: str | None = None
        receipt_bytes: int | None = None
        receipt_url = (
            f"http://{cfg.destination_host}:{cfg.destination_port}"
            f"/destination/receipts/{correlation_id}"
        )
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(1.5)) as dest_client:
                rec_resp = await dest_client.get(receipt_url)
            if rec_resp.status_code == 200:
                rec_data = rec_resp.json()
                receipt_status = "received"
                receipt_sha256 = rec_data.get("payload_sha256")
                receipt_bytes = rec_data.get("payload_size_bytes")
            elif rec_resp.status_code == 404:
                receipt_status = "confirmed_absent"
            else:
                receipt_status = f"http_{rec_resp.status_code}"
        except Exception:
            receipt_status = "destination_unreachable"

        # Query persisted audit record for authoritative tripartite statuses
        event_id: str | None = None
        policy_decision: str | None = proxy_json.get("policy_decision")
        inspection_status: str | None = None
        enforcement_status: str | None = None
        risk_score: float | None = None
        risk_level: str | None = None
        matched_rule_ids: list[str] = list(proxy_json.get("rule_ids") or [])
        reason_codes: list[str] = list(proxy_json.get("reason_codes") or [])
        explanation: str | None = proxy_json.get("detail")

        if db is not None:
            try:
                repo = EventRepository(db, settings=cfg)
                ev = repo.get_event_by_correlation_id(correlation_id)
                if ev is not None:
                    event_id = ev.event_id
                    inspection_status = ev.inspection_status
                    if ev.policy_decision:
                        policy_decision = ev.policy_decision.policy_decision
                        risk_score = ev.policy_decision.risk_score
                        risk_level = ev.policy_decision.risk_level
                        matched_rule_ids = list(ev.policy_decision.matched_rule_ids or [])
                        reason_codes = list(ev.policy_decision.reason_codes or [])
                        explanation = ev.policy_decision.explanation
                    if ev.enforcement_result:
                        enforcement_status = ev.enforcement_result.enforcement_status
            except Exception as db_exc:
                logger.warning("Could not fetch audit detail for %s: %s", correlation_id, db_exc)

        if policy_decision is None and proxy_resp.status_code == 200:
            policy_decision = (
                "WARN" if "X-ARGUS-Warning" in proxy_resp.headers else "ALLOW"
            )
        if enforcement_status is None:
            if proxy_resp.status_code == 200:
                enforcement_status = (
                    "forwarded_with_warning"
                    if "X-ARGUS-Warning" in proxy_resp.headers
                    else "forwarded"
                )
            elif proxy_resp.status_code in (403, 503):
                enforcement_status = "blocked"

        return GatewaySubmitResponse(
            correlation_id=correlation_id,
            event_id=event_id,
            destination_host=clean_host,
            proxy_http_status=proxy_resp.status_code,
            policy_decision=policy_decision,
            inspection_status=inspection_status,
            enforcement_status=enforcement_status,
            risk_score=risk_score,
            risk_level=risk_level,
            matched_rule_ids=matched_rule_ids,
            reason_codes=reason_codes,
            explanation=explanation,
            warning_header=proxy_resp.headers.get("X-ARGUS-Warning"),
            destination_receipt_status=receipt_status,
            destination_receipt_sha256=receipt_sha256,
            destination_receipt_bytes=receipt_bytes,
            gateway_response_detail=proxy_json,
            timestamp_utc=datetime.now(UTC).isoformat(),
        )

    @app.get(
        "/api/v1/gateway/health",
        response_model=GatewayHealthResponse,
        tags=["Gateway"],
    )
    async def get_gateway_health() -> GatewayHealthResponse:
        """Check live availability of mitmproxy gateway and destination simulator."""
        gw_url = f"http://{cfg.proxy_host}:{cfg.proxy_port}/gateway/health"
        dest_url = f"http://{cfg.destination_host}:{cfg.destination_port}/destination/health"
        (gw_ok, gw_err), (dest_ok, _) = await asyncio.gather(
            _probe_http_health(gw_url),
            _probe_http_health(dest_url),
        )
        return GatewayHealthResponse(
            gateway_available=gw_ok,
            gateway_host=cfg.proxy_host,
            gateway_port=cfg.proxy_port,
            gateway_status="healthy" if gw_ok else "unavailable",
            destination_available=dest_ok,
            destination_host=cfg.destination_host,
            destination_port=cfg.destination_port,
            analysis_api_status="healthy",
            failure_policy=cfg.failure_policy,
            error_detail=gw_err,
            timestamp_utc=datetime.now(UTC).isoformat(),
        )

    @app.post(
        "/api/v1/gateway/submit",
        response_model=GatewaySubmitResponse,
        tags=["Gateway"],
    )
    async def submit_gateway_activity(
        req: GatewaySubmitRequest,
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> GatewaySubmitResponse:
        """Submit real-time user activity from the web UI through the mitmproxy gateway."""
        return await _dispatch_via_gateway(
            db=db,
            request_id=req.request_id,
            session_id=req.session_id,
            destination_host=req.destination_host,
            path=req.path,
            method=req.method,
            headers={"Content-Type": req.content_type},
            content=req.payload.encode("utf-8"),
        )

    @app.post(
        "/api/v1/gateway/submit-file",
        response_model=GatewaySubmitResponse,
        tags=["Gateway"],
    )
    async def submit_gateway_file(
        req: GatewayFileSubmitRequest,
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> GatewaySubmitResponse:
        """Submit a real-time file upload (PDF/DOCX/TXT) through the mitmproxy gateway."""
        try:
            file_bytes = base64.b64decode(req.content_base64, validate=True)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid base64 file content.",
            ) from exc

        return await _dispatch_via_gateway(
            db=db,
            request_id=req.request_id,
            session_id=req.session_id,
            destination_host=req.destination_host,
            path="/destination/synthetic",
            method="POST",
            headers={},
            files={"file": (req.filename, file_bytes, req.file_mime_type)},
        )

    @app.get(
        "/api/v1/admin/status",
        tags=["Administration"],
        dependencies=[Depends(verify_admin_key)],
    )
    async def get_system_status(
        db: Annotated[Session, Depends(get_db_session)] = None,  # type: ignore
    ) -> dict[str, Any]:
        """System status including DB health, gateway reachability, and pipeline readiness."""
        event_count = 0
        if db is not None:
            try:
                repo = EventRepository(db, settings=cfg)
                _, event_count = repo.query_events(limit=1, offset=0)
            except Exception:
                event_count = 0

        gw_url = f"http://{cfg.proxy_host}:{cfg.proxy_port}/gateway/health"
        dest_url = f"http://{cfg.destination_host}:{cfg.destination_port}/destination/health"
        (gw_ok, _), (dest_ok, _) = await asyncio.gather(
            _probe_http_health(gw_url),
            _probe_http_health(dest_url),
        )

        return {
            "status": "operational",
            "environment": cfg.environment,
            "database_connected": db is not None,
            "audit_db_enabled": cfg.audit_db_enabled,
            "total_persisted_events": event_count,
            "gateway_available": gw_ok,
            "gateway_host": cfg.proxy_host,
            "gateway_port": cfg.proxy_port,
            "destination_available": dest_ok,
            "destination_port": cfg.destination_port,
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
