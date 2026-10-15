import logging
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from argus_ai.config import Settings, get_settings
from argus_ai.core.decisions import InspectionStatus, PolicyDecision, RiskLevel
from argus_ai.core.policy_types import AnalysisRequest, AnalysisResponse
from argus_ai.logging_config import set_request_id_context
from argus_ai.orchestrator.orchestrator import AnalysisOrchestrator
from argus_ai.policy.loader import get_active_policy
from argus_ai.policy.schema import PolicyConfig

logger = logging.getLogger("argus_ai.api")
API_KEY_HEADER = "X-ARGUS-API-Key"


def create_analysis_app(
    settings: Settings | None = None,
    orchestrator: AnalysisOrchestrator | None = None,
    policy: PolicyConfig | None = None,
) -> FastAPI:
    """Create and configure the Analysis API application."""
    cfg = settings or get_settings()
    pol = policy or get_active_policy()
    orch = orchestrator or AnalysisOrchestrator(policy=pol, settings=cfg)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        yield
        orch.shutdown()

    app = FastAPI(
        title="ARGUS AI — Analysis Service",
        description="Core analysis service and multi-agent orchestration API.",
        version="0.2.0",
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.orchestrator = orch
    app.state.policy = pol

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
        pipeline and deterministic decision engine, and returns evidence-grounded response.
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
            return orch.analyze(event)
        except Exception as err:
            logger.exception("Analysis pipeline encountered unexpected fault: %s", err)
            outage_decision = pol.failure_policy.outage_decision if pol else PolicyDecision.BLOCK
            return AnalysisResponse(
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

    return app


# Default module-level instance
app = create_analysis_app()
