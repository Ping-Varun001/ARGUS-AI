"""Unit tests for ArgusProxyAdapter enforcement and failure policy (Phase 11).

Verifies:
1. Deterministic ALLOW: safe request permitted to proceed upstream.
2. Deterministic BLOCK: refused before upstream connection with HTTP 403.
3. Deterministic WARN: forwarded with warning (X-ARGUS-Warning header and metadata).
4. Deterministic ESCALATE: held before upstream connection with HTTP 403.
5. Fail-closed on API outage: HTTP 503 refusal, logged as failure policy.
6. Fail-open on API outage: forwarded, logged as failure policy.
7. Fail-closed on API timeout: HTTP 503 refusal, logged as timeout error.
8. Invalid API response: never silently becomes ALLOW.
9. Auth failure on API call: refused under fail-closed.
10. Enforcement log entry created for every in-scope request.
"""

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from mitmproxy import http

from argus_ai.config import Settings
from argus_ai.core.decisions import (
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.policy_types import AnalysisResponse
from argus_ai.proxy.addon import ArgusProxyAdapter
from argus_ai.proxy.enforcement_logger import EnforcementLogger


def _make_mock_flow(
    method: str = "POST",
    host: str = "approved.corp.local",
    port: int = 80,
    path: str = "/api/v1/resource",
    request_id: str = "corr-unit-test-100",
    content: bytes = b"sample request content",
) -> http.HTTPFlow:
    """Create a mock mitmproxy HTTPFlow."""
    flow = MagicMock(spec=http.HTTPFlow)
    flow.metadata = {}
    flow.response = None
    flow.error = None

    req = MagicMock(spec=http.Request)
    req.method = method
    req.scheme = "http"
    req.host = host
    req.port = port
    req.path = path
    req.headers = {"X-ARGUS-Request-ID": request_id, "content-type": "text/plain"}
    req.content = content
    req.url = f"http://{host}:{port}{path}"

    flow.request = req
    flow.client_conn = MagicMock()
    flow.client_conn.peername = ("127.0.0.1", 54321)
    return flow


def _make_mock_analysis_response(
    decision: PolicyDecision,
    correlation_id: str = "corr-unit-test-100",
    rule_ids: list[str] | None = None,
    reason_codes: list[str] | None = None,
) -> AnalysisResponse:
    """Create a mock AnalysisResponse."""
    return AnalysisResponse(
        event_id=f"evt-{correlation_id}",
        correlation_id=correlation_id,
        schema_version="1.0",
        policy_decision=decision,
        risk_score=0.0 if decision == PolicyDecision.ALLOW else 85.0,
        risk_level=RiskLevel.LOW if decision == PolicyDecision.ALLOW else RiskLevel.HIGH,
        matched_rule_ids=rule_ids or [],
        reason_codes=reason_codes or ["UNIT_TEST_REASON"],
        agent_results=[],
        inspection_status=InspectionStatus.INSPECTED,
        analysis_complete=True,
        explanation=f"Unit test decision: {decision.value}",
        policy_version="1.0",
        detector_version="1.0",
        scoring_version="1.0",
        analysis_latency_ms=1.5,
        is_placeholder=False,
    )


@pytest.fixture
def temp_logger(tmp_path: Path) -> EnforcementLogger:
    """Fixture providing EnforcementLogger backed by tmp file."""
    return EnforcementLogger(log_path=tmp_path / "enforcement.jsonl")


@pytest.mark.asyncio
async def test_enforcement_allow_forwards(temp_logger: EnforcementLogger):
    """Verify ALLOW decision permits flow to proceed upstream without interception."""
    settings = Settings(failure_policy="fail_closed")
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    analysis_resp = _make_mock_analysis_response(
        decision=PolicyDecision.ALLOW,
        correlation_id="corr-allow-01",
        rule_ids=["RULE-ALLOW-DEFAULT"],
    )
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = analysis_resp.model_dump(mode="json")
    mock_client.post.return_value = mock_resp

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-allow-01")
    await adapter.request(flow)

    assert flow.response is None  # Allowed to forward upstream
    assert adapter.requests_blocked == 0

    entry = temp_logger.get_by_correlation_id("corr-allow-01")
    assert entry is not None
    assert entry["policy_decision"] == "ALLOW"
    assert entry["enforcement_status"] == "forwarded"
    assert entry["enforcement_action"] == "forwarded_allowed"
    assert entry["is_failure_policy"] is False


@pytest.mark.asyncio
async def test_enforcement_block_refuses_before_upstream(temp_logger: EnforcementLogger):
    """Verify BLOCK decision intercepts flow, returns 403, and prevents upstream forwarding."""
    settings = Settings(failure_policy="fail_closed")
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    analysis_resp = _make_mock_analysis_response(
        decision=PolicyDecision.BLOCK,
        correlation_id="corr-block-01",
        rule_ids=["RULE-PROHIBITED-DEST"],
        reason_codes=["PROHIBITED_DESTINATION_MATCHED"],
    )
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = analysis_resp.model_dump(mode="json")
    mock_client.post.return_value = mock_resp

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-block-01")
    await adapter.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    assert adapter.requests_blocked == 1

    body = json.loads(flow.response.content.decode("utf-8"))
    assert body["policy_decision"] == "BLOCK"
    assert body["rule_ids"] == ["RULE-PROHIBITED-DEST"]
    assert body["correlation_id"] == "corr-block-01"

    entry = temp_logger.get_by_correlation_id("corr-block-01")
    assert entry is not None
    assert entry["policy_decision"] == "BLOCK"
    assert entry["enforcement_status"] == "blocked"
    assert entry["enforcement_action"] == "blocked_by_policy"
    assert entry["proxy_response_status"] == 403


@pytest.mark.asyncio
async def test_enforcement_warn_forwards_with_warning(temp_logger: EnforcementLogger):
    """Verify WARN decision forwards request with X-ARGUS-Warning header and metadata."""
    settings = Settings()
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    analysis_resp = _make_mock_analysis_response(
        decision=PolicyDecision.WARN,
        correlation_id="corr-warn-01",
        rule_ids=["RULE-WARN-SENSITIVE-IDENTIFIER"],
        reason_codes=["EMAIL_ADDRESS_DETECTED"],
    )
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = analysis_resp.model_dump(mode="json")
    mock_client.post.return_value = mock_resp

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-warn-01")
    await adapter.request(flow)

    assert flow.response is None  # Forwarded upstream
    assert adapter.requests_warned == 1
    assert "X-ARGUS-Warning" in flow.request.headers
    assert "RULE-WARN-SENSITIVE-IDENTIFIER" in flow.request.headers["X-ARGUS-Warning"]
    assert flow.metadata.get("argus_warning") is not None

    # Test response hook propagates warning to client
    flow.response = MagicMock(spec=http.Response)
    flow.response.status_code = 200
    flow.response.headers = {}
    await adapter.response(flow)
    assert "X-ARGUS-Warning" in flow.response.headers

    entry = temp_logger.get_by_correlation_id("corr-warn-01")
    assert entry is not None
    assert entry["policy_decision"] == "WARN"
    assert entry["enforcement_status"] == "forwarded_with_warning"


@pytest.mark.asyncio
async def test_enforcement_escalate_held_not_forwarded(temp_logger: EnforcementLogger):
    """Verify ESCALATE decision holds request, returns 403, and refuses forwarding."""
    settings = Settings()
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    analysis_resp = _make_mock_analysis_response(
        decision=PolicyDecision.ESCALATE,
        correlation_id="corr-escalate-01",
        rule_ids=["RULE-UNKNOWN-DEST-RESTRICTED"],
        reason_codes=["UNKNOWN_DESTINATION_HIGH_RISK"],
    )
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = analysis_resp.model_dump(mode="json")
    mock_client.post.return_value = mock_resp

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-escalate-01")
    await adapter.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 403
    assert adapter.requests_escalated == 1

    body = json.loads(flow.response.content.decode("utf-8"))
    assert body["policy_decision"] == "ESCALATE"
    assert "held for administrative review" in body["detail"].lower()

    entry = temp_logger.get_by_correlation_id("corr-escalate-01")
    assert entry is not None
    assert entry["policy_decision"] == "ESCALATE"
    assert entry["enforcement_status"] == "escalated"
    assert entry["enforcement_action"] == "held_for_review_escalated"


@pytest.mark.asyncio
async def test_failure_policy_outage_fail_closed(temp_logger: EnforcementLogger):
    """Verify fail-closed refuses ALL in-scope requests when Analysis API is unreachable."""
    settings = Settings(failure_policy="fail_closed")
    mock_client = AsyncMock(spec=httpx.AsyncClient)
    mock_client.post.side_effect = httpx.ConnectError("Connection refused by localhost:8000")

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-outage-closed")
    await adapter.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 503
    assert adapter.failure_policy_applied_count == 1

    body = json.loads(flow.response.content.decode("utf-8"))
    assert "fail-closed policy refused all in-scope traffic" in body["detail"]
    assert body["error_code"] == "ANALYSIS_SERVICE_OUTAGE"

    entry = temp_logger.get_by_correlation_id("corr-outage-closed")
    assert entry is not None
    assert entry["policy_decision"] == "BLOCK"
    assert entry["enforcement_status"] == "blocked"
    assert entry["is_failure_policy"] is True
    assert entry["enforcement_error_code"] == "ANALYSIS_SERVICE_OUTAGE"
    assert entry["inspection_status"] == "analysis_unavailable"


@pytest.mark.asyncio
async def test_failure_policy_outage_fail_open(temp_logger: EnforcementLogger):
    """Verify fail-open forwards in-scope requests and records failure policy action."""
    settings = Settings(failure_policy="fail_open")
    mock_client = AsyncMock(spec=httpx.AsyncClient)
    mock_client.post.side_effect = httpx.ConnectError("Connection refused by localhost:8000")

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-outage-open")
    await adapter.request(flow)

    assert flow.response is None  # Forwarded upstream despite outage
    assert adapter.failure_policy_applied_count == 1

    entry = temp_logger.get_by_correlation_id("corr-outage-open")
    assert entry is not None
    assert entry["policy_decision"] == "ALLOW"
    assert entry["enforcement_status"] == "forwarded"
    assert entry["is_failure_policy"] is True
    assert entry["enforcement_error_code"] == "ANALYSIS_SERVICE_OUTAGE"


@pytest.mark.asyncio
async def test_failure_policy_timeout_fail_closed(temp_logger: EnforcementLogger):
    """Verify timeout triggers fail-closed refusal and is recorded accurately."""
    settings = Settings(failure_policy="fail_closed")
    mock_client = AsyncMock(spec=httpx.AsyncClient)
    mock_client.post.side_effect = httpx.ReadTimeout("Analysis service timed out after 5.0s")

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-timeout-01")
    await adapter.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 503

    entry = temp_logger.get_by_correlation_id("corr-timeout-01")
    assert entry is not None
    assert entry["is_failure_policy"] is True
    assert entry["enforcement_error_code"] == "ANALYSIS_SERVICE_TIMEOUT"


@pytest.mark.asyncio
async def test_failure_policy_invalid_schema_never_becomes_allow(temp_logger: EnforcementLogger):
    """Verify malformed or invalid schema response never masquerades as ALLOW."""
    settings = Settings(failure_policy="fail_closed")
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    # API returns invalid schema missing mandatory fields
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"invalid_payload": "corrupted", "status": "unknown"}
    mock_client.post.return_value = mock_resp

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-invalid-schema-01")
    await adapter.request(flow)

    # Must be intercepted and blocked under fail-closed, NEVER allowed through
    assert flow.response is not None
    assert flow.response.status_code == 503

    entry = temp_logger.get_by_correlation_id("corr-invalid-schema-01")
    assert entry is not None
    assert entry["policy_decision"] == "BLOCK"
    assert entry["enforcement_status"] == "blocked"
    assert entry["is_failure_policy"] is True
    assert entry["enforcement_error_code"] == "ANALYSIS_SCHEMA_MISMATCH"


@pytest.mark.asyncio
async def test_failure_policy_auth_failure_401(temp_logger: EnforcementLogger):
    """Verify 401 Unauthorized from Analysis API triggers failure policy."""
    settings = Settings(failure_policy="fail_closed")
    mock_client = AsyncMock(spec=httpx.AsyncClient)

    req = httpx.Request("POST", "http://127.0.0.1:8000/api/v1/analyze")
    resp_401 = httpx.Response(401, request=req, json={"detail": "Unauthorized"})
    mock_client.post.side_effect = httpx.HTTPStatusError("401", request=req, response=resp_401)

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        analysis_client=mock_client,
        enforcement_logger=temp_logger,
        intercept_hosts=["approved.corp.local"],
    )

    flow = _make_mock_flow(request_id="corr-auth-fail-01")
    await adapter.request(flow)

    assert flow.response is not None
    assert flow.response.status_code == 503

    entry = temp_logger.get_by_correlation_id("corr-auth-fail-01")
    assert entry is not None
    assert entry["enforcement_error_code"] == "ANALYSIS_AUTH_FAILURE"
    assert entry["is_failure_policy"] is True
