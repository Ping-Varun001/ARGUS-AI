"""Unit tests for ARGUS AI schemas, contracts, privacy invariants, and Analysis API.

Verifies:
1. Pydantic contracts (NormalizedEvent, Finding, AgentResult, AnalysisResponse, EnforcementResult).
2. Immutable tripartite enums (PolicyDecision, InspectionStatus, EnforcementStatus).
3. Transient inspectable_content privacy invariants (exclusion from repr, str, JSON, dump).
4. Analysis API authentication, health routes, size limits, and placeholder response.
"""

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from argus_ai.api.app import API_KEY_HEADER, create_analysis_app
from argus_ai.config import Settings
from argus_ai.core.decisions import (
    AgentStatus,
    EnforcementResult,
    EnforcementStatus,
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.core.normalized_event import NormalizedEvent, StoredEventRecord
from argus_ai.core.policy_types import AnalysisRequest, AnalysisResponse


@pytest.fixture
def custom_settings():
    """Create test settings with known API key and body limit."""
    return Settings(
        environment="test",
        api_key="test-secret-key-12345678",
        max_request_body_bytes=1000,
    )


@pytest.fixture
def api_client(custom_settings):
    """Create TestClient for Analysis API."""
    app = create_analysis_app(settings=custom_settings)
    with TestClient(app) as client:
        yield client


@pytest.mark.unit
def test_enum_immutability_and_values():
    """Verify all tripartite status enums have the exact values required by blueprint."""
    # PolicyDecision
    assert set(PolicyDecision) == {
        PolicyDecision.ALLOW,
        PolicyDecision.WARN,
        PolicyDecision.BLOCK,
        PolicyDecision.ESCALATE,
    }

    # InspectionStatus
    assert set(InspectionStatus) == {
        InspectionStatus.INSPECTED,
        InspectionStatus.METADATA_ONLY,
        InspectionStatus.UNSUPPORTED_CONTENT_TYPE,
        InspectionStatus.UNSUPPORTED_PROTOCOL,
        InspectionStatus.BODY_TOO_LARGE,
        InspectionStatus.EXTRACTION_FAILED,
        InspectionStatus.NOT_ATTEMPTED,
        InspectionStatus.ANALYSIS_UNAVAILABLE,
    }

    # EnforcementStatus (including forwarded_with_warning)
    assert set(EnforcementStatus) == {
        EnforcementStatus.FORWARDED,
        EnforcementStatus.BLOCKED,
        EnforcementStatus.WARNING_RETURNED,
        EnforcementStatus.FORWARDED_WITH_WARNING,
        EnforcementStatus.ESCALATED,
        EnforcementStatus.ENFORCEMENT_FAILED,
        EnforcementStatus.NOT_APPLICABLE,
    }

    # AgentStatus
    assert set(AgentStatus) == {
        AgentStatus.COMPLETED,
        AgentStatus.SKIPPED,
        AgentStatus.FAILED,
        AgentStatus.TIMED_OUT,
    }


@pytest.mark.unit
def test_finding_and_agent_result_contract():
    """Verify Finding and AgentResult models validate properly."""
    finding = Finding(
        detector_name="synthetic_secret_detector",
        category="secret",
        confidence=0.95,
        severity=RiskLevel.HIGH,
        redacted_evidence="API_KEY=[REDACTED]",
        start_offset=10,
        end_offset=25,
    )
    assert finding.finding_id.startswith("fnd-")
    assert finding.confidence == 0.95

    # Confidence must be between 0.0 and 1.0
    with pytest.raises(ValidationError):
        Finding(
            detector_name="test",
            category="secret",
            confidence=1.5,
            redacted_evidence="test",
        )

    agent_result = AgentResult(
        agent_name="content_inspection_agent",
        status=AgentStatus.COMPLETED,
        latency_ms=12.5,
        findings=[finding],
        reason_codes=["DETECTED_SYNTHETIC_SECRET"],
        limitations=["regex_matching_only"],
    )
    assert agent_result.status == AgentStatus.COMPLETED
    assert len(agent_result.findings) == 1


@pytest.mark.unit
def test_enforcement_result_contract():
    """Verify EnforcementResult tracks tripartite status correctly."""
    result = EnforcementResult(
        event_id="evt-1234",
        correlation_id="corr-5678",
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="Connection terminated; HTTP 403 returned before upstream forward.",
        proxy_response_status=403,
        destination_test_receipt_id="test-receipt-999",
    )
    assert result.policy_decision == PolicyDecision.BLOCK
    assert result.enforcement_status == EnforcementStatus.BLOCKED
    assert result.proxy_response_status == 403


@pytest.mark.unit
@pytest.mark.security
def test_transient_inspectable_content_privacy_invariants():
    """Verify inspectable_content is absent from repr, str, dump, JSON, and persistence."""
    secret_payload = "SECRET_UNENCRYPTED_USER_CREDENTIALS_AND_PROMPT_DATA"
    event = NormalizedEvent(
        destination_host="api.external.com",
        destination_port=443,
        method="post",
        inspectable_content=secret_payload,
    )

    # 1. Accessible strictly in-memory
    assert event.inspectable_content == secret_payload

    # 2. Excluded from __repr__
    repr_str = repr(event)
    assert secret_payload not in repr_str
    assert "inspectable_content" not in repr_str

    # 3. Excluded from __str__
    str_val = str(event)
    assert secret_payload not in str_val
    assert "inspectable_content" not in str_val

    # 4. Excluded from model_dump()
    dumped = event.model_dump()
    assert "inspectable_content" not in dumped
    assert secret_payload not in str(dumped)

    # 5. Excluded from model_dump_json()
    json_str = event.model_dump_json()
    assert secret_payload not in json_str
    assert "inspectable_content" not in json_str

    # 6. Excluded from persistence-facing StoredEventRecord
    stored: StoredEventRecord = event.to_persistence_model()
    assert not hasattr(stored, "inspectable_content")
    assert secret_payload not in str(stored.model_dump())


@pytest.mark.unit
def test_api_health_and_readiness(api_client):
    """Verify health and readiness endpoints return 200 OK."""
    health_resp = api_client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "healthy"

    ready_resp = api_client.get("/health/ready")
    assert ready_resp.status_code == 200
    assert ready_resp.json()["status"] == "ready"


@pytest.mark.unit
def test_analysis_endpoint_requires_auth(api_client):
    """Verify /api/v1/analyze rejects missing and invalid API key."""
    payload = {
        "event": {
            "destination_host": "api.openai.com",
            "destination_port": 443,
            "method": "POST",
        }
    }

    # Missing API Key -> 401
    resp_no_key = api_client.post("/api/v1/analyze", json=payload)
    assert resp_no_key.status_code == 401
    assert "Unauthorized" in resp_no_key.json()["detail"]

    # Invalid API Key -> 401
    resp_bad_key = api_client.post(
        "/api/v1/analyze",
        json=payload,
        headers={API_KEY_HEADER: "wrong-secret-key"},
    )
    assert resp_bad_key.status_code == 401


@pytest.mark.unit
def test_analysis_endpoint_placeholder_response(api_client):
    """Verify /api/v1/analyze returns clearly marked placeholder response."""
    event = NormalizedEvent(
        destination_host="api.external.com",
        destination_port=443,
        method="POST",
        content_type="application/json",
        content_length=120,
        inspection_status=InspectionStatus.INSPECTED,
        inspectable_content="safe non-sensitive text",
    )
    req = AnalysisRequest(event=event)

    resp = api_client.post(
        "/api/v1/analyze",
        json=req.model_dump(),
        headers={API_KEY_HEADER: "test-secret-key-12345678"},
    )
    assert resp.status_code == 200

    data = resp.json()
    analysis_resp = AnalysisResponse.model_validate(data)

    assert analysis_resp.is_placeholder is True
    assert analysis_resp.event_id == event.event_id
    assert analysis_resp.correlation_id == event.correlation_id
    assert analysis_resp.policy_decision == PolicyDecision.ALLOW
    assert analysis_resp.risk_score is None
    assert "PLACEHOLDER" in analysis_resp.explanation
    assert analysis_resp.analysis_complete is False
    assert "PHASE_3_PLACEHOLDER_NO_AGENTS" in analysis_resp.reason_codes


@pytest.mark.unit
def test_analysis_endpoint_payload_size_limits(api_client):
    """Verify /api/v1/analyze rejects payloads exceeding configured max body size."""
    # Custom settings configured max_request_body_bytes=1000
    oversized_event = {
        "event": {
            "destination_host": "api.external.com",
            "destination_port": 443,
            "method": "POST",
            "content_length": 5000,  # Exceeds 1000
        }
    }

    resp = api_client.post(
        "/api/v1/analyze",
        json=oversized_event,
        headers={API_KEY_HEADER: "test-secret-key-12345678"},
    )
    assert resp.status_code == 413
    assert "exceeds maximum limit" in resp.json()["detail"]


@pytest.mark.unit
def test_analysis_endpoint_validation_error_sanitization(api_client):
    """Verify validation errors return clean 422 responses without raw leaks."""
    invalid_event = {
        "event": {
            "destination_host": "api.external.com",
            "destination_port": 999999,  # Invalid port
            "method": "POST",
        }
    }

    resp = api_client.post(
        "/api/v1/analyze",
        json=invalid_event,
        headers={API_KEY_HEADER: "test-secret-key-12345678"},
    )
    assert resp.status_code == 422
    assert "Request validation failed" in resp.json()["detail"]
