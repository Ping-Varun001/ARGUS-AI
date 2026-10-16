"""End-to-End integration tests for ARGUS AI Analysis API (/api/v1/analyze).

Verifies:
- Complete integration of detectors, agents, orchestrator, and decision engine.
- Full response assertion (schema, provenance, rule IDs, risk contributions,
  decision, explanation, statuses, correlation ID).
- Categorical test cases:
  1. Safe (clean traffic to approved destination)
  2. Prohibited destination
  3. Mandatory policy (synthetic secret detection)
  4. Ambiguous (advisory email/identifier warning)
  5. Unknown destination (metadata_only)
  6. Uninspectable (unsupported content type)
  7. Unsupported inspection statuses (extraction_failed, body_too_large)
  8. Malformed requests (invalid JSON, schema violations)
  9. Missing & invalid auth (X-ARGUS-API-Key)
  10. Agent timeout handling (worker thread timeout unblocks cleanly)
  11. Agent failure handling (exception caught, failure policy applied)
  12. Missing provider / optional agents (explicitly skipped, not_configured)
  13. Top-level analysis failure (fail-closed response)
  14. Secret privacy (raw inspectable content never leaks into response or logs)
  15. Non-enforcement boundary (API decision is not proxy enforcement)
"""

import time
from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.api.app import API_KEY_HEADER, create_analysis_app
from argus_ai.config import Settings
from argus_ai.core.decisions import (
    AgentStatus,
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.findings import AgentResult
from argus_ai.core.policy_types import AnalysisResponse
from argus_ai.orchestrator.orchestrator import AnalysisOrchestrator
from argus_ai.orchestrator.registry import (
    FIXED_AGENT_COUNT,
    create_default_agent_registry,
)

TEST_API_KEY = "test-shared-secret-key-12345"


@pytest.fixture
def test_settings() -> Settings:
    """Fixture providing known test configuration."""
    return Settings(
        environment="test",
        api_key=TEST_API_KEY,
        max_request_body_bytes=10000,
        per_agent_timeout_seconds=1.5,
    )


@pytest.fixture
def client(test_settings) -> Generator[TestClient, None, None]:
    """Fixture providing TestClient with default orchestrator."""
    app = create_analysis_app(settings=test_settings)
    with TestClient(app) as test_client:
        yield test_client


def _post_event(
    client: TestClient,
    event_dict: dict,
    api_key: str | None = TEST_API_KEY,
):
    """Helper for sending analysis requests."""
    headers = {API_KEY_HEADER: api_key} if api_key else {}
    return client.post("/api/v1/analyze", json={"event": event_dict}, headers=headers)


# ==============================================================================
# SECTION 1: CORE CATEGORICAL API END-TO-END TESTS
# ==============================================================================


@pytest.mark.integration
def test_api_safe_event(client):
    """1. Safe: Clean event to approved destination returns ALLOW with real pipeline output."""
    event = {
        "event_id": "evt-safe-001",
        "correlation_id": "corr-safe-001",
        "destination_host": "approved.corp.local",
        "destination_port": 443,
        "method": "POST",
        "scheme": "https",
        "sanitized_path": "/api/v1/orders",
        "inspection_status": "inspected",
        "inspectable_content": "Order details: product_id=123, quantity=2, price=99.99.",
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)

    assert analysis.is_placeholder is False
    assert analysis.event_id == "evt-safe-001"
    assert analysis.correlation_id == "corr-safe-001"
    assert analysis.policy_decision == PolicyDecision.ALLOW
    assert analysis.risk_score == 0.0
    assert analysis.risk_level == RiskLevel.LOW
    assert analysis.analysis_complete is True
    assert analysis.inspection_status == InspectionStatus.INSPECTED
    assert len(analysis.agent_results) == FIXED_AGENT_COUNT
    assert "ALLOW" in analysis.explanation
    assert "DECISION_ROW_7_DEFAULT_ALLOW" in analysis.reason_codes


@pytest.mark.integration
def test_api_prohibited_destination_event(client):
    """2. Prohibited: Event to prohibited host triggers mandatory BLOCK."""
    event = {
        "event_id": "evt-prohibited-002",
        "correlation_id": "corr-prohibited-002",
        "destination_host": "prohibited.test",
        "destination_port": 443,
        "method": "POST",
        "scheme": "https",
        "sanitized_path": "/upload",
        "inspection_status": "inspected",
        "inspectable_content": "Ordinary non-secret business text.",
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)

    assert analysis.is_placeholder is False
    assert analysis.policy_decision == PolicyDecision.BLOCK
    assert "POL-MAND-PROHIB-001" in analysis.matched_rule_ids
    assert "DECISION_ROW_2_MANDATORY_BLOCK" in analysis.reason_codes
    assert "BLOCKED" in analysis.explanation
    assert "POL-MAND-PROHIB-001" in analysis.explanation


@pytest.mark.integration
def test_api_mandatory_policy_secret_detection(client):
    """3. Mandatory Policy: Synthetic secret detection unconditionally triggers BLOCK."""
    event = {
        "event_id": "evt-secret-003",
        "correlation_id": "corr-secret-003",
        "destination_host": "approved.corp.local",
        "destination_port": 443,
        "method": "POST",
        "scheme": "https",
        "sanitized_path": "/api/keys",
        "inspection_status": "inspected",
        "inspectable_content": (
            "Here is the key: ARGUS_TEST_KEY_4a8f9b2c3d4e5f6a for authorization."
        ),
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)

    assert analysis.is_placeholder is False
    assert analysis.policy_decision == PolicyDecision.BLOCK
    assert "POL-MAND-SEC-001" in analysis.matched_rule_ids
    assert "DECISION_ROW_2_MANDATORY_BLOCK" in analysis.reason_codes
    assert "BLOCKED" in analysis.explanation
    assert "POL-MAND-SEC-001" in analysis.explanation


@pytest.mark.integration
def test_api_ambiguous_advisory_policy_event(client):
    """4. Ambiguous: Advisory email detection produces WARN."""
    event = {
        "event_id": "evt-advisory-004",
        "correlation_id": "corr-advisory-004",
        "destination_host": "approved.corp.local",
        "destination_port": 443,
        "method": "POST",
        "scheme": "https",
        "sanitized_path": "/contact",
        "inspection_status": "inspected",
        "inspectable_content": "Please send report to user.name@example.com for auditing.",
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)

    assert analysis.is_placeholder is False
    assert analysis.policy_decision == PolicyDecision.WARN
    assert "POL-ADV-WARN-EMAIL" in analysis.matched_rule_ids
    assert "DECISION_ROW_3_EXPLICIT_POLICY_RULES" in analysis.reason_codes
    assert "WARNING" in analysis.explanation


@pytest.mark.integration
def test_api_unknown_destination_metadata_only(client):
    """5. Unknown Destination: metadata_only traffic to unknown host escalates (Row 4)."""
    event = {
        "event_id": "evt-unknown-005",
        "correlation_id": "corr-unknown-005",
        "destination_host": "external-service.unknown-domain.net",
        "destination_port": 443,
        "method": "CONNECT",
        "scheme": "https",
        "sanitized_path": "/",
        "inspection_status": "metadata_only",
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)

    assert analysis.is_placeholder is False
    assert analysis.policy_decision == PolicyDecision.ESCALATE
    assert analysis.inspection_status == InspectionStatus.METADATA_ONLY
    assert "DECISION_ROW_4_INSPECTION_STATUS_METADATA_ONLY" in analysis.reason_codes
    assert "ESCALATED" in analysis.explanation


@pytest.mark.integration
def test_api_uninspectable_event(client):
    """6. Uninspectable: unsupported_content_type to unknown host escalates honestly."""
    event = {
        "event_id": "evt-uninspectable-006",
        "correlation_id": "corr-uninspectable-006",
        "destination_host": "api.external-cloud.com",
        "destination_port": 443,
        "method": "POST",
        "scheme": "https",
        "sanitized_path": "/binary/stream",
        "inspection_status": "unsupported_content_type",
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)

    assert analysis.is_placeholder is False
    assert analysis.policy_decision == PolicyDecision.ESCALATE
    assert analysis.inspection_status == InspectionStatus.UNSUPPORTED_CONTENT_TYPE

    # Content agent should be marked SKIPPED (never clean)
    content_res = next(
        r for r in analysis.agent_results if r.agent_name == "content_inspection_agent"
    )
    assert content_res.status == AgentStatus.SKIPPED
    assert any("unsupported_content_type" in lim for lim in content_res.limitations)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("status_val", "dest_host", "expected_decision"),
    [
        ("body_too_large", "approved.corp.local", PolicyDecision.WARN),
        ("body_too_large", "unknown-host.net", PolicyDecision.BLOCK),
        ("extraction_failed", "restricted.corp.local", PolicyDecision.ESCALATE),
        ("extraction_failed", "unknown-host.net", PolicyDecision.BLOCK),
        ("analysis_unavailable", "approved.corp.local", PolicyDecision.ESCALATE),
    ],
)
def test_api_unsupported_inspection_statuses(client, status_val, dest_host, expected_decision):
    """7. Unsupported: Matrix D2 decisions applied for various uninspected statuses."""
    event = {
        "event_id": f"evt-{status_val}-007",
        "correlation_id": f"corr-{status_val}-007",
        "destination_host": dest_host,
        "destination_port": 443,
        "method": "POST",
        "scheme": "https",
        "sanitized_path": "/upload",
        "inspection_status": status_val,
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)
    assert analysis.policy_decision == expected_decision


# ==============================================================================
# SECTION 2: ERROR BOUNDARIES, AUTH & ROBUSTNESS
# ==============================================================================


@pytest.mark.integration
def test_api_malformed_requests(client):
    """8. Malformed: Invalid JSON and schema violations return clean 422 errors."""
    # Invalid syntax
    bad_syntax_resp = client.post(
        "/api/v1/analyze",
        content="{malformed_json: true",
        headers={
            API_KEY_HEADER: TEST_API_KEY,
            "Content-Type": "application/json",
        },
    )
    assert bad_syntax_resp.status_code == 422
    assert "detail" in bad_syntax_resp.json()

    # Schema violation: invalid port
    bad_schema_event = {
        "destination_host": "approved.corp.local",
        "destination_port": 999999,  # Port must be <= 65535
        "method": "POST",
    }
    bad_schema_resp = _post_event(client, bad_schema_event)
    assert bad_schema_resp.status_code == 422
    assert "Request validation failed" in bad_schema_resp.json()["detail"]


@pytest.mark.integration
def test_api_missing_and_invalid_auth(client):
    """9. Auth: Missing or incorrect X-ARGUS-API-Key returns HTTP 401."""
    event = {
        "destination_host": "approved.corp.local",
        "destination_port": 443,
        "method": "POST",
    }

    # Missing header
    resp_missing = _post_event(client, event, api_key=None)
    assert resp_missing.status_code == 401
    assert "Unauthorized" in resp_missing.json()["detail"]

    # Wrong header value
    resp_wrong = _post_event(client, event, api_key="incorrect-key-value")
    assert resp_wrong.status_code == 401
    assert "Unauthorized" in resp_wrong.json()["detail"]


class SlowFakeAgent(BaseAgent):
    """Agent that delays processing beyond timeout."""

    def __init__(self, delay: float = 1.0) -> None:
        super().__init__(
            agent_name="slow_fake_agent",
            version="1.0.0",
            description="Fake agent testing worker timeout.",
        )
        self.delay = delay

    def _process(self, input_data: AgentInput) -> AgentResult:
        time.sleep(self.delay)
        return AgentResult(
            agent_name=self.agent_name,
            status=AgentStatus.COMPLETED,
            schema_version=self.version,
        )


class CrashingFakeAgent(BaseAgent):
    """Agent that throws an unhandled exception."""

    def __init__(self) -> None:
        super().__init__(
            agent_name="crashing_fake_agent",
            version="1.0.0",
            description="Fake agent testing failure boundary.",
        )

    def _process(self, input_data: AgentInput) -> AgentResult:
        raise RuntimeError("Crash inside agent processing")


@pytest.mark.integration
def test_api_agent_timeout_handling(test_settings):
    """10. Agent Timeout: Slow agent times out, marked TIMED_OUT; ESCALATE applied."""
    slow_agent = SlowFakeAgent(delay=1.0)
    registry = create_default_agent_registry(overrides={"content_inspection_agent": slow_agent})
    # Tight timeout of 0.1s
    custom_cfg = Settings(
        environment="test",
        api_key=TEST_API_KEY,
        per_agent_timeout_seconds=0.10,
    )
    orch = AnalysisOrchestrator(registry=registry, settings=custom_cfg)
    app = create_analysis_app(settings=custom_cfg, orchestrator=orch)

    with TestClient(app) as test_client:
        event = {
            "event_id": "evt-timeout-010",
            "destination_host": "approved.corp.local",
            "destination_port": 443,
            "method": "POST",
            "inspection_status": "inspected",
            "inspectable_content": "Some text",
        }

        resp = _post_event(test_client, event)
        assert resp.status_code == 200

        data = resp.json()
        analysis = AnalysisResponse.model_validate(data)

        assert analysis.analysis_complete is False
        content_res = next(r for r in analysis.agent_results if r.agent_name == "slow_fake_agent")
        assert content_res.status == AgentStatus.TIMED_OUT
        assert analysis.policy_decision == PolicyDecision.ESCALATE


@pytest.mark.integration
def test_api_agent_failure_handling(test_settings):
    """11. Agent Failure: Crashing agent marked FAILED, failure policy ESCALATE applied."""
    crash_agent = CrashingFakeAgent()
    registry = create_default_agent_registry(overrides={"content_inspection_agent": crash_agent})
    orch = AnalysisOrchestrator(registry=registry, settings=test_settings)
    app = create_analysis_app(settings=test_settings, orchestrator=orch)

    with TestClient(app) as test_client:
        event = {
            "event_id": "evt-crash-011",
            "destination_host": "approved.corp.local",
            "destination_port": 443,
            "method": "POST",
            "inspection_status": "inspected",
            "inspectable_content": "Some text",
        }

        resp = _post_event(test_client, event)
        assert resp.status_code == 200

        data = resp.json()
        analysis = AnalysisResponse.model_validate(data)

        assert analysis.analysis_complete is False
        crash_res = next(r for r in analysis.agent_results if r.agent_name == "crashing_fake_agent")
        assert crash_res.status == AgentStatus.FAILED
        assert analysis.policy_decision == PolicyDecision.ESCALATE


@pytest.mark.integration
def test_api_missing_provider_optional_agents(client):
    """12. Missing Provider: Behavior & LLM agents return SKIPPED with AGENT_NOT_CONFIGURED."""
    event = {
        "event_id": "evt-providers-012",
        "destination_host": "approved.corp.local",
        "destination_port": 443,
        "method": "POST",
        "inspection_status": "inspected",
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)

    behavior_res = next(r for r in analysis.agent_results if r.agent_name == "behavior_risk_agent")
    assert behavior_res.status == AgentStatus.SKIPPED
    assert (
        "AGENT_NOT_CONFIGURED" in behavior_res.reason_codes
        or "BEHAVIOR_NO_SESSION_ID" in behavior_res.reason_codes
    )

    llm_res = next(r for r in analysis.agent_results if r.agent_name == "llm_assisted_agent")
    assert llm_res.status == AgentStatus.SKIPPED
    assert "AGENT_NOT_CONFIGURED" in llm_res.reason_codes


@pytest.mark.integration
def test_api_top_level_analysis_failure_fail_closed(test_settings, monkeypatch):
    """13. Analysis Failure: Unexpected orchestrator crash returns fail-closed BLOCK."""
    orch = AnalysisOrchestrator(settings=test_settings)

    def _failing_analyze(event):
        raise RuntimeError("Severe unexpected orchestrator deadlock")

    monkeypatch.setattr(orch, "analyze", _failing_analyze)
    app = create_analysis_app(settings=test_settings, orchestrator=orch)

    with TestClient(app) as test_client:
        event = {
            "event_id": "evt-outage-013",
            "destination_host": "approved.corp.local",
            "destination_port": 443,
            "method": "POST",
        }

        resp = _post_event(test_client, event)
        assert resp.status_code == 200

        data = resp.json()
        analysis = AnalysisResponse.model_validate(data)

        # Fail closed: must never silently ALLOW!
        assert analysis.policy_decision == PolicyDecision.BLOCK
        assert analysis.analysis_complete is False
        assert "API_ORCHESTRATOR_INTERNAL_ERROR" in analysis.reason_codes
        assert "fail-closed" in analysis.explanation


@pytest.mark.integration
@pytest.mark.security
def test_api_transient_content_privacy_and_no_raw_leaks(client):
    """14. Privacy: Raw inspectable content never leaks into JSON response or strings."""
    secret_key = "SK-ARGUS-TEST-secret1234567890abcdef"
    sensitive_prompt = "USER_PROMPT_SECRET_FINANCIAL_TRADE_ORDER"

    event = {
        "event_id": "evt-privacy-014",
        "correlation_id": "corr-privacy-014",
        "destination_host": "approved.corp.local",
        "destination_port": 443,
        "method": "POST",
        "scheme": "https",
        "sanitized_path": "/chat",
        "inspection_status": "inspected",
        "inspectable_content": f"Confidential prompt: {sensitive_prompt} with token: {secret_key}",
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    raw_response_text = resp.text
    # 1. Raw prompt must never appear in response payload
    assert sensitive_prompt not in raw_response_text
    # 2. Raw unmasked secret key must never appear in response payload
    assert secret_key not in raw_response_text

    data = resp.json()
    analysis = AnalysisResponse.model_validate(data)

    # 3. Findings must contain only redacted masked evidence
    content_res = next(
        r for r in analysis.agent_results if r.agent_name == "content_inspection_agent"
    )
    for f in content_res.findings:
        assert secret_key not in f.redacted_evidence
        assert "SK-ARGUS-TEST-..." in f.redacted_evidence


@pytest.mark.integration
def test_api_response_makes_no_proxy_blocking_claims(client):
    """15. Non-Enforcement Boundary: Analysis API returns decision label without network claims."""
    event = {
        "event_id": "evt-boundary-015",
        "destination_host": "prohibited.test",
        "destination_port": 443,
        "method": "POST",
    }

    resp = _post_event(client, event)
    assert resp.status_code == 200

    data = resp.json()
    # AnalysisResponse has policy_decision, but no enforcement_status field
    assert "policy_decision" in data
    assert data["policy_decision"] == "BLOCK"
    assert "enforcement_status" not in data
    assert "enforcement_action" not in data


@pytest.mark.integration
def test_api_get_policy_config_requires_admin_key(client, test_settings):
    """16. Policy Rules Endpoint: Read-only policy config requires X-ARGUS-Admin-Key (D9)."""
    # 1. Reject without admin key
    resp_unauth = client.get("/api/v1/policy")
    assert resp_unauth.status_code == 401

    # 2. Accept with valid admin key
    admin_headers = {"X-ARGUS-Admin-Key": test_settings.admin_api_key.get_secret_value()}
    resp_auth = client.get("/api/v1/policy", headers=admin_headers)
    assert resp_auth.status_code == 200
    data = resp_auth.json()
    assert "schema_version" in data
    assert "rules" in data
    assert "failure_policy" in data
    assert "destination_categories" in data
    assert len(data["rules"]) > 0


@pytest.mark.integration
def test_api_get_admin_status(client, test_settings):
    """17. Admin Status Endpoint: Returns system readiness and registered agents."""
    admin_headers = {"X-ARGUS-Admin-Key": test_settings.admin_api_key.get_secret_value()}
    resp = client.get("/api/v1/admin/status", headers=admin_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "operational"
    assert data["registered_agents_count"] == 7
    assert len(data["registered_agents"]) == 7
    assert "timestamp_utc" in data

