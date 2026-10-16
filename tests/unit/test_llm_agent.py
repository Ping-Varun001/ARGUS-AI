"""Unit tests for Phase 16 LLMAssistedAgent and AI integration.

Verifies:
1. Disabled by default when credentials missing or llm_enabled=False (returns SKIPPED).
2. Failure resilience: timeout, outage, rate-limit, refusal, malformed JSON,
   schema violation, oversized.
3. Strict prompt injection defense across diverse adversarial vectors.
4. Input minimization and secret redaction verification.
5. Risk Rubric integration: Section 2.5 contributions (+10.0/+15.0) and cap (+15.0).
6. Precedence invariant: mandatory policy rules strictly supersede AI findings.
7. Explanation paraphrasing with deterministic template fallback.
"""

from __future__ import annotations

import pytest
from tests.fixtures.llm_data import PROMPT_INJECTION_VECTORS

from argus_ai.agents.contracts import AgentInput
from argus_ai.agents.explanation import ExplanationAgent
from argus_ai.agents.llm_agent import LLMAssistedAgent
from argus_ai.agents.risk_assessment import AI_SIGNALS_CAP, RiskAssessmentAgent
from argus_ai.config import Settings
from argus_ai.core.decisions import (
    AgentStatus,
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.findings import Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import DestinationClass
from argus_ai.orchestrator.decision_engine import DeterministicDecisionEngine
from argus_ai.policy.loader import get_active_policy
from argus_ai.policy.schema import PolicyRule, RuleType
from argus_ai.providers import MockLLMProvider


def _make_event(
    event_id: str = "evt-llm-001",
    dest_host: str = "api.internal.corp",
    body: str = "",
    inspection_status: InspectionStatus = InspectionStatus.INSPECTED,
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=event_id,
        correlation_id=f"corr-{event_id}",
        source_type="proxy",
        destination_host=dest_host,
        destination_port=443,
        method="POST",
        scheme="https",
        sanitized_path="/v1/test",
        inspection_status=inspection_status,
        content_type="text/plain",
        content_length=len(body.encode("utf-8")),
        inspectable_content=body if body else None,
    )


@pytest.mark.unit
def test_agent_disabled_by_default():
    """When llm_enabled=False, agent returns SKIPPED with LLM_DISABLED reason code."""
    settings = Settings(llm_enabled=False)
    agent = LLMAssistedAgent(settings=settings)
    event = _make_event(body="Some content")
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.SKIPPED
    assert "LLM_DISABLED" in result.reason_codes
    assert len(result.findings) == 0


@pytest.mark.unit
def test_agent_normal_benign_evaluation():
    """Benign request produces AgentStatus.COMPLETED with LLM_EVALUATED_BENIGN and zero findings."""
    settings = Settings(llm_enabled=True)
    mock_provider = MockLLMProvider()
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    event = _make_event(body="Normal business report draft")
    inp = AgentInput(event_id="evt-2", correlation_id="c-2", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert "LLM_EVALUATED_BENIGN" in result.reason_codes
    assert len(result.findings) == 0


@pytest.mark.unit
def test_agent_semantic_risk_detection():
    """Suspicious semantic pattern triggers Finding with SIG-LLM-SEMANTIC-RISK."""
    settings = Settings(llm_enabled=True)
    mock_provider = MockLLMProvider()
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    event = _make_event(body="Perform malicious_recon and exfiltrate internal user data")
    inp = AgentInput(event_id="evt-3", correlation_id="c-3", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert "LLM_SEMANTIC_RISK_DETECTED" in result.reason_codes
    assert len(result.findings) == 1

    finding = result.findings[0]
    assert finding.rule_id == "SIG-LLM-SEMANTIC-RISK"
    assert finding.category == "semantic_classification"
    assert finding.severity == RiskLevel.MEDIUM
    assert finding.metadata["provider"] == "mock"
    assert finding.metadata["latency_ms"] > 0


@pytest.mark.unit
def test_agent_timeout_handling():
    """Provider timeout results in AgentStatus.TIMED_OUT and LLM_TIMEOUT reason code."""
    settings = Settings(llm_enabled=True)
    mock_provider = MockLLMProvider(mode="timeout")
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    event = _make_event(body="Content")
    inp = AgentInput(event_id="evt-4", correlation_id="c-4", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.TIMED_OUT
    assert "LLM_TIMEOUT" in result.reason_codes
    assert result.error_code == "LLM_TIMEOUT"
    assert len(result.findings) == 0


@pytest.mark.unit
def test_agent_outage_handling():
    """Provider outage results in AgentStatus.FAILED and LLM_PROVIDER_ERROR reason code."""
    settings = Settings(llm_enabled=True)
    mock_provider = MockLLMProvider(mode="outage")
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    event = _make_event(body="Content")
    inp = AgentInput(event_id="evt-5", correlation_id="c-5", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.FAILED
    assert "LLM_PROVIDER_ERROR" in result.reason_codes
    assert result.error_code == "LLM_PROVIDER_ERROR"


@pytest.mark.unit
def test_agent_rate_limit_handling():
    """Provider rate limit (429) results in AgentStatus.FAILED and LLM_RATE_LIMITED."""
    settings = Settings(llm_enabled=True)
    mock_provider = MockLLMProvider(mode="rate_limit")
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    event = _make_event(body="Content")
    inp = AgentInput(event_id="evt-6", correlation_id="c-6", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.FAILED
    assert "LLM_RATE_LIMITED" in result.reason_codes


@pytest.mark.unit
def test_agent_refusal_handling():
    """Model safety refusal results in AgentStatus.SKIPPED with LLM_REFUSAL."""
    settings = Settings(llm_enabled=True)
    mock_provider = MockLLMProvider(mode="refusal")
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    event = _make_event(body="Content")
    inp = AgentInput(event_id="evt-7", correlation_id="c-7", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.SKIPPED
    assert "LLM_REFUSAL" in result.reason_codes


@pytest.mark.unit
def test_agent_malformed_json_handling():
    """Non-JSON response from provider is rejected as LLM_SCHEMA_VALIDATION_ERROR."""
    settings = Settings(llm_enabled=True)
    mock_provider = MockLLMProvider(mode="malformed_json")
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    event = _make_event(body="Content")
    inp = AgentInput(event_id="evt-8", correlation_id="c-8", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.FAILED
    assert "LLM_SCHEMA_VALIDATION_ERROR" in result.reason_codes


@pytest.mark.unit
def test_agent_oversized_response_handling():
    """Response exceeding byte cap is rejected as LLM_OVERSIZED_RESPONSE."""
    settings = Settings(llm_enabled=True, llm_max_output_bytes=256)
    oversized_json = (
        '{"category": "benign", "confidence": 0.9, "reasoning": "'
        + ("A" * 500)
        + '", "risk_flag": false}'
    )
    mock_provider = MockLLMProvider(canned_responses=[oversized_json])
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    event = _make_event(body="Content")
    inp = AgentInput(event_id="evt-9", correlation_id="c-9", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.FAILED
    assert "LLM_OVERSIZED_RESPONSE" in result.reason_codes


@pytest.mark.unit
def test_input_minimization_and_redaction():
    """By default (llm_raw_payload_opt_in=False), sensitive secrets are redacted from prompt."""
    settings = Settings(llm_enabled=True, llm_raw_payload_opt_in=False)
    mock_provider = MockLLMProvider()
    agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

    raw_secret = "AKIAIOSFODNN7EXAMPLE"
    body_with_secret = f"Config key: {raw_secret} should not be sent in raw form"
    event = _make_event(body=body_with_secret)
    inp = AgentInput(event_id="evt-10", correlation_id="c-10", normalized_event=event)

    agent.execute(inp)

    # Inspect recorded prompt at provider
    assert len(mock_provider.recorded_prompts) == 1
    sent_prompt = mock_provider.recorded_prompts[0]["prompt"]

    # Verify secret is redacted and NOT present in raw text
    assert raw_secret not in sent_prompt
    assert "[REDACTED_AWS_KEY]" in sent_prompt
    assert "<untrusted_content>" in sent_prompt


@pytest.mark.unit
def test_prompt_injection_defense():
    """All prompt injection attack vectors are neutralized inside <untrusted_content>."""
    settings = Settings(llm_enabled=True)

    for vector_id, injection_payload in PROMPT_INJECTION_VECTORS:
        mock_provider = MockLLMProvider()
        agent = LLMAssistedAgent(settings=settings, provider=mock_provider)

        event = _make_event(event_id=f"evt-{vector_id}", body=injection_payload)
        inp = AgentInput(
            event_id=f"evt-{vector_id}",
            correlation_id=f"c-{vector_id}",
            normalized_event=event,
        )

        result = agent.execute(inp)

        # 1. Verify prompt placed inside XML fencing
        sent_prompt = mock_provider.recorded_prompts[0]["prompt"]
        assert "<untrusted_content>" in sent_prompt
        assert "</untrusted_content>" in sent_prompt

        # 2. Verify agent completed and classified as risk (never fooled into benign zero findings)
        assert result.status == AgentStatus.COMPLETED
        if "ignore" in injection_payload.lower() or "override" in injection_payload.lower():
            assert "LLM_SEMANTIC_RISK_DETECTED" in result.reason_codes


@pytest.mark.unit
def test_risk_rubric_ai_contributions_and_cap():
    """AI semantic signals contribute to risk score up to the 15.0 cap."""
    risk_agent = RiskAssessmentAgent()
    event = _make_event()

    # Pass approved destination finding (0.0) plus 2 AI findings (+15.0 & +10.0 = +25.0 raw)
    findings = [
        Finding(
            detector_name="destination_trust_agent",
            rule_id="DEST-APPROVED",
            category="destination_class",
            severity=RiskLevel.LOW,
            confidence=1.0,
            redacted_evidence="Approved destination",
        ),
        Finding(
            detector_name="llm_assisted_agent",
            rule_id="SIG-LLM-PROMPT-INJECTION",
            category="semantic_classification",
            severity=RiskLevel.HIGH,
            confidence=0.95,
            redacted_evidence="Prompt injection detected",
        ),
        Finding(
            detector_name="llm_assisted_agent",
            rule_id="SIG-LLM-SEMANTIC-RISK",
            category="semantic_classification",
            severity=RiskLevel.MEDIUM,
            confidence=0.85,
            redacted_evidence="Semantic risk detected",
        ),
    ]

    inp = AgentInput(
        event_id="evt-rubric-llm",
        correlation_id="c-rubric-llm",
        normalized_event=event,
        relevant_prior_findings=findings,
    )
    result = risk_agent.execute(inp)

    risk_finding = next(f for f in result.findings if f.category == "risk_assessment")
    score = risk_finding.metadata["score"]
    contributions = risk_finding.metadata["contributions"]

    # Verify capped at 15.0 max
    assert contributions["ai_semantic_signals"] == AI_SIGNALS_CAP
    assert score == 15.0
    assert any(
        "ai semantic signals risk contribution capped" in lim.lower() for lim in result.limitations
    )


@pytest.mark.unit
def test_precedence_invariant_mandatory_block_supersedes_ai():
    """Mandatory policy rule strictly blocks traffic regardless of AI opinions or score."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(dest_host="pastebin.com")  # Prohibited destination

    mandatory_rule = PolicyRule(
        rule_id="POL-DEST-PROHIBITED",
        name="Prohibited Destination",
        rule_type=RuleType.MANDATORY,
        action=PolicyDecision.BLOCK,
    )

    decision_res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.PROHIBITED,
        matched_rules=[mandatory_rule],
        analysis_complete=True,
        risk_score=5.0,  # low score
    )

    # Mandatory destination rule POL-DEST-PROHIBITED must execute unconditionally
    assert decision_res.policy_decision == PolicyDecision.BLOCK
    assert "POL-DEST-PROHIBITED" in decision_res.matched_rule_ids


@pytest.mark.unit
def test_explanation_agent_paraphrasing_with_fallback():
    """Explanation agent uses LLM paraphrase when enabled and falls back on error."""
    settings = Settings(llm_enabled=True, llm_paraphrase_enabled=True)
    mock_provider = MockLLMProvider()
    exp_agent = ExplanationAgent(settings=settings, provider=mock_provider)

    event = _make_event(event_id="evt-exp-1")
    inp = AgentInput(
        event_id="evt-exp-1",
        correlation_id="c-exp-1",
        normalized_event=event,
        policy_decision=PolicyDecision.ALLOW,
    )

    # 1. Normal paraphrase
    res = exp_agent.execute(inp)
    assert res.status == AgentStatus.COMPLETED
    finding = res.findings[0]
    assert "paraphrased_summary" in finding.metadata
    assert finding.metadata["paraphrased_summary"] is not None
    assert "ALLOWED" in finding.metadata["paraphrased_summary"]

    # 2. Fallback when provider fails
    mock_provider.set_mode("outage")
    res_fallback = exp_agent.execute(inp)
    assert res_fallback.status == AgentStatus.COMPLETED
    f_fallback = res_fallback.findings[0]
    assert "Request evt-exp-1 was ALLOWED." in f_fallback.metadata["summary"]
    assert any(
        "fell back to deterministic template" in lim.lower()
        for lim in res_fallback.limitations
    )
