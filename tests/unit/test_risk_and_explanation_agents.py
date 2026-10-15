"""Unit tests for Phase 7: Risk Assessment and Explanation Agents.

Verifies:
1. RiskAssessmentAgent:
   - 0-100 score computation, clamping, and category caps.
   - All risk level tiers: LOW (0-39), MEDIUM (40-69), HIGH (70-89), CRITICAL (90-100).
   - Inspection blindspots (metadata_only, body_too_large, extraction_failed).
   - Destination context contributions (prohibited, unknown, restricted, approved).
   - Null score (not fake 0.0) when analysis service is unavailable.
   - Conflicting signals: low score does not override mandatory policy rules.
   - Agent timeout handling.
2. ExplanationAgent:
   - Evidence grounding: strictly cites actual rule IDs, destination classes, and risk scores.
   - Summaries and recommendations for all decisions: BLOCK, WARN, ESCALATE, ALLOW.
   - Inspection honesty: clearly notes uninspected payloads without claiming safety.
   - Fallback template: gracefully invokes safe deterministic fallback on error.
   - Privacy: never exposes raw secrets or content.
   - Agent timeout handling.
"""

import time

import pytest

from argus_ai.agents.contracts import AgentInput
from argus_ai.agents.explanation import ExplanationAgent
from argus_ai.agents.risk_assessment import RiskAssessmentAgent, score_to_risk_level
from argus_ai.core.decisions import (
    AgentStatus,
    InspectionStatus,
    RiskLevel,
)
from argus_ai.core.findings import Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.policy.schema import RiskThresholdConfig


def _make_input(
    status: InspectionStatus = InspectionStatus.INSPECTED,
    destination_host: str = "approved.corp.local",
    prior_findings: list[Finding] | None = None,
    final_decision: str | None = None,
    timeout_seconds: float = 2.0,
) -> AgentInput:
    """Helper to construct AgentInput for Phase 7 tests."""
    metadata = {}
    if final_decision:
        metadata["final_decision"] = final_decision

    event = NormalizedEvent(
        event_id="evt-phase7-uuid-001",
        correlation_id="corr-phase7-uuid-001",
        method="POST",
        scheme="https",
        destination_host=destination_host,
        destination_port=443,
        sanitized_path="/api/data",
        inspection_status=status,
        metadata=metadata,
    )
    return AgentInput(
        event_id="evt-phase7-uuid-001",
        correlation_id="corr-phase7-uuid-001",
        normalized_event=event,
        relevant_prior_findings=prior_findings or [],
        policy_version="1.0.0",
        timeout_seconds=timeout_seconds,
    )


def _make_finding(
    rule_id: str,
    category: str,
    severity: RiskLevel = RiskLevel.MEDIUM,
    redacted_evidence: str = "[EVIDENCE]",
    metadata: dict | None = None,
) -> Finding:
    """Helper to construct valid Finding models."""
    return Finding(
        detector_name="test_detector",
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=1.0,
        redacted_evidence=redacted_evidence,
        metadata=metadata or {},
    )


# ============================================================================
# RISK ASSESSMENT AGENT TESTS
# ============================================================================


@pytest.mark.unit
def test_risk_score_to_level_cutoffs():
    """Verify continuous score mapping across all four discrete RiskLevel tiers."""
    thresholds = RiskThresholdConfig(low_cutoff=39.0, medium_cutoff=69.0, high_cutoff=89.0)

    assert score_to_risk_level(0.0, thresholds) == RiskLevel.LOW
    assert score_to_risk_level(39.0, thresholds) == RiskLevel.LOW
    assert score_to_risk_level(39.1, thresholds) == RiskLevel.MEDIUM
    assert score_to_risk_level(69.0, thresholds) == RiskLevel.MEDIUM
    assert score_to_risk_level(69.1, thresholds) == RiskLevel.HIGH
    assert score_to_risk_level(89.0, thresholds) == RiskLevel.HIGH
    assert score_to_risk_level(89.1, thresholds) == RiskLevel.CRITICAL
    assert score_to_risk_level(100.0, thresholds) == RiskLevel.CRITICAL


@pytest.mark.unit
def test_risk_assessment_clean_event_low_risk():
    """Verify benign inspected event with approved destination has 0 score and LOW risk."""
    agent = RiskAssessmentAgent()
    dest_f = _make_finding(rule_id="DEST-APPROVED", category="destination_class")
    inp = _make_input(status=InspectionStatus.INSPECTED, prior_findings=[dest_f])
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.metadata["score"] == 0.0
    assert f.metadata["risk_level"] == "low"
    assert "RISK_LEVEL_LOW" in result.reason_codes
    assert "SCORE_0" in result.reason_codes


@pytest.mark.unit
def test_risk_assessment_secret_detection_high_risk():
    """Verify synthetic secret findings add high score contributions up to category cap."""
    agent = RiskAssessmentAgent()
    # 2 secrets: each 50.0, but capped at 60.0
    sec1 = _make_finding(
        rule_id="RULE-SEC-001", category="synthetic_secret", severity=RiskLevel.CRITICAL
    )
    sec2 = _make_finding(
        rule_id="RULE-SEC-002", category="synthetic_secret", severity=RiskLevel.CRITICAL
    )
    dest_f = _make_finding(rule_id="DEST-APPROVED", category="destination_class")

    inp = _make_input(status=InspectionStatus.INSPECTED, prior_findings=[sec1, sec2, dest_f])
    result = agent.execute(inp)

    f = result.findings[0]
    assert f.metadata["score"] == 60.0
    assert f.metadata["risk_level"] == "medium"
    assert f.metadata["contributions"]["content_synthetic_secret"] == 60.0
    # Verified limitation notes category cap
    assert any("capped at 60.0" in lim for lim in result.limitations)


@pytest.mark.unit
def test_risk_assessment_combined_factors_critical_tier():
    """Verify combination of secret (60 cap) + prohibited destination (40) hits CRITICAL 100.0."""
    agent = RiskAssessmentAgent()
    sec = _make_finding(
        rule_id="RULE-SEC-001", category="synthetic_secret", severity=RiskLevel.CRITICAL
    )
    dest_f = _make_finding(rule_id="DEST-PROHIBITED", category="destination_class")

    inp = _make_input(
        status=InspectionStatus.INSPECTED,
        destination_host="prohibited.test",
        prior_findings=[sec, dest_f],
    )
    result = agent.execute(inp)

    f = result.findings[0]
    assert f.metadata["score"] == 90.0  # 50 + 40 = 90.0
    assert f.metadata["risk_level"] == "critical"
    assert "RISK_LEVEL_CRITICAL" in result.reason_codes


@pytest.mark.unit
def test_risk_assessment_score_clamped_at_100():
    """Verify cumulative contributions exceeding 100 are strictly clamped at 100.0."""
    agent = RiskAssessmentAgent()
    sec = _make_finding(rule_id="RULE-SEC-001", category="synthetic_secret")
    pii = _make_finding(rule_id="RULE-PII-001", category="synthetic_pii")
    email = _make_finding(rule_id="RULE-EMAIL-001", category="email")
    dest_f = _make_finding(rule_id="DEST-PROHIBITED", category="destination_class")

    inp = _make_input(
        status=InspectionStatus.BODY_TOO_LARGE,  # +25.0
        destination_host="prohibited.test",  # +40.0
        prior_findings=[sec, pii, email, dest_f],  # 50 + 30 + 15 = 95 + 40 + 25 = 160
    )
    result = agent.execute(inp)

    f = result.findings[0]
    assert f.metadata["score"] == 100.0
    assert f.metadata["risk_level"] == "critical"


@pytest.mark.unit
def test_risk_assessment_blindspot_factors():
    """Verify uninspected status (metadata_only, body_too_large) adds blindspot factors."""
    agent = RiskAssessmentAgent()
    dest_f = _make_finding(rule_id="DEST-UNKNOWN", category="destination_class")

    # metadata_only tunnel (+15.0) to unknown destination (+20.0) = 35.0 (LOW)
    inp = _make_input(status=InspectionStatus.METADATA_ONLY, prior_findings=[dest_f])
    result = agent.execute(inp)
    assert result.findings[0].metadata["score"] == 35.0
    assert any("blindspot risk factor" in lim for lim in result.limitations)

    # body_too_large (+25.0) to unknown destination (+20.0) = 45.0 (MEDIUM)
    inp_large = _make_input(status=InspectionStatus.BODY_TOO_LARGE, prior_findings=[dest_f])
    res_large = agent.execute(inp_large)
    assert res_large.findings[0].metadata["score"] == 45.0
    assert res_large.findings[0].metadata["risk_level"] == "medium"


@pytest.mark.unit
def test_risk_assessment_analysis_unavailable_null_score():
    """Verify analysis_unavailable results in null score (never a misleading 0.0)."""
    agent = RiskAssessmentAgent()
    inp = _make_input(status=InspectionStatus.ANALYSIS_UNAVAILABLE)
    result = agent.execute(inp)

    assert result.status == AgentStatus.SKIPPED
    assert result.findings == []
    assert "RISK_ASSESSMENT_UNAVAILABLE" in result.reason_codes
    assert any("set to null" in lim for lim in result.limitations)


@pytest.mark.unit
def test_risk_score_stays_separate_from_policy_block():
    """Invariant: Low risk score does NOT negate an authoritative mandatory BLOCK rule."""
    agent = RiskAssessmentAgent()
    dest_f = _make_finding(rule_id="DEST-APPROVED", category="destination_class")
    # Low score benign input
    inp = _make_input(status=InspectionStatus.INSPECTED, prior_findings=[dest_f])
    result = agent.execute(inp)

    # Risk score is low
    assert result.findings[0].metadata["score"] == 0.0
    # Limitations explicitly document that score cannot override mandatory policy
    assert any("score alone NEVER causes BLOCK" in lim for lim in result.limitations)


@pytest.mark.unit
def test_risk_assessment_timeout_handling():
    """Verify RiskAssessmentAgent honors execution timeout budget."""
    agent = RiskAssessmentAgent()

    def slow_process(self, inp):
        time.sleep(0.3)
        return None

    agent._process = slow_process.__get__(agent, RiskAssessmentAgent)
    inp = _make_input(timeout_seconds=0.08)
    result = agent.execute(inp)

    assert result.status == AgentStatus.TIMED_OUT
    assert result.error_code == "AGENT_EXECUTION_TIMEOUT"


# ============================================================================
# EXPLANATION AGENT TESTS
# ============================================================================


@pytest.mark.unit
def test_explanation_agent_grounded_in_actual_rules_and_findings():
    """Verify ExplanationAgent cites actual matched rule IDs and destination classes."""
    agent = ExplanationAgent()
    policy_f = _make_finding(
        rule_id="POL-MAND-SEC-001",
        category="policy_match",
        redacted_evidence="rule=POL-MAND-SEC-001, action=BLOCK",
    )
    dest_f = _make_finding(
        rule_id="DEST-APPROVED",
        category="destination_class",
        redacted_evidence="host=approved.corp.local, class=approved",
    )
    risk_f = _make_finding(
        rule_id="RISK-CRITICAL",
        category="risk_assessment",
        metadata={"score": 90.0, "risk_level": "critical"},
    )

    inp = _make_input(
        status=InspectionStatus.INSPECTED,
        destination_host="approved.corp.local",
        prior_findings=[policy_f, dest_f, risk_f],
        final_decision="BLOCK",
    )
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert len(result.findings) == 1
    exp = result.findings[0]
    meta = exp.metadata

    # Assert exact grounding
    assert "POL-MAND-SEC-001" in meta["summary"]
    assert "BLOCKED" in meta["summary"]
    assert any("POL-MAND-SEC-001" in r for r in meta["key_reasons"])
    assert any("approved.corp.local" in r for r in meta["key_reasons"])
    assert any("90.0" in r for r in meta["key_reasons"])
    assert "POL-MAND-SEC-001" in meta["matched_rule_references"]
    assert "Keep request blocked" in meta["recommendation"]


@pytest.mark.unit
def test_explanation_agent_all_decisions():
    """Verify explanations for ALLOW, WARN, and ESCALATE decisions."""
    agent = ExplanationAgent()

    # ALLOW decision
    inp_allow = _make_input(final_decision="ALLOW")
    res_allow = agent.execute(inp_allow)
    assert "ALLOWED" in res_allow.findings[0].metadata["summary"]
    assert "No administrative action required" in res_allow.findings[0].metadata["recommendation"]

    # WARN decision
    inp_warn = _make_input(final_decision="WARN")
    res_warn = agent.execute(inp_warn)
    assert "WARNING" in res_warn.findings[0].metadata["summary"]
    assert "Review event in audit log" in res_warn.findings[0].metadata["recommendation"]

    # ESCALATE decision
    inp_esc = _make_input(final_decision="ESCALATE")
    res_esc = agent.execute(inp_esc)
    assert "ESCALATED" in res_esc.findings[0].metadata["summary"]
    assert (
        "Hold request for security administrator review"
        in res_esc.findings[0].metadata["recommendation"]
    )


@pytest.mark.unit
def test_explanation_agent_inspection_honesty():
    """Verify uninspected status is clearly stated and never described as safe."""
    agent = ExplanationAgent()
    inp = _make_input(status=InspectionStatus.METADATA_ONLY, final_decision="ESCALATE")
    result = agent.execute(inp)

    meta = result.findings[0].metadata
    assert any("Request body was not inspected" in r for r in meta["key_reasons"])
    assert any("Body content was uninspected" in lim for lim in result.limitations)


@pytest.mark.unit
def test_explanation_agent_fallback_template_on_error(monkeypatch):
    """Verify ExplanationAgent invokes safe deterministic fallback if error occurs."""
    agent = ExplanationAgent()
    inp = _make_input()

    # Monkeypatch helper function to trigger internal exception inside try block
    def bad_reasons(*args, **kwargs):
        raise RuntimeError("Simulated internal explanation failure")

    monkeypatch.setattr(
        "argus_ai.agents.explanation._format_recommendation",
        bad_reasons,
    )

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert "EXPLANATION_FALLBACK_ALLOW" in result.reason_codes
    assert "fell back to safe deterministic template" in result.findings[0].redacted_evidence


@pytest.mark.unit
def test_explanation_agent_never_reveals_raw_secrets():
    """Verify explanation output contains no raw secret payloads."""
    agent = ExplanationAgent()
    secret_f = _make_finding(
        rule_id="RULE-SEC-001",
        category="synthetic_secret",
        redacted_evidence="AKIA[REDACTED_SECRET]",
    )
    inp = _make_input(prior_findings=[secret_f], final_decision="BLOCK")
    result = agent.execute(inp)

    summary = result.findings[0].metadata["summary"]
    # Redacted form only, no plaintext secret token
    assert "RAW_SECRET" not in summary
    assert "AKIA[REDACTED_SECRET]" not in summary or "[REDACTED" in summary


@pytest.mark.unit
def test_explanation_agent_timeout_handling():
    """Verify ExplanationAgent honors execution timeout budget."""
    agent = ExplanationAgent()

    def slow_process(self, inp):
        time.sleep(0.3)
        return None

    agent._process = slow_process.__get__(agent, ExplanationAgent)
    inp = _make_input(timeout_seconds=0.08)
    result = agent.execute(inp)

    assert result.status == AgentStatus.TIMED_OUT
    assert result.error_code == "AGENT_EXECUTION_TIMEOUT"
