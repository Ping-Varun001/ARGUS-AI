"""Unit tests for Phase 15 Behavior / Insider-Risk Agent.

Verifies:
1. Pseudonymous session identity validation and PII rejection.
2. Neutrality when no session ID or invalid session ID exists.
3. Cold start and sparse history return BEHAVIOR_INSUFFICIENT_HISTORY
   (missing history is not normal).
4. Each of the four normative blueprint signals triggered accurately:
   - SIG-BEHAV-SENSITIVE-ATTEMPTS
   - SIG-BEHAV-BLOCKED-ATTEMPTS
   - SIG-BEHAV-RESTRICTED-DEST
   - SIG-BEHAV-FREQ-DEVIATION
5. Normal traffic evaluation with sufficient history.
6. Graceful handling of database unavailability without crashing.
7. Outlier / poisoned event resistance (SQL injection strings, negative counts).
8. Privacy invariants: zero inspectable raw content processed or leaked.
9. Calibration vs held-out dataset evaluation.
10. Integration into RiskAssessmentAgent rubric and score capping (max 30.0).
11. Precedence preservation: mandatory policy rules remain authoritative.
"""

from unittest.mock import MagicMock

import pytest
from tests.fixtures.behavior_data import CALIBRATION_SCENARIOS, HELD_OUT_SCENARIOS

from argus_ai.agents.behavior_agent import (
    SIG_BLOCKED_ATTEMPTS,
    SIG_FREQ_DEVIATION,
    SIG_RESTRICTED_DEST,
    SIG_SENSITIVE_ATTEMPTS,
    BehaviorRiskAgent,
    validate_pseudonymous_session_id,
)
from argus_ai.agents.contracts import AgentInput
from argus_ai.agents.risk_assessment import BEHAVIOR_SIGNALS_CAP, RiskAssessmentAgent
from argus_ai.config import Settings
from argus_ai.core.decisions import AgentStatus, InspectionStatus, PolicyDecision, RiskLevel
from argus_ai.core.findings import Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import DestinationClass
from argus_ai.orchestrator.decision_engine import DeterministicDecisionEngine
from argus_ai.policy.loader import get_active_policy
from argus_ai.policy.schema import PolicyRule, RuleType


def _make_event(
    session_id: str | None = "sess-valid-test-12345",
    summary_override: dict | None = None,
    content: str | None = None,
) -> NormalizedEvent:
    metadata = {}
    if summary_override is not None:
        metadata["behavior_summary"] = summary_override

    return NormalizedEvent(
        event_id="evt-test-behavior-1",
        correlation_id="corr-test-behavior-1",
        method="POST",
        destination_host="approved.corp.local",
        destination_port=443,
        sanitized_path="/api/data",
        inspection_status=InspectionStatus.INSPECTED,
        pseudonymous_session_id=session_id,
        metadata=metadata,
        inspectable_content=content,
    )


# ============================================================================
# 1. Pseudonymous Session Identity Validation Tests
# ============================================================================


@pytest.mark.unit
def test_validate_pseudonymous_session_id_valid():
    """Valid pseudonymous session tokens pass validation."""
    valid_ids = [
        "sess-user-987654321",
        "SESS_ALPHA_BETA_001",
        "user.session.token.42",
        "a1b2c3d4e5f6g7h8",
        "session-64char-length-padding-to-exactly-sixty-four-characters-x",
    ]
    for sid in valid_ids:
        valid, err = validate_pseudonymous_session_id(sid)
        assert valid is True, f"Failed for valid ID: {sid} (error: {err})"
        assert err is None


@pytest.mark.unit
def test_validate_pseudonymous_session_id_pii_and_invalid():
    """Non-pseudonymous tokens, PII, and malformed identifiers are rejected."""
    invalid_cases = [
        (None, "NO_SESSION_ID"),
        ("", "NO_SESSION_ID"),
        ("   ", "NO_SESSION_ID"),
        ("short", "INVALID_LENGTH"),  # < 8 chars
        ("x" * 65, "INVALID_LENGTH"),  # > 64 chars
        ("user@corp.example.com", "CONTAINS_EMAIL_PII"),
        ("sess-alice@domain.org", "CONTAINS_EMAIL_PII"),
        ("192.168.1.1", "CONTAINS_IP_ADDRESS"),
        ("10.0.0.50", "CONTAINS_IP_ADDRESS"),
        ("123-45-6789", "CONTAINS_SSN_PATTERN"),
        ("sess#invalid$chars!", "INVALID_CHARACTERS"),
        ("sess-injection'; DROP TABLE events;--", "INVALID_CHARACTERS"),
    ]
    for sid, expected_err in invalid_cases:
        valid, err = validate_pseudonymous_session_id(sid)
        assert valid is False, f"Expected invalid for {sid}"
        assert err == expected_err


# ============================================================================
# 2. Neutrality on Missing or Invalid Session ID
# ============================================================================


@pytest.mark.unit
def test_behavior_agent_neutral_on_missing_session_id():
    """Absent session ID leaves agent neutral (SKIPPED with BEHAVIOR_NO_SESSION_ID)."""
    agent = BehaviorRiskAgent()
    event = _make_event(session_id=None)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.SKIPPED
    assert "BEHAVIOR_NO_SESSION_ID" in result.reason_codes
    assert len(result.findings) == 0
    assert any("neutral" in lim.lower() for lim in result.limitations)


@pytest.mark.unit
def test_behavior_agent_neutral_on_invalid_session_id():
    """Invalid/PII session ID leaves agent neutral (SKIPPED with BEHAVIOR_INVALID_SESSION_ID)."""
    agent = BehaviorRiskAgent()
    event = _make_event(session_id="alice@corp.internal")
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.SKIPPED
    assert "BEHAVIOR_INVALID_SESSION_ID" in result.reason_codes
    assert len(result.findings) == 0


# ============================================================================
# 3. Cold Start and Sparse History Tests
# ============================================================================


@pytest.mark.unit
def test_behavior_agent_cold_start():
    """0 prior events returns BEHAVIOR_INSUFFICIENT_HISTORY (missing history != normal)."""
    agent = BehaviorRiskAgent()
    summary = {
        "session_id": "sess-cold-start-001",
        "window_seconds": 3600,
        "total_window_events": 1,
        "total_history_events": 0,
        "sensitive_events_count": 0,
        "blocked_events_count": 0,
        "restricted_dest_count": 0,
    }
    event = _make_event(session_id="sess-cold-start-001", summary_override=summary)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert "BEHAVIOR_INSUFFICIENT_HISTORY" in result.reason_codes
    assert len(result.findings) == 0
    assert any("not treated as normal" in lim.lower() for lim in result.limitations)


@pytest.mark.unit
def test_behavior_agent_sparse_history():
    """Sparse history (< 3 events) returns BEHAVIOR_INSUFFICIENT_HISTORY."""
    agent = BehaviorRiskAgent()
    summary = {
        "session_id": "sess-sparse-001",
        "window_seconds": 3600,
        "total_window_events": 2,
        "total_history_events": 2,  # < default min_events_for_baseline (3)
        "sensitive_events_count": 1,
        "blocked_events_count": 0,
        "restricted_dest_count": 0,
    }
    event = _make_event(session_id="sess-sparse-001", summary_override=summary)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert "BEHAVIOR_INSUFFICIENT_HISTORY" in result.reason_codes
    assert len(result.findings) == 0


# ============================================================================
# 4. The Four Normative Blueprint Signals
# ============================================================================


@pytest.mark.unit
def test_signal_repeated_sensitive_attempts():
    """Repeated sensitive attempts >= threshold triggers SIG-BEHAV-SENSITIVE-ATTEMPTS."""
    agent = BehaviorRiskAgent()
    summary = {
        "session_id": "sess-sens-test-01",
        "window_seconds": 3600,
        "total_window_events": 6,
        "total_history_events": 10,
        "sensitive_events_count": 3,  # threshold is 3
        "blocked_events_count": 0,
        "restricted_dest_count": 0,
    }
    event = _make_event(session_id="sess-sens-test-01", summary_override=summary)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert "BEHAVIOR_SIGNALS_DETECTED" in result.reason_codes
    assert f"BEHAVIOR_SIGNAL_{SIG_SENSITIVE_ATTEMPTS}" in result.reason_codes

    sig_finding = next(f for f in result.findings if f.rule_id == SIG_SENSITIVE_ATTEMPTS)
    assert sig_finding.category == "behavior_signal"
    assert sig_finding.severity == RiskLevel.HIGH
    assert sig_finding.confidence == 0.90
    assert sig_finding.metadata["observed_count"] == 3
    assert sig_finding.metadata["baseline_threshold"] == 3


@pytest.mark.unit
def test_signal_repeated_blocked_attempts():
    """Repeated blocked attempts >= threshold triggers SIG-BEHAV-BLOCKED-ATTEMPTS."""
    agent = BehaviorRiskAgent()
    summary = {
        "session_id": "sess-block-test-01",
        "window_seconds": 3600,
        "total_window_events": 5,
        "total_history_events": 12,
        "sensitive_events_count": 0,
        "blocked_events_count": 2,  # threshold is 2
        "restricted_dest_count": 0,
    }
    event = _make_event(session_id="sess-block-test-01", summary_override=summary)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert f"BEHAVIOR_SIGNAL_{SIG_BLOCKED_ATTEMPTS}" in result.reason_codes

    sig_finding = next(f for f in result.findings if f.rule_id == SIG_BLOCKED_ATTEMPTS)
    assert sig_finding.severity == RiskLevel.HIGH
    assert sig_finding.confidence == 0.95
    assert sig_finding.metadata["observed_count"] == 2


@pytest.mark.unit
def test_signal_repeated_restricted_dest():
    """Repeated restricted destination accesses >= threshold triggers SIG-BEHAV-RESTRICTED-DEST."""
    agent = BehaviorRiskAgent()
    summary = {
        "session_id": "sess-restr-test-01",
        "window_seconds": 3600,
        "total_window_events": 6,
        "total_history_events": 10,
        "sensitive_events_count": 0,
        "blocked_events_count": 0,
        "restricted_dest_count": 3,  # threshold is 3
    }
    event = _make_event(session_id="sess-restr-test-01", summary_override=summary)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert f"BEHAVIOR_SIGNAL_{SIG_RESTRICTED_DEST}" in result.reason_codes

    sig_finding = next(f for f in result.findings if f.rule_id == SIG_RESTRICTED_DEST)
    assert sig_finding.severity == RiskLevel.MEDIUM
    assert sig_finding.confidence == 0.85
    assert sig_finding.metadata["observed_count"] == 3


@pytest.mark.unit
def test_signal_event_frequency_deviation():
    """Event frequency significantly exceeding baseline triggers SIG-BEHAV-FREQ-DEVIATION."""
    settings = Settings(behavior_baseline_rate_per_window=5.0, behavior_freq_deviation_factor=3.0)
    agent = BehaviorRiskAgent(settings=settings)
    summary = {
        "session_id": "sess-freq-test-01",
        "window_seconds": 3600,
        "total_window_events": 16,  # 16 >= 5.0 * 3.0 (15.0)
        "total_history_events": 20,
        "sensitive_events_count": 0,
        "blocked_events_count": 0,
        "restricted_dest_count": 0,
    }
    event = _make_event(session_id="sess-freq-test-01", summary_override=summary)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert f"BEHAVIOR_SIGNAL_{SIG_FREQ_DEVIATION}" in result.reason_codes

    sig_finding = next(f for f in result.findings if f.rule_id == SIG_FREQ_DEVIATION)
    assert sig_finding.severity == RiskLevel.MEDIUM
    assert sig_finding.metadata["observed_count"] == 16
    assert sig_finding.metadata["baseline_threshold"] == 15.0


@pytest.mark.unit
def test_normal_traffic_evaluation():
    """Active session with sufficient history and no violations returns
    BEHAVIOR_EVALUATED_NORMAL.
    """
    agent = BehaviorRiskAgent()
    summary = {
        "session_id": "sess-clean-001",
        "window_seconds": 3600,
        "total_window_events": 8,
        "total_history_events": 15,
        "sensitive_events_count": 0,
        "blocked_events_count": 0,
        "restricted_dest_count": 0,
    }
    event = _make_event(session_id="sess-clean-001", summary_override=summary)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert "BEHAVIOR_EVALUATED_NORMAL" in result.reason_codes
    assert len(result.findings) == 0


# ============================================================================
# 5. Database Outage and Outlier Resistance Tests
# ============================================================================


@pytest.mark.unit
def test_database_outage_graceful_handling():
    """When audit database query fails, agent returns BEHAVIOR_DB_UNAVAILABLE without crashing."""
    mock_factory = MagicMock()
    mock_factory.side_effect = ConnectionError("PostgreSQL connection refused: port 5432")

    agent = BehaviorRiskAgent(session_factory=mock_factory)
    event = _make_event(session_id="sess-db-down-001", summary_override=None)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert "BEHAVIOR_DB_UNAVAILABLE" in result.reason_codes
    assert len(result.findings) == 0
    assert any("unavailable" in lim.lower() for lim in result.limitations)


@pytest.mark.unit
def test_outlier_and_poisoned_data_handling():
    """Negative counts or extreme outliers in summary do not cause errors or false positives."""
    agent = BehaviorRiskAgent()
    summary = {
        "session_id": "sess-outlier-001",
        "window_seconds": 3600,
        "total_window_events": -10,  # Corrupted / negative count
        "total_history_events": 5,
        "sensitive_events_count": -1,
        "blocked_events_count": 0,
        "restricted_dest_count": 0,
    }
    event = _make_event(session_id="sess-outlier-001", summary_override=summary)
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)
    assert result.status == AgentStatus.COMPLETED
    assert len(result.findings) == 0


@pytest.mark.unit
def test_privacy_invariants_no_raw_content():
    """BehaviorRiskAgent strictly operates on metadata and NEVER inspects raw payload content."""
    secret_text = "CONFIDENTIAL_API_TOKEN_99999_NEVER_LEAK"
    agent = BehaviorRiskAgent()
    summary = {
        "session_id": "sess-privacy-check-001",
        "window_seconds": 3600,
        "total_window_events": 6,
        "total_history_events": 10,
        "sensitive_events_count": 3,
        "blocked_events_count": 0,
        "restricted_dest_count": 0,
    }
    event = _make_event(
        session_id="sess-privacy-check-001",
        summary_override=summary,
        content=secret_text,
    )
    inp = AgentInput(event_id="evt-1", correlation_id="c-1", normalized_event=event)

    result = agent.execute(inp)

    # Prove raw content never appears in findings, evidence, reasons, or limitations
    serialized = str(result.model_dump())
    assert secret_text not in serialized


# ============================================================================
# 6. Calibration vs Held-Out Dataset Evaluation
# ============================================================================


@pytest.mark.unit
def test_calibration_scenarios():
    """All calibrated scenarios trigger their expected signals precisely."""
    agent = BehaviorRiskAgent()
    for name, scen in CALIBRATION_SCENARIOS.items():
        event = _make_event(session_id=scen["session_id"], summary_override=scen["summary"])
        inp = AgentInput(event_id="evt-calib", correlation_id="corr-calib", normalized_event=event)
        res = agent.execute(inp)

        assert res.status.name == scen["expected_status"], f"Status mismatch in {name}"
        assert scen["expected_reason"] in res.reason_codes, f"Reason mismatch in {name}"

        observed_signals = [f.rule_id for f in res.findings]
        assert set(observed_signals) == set(scen["expected_signals"]), f"Signal mismatch in {name}"


@pytest.mark.unit
def test_held_out_scenarios():
    """All held-out unseen scenarios validate with zero false positives on normal traffic."""
    agent = BehaviorRiskAgent()
    for name, scen in HELD_OUT_SCENARIOS.items():
        event = _make_event(session_id=scen["session_id"], summary_override=scen["summary"])
        inp = AgentInput(
            event_id="evt-heldout",
            correlation_id="corr-heldout",
            normalized_event=event,
        )
        res = agent.execute(inp)

        assert res.status.name == scen["expected_status"], f"Status mismatch in {name}"
        assert scen["expected_reason"] in res.reason_codes, f"Reason mismatch in {name}"

        observed_signals = [f.rule_id for f in res.findings]
        assert set(observed_signals) == set(scen["expected_signals"]), f"Signal mismatch in {name}"


# ============================================================================
# 7. Risk Rubric Integration and Policy Precedence Invariants
# ============================================================================


@pytest.mark.unit
def test_risk_rubric_behavior_contributions_and_cap():
    """Behavior signals contribute to risk score up to the 30.0 cap."""
    risk_agent = RiskAssessmentAgent()
    event = _make_event(session_id="sess-rubric-001")

    # Pass approved destination finding (0.0 weight) plus
    # 3 behavioral findings (+20, +15, +10 = +45 raw)
    findings = [
        Finding(
            detector_name="destination_trust_agent",
            rule_id="DEST-APPROVED",
            category="destination_class",
            severity=RiskLevel.LOW,
            confidence=1.0,
            redacted_evidence="approved.corp.local",
        ),
        Finding(
            detector_name="behavior_risk_agent",
            rule_id=SIG_BLOCKED_ATTEMPTS,
            category="behavior_signal",
            severity=RiskLevel.HIGH,
            confidence=0.95,
            redacted_evidence="Repeated blocks",
        ),
        Finding(
            detector_name="behavior_risk_agent",
            rule_id=SIG_SENSITIVE_ATTEMPTS,
            category="behavior_signal",
            severity=RiskLevel.HIGH,
            confidence=0.90,
            redacted_evidence="Repeated sensitive attempts",
        ),
        Finding(
            detector_name="behavior_risk_agent",
            rule_id=SIG_RESTRICTED_DEST,
            category="behavior_signal",
            severity=RiskLevel.MEDIUM,
            confidence=0.85,
            redacted_evidence="Repeated restricted accesses",
        ),
    ]

    inp = AgentInput(
        event_id="evt-1",
        correlation_id="c-1",
        normalized_event=event,
        relevant_prior_findings=findings,
    )

    res = risk_agent.execute(inp)
    assert res.status == AgentStatus.COMPLETED

    risk_finding = next(f for f in res.findings if f.category == "risk_assessment")
    score = risk_finding.metadata["score"]
    contributions = risk_finding.metadata["contributions"]

    # Verify capped at 30.0
    assert contributions["behavior_signals"] == BEHAVIOR_SIGNALS_CAP
    assert score == 30.0
    assert any(
        "behavioral signals risk contribution capped" in lim.lower() for lim in res.limitations
    )


@pytest.mark.unit
def test_precedence_invariant_mandatory_block_supersedes_behavior():
    """Mandatory BLOCK policy rule strictly supersedes risk score and behavior findings."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(session_id="sess-precedence-001")

    mandatory_rule = PolicyRule(
        rule_id="POL-MAND-SEC-001",
        name="Mandatory Secret Block",
        rule_type=RuleType.MANDATORY,
        action=PolicyDecision.BLOCK,
    )

    # Even with low risk score (e.g. 0.0) or high score, mandatory BLOCK takes Row 2 precedence
    decision = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[mandatory_rule],
        analysis_complete=True,
        risk_score=30.0,
    )

    assert decision.deciding_row == 2
    assert decision.policy_decision == PolicyDecision.BLOCK
    assert "POL-MAND-SEC-001" in decision.matched_rule_ids
