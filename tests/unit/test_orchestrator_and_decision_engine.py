"""Exhaustive table-driven unit tests for Orchestrator and Deterministic Decision Engine.

Covers:
- Decision Precedence Table (Rows 1 to 7) tested individually.
- Row interactions (strictness monotonicity, mandatory BLOCK supremacy).
- Fixed 7-agent registry validation (optional agents marked skipped, not_configured).
- Staged pipeline execution and safe concurrency (Stage 1).
- Timeouts on slow CPU-bound fake agent (verifying timeouts stop work).
- Visible failures on crashing agent and malformed agent outputs.
- Output bounding and truncation.
- Post-decision grounded explanation.
"""

import time

import pytest

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.config import Settings
from argus_ai.core.decisions import (
    AgentStatus,
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import DestinationClass
from argus_ai.orchestrator.decision_engine import (
    DeterministicDecisionEngine,
)
from argus_ai.orchestrator.orchestrator import AnalysisOrchestrator
from argus_ai.orchestrator.registry import (
    FIXED_AGENT_COUNT,
    create_default_agent_registry,
)
from argus_ai.policy.loader import get_active_policy
from argus_ai.policy.schema import PolicyRule, RuleType


def _make_event(
    event_id: str = "evt-test-100",
    destination_host: str = "approved.corp.local",
    inspection_status: InspectionStatus = InspectionStatus.INSPECTED,
    content: str | None = None,
) -> NormalizedEvent:
    """Helper creating a test NormalizedEvent."""
    return NormalizedEvent(
        event_id=event_id,
        correlation_id=f"corr-{event_id}",
        source_type="test_client",
        method="POST",
        scheme="https",
        destination_host=destination_host,
        destination_port=443,
        sanitized_path="/api/upload",
        inspection_status=inspection_status,
        inspectable_content=content,
    )


# ==============================================================================
# SECTION 1: DECISION PRECEDENCE TABLE TESTS (Table-Driven Rows 1 to 7)
# ==============================================================================


@pytest.mark.unit
def test_precedence_row_1_internal_error_triggers_failure_policy():
    """Row 1: Internal engine error or missing policy forces configured failure policy."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event()

    # Pass explicit internal error
    res = engine.evaluate(event=event, internal_error=RuntimeError("Database down"))
    assert res.deciding_row == 1
    assert res.deciding_reason_code == "DECISION_ROW_1_INTERNAL_ERROR"
    assert res.policy_decision == policy.failure_policy.outage_decision
    assert res.applied_rows == [1]


@pytest.mark.unit
def test_precedence_row_1_invalid_policy_fails_closed():
    """Row 1: None/invalid policy defaults to fail-closed BLOCK."""
    engine = DeterministicDecisionEngine(policy=None)
    event = _make_event()

    res = engine.evaluate(event=event)
    assert res.deciding_row == 1
    assert res.policy_decision == PolicyDecision.BLOCK
    assert "DECISION_ROW_1_INTERNAL_ERROR" in res.reason_codes


@pytest.mark.unit
def test_precedence_row_2_mandatory_block_rule_matched():
    """Row 2: Mandatory BLOCK rule match unconditionally produces BLOCK."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(destination_host="approved.corp.local")

    mandatory_rule = PolicyRule(
        rule_id="POL-MAND-SEC-001",
        name="Mandatory Secret Block",
        rule_type=RuleType.MANDATORY,
        action=PolicyDecision.BLOCK,
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[mandatory_rule],
        analysis_complete=True,
        risk_score=0.0,
    )
    assert res.deciding_row == 2
    assert res.deciding_reason_code == "DECISION_ROW_2_MANDATORY_BLOCK"
    assert res.policy_decision == PolicyDecision.BLOCK
    assert "POL-MAND-SEC-001" in res.matched_rule_ids


@pytest.mark.unit
def test_precedence_row_3_advisory_rule_produces_warn():
    """Row 3: Explicit advisory rule produces WARN when stricter than ALLOW."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(destination_host="approved.corp.local")

    advisory_rule = PolicyRule(
        rule_id="POL-ADV-WARN-EMAIL",
        name="Email Advisory Warn",
        rule_type=RuleType.ADVISORY,
        action=PolicyDecision.WARN,
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[advisory_rule],
        analysis_complete=True,
        risk_score=10.0,
    )
    assert res.deciding_row == 3
    assert res.policy_decision == PolicyDecision.WARN
    assert "DECISION_ROW_3_EXPLICIT_POLICY_RULES" in res.reason_codes


@pytest.mark.unit
def test_precedence_row_3_strictest_explicit_rule_wins():
    """Row 3: If multiple explicit rules match, strictest wins (ESCALATE > WARN)."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(destination_host="approved.corp.local")

    warn_rule = PolicyRule(
        rule_id="POL-ADV-001",
        name="Advisory Warn",
        rule_type=RuleType.ADVISORY,
        action=PolicyDecision.WARN,
    )
    escalate_rule = PolicyRule(
        rule_id="POL-MAND-002",
        name="Mandatory Escalate",
        rule_type=RuleType.MANDATORY,
        action=PolicyDecision.ESCALATE,
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[warn_rule, escalate_rule],
        analysis_complete=True,
        risk_score=10.0,
    )
    assert res.deciding_row == 3
    assert res.policy_decision == PolicyDecision.ESCALATE


@pytest.mark.unit
@pytest.mark.parametrize(
    ("status", "dest_class", "expected_decision"),
    [
        (InspectionStatus.METADATA_ONLY, DestinationClass.UNKNOWN, PolicyDecision.ESCALATE),
        (InspectionStatus.METADATA_ONLY, DestinationClass.APPROVED, PolicyDecision.ALLOW),
        (InspectionStatus.BODY_TOO_LARGE, DestinationClass.APPROVED, PolicyDecision.WARN),
        (InspectionStatus.BODY_TOO_LARGE, DestinationClass.UNKNOWN, PolicyDecision.BLOCK),
        (InspectionStatus.ANALYSIS_UNAVAILABLE, DestinationClass.APPROVED, PolicyDecision.ESCALATE),
        (InspectionStatus.EXTRACTION_FAILED, DestinationClass.RESTRICTED, PolicyDecision.ESCALATE),
    ],
)
def test_precedence_row_4_inspection_status_matrix(status, dest_class, expected_decision):
    """Row 4: Inspection status != inspected applies Inspection Policy Matrix (D2)."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(inspection_status=status)

    res = engine.evaluate(
        event=event,
        destination_class=dest_class,
        matched_rules=[],
        analysis_complete=True,
        risk_score=10.0,
    )
    assert res.policy_decision == expected_decision
    if expected_decision != PolicyDecision.ALLOW:
        assert res.deciding_row == 4
        assert res.deciding_reason_code == "DECISION_ROW_4_INSPECTION_STATUS_POLICY"


@pytest.mark.unit
def test_precedence_row_5_incomplete_analysis_failure_policy():
    """Row 5: analysis_complete == false applies incomplete analysis failure policy (ESCALATE)."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(destination_host="approved.corp.local")

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[],
        analysis_complete=False,  # Agent failed/timed out
        risk_score=10.0,
    )
    assert res.deciding_row == 5
    assert res.deciding_reason_code == "DECISION_ROW_5_INCOMPLETE_ANALYSIS"
    assert res.policy_decision == policy.failure_policy.incomplete_agent_decision


@pytest.mark.unit
@pytest.mark.parametrize(
    ("score", "expected_decision", "expected_row"),
    [
        (15.0, PolicyDecision.ALLOW, 7),
        (50.0, PolicyDecision.WARN, 6),
        (75.0, PolicyDecision.ESCALATE, 6),
        (99.0, PolicyDecision.ESCALATE, 6),  # Score alone NEVER produces BLOCK!
    ],
)
def test_precedence_row_6_risk_score_thresholds(score, expected_decision, expected_row):
    """Row 6: Risk score raises outcome to WARN or ESCALATE (never BLOCK)."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(destination_host="approved.corp.local")

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[],
        analysis_complete=True,
        risk_score=score,
    )
    assert res.policy_decision == expected_decision
    assert res.deciding_row == expected_row


@pytest.mark.unit
def test_precedence_row_6_risk_score_null_conservative_policy():
    """Row 6: risk_score == null records limitation and applies conservative failure policy."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(destination_host="approved.corp.local")

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[],
        analysis_complete=True,
        risk_score=None,
    )
    assert res.deciding_row == 6
    assert res.policy_decision == policy.failure_policy.incomplete_agent_decision
    assert "DECISION_ROW_6_RISK_SCORE_NULL" in res.reason_codes


@pytest.mark.unit
def test_precedence_row_7_clean_traffic_default_allow():
    """Row 7: Clean event, inspected, no matches, complete analysis -> ALLOW."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(destination_host="approved.corp.local")

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[],
        analysis_complete=True,
        risk_score=0.0,
    )
    assert res.deciding_row == 7
    assert res.deciding_reason_code == "DECISION_ROW_7_DEFAULT_ALLOW"
    assert res.policy_decision == PolicyDecision.ALLOW


# ==============================================================================
# SECTION 2: ROW INTERACTIONS & STRICTNESS MONOTONICITY
# ==============================================================================


@pytest.mark.unit
def test_interaction_mandatory_block_supersedes_failed_agent():
    """Interaction: Mandatory BLOCK (Row 2) stands even if agents failed (Row 5)."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event()

    mandatory_block = PolicyRule(
        rule_id="POL-MAND-SEC-001",
        name="Secret Block",
        rule_type=RuleType.MANDATORY,
        action=PolicyDecision.BLOCK,
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[mandatory_block],
        analysis_complete=False,  # Failed agent
        risk_score=None,
    )
    assert res.deciding_row == 2
    assert res.policy_decision == PolicyDecision.BLOCK


@pytest.mark.unit
def test_interaction_mandatory_block_supersedes_low_risk_score():
    """Interaction: Mandatory BLOCK (Row 2) stands even if risk score is zero."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event()

    mandatory_block = PolicyRule(
        rule_id="POL-MAND-SEC-001",
        name="Secret Block",
        rule_type=RuleType.MANDATORY,
        action=PolicyDecision.BLOCK,
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[mandatory_block],
        analysis_complete=True,
        risk_score=0.0,
    )
    assert res.deciding_row == 2
    assert res.policy_decision == PolicyDecision.BLOCK


@pytest.mark.unit
def test_interaction_metadata_only_unknown_supersedes_advisory_warn():
    """Interaction: Row 4 (ESCALATE for metadata_only to unknown) is stricter than Row 3 WARN."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(
        destination_host="unknown.example.com",
        inspection_status=InspectionStatus.METADATA_ONLY,
    )

    advisory_warn = PolicyRule(
        rule_id="POL-ADV-001",
        name="Advisory Warn",
        rule_type=RuleType.ADVISORY,
        action=PolicyDecision.WARN,
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.UNKNOWN,
        matched_rules=[advisory_warn],
        analysis_complete=True,
        risk_score=10.0,
    )
    assert res.deciding_row == 4
    assert res.policy_decision == PolicyDecision.ESCALATE


@pytest.mark.unit
def test_interaction_row4_warn_raised_by_row6_high_score():
    """Interaction: Row 4 sets WARN, Row 6 high score (85.0) raises to ESCALATE."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(
        destination_host="approved.corp.local",
        inspection_status=InspectionStatus.BODY_TOO_LARGE,  # Row 4 sets WARN for approved
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[],
        analysis_complete=True,
        risk_score=85.0,  # Row 6 sets ESCALATE
    )
    assert res.deciding_row == 6
    assert res.policy_decision == PolicyDecision.ESCALATE
    assert 4 in res.applied_rows
    assert 6 in res.applied_rows


# ==============================================================================
# SECTION 3: ORCHESTRATOR & AGENT REGISTRY TESTS
# ==============================================================================


class SlowFakeAgent(BaseAgent):
    """Deliberately slow agent to prove that worker thread timeouts actually stop work."""

    def __init__(self, delay_seconds: float = 1.0) -> None:
        super().__init__(
            agent_name="slow_fake_agent",
            version="1.0.0",
            description="Deliberately slow agent for timeout verification.",
        )
        self.delay_seconds = delay_seconds

    def _process(self, input_data: AgentInput) -> AgentResult:
        time.sleep(self.delay_seconds)
        return AgentResult(
            agent_name=self.agent_name,
            status=AgentStatus.COMPLETED,
            schema_version=self.version,
            findings=[],
        )


class CrashingFakeAgent(BaseAgent):
    """Agent that raises an unhandled exception during processing."""

    def __init__(self) -> None:
        super().__init__(
            agent_name="crashing_fake_agent",
            version="1.0.0",
            description="Agent that intentionally crashes.",
        )

    def _process(self, input_data: AgentInput) -> AgentResult:
        raise RuntimeError("Simulated crash in agent execution")


class ExcessiveFindingsAgent(BaseAgent):
    """Agent returning 75 findings to verify output bounding."""

    def __init__(self) -> None:
        super().__init__(
            agent_name="excessive_findings_agent",
            version="1.0.0",
            description="Agent emitting excessive findings.",
        )

    def _process(self, input_data: AgentInput) -> AgentResult:
        findings = [
            Finding(
                detector_name="spam",
                rule_id=f"RULE-SPAM-{i:03d}",
                category="test",
                severity=RiskLevel.LOW,
                confidence=1.0,
                redacted_evidence=f"spam-{i}",
            )
            for i in range(75)
        ]
        return AgentResult(
            agent_name=self.agent_name,
            status=AgentStatus.COMPLETED,
            schema_version=self.version,
            findings=findings,
        )


@pytest.mark.unit
def test_fixed_agent_registry_count_and_optional_agents():
    """Verify registry has exactly 7 fixed agents and optional ones are marked skipped."""
    registry = create_default_agent_registry()
    assert registry.registered_count == FIXED_AGENT_COUNT

    all_agents = registry.get_all_agents()
    names = [a.name for a in all_agents]
    expected_names = [
        "content_inspection_agent",
        "destination_trust_agent",
        "behavior_risk_agent",
        "policy_evaluation_agent",
        "risk_assessment_agent",
        "llm_assisted_agent",
        "explanation_agent",
    ]
    assert names == expected_names

    # Test optional agents return SKIPPED when unconfigured or missing session
    behavior_reg = registry.get_agent("behavior_risk_agent")
    assert behavior_reg.is_optional is True
    dummy_input = AgentInput(
        event_id="evt-1",
        correlation_id="corr-1",
        normalized_event=_make_event(),
    )
    b_res = behavior_reg.execute(dummy_input)
    assert b_res.status == AgentStatus.SKIPPED
    assert (
        "AGENT_NOT_CONFIGURED" in b_res.reason_codes
        or "BEHAVIOR_NO_SESSION_ID" in b_res.reason_codes
    )

    # Test explicit override to None still gives AGENT_NOT_CONFIGURED
    unconfigured_reg = create_default_agent_registry(overrides={"behavior_risk_agent": None})
    b_unconfigured_res = unconfigured_reg.get_agent("behavior_risk_agent").execute(dummy_input)
    assert b_unconfigured_res.status == AgentStatus.SKIPPED
    assert "AGENT_NOT_CONFIGURED" in b_unconfigured_res.reason_codes

    llm_reg = registry.get_agent("llm_assisted_agent")
    assert llm_reg.is_optional is True
    l_res = llm_reg.execute(dummy_input)
    assert l_res.status == AgentStatus.SKIPPED
    assert "AGENT_NOT_CONFIGURED" in l_res.reason_codes


@pytest.mark.unit
def test_orchestrator_clean_traffic_full_pipeline():
    """Orchestrator full pipeline: clean event produces ALLOW with all 7 agents recorded."""
    orchestrator = AnalysisOrchestrator()
    event = _make_event(
        destination_host="approved.corp.local",
        content="Hello world, this is a clean business memo.",
    )

    response = orchestrator.analyze(event)

    assert response.policy_decision == PolicyDecision.ALLOW
    assert response.analysis_complete is True
    assert response.inspection_status == InspectionStatus.INSPECTED
    assert len(response.agent_results) == FIXED_AGENT_COUNT
    assert response.is_placeholder is False
    assert "ALLOW" in response.explanation

    # Verify optional agents are present as skipped
    skipped_agents = [r for r in response.agent_results if r.status == AgentStatus.SKIPPED]
    assert len(skipped_agents) >= 2
    orchestrator.shutdown()


@pytest.mark.unit
def test_orchestrator_slow_agent_timeout_enforced():
    """Orchestrator timeout: worker thread timeout aborts slow agent and sets TIMED_OUT."""
    # Custom registry overriding content agent with slow agent (1.0s delay)
    slow_agent = SlowFakeAgent(delay_seconds=1.0)
    registry = create_default_agent_registry(overrides={"content_inspection_agent": slow_agent})

    # Tight timeout of 0.1 seconds
    settings = Settings(per_agent_timeout_seconds=0.10)
    orchestrator = AnalysisOrchestrator(registry=registry, settings=settings)

    event = _make_event(destination_host="approved.corp.local")
    start = time.perf_counter()
    response = orchestrator.analyze(event)
    duration = time.perf_counter() - start

    # Prove timeout stopped work in ~0.1s rather than running the full 1.0s
    assert duration < 0.6, f"Execution took {duration}s; timeout was not enforced!"

    # Verify content agent timed out and analysis is marked incomplete
    content_res = next(r for r in response.agent_results if r.agent_name == "slow_fake_agent")
    assert content_res.status == AgentStatus.TIMED_OUT
    assert content_res.error_code == "AGENT_EXECUTION_TIMEOUT"
    assert response.analysis_complete is False

    # Row 5 applies because analysis is incomplete -> ESCALATE
    assert response.policy_decision == PolicyDecision.ESCALATE
    orchestrator.shutdown()


@pytest.mark.unit
def test_orchestrator_crashing_agent_handled_visibly():
    """Orchestrator crash safety: agent exception is caught and marked FAILED."""
    crash_agent = CrashingFakeAgent()
    registry = create_default_agent_registry(overrides={"content_inspection_agent": crash_agent})
    orchestrator = AnalysisOrchestrator(registry=registry)

    event = _make_event(destination_host="approved.corp.local")
    response = orchestrator.analyze(event)

    crash_res = next(r for r in response.agent_results if r.agent_name == "crashing_fake_agent")
    assert crash_res.status == AgentStatus.FAILED
    assert response.analysis_complete is False
    assert response.policy_decision == PolicyDecision.ESCALATE
    orchestrator.shutdown()


@pytest.mark.unit
def test_orchestrator_output_bounding_enforced():
    """Orchestrator bounding: agent emitting 75 findings is capped at 50."""
    excessive_agent = ExcessiveFindingsAgent()
    registry = create_default_agent_registry(
        overrides={"content_inspection_agent": excessive_agent}
    )
    settings = Settings(max_agent_findings=50)
    orchestrator = AnalysisOrchestrator(registry=registry, settings=settings)

    event = _make_event(destination_host="approved.corp.local")
    response = orchestrator.analyze(event)

    res = next(r for r in response.agent_results if r.agent_name == "excessive_findings_agent")
    assert len(res.findings) == 50
    assert any("Findings count capped" in lim for lim in res.limitations)
    orchestrator.shutdown()


@pytest.mark.unit
def test_orchestrator_mandatory_policy_block_cannot_be_overridden():
    """Orchestrator authority: mandatory secret rule enforces BLOCK regardless of score."""
    orchestrator = AnalysisOrchestrator()
    # Payload with synthetic test secret
    event = _make_event(
        destination_host="approved.corp.local",
        content="Credentials: ARGUS_TEST_KEY_4a8f9b2c3d4e5f6a",
    )

    response = orchestrator.analyze(event)

    assert response.policy_decision == PolicyDecision.BLOCK
    assert "POL-MAND-SEC-001" in response.matched_rule_ids
    assert "DECISION_ROW_2_MANDATORY_BLOCK" in response.reason_codes
    assert "BLOCKED" in response.explanation
    orchestrator.shutdown()


@pytest.mark.unit
def test_interaction_metadata_only_approved_and_high_score():
    """Interaction: Row 4 ALLOW (metadata_only to approved) raised to ESCALATE by Row 6."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(
        destination_host="approved.corp.local",
        inspection_status=InspectionStatus.METADATA_ONLY,
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[],
        analysis_complete=True,
        risk_score=78.0,
    )
    assert res.deciding_row == 6
    assert res.policy_decision == PolicyDecision.ESCALATE


@pytest.mark.unit
def test_interaction_incomplete_analysis_and_advisory_warn():
    """Interaction: Row 5 ESCALATE (incomplete analysis) supersedes Row 3 WARN."""
    policy = get_active_policy()
    engine = DeterministicDecisionEngine(policy=policy)
    event = _make_event(destination_host="approved.corp.local")

    advisory_warn = PolicyRule(
        rule_id="POL-ADV-001",
        name="Advisory Warn",
        rule_type=RuleType.ADVISORY,
        action=PolicyDecision.WARN,
    )

    res = engine.evaluate(
        event=event,
        destination_class=DestinationClass.APPROVED,
        matched_rules=[advisory_warn],
        analysis_complete=False,
        risk_score=20.0,
    )
    assert res.deciding_row == 5
    assert res.policy_decision == PolicyDecision.ESCALATE


class MalformedOutputAgent(BaseAgent):
    """Agent that returns an invalid non-Pydantic result to verify schema sanitization."""

    def __init__(self) -> None:
        super().__init__(
            agent_name="malformed_agent",
            version="1.0.0",
            description="Agent returning invalid non-model output.",
        )

    def _process(self, input_data: AgentInput):  # type: ignore[override]
        return "this is not an AgentResult"  # type: ignore[return-value]


@pytest.mark.unit
def test_orchestrator_malformed_agent_output_sanitized():
    """Orchestrator schema safety: malformed output safely marked FAILED without crash."""
    malformed_agent = MalformedOutputAgent()
    registry = create_default_agent_registry(
        overrides={"content_inspection_agent": malformed_agent}
    )
    orchestrator = AnalysisOrchestrator(registry=registry)

    event = _make_event(destination_host="approved.corp.local")
    response = orchestrator.analyze(event)

    res = next(r for r in response.agent_results if r.agent_name == "malformed_agent")
    assert res.status == AgentStatus.FAILED
    assert res.error_code is not None
    assert "AGENT_ERROR" in res.error_code or res.error_code == "INVALID_AGENT_OUTPUT_SCHEMA"
    assert response.analysis_complete is False
    assert response.policy_decision == PolicyDecision.ESCALATE
    orchestrator.shutdown()


@pytest.mark.unit
def test_orchestrator_explanation_after_decision():
    """Orchestrator Stage 5: explanation reflects final decision from Stage 4."""
    orchestrator = AnalysisOrchestrator()
    event = _make_event(
        destination_host="approved.corp.local",
        content="Credentials: SK-ARGUS-TEST-prod9876543210zyxwvutsrq",
    )

    response = orchestrator.analyze(event)

    # Verify decision is BLOCK
    assert response.policy_decision == PolicyDecision.BLOCK

    # Verify explanation explicitly mentions BLOCKED and cites matched rule POL-MAND-SEC-001
    assert "BLOCKED" in response.explanation
    assert "POL-MAND-SEC-001" in response.explanation

    # Verify explanation result in agent_results
    exp_res = next(r for r in response.agent_results if r.agent_name == "explanation_agent")
    assert exp_res.status == AgentStatus.COMPLETED
    assert exp_res.findings[0].metadata["final_decision"] == "BLOCK"
    orchestrator.shutdown()
