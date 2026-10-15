"""Unit tests for Phase 6: Destination Trust and Policy Evaluation Agents.

Verifies:
1. DestinationTrustAgent:
   - All four destination classes: approved, restricted, unknown, prohibited.
   - Safe host normalization: schemes, paths, queries, ports (IPv4 & IPv6), trailing dots.
   - Homoglyph / lookalike domain resistance via IDN / Punycode conversion.
   - Malformed / missing destination handling (classified as unknown without reputation claims).
   - Agent timeout handling.
2. PolicyEvaluationAgent:
   - Mandatory rule matching: synthetic secret, prohibited destination, test markers.
   - Combined rules: synthetic PII + unknown destination.
   - Combined rule non-match: synthetic PII + approved destination.
   - Advisory rule matching: email detection.
   - Non-matching clean events.
   - Missing fields and empty prior findings.
   - Invalid / conflicting policy configuration detection (fails visibly, never
     silently disables controls).
   - Agent timeout handling.
   - Verification that the agent returns evidence only and does not enforce network actions.
"""

import time

import pytest

from argus_ai.agents.contracts import AgentInput
from argus_ai.agents.destination_trust import DestinationTrustAgent, normalize_host
from argus_ai.agents.policy_evaluation import PolicyEvaluationAgent
from argus_ai.core.decisions import AgentStatus, InspectionStatus, RiskLevel
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.policy.defaults import create_default_policy


def _make_agent_input(
    destination_host: str | None = "approved.corp.local",
    destination_port: int = 443,
    prior_findings: list[Finding] | None = None,
    session_id: str | None = None,
    timeout_seconds: float = 2.0,
) -> AgentInput:
    """Helper to construct a valid AgentInput for testing."""
    event = NormalizedEvent(
        event_id="evt-test-uuid-001",
        correlation_id="corr-test-uuid-001",
        method="POST",
        scheme="https",
        destination_host=destination_host or "",
        destination_port=destination_port,
        sanitized_path="/api/test",
        inspection_status=InspectionStatus.INSPECTED,
        pseudonymous_session_id=session_id,
    )
    return AgentInput(
        event_id="evt-test-uuid-001",
        correlation_id="corr-test-uuid-001",
        normalized_event=event,
        relevant_prior_findings=prior_findings or [],
        policy_version="1.0.0",
        timeout_seconds=timeout_seconds,
    )


def _make_test_finding(
    rule_id: str,
    category: str,
    severity: RiskLevel = RiskLevel.MEDIUM,
    redacted_evidence: str = "[TEST EVIDENCE]",
    detector_name: str = "test_detector",
) -> Finding:
    """Helper to construct a valid Finding schema object."""
    return Finding(
        detector_name=detector_name,
        rule_id=rule_id,
        category=category,
        severity=severity,
        confidence=1.0,
        redacted_evidence=redacted_evidence,
    )


# ============================================================================
# DESTINATION TRUST AGENT TESTS
# ============================================================================


@pytest.mark.unit
def test_normalize_host_schemes_and_paths():
    """Verify normalize_host safely strips schemes, paths, queries, and fragments."""
    # Full URL with scheme, explicit port, path, query, and fragment
    host, port, _ = normalize_host("https://approved.corp.local:443/api/v1/resource?query=1#frag")
    assert host == "approved.corp.local"
    assert port == 443

    # Full URL without explicit port
    host, port, _ = normalize_host("https://approved.corp.local/api/v1/resource")
    assert host == "approved.corp.local"
    assert port is None

    # Host with path and query but no scheme
    host, port, _ = normalize_host("restricted.corp.local/v1/test?token=abc")
    assert host == "restricted.corp.local"


@pytest.mark.unit
def test_normalize_host_ports():
    """Verify port extraction and stripping for hostnames, IPv4, and IPv6."""
    # Host with port
    host, port, _ = normalize_host("approved.corp.local:8080")
    assert host == "approved.corp.local"
    assert port == 8080

    # IPv4 with port
    host, port, _ = normalize_host("127.0.0.1:8000")
    assert host == "127.0.0.1"
    assert port == 8000

    # IPv6 with port
    host, port, _ = normalize_host("[::1]:8081")
    assert host == "::1"
    assert port == 8081

    # Plain IPv6
    host, port, _ = normalize_host("[2001:db8::1]")
    assert host == "2001:db8::1"
    assert port is None


@pytest.mark.unit
def test_normalize_host_trailing_dot_and_case():
    """Verify FQDN trailing dot and uppercase letters are normalized to lowercase."""
    host, _, _ = normalize_host("Approved.CORP.Local.")
    assert host == "approved.corp.local"


@pytest.mark.unit
def test_normalize_host_lookalike_punycode_resistance():
    """Verify Unicode homoglyph lookalikes are safely Punycode-encoded, preventing spoofing."""
    # "apprоved.corp.local" where 'о' is Cyrillic (U+043E), not Latin 'o' (U+006F)
    cyrillic_host = "appr\u043eved.corp.local"
    host, _, lims = normalize_host(cyrillic_host)
    assert host is not None
    assert host.startswith("xn--")
    assert "Punycode" in lims[0]
    # Ensure it does NOT match the ASCII "approved.corp.local"
    assert host != "approved.corp.local"


@pytest.mark.unit
def test_normalize_host_missing_and_empty():
    """Verify None or empty destination returns None host and limitation."""
    host, port, lims = normalize_host(None)
    assert host is None
    assert "missing" in lims[0].lower()

    host, port, lims = normalize_host("   ")
    assert host is None


@pytest.mark.unit
def test_destination_agent_approved():
    """Verify approved destination produces approved finding and reason code."""
    agent = DestinationTrustAgent()
    inp = _make_agent_input(destination_host="approved.corp.local")
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert result.findings[0].category == "destination_class"
    assert result.findings[0].rule_id == "DEST-APPROVED"
    assert result.findings[0].severity == RiskLevel.LOW
    assert "DESTINATION_APPROVED" in result.reason_codes
    assert "approved" in result.findings[0].redacted_evidence


@pytest.mark.unit
def test_destination_agent_restricted():
    """Verify restricted destination produces restricted finding and reason code."""
    agent = DestinationTrustAgent()
    inp = _make_agent_input(destination_host="partner-api.external.com")
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert result.findings[0].rule_id == "DEST-RESTRICTED"
    assert result.findings[0].severity == RiskLevel.MEDIUM
    assert "DESTINATION_RESTRICTED" in result.reason_codes


@pytest.mark.unit
def test_destination_agent_prohibited():
    """Verify prohibited destination produces prohibited finding with HIGH severity."""
    agent = DestinationTrustAgent()
    inp = _make_agent_input(destination_host="prohibited.test")
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert result.findings[0].rule_id == "DEST-PROHIBITED"
    assert result.findings[0].severity == RiskLevel.HIGH
    assert "DESTINATION_PROHIBITED" in result.reason_codes


@pytest.mark.unit
def test_destination_agent_unknown():
    """Verify unlisted destination produces UNKNOWN without malicious claims."""
    agent = DestinationTrustAgent()
    inp = _make_agent_input(destination_host="unlisted-public-service.example.org")
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert result.findings[0].rule_id == "DEST-UNKNOWN"
    assert "DESTINATION_UNKNOWN" in result.reason_codes
    # Invariant: Unknown does not make reputation claims
    assert any("reputation claims" in lim for lim in result.limitations)


@pytest.mark.unit
def test_destination_agent_missing_host():
    """Verify missing destination host produces UNKNOWN with explicit limitation."""
    agent = DestinationTrustAgent()
    inp = _make_agent_input(destination_host=None)
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert result.findings[0].rule_id == "DEST-UNKNOWN"
    assert "DESTINATION_UNKNOWN" in result.reason_codes


@pytest.mark.unit
def test_destination_agent_homoglyph_spoof_fails_to_unknown():
    """Verify homoglyph lookalike does not spoof approved list and falls to UNKNOWN."""
    agent = DestinationTrustAgent()
    # "apprоved.corp.local" with Cyrillic 'о'
    spoofed_host = "appr\u043eved.corp.local"
    inp = _make_agent_input(destination_host=spoofed_host)
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    # Must NOT be classified as approved
    assert result.findings[0].rule_id == "DEST-UNKNOWN"


# ============================================================================
# POLICY EVALUATION AGENT TESTS
# ============================================================================


@pytest.mark.unit
def test_policy_agent_mandatory_secret_block():
    """Verify mandatory synthetic secret block rule triggers BLOCK mandatory action."""
    agent = PolicyEvaluationAgent()
    secret_finding = _make_test_finding(
        rule_id="RULE-SECRET-API-001",
        category="synthetic_secret",
        severity=RiskLevel.CRITICAL,
        redacted_evidence="AKIA[REDACTED]",
    )
    inp = _make_agent_input(
        destination_host="approved.corp.local",
        prior_findings=[secret_finding],
    )
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert "POLICY_MANDATORY_MATCH" in result.reason_codes
    assert "MANDATORY_ACTION_BLOCK" in result.reason_codes
    assert "RULE_MATCH_POL-MAND-SEC-001" in result.reason_codes

    policy_findings = [f for f in result.findings if f.rule_id == "POL-MAND-SEC-001"]
    assert len(policy_findings) == 1
    assert policy_findings[0].severity == RiskLevel.CRITICAL


@pytest.mark.unit
def test_policy_agent_mandatory_prohibited_destination_block():
    """Verify destination-only mandatory rule triggers BLOCK on prohibited host."""
    agent = PolicyEvaluationAgent()
    dest_finding = _make_test_finding(
        rule_id="DEST-PROHIBITED",
        category="destination_class",
        severity=RiskLevel.HIGH,
        redacted_evidence="host=prohibited.test, class=prohibited",
        detector_name="destination_trust_agent",
    )
    inp = _make_agent_input(
        destination_host="prohibited.test",
        prior_findings=[dest_finding],
    )
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert "POLICY_MANDATORY_MATCH" in result.reason_codes
    assert "MANDATORY_ACTION_BLOCK" in result.reason_codes
    assert "RULE_MATCH_POL-MAND-PROHIB-001" in result.reason_codes


@pytest.mark.unit
def test_policy_agent_combined_rule_match_pii_to_unknown():
    """Verify combined rule POL-MAND-PII-RESTRICT matches synthetic PII to unknown destination."""
    agent = PolicyEvaluationAgent()
    pii_finding = _make_test_finding(
        rule_id="RULE-PII-SSN-001",
        category="synthetic_pii",
        severity=RiskLevel.HIGH,
        redacted_evidence="000-[REDACTED]",
    )
    dest_finding = _make_test_finding(
        rule_id="DEST-UNKNOWN",
        category="destination_class",
        severity=RiskLevel.MEDIUM,
        redacted_evidence="host=unknown.example.org, class=unknown",
        detector_name="destination_trust_agent",
    )
    inp = _make_agent_input(
        destination_host="unknown.example.org",
        prior_findings=[pii_finding, dest_finding],
    )
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert "RULE_MATCH_POL-MAND-PII-RESTRICT" in result.reason_codes
    assert "MANDATORY_ACTION_BLOCK" in result.reason_codes


@pytest.mark.unit
def test_policy_agent_combined_rule_non_match_pii_to_approved():
    """Verify synthetic PII to approved destination does NOT trigger POL-MAND-PII-RESTRICT."""
    agent = PolicyEvaluationAgent()
    pii_finding = _make_test_finding(
        rule_id="RULE-PII-SSN-001",
        category="synthetic_pii",
        severity=RiskLevel.HIGH,
        redacted_evidence="000-[REDACTED]",
    )
    dest_finding = _make_test_finding(
        rule_id="DEST-APPROVED",
        category="destination_class",
        severity=RiskLevel.LOW,
        redacted_evidence="host=approved.corp.local, class=approved",
        detector_name="destination_trust_agent",
    )
    inp = _make_agent_input(
        destination_host="approved.corp.local",
        prior_findings=[pii_finding, dest_finding],
    )
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    # Should NOT match POL-MAND-PII-RESTRICT because target_destination is unknown, not approved
    assert "RULE_MATCH_POL-MAND-PII-RESTRICT" not in result.reason_codes


@pytest.mark.unit
def test_policy_agent_advisory_email_warning():
    """Verify advisory rule POL-ADV-WARN-EMAIL produces advisory WARN action."""
    agent = PolicyEvaluationAgent()
    email_finding = _make_test_finding(
        rule_id="RULE-EMAIL-001",
        category="email",
        severity=RiskLevel.MEDIUM,
        redacted_evidence="user@[REDACTED]",
    )
    inp = _make_agent_input(
        destination_host="approved.corp.local",
        prior_findings=[email_finding],
    )
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert "POLICY_ADVISORY_MATCH" in result.reason_codes
    assert "RULE_MATCH_POL-ADV-WARN-EMAIL" in result.reason_codes
    assert "POLICY_MANDATORY_MATCH" not in result.reason_codes


@pytest.mark.unit
def test_policy_agent_test_trigger_markers():
    """Verify all explicit test marker rules trigger their configured actions."""
    agent = PolicyEvaluationAgent()

    # Block marker
    f_block = _make_test_finding(
        rule_id="RULE-TEST-MARKER-002",
        category="test_marker",
        severity=RiskLevel.CRITICAL,
        redacted_evidence="TEST_POLICY_TRIGGER_BLOCK",
    )
    res_b = agent.execute(_make_agent_input(prior_findings=[f_block]))
    assert "RULE_MATCH_POL-MAND-MARKER-BLOCK" in res_b.reason_codes
    assert "MANDATORY_ACTION_BLOCK" in res_b.reason_codes

    # Warn marker
    f_warn = _make_test_finding(
        rule_id="RULE-TEST-MARKER-003",
        category="test_marker",
        severity=RiskLevel.MEDIUM,
        redacted_evidence="TEST_POLICY_TRIGGER_WARN",
    )
    res_w = agent.execute(_make_agent_input(prior_findings=[f_warn]))
    assert "RULE_MATCH_POL-ADV-WARN-MARKER" in res_w.reason_codes

    # Escalate marker
    f_esc = _make_test_finding(
        rule_id="RULE-TEST-MARKER-004",
        category="test_marker",
        severity=RiskLevel.HIGH,
        redacted_evidence="TEST_POLICY_TRIGGER_ESCALATE",
    )
    res_e = agent.execute(_make_agent_input(prior_findings=[f_esc]))
    assert "RULE_MATCH_POL-ADV-ESCALATE-MARKER" in res_e.reason_codes


@pytest.mark.unit
def test_policy_agent_clean_event_no_rules_matched():
    """Verify benign event with approved destination triggers no rules."""
    agent = PolicyEvaluationAgent()
    dest_finding = _make_test_finding(
        rule_id="DEST-APPROVED",
        category="destination_class",
        severity=RiskLevel.LOW,
        redacted_evidence="host=approved.corp.local, class=approved",
        detector_name="destination_trust_agent",
    )
    inp = _make_agent_input(
        destination_host="approved.corp.local",
        prior_findings=[dest_finding],
    )
    result = agent.execute(inp)

    assert result.status == AgentStatus.COMPLETED
    assert result.findings == []
    assert "POLICY_NO_RULES_MATCHED" in result.reason_codes


@pytest.mark.unit
def test_policy_agent_detects_invalid_configuration():
    """Verify invalid policy configuration causes visible failure (never silent allow)."""
    # Create invalid policy object (e.g. empty policy_id)
    policy = create_default_policy()
    policy.policy_id = ""  # Corrupt policy

    agent = PolicyEvaluationAgent(policy=policy)
    inp = _make_agent_input()
    result = agent.execute(inp)

    assert result.status == AgentStatus.FAILED
    assert result.error_code == "INVALID_POLICY_CONFIGURATION"
    assert "POLICY_CONFIG_INVALID" in result.reason_codes
    assert any(
        "Security controls must not be silently disabled" in lim for lim in result.limitations
    )


@pytest.mark.unit
def test_policy_agent_session_attribute_handling():
    """Verify authorized session_id in event metadata is acknowledged in agent limitations."""
    agent = PolicyEvaluationAgent()
    inp = _make_agent_input(session_id="SESS-AUTHORIZED-4321")
    result = agent.execute(inp)

    assert any("SESS-AUTHORIZED-4321" in lim for lim in result.limitations)


@pytest.mark.unit
def test_policy_agent_does_not_mutate_or_enforce():
    """Invariant check: PolicyEvaluationAgent returns findings and recommendations only."""
    agent = PolicyEvaluationAgent()
    f_block = _make_test_finding(
        rule_id="RULE-SECRET-API-001",
        category="synthetic_secret",
        severity=RiskLevel.CRITICAL,
        redacted_evidence="[SECRET]",
    )
    inp = _make_agent_input(prior_findings=[f_block])
    result = agent.execute(inp)

    # Agent returns AgentResult, NOT an EnforcementResult
    assert isinstance(result, AgentResult)
    # Result contains findings citing policy rules
    assert len(result.findings) > 0
    # Confirm limitations state no enforcement authority
    assert any("Decision Engine" in lim for lim in result.limitations)


@pytest.mark.unit
def test_agents_timeout_enforcement():
    """Verify both agents honor deadline timeout budget and return TIMED_OUT status."""
    dest_agent = DestinationTrustAgent()
    policy_agent = PolicyEvaluationAgent()

    # Monkeypatch slow processing
    def slow_process(self, inp):
        time.sleep(0.3)
        return None  # Will time out before returning

    # DestinationTrustAgent timeout
    dest_agent._process = slow_process.__get__(dest_agent, DestinationTrustAgent)
    inp = _make_agent_input(timeout_seconds=0.08)
    res_dest = dest_agent.execute(inp)
    assert res_dest.status == AgentStatus.TIMED_OUT
    assert res_dest.error_code == "AGENT_EXECUTION_TIMEOUT"

    # PolicyEvaluationAgent timeout
    policy_agent._process = slow_process.__get__(policy_agent, PolicyEvaluationAgent)
    res_pol = policy_agent.execute(inp)
    assert res_pol.status == AgentStatus.TIMED_OUT
    assert res_pol.error_code == "AGENT_EXECUTION_TIMEOUT"
