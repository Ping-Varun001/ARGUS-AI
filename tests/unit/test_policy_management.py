"""Unit tests for Phase 18: Policy Management & Admin Safety.

Tests:
1. Declarative condition operators and rejection of unknown operators.
2. Code/expression injection defense (rejects eval, exec, __import__, scripts, templates).
3. Rule ID alphanumeric and format validation.
4. Mandatory safeguard: Synthetic secrets blocking rule cannot be removed.
5. Mandatory safeguard: Prohibited destinations blocking rule cannot be removed.
6. Mandatory safeguard: Inspection matrix must unconditionally map PROHIBITED to BLOCK.
7. Mandatory safeguard: Self-lockout prevention (localhost / 127.0.0.1 in deny_list rejected).
8. Mandatory safeguard: Fail-closed outage decision cannot be ALLOW.
9. Structured safe diff computation between policy versions.
10. Policy version string format validation.
"""

import pytest
from pydantic import ValidationError

from argus_ai.core.decisions import InspectionStatus, PolicyDecision
from argus_ai.core.policy_types import DestinationClass
from argus_ai.policy.defaults import create_default_policy
from argus_ai.policy.schema import (
    MandatorySafeguardError,
    PolicyConfig,
    PolicyRule,
    RuleType,
    compute_policy_diff,
    validate_mandatory_safeguards,
)


def test_declarative_condition_operators():
    """1. Declarative Condition Operators: Supports equals, in, contains, gte; rejects unknown."""
    # Valid operators
    for op in ("equals", "in", "contains", "gte"):
        rule = PolicyRule(
            rule_id="RULE-VALID-001",
            name="Valid Rule",
            operator=op,  # type: ignore
            action=PolicyDecision.WARN,
        )
        assert rule.operator == op

    # Unknown operator rejected
    with pytest.raises(ValidationError):
        PolicyRule(
            rule_id="RULE-INVALID-001",
            name="Invalid Op Rule",
            operator="regex_match_arbitrary",  # type: ignore
            action=PolicyDecision.WARN,
        )


def test_code_expression_injection_defense():
    """2. Code & Expression Injection Defense: Rejects dynamic code execution patterns."""
    dangerous_payloads = [
        "eval('__import__(\"os\").system(\"id\")')",
        "exec('import sys')",
        "__class__.__bases__[0]",
        "lambda x: x",
        "def exploit(): pass",
        "subprocess.Popen(['ls'])",
        "<script>alert(1)</script>",
        "javascript:void(0)",
        "${malicious_env_var}",
        "{{7*7}}",
        "drop table users; --",
    ]

    for payload in dangerous_payloads:
        # In rule name
        with pytest.raises(ValidationError, match="unsafe expression pattern"):
            PolicyRule(
                rule_id="POL-TEST-001",
                name=payload,
                action=PolicyDecision.WARN,
            )

        # In description
        with pytest.raises(ValidationError, match="unsafe expression pattern"):
            PolicyRule(
                rule_id="POL-TEST-001",
                name="Safe Name",
                description=payload,
                action=PolicyDecision.WARN,
            )

        # In category
        with pytest.raises(ValidationError, match="unsafe expression pattern"):
            PolicyRule(
                rule_id="POL-TEST-001",
                name="Safe Name",
                category=payload,
                action=PolicyDecision.WARN,
            )


def test_rule_id_format_validation():
    """3. Rule ID Validation: Alphanumeric, dashes, and underscores only."""
    # Valid IDs
    valid_rule = PolicyRule(
        rule_id="POL-MAND_001-A",
        name="Valid Rule ID",
        action=PolicyDecision.WARN,
    )
    assert valid_rule.rule_id == "POL-MAND_001-A"

    # Invalid IDs (spaces, special chars)
    invalid_ids = [
        "POL MAND 001",
        "POL@001",
        "POL;DROP TABLE",
        "POL/001",
        "POL$001",
    ]
    for bad_id in invalid_ids:
        with pytest.raises(ValidationError, match="Invalid rule_id"):
            PolicyRule(
                rule_id=bad_id,
                name="Bad ID",
                action=PolicyDecision.WARN,
            )


def test_mandatory_safeguard_secrets_block_cannot_be_removed():
    """4. Mandatory Safeguard: Attempting to remove secrets blocking rule is rejected."""
    policy = create_default_policy()
    # Remove the secrets blocking rule
    policy.rules = [r for r in policy.rules if r.category != "synthetic_secret"]

    with pytest.raises(MandatorySafeguardError, match="BLOCK rule for synthetic secrets"):
        validate_mandatory_safeguards(policy)


def test_mandatory_safeguard_prohibited_destinations_cannot_be_removed():
    """5. Mandatory Safeguard: Attempting to remove prohibited destinations rule is rejected."""
    policy = create_default_policy()
    # Remove prohibited destination blocking rule
    policy.rules = [
        r for r in policy.rules if r.target_destination != DestinationClass.PROHIBITED
    ]

    with pytest.raises(MandatorySafeguardError, match="BLOCK rule for prohibited destinations"):
        validate_mandatory_safeguards(policy)


def test_mandatory_safeguard_matrix_prohibited_must_be_block():
    """6. Mandatory Safeguard: Prohibited destinations in inspection matrix must be BLOCK."""
    policy = create_default_policy()
    # Attempt weakening: set PROHIBITED to ALLOW for inspected traffic
    policy.inspection_policy.matrix[InspectionStatus.INSPECTED][
        DestinationClass.PROHIBITED
    ] = PolicyDecision.ALLOW

    with pytest.raises(
        MandatorySafeguardError,
        match="evaluate to BLOCK under all inspection statuses",
    ):
        validate_mandatory_safeguards(policy)


def test_mandatory_safeguard_self_lockout_loopback_denied():
    """7. Mandatory Safeguard: Loopback / management interface cannot be in deny_list."""
    policy = create_default_policy()
    # Attempt adding localhost to deny_list
    policy.destination_categories.deny_list.append("localhost")

    with pytest.raises(MandatorySafeguardError, match="Self-lockout safeguard violation"):
        validate_mandatory_safeguards(policy)

    # Attempt adding 127.0.0.1
    policy.destination_categories.deny_list = ["127.0.0.1"]
    with pytest.raises(MandatorySafeguardError, match="Self-lockout safeguard violation"):
        validate_mandatory_safeguards(policy)


def test_mandatory_safeguard_fail_closed_outage_allowed_rejected():
    """8. Mandatory Safeguard: Fail-closed outage decision cannot be ALLOW."""
    policy = create_default_policy()
    policy.failure_policy.mode = "fail-closed"
    policy.failure_policy.outage_decision = PolicyDecision.ALLOW

    with pytest.raises(MandatorySafeguardError, match="outage_decision as ALLOW"):
        validate_mandatory_safeguards(policy)


def test_compute_policy_diff_structural_accuracy():
    """9. Policy Diff: Accurately identifies added, removed, and modified rules and destinations."""
    before = create_default_policy()
    before.policy_version = "1.0.0"

    after = create_default_policy()
    after.policy_version = "1.1.0"
    # Add a new advisory rule
    new_rule = PolicyRule(
        rule_id="POL-ADV-NEW-001",
        name="New Advisory Rule",
        rule_type=RuleType.ADVISORY,
        action=PolicyDecision.WARN,
    )
    after.rules.append(new_rule)
    # Add a new allow destination
    after.destination_categories.allow_list.append("new-partner.test")
    # Add a new deny destination
    after.destination_categories.deny_list.append("new-malware.test")

    diff = compute_policy_diff(before, after)
    assert diff["before_version"] == "1.0.0"
    assert diff["after_version"] == "1.1.0"
    assert "POL-ADV-NEW-001" in diff["rules_diff"]["added"]
    assert "new-partner.test" in diff["destinations_diff"]["allow_list"]["added"]
    assert "new-malware.test" in diff["destinations_diff"]["deny_list"]["added"]


def test_policy_version_format_validation():
    """10. Policy Version Format: Requires alphanumeric and dots/dashes."""
    policy = create_default_policy()
    policy.policy_version = "2.0.1-rc1"
    assert policy.policy_version == "2.0.1-rc1"

    with pytest.raises(ValidationError, match="Invalid policy_version"):
        PolicyConfig(
            policy_id="test-id",
            policy_version="invalid version with spaces",
            destination_categories=policy.destination_categories,
            inspection_policy=policy.inspection_policy,
        )
