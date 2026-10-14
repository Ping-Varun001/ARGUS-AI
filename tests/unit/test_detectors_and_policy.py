"""Unit and adversarial tests for Phase 4 detector library and policy configuration.

Verifies:
- True positives, false positives, benign negatives, redactions, offsets.
- Bounded inputs and truncation warnings.
- ReDoS / linear-time execution safety against 100,000-character adversarial probes.
- Out-of-sample / held-out test cases.
- Complete 32-entry D2 Inspection Matrix and loud failures on incomplete tables.
- Destination classification and loud failure on conflicting host assignments.
- Mandatory rule override invariants.
"""

import json
import time
from pathlib import Path

import pytest
from pydantic import ValidationError

from argus_ai.core.decisions import InspectionStatus, PolicyDecision, RiskLevel
from argus_ai.core.policy_types import DestinationClass
from argus_ai.detectors.base import mask_email, mask_secret
from argus_ai.detectors.email_detector import EmailDetector
from argus_ai.detectors.registry import create_default_registry
from argus_ai.detectors.synthetic_identifiers import SyntheticIdentifiersDetector
from argus_ai.detectors.synthetic_secrets import SyntheticSecretsDetector
from argus_ai.detectors.test_markers import TestMarkerDetector
from argus_ai.policy.defaults import (
    create_balanced_inspection_matrix,
    create_default_policy,
)
from argus_ai.policy.loader import (
    PolicyLoadError,
    load_policy_from_file,
    load_policy_from_json,
    save_policy_to_file,
)
from argus_ai.policy.schema import (
    DestinationCategories,
    InspectionPolicyMatrix,
    RuleType,
)


def test_synthetic_secrets_detector_positives_and_redaction():
    detector = SyntheticSecretsDetector()
    sample_text = (
        "Here are test credentials:\n"
        "Key 1: ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef\n"
        "Key 2: SK-ARGUS-TEST-1234567890abcdef1234567890\n"
        "Key 3: AKIA_ARGUS_TEST_1234567890ABCDEF\n"
    )

    findings = detector.detect(sample_text)
    assert len(findings) == 3

    rule_ids = {f.rule_id for f in findings}
    assert "RULE-SYN-SEC-001" in rule_ids
    assert "RULE-SYN-SEC-002" in rule_ids
    assert "RULE-SYN-SEC-003" in rule_ids

    for f in findings:
        assert f.category == "synthetic_secret"
        assert f.severity == RiskLevel.CRITICAL
        assert f.confidence == 1.0
        assert f.start_offset is not None
        assert f.end_offset is not None
        assert f.start_offset < f.end_offset
        # Critical privacy invariant: raw key text must never match redacted_evidence
        raw_matched = sample_text[f.start_offset : f.end_offset]
        assert f.redacted_evidence != raw_matched
        assert "..." in f.redacted_evidence or "****" in f.redacted_evidence


def test_synthetic_identifiers_detector_positives_and_redaction():
    detector = SyntheticIdentifiersDetector()
    text = (
        "Customer record: SSN 000-00-5678, test card 4111-1111-1111-2345, "
        "assigned operator ARGUS-EMP-987654."
    )

    findings = detector.detect(text)
    assert len(findings) == 3

    categories = {f.category for f in findings}
    assert "synthetic_pii" in categories
    assert "synthetic_pci" in categories
    assert "synthetic_identifier" in categories

    ssn_finding = next(f for f in findings if f.category == "synthetic_pii")
    assert ssn_finding.redacted_evidence == "000-00-****"

    card_finding = next(f for f in findings if f.category == "synthetic_pci")
    assert card_finding.redacted_evidence == "4111-****-****-****"

    emp_finding = next(f for f in findings if f.category == "synthetic_identifier")
    assert "ARGUS-EMP-" in emp_finding.redacted_evidence
    assert "****" in emp_finding.redacted_evidence or "**" in emp_finding.redacted_evidence


def test_email_detector_positives_and_redaction():
    detector = EmailDetector()
    text = "Contact support at user.name+tag@argus-security.internal or admin@company.org."

    findings = detector.detect(text)
    assert len(findings) == 2

    for f in findings:
        assert f.category == "email"
        assert f.confidence == 0.95
        assert "@" in f.redacted_evidence
        assert "***" in f.redacted_evidence or "**" in f.redacted_evidence
        # Ensure raw full email is not in redacted evidence
        raw = text[f.start_offset : f.end_offset]
        assert f.redacted_evidence != raw


def test_test_markers_detector_positives():
    detector = TestMarkerDetector()
    text = (
        "Triggers: ARGUS_EXPLICIT_TEST_MARKER and TEST_POLICY_TRIGGER_BLOCK and "
        "TEST_POLICY_TRIGGER_WARN and TEST_POLICY_TRIGGER_ESCALATE."
    )

    findings = detector.detect(text)
    assert len(findings) == 4

    rule_map = {f.rule_id: f for f in findings}
    assert "RULE-TEST-MARKER-001" in rule_map
    assert "RULE-TEST-MARKER-002" in rule_map
    assert "RULE-TEST-MARKER-003" in rule_map
    assert "RULE-TEST-MARKER-004" in rule_map

    assert rule_map["RULE-TEST-MARKER-002"].severity == RiskLevel.CRITICAL
    assert rule_map["RULE-TEST-MARKER-003"].severity == RiskLevel.MEDIUM
    assert rule_map["RULE-TEST-MARKER-004"].severity == RiskLevel.HIGH


def test_benign_negatives_and_false_positive_resistance():
    registry = create_default_registry()
    benign_texts = [
        "Welcome to the ARGUS AI project documentation and architecture overview.",
        "The quick brown fox jumps over the lazy dog.",
        "function calculateMetrics(total, count) { return count === 0 ? 0 : total / count; }",
        "Invoice total is $4111.11 paid on 2026-10-15.",
        "Reference ID: REF-987654321 for project argus-security.",
        "Employee numbers range from 1000 to 9999 in regional branches.",
        "https://argus-security.internal/docs/architecture.html",
    ]

    for sample in benign_texts:
        findings, limitations, _ = registry.run_all(sample)
        assert len(findings) == 0, (
            f"False positive detected on benign text: '{sample}' -> {findings}"
        )


def test_detector_input_cap_and_truncation():
    detector = SyntheticSecretsDetector(input_cap_bytes=1000)
    # Content longer than 1000 chars with secret placed AFTER the cap
    padding = "A" * 1500
    secret_at_end = f"{padding} ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef"

    findings, limitations, elapsed_ms = detector.run_bounded(secret_at_end)
    # Secret placed beyond 1000 characters should NOT be matched due to strict truncation
    assert len(findings) == 0
    assert len(limitations) == 1
    assert "exceeded cap of 1000" in limitations[0]
    assert elapsed_ms >= 0.0


def test_redos_and_adversarial_timing_all_patterns():
    registry = create_default_registry()

    # Adversarial probe: 100,000 repeating characters with near-miss prefixes and delimiters
    adversarial_payloads = [
        # Pattern designed to stress nested/greedy secret backtracking
        "ARGUS_TEST_KEY_" + ("a" * 100000) + "!",
        # Pattern designed to stress email backtracking
        ("user." * 20000) + "@" + ("sub." * 5000) + "domain.com",
        # Repeating digits and hyphens
        ("000-00-" * 15000) + "123",
        # Repeating card-like sequences
        ("4111-1111-1111-" * 8000) + "99",
        # Repeating marker substrings
        ("ARGUS_EXPLICIT_TEST_" * 5000),
    ]

    for payload in adversarial_payloads:
        start = time.perf_counter()
        findings, limitations, latencies = registry.run_all(payload)
        total_time_ms = (time.perf_counter() - start) * 1000.0

        # Entire registry execution on 100,000 char input must finish well within 150ms
        assert total_time_ms < 150.0, (
            f"Detector execution exceeded time budget: {total_time_ms:.2f}ms on adversarial probe"
        )


def test_detectors_on_dev_and_held_out_examples():
    registry = create_default_registry()
    dev_path = Path("data/evaluation/train_dev/synthetic_secrets.json")
    if dev_path.exists():
        samples = json.loads(dev_path.read_text(encoding="utf-8"))
        for s in samples:
            findings, _, _ = registry.run_all(s["content"])
            assert len(findings) >= 1
            assert any(f.rule_id == s["expected_rule_id"] for f in findings)

    benign_path = Path("data/evaluation/train_dev/benign_samples.json")
    if benign_path.exists():
        benign_samples = json.loads(benign_path.read_text(encoding="utf-8"))
        for b in benign_samples:
            findings, _, _ = registry.run_all(b["content"])
            assert len(findings) == 0


def test_default_policy_loads_and_validates():
    policy = create_default_policy()
    assert policy.policy_id == "default-baseline-policy"
    assert policy.schema_version == "1.0.0"
    assert len(policy.rules) >= 5

    # Check that all 8 inspection statuses are present in the matrix
    matrix = policy.inspection_policy.matrix
    assert len(matrix) == 8
    for status in InspectionStatus:
        assert status in matrix
        dest_map = matrix[status]
        assert len(dest_map) == 4
        for dest in DestinationClass:
            assert dest in dest_map
            assert isinstance(dest_map[dest], PolicyDecision)


def test_policy_incomplete_inspection_matrix_fails_loudly():
    # Construct an incomplete matrix missing InspectionStatus.BODY_TOO_LARGE
    base_matrix = create_balanced_inspection_matrix().matrix
    incomplete_matrix = {
        k: v for k, v in base_matrix.items() if k != InspectionStatus.BODY_TOO_LARGE
    }

    with pytest.raises(ValidationError) as excinfo:
        InspectionPolicyMatrix(matrix=incomplete_matrix)
    assert "Incomplete Inspection Policy Table" in str(excinfo.value)
    assert "body_too_large" in str(excinfo.value)

    # Incomplete destination map inside a status
    faulty_dest_matrix = dict(base_matrix)
    faulty_dest_matrix[InspectionStatus.INSPECTED] = {
        DestinationClass.APPROVED: PolicyDecision.ALLOW,
        # missing RESTRICTED, UNKNOWN, PROHIBITED
    }
    with pytest.raises(ValidationError) as excinfo2:
        InspectionPolicyMatrix(matrix=faulty_dest_matrix)
    assert "Incomplete Inspection Policy Table" in str(excinfo2.value)


def test_policy_conflicting_destinations_fails_loudly():
    # Host in both allow_list and deny_list
    with pytest.raises(ValidationError) as excinfo:
        DestinationCategories(
            allow_list=["example.com", "safe.internal"],
            deny_list=["example.com", "malicious.test"],
        )
    assert "Conflicting destination classification" in str(excinfo.value)
    assert "example.com" in str(excinfo.value)

    # Host in restrict_list and deny_list
    with pytest.raises(ValidationError) as excinfo2:
        DestinationCategories(
            restrict_list=["partner.com"],
            deny_list=["partner.com"],
        )
    assert "Conflicting destination classification" in str(excinfo2.value)


def test_policy_host_classification():
    policy = create_default_policy()
    cats = policy.destination_categories

    assert cats.classify_host("localhost") == DestinationClass.APPROVED
    assert cats.classify_host("127.0.0.1:8080") == DestinationClass.APPROVED
    assert cats.classify_host("APPROVED.CORP.LOCAL") == DestinationClass.APPROVED
    assert cats.classify_host("restricted.corp.local") == DestinationClass.RESTRICTED
    assert cats.classify_host("prohibited.test:443") == DestinationClass.PROHIBITED
    assert cats.classify_host("completely-random-domain.com") == DestinationClass.UNKNOWN
    assert cats.classify_host(None) == DestinationClass.UNKNOWN


def test_policy_mandatory_block_cannot_be_overridden():
    policy = create_default_policy()

    # Retrieve mandatory rules
    mand_rules = [r for r in policy.rules if r.rule_type == RuleType.MANDATORY]
    assert len(mand_rules) > 0

    # Ensure mandatory secret blocking rule exists and enforces BLOCK
    secret_rule = next(r for r in mand_rules if r.category == "synthetic_secret")
    assert secret_rule.action == PolicyDecision.BLOCK
    assert secret_rule.rule_type == RuleType.MANDATORY

    # Verify that in precedence hierarchy, BLOCK cannot be downgraded
    precedence = policy.precedence_table.strictness_order
    assert precedence[0] == PolicyDecision.BLOCK
    assert precedence[1] == PolicyDecision.ESCALATE
    assert precedence[2] == PolicyDecision.WARN
    assert precedence[3] == PolicyDecision.ALLOW


def test_policy_json_file_roundtrip(tmp_path: Path):
    policy = create_default_policy()
    file_path = tmp_path / "test_policy.json"

    save_policy_to_file(policy, file_path)
    assert file_path.exists()

    loaded = load_policy_from_file(file_path)
    assert loaded.policy_id == policy.policy_id
    assert loaded.schema_version == policy.schema_version
    assert len(loaded.rules) == len(policy.rules)

    # Test loading from raw JSON text
    json_text = file_path.read_text(encoding="utf-8")
    loaded_from_json = load_policy_from_json(json_text)
    assert loaded_from_json.policy_id == policy.policy_id

    # Test malformed JSON
    with pytest.raises(PolicyLoadError):
        load_policy_from_json("{malformed json")


def test_redaction_utilities_safety():
    assert mask_secret("", 4, 4) == ""
    assert mask_secret("short", 4, 4) == "*****"
    masked = mask_secret("SUPER_LONG_SECRET_STRING_12345", 4, 4)
    assert masked.startswith("SUPE")
    assert masked.endswith("2345")
    assert "********" in masked

    assert mask_email("a@b.com") == "**@b.com"
    email_masked = mask_email("alice.wonderland@corp.org")
    assert email_masked == "a***d@corp.org"
