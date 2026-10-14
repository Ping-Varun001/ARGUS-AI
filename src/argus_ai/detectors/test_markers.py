"""Deterministic detector for explicit test-marker strings.

Provides explicit triggers for automated testing, pipeline demonstrations, and policy validation.
"""

from argus_ai.core.decisions import RiskLevel
from argus_ai.detectors.base import RegexPatternDetector


def redact_marker(text: str) -> str:
    """Redact test marker for audit compliance."""
    if "_" in text:
        prefix = text.rsplit("_", 1)[0]
        return f"{prefix}_[REDACTED]"
    return "[TEST_MARKER_REDACTED]"


TEST_MARKER_RULES = [
    {
        "rule_id": "RULE-TEST-MARKER-001",
        "category": "test_marker",
        "severity": RiskLevel.CRITICAL,
        "confidence": 1.0,
        "pattern": r"\bARGUS_EXPLICIT_TEST_MARKER\b",
        "redactor": redact_marker,
    },
    {
        "rule_id": "RULE-TEST-MARKER-002",
        "category": "test_marker",
        "severity": RiskLevel.CRITICAL,
        "confidence": 1.0,
        "pattern": r"\bTEST_POLICY_TRIGGER_BLOCK\b",
        "redactor": redact_marker,
    },
    {
        "rule_id": "RULE-TEST-MARKER-003",
        "category": "test_marker",
        "severity": RiskLevel.MEDIUM,
        "confidence": 1.0,
        "pattern": r"\bTEST_POLICY_TRIGGER_WARN\b",
        "redactor": redact_marker,
    },
    {
        "rule_id": "RULE-TEST-MARKER-004",
        "category": "test_marker",
        "severity": RiskLevel.HIGH,
        "confidence": 1.0,
        "pattern": r"\bTEST_POLICY_TRIGGER_ESCALATE\b",
        "redactor": redact_marker,
    },
]


class TestMarkerDetector(RegexPatternDetector):
    """Detector for explicit test trigger markers."""

    __test__ = False

    def __init__(self, version: str = "1.0.0", input_cap_bytes: int = 65536) -> None:
        super().__init__(
            name="test_marker_detector",
            rules=TEST_MARKER_RULES,
            version=version,
            input_cap_bytes=input_cap_bytes,
        )
