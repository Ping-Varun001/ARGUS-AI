"""Deterministic detector for synthetic identifiers and test PII/PCI formats.

Matches synthetic SSN tokens (000-00-XXXX), test card numbers (4111-1111-1111-XXXX),
and synthetic employee identifiers. No real person PII is handled.
"""

from argus_ai.core.decisions import RiskLevel
from argus_ai.detectors.base import RegexPatternDetector, mask_secret


def redact_ssn(text: str) -> str:
    """Redact synthetic SSN preserving the synthetic prefix."""
    return "000-00-****"


def redact_card(text: str) -> str:
    """Redact test card number preserving standard test prefix."""
    return "4111-****-****-****"


def redact_emp_id(text: str) -> str:
    """Redact synthetic employee identifier."""
    return mask_secret(text, prefix_len=10, suffix_len=2)


SYNTHETIC_IDENTIFIER_RULES = [
    {
        "rule_id": "RULE-SYN-ID-001",
        "category": "synthetic_pii",
        "severity": RiskLevel.HIGH,
        "confidence": 1.0,
        "pattern": r"\b000-00-[0-9]{4}\b",
        "redactor": redact_ssn,
    },
    {
        "rule_id": "RULE-SYN-ID-002",
        "category": "synthetic_pci",
        "severity": RiskLevel.HIGH,
        "confidence": 1.0,
        "pattern": r"\b4111-1111-1111-[0-9]{4}\b",
        "redactor": redact_card,
    },
    {
        "rule_id": "RULE-SYN-ID-003",
        "category": "synthetic_identifier",
        "severity": RiskLevel.MEDIUM,
        "confidence": 1.0,
        "pattern": r"\bARGUS-EMP-[0-9]{4,8}\b",
        "redactor": redact_emp_id,
    },
]


class SyntheticIdentifiersDetector(RegexPatternDetector):
    """Detector matching synthetic PII, PCI, and organization identifiers."""

    def __init__(self, version: str = "1.0.0", input_cap_bytes: int = 65536) -> None:
        super().__init__(
            name="synthetic_identifiers_detector",
            rules=SYNTHETIC_IDENTIFIER_RULES,
            version=version,
            input_cap_bytes=input_cap_bytes,
        )
