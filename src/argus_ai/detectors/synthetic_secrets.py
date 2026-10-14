"""Deterministic detector for blueprint-specified synthetic secrets and tokens.

All patterns represent synthetic test markers only; no live secrets are ever matched or generated.
"""

from argus_ai.core.decisions import RiskLevel
from argus_ai.detectors.base import RegexPatternDetector, mask_secret


def redact_api_key(text: str) -> str:
    """Redact synthetic API key preserving prefix and last 4 characters."""
    prefix = "ARGUS_TEST_KEY_"
    if text.startswith(prefix) and len(text) > len(prefix) + 4:
        return f"{prefix}...{text[-4:]}"
    return mask_secret(text, prefix_len=8, suffix_len=4)


def redact_sk_token(text: str) -> str:
    """Redact synthetic model provider secret token."""
    prefix = "SK-ARGUS-TEST-"
    if text.startswith(prefix) and len(text) > len(prefix) + 4:
        return f"{prefix}...{text[-4:]}"
    return mask_secret(text, prefix_len=14, suffix_len=4)


def redact_cloud_key(text: str) -> str:
    """Redact synthetic cloud service account identifier."""
    prefix = "AKIA_ARGUS_TEST_"
    if text.startswith(prefix) and len(text) > len(prefix) + 4:
        return f"{prefix}...{text[-4:]}"
    return mask_secret(text, prefix_len=16, suffix_len=4)


SYNTHETIC_SECRET_RULES = [
    {
        "rule_id": "RULE-SYN-SEC-001",
        "category": "synthetic_secret",
        "severity": RiskLevel.CRITICAL,
        "confidence": 1.0,
        "pattern": r"\bARGUS_TEST_KEY_[A-Za-z0-9_-]{16,64}\b",
        "redactor": redact_api_key,
    },
    {
        "rule_id": "RULE-SYN-SEC-002",
        "category": "synthetic_secret",
        "severity": RiskLevel.CRITICAL,
        "confidence": 1.0,
        "pattern": r"\bSK-ARGUS-TEST-[A-Za-z0-9]{20,40}\b",
        "redactor": redact_sk_token,
    },
    {
        "rule_id": "RULE-SYN-SEC-003",
        "category": "synthetic_secret",
        "severity": RiskLevel.CRITICAL,
        "confidence": 1.0,
        "pattern": r"\bAKIA_ARGUS_TEST_[A-Z0-9]{16}\b",
        "redactor": redact_cloud_key,
    },
]


class SyntheticSecretsDetector(RegexPatternDetector):
    """Detector matching synthetic test-secret and credential patterns."""

    def __init__(self, version: str = "1.0.0", input_cap_bytes: int = 65536) -> None:
        super().__init__(
            name="synthetic_secrets_detector",
            rules=SYNTHETIC_SECRET_RULES,
            version=version,
            input_cap_bytes=input_cap_bytes,
        )
