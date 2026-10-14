"""Deterministic, bounded email pattern detector.

Employs linear-time, non-backtracking character-class bounded expressions.
"""

from argus_ai.core.decisions import RiskLevel
from argus_ai.detectors.base import RegexPatternDetector, mask_email

EMAIL_RULES = [
    {
        "rule_id": "RULE-DET-EMAIL-001",
        "category": "email",
        "severity": RiskLevel.MEDIUM,
        "confidence": 0.95,
        "pattern": r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b",
        "redactor": mask_email,
    },
]


class EmailDetector(RegexPatternDetector):
    """Detector for identifying email addresses in inspectable content."""

    def __init__(self, version: str = "1.0.0", input_cap_bytes: int = 65536) -> None:
        super().__init__(
            name="email_detector",
            rules=EMAIL_RULES,
            version=version,
            input_cap_bytes=input_cap_bytes,
        )
