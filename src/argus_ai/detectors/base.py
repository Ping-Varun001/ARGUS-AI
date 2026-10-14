"""Base detector contract and utilities for deterministic pattern matching.

Enforces bounded inputs, linear-time evaluation, and safe evidence redaction.
No semantic classification is claimed; detectors produce strictly deterministic findings.
"""

import logging
import re
import time
from abc import ABC, abstractmethod
from typing import Any

from argus_ai.core.findings import Finding

logger = logging.getLogger(__name__)

# Default per-detector input cap: 64 KB (65,536 characters)
DEFAULT_DETECTOR_INPUT_CAP = 65536


def mask_secret(text: str, prefix_len: int = 4, suffix_len: int = 4, mask_char: str = "*") -> str:
    """Mask the middle of a sensitive string, preserving only minimal boundary context."""
    if not text:
        return ""
    length = len(text)
    if length <= prefix_len + suffix_len:
        return mask_char * length
    prefix = text[:prefix_len]
    suffix = text[-suffix_len:]
    masked_middle = mask_char * min(8, length - (prefix_len + suffix_len))
    return f"{prefix}{masked_middle}{suffix}"


def mask_email(email: str) -> str:
    """Redact an email address preserving only the initial character and domain."""
    if "@" not in email:
        return mask_secret(email, prefix_len=2, suffix_len=2)
    local_part, domain = email.split("@", 1)
    if len(local_part) <= 2:
        redacted_local = "**"
    else:
        redacted_local = f"{local_part[0]}***{local_part[-1]}"
    return f"{redacted_local}@{domain}"


class BaseDetector(ABC):
    """Abstract base class for all deterministic ARGUS AI detectors."""

    def __init__(
        self,
        name: str,
        version: str = "1.0.0",
        input_cap_bytes: int = DEFAULT_DETECTOR_INPUT_CAP,
    ) -> None:
        self.name = name
        self.version = version
        self.input_cap_bytes = input_cap_bytes

    def sanitize_input(self, content: str) -> tuple[str, list[str]]:
        """Cap input length to prevent denial-of-service or ReDoS vulnerabilities.

        Returns:
            Tuple of (capped_content, list_of_limitations)
        """
        limitations: list[str] = []
        if len(content) > self.input_cap_bytes:
            limitations.append(
                f"Input exceeded cap of {self.input_cap_bytes} characters; "
                f"truncated {len(content) - self.input_cap_bytes} characters before {self.name}."
            )
            return content[: self.input_cap_bytes], limitations
        return content, limitations

    @abstractmethod
    def detect(self, content: str) -> list[Finding]:
        """Execute deterministic pattern matching against content."""
        ...

    def run_bounded(self, content: str) -> tuple[list[Finding], list[str], float]:
        """Run detector with input capping and execution timing."""
        capped_content, limitations = self.sanitize_input(content)
        start_time = time.perf_counter()
        findings = self.detect(capped_content)
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return findings, limitations, elapsed_ms


class RegexPatternDetector(BaseDetector):
    """Deterministic pattern detector running a set of reviewed, linear-time regex rules."""

    def __init__(
        self,
        name: str,
        rules: list[dict[str, Any]],
        version: str = "1.0.0",
        input_cap_bytes: int = DEFAULT_DETECTOR_INPUT_CAP,
    ) -> None:
        super().__init__(name=name, version=version, input_cap_bytes=input_cap_bytes)
        self.rules = rules
        self._compiled_rules: list[dict[str, Any]] = []
        for r in rules:
            compiled = re.compile(r["pattern"])
            self._compiled_rules.append(
                {
                    "rule_id": r["rule_id"],
                    "category": r["category"],
                    "severity": r["severity"],
                    "confidence": r.get("confidence", 1.0),
                    "compiled_pattern": compiled,
                    "redactor": r.get("redactor", mask_secret),
                }
            )

    def detect(self, content: str) -> list[Finding]:
        findings: list[Finding] = []
        if not content:
            return findings

        for rule in self._compiled_rules:
            for match in rule["compiled_pattern"].finditer(content):
                matched_text = match.group(0)
                start_offset, end_offset = match.span()
                redacted = rule["redactor"](matched_text)
                finding = Finding(
                    detector_name=self.name,
                    detector_version=self.version,
                    rule_id=rule["rule_id"],
                    category=rule["category"],
                    confidence=rule["confidence"],
                    severity=rule["severity"],
                    redacted_evidence=redacted,
                    start_offset=start_offset,
                    end_offset=end_offset,
                    metadata={
                        "match_length": len(matched_text),
                        "detector": self.name,
                        "rule_id": rule["rule_id"],
                    },
                )
                findings.append(finding)
        return findings
