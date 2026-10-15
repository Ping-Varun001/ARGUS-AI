"""Destination Trust and Context Agent for ARGUS AI.

Classifies destination hosts using ONLY local configuration into the blueprint's
four explicit classes: approved, restricted, unknown, prohibited.
Performs safe host normalization (ports, schemes, trailing dots, IPv6, lookalikes)
and adheres strictly to inspection honesty: unknown is never mislabeled as malicious,
and no unsupported reputation claims are made.
"""

import logging
import re
import urllib.parse

import idna

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.core.decisions import AgentStatus, RiskLevel
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.core.policy_types import DestinationClass
from argus_ai.policy.defaults import get_default_destination_categories
from argus_ai.policy.schema import DestinationCategories

logger = logging.getLogger(__name__)


def normalize_host(raw_destination: str | None) -> tuple[str | None, int | None, list[str]]:
    """Safely parse and normalize an incoming destination host string.

    Handles:
    - Missing / empty input
    - Scheme stripping (e.g., https://host -> host)
    - Path, query, and fragment stripping
    - Port extraction and stripping (IPv4, hostname, and [IPv6]:port)
    - Trailing dot canonicalization (e.g., host. -> host)
    - Case normalization (lowercase)
    - IDN / Punycode conversion for homoglyph / lookalike domain resistance
    - Malformed input sanitization

    Returns:
        tuple of (normalized_host, port, limitations_list)
    """
    if not raw_destination or not str(raw_destination).strip():
        return None, None, ["Destination host is missing or empty; classified as unknown."]

    cleaned = str(raw_destination).strip()
    limitations: list[str] = []
    extracted_port: int | None = None

    # Strip scheme if present (e.g. https:// or http:// or ws://)
    if "://" in cleaned:
        parsed = urllib.parse.urlsplit(cleaned)
        cleaned = parsed.netloc or parsed.path
        if parsed.port:
            extracted_port = parsed.port

    # If input contains path, query, or fragment without scheme (e.g. "example.com/path?q=1")
    if "/" in cleaned:
        cleaned = cleaned.split("/")[0]
    if "?" in cleaned:
        cleaned = cleaned.split("?")[0]
    if "#" in cleaned:
        cleaned = cleaned.split("#")[0]

    # Handle IPv6 addresses with brackets: [::1]:port or [2001:db8::1]
    ipv6_match = re.match(r"^\[([a-fA-F0-9:]+)\](?::(\d+))?$", cleaned)
    if ipv6_match:
        host_part = ipv6_match.group(1).lower()
        if ipv6_match.group(2):
            try:
                extracted_port = int(ipv6_match.group(2))
            except ValueError:
                pass
        return host_part, extracted_port, limitations

    # Handle host:port syntax for standard hostnames or IPv4
    if ":" in cleaned and not cleaned.startswith("["):
        parts = cleaned.rsplit(":", 1)
        if len(parts) == 2 and parts[1].isdigit():
            cleaned = parts[0]
            try:
                extracted_port = int(parts[1])
            except ValueError:
                pass

    # Strip trailing dot for FQDN canonicalization
    cleaned = cleaned.rstrip(".")

    # Lowercase ASCII representation
    cleaned = cleaned.lower()

    if not cleaned:
        return None, None, ["Destination host reduced to empty string after normalization."]

    # IDN / Punycode lookalike domain normalization:
    # Encodes Unicode homoglyphs (e.g. Cyrillic letters looking like Latin letters) into Punycode
    # so they cannot spoof ASCII domains in allow_lists.
    try:
        # idna.encode converts non-ASCII Unicode to punycode
        # (e.g. "exаmple.com" -> b"xn--exmple-e1a.com")
        punycode_bytes = idna.encode(cleaned, uts46=True)
        normalized_host = punycode_bytes.decode("ascii")
        if normalized_host != cleaned:
            limitations.append(
                f"IDN / non-ASCII homoglyph characters converted to Punycode: '{normalized_host}'"
            )
    except (idna.IDNAError, UnicodeError, ValueError) as err:
        logger.warning("Failed IDNA normalization on destination '%s': %s", cleaned, err)
        return cleaned, extracted_port, [f"Destination contains invalid domain characters: {err}"]

    return normalized_host, extracted_port, limitations


class DestinationTrustAgent(BaseAgent):
    """Agent that classifies destination hosts using strictly local configuration."""

    def __init__(
        self,
        categories: DestinationCategories | None = None,
        version: str = "1.0.0",
    ) -> None:
        super().__init__(
            agent_name="destination_trust_agent",
            version=version,
            description=(
                "Local destination categorization into approved, restricted, unknown, prohibited."
            ),
        )
        self.categories = categories or get_default_destination_categories()

    def _process(self, input_data: AgentInput) -> AgentResult:
        event = input_data.normalized_event
        raw_host = event.destination_host

        normalized_host, port, parse_limitations = normalize_host(raw_host)
        limitations = list(parse_limitations)

        if not normalized_host:
            classification = DestinationClass.UNKNOWN
            limitations.append("Destination is unknown because no valid host could be determined.")
        else:
            classification = self.categories.classify_host(normalized_host)

        # Invariant: Unknown is not malicious; no reputation claims are made
        reason_codes: list[str] = [f"DESTINATION_{classification.value.upper()}"]
        if classification == DestinationClass.UNKNOWN:
            limitations.append(
                f"Host '{normalized_host or 'none'}' is not listed in local allow, "
                "restrict, or deny configuration; classified as unknown without reputation claims."
            )

        # Determine finding severity for destination context
        if classification == DestinationClass.PROHIBITED:
            severity = RiskLevel.HIGH
        elif classification == DestinationClass.RESTRICTED:
            severity = RiskLevel.MEDIUM
        elif classification == DestinationClass.UNKNOWN:
            severity = RiskLevel.MEDIUM
        else:
            severity = RiskLevel.LOW

        finding = Finding(
            detector_name="destination_trust_agent",
            detector_version=self.version,
            rule_id=f"DEST-{classification.value.upper()}",
            category="destination_class",
            severity=severity,
            confidence=1.0,
            redacted_evidence=f"host={normalized_host or 'none'}, class={classification.value}",
            metadata={
                "source": "local_configuration",
                "location": f"host:{normalized_host or 'none'}",
                "description": (
                    f"Destination host classified as {classification.value} based on "
                    "local policy configuration."
                ),
            },
        )

        return AgentResult(
            agent_name=self.agent_name,
            status=AgentStatus.COMPLETED,
            schema_version=self.version,
            findings=[finding],
            reason_codes=reason_codes,
            limitations=limitations,
            error_code=None,
        )
