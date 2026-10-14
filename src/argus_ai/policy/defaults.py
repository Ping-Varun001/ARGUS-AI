"""Default policy configuration definitions for ARGUS AI.

Implements:
- Owner Decision D2: Balanced Security Matrix
- Owner Decision D3: Environment-Configurable with Test Fail-Closed Default
- Mandatory blocking rules for synthetic secrets, prohibited destinations, and test triggers
"""

from typing import Any

from argus_ai.core.decisions import InspectionStatus, PolicyDecision, RiskLevel
from argus_ai.core.policy_types import DestinationClass
from argus_ai.policy.schema import (
    DestinationCategories,
    InspectionPolicyMatrix,
    PolicyConfig,
    PolicyRule,
    RuleType,
)


def create_balanced_inspection_matrix() -> InspectionPolicyMatrix:
    """Construct the complete 32-entry Balanced Security Inspection Matrix (Owner Decision D2)."""
    matrix: dict[InspectionStatus, dict[DestinationClass, PolicyDecision]] = {
        # 1. Normal inspection completed
        InspectionStatus.INSPECTED: {
            DestinationClass.APPROVED: PolicyDecision.ALLOW,
            DestinationClass.RESTRICTED: PolicyDecision.WARN,
            DestinationClass.UNKNOWN: PolicyDecision.WARN,
            DestinationClass.PROHIBITED: PolicyDecision.BLOCK,
        },
        # 2. Metadata-only tunnel (CONNECT without TLS interception)
        InspectionStatus.METADATA_ONLY: {
            DestinationClass.APPROVED: PolicyDecision.ALLOW,  # Allowed with limitation recorded
            DestinationClass.RESTRICTED: PolicyDecision.WARN,
            DestinationClass.UNKNOWN: PolicyDecision.ESCALATE,
            DestinationClass.PROHIBITED: PolicyDecision.BLOCK,
        },
        # 3. Content type not supported for text extraction
        InspectionStatus.UNSUPPORTED_CONTENT_TYPE: {
            DestinationClass.APPROVED: PolicyDecision.ALLOW,  # Allowed with limitation recorded
            DestinationClass.RESTRICTED: PolicyDecision.WARN,
            DestinationClass.UNKNOWN: PolicyDecision.ESCALATE,
            DestinationClass.PROHIBITED: PolicyDecision.BLOCK,
        },
        # 4. Protocol not supported (e.g. WebSocket, HTTP/3)
        InspectionStatus.UNSUPPORTED_PROTOCOL: {
            DestinationClass.APPROVED: PolicyDecision.ALLOW,  # Allowed with limitation recorded
            DestinationClass.RESTRICTED: PolicyDecision.WARN,
            DestinationClass.UNKNOWN: PolicyDecision.ESCALATE,
            DestinationClass.PROHIBITED: PolicyDecision.BLOCK,
        },
        # 5. Body exceeded size cap
        InspectionStatus.BODY_TOO_LARGE: {
            DestinationClass.APPROVED: PolicyDecision.WARN,
            DestinationClass.RESTRICTED: PolicyDecision.ESCALATE,
            DestinationClass.UNKNOWN: PolicyDecision.BLOCK,
            DestinationClass.PROHIBITED: PolicyDecision.BLOCK,
        },
        # 6. Parser or decompression failed
        InspectionStatus.EXTRACTION_FAILED: {
            DestinationClass.APPROVED: PolicyDecision.WARN,
            DestinationClass.RESTRICTED: PolicyDecision.ESCALATE,
            DestinationClass.UNKNOWN: PolicyDecision.BLOCK,
            DestinationClass.PROHIBITED: PolicyDecision.BLOCK,
        },
        # 7. Inspection was not attempted
        InspectionStatus.NOT_ATTEMPTED: {
            DestinationClass.APPROVED: PolicyDecision.ALLOW,  # Allowed with limitation recorded
            DestinationClass.RESTRICTED: PolicyDecision.ESCALATE,
            DestinationClass.UNKNOWN: PolicyDecision.ESCALATE,
            DestinationClass.PROHIBITED: PolicyDecision.BLOCK,
        },
        # 8. Analysis service unreachable or unusable
        InspectionStatus.ANALYSIS_UNAVAILABLE: {
            DestinationClass.APPROVED: PolicyDecision.ESCALATE,  # In fail-closed test mode
            DestinationClass.RESTRICTED: PolicyDecision.ESCALATE,
            DestinationClass.UNKNOWN: PolicyDecision.BLOCK,
            DestinationClass.PROHIBITED: PolicyDecision.BLOCK,
        },
    }
    return InspectionPolicyMatrix(matrix=matrix)


def get_default_policy_rules() -> list[PolicyRule]:
    """Return default mandatory and advisory policy rules."""
    return [
        PolicyRule(
            rule_id="POL-MAND-PROHIB-001",
            name="Block Prohibited Destinations",
            description=(
                "All requests directed to locally prohibited destinations are "
                "unconditionally blocked."
            ),
            rule_type=RuleType.MANDATORY,
            target_destination=DestinationClass.PROHIBITED,
            action=PolicyDecision.BLOCK,
        ),
        PolicyRule(
            rule_id="POL-MAND-SEC-001",
            name="Block Synthetic Secrets",
            description=(
                "Any synthetic credential or secret pattern detection triggers "
                "an unconditional BLOCK."
            ),
            rule_type=RuleType.MANDATORY,
            category="synthetic_secret",
            action=PolicyDecision.BLOCK,
        ),
        PolicyRule(
            rule_id="POL-MAND-MARKER-BLOCK",
            name="Explicit Test Marker Block",
            description=(
                "Explicit test trigger marker TEST_POLICY_TRIGGER_BLOCK triggers mandatory BLOCK."
            ),
            rule_type=RuleType.MANDATORY,
            finding_rule_id="RULE-TEST-MARKER-002",
            action=PolicyDecision.BLOCK,
        ),
        PolicyRule(
            rule_id="POL-MAND-PII-RESTRICT",
            name="Block Synthetic PII to Unknown Destinations",
            description=(
                "Synthetic PII or PCI tokens directed to unknown destinations "
                "trigger mandatory BLOCK."
            ),
            rule_type=RuleType.MANDATORY,
            category="synthetic_pii",
            target_destination=DestinationClass.UNKNOWN,
            action=PolicyDecision.BLOCK,
        ),
        PolicyRule(
            rule_id="POL-ADV-WARN-EMAIL",
            name="Warn on Email Detection",
            description="Presence of an email address triggers an advisory warning.",
            rule_type=RuleType.ADVISORY,
            category="email",
            min_severity=RiskLevel.MEDIUM,
            action=PolicyDecision.WARN,
        ),
        PolicyRule(
            rule_id="POL-ADV-WARN-MARKER",
            name="Explicit Test Marker Warn",
            description=(
                "Explicit test trigger marker TEST_POLICY_TRIGGER_WARN produces advisory WARN."
            ),
            rule_type=RuleType.ADVISORY,
            finding_rule_id="RULE-TEST-MARKER-003",
            action=PolicyDecision.WARN,
        ),
        PolicyRule(
            rule_id="POL-ADV-ESCALATE-MARKER",
            name="Explicit Test Marker Escalate",
            description=(
                "Explicit test trigger marker TEST_POLICY_TRIGGER_ESCALATE "
                "produces advisory ESCALATE."
            ),
            rule_type=RuleType.ADVISORY,
            finding_rule_id="RULE-TEST-MARKER-004",
            action=PolicyDecision.ESCALATE,
        ),
    ]


def get_default_destination_categories() -> DestinationCategories:
    """Return default local destination categories for test and baseline operation."""
    return DestinationCategories(
        allow_list=[
            "localhost",
            "127.0.0.1",
            "approved.corp.local",
            "safe.test",
        ],
        restrict_list=[
            "restricted.corp.local",
            "partner-api.external.com",
            "restricted.test",
        ],
        deny_list=[
            "prohibited.test",
            "malicious-site.test",
            "data-exfil.test",
            "bad.example.com",
        ],
    )


def create_default_policy() -> PolicyConfig:
    """Create and validate the default ARGUS AI baseline policy."""
    return PolicyConfig(
        schema_version="1.0.0",
        policy_id="default-baseline-policy",
        description="ARGUS AI baseline security policy implementing D2 and D3 decisions.",
        destination_categories=get_default_destination_categories(),
        rules=get_default_policy_rules(),
        inspection_policy=create_balanced_inspection_matrix(),
    )


def get_default_policy_dict() -> dict[str, Any]:
    """Return default policy serialized as a JSON-serializable dictionary."""
    return create_default_policy().model_dump()
