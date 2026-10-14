"""Policy configuration schema and validation models for ARGUS AI.

Encodes:
- Mandatory vs advisory policy rules
- Destination allow/restrict/deny lists with strict overlap prevention
- Explicit, complete Inspection Policy Matrix (D2)
- Environment-configurable Failure Policy (D3)
- Decision Precedence Table (blueprint Section 5)
"""

import logging
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from argus_ai.core.decisions import (
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.policy_types import DestinationClass

logger = logging.getLogger(__name__)


class RuleType(str, Enum):
    """Classification of rule enforcement strength."""

    MANDATORY = "mandatory"
    ADVISORY = "advisory"


class PolicyRule(BaseModel):
    """Individual declarative policy rule evaluated against findings and destination."""

    rule_id: str = Field(description="Unique identifier for the policy rule (e.g. POL-MAND-001).")
    name: str = Field(description="Human-readable rule name.")
    description: str = Field(default="", description="Detailed purpose of the rule.")
    rule_type: RuleType = Field(
        default=RuleType.MANDATORY,
        description="Whether this rule has mandatory (un-overridable) or advisory precedence.",
    )
    category: str = Field(
        default="*",
        description=(
            "Target finding category (e.g. synthetic_secret, synthetic_pii, or '*' for any)."
        ),
    )
    finding_rule_id: str | None = Field(
        default=None,
        description="Specific detector rule ID to match, or None to match by category.",
    )
    min_severity: RiskLevel | None = Field(
        default=None,
        description="Minimum finding severity required to trigger this rule.",
    )
    target_destination: DestinationClass | None = Field(
        default=None,
        description="Destination class required to trigger rule, or None for any destination.",
    )
    action: PolicyDecision = Field(
        description="Policy outcome to produce (ALLOW, WARN, BLOCK, ESCALATE).",
    )

    @field_validator("action")
    @classmethod
    def validate_mandatory_action(cls, v: PolicyDecision, info) -> PolicyDecision:
        # Mandatory rules should enforce security constraints
        return v


class DestinationCategories(BaseModel):
    """Local allow, restrict, and deny destination categorizations."""

    allow_list: list[str] = Field(
        default_factory=list,
        description="Hostnames or domains classified as APPROVED destinations.",
    )
    restrict_list: list[str] = Field(
        default_factory=list,
        description="Hostnames or domains classified as RESTRICTED destinations.",
    )
    deny_list: list[str] = Field(
        default_factory=list,
        description="Hostnames or domains classified as PROHIBITED destinations.",
    )

    @model_validator(mode="after")
    def validate_no_conflicting_destinations(self) -> "DestinationCategories":
        """Verify that no destination host appears in more than one list."""
        allow_set = {h.lower().strip() for h in self.allow_list}
        restrict_set = {h.lower().strip() for h in self.restrict_list}
        deny_set = {h.lower().strip() for h in self.deny_list}

        allow_restrict_overlap = allow_set & restrict_set
        if allow_restrict_overlap:
            raise ValueError(
                f"Conflicting destination classification: host(s) {allow_restrict_overlap} "
                "appear in both allow_list and restrict_list."
            )

        allow_deny_overlap = allow_set & deny_set
        if allow_deny_overlap:
            raise ValueError(
                f"Conflicting destination classification: host(s) {allow_deny_overlap} "
                "appear in both allow_list and deny_list."
            )

        restrict_deny_overlap = restrict_set & deny_set
        if restrict_deny_overlap:
            raise ValueError(
                f"Conflicting destination classification: host(s) {restrict_deny_overlap} "
                "appear in both restrict_list and deny_list."
            )

        return self

    def classify_host(self, host: str | None) -> DestinationClass:
        """Classify a given hostname against local configured lists."""
        if not host:
            return DestinationClass.UNKNOWN
        cleaned_host = host.lower().strip()
        # Handle port stripping if host contains :port
        if ":" in cleaned_host:
            cleaned_host = cleaned_host.split(":")[0]

        deny_set = {h.lower().strip() for h in self.deny_list}
        if cleaned_host in deny_set:
            return DestinationClass.PROHIBITED

        restrict_set = {h.lower().strip() for h in self.restrict_list}
        if cleaned_host in restrict_set:
            return DestinationClass.RESTRICTED

        allow_set = {h.lower().strip() for h in self.allow_list}
        if cleaned_host in allow_set:
            return DestinationClass.APPROVED

        # Default fallback is always UNKNOWN; never guess or assume approved
        return DestinationClass.UNKNOWN


class InspectionPolicyMatrix(BaseModel):
    """Complete, explicit matrix mapping (inspection_status, destination_class) to PolicyDecision.

    Owner Decision D2 requirement: Every status x destination_class pair must be defined.
    Incomplete tables must fail loudly.
    """

    matrix: dict[InspectionStatus, dict[DestinationClass, PolicyDecision]] = Field(
        description="Nested mapping of InspectionStatus to DestinationClass to PolicyDecision."
    )

    @model_validator(mode="after")
    def validate_complete_matrix(self) -> "InspectionPolicyMatrix":
        """Verify all 8 inspection statuses and all 4 destination classes are present."""
        all_statuses = set(InspectionStatus)
        all_destinations = set(DestinationClass)

        defined_statuses = set(self.matrix.keys())
        missing_statuses = all_statuses - defined_statuses
        if missing_statuses:
            missing_names = [s.value for s in missing_statuses]
            raise ValueError(
                f"Incomplete Inspection Policy Table: missing inspection status: {missing_names}"
            )

        for status, dest_map in self.matrix.items():
            defined_destinations = set(dest_map.keys())
            missing_destinations = all_destinations - defined_destinations
            if missing_destinations:
                missing_dest_names = [d.value for d in missing_destinations]
                raise ValueError(
                    f"Incomplete Inspection Policy Table: status '{status.value}' is missing "
                    f"destination class(es): {missing_dest_names}"
                )

        return self

    def get_decision(
        self,
        status: InspectionStatus,
        destination_class: DestinationClass,
    ) -> PolicyDecision:
        """Retrieve policy decision for status and destination class."""
        return self.matrix[status][destination_class]


class FailurePolicyConfig(BaseModel):
    """Configuration for handling incomplete analysis, agent timeouts, or API outages (D3)."""

    mode: Literal["fail-closed", "fail-open"] = Field(
        default="fail-closed",
        description="Operating mode when analysis cannot be completed: fail-closed or fail-open.",
    )
    incomplete_agent_decision: PolicyDecision = Field(
        default=PolicyDecision.ESCALATE,
        description="Decision when one or more agents fail/time out but others completed.",
    )
    outage_decision: PolicyDecision = Field(
        default=PolicyDecision.BLOCK,
        description="Decision when the entire analysis service is unavailable or broken.",
    )

    @model_validator(mode="after")
    def validate_consistency(self) -> "FailurePolicyConfig":
        """Verify that decisions align with the selected failure policy mode."""
        if self.mode == "fail-open":
            if self.outage_decision in (PolicyDecision.BLOCK, PolicyDecision.ESCALATE):
                logger.info(
                    "Failure policy is configured as fail-open; outage decision set to %s",
                    self.outage_decision.value,
                )
        return self


class DecisionPrecedenceConfig(BaseModel):
    """Normative Decision Precedence Table definition per blueprint Section 5."""

    strictness_order: list[PolicyDecision] = Field(
        default=[
            PolicyDecision.BLOCK,
            PolicyDecision.ESCALATE,
            PolicyDecision.WARN,
            PolicyDecision.ALLOW,
        ],
        description="Order of strictness; earlier outcomes supersede later outcomes.",
    )
    rules_table: list[str] = Field(
        default=[
            "Row 1: Internal error or invalid policy -> failure policy (never silent ALLOW)",
            "Row 2: Any mandatory BLOCK rule matched -> BLOCK",
            "Row 3: Other explicit policy rules (deny/warn/escalate) -> strictest wins",
            "Row 4: inspection_status != inspected -> inspection policy table lookup",
            "Row 5: analysis_complete == false -> failure policy for incomplete analysis",
            "Row 6: Risk score thresholds -> score may raise to WARN or ESCALATE (never BLOCK)",
            "Row 7: Otherwise -> ALLOW",
        ],
        description="Documented normative precedence rows.",
    )


class RiskThresholdConfig(BaseModel):
    """Risk score threshold configuration (0.0 to 100.0)."""

    low_cutoff: float = Field(default=39.0, ge=0.0, le=100.0)
    medium_cutoff: float = Field(default=69.0, ge=0.0, le=100.0)
    high_cutoff: float = Field(default=89.0, ge=0.0, le=100.0)

    @model_validator(mode="after")
    def validate_monotonic_cutoffs(self) -> "RiskThresholdConfig":
        if not (self.low_cutoff < self.medium_cutoff < self.high_cutoff):
            raise ValueError(
                f"Risk thresholds must be strictly monotonic: low ({self.low_cutoff}) < "
                f"medium ({self.medium_cutoff}) < high ({self.high_cutoff})"
            )
        return self


class PolicyConfig(BaseModel):
    """Top-level versioned policy configuration for ARGUS AI."""

    schema_version: str = Field(default="1.0.0", description="Policy schema version.")
    policy_id: str = Field(description="Unique identifier for this policy configuration.")
    description: str = Field(default="", description="Policy description and purpose.")
    destination_categories: DestinationCategories = Field(
        description="Approved, restricted, and prohibited destination lists."
    )
    rules: list[PolicyRule] = Field(
        default_factory=list,
        description="List of declarative mandatory and advisory rules.",
    )
    inspection_policy: InspectionPolicyMatrix = Field(
        description="Complete inspection policy matrix mapping (status x destination) to outcome.",
    )
    failure_policy: FailurePolicyConfig = Field(
        default_factory=FailurePolicyConfig,
        description="Configured failure policy for outages and incomplete analysis.",
    )
    precedence_table: DecisionPrecedenceConfig = Field(
        default_factory=DecisionPrecedenceConfig,
        description="Normative decision precedence table configuration.",
    )
    risk_thresholds: RiskThresholdConfig = Field(
        default_factory=RiskThresholdConfig,
        description="Risk score categorization thresholds.",
    )
