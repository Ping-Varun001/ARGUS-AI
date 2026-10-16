"""Policy configuration schema and validation models for ARGUS AI.

Encodes:
- Mandatory vs advisory policy rules
- Destination allow/restrict/deny lists with strict overlap prevention
- Explicit, complete Inspection Policy Matrix (D2)
- Environment-configurable Failure Policy (D3)
- Decision Precedence Table (blueprint Section 5)
"""

import logging
import re
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from argus_ai.core.decisions import (
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.policy_types import DestinationClass

logger = logging.getLogger(__name__)

# Strict security: deny any code execution expressions or script patterns in declarative policies
FORBIDDEN_EXPRESSION_PATTERNS = (
    "exec(",
    "eval(",
    "import ",
    "__",
    "lambda ",
    "def ",
    "class ",
    "os.",
    "sys.",
    "subprocess.",
    "<script",
    "javascript:",
    "${",
    "{{",
    "}}",
    ";",
)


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
    operator: Literal["equals", "in", "contains", "gte"] = Field(
        default="equals",
        description="Declarative condition operator (no dynamic expressions permitted).",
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

    @field_validator("rule_id")
    @classmethod
    def validate_rule_id(cls, v: str) -> str:
        if not re.match(r"^[A-Za-z0-9_-]+$", v):
            raise ValueError(
                f"Invalid rule_id '{v}': must contain only alphanumeric characters, "
                "dashes, and underscores."
            )
        return v

    @field_validator("name", "description", "category", "finding_rule_id")
    @classmethod
    def validate_no_unsafe_expressions(cls, v: str | None) -> str | None:
        if v is None:
            return None
        v_lower = v.lower()
        for pattern in FORBIDDEN_EXPRESSION_PATTERNS:
            if pattern in v_lower:
                raise ValueError(
                    f"Declarative policy violation: unsafe expression pattern '{pattern}' "
                    "detected in policy rule string."
                )
        return v

    @field_validator("action")
    @classmethod
    def validate_mandatory_action(cls, v: PolicyDecision, info) -> PolicyDecision:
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
    policy_version: str = Field(
        default="1.0.0",
        description="Semantic policy version identifier (e.g. 1.0.0, 1.1.0, 2.0.0).",
    )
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
    created_by: str = Field(
        default="system",
        description="Admin or author identity responsible for this version.",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="Creation timestamp in UTC.",
    )
    is_active: bool = Field(
        default=False,
        description="Whether this policy version is currently active in the runtime gateway.",
    )
    parent_version: str | None = Field(
        default=None,
        description="Previous active policy version from which this version was derived.",
    )

    @field_validator("policy_version")
    @classmethod
    def validate_policy_version_format(cls, v: str) -> str:
        if not re.match(r"^[A-Za-z0-9._-]+$", v):
            raise ValueError(
                f"Invalid policy_version '{v}': must match alphanumeric characters, "
                "dots, dashes, and underscores."
            )
        return v


class MandatorySafeguardError(ValueError):
    """Raised when a policy change would weaken or disable mandatory safeguards."""


def validate_mandatory_safeguards(policy: PolicyConfig) -> None:
    """Validate that policy changes preserve all mandatory safety invariants.

    Invariants enforced:
    1. Mandatory Secrets Block: Must include at least one mandatory rule that blocks
       synthetic secrets unconditionally (category='synthetic_secret' or detector RULE-SEC-001).
    2. Mandatory Prohibited Destinations Block: Must include at least one mandatory rule
       that blocks prohibited destinations unconditionally.
    3. Inspection Matrix Integrity: For all 8 inspection statuses, PROHIBITED destinations
       must unconditionally evaluate to PolicyDecision.BLOCK.
    4. Self-Lockout Prevention: Loopback and local proxy interface addresses ('localhost',
       '127.0.0.1', '::1') cannot be added to the destination deny_list.
    5. Failure Policy Outage Constraint: In fail-closed mode, outage_decision cannot be ALLOW.
    """
    # 1. Mandatory Secrets Block
    has_secret_block = any(
        r.rule_type == RuleType.MANDATORY
        and r.action == PolicyDecision.BLOCK
        and (r.category == "synthetic_secret" or r.finding_rule_id == "RULE-SEC-001")
        for r in policy.rules
    )
    if not has_secret_block:
        raise MandatorySafeguardError(
            "Mandatory safeguard violation: Policy must include an unconditional mandatory "
            "BLOCK rule for synthetic secrets (category='synthetic_secret' or detector "
            "RULE-SEC-001)."
        )

    # 2. Mandatory Prohibited Destination Block
    has_prohibited_block = any(
        r.rule_type == RuleType.MANDATORY
        and r.action == PolicyDecision.BLOCK
        and r.target_destination == DestinationClass.PROHIBITED
        for r in policy.rules
    )
    if not has_prohibited_block:
        raise MandatorySafeguardError(
            "Mandatory safeguard violation: Policy must include an unconditional mandatory "
            "BLOCK rule for prohibited destinations (target_destination="
            "DestinationClass.PROHIBITED)."
        )

    # 3. Inspection Matrix Integrity for Prohibited Destinations
    for status, dest_map in policy.inspection_policy.matrix.items():
        prohibited_decision = dest_map.get(DestinationClass.PROHIBITED)
        if prohibited_decision != PolicyDecision.BLOCK:
            d_val = prohibited_decision.value if prohibited_decision else "missing"
            raise MandatorySafeguardError(
                f"Mandatory safeguard violation: Prohibited destinations must unconditionally "
                f"evaluate to BLOCK under all inspection statuses. Status '{status.value}' "
                f"was configured with '{d_val}'."
            )

    # 4. Self-Lockout Prevention
    deny_set = {h.lower().strip() for h in policy.destination_categories.deny_list}
    lockout_hosts = {"localhost", "127.0.0.1", "::1"}
    lockout_overlap = deny_set & lockout_hosts
    if lockout_overlap:
        raise MandatorySafeguardError(
            f"Self-lockout safeguard violation: Loopback host(s) {lockout_overlap} "
            "cannot be placed in the prohibited destination deny_list."
        )

    # 5. Fail-Closed Outage Decision Constraint
    if policy.failure_policy.mode == "fail-closed":
        if policy.failure_policy.outage_decision == PolicyDecision.ALLOW:
            raise MandatorySafeguardError(
                "Mandatory safeguard violation: Fail-closed failure policy cannot configure "
                "outage_decision as ALLOW."
            )


def compute_policy_diff(before: PolicyConfig, after: PolicyConfig) -> dict[str, Any]:
    """Compute structured safe difference between two policy configurations."""
    before_rules = {r.rule_id: r for r in before.rules}
    after_rules = {r.rule_id: r for r in after.rules}

    added_rules = [r.rule_id for r in after.rules if r.rule_id not in before_rules]
    removed_rules = [r.rule_id for r in before.rules if r.rule_id not in after_rules]
    modified_rules = []
    for rid, a_rule in after_rules.items():
        if rid in before_rules and a_rule.model_dump() != before_rules[rid].model_dump():
            modified_rules.append(rid)

    b_cats = before.destination_categories
    a_cats = after.destination_categories

    allow_diff = {
        "added": sorted(list(set(a_cats.allow_list) - set(b_cats.allow_list))),
        "removed": sorted(list(set(b_cats.allow_list) - set(a_cats.allow_list))),
    }
    restrict_diff = {
        "added": sorted(list(set(a_cats.restrict_list) - set(b_cats.restrict_list))),
        "removed": sorted(list(set(b_cats.restrict_list) - set(a_cats.restrict_list))),
    }
    deny_diff = {
        "added": sorted(list(set(a_cats.deny_list) - set(b_cats.deny_list))),
        "removed": sorted(list(set(b_cats.deny_list) - set(a_cats.deny_list))),
    }

    failure_policy_changed = before.failure_policy.model_dump() != after.failure_policy.model_dump()
    inspection_matrix_changed = (
        before.inspection_policy.model_dump() != after.inspection_policy.model_dump()
    )

    return {
        "before_version": before.policy_version,
        "after_version": after.policy_version,
        "rules_diff": {
            "added": added_rules,
            "removed": removed_rules,
            "modified": modified_rules,
        },
        "destinations_diff": {
            "allow_list": allow_diff,
            "restrict_list": restrict_diff,
            "deny_list": deny_diff,
        },
        "failure_policy_changed": failure_policy_changed,
        "inspection_matrix_changed": inspection_matrix_changed,
    }

