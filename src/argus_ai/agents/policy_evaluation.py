"""Policy Evaluation Agent for ARGUS AI.

Evaluates normalized event metadata, content findings, destination classification,
and optional authorized session attributes against the versioned policy configuration.
Detects mandatory and advisory rule matches, identifies required actions, and detects
conflicting or invalid policy configurations with visible, loud failures.
Adheres strictly to the invariant that agents return evidence only and do not enforce
network actions or allow low risk scores to override mandatory rules.
"""

import logging

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.core.decisions import AgentStatus, PolicyDecision, RiskLevel
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.core.policy_types import DestinationClass
from argus_ai.policy.loader import get_active_policy
from argus_ai.policy.schema import PolicyConfig, PolicyRule, RuleType

logger = logging.getLogger(__name__)

SEVERITY_WEIGHTS: dict[RiskLevel, int] = {
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}

DECISION_TO_SEVERITY: dict[PolicyDecision, RiskLevel] = {
    PolicyDecision.BLOCK: RiskLevel.CRITICAL,
    PolicyDecision.ESCALATE: RiskLevel.HIGH,
    PolicyDecision.WARN: RiskLevel.MEDIUM,
    PolicyDecision.ALLOW: RiskLevel.LOW,
}


def _rule_matches(
    rule: PolicyRule,
    dest_class: DestinationClass,
    content_findings: list[Finding],
) -> tuple[bool, Finding | None]:
    """Check whether a policy rule matches destination and content findings.

    Returns:
        tuple of (matched: bool, triggering_finding: Finding | None)
    """
    # 1. Evaluate destination condition
    if rule.target_destination is not None:
        if dest_class != rule.target_destination:
            return False, None

    # 2. Destination-only rule (category == "*" and no specific finding rule ID)
    if rule.category == "*" and rule.finding_rule_id is None and rule.min_severity is None:
        return True, None

    # 3. Content-dependent rule: evaluate against content findings
    for finding in content_findings:
        # Check specific detector rule ID
        if rule.finding_rule_id is not None and finding.rule_id != rule.finding_rule_id:
            continue

        # Check finding category
        if rule.category != "*" and finding.category != rule.category:
            continue

        # Check minimum severity threshold
        if rule.min_severity is not None:
            finding_weight = SEVERITY_WEIGHTS.get(finding.severity, 0)
            required_weight = SEVERITY_WEIGHTS.get(rule.min_severity, 0)
            if finding_weight < required_weight:
                continue

        # All criteria satisfied for this finding
        return True, finding

    return False, None


class PolicyEvaluationAgent(BaseAgent):
    """Specialized agent evaluating declarative security policy rules against event evidence."""

    def __init__(
        self,
        policy: PolicyConfig | None = None,
        version: str = "1.0.0",
    ) -> None:
        super().__init__(
            agent_name="policy_evaluation_agent",
            version=version,
            description="Evaluates event evidence against versioned mandatory and advisory rules.",
        )
        self.policy = policy or get_active_policy()

    def _validate_policy_configuration(self) -> str | None:
        """Verify policy integrity; returns error description if invalid, else None."""
        try:
            if not isinstance(self.policy, PolicyConfig):
                return "Policy configuration is not an instance of PolicyConfig."
            if not self.policy.policy_id:
                return "Policy configuration is missing policy_id."
            if not self.policy.destination_categories:
                return "Policy configuration is missing destination_categories."
            if not self.policy.inspection_policy:
                return "Policy configuration is missing inspection_policy matrix."
            return None
        except Exception as err:
            return f"Policy validation failed: {err}"

    def _process(self, input_data: AgentInput) -> AgentResult:
        # 1. Detect conflicting or invalid policy configuration with visible failures
        config_error = self._validate_policy_configuration()
        if config_error:
            logger.error(
                "PolicyEvaluationAgent detected invalid policy configuration: %s",
                config_error,
            )
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.FAILED,
                schema_version=self.version,
                findings=[],
                reason_codes=["POLICY_CONFIG_INVALID"],
                limitations=[
                    f"Policy evaluation failed: invalid policy configuration: {config_error}. "
                    "Security controls must not be silently disabled."
                ],
                error_code="INVALID_POLICY_CONFIGURATION",
            )

        event = input_data.normalized_event
        prior_findings = input_data.relevant_prior_findings

        # 2. Extract destination classification from prior findings or normalize directly
        dest_class = DestinationClass.UNKNOWN
        dest_finding: Finding | None = None
        content_findings: list[Finding] = []

        for f in prior_findings:
            if f.category == "destination_class":
                dest_finding = f
                # Extract destination class from finding rule ID (DEST-<CLASS>) or evidence
                for d_class in DestinationClass:
                    if f.rule_id == f"DEST-{d_class.value.upper()}":
                        dest_class = d_class
                        break
            else:
                content_findings.append(f)

        # Fallback to direct host classification if upstream destination agent result was absent
        if dest_finding is None and event.destination_host:
            dest_class = self.policy.destination_categories.classify_host(event.destination_host)

        # 3. Evaluate each rule in the versioned policy
        matched_rules: list[PolicyRule] = []
        mandatory_actions: list[PolicyDecision] = []
        policy_findings: list[Finding] = []
        reason_codes: list[str] = []

        for rule in self.policy.rules:
            is_match, trigger_finding = _rule_matches(rule, dest_class, content_findings)
            if is_match:
                matched_rules.append(rule)
                if rule.rule_type == RuleType.MANDATORY:
                    mandatory_actions.append(rule.action)

                trigger_info = (
                    f"trigger_rule={trigger_finding.rule_id}"
                    if trigger_finding
                    else f"target_dest={dest_class.value}"
                )
                finding_severity = DECISION_TO_SEVERITY.get(rule.action, RiskLevel.MEDIUM)

                policy_findings.append(
                    Finding(
                        detector_name="policy_evaluation_agent",
                        detector_version=self.version,
                        rule_id=rule.rule_id,
                        category="policy_match",
                        severity=finding_severity,
                        confidence=1.0,
                        redacted_evidence=(
                            f"rule={rule.rule_id}, type={rule.rule_type.value}, "
                            f"action={rule.action.value}, {trigger_info}"
                        ),
                        metadata={
                            "source": "policy_evaluation",
                            "location": f"rule:{rule.rule_id}",
                            "description": rule.description or rule.name,
                        },
                    )
                )

        # 4. Construct reason codes for auditability
        if matched_rules:
            if mandatory_actions:
                reason_codes.append("POLICY_MANDATORY_MATCH")
                # Record unique mandatory actions
                for action in sorted({a.value.upper() for a in mandatory_actions}):
                    reason_codes.append(f"MANDATORY_ACTION_{action}")
            else:
                reason_codes.append("POLICY_ADVISORY_MATCH")

            for rule in matched_rules:
                reason_codes.append(f"RULE_MATCH_{rule.rule_id}")
        else:
            reason_codes.append("POLICY_NO_RULES_MATCHED")

        # 5. Capture limitations honestly
        limitations: list[str] = [
            (
                f"Policy evaluation is deterministic against policy ID '{self.policy.policy_id}' "
                f"(version {self.policy.schema_version})."
            ),
            "Local configuration only; no external reputation or dynamic threat intelligence.",
            (
                "PolicyEvaluationAgent produces findings only; final network enforcement "
                "is reserved for the Decision Engine."
            ),
        ]

        if event.pseudonymous_session_id:
            limitations.append(
                f"Authorized session identifier '{event.pseudonymous_session_id}' "
                "evaluated in event context."
            )
        else:
            limitations.append(
                "No authorized user or session identifier present in event metadata."
            )

        return AgentResult(
            agent_name=self.agent_name,
            status=AgentStatus.COMPLETED,
            schema_version=self.version,
            findings=policy_findings,
            reason_codes=reason_codes,
            limitations=limitations,
            error_code=None,
        )
