"""Deterministic Decision Engine for ARGUS AI.

Implements the normative v2.1 Decision Precedence Table (blueprint Section 5):
The Decision Engine evaluates these rows in strict order; the first row that applies
fixes the baseline outcome, and later rows may only make the outcome stricter,
never more lenient. Strictness order: BLOCK > ESCALATE > WARN > ALLOW.

Normative Rows:
1. Decision-engine/policy-load internal error or invalid policy -> failure policy.
2. Any mandatory BLOCK rule matched -> BLOCK.
3. Other explicit policy rule actions (deny/warn/escalate) -> strictest wins.
4. inspection_status != inspected -> inspection policy matrix for (status, destination_class).
5. analysis_complete == false -> failure policy for incomplete analysis.
6. Risk score thresholds -> score may raise outcome to WARN or ESCALATE (never BLOCK).
7. Otherwise -> ALLOW.
"""

import logging
from dataclasses import dataclass, field
from enum import IntEnum

from argus_ai.core.decisions import InspectionStatus, PolicyDecision
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import DestinationClass
from argus_ai.policy.schema import PolicyConfig, PolicyRule, RuleType

logger = logging.getLogger(__name__)


class Strictness(IntEnum):
    """Numerical ordering of decision strictness. Higher value = stricter action."""

    ALLOW = 1
    WARN = 2
    ESCALATE = 3
    BLOCK = 4


DECISION_TO_STRICTNESS: dict[PolicyDecision, Strictness] = {
    PolicyDecision.ALLOW: Strictness.ALLOW,
    PolicyDecision.WARN: Strictness.WARN,
    PolicyDecision.ESCALATE: Strictness.ESCALATE,
    PolicyDecision.BLOCK: Strictness.BLOCK,
}

STRICTNESS_TO_DECISION: dict[Strictness, PolicyDecision] = {
    Strictness.ALLOW: PolicyDecision.ALLOW,
    Strictness.WARN: PolicyDecision.WARN,
    Strictness.ESCALATE: PolicyDecision.ESCALATE,
    Strictness.BLOCK: PolicyDecision.BLOCK,
}


@dataclass
class DecisionEngineResult:
    """Outcome produced exclusively by the Deterministic Decision Engine."""

    policy_decision: PolicyDecision
    deciding_row: int
    deciding_reason_code: str
    reason_codes: list[str] = field(default_factory=list)
    matched_rule_ids: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    applied_rows: list[int] = field(default_factory=list)


class DeterministicDecisionEngine:
    """Sole final decision authority for ARGUS AI network access control."""

    def __init__(self, policy: PolicyConfig | None = None) -> None:
        self.policy = policy

    def evaluate(
        self,
        event: NormalizedEvent,
        destination_class: DestinationClass | None = None,
        matched_rules: list[PolicyRule] | None = None,
        analysis_complete: bool = True,
        risk_score: float | None = None,
        internal_error: Exception | str | None = None,
    ) -> DecisionEngineResult:
        """Evaluate event against the Decision Precedence Table in strict order."""
        active_policy = self.policy
        matched = matched_rules or []
        matched_rule_ids = [r.rule_id for r in matched]
        reason_codes: list[str] = []
        applied_rows: list[int] = []
        limitations: list[str] = []

        # ------------------------------------------------------------------
        # Row 1: Internal error or invalid policy configuration
        # ------------------------------------------------------------------
        if internal_error is not None or active_policy is None:
            logger.error("Decision engine internal error or missing policy: %s", internal_error)
            # Default to fail-closed outage decision from policy, or BLOCK if policy missing
            outage_decision = (
                active_policy.failure_policy.outage_decision
                if active_policy
                else PolicyDecision.BLOCK
            )
            code = "DECISION_ROW_1_INTERNAL_ERROR"
            return DecisionEngineResult(
                policy_decision=outage_decision,
                deciding_row=1,
                deciding_reason_code=code,
                reason_codes=[code],
                matched_rule_ids=matched_rule_ids,
                limitations=[
                    "Decision engine encountered internal error or invalid policy configuration."
                ],
                applied_rows=[1],
            )

        # Baseline: start at ALLOW with Row 7 default
        current_strictness = Strictness.ALLOW
        current_decision = PolicyDecision.ALLOW
        deciding_row = 7
        deciding_reason_code = "DECISION_ROW_7_DEFAULT_ALLOW"

        # ------------------------------------------------------------------
        # Row 2: Any mandatory BLOCK rule matched (from completed checks)
        # ------------------------------------------------------------------
        mandatory_block_matches = [
            r
            for r in matched
            if r.rule_type == RuleType.MANDATORY and r.action == PolicyDecision.BLOCK
        ]
        if mandatory_block_matches:
            current_strictness = Strictness.BLOCK
            current_decision = PolicyDecision.BLOCK
            deciding_row = 2
            deciding_reason_code = "DECISION_ROW_2_MANDATORY_BLOCK"
            applied_rows.append(2)
            reason_codes.append("DECISION_ROW_2_MANDATORY_BLOCK")
            for r in mandatory_block_matches:
                reason_codes.append(f"MANDATORY_BLOCK_{r.rule_id}")

        # ------------------------------------------------------------------
        # Row 3: Other explicit policy rule actions (deny/warn/escalate)
        # ------------------------------------------------------------------
        other_rules = [
            r
            for r in matched
            if not (r.rule_type == RuleType.MANDATORY and r.action == PolicyDecision.BLOCK)
        ]
        if other_rules:
            # Strictest explicit action wins among matched rules
            strictest_rule_action = max(
                (r.action for r in other_rules),
                key=lambda a: DECISION_TO_STRICTNESS[a],
            )
            rule_strictness = DECISION_TO_STRICTNESS[strictest_rule_action]
            applied_rows.append(3)
            reason_codes.append("DECISION_ROW_3_EXPLICIT_POLICY_RULES")
            for r in other_rules:
                reason_codes.append(f"RULE_MATCH_{r.rule_id}_{r.action.value.upper()}")

            if rule_strictness > current_strictness:
                current_strictness = rule_strictness
                current_decision = STRICTNESS_TO_DECISION[current_strictness]
                deciding_row = 3
                deciding_reason_code = "DECISION_ROW_3_EXPLICIT_POLICY_RULES"

        # ------------------------------------------------------------------
        # Row 4: inspection_status != inspected
        # ------------------------------------------------------------------
        if event.inspection_status != InspectionStatus.INSPECTED:
            dest_cls = destination_class or DestinationClass.UNKNOWN
            try:
                matrix_decision = active_policy.inspection_policy.get_decision(
                    event.inspection_status, dest_cls
                )
            except KeyError:
                # If matrix somehow missing cell, fail closed
                matrix_decision = PolicyDecision.BLOCK
                logger.error(
                    "Missing inspection policy matrix cell for status=%s, dest=%s",
                    event.inspection_status.value,
                    dest_cls.value,
                )

            matrix_strictness = DECISION_TO_STRICTNESS[matrix_decision]
            applied_rows.append(4)
            reason_codes.append(
                f"DECISION_ROW_4_INSPECTION_STATUS_{event.inspection_status.value.upper()}"
            )
            limitations.append(
                f"Payload not inspected (status: '{event.inspection_status.value}'); "
                f"applied inspection policy for {dest_cls.value} destination."
            )

            if matrix_strictness > current_strictness:
                current_strictness = matrix_strictness
                current_decision = STRICTNESS_TO_DECISION[current_strictness]
                deciding_row = 4
                deciding_reason_code = "DECISION_ROW_4_INSPECTION_STATUS_POLICY"

        # ------------------------------------------------------------------
        # Row 5: analysis_complete == false (agent failed / timed out)
        # ------------------------------------------------------------------
        if not analysis_complete:
            incomplete_decision = active_policy.failure_policy.incomplete_agent_decision
            incomplete_strictness = DECISION_TO_STRICTNESS[incomplete_decision]
            applied_rows.append(5)
            reason_codes.append("DECISION_ROW_5_INCOMPLETE_ANALYSIS")
            limitations.append(
                "One or more analysis agents failed or timed out; "
                "incomplete analysis failure policy applied."
            )

            if incomplete_strictness > current_strictness:
                current_strictness = incomplete_strictness
                current_decision = STRICTNESS_TO_DECISION[current_strictness]
                deciding_row = 5
                deciding_reason_code = "DECISION_ROW_5_INCOMPLETE_ANALYSIS"

        # ------------------------------------------------------------------
        # Row 6: Risk score thresholds (score alone NEVER produces BLOCK)
        # ------------------------------------------------------------------
        if risk_score is None:
            # Null score: thresholds skipped, limitation recorded, conservative setting applies
            limitations.append("Risk assessment score unavailable; threshold evaluation skipped.")
            reason_codes.append("DECISION_ROW_6_RISK_SCORE_NULL")
            # If analysis was incomplete, Row 5 already evaluated.
            # Otherwise conservative incomplete decision applies
            if not analysis_complete:
                pass  # already handled in Row 5
            else:
                # Conservative incomplete decision applies
                conservative_decision = active_policy.failure_policy.incomplete_agent_decision
                conservative_strictness = DECISION_TO_STRICTNESS[conservative_decision]
                if conservative_strictness > current_strictness:
                    current_strictness = conservative_strictness
                    current_decision = STRICTNESS_TO_DECISION[current_strictness]
                    deciding_row = 6
                    deciding_reason_code = "DECISION_ROW_6_RISK_SCORE_NULL_CONSERVATIVE"
                    applied_rows.append(6)
        else:
            # Calibrated rubric cutoffs (D4: low < 40, medium 40-69, high 70-89, critical 90-100)
            score_decision = PolicyDecision.ALLOW
            if risk_score > active_policy.risk_thresholds.medium_cutoff:  # e.g. >= 70.0
                # High or Critical tier raises to ESCALATE (score alone NEVER produces BLOCK)
                score_decision = PolicyDecision.ESCALATE
            elif risk_score > active_policy.risk_thresholds.low_cutoff:  # e.g. >= 40.0
                score_decision = PolicyDecision.WARN

            score_strictness = DECISION_TO_STRICTNESS[score_decision]
            if score_strictness > Strictness.ALLOW:
                applied_rows.append(6)
                reason_codes.append(f"DECISION_ROW_6_RISK_SCORE_{score_decision.value.upper()}")

            if score_strictness > current_strictness:
                current_strictness = score_strictness
                current_decision = STRICTNESS_TO_DECISION[current_strictness]
                deciding_row = 6
                deciding_reason_code = f"DECISION_ROW_6_RISK_SCORE_{score_decision.value.upper()}"

        # ------------------------------------------------------------------
        # Row 7: Otherwise -> ALLOW
        # ------------------------------------------------------------------
        if current_decision == PolicyDecision.ALLOW and not applied_rows:
            applied_rows.append(7)
            reason_codes.append("DECISION_ROW_7_DEFAULT_ALLOW")
            deciding_row = 7
            deciding_reason_code = "DECISION_ROW_7_DEFAULT_ALLOW"

        # Deduplicate reason codes preserving encounter order
        deduped_reason_codes: list[str] = []
        for c in reason_codes:
            if c not in deduped_reason_codes:
                deduped_reason_codes.append(c)

        return DecisionEngineResult(
            policy_decision=current_decision,
            deciding_row=deciding_row,
            deciding_reason_code=deciding_reason_code,
            reason_codes=deduped_reason_codes,
            matched_rule_ids=matched_rule_ids,
            limitations=limitations,
            applied_rows=applied_rows,
        )
