"""Risk Assessment Agent for ARGUS AI.

Computes a transparent, deterministic 0–100 composite risk score and categorical
risk level from validated upstream findings and request metadata according to the
normative rubric in docs/risk_rubric.md (Owner Decision D4).

Invariants:
- Score stays separate from policy decisions.
- A score alone NEVER causes BLOCK (BLOCK requires a mandatory policy rule).
- When assessment cannot be completed, score is null (None), never a misleading 0.0.
- Missing inspection data adds explicit limitations and blindspot risk factors,
  never silently assumed to be low risk.
"""

import logging

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.core.decisions import AgentStatus, InspectionStatus, RiskLevel
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.core.policy_types import DestinationClass
from argus_ai.policy.schema import RiskThresholdConfig

logger = logging.getLogger(__name__)

SCORING_VERSION = "1.0.0"

# Category caps to prevent a single category from overwhelming the score
CATEGORY_CAPS: dict[str, float] = {
    "synthetic_secret": 60.0,
    "synthetic_pii": 45.0,
    "email": 25.0,
    "uncategorized": 20.0,
}

# Per-finding weights
FINDING_WEIGHTS: dict[str, float] = {
    "synthetic_secret": 50.0,
    "synthetic_pii": 30.0,
    "email": 15.0,
}

# Specific test marker weights
MARKER_WEIGHTS: dict[str, float] = {
    "RULE-TEST-MARKER-002": 50.0,  # Block marker
    "RULE-TEST-MARKER-004": 30.0,  # Escalate marker
    "RULE-TEST-MARKER-003": 15.0,  # Warn marker
}

# Destination context weights
DESTINATION_WEIGHTS: dict[DestinationClass, float] = {
    DestinationClass.PROHIBITED: 40.0,
    DestinationClass.UNKNOWN: 20.0,
    DestinationClass.RESTRICTED: 10.0,
    DestinationClass.APPROVED: 0.0,
}

# Inspection blindspot weights
INSPECTION_STATUS_WEIGHTS: dict[InspectionStatus, float] = {
    InspectionStatus.INSPECTED: 0.0,
    InspectionStatus.METADATA_ONLY: 15.0,
    InspectionStatus.BODY_TOO_LARGE: 25.0,
    InspectionStatus.EXTRACTION_FAILED: 25.0,
    InspectionStatus.UNSUPPORTED_CONTENT_TYPE: 15.0,
    InspectionStatus.UNSUPPORTED_PROTOCOL: 15.0,
    InspectionStatus.NOT_ATTEMPTED: 10.0,
}

# Behavioral signal weights and maximum cap (Phase 15, Owner Decision D10)
BEHAVIOR_SIGNAL_WEIGHTS: dict[str, float] = {
    "SIG-BEHAV-BLOCKED-ATTEMPTS": 20.0,
    "SIG-BEHAV-SENSITIVE-ATTEMPTS": 15.0,
    "SIG-BEHAV-RESTRICTED-DEST": 10.0,
    "SIG-BEHAV-FREQ-DEVIATION": 10.0,
}
BEHAVIOR_SIGNALS_CAP: float = 30.0

# AI / Semantic signal weights and maximum cap (Phase 16, Owner Decision D10)
AI_SIGNAL_WEIGHTS: dict[str, float] = {
    "SIG-LLM-SEMANTIC-RISK": 10.0,
    "SIG-LLM-PROMPT-INJECTION": 15.0,
    "SIG-LLM-EXFILTRATION": 15.0,
}
AI_SIGNALS_CAP: float = 15.0


def score_to_risk_level(score: float, thresholds: RiskThresholdConfig) -> RiskLevel:
    """Map a continuous 0.0-100.0 score to a discrete RiskLevel tier."""
    if score <= thresholds.low_cutoff:
        return RiskLevel.LOW
    elif score <= thresholds.medium_cutoff:
        return RiskLevel.MEDIUM
    elif score <= thresholds.high_cutoff:
        return RiskLevel.HIGH
    else:
        return RiskLevel.CRITICAL


class RiskAssessmentAgent(BaseAgent):
    """Specialized agent computing composite risk scores from validated upstream evidence."""

    def __init__(
        self,
        thresholds: RiskThresholdConfig | None = None,
        version: str = SCORING_VERSION,
    ) -> None:
        super().__init__(
            agent_name="risk_assessment_agent",
            version=version,
            description="Calculates transparent 0–100 composite risk score and risk level.",
        )
        self.thresholds = thresholds or RiskThresholdConfig()

    def _process(self, input_data: AgentInput) -> AgentResult:
        event = input_data.normalized_event
        prior_findings = input_data.relevant_prior_findings
        status = event.inspection_status

        # If analysis service was unavailable, score cannot be calculated (null, never 0.0)
        if status == InspectionStatus.ANALYSIS_UNAVAILABLE:
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.SKIPPED,
                schema_version=self.version,
                findings=[],
                reason_codes=["RISK_ASSESSMENT_UNAVAILABLE"],
                limitations=[
                    "Analysis service was unavailable; risk score cannot be assessed "
                    "(set to null per failure policy)."
                ],
                error_code=None,
            )

        contributions: dict[str, float] = {}
        limitations: list[str] = [
            f"Deterministic rubric scoring version {self.version} (Owner Decision D4).",
            "Score is advisory only; score alone NEVER causes BLOCK "
            "(BLOCK requires mandatory policy).",
        ]

        # 1. Evaluate content findings
        category_sums: dict[str, float] = {}
        for f in prior_findings:
            if f.category in (
                "destination_class",
                "policy_match",
                "risk_assessment",
                "explanation",
                "behavior_signal",
                "semantic_classification",
            ):
                continue

            # Check specific marker rules first
            if f.rule_id and f.rule_id in MARKER_WEIGHTS:
                weight = MARKER_WEIGHTS[f.rule_id]
                key = f"marker_{f.rule_id}"
                contributions[key] = max(contributions.get(key, 0.0), weight)
                continue

            cat = f.category
            weight = FINDING_WEIGHTS.get(cat, 10.0)
            category_sums[cat] = category_sums.get(cat, 0.0) + weight

        # Apply category caps to content findings
        for cat, raw_sum in category_sums.items():
            cap = CATEGORY_CAPS.get(cat, 20.0)
            effective_weight = min(raw_sum, cap)
            contributions[f"content_{cat}"] = effective_weight
            if raw_sum > cap:
                limitations.append(
                    f"Content risk contribution for '{cat}' capped at {cap:.1f} "
                    f"(raw: {raw_sum:.1f})."
                )

        # 2. Evaluate destination classification
        dest_class = DestinationClass.UNKNOWN
        for f in prior_findings:
            if f.category == "destination_class":
                for d_class in DestinationClass:
                    if f.rule_id == f"DEST-{d_class.value.upper()}":
                        dest_class = d_class
                        break

        dest_weight = DESTINATION_WEIGHTS.get(dest_class, 20.0)
        if dest_weight > 0.0:
            contributions[f"destination_{dest_class.value}"] = dest_weight

        if dest_class == DestinationClass.UNKNOWN:
            limitations.append(
                "Destination is unknown; added +20.0 risk factor without reputation claims."
            )

        # 3. Evaluate inspection visibility blindspots
        insp_weight = INSPECTION_STATUS_WEIGHTS.get(status, 15.0)
        if insp_weight > 0.0:
            contributions[f"inspection_{status.value}"] = insp_weight
            limitations.append(
                f"Payload body was not fully inspected (status: '{status.value}'); "
                f"added +{insp_weight:.1f} blindspot risk factor."
            )

        # 4. Evaluate behavioral signals (Phase 15, Owner Decision D10)
        behavior_raw_sum = 0.0
        behavior_signal_ids: list[str] = []
        for f in prior_findings:
            if f.category == "behavior_signal":
                sig_id = f.rule_id or ""
                weight = BEHAVIOR_SIGNAL_WEIGHTS.get(sig_id, 10.0)
                behavior_raw_sum += weight
                behavior_signal_ids.append(sig_id)

        if behavior_raw_sum > 0.0:
            effective_behavior_weight = min(behavior_raw_sum, BEHAVIOR_SIGNALS_CAP)
            contributions["behavior_signals"] = effective_behavior_weight
            if behavior_raw_sum > BEHAVIOR_SIGNALS_CAP:
                limitations.append(
                    f"Behavioral signals risk contribution capped at {BEHAVIOR_SIGNALS_CAP:.1f} "
                    f"(raw: {behavior_raw_sum:.1f})."
                )

        # 5. Evaluate AI / semantic classification signals (Phase 16, Owner Decision D10)
        ai_raw_sum = 0.0
        ai_signal_ids: list[str] = []
        for f in prior_findings:
            if f.category == "semantic_classification":
                sig_id = f.rule_id or ""
                weight = AI_SIGNAL_WEIGHTS.get(sig_id, 10.0)
                ai_raw_sum += weight
                ai_signal_ids.append(sig_id)

        if ai_raw_sum > 0.0:
            effective_ai_weight = min(ai_raw_sum, AI_SIGNALS_CAP)
            contributions["ai_semantic_signals"] = effective_ai_weight
            if ai_raw_sum > AI_SIGNALS_CAP:
                limitations.append(
                    f"AI semantic signals risk contribution capped at {AI_SIGNALS_CAP:.1f} "
                    f"(raw: {ai_raw_sum:.1f})."
                )

        # Sum contributions and clamp strictly to [0.0, 100.0]
        raw_score = sum(contributions.values())
        final_score = min(100.0, max(0.0, raw_score))
        final_score = round(final_score, 1)

        risk_level = score_to_risk_level(final_score, self.thresholds)

        # Build reason codes
        reason_codes: list[str] = [
            f"RISK_LEVEL_{risk_level.value.upper()}",
            f"SCORE_{int(round(final_score))}",
        ]
        for factor_key in sorted(contributions.keys()):
            reason_codes.append(f"RISK_FACTOR_{factor_key.upper()}")

        # Create structured finding
        risk_finding = Finding(
            detector_name=self.agent_name,
            detector_version=self.version,
            rule_id=f"RISK-{risk_level.value.upper()}",
            category="risk_assessment",
            severity=risk_level,
            confidence=1.0,
            redacted_evidence=f"score={final_score:.1f}, level={risk_level.value}",
            metadata={
                "score": final_score,
                "risk_level": risk_level.value,
                "contributions": contributions,
                "scoring_version": self.version,
            },
        )

        return AgentResult(
            agent_name=self.agent_name,
            status=AgentStatus.COMPLETED,
            schema_version=self.version,
            findings=[risk_finding],
            reason_codes=reason_codes,
            limitations=limitations,
            error_code=None,
        )
