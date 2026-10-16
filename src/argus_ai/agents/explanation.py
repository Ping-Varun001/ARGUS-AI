"""Explanation Agent for ARGUS AI.

Generates concise, auditable explanations grounded strictly in validated findings,
policy matches, risk contributions, inspection status, and final decisions.

Invariants:
- It explains; it does NOT decide.
- It cannot invent evidence, cite non-existent rules, or claim inspection that did not happen.
- Never reveals raw plaintext content or secrets.
- Always provides a deterministic fallback template if explanation assembly fails.
"""

import logging

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.config import Settings, get_settings
from argus_ai.core.decisions import (
    AgentStatus,
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.providers import BaseLLMProvider, get_llm_provider

logger = logging.getLogger(__name__)

EXPLANATION_VERSION = "1.0.0"


def _format_recommendation(decision: PolicyDecision) -> str:
    """Produce administrator-facing action recommendation based on decision."""
    if decision == PolicyDecision.BLOCK:
        return (
            "Confirm whether the detected sensitive data or prohibited destination "
            "was unauthorized. Keep request blocked and notify the data security team."
        )
    elif decision == PolicyDecision.ESCALATE:
        return (
            "Hold request for security administrator review. Validate client identity "
            "and payload authorization before releasing."
        )
    elif decision == PolicyDecision.WARN:
        return (
            "Review event in audit log. Monitor client session for repeated transmissions "
            "of advisory data."
        )
    else:
        return "No administrative action required. Request satisfies configured security policy."


class ExplanationAgent(BaseAgent):
    """Specialized agent producing structured explanations grounded in validated evidence."""

    def __init__(
        self,
        version: str = EXPLANATION_VERSION,
        provider: BaseLLMProvider | None = None,
        settings: Settings | None = None,
    ) -> None:
        super().__init__(
            agent_name="explanation_agent",
            version=version,
            description="Evidence-grounded audit explanations and recommendations.",
        )
        self.settings = settings or get_settings()
        self.provider = provider if provider is not None else get_llm_provider(self.settings)

    def _process(self, input_data: AgentInput) -> AgentResult:
        event = input_data.normalized_event
        prior_findings = input_data.relevant_prior_findings
        status = event.inspection_status

        # Extract or infer final decision (in Phase 7 before Phase 8 Decision Engine)
        decision: PolicyDecision = PolicyDecision.ALLOW
        if "final_decision" in event.metadata:
            try:
                decision = PolicyDecision(event.metadata["final_decision"])
            except ValueError:
                decision = PolicyDecision.ALLOW
        else:
            # Infer decision from policy match findings if present
            for f in prior_findings:
                if f.category == "policy_match":
                    if "BLOCK" in f.redacted_evidence:
                        decision = PolicyDecision.BLOCK
                        break
                    elif "ESCALATE" in f.redacted_evidence and decision != PolicyDecision.BLOCK:
                        decision = PolicyDecision.ESCALATE
                    elif "WARN" in f.redacted_evidence and decision not in (
                        PolicyDecision.BLOCK,
                        PolicyDecision.ESCALATE,
                    ):
                        decision = PolicyDecision.WARN

        try:
            # 1. Collect matched policy rules
            matched_rules: list[str] = []
            for f in prior_findings:
                if f.category == "policy_match" and f.rule_id:
                    matched_rules.append(f.rule_id)

            # 2. Collect destination classification
            dest_host = event.destination_host or "unknown"
            dest_class = "unknown"
            for f in prior_findings:
                if f.category == "destination_class" and f.rule_id:
                    dest_class = f.rule_id.replace("DEST-", "").lower()
                    break

            # 3. Collect risk score if available
            risk_score: float | None = None
            risk_level_str: str = "low"
            for f in prior_findings:
                if f.category == "risk_assessment" and "score" in f.metadata:
                    risk_score = f.metadata["score"]
                    risk_level_str = f.metadata.get("risk_level", "low")
                    break

            # 4. Construct Key Reasons citing actual rule/signal IDs
            key_reasons: list[str] = []
            if matched_rules:
                key_reasons.append(
                    f"Matched {len(matched_rules)} policy rule(s): {', '.join(matched_rules)}."
                )
            else:
                key_reasons.append("No declarative policy rules were matched.")

            key_reasons.append(f"Destination '{dest_host}' classified as '{dest_class}'.")

            # Honest inspection visibility check
            if status != InspectionStatus.INSPECTED:
                key_reasons.append(
                    f"Request body was not inspected (inspection status: '{status.value}'). "
                    "Content safety cannot be inferred."
                )
            else:
                content_findings_count = sum(
                    1
                    for f in prior_findings
                    if f.category not in ("destination_class", "policy_match", "risk_assessment")
                )
                if content_findings_count > 0:
                    key_reasons.append(
                        f"Detected {content_findings_count} sensitive content finding(s)."
                    )
                else:
                    key_reasons.append(
                        "Zero sensitive content findings detected in inspected body."
                    )

            if risk_score is not None:
                key_reasons.append(
                    f"Assessed composite risk score of {risk_score:.1f} "
                    f"(level: {risk_level_str.upper()})."
                )

            # 5. Construct Summary
            if decision == PolicyDecision.BLOCK:
                summary = (
                    f"Request {event.event_id} was BLOCKED. "
                    f"Mandatory security policy rule(s) {', '.join(matched_rules) or 'POL-MAND'} "
                    "prohibited forwarding."
                )
            elif decision == PolicyDecision.ESCALATE:
                summary = (
                    f"Request {event.event_id} was ESCALATED for review. "
                    f"Inspection state ('{status.value}') or risk score ({risk_score}) "
                    "requires administrative review."
                )
            elif decision == PolicyDecision.WARN:
                summary = (
                    f"Request {event.event_id} triggered WARNING. "
                    f"Advisory findings detected ({', '.join(matched_rules) or 'advisory policy'})."
                )
            else:
                summary = (
                    f"Request {event.event_id} was ALLOWED. "
                    "No mandatory blocking policy rules or elevated risk factors detected."
                )

            recommendation = _format_recommendation(decision)

            # Limitations compilation
            limitations: list[str] = [
                f"Explanation grounded in {len(prior_findings)} validated upstream findings.",
                "ExplanationAgent explains decisions; it holds no enforcement authority.",
            ]
            if status != InspectionStatus.INSPECTED:
                limitations.append(
                    f"Body content was uninspected (status: '{status.value}'); "
                    "explanation is strictly limited to connection metadata and policy rules."
                )

            # Optional LLM Paraphrasing (Phase 16)
            paraphrased_summary: str | None = None
            if self.settings.llm_paraphrase_enabled and self.provider is not None:
                try:
                    system_prompt = (
                        "You are an enterprise proxy explanation assistant. "
                        "Paraphrase the following structured security explanation into a clear, "
                        "professional 1-2 sentence summary for an administrator. "
                        f"CRITICAL: You MUST preserve the exact decision '{decision.value}' "
                        "and cannot add or invent new findings, rules, or claims."
                    )
                    user_prompt = f"Original structured explanation:\n{summary}"
                    llm_resp = self.provider.complete_sync(
                        prompt=user_prompt,
                        system_prompt=system_prompt,
                        max_tokens=150,
                        temperature=0.0,
                    )
                    candidate = llm_resp.content.strip()
                    # Validate paraphrase: must mention decision keyword and not be oversized
                    decision_keyword = decision.value.lower()
                    if (
                        decision_keyword in candidate.lower()
                        and 10 <= len(candidate) <= 500
                    ):
                        paraphrased_summary = candidate
                        limitations.append("Summary includes validated LLM paraphrase.")
                    else:
                        limitations.append(
                            "LLM paraphrase failed validation (decision mismatch or length); "
                            "preserved deterministic template."
                        )
                except Exception as p_err:
                    logger.info("LLM paraphrase unavailable (%s); using template.", p_err)
                    limitations.append(
                        f"LLM paraphrase unavailable ({p_err}); "
                        "fell back to deterministic template."
                    )

            explanation_finding = Finding(
                detector_name=self.agent_name,
                detector_version=self.version,
                rule_id="EXP-SUMMARY-001",
                category="explanation",
                severity=RiskLevel.LOW,
                confidence=1.0,
                redacted_evidence=paraphrased_summary or summary,
                metadata={
                    "summary": summary,
                    "paraphrased_summary": paraphrased_summary,
                    "key_reasons": key_reasons,
                    "matched_rule_references": matched_rules,
                    "recommendation": recommendation,
                    "final_decision": decision.value,
                },
            )

            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.COMPLETED,
                schema_version=self.version,
                findings=[explanation_finding],
                reason_codes=[f"EXPLANATION_DECISION_{decision.value}"],
                limitations=limitations,
                error_code=None,
            )

        except Exception as err:
            logger.exception(
                "Explanation generation encountered error: %s; invoking fallback.", err
            )
            fallback_summary = (
                f"Request {event.event_id} was evaluated under decision {decision.value}. "
                "Automated explanation fell back to safe deterministic template "
                "due to processing error."
            )
            fallback_finding = Finding(
                detector_name=self.agent_name,
                detector_version=self.version,
                rule_id="EXP-FALLBACK-001",
                category="explanation",
                severity=RiskLevel.LOW,
                confidence=1.0,
                redacted_evidence=fallback_summary,
                metadata={
                    "summary": fallback_summary,
                    "key_reasons": ["Fallback template invoked."],
                    "matched_rule_references": [],
                    "recommendation": "Review event in audit log.",
                    "final_decision": decision.value,
                },
            )
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.COMPLETED,
                schema_version=self.version,
                findings=[fallback_finding],
                reason_codes=[f"EXPLANATION_FALLBACK_{decision.value}"],
                limitations=["Fallback template invoked due to internal explanation error."],
                error_code=None,
            )
