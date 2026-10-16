"""Analysis Orchestrator for the ARGUS AI multi-agent inspection pipeline.

Coordinates the staged execution workflow:
- Stage 1 (Concurrent): Content Inspection, Destination Trust, and Behavior Risk (optional).
- Stage 2 (Dependent): Policy Evaluation (requires Stage 1 findings).
- Stage 3 (Dependent): Risk Assessment (requires Stage 1 & 2 findings) and LLM-assisted (optional).
- Stage 4: Deterministic Decision Engine (authoritative final decision).
- Stage 5 (Post-Decision): Explanation Agent (assembles evidence grounded in final decision).

Safety invariants:
- Fixed 7-agent registry with fixed execution and timeout budgets.
- Correlation ID propagated to every agent.
- Safe schema validation and output bounding for all agent results.
- Failed or timed-out agents are never "clean"; analysis_complete is explicitly False.
- Decision Engine holds final, exclusive authority over PolicyDecision.
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from argus_ai.agents.contracts import AgentInput
from argus_ai.config import Settings, get_settings
from argus_ai.core.decisions import AgentStatus, RiskLevel
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import AnalysisResponse, DestinationClass
from argus_ai.orchestrator.decision_engine import (
    DecisionEngineResult,
    DeterministicDecisionEngine,
)
from argus_ai.orchestrator.registry import (
    AgentRegistration,
    AgentRegistry,
    create_default_agent_registry,
)
from argus_ai.policy.loader import get_active_policy
from argus_ai.policy.schema import PolicyConfig, PolicyRule

logger = logging.getLogger(__name__)


class AnalysisOrchestrator:
    """Coordinates staged multi-agent analysis and deterministic decision evaluation."""

    def __init__(
        self,
        registry: AgentRegistry | None = None,
        policy: PolicyConfig | None = None,
        settings: Settings | None = None,
        decision_engine: DeterministicDecisionEngine | None = None,
    ) -> None:
        self.policy = policy or get_active_policy()
        self.settings = settings or get_settings()
        self.registry = registry or create_default_agent_registry(policy=self.policy)
        self.decision_engine = decision_engine or DeterministicDecisionEngine(policy=self.policy)
        # Dedicated thread pool for Stage 1 concurrent execution
        self._stage1_executor = ThreadPoolExecutor(max_workers=3, thread_name_prefix="orch-stage1")

    def set_policy(self, policy: PolicyConfig) -> None:
        """Update active policy in orchestrator, decision engine, and policy-dependent agents."""
        self.policy = policy
        self.decision_engine.policy = policy
        pol_agent = self.registry.get_agent("policy_evaluation_agent")
        if pol_agent is not None and hasattr(pol_agent, "policy"):
            pol_agent.policy = policy
        dest_agent = self.registry.get_agent("destination_trust_agent")
        if dest_agent is not None and hasattr(dest_agent, "categories"):
            dest_agent.categories = policy.destination_categories
        logger.info(
            "Orchestrator policy updated to version '%s' (policy_id='%s')",
            policy.policy_version,
            policy.policy_id,
        )

    def _safe_validate_agent_result(self, raw_result: Any, agent_name: str) -> AgentResult:
        """Validate agent output against schema and enforce configured bounds."""
        max_findings = self.settings.max_agent_findings

        try:
            if isinstance(raw_result, AgentResult):
                result = raw_result
            elif isinstance(raw_result, dict):
                result = AgentResult.model_validate(raw_result)
            else:
                logger.error(
                    "Agent '%s' returned invalid type '%s'; marking as failed.",
                    agent_name,
                    type(raw_result).__name__,
                )
                return AgentResult(
                    agent_name=agent_name,
                    status=AgentStatus.FAILED,
                    schema_version="1.0.0",
                    latency_ms=0.0,
                    findings=[],
                    reason_codes=[f"AGENT_MALFORMED_OUTPUT_{agent_name.upper()}"],
                    limitations=[
                        f"Agent returned invalid output type: {type(raw_result).__name__}."
                    ],
                    error_code="INVALID_AGENT_OUTPUT_SCHEMA",
                )

            # Enforce output bounding on findings count
            if len(result.findings) > max_findings:
                result.findings = result.findings[:max_findings]
                result.limitations.append(
                    f"Findings count capped at maximum allowed limit ({max_findings})."
                )

            return result

        except Exception as err:
            logger.exception("Agent '%s' output failed schema validation: %s", agent_name, err)
            return AgentResult(
                agent_name=agent_name,
                status=AgentStatus.FAILED,
                schema_version="1.0.0",
                latency_ms=0.0,
                findings=[],
                reason_codes=[f"AGENT_SCHEMA_VALIDATION_FAILED_{agent_name.upper()}"],
                limitations=[f"Agent output schema validation failed: {err}"],
                error_code="INVALID_AGENT_OUTPUT_SCHEMA",
            )

    def analyze(self, event: NormalizedEvent) -> AnalysisResponse:
        """Execute the full 5-stage analysis pipeline on a normalized event."""
        start_time = time.perf_counter()
        correlation_id = event.correlation_id or event.event_id
        timeout_budget = self.settings.per_agent_timeout_seconds
        policy_ver = getattr(self.policy, "policy_version", self.policy.schema_version)

        analysis_complete = True
        agent_results_map: dict[str, AgentResult] = {}

        # ==================================================================
        # STAGE 1: Concurrent Independent Agents (Content, Dest, Behavior)
        # ==================================================================
        stage1_agents = self.registry.get_stage_agents(1)
        stage1_input = AgentInput(
            event_id=event.event_id,
            correlation_id=correlation_id,
            normalized_event=event,
            relevant_prior_findings=[],
            policy_version=policy_ver,
            timeout_seconds=timeout_budget,
        )

        future_to_agent: dict[Any, AgentRegistration] = {}
        for reg in stage1_agents:
            future = self._stage1_executor.submit(reg.execute, stage1_input)
            future_to_agent[future] = reg

        for future in as_completed(future_to_agent):
            reg = future_to_agent[future]
            try:
                raw_res = future.result()
            except Exception as err:
                raw_res = AgentResult(
                    agent_name=reg.name,
                    status=AgentStatus.FAILED,
                    schema_version="1.0.0",
                    latency_ms=0.0,
                    findings=[],
                    reason_codes=[f"AGENT_EXECUTION_EXCEPTION_{reg.name.upper()}"],
                    limitations=[f"Execution thread failed: {err}"],
                    error_code="THREAD_EXECUTION_ERROR",
                )

            valid_res = self._safe_validate_agent_result(raw_res, reg.name)
            agent_results_map[reg.name] = valid_res

            if not reg.is_optional and valid_res.status in (
                AgentStatus.FAILED,
                AgentStatus.TIMED_OUT,
            ):
                analysis_complete = False

        content_res = agent_results_map.get(
            "content_inspection_agent",
            AgentResult(agent_name="content_inspection_agent", status=AgentStatus.SKIPPED),
        )
        dest_res = agent_results_map.get(
            "destination_trust_agent",
            AgentResult(agent_name="destination_trust_agent", status=AgentStatus.SKIPPED),
        )
        behavior_res = agent_results_map.get(
            "behavior_risk_agent",
            AgentResult(agent_name="behavior_risk_agent", status=AgentStatus.SKIPPED),
        )

        # Extract destination class from destination finding
        dest_class = DestinationClass.UNKNOWN
        for f in dest_res.findings:
            if f.category == "destination_class" and f.rule_id:
                for d_cls in DestinationClass:
                    if f.rule_id == f"DEST-{d_cls.value.upper()}":
                        dest_class = d_cls
                        break

        # If destination agent skipped or missing host, fall back to direct policy classification
        if dest_class == DestinationClass.UNKNOWN and event.destination_host:
            dest_class = self.policy.destination_categories.classify_host(event.destination_host)

        # ==================================================================
        # STAGE 2: Dependent Policy Evaluation Agent
        # ==================================================================
        stage2_findings: list[Finding] = (
            content_res.findings + dest_res.findings + behavior_res.findings
        )
        stage2_agent = self.registry.get_agent("policy_evaluation_agent")
        stage2_input = AgentInput(
            event_id=event.event_id,
            correlation_id=correlation_id,
            normalized_event=event,
            relevant_prior_findings=stage2_findings,
            policy_version=policy_ver,
            timeout_seconds=timeout_budget,
        )

        try:
            raw_policy_res = stage2_agent.execute(stage2_input)
        except Exception as err:
            raw_policy_res = AgentResult(
                agent_name="policy_evaluation_agent",
                status=AgentStatus.FAILED,
                schema_version="1.0.0",
                latency_ms=0.0,
                findings=[],
                reason_codes=["AGENT_POLICY_EXCEPTION"],
                limitations=[f"Policy evaluation execution failed: {err}"],
                error_code="POLICY_AGENT_ERROR",
            )

        policy_res = self._safe_validate_agent_result(raw_policy_res, "policy_evaluation_agent")
        agent_results_map["policy_evaluation_agent"] = policy_res

        if policy_res.status in (AgentStatus.FAILED, AgentStatus.TIMED_OUT):
            analysis_complete = False

        # Extract matched rules from policy findings and active policy
        matched_rule_ids = [
            f.rule_id for f in policy_res.findings if f.category == "policy_match" and f.rule_id
        ]
        matched_rules: list[PolicyRule] = [
            r for r in self.policy.rules if r.rule_id in matched_rule_ids
        ]

        # ==================================================================
        # STAGE 3: Dependent Risk Assessment & LLM Agents
        # ==================================================================
        stage3_findings: list[Finding] = stage2_findings + policy_res.findings
        stage3_input = AgentInput(
            event_id=event.event_id,
            correlation_id=correlation_id,
            normalized_event=event,
            relevant_prior_findings=stage3_findings,
            policy_version=policy_ver,
            timeout_seconds=timeout_budget,
        )

        # 1. Optional LLM agent (runs on stage 1 & 2 findings)
        llm_agent = self.registry.get_agent("llm_assisted_agent")
        try:
            raw_llm_res = llm_agent.execute(stage3_input)
        except Exception as err:
            raw_llm_res = AgentResult(
                agent_name="llm_assisted_agent",
                status=AgentStatus.FAILED,
                schema_version="1.0.0",
                latency_ms=0.0,
                findings=[],
                reason_codes=["AGENT_LLM_EXCEPTION"],
                limitations=[f"LLM agent execution failed: {err}"],
                error_code="LLM_AGENT_ERROR",
            )
        llm_res = self._safe_validate_agent_result(raw_llm_res, "llm_assisted_agent")
        agent_results_map["llm_assisted_agent"] = llm_res

        semantic_findings = [
            f for f in llm_res.findings if f.category == "semantic_classification"
        ]
        risk_input_findings = (
            stage3_findings + semantic_findings if semantic_findings else stage3_findings
        )
        risk_input = AgentInput(
            event_id=event.event_id,
            correlation_id=correlation_id,
            normalized_event=event,
            relevant_prior_findings=risk_input_findings,
            policy_version=policy_ver,
            timeout_seconds=timeout_budget,
        )

        risk_agent = self.registry.get_agent("risk_assessment_agent")
        try:
            raw_risk_res = risk_agent.execute(risk_input)
        except Exception as err:
            raw_risk_res = AgentResult(
                agent_name="risk_assessment_agent",
                status=AgentStatus.FAILED,
                schema_version="1.0.0",
                latency_ms=0.0,
                findings=[],
                reason_codes=["AGENT_RISK_EXCEPTION"],
                limitations=[f"Risk assessment execution failed: {err}"],
                error_code="RISK_AGENT_ERROR",
            )

        risk_res = self._safe_validate_agent_result(raw_risk_res, "risk_assessment_agent")
        agent_results_map["risk_assessment_agent"] = risk_res

        if risk_res.status in (AgentStatus.FAILED, AgentStatus.TIMED_OUT):
            analysis_complete = False

        # Extract score and level from risk findings
        risk_score: float | None = None
        risk_level: RiskLevel = RiskLevel.LOW
        for f in risk_res.findings:
            if f.category == "risk_assessment" and "score" in f.metadata:
                risk_score = f.metadata["score"]
                if "risk_level" in f.metadata:
                    try:
                        risk_level = RiskLevel(f.metadata["risk_level"])
                    except ValueError:
                        risk_level = RiskLevel.LOW
                break

        # ==================================================================
        # STAGE 4: Deterministic Decision Engine (SOLE FINAL AUTHORITY)
        # ==================================================================
        decision_result: DecisionEngineResult = self.decision_engine.evaluate(
            event=event,
            destination_class=dest_class,
            matched_rules=matched_rules,
            analysis_complete=analysis_complete,
            risk_score=risk_score,
        )

        # ==================================================================
        # STAGE 5: Post-Decision Explanation Agent
        # ==================================================================
        # Inject decision into event metadata so explanation agent is strictly grounded
        event.metadata["final_decision"] = decision_result.policy_decision.value
        stage5_findings: list[Finding] = stage3_findings + risk_res.findings

        stage5_input = AgentInput(
            event_id=event.event_id,
            correlation_id=correlation_id,
            normalized_event=event,
            relevant_prior_findings=stage5_findings,
            policy_version=policy_ver,
            timeout_seconds=timeout_budget,
        )

        explanation_agent = self.registry.get_agent("explanation_agent")
        try:
            raw_exp_res = explanation_agent.execute(stage5_input)
        except Exception as err:
            raw_exp_res = AgentResult(
                agent_name="explanation_agent",
                status=AgentStatus.FAILED,
                schema_version="1.0.0",
                latency_ms=0.0,
                findings=[],
                reason_codes=["AGENT_EXPLANATION_EXCEPTION"],
                limitations=[f"Explanation generation failed: {err}"],
                error_code="EXPLANATION_AGENT_ERROR",
            )

        explanation_res = self._safe_validate_agent_result(raw_exp_res, "explanation_agent")
        agent_results_map["explanation_agent"] = explanation_res

        if explanation_res.status in (AgentStatus.FAILED, AgentStatus.TIMED_OUT):
            analysis_complete = False

        explanation_text = "No explanation available."
        if explanation_res.findings and "summary" in explanation_res.findings[0].metadata:
            explanation_text = str(explanation_res.findings[0].metadata["summary"])

        # ==================================================================
        # Response Assembly
        # ==================================================================
        all_ordered_agents = self.registry.get_all_agents()
        final_agent_results: list[AgentResult] = [
            agent_results_map[reg.name] for reg in all_ordered_agents
        ]

        # Consolidate reason codes: deciding row first, then decision reasons, then agent codes
        all_reasons: list[str] = [decision_result.deciding_reason_code]
        for c in decision_result.reason_codes:
            if c not in all_reasons:
                all_reasons.append(c)

        for res in final_agent_results:
            for code in res.reason_codes:
                if code not in all_reasons:
                    all_reasons.append(code)

        elapsed_ms = round((time.perf_counter() - start_time) * 1000.0, 2)

        return AnalysisResponse(
            event_id=event.event_id,
            correlation_id=correlation_id,
            schema_version="1.0.0",
            policy_decision=decision_result.policy_decision,
            risk_score=risk_score,
            risk_level=risk_level,
            matched_rule_ids=decision_result.matched_rule_ids,
            reason_codes=all_reasons,
            agent_results=final_agent_results,
            inspection_status=event.inspection_status,
            analysis_complete=analysis_complete,
            explanation=explanation_text,
            policy_version=getattr(self.policy, "policy_version", self.policy.schema_version),
            detector_version="1.0.0",
            scoring_version="1.0.0",
            analysis_latency_ms=elapsed_ms,
            is_placeholder=False,
        )

    def shutdown(self) -> None:
        """Shutdown thread pools for orchestrator and all registered agents."""
        self._stage1_executor.shutdown(wait=False)
        self.registry.shutdown()
