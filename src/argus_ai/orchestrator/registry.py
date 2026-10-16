"""Fixed Agent Registry and Execution Metadata for ARGUS AI Orchestrator.

Enforces:
- Fixed agent registry with exactly 7 registered pipeline agents.
- Optional agents (Behavior, LLM-assisted) registered as not_configured and recorded as skipped.
- Explicit stage classification matching pipeline dependencies:
  Stage 1 (Concurrent): Content Inspection, Destination Trust, Behavior Risk (optional).
  Stage 2 (Dependent): Policy Evaluation.
  Stage 3 (Dependent): Risk Assessment, LLM-assisted (optional).
  Stage 4: Deterministic Decision Engine (sole authority).
  Stage 5 (Post-Decision): Explanation Agent.
"""

import logging
from dataclasses import dataclass

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.behavior_agent import BehaviorRiskAgent
from argus_ai.agents.content_agent import ContentInspectionAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.agents.destination_trust import DestinationTrustAgent
from argus_ai.agents.explanation import ExplanationAgent
from argus_ai.agents.llm_agent import LLMAssistedAgent
from argus_ai.agents.policy_evaluation import PolicyEvaluationAgent
from argus_ai.agents.risk_assessment import RiskAssessmentAgent
from argus_ai.core.decisions import AgentStatus
from argus_ai.core.findings import AgentResult
from argus_ai.policy.loader import get_active_policy
from argus_ai.policy.schema import PolicyConfig

logger = logging.getLogger(__name__)

FIXED_AGENT_COUNT = 7


@dataclass
class AgentRegistration:
    """Registration record for an analysis agent within the orchestrator pipeline."""

    name: str
    stage: int
    is_optional: bool
    agent_instance: BaseAgent | None = None
    not_configured_reason: str = ""

    def execute(self, input_data: AgentInput) -> AgentResult:
        """Execute the agent instance or return explicit SKIPPED result if not configured."""
        if self.agent_instance is None:
            reason = self.not_configured_reason or f"Agent '{self.name}' is not configured."
            logger.debug(
                "Agent '%s' is not configured; returning explicit SKIPPED status.", self.name
            )
            return AgentResult(
                agent_name=self.name,
                status=AgentStatus.SKIPPED,
                schema_version="1.0.0",
                latency_ms=0.0,
                findings=[],
                reason_codes=["AGENT_NOT_CONFIGURED"],
                limitations=[reason],
                error_code=None,
            )
        return self.agent_instance.execute(input_data)

    def shutdown(self) -> None:
        """Shutdown worker thread pool if concrete agent instance exists."""
        if self.agent_instance is not None:
            self.agent_instance.shutdown()


class AgentRegistry:
    """Fixed-size registry managing all pipeline analysis agents."""

    def __init__(self) -> None:
        self._agents: dict[str, AgentRegistration] = {}
        self._order: list[str] = []

    def register(
        self,
        name: str,
        stage: int,
        is_optional: bool,
        agent_instance: BaseAgent | None = None,
        not_configured_reason: str = "",
    ) -> None:
        """Register an agent into the fixed pipeline."""
        if name not in self._agents:
            self._order.append(name)
        self._agents[name] = AgentRegistration(
            name=name,
            stage=stage,
            is_optional=is_optional,
            agent_instance=agent_instance,
            not_configured_reason=not_configured_reason,
        )

    def get_agent(self, name: str) -> AgentRegistration:
        """Retrieve registered agent by name."""
        if name not in self._agents:
            raise KeyError(f"Agent '{name}' is not registered in the fixed agent registry.")
        return self._agents[name]

    def get_stage_agents(self, stage: int) -> list[AgentRegistration]:
        """Retrieve all agents registered for a specific pipeline stage in registration order."""
        return [self._agents[name] for name in self._order if self._agents[name].stage == stage]

    def get_all_agents(self) -> list[AgentRegistration]:
        """Retrieve all registered agents in fixed pipeline order."""
        return [self._agents[name] for name in self._order]

    @property
    def registered_count(self) -> int:
        """Return the count of registered agents in the registry."""
        return len(self._agents)

    def shutdown(self) -> None:
        """Shutdown all registered agent worker pools."""
        for reg in self._agents.values():
            reg.shutdown()


def create_default_agent_registry(
    policy: PolicyConfig | None = None,
    overrides: dict[str, BaseAgent | None] | None = None,
) -> AgentRegistry:
    """Instantiate the standard fixed 7-agent registry for ARGUS AI.

    Agents:
    1. content_inspection_agent (Stage 1, core)
    2. destination_trust_agent (Stage 1, core)
    3. behavior_risk_agent (Stage 1, optional - not_configured until Phase 15)
    4. policy_evaluation_agent (Stage 2, core)
    5. risk_assessment_agent (Stage 3, core)
    6. llm_assisted_agent (Stage 3, optional - not_configured until Phase 16)
    7. explanation_agent (Stage 5, core - runs post-decision)
    """
    active_policy = policy or get_active_policy()
    custom_overrides = overrides or {}
    registry = AgentRegistry()

    # 1. Content Inspection Agent (Stage 1, core)
    content_agent = (
        custom_overrides["content_inspection_agent"]
        if "content_inspection_agent" in custom_overrides
        else ContentInspectionAgent()
    )
    registry.register(
        name="content_inspection_agent",
        stage=1,
        is_optional=False,
        agent_instance=content_agent,
    )

    # 2. Destination Trust Agent (Stage 1, core)
    dest_agent = (
        custom_overrides["destination_trust_agent"]
        if "destination_trust_agent" in custom_overrides
        else DestinationTrustAgent(categories=active_policy.destination_categories)
    )
    registry.register(
        name="destination_trust_agent",
        stage=1,
        is_optional=False,
        agent_instance=dest_agent,
    )

    # 3. Behavior Risk Agent (Stage 1, core/configured in Phase 15)
    behavior_agent = (
        custom_overrides["behavior_risk_agent"]
        if "behavior_risk_agent" in custom_overrides
        else BehaviorRiskAgent()
    )
    registry.register(
        name="behavior_risk_agent",
        stage=1,
        is_optional=True,
        agent_instance=behavior_agent,
        not_configured_reason=(
            "Behavior risk analysis agent is not configured."
        ),
    )

    # 4. Policy Evaluation Agent (Stage 2, core)
    policy_agent = (
        custom_overrides["policy_evaluation_agent"]
        if "policy_evaluation_agent" in custom_overrides
        else PolicyEvaluationAgent(policy=active_policy)
    )
    registry.register(
        name="policy_evaluation_agent",
        stage=2,
        is_optional=False,
        agent_instance=policy_agent,
    )

    # 5. Risk Assessment Agent (Stage 3, core)
    risk_agent = (
        custom_overrides["risk_assessment_agent"]
        if "risk_assessment_agent" in custom_overrides
        else RiskAssessmentAgent()
    )
    registry.register(
        name="risk_assessment_agent",
        stage=3,
        is_optional=False,
        agent_instance=risk_agent,
    )

    # 6. LLM-Assisted Agent (Stage 3, optional - core/configured in Phase 16)
    llm_agent = (
        custom_overrides["llm_assisted_agent"]
        if "llm_assisted_agent" in custom_overrides
        else LLMAssistedAgent()
    )
    registry.register(
        name="llm_assisted_agent",
        stage=3,
        is_optional=True,
        agent_instance=llm_agent,
        not_configured_reason="LLM-assisted analysis agent is not configured.",
    )

    # 7. Explanation Agent (Stage 5, core - runs post-decision)
    explanation_agent = (
        custom_overrides["explanation_agent"]
        if "explanation_agent" in custom_overrides
        else ExplanationAgent()
    )
    registry.register(
        name="explanation_agent",
        stage=5,
        is_optional=False,
        agent_instance=explanation_agent,
    )

    assert registry.registered_count == FIXED_AGENT_COUNT, (
        f"AgentRegistry must have {FIXED_AGENT_COUNT} agents, got {registry.registered_count}"
    )
    return registry
