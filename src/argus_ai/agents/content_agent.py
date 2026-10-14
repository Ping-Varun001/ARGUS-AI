"""Content Inspection Agent for ARGUS AI.

Executes deterministic detectors against transient in-memory content.
Handles non-inspected traffic honestly (never describing unavailable content as clean),
enforces output result bounds, and captures detector limitations.
"""

import logging

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.core.decisions import AgentStatus, InspectionStatus
from argus_ai.core.findings import AgentResult
from argus_ai.detectors.registry import DetectorRegistry, create_default_registry

logger = logging.getLogger(__name__)

DEFAULT_MAX_FINDINGS_PER_EVENT = 50


class ContentInspectionAgent(BaseAgent):
    """Specialized agent performing deep content analysis via deterministic detectors."""

    def __init__(
        self,
        registry: DetectorRegistry | None = None,
        version: str = "1.0.0",
        max_findings: int = DEFAULT_MAX_FINDINGS_PER_EVENT,
    ) -> None:
        super().__init__(
            agent_name="content_inspection_agent",
            version=version,
            description="Deterministic pattern matching against in-memory request content.",
        )
        self.registry = registry or create_default_registry()
        self.max_findings = max_findings

    def _process(self, input_data: AgentInput) -> AgentResult:
        event = input_data.normalized_event
        status = event.inspection_status

        # Invariant: Traffic that was not inspected must NEVER be described as clean or completed
        if status != InspectionStatus.INSPECTED:
            status_name = status.value
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.SKIPPED,
                schema_version=self.version,
                findings=[],
                reason_codes=[f"CONTENT_INSPECTION_SKIPPED_{status_name.upper()}"],
                limitations=[
                    f"Content inspection skipped: inspection_status is '{status_name}'. "
                    "Content was not analyzed; safety cannot be inferred."
                ],
                error_code=None,
            )

        content = event.inspectable_content

        # Handle empty or absent inspectable content
        if not content:
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.COMPLETED,
                schema_version=self.version,
                findings=[],
                reason_codes=["CONTENT_EMPTY"],
                limitations=["No inspectable body content present in event."],
                error_code=None,
            )

        # Execute registered deterministic detectors
        findings, detector_limitations, latencies = self.registry.run_all(content)

        agent_limitations = list(detector_limitations)
        total_findings = len(findings)

        # Enforce output bounds on result count
        if total_findings > self.max_findings:
            omitted = total_findings - self.max_findings
            findings = findings[: self.max_findings]
            agent_limitations.append(
                f"Findings count capped at {self.max_findings}; "
                f"{omitted} additional matches omitted."
            )

        reason_codes: list[str] = []
        if findings:
            reason_codes.append("CONTENT_FINDINGS_DETECTED")
            # Include specific rule IDs in reason codes for traceability
            matched_rule_ids = sorted({f.rule_id for f in findings if f.rule_id})
            for r_id in matched_rule_ids:
                reason_codes.append(f"RULE_MATCH_{r_id}")
        else:
            reason_codes.append("CONTENT_INSPECTION_NO_FINDINGS")

        return AgentResult(
            agent_name=self.agent_name,
            status=AgentStatus.COMPLETED,
            schema_version=self.version,
            findings=findings,
            reason_codes=reason_codes,
            limitations=agent_limitations,
            error_code=None,
        )
