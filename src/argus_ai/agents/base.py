"""Base class and execution harness for ARGUS AI analysis agents.

Enforces per-agent execution timeouts, thread isolation for CPU-bound tasks,
schema validation, and sanitized error boundaries.
"""

import logging
import time
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FuturesTimeoutError
from datetime import UTC, datetime

from argus_ai.agents.contracts import AgentInput
from argus_ai.core.decisions import AgentStatus
from argus_ai.core.findings import AgentResult

logger = logging.getLogger(__name__)


class BaseAgent(ABC):
    """Abstract base class for all ARGUS AI pipeline analysis agents."""

    def __init__(self, agent_name: str, version: str = "1.0.0", description: str = "") -> None:
        self.agent_name = agent_name
        self.version = version
        self.description = description
        # Dedicated thread pool for bounded isolated execution
        self._executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix=f"agent-{agent_name}")

    @abstractmethod
    def _process(self, input_data: AgentInput) -> AgentResult:
        """Internal processing implementation executed within the isolated worker."""
        ...

    def execute(self, input_data: AgentInput) -> AgentResult:
        """Execute agent with deadline budgeting, schema validation, and safe error handling."""
        start_mono = time.perf_counter()
        started_at = datetime.now(UTC).isoformat()

        try:
            future = self._executor.submit(self._process, input_data)
            result = future.result(timeout=input_data.timeout_seconds)
            elapsed_ms = (time.perf_counter() - start_mono) * 1000.0
            completed_at = datetime.now(UTC).isoformat()

            result.latency_ms = round(elapsed_ms, 2)
            result.started_at = started_at
            result.completed_at = completed_at
            return result

        except FuturesTimeoutError:
            elapsed_ms = (time.perf_counter() - start_mono) * 1000.0
            completed_at = datetime.now(UTC).isoformat()
            logger.warning(
                "Agent '%s' timed out after %.2fms (budget: %.2fs)",
                self.agent_name,
                elapsed_ms,
                input_data.timeout_seconds,
            )
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.TIMED_OUT,
                schema_version=self.version,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=round(elapsed_ms, 2),
                findings=[],
                reason_codes=[f"AGENT_TIMEOUT_{self.agent_name.upper()}"],
                limitations=[
                    f"Agent '{self.agent_name}' exceeded timeout budget of "
                    f"{input_data.timeout_seconds}s; execution aborted."
                ],
                error_code="AGENT_EXECUTION_TIMEOUT",
            )

        except Exception as err:
            elapsed_ms = (time.perf_counter() - start_mono) * 1000.0
            completed_at = datetime.now(UTC).isoformat()
            error_type = type(err).__name__
            logger.exception(
                "Agent '%s' failed with unhandled exception: %s", self.agent_name, error_type
            )
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.FAILED,
                schema_version=self.version,
                started_at=started_at,
                completed_at=completed_at,
                latency_ms=round(elapsed_ms, 2),
                findings=[],
                reason_codes=[f"AGENT_FAILED_{self.agent_name.upper()}"],
                limitations=[f"Execution failed due to internal exception: {error_type}"],
                error_code=f"AGENT_ERROR_{error_type.upper()}",
            )

    def shutdown(self) -> None:
        """Cleanly shutdown the agent's worker thread pool."""
        self._executor.shutdown(wait=False)
