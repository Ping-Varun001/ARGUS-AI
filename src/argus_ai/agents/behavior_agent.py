"""Behavior / Insider-Risk Analysis Agent for ARGUS AI (Phase 15).

Calculates deterministic, explainable behavioral signals from authorized,
pseudonymous session event metadata over configurable sliding time windows.

Enforces:
1. Strict session pseudonymity validation: Session IDs must be 8-64 characters,
   URL-safe, and contain zero PII (no emails, IP addresses, or SSNs).
2. Four normative blueprint signals ONLY:
   - SIG-BEHAV-SENSITIVE-ATTEMPTS: repeated sensitive transmission attempts.
   - SIG-BEHAV-BLOCKED-ATTEMPTS: repeated policy-blocked attempts.
   - SIG-BEHAV-RESTRICTED-DEST: repeated access to restricted destinations.
   - SIG-BEHAV-FREQ-DEVIATION: event frequency deviation against simple baseline.
3. Cold start & missing history: Returns BEHAVIOR_INSUFFICIENT_HISTORY when history
   is below minimum threshold (missing history is NEVER treated as normal).
4. Neutrality: Stays off / neutral when session ID is missing or invalid.
5. Zero surveillance / ML claims: Deterministic counter thresholds only;
   no ML anomaly detection without labelled evaluation sets; no user intent claims.
6. Privacy: Operates strictly on coarse metadata counts, timestamps, and policy decisions;
   NEVER accesses or persists inspectable raw content.
"""

import logging
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from argus_ai.agents.base import BaseAgent
from argus_ai.agents.contracts import AgentInput
from argus_ai.config import Settings, get_settings
from argus_ai.core.decisions import AgentStatus, RiskLevel
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.db.repository import EventRepository
from argus_ai.db.session import get_session_factory

logger = logging.getLogger("argus_ai.agents.behavior")

# Signal IDs
SIG_SENSITIVE_ATTEMPTS = "SIG-BEHAV-SENSITIVE-ATTEMPTS"
SIG_BLOCKED_ATTEMPTS = "SIG-BEHAV-BLOCKED-ATTEMPTS"
SIG_RESTRICTED_DEST = "SIG-BEHAV-RESTRICTED-DEST"
SIG_FREQ_DEVIATION = "SIG-BEHAV-FREQ-DEVIATION"

# Pseudonymous session ID validation patterns
SESSION_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_\-\.]{8,64}$")
EMAIL_PATTERN = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
IPV4_PATTERN = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
SSN_PATTERN = re.compile(r"^\d{3}-\d{2}-\d{4}$")


def validate_pseudonymous_session_id(session_id: str | None) -> tuple[bool, str | None]:
    """Validate that a session ID is authorized, formatted safely, and free of PII.

    Returns:
        (is_valid, error_reason)
    """
    if not session_id or not session_id.strip():
        return False, "NO_SESSION_ID"

    val = session_id.strip()
    if len(val) < 8 or len(val) > 64:
        return False, "INVALID_LENGTH"

    # Reject session IDs containing identifiable PII patterns
    if "@" in val or EMAIL_PATTERN.search(val):
        return False, "CONTAINS_EMAIL_PII"

    if IPV4_PATTERN.match(val):
        return False, "CONTAINS_IP_ADDRESS"

    if SSN_PATTERN.match(val):
        return False, "CONTAINS_SSN_PATTERN"

    if not SESSION_ID_PATTERN.match(val):
        return False, "INVALID_CHARACTERS"

    return True, None


class BehaviorRiskAgent(BaseAgent):
    """Deterministic, explainable behavior and insider-risk signal agent."""

    def __init__(
        self,
        settings: Settings | None = None,
        session_factory: sessionmaker[Session] | None = None,
        version: str = "1.0.0",
    ) -> None:
        super().__init__(
            agent_name="behavior_risk_agent",
            version=version,
            description="Aggregates coarse event metadata to compute explainable behavior signals.",
        )
        self.settings = settings or get_settings()
        self.session_factory = session_factory

    def _process(self, input_data: AgentInput) -> AgentResult:
        event = input_data.normalized_event
        session_id = event.pseudonymous_session_id

        # 1. Session Pseudonymity & Presence Validation
        is_valid, validation_error = validate_pseudonymous_session_id(session_id)
        if not is_valid:
            if validation_error == "NO_SESSION_ID":
                return AgentResult(
                    agent_name=self.agent_name,
                    status=AgentStatus.SKIPPED,
                    schema_version=self.version,
                    findings=[],
                    reason_codes=["BEHAVIOR_NO_SESSION_ID"],
                    limitations=[
                        "No pseudonymous session ID provided in request; "
                        "behavior agent remains neutral."
                    ],
                    error_code=None,
                )
            else:
                return AgentResult(
                    agent_name=self.agent_name,
                    status=AgentStatus.SKIPPED,
                    schema_version=self.version,
                    findings=[],
                    reason_codes=["BEHAVIOR_INVALID_SESSION_ID"],
                    limitations=[
                        f"Session ID failed pseudonymity constraints ({validation_error}); "
                        "behavior agent remains neutral to prevent unauthorized tracking."
                    ],
                    error_code=None,
                )

        assert session_id is not None
        clean_session_id = session_id.strip()

        # 2. Retrieve Historical Aggregates
        window_seconds = self.settings.behavior_window_seconds
        summary: dict[str, Any] | None = None

        # Allow testing override via event metadata to support offline tests without DB
        if event.metadata and "behavior_summary" in event.metadata:
            summary = event.metadata["behavior_summary"]
        else:
            try:
                factory = self.session_factory or get_session_factory(self.settings.database_url)
                with factory() as db_session:
                    repo = EventRepository(db_session, settings=self.settings)
                    summary = repo.get_session_behavior_summary(
                        session_id=clean_session_id,
                        window_seconds=window_seconds,
                        reference_time=datetime.now(UTC),
                    )
            except Exception as exc:
                logger.warning(
                    "Database query for behavioral history failed for session '%s': %s",
                    clean_session_id,
                    exc,
                )
                return AgentResult(
                    agent_name=self.agent_name,
                    status=AgentStatus.COMPLETED,
                    schema_version=self.version,
                    findings=[],
                    reason_codes=["BEHAVIOR_DB_UNAVAILABLE"],
                    limitations=[
                        f"Audit database unavailable for behavioral query ({type(exc).__name__}); "
                        "omitting behavioral signals per failure policy."
                    ],
                    error_code=None,
                )

        if not summary:
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.COMPLETED,
                schema_version=self.version,
                findings=[],
                reason_codes=["BEHAVIOR_INSUFFICIENT_HISTORY"],
                limitations=[
                    f"No historical records found for session '{clean_session_id}'; "
                    "missing history is not treated as normal."
                ],
                error_code=None,
            )

        # 3. Cold Start / Sparse History Handling
        # Missing history is NOT normal; return explicit insufficient_history status
        total_history = summary.get("total_history_events", 0)
        min_events = self.settings.behavior_min_events_for_baseline
        if total_history < min_events:
            return AgentResult(
                agent_name=self.agent_name,
                status=AgentStatus.COMPLETED,
                schema_version=self.version,
                findings=[],
                reason_codes=["BEHAVIOR_INSUFFICIENT_HISTORY"],
                limitations=[
                    f"Insufficient history for session '{clean_session_id}': "
                    f"observed {total_history} prior events < baseline requirement "
                    f"of {min_events}; missing history is not treated as normal."
                ],
                error_code=None,
            )

        # 4. Evaluate the Four Blueprint Behavioral Signals
        findings: list[Finding] = []
        reason_codes: list[str] = []

        total_window_events = summary.get("total_window_events", 0)
        sensitive_count = summary.get("sensitive_events_count", 0)
        blocked_count = summary.get("blocked_events_count", 0)
        restricted_count = summary.get("restricted_dest_count", 0)

        # Signal 1: Repeated sensitive transmission attempts
        sens_thresh = self.settings.behavior_sensitive_threshold
        if sensitive_count >= sens_thresh:
            findings.append(
                Finding(
                    detector_name=self.agent_name,
                    detector_version=self.version,
                    rule_id=SIG_SENSITIVE_ATTEMPTS,
                    category="behavior_signal",
                    severity=RiskLevel.HIGH,
                    confidence=0.90,
                    redacted_evidence=(
                        f"Repeated sensitive attempts in session '{clean_session_id}': "
                        f"observed={sensitive_count}, threshold={sens_thresh}, "
                        f"window={window_seconds}s."
                    ),
                    metadata={
                        "signal_id": SIG_SENSITIVE_ATTEMPTS,
                        "observed_count": sensitive_count,
                        "baseline_threshold": sens_thresh,
                        "window_seconds": window_seconds,
                    },
                )
            )
            reason_codes.append(f"BEHAVIOR_SIGNAL_{SIG_SENSITIVE_ATTEMPTS}")

        # Signal 2: Repeated policy-blocked attempts
        block_thresh = self.settings.behavior_blocked_threshold
        if blocked_count >= block_thresh:
            findings.append(
                Finding(
                    detector_name=self.agent_name,
                    detector_version=self.version,
                    rule_id=SIG_BLOCKED_ATTEMPTS,
                    category="behavior_signal",
                    severity=RiskLevel.HIGH,
                    confidence=0.95,
                    redacted_evidence=(
                        f"Repeated blocked attempts in session '{clean_session_id}': "
                        f"observed={blocked_count}, threshold={block_thresh}, "
                        f"window={window_seconds}s."
                    ),
                    metadata={
                        "signal_id": SIG_BLOCKED_ATTEMPTS,
                        "observed_count": blocked_count,
                        "baseline_threshold": block_thresh,
                        "window_seconds": window_seconds,
                    },
                )
            )
            reason_codes.append(f"BEHAVIOR_SIGNAL_{SIG_BLOCKED_ATTEMPTS}")

        # Signal 3: Repeated access to restricted destinations
        restr_thresh = self.settings.behavior_restricted_dest_threshold
        if restricted_count >= restr_thresh:
            findings.append(
                Finding(
                    detector_name=self.agent_name,
                    detector_version=self.version,
                    rule_id=SIG_RESTRICTED_DEST,
                    category="behavior_signal",
                    severity=RiskLevel.MEDIUM,
                    confidence=0.85,
                    redacted_evidence=(
                        f"Repeated restricted destination accesses in session "
                        f"'{clean_session_id}': observed={restricted_count}, "
                        f"threshold={restr_thresh}, window={window_seconds}s."
                    ),
                    metadata={
                        "signal_id": SIG_RESTRICTED_DEST,
                        "observed_count": restricted_count,
                        "baseline_threshold": restr_thresh,
                        "window_seconds": window_seconds,
                    },
                )
            )
            reason_codes.append(f"BEHAVIOR_SIGNAL_{SIG_RESTRICTED_DEST}")

        # Signal 4: Event frequency deviation against simple baseline
        freq_thresh = (
            self.settings.behavior_baseline_rate_per_window
            * self.settings.behavior_freq_deviation_factor
        )
        if total_window_events >= freq_thresh:
            findings.append(
                Finding(
                    detector_name=self.agent_name,
                    detector_version=self.version,
                    rule_id=SIG_FREQ_DEVIATION,
                    category="behavior_signal",
                    severity=RiskLevel.MEDIUM,
                    confidence=0.85,
                    redacted_evidence=(
                        f"Event frequency deviation in session '{clean_session_id}': "
                        f"observed={total_window_events}, baseline_threshold={freq_thresh:.1f}, "
                        f"deviation_factor={self.settings.behavior_freq_deviation_factor:.1f}x."
                    ),
                    metadata={
                        "signal_id": SIG_FREQ_DEVIATION,
                        "observed_count": total_window_events,
                        "baseline_threshold": freq_thresh,
                        "deviation_factor": self.settings.behavior_freq_deviation_factor,
                        "window_seconds": window_seconds,
                    },
                )
            )
            reason_codes.append(f"BEHAVIOR_SIGNAL_{SIG_FREQ_DEVIATION}")

        # Determine top-level reason codes and limitations
        if findings:
            reason_codes.insert(0, "BEHAVIOR_SIGNALS_DETECTED")
        else:
            reason_codes.append("BEHAVIOR_EVALUATED_NORMAL")

        limitations = [
            f"Deterministic aggregation over {window_seconds}s window (Owner Decision D10).",
            "Coarse metadata counters only; no inspectable raw content processed.",
            "No ML anomaly detection or user surveillance claims.",
        ]

        return AgentResult(
            agent_name=self.agent_name,
            status=AgentStatus.COMPLETED,
            schema_version=self.version,
            findings=findings,
            reason_codes=reason_codes,
            limitations=limitations,
            error_code=None,
        )
