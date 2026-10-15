"""Append-only sanitized JSONL enforcement logger for ARGUS AI (Phase 11).

Records actual proxy network enforcement actions, separating policy_decision from
enforcement_status. Serves as the immutable operational audit log until the
PostgreSQL database is introduced in Phase 14.
Guarantees zero raw inspectable payload content or secret leakage.
"""

import json
import logging
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from argus_ai.core.decisions import EnforcementStatus, InspectionStatus, PolicyDecision

logger = logging.getLogger("argus_ai.proxy.enforcement_logger")


class EnforcementLogEntry(BaseModel):
    """Sanitized record of an individual proxy enforcement action."""

    event_id: str = Field(description="UUID of the corresponding normalized event.")
    correlation_id: str = Field(description="Unique correlation/request ID.")
    policy_decision: PolicyDecision = Field(description="Policy decision intended to be enforced.")
    enforcement_status: EnforcementStatus = Field(description="Actual network enforcement outcome.")
    enforcement_action: str = Field(description="Descriptive name of the network action executed.")
    enforcement_error_code: str | None = Field(
        default=None, description="Sanitized error code if enforcement failed or errored."
    )
    proxy_response_status: int | None = Field(
        default=None, description="HTTP status code returned by proxy to client (e.g. 403, 503)."
    )
    destination_test_receipt_id: str | None = Field(
        default=None, description="Request ID recorded by destination simulator in test mode."
    )
    enforced_at: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(),
        description="UTC timestamp when enforcement occurred.",
    )
    is_failure_policy: bool = Field(
        default=False,
        description=(
            "True if action was determined by a failure policy rather than normal analysis."
        ),
    )
    failure_reason: str | None = Field(
        default=None,
        description="Reason code or error description when failure policy was applied.",
    )
    matched_rule_ids: list[str] = Field(
        default_factory=list,
        description="Policy rule IDs matched during evaluation.",
    )
    reason_codes: list[str] = Field(
        default_factory=list,
        description="Decision reason codes justified by policy or failure mode.",
    )
    inspection_status: InspectionStatus = Field(
        default=InspectionStatus.NOT_ATTEMPTED,
        description="Factual payload visibility state recorded for the request.",
    )


class EnforcementLogger:
    """Thread-safe append-only JSONL log writer and reader for proxy enforcement events."""

    def __init__(
        self,
        log_path: str | Path = "data/enforcement.jsonl",
        audit_service: Any | None = None,
        sync_to_db: bool = True,
    ) -> None:
        self.log_path = Path(log_path)
        self._lock = threading.Lock()
        self.audit_service = audit_service
        self.sync_to_db = sync_to_db
        self._ensure_parent_dir()

    def _ensure_parent_dir(self) -> None:
        """Create parent directory if it does not already exist."""
        if self.log_path.parent and not self.log_path.parent.exists():
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, entry: EnforcementLogEntry) -> None:
        """Append a sanitized enforcement entry to the JSONL log file and sync to audit DB.

        Guarantees request_id / correlation_id is present on every entry.
        """
        if not entry.correlation_id or not entry.correlation_id.strip():
            raise ValueError("EnforcementLogEntry must contain a valid correlation_id.")

        record_dict = entry.model_dump(mode="json")
        json_line = json.dumps(record_dict, separators=(",", ":")) + "\n"

        with self._lock:
            self._ensure_parent_dir()
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json_line)
                f.flush()

        logger.info(
            "Logged enforcement: correlation_id=%s decision=%s status=%s action=%s",
            entry.correlation_id,
            entry.policy_decision.value,
            entry.enforcement_status.value,
            entry.enforcement_action,
        )

        if self.sync_to_db:
            try:
                svc = self.audit_service
                if svc is None:
                    from argus_ai.db.audit_service import AuditService

                    svc = AuditService()
                svc.record_enforcement(entry)
            except Exception as err:
                logger.error("Failed to sync enforcement to audit DB: %s", err)

    def read_all(self) -> list[dict[str, Any]]:
        """Read and parse all entries from the JSONL log file."""
        with self._lock:
            if not self.log_path.exists():
                return []

            entries: list[dict[str, Any]] = []
            with open(self.log_path, encoding="utf-8") as f:
                for line in f:
                    stripped = line.strip()
                    if stripped:
                        try:
                            entries.append(json.loads(stripped))
                        except json.JSONDecodeError as err:
                            logger.error("Failed to parse JSONL line: %s", err)
            return entries

    def get_by_correlation_id(self, correlation_id: str) -> dict[str, Any] | None:
        """Find the latest enforcement record for a given correlation_id."""
        entries = self.read_all()
        for entry in reversed(entries):
            if entry.get("correlation_id") == correlation_id:
                return entry
        return None

    def clear(self) -> None:
        """Clear the enforcement log file (primarily for test isolation)."""
        with self._lock:
            if self.log_path.exists():
                self.log_path.unlink()
