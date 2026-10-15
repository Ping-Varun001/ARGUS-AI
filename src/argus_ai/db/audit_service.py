"""Audit logging and persistence service for ARGUS AI (Phase 14).

Coordinates database writes with fallback handling per Owner Decision D8:
- Attempts database persistence via EventRepository.
- If database is unavailable or write fails, logs ERROR, increments failure metrics,
  and appends structured fallback record to emergency fallback log
  (data/emergency_audit_fallback.jsonl).
- Never silently swallows database write failures.
"""

import json
import logging
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from argus_ai.config import Settings, get_settings
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import AnalysisResponse
from argus_ai.db.repository import EventRepository
from argus_ai.db.session import get_session_factory
from argus_ai.proxy.enforcement_logger import EnforcementLogEntry

logger = logging.getLogger("argus_ai.db.audit_service")


class AuditService:
    """Service managing persistent audit records and emergency fallbacks."""

    def __init__(
        self,
        settings: Settings | None = None,
        fallback_log_path: str | Path | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.fallback_log_path = Path(
            fallback_log_path or self.settings.emergency_audit_fallback_path
        )
        self._lock = threading.Lock()
        self.failure_count: int = 0
        self.last_error: str | None = None

    def _ensure_fallback_dir(self) -> None:
        """Ensure parent directory for fallback log exists."""
        if self.fallback_log_path.parent and not self.fallback_log_path.parent.exists():
            self.fallback_log_path.parent.mkdir(parents=True, exist_ok=True)

    def write_emergency_fallback(self, record_type: str, data: dict[str, Any], error: str) -> None:
        """Append an audit record to the emergency JSONL fallback log upon database failure (D8)."""
        fallback_entry = {
            "fallback_timestamp_utc": datetime.now(UTC).isoformat(),
            "record_type": record_type,
            "error": error,
            "data": data,
        }
        json_line = json.dumps(fallback_entry, default=str) + "\n"
        with self._lock:
            self._ensure_fallback_dir()
            with open(self.fallback_log_path, "a", encoding="utf-8") as f:
                f.write(json_line)
                f.flush()
        logger.warning(
            "Wrote emergency fallback record to %s (type=%s, error=%s)",
            self.fallback_log_path,
            record_type,
            error,
        )

    def record_event(
        self,
        event: NormalizedEvent,
        analysis_response: AnalysisResponse | None = None,
        enforcement_result: EnforcementLogEntry | None = None,
    ) -> bool:
        """Persist an event to the audit database with D8 emergency fallback on failure."""
        if not self.settings.audit_db_enabled:
            return True

        session: Session | None = None
        try:
            factory = get_session_factory(self.settings.database_url)
            session = factory()
            repo = EventRepository(session)
            repo.save_event(event, analysis_response, enforcement_result)
            return True
        except Exception as exc:
            self.failure_count += 1
            self.last_error = str(exc)
            logger.error("Audit database write failed for event_id=%s: %s", event.event_id, exc)
            # D8: Write to emergency fallback log
            payload = {
                "event_id": event.event_id,
                "correlation_id": event.correlation_id,
                "destination_host": event.destination_host,
                "inspection_status": event.inspection_status.value
                if hasattr(event.inspection_status, "value")
                else str(event.inspection_status),
                "decision": analysis_response.policy_decision.value if analysis_response else None,
            }
            self.write_emergency_fallback("event", payload, error=str(exc))
            return False
        finally:
            if session:
                session.close()

    def record_enforcement(self, entry: EnforcementLogEntry) -> bool:
        """Persist an enforcement record to the audit database with D8 fallback on failure."""
        if not self.settings.audit_db_enabled:
            return True

        session: Session | None = None
        try:
            factory = get_session_factory(self.settings.database_url)
            session = factory()
            repo = EventRepository(session)
            repo.record_enforcement(entry)
            return True
        except Exception as exc:
            self.failure_count += 1
            self.last_error = str(exc)
            logger.error(
                "Audit database enforcement write failed for correlation_id=%s: %s",
                entry.correlation_id,
                exc,
            )
            # D8: Write to emergency fallback log
            self.write_emergency_fallback(
                "enforcement", entry.model_dump(mode="json"), error=str(exc)
            )
            return False
        finally:
            if session:
                session.close()

    def import_enforcement_jsonl(self, log_path: str | Path | None = None) -> int:
        """Import legacy Phase 11 JSONL records into database without losing correlation."""
        target_path = Path(log_path or self.settings.enforcement_log_path)
        if not target_path.exists():
            return 0

        factory = get_session_factory(self.settings.database_url)
        session = factory()
        repo = EventRepository(session)
        imported_count = 0

        try:
            with open(target_path, encoding="utf-8") as f:
                for line in f:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        record_dict = json.loads(stripped)
                        entry = EnforcementLogEntry.model_validate(record_dict)
                        repo.record_enforcement(entry)
                        imported_count += 1
                    except Exception as err:
                        logger.warning("Failed to import JSONL enforcement line: %s", err)
            logger.info(
                "Successfully imported %d enforcement records from %s",
                imported_count,
                target_path,
            )
            return imported_count
        finally:
            session.close()
