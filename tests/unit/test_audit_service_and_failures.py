"""Unit tests for Phase 14 AuditService and Owner Decision D8 write failure policy.

Verifies:
1. Normal audit recording of events and enforcement records.
2. D8 Visible Failure: When database writes fail, an ERROR is logged, failure_count is incremented,
   last_error is recorded, and the failure is not swallowed silently.
3. D8 Emergency Fallback: Unpersisted audit data is appended to emergency fallback JSONL log.
4. Legacy JSONL Import: Earlier Phase 11 enforcement logs can be imported into the audit DB.
"""

import json
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from argus_ai.config import Settings
from argus_ai.core.decisions import EnforcementStatus, InspectionStatus, PolicyDecision
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import AnalysisResponse
from argus_ai.db.audit_service import AuditService
from argus_ai.db.base import Base
from argus_ai.db.repository import EventRepository
from argus_ai.proxy.enforcement_logger import EnforcementLogEntry


@pytest.fixture
def temp_db(tmp_path: Path):
    """Temporary file-based SQLite database."""
    db_file = tmp_path / "audit_service_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    engine = create_engine(db_url)
    Base.metadata.create_all(bind=engine)
    yield db_url
    engine.dispose()


@pytest.mark.unit
def test_audit_service_normal_record(temp_db, tmp_path: Path):
    """Verify normal persistence path with AuditService."""
    fallback_file = tmp_path / "emergency_fallback.jsonl"
    settings = Settings(
        database_url=temp_db,
        emergency_audit_fallback_path=str(fallback_file),
        audit_db_enabled=True,
    )
    service = AuditService(settings=settings, fallback_log_path=fallback_file)

    event = NormalizedEvent(
        event_id="evt-svc-001",
        correlation_id="corr-svc-001",
        destination_host="dest.corp.local",
        destination_port=80,
        inspection_status=InspectionStatus.INSPECTED,
    )
    analysis = AnalysisResponse(
        event_id=event.event_id,
        correlation_id=event.correlation_id,
        policy_decision=PolicyDecision.ALLOW,
        matched_rule_ids=[],
        reason_codes=[],
        agent_results=[],
        inspection_status=event.inspection_status,
        analysis_complete=True,
        explanation="Allowed",
    )

    success = service.record_event(event, analysis)
    assert success is True
    assert service.failure_count == 0
    assert not fallback_file.exists()


@pytest.mark.unit
def test_audit_service_db_failure_visible_and_emergency_fallback(tmp_path: Path):
    """Verify D8: DB failure is visible (logged, metrics incremented)
    and emergency fallback written.
    """
    fallback_file = tmp_path / "emergency_fallback.jsonl"
    settings = Settings(
        emergency_audit_fallback_path=str(fallback_file),
        audit_db_enabled=True,
    )
    service = AuditService(settings=settings, fallback_log_path=fallback_file)

    event = NormalizedEvent(
        event_id="evt-fail-001",
        correlation_id="corr-fail-001",
        destination_host="service.test",
        inspection_status=InspectionStatus.INSPECTED,
    )

    # Attempt write when DB raises an error
    with patch(
        "argus_ai.db.audit_service.get_session_factory",
        side_effect=RuntimeError("Database connection lost (0x0000274D)"),
    ):
        success = service.record_event(event)

    # D8 requirement: visible failure, not silently swallowed
    assert success is False
    assert service.failure_count == 1
    assert service.last_error is not None
    assert "Database connection lost" in service.last_error

    # D8 requirement: emergency fallback log created and populated
    assert fallback_file.exists()
    lines = fallback_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["record_type"] == "event"
    assert record["data"]["event_id"] == "evt-fail-001"
    assert record["data"]["correlation_id"] == "corr-fail-001"
    assert "error" in record


@pytest.mark.unit
def test_audit_service_enforcement_db_failure_fallback(tmp_path: Path):
    """Verify enforcement failure records to emergency fallback."""
    fallback_file = tmp_path / "emergency_enforce_fallback.jsonl"
    settings = Settings(
        emergency_audit_fallback_path=str(fallback_file),
        audit_db_enabled=True,
    )
    service = AuditService(settings=settings, fallback_log_path=fallback_file)

    entry = EnforcementLogEntry(
        event_id="evt-enf-fail",
        correlation_id="corr-enf-fail",
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="blocked_at_proxy",
    )

    with patch(
        "argus_ai.db.audit_service.get_session_factory",
        side_effect=RuntimeError("Database connection lost (0x0000274D)"),
    ):
        success = service.record_enforcement(entry)

    assert success is False
    assert service.failure_count == 1
    assert fallback_file.exists()
    record = json.loads(fallback_file.read_text(encoding="utf-8").strip())
    assert record["record_type"] == "enforcement"
    assert record["data"]["correlation_id"] == "corr-enf-fail"


@pytest.mark.unit
def test_audit_service_import_legacy_jsonl(temp_db, tmp_path: Path):
    """Verify import of Phase 11 JSONL log without losing correlation."""
    jsonl_file = tmp_path / "legacy_enforcement.jsonl"
    entries = [
        {
            "event_id": f"evt-legacy-{i}",
            "correlation_id": f"corr-legacy-{i}",
            "policy_decision": "ALLOW",
            "enforcement_status": "forwarded",
            "enforcement_action": "forwarded_to_destination",
            "enforced_at": "2026-10-15T12:00:00Z",
            "is_failure_policy": False,
            "inspection_status": "inspected",
        }
        for i in range(3)
    ]
    with open(jsonl_file, "w", encoding="utf-8") as f:
        for e in entries:
            f.write(json.dumps(e) + "\n")

    settings = Settings(
        database_url=temp_db,
        enforcement_log_path=str(jsonl_file),
        audit_db_enabled=True,
    )
    service = AuditService(settings=settings)

    imported_count = service.import_enforcement_jsonl(jsonl_file)
    assert imported_count == 3

    # Verify rows in DB
    engine = create_engine(temp_db)
    factory = sessionmaker(bind=engine)
    session = factory()
    repo = EventRepository(session)
    for i in range(3):
        rec = repo.get_event_by_correlation_id(f"corr-legacy-{i}")
        assert rec is not None
        assert rec.enforcement_result is not None
        assert rec.enforcement_result.enforcement_status == "forwarded"
    session.close()
    engine.dispose()
