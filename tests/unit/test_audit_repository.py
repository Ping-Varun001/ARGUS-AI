"""Unit tests for Phase 14 EventRepository.

Verifies:
1. CRUD operations for EventModel and linked analysis and enforcement results.
2. Safe parameterized querying with filtering on tripartite statuses and hosts.
3. Pagination and sort allowlisting (SQL injection protection).
4. D7 retention purge rule for test data (30-day default).
5. D7 test database reset behavior.
"""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from argus_ai.config import get_settings
from argus_ai.core.decisions import (
    AgentStatus,
    EnforcementStatus,
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.findings import Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import AgentResult, AnalysisResponse
from argus_ai.db.base import Base
from argus_ai.db.models import EventModel
from argus_ai.db.repository import EventRepository
from argus_ai.proxy.enforcement_logger import EnforcementLogEntry


@pytest.fixture
def memory_db():
    """In-memory SQLite database session for unit testing repository."""
    engine = create_engine("sqlite:///:memory:", echo=False)
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    session = factory()
    yield session
    session.close()
    engine.dispose()


def _make_sample_event(
    event_id: str = "evt-unit-001",
    correlation_id: str = "req-unit-001",
    dest_host: str = "api.internal.local",
    inspection_status: InspectionStatus = InspectionStatus.INSPECTED,
    timestamp_utc: datetime | None = None,
) -> NormalizedEvent:
    """Helper to create sample NormalizedEvent."""
    return NormalizedEvent(
        event_id=event_id,
        correlation_id=correlation_id,
        timestamp_utc=(timestamp_utc or datetime.now(UTC)).isoformat(),
        source_type="proxy",
        method="POST",
        scheme="http",
        destination_host=dest_host,
        destination_port=80,
        sanitized_path="/data/upload",
        content_type="application/json",
        content_length=120,
        inspection_status=inspection_status,
        extraction_status="none",
        metadata={"client_ip": "10.0.0.1"},
        inspectable_content="secret-text-to-never-persist",
    )


@pytest.mark.unit
def test_repository_save_and_retrieve_event(memory_db):
    """Verify save_event persists event metadata and relationships without raw content."""
    repo = EventRepository(memory_db)
    event = _make_sample_event()

    finding = Finding(
        finding_id="fnd-001",
        detector_name="regex_secret",
        rule_id="RULE-SEC-001",
        category="credential",
        confidence=0.95,
        severity=RiskLevel.HIGH,
        redacted_evidence="AKIA***REDACTED***",
    )
    agent_result = AgentResult(
        agent_name="content_inspection",
        status=AgentStatus.COMPLETED,
        latency_ms=12.5,
        findings=[finding],
    )
    analysis = AnalysisResponse(
        event_id=event.event_id,
        correlation_id=event.correlation_id,
        policy_decision=PolicyDecision.BLOCK,
        risk_score=85.0,
        risk_level=RiskLevel.HIGH,
        matched_rule_ids=["POL-MAND-SEC-001"],
        reason_codes=["MANDATORY_POLICY_RULE_TRIGGERED"],
        agent_results=[agent_result],
        inspection_status=event.inspection_status,
        analysis_complete=True,
        explanation="Secret key detected; mandatory BLOCK enforced.",
    )
    enforcement = EnforcementLogEntry(
        event_id=event.event_id,
        correlation_id=event.correlation_id,
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="refused_before_upstream",
        proxy_response_status=403,
    )

    saved = repo.save_event(event, analysis, enforcement)
    assert saved.event_id == event.event_id

    # Retrieve by event_id
    retrieved = repo.get_event_by_id(event.event_id)
    assert retrieved is not None
    assert retrieved.correlation_id == event.correlation_id
    assert retrieved.inspection_status == "inspected"
    assert retrieved.policy_decision is not None
    assert retrieved.policy_decision.policy_decision == "BLOCK"
    assert retrieved.enforcement_result is not None
    assert retrieved.enforcement_result.enforcement_status == "blocked"
    assert len(retrieved.agent_runs) == 1
    assert len(retrieved.findings) == 1
    assert retrieved.findings[0].redacted_evidence == "AKIA***REDACTED***"

    # Invariant: inspectable_content is never in the database model
    assert not hasattr(retrieved, "inspectable_content")


@pytest.mark.unit
def test_repository_query_filtering(memory_db):
    """Verify repository filtering by decision, enforcement status, host, and inspection status."""
    repo = EventRepository(memory_db)

    # Insert 3 events with different statuses
    ev1 = _make_sample_event("evt-1", "corr-1", "service.corp.local", InspectionStatus.INSPECTED)
    an1 = AnalysisResponse(
        event_id=ev1.event_id,
        correlation_id=ev1.correlation_id,
        policy_decision=PolicyDecision.ALLOW,
        risk_score=10.0,
        risk_level=RiskLevel.LOW,
        matched_rule_ids=[],
        reason_codes=[],
        agent_results=[],
        inspection_status=ev1.inspection_status,
        analysis_complete=True,
        explanation="Benign traffic",
    )
    enf1 = EnforcementLogEntry(
        event_id=ev1.event_id,
        correlation_id=ev1.correlation_id,
        policy_decision=PolicyDecision.ALLOW,
        enforcement_status=EnforcementStatus.FORWARDED,
        enforcement_action="forwarded_to_destination",
        proxy_response_status=200,
    )
    repo.save_event(ev1, an1, enf1)

    ev2 = _make_sample_event(
        "evt-2", "corr-2", "unknown.external.io", InspectionStatus.METADATA_ONLY
    )
    an2 = AnalysisResponse(
        event_id=ev2.event_id,
        correlation_id=ev2.correlation_id,
        policy_decision=PolicyDecision.BLOCK,
        risk_score=90.0,
        risk_level=RiskLevel.CRITICAL,
        matched_rule_ids=["RULE-BLOCK-EXT"],
        reason_codes=[],
        agent_results=[],
        inspection_status=ev2.inspection_status,
        analysis_complete=True,
        explanation="Blocked destination",
    )
    enf2 = EnforcementLogEntry(
        event_id=ev2.event_id,
        correlation_id=ev2.correlation_id,
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="refused",
        proxy_response_status=403,
    )
    repo.save_event(ev2, an2, enf2)

    # Filter by policy decision ALLOW
    results, total = repo.query_events(policy_decision="ALLOW")
    assert total == 1
    assert results[0].event_id == "evt-1"

    # Filter by enforcement status blocked
    results, total = repo.query_events(enforcement_status="blocked")
    assert total == 1
    assert results[0].event_id == "evt-2"

    # Filter by inspection status metadata_only
    results, total = repo.query_events(inspection_status="metadata_only")
    assert total == 1
    assert results[0].event_id == "evt-2"

    # Filter by host substring
    results, total = repo.query_events(destination_host="corp.local")
    assert total == 1
    assert results[0].event_id == "evt-1"


@pytest.mark.unit
def test_repository_pagination_and_sql_injection_defense(memory_db):
    """Verify pagination limits and protection against arbitrary sort column SQL injection."""
    repo = EventRepository(memory_db)

    # Insert 5 events
    for i in range(5):
        ev = _make_sample_event(f"evt-{i}", f"corr-{i}", f"host{i}.local")
        repo.save_event(ev)

    # Pagination: limit=2, offset=0
    results, total = repo.query_events(limit=2, offset=0)
    assert total == 5
    assert len(results) == 2

    # Offset=4
    results, total = repo.query_events(limit=2, offset=4)
    assert total == 5
    assert len(results) == 1

    # Injection attempt in sort_by (should safely default to timestamp_utc without raising error)
    results, total = repo.query_events(sort_by="; DROP TABLE events; --")
    assert total == 5
    assert len(results) == 5
    assert memory_db.query(EventModel).count() == 5  # Table still exists intact


@pytest.mark.unit
def test_repository_retention_purge(memory_db):
    """Verify D7 retention purge deletes records older than N days and cascades deletes."""
    repo = EventRepository(memory_db)

    # Old event: 40 days ago
    old_time = datetime.now(UTC) - timedelta(days=40)
    ev_old = _make_sample_event("evt-old", "corr-old", timestamp_utc=old_time)
    repo.save_event(ev_old)

    # Recent event: 2 days ago
    recent_time = datetime.now(UTC) - timedelta(days=2)
    ev_recent = _make_sample_event("evt-recent", "corr-recent", timestamp_utc=recent_time)
    repo.save_event(ev_recent)

    assert memory_db.query(EventModel).count() == 2

    # Purge older than 30 days
    purged_count = repo.purge_expired_records(days=30)
    assert purged_count == 1

    remaining = memory_db.query(EventModel).all()
    assert len(remaining) == 1
    assert remaining[0].event_id == "evt-recent"


@pytest.mark.unit
def test_repository_test_database_reset(memory_db, monkeypatch):
    """Verify D7 database reset clears test records when environment=test."""
    repo = EventRepository(memory_db)
    ev = _make_sample_event("evt-test", "corr-test")
    repo.save_event(ev)
    assert memory_db.query(EventModel).count() == 1

    # In test mode, reset succeeds
    monkeypatch.setenv("ARGUS_ENVIRONMENT", "test")
    get_settings.cache_clear()
    repo.reset_test_database()
    assert memory_db.query(EventModel).count() == 0

    # In production mode, reset is forbidden
    repo.save_event(ev)
    monkeypatch.setenv("ARGUS_ENVIRONMENT", "production")
    get_settings.cache_clear()
    with pytest.raises(PermissionError, match="ENVIRONMENT=test"):
        repo.reset_test_database()
