"""Integration tests for Phase 15 Behavior / Insider-Risk Agent.

Verifies:
1. Multi-event session history accumulation in audit database via EventRepository.
2. Behavioral aggregate queries (sensitive counts, blocked counts, restricted dests).
3. Behavior aggregates persistence, retrieval, and retention purge (D7).
4. End-to-end multi-agent orchestration with live BehaviorRiskAgent.
5. Admin behavioral query API endpoint (/api/v1/admin/behavior/{session_id}):
   - Authentication enforcement (X-ARGUS-Admin-Key required).
   - Session pseudonymity validation.
   - Audit logging for user-level history queries.
   - Active signal detection and summary reporting.
"""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from argus_ai.agents.behavior_agent import (
    SIG_BLOCKED_ATTEMPTS,
    BehaviorRiskAgent,
)
from argus_ai.api.app import ADMIN_KEY_HEADER, create_analysis_app
from argus_ai.config import Settings
from argus_ai.core.decisions import (
    AgentStatus,
    InspectionStatus,
    PolicyDecision,
    RiskLevel,
)
from argus_ai.core.findings import AgentResult, Finding
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import AnalysisResponse
from argus_ai.db.base import Base
from argus_ai.db.repository import EventRepository
from argus_ai.orchestrator.orchestrator import AnalysisOrchestrator
from argus_ai.orchestrator.registry import create_default_agent_registry

TEST_ADMIN_KEY = "test-admin-secret-behavior-key-9999"


@pytest.fixture
def test_db_session(tmp_path):
    """Provide isolated SQLite database session with all tables initialized."""
    db_file = tmp_path / "behavior_test.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    with session_factory() as session:
        yield session, session_factory

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def integration_settings(tmp_path):
    """Settings configured for integration testing."""
    db_file = tmp_path / "behavior_api_test.db"
    return Settings(
        environment="test",
        database_url=f"sqlite:///{db_file.as_posix()}",
        admin_api_key=TEST_ADMIN_KEY,
        behavior_window_seconds=3600,
        behavior_min_events_for_baseline=3,
        behavior_sensitive_threshold=2,
        behavior_blocked_threshold=2,
        behavior_restricted_dest_threshold=2,
        behavior_freq_deviation_factor=3.0,
        behavior_baseline_rate_per_window=5.0,
    )


def _seed_test_event(
    repo: EventRepository,
    session_id: str,
    event_id: str,
    timestamp: datetime,
    host: str = "approved.corp.local",
    is_blocked: bool = False,
    has_sensitive: bool = False,
) -> None:
    """Helper to seed an event record into the audit database."""
    event = NormalizedEvent(
        event_id=event_id,
        correlation_id=f"corr-{event_id}",
        timestamp_utc=timestamp.isoformat(),
        method="POST",
        destination_host=host,
        destination_port=443,
        sanitized_path="/api/data",
        inspection_status=InspectionStatus.INSPECTED,
        pseudonymous_session_id=session_id,
        metadata={"destination_class": "restricted" if "restricted" in host else "approved"},
    )

    findings = []
    agent_results = []
    if has_sensitive:
        f = Finding(
            detector_name="test_content_agent",
            category="synthetic_secret",
            severity=RiskLevel.HIGH,
            confidence=1.0,
            redacted_evidence="[REDACTED_API_TOKEN]",
        )
        findings.append(f)
        agent_results.append(
            AgentResult(
                agent_name="content_inspection_agent",
                status=AgentStatus.COMPLETED,
                findings=[f],
            )
        )

    decision = PolicyDecision.BLOCK if is_blocked else PolicyDecision.ALLOW
    analysis = AnalysisResponse(
        event_id=event_id,
        correlation_id=f"corr-{event_id}",
        policy_decision=decision,
        risk_score=50.0 if has_sensitive else 0.0,
        risk_level=RiskLevel.HIGH if has_sensitive else RiskLevel.LOW,
        inspection_status=InspectionStatus.INSPECTED,
        analysis_complete=True,
        matched_rules=["POL-MAND-SEC-001"] if is_blocked else [],
        agent_results=agent_results,
        findings=findings,
        reason_codes=["POLICY_MATCH"] if is_blocked else ["CLEAN_TRAFFIC"],
        explanation="Test explanation",
        policy_version="1.0",
        decided_at=timestamp.isoformat(),
    )

    repo.save_event(event, analysis_response=analysis)


# ============================================================================
# 1. Database Aggregation and History Tests
# ============================================================================


@pytest.mark.integration
def test_repository_behavior_summary_aggregation(test_db_session):
    """Repository accurately calculates windowed metrics from stored events."""
    session, _ = test_db_session
    repo = EventRepository(session)

    session_id = "sess-repo-agg-001"
    now = datetime.now(UTC)

    # Seed 4 events: 2 with sensitive data, 1 blocked, 1 to restricted dest
    _seed_test_event(
        repo,
        session_id,
        "evt-01",
        now - timedelta(minutes=20),
        has_sensitive=True,
    )
    _seed_test_event(
        repo,
        session_id,
        "evt-02",
        now - timedelta(minutes=15),
        has_sensitive=True,
        is_blocked=True,
    )
    _seed_test_event(
        repo,
        session_id,
        "evt-03",
        now - timedelta(minutes=10),
        host="restricted.partner.local",
    )
    _seed_test_event(
        repo,
        session_id,
        "evt-04",
        now - timedelta(minutes=5),
        host="approved.corp.local",
    )

    # Event outside 1-hour window (should be counted in total_history, but not total_window)
    _seed_test_event(
        repo,
        session_id,
        "evt-00-old",
        now - timedelta(hours=2),
        has_sensitive=True,
    )

    summary = repo.get_session_behavior_summary(
        session_id=session_id,
        window_seconds=3600,
        reference_time=now,
    )

    assert summary["session_id"] == session_id
    assert summary["total_window_events"] == 4
    assert summary["total_history_events"] == 5
    assert summary["sensitive_events_count"] == 2
    assert summary["blocked_events_count"] == 1
    assert summary["restricted_dest_count"] == 1


# ============================================================================
# 2. Behavior Aggregate Persistence and Retention Purge
# ============================================================================


@pytest.mark.integration
def test_behavior_aggregates_persistence_and_purge(test_db_session):
    """Behavior aggregates are persisted, queried, and purged on retention expiration."""
    session, _ = test_db_session
    repo = EventRepository(session)
    session_id = "sess-persist-agg-002"

    now = datetime.now(UTC)
    window_start = now - timedelta(hours=1)

    # 1. Save behavior aggregate
    agg = repo.save_behavior_aggregate(
        session_id=session_id,
        window_start_utc=window_start,
        window_end_utc=now,
        total_events=10,
        sensitive_events_count=2,
        blocked_events_count=1,
        restricted_dest_count=3,
        aggregates_json={"notes": "test aggregate"},
    )
    assert agg.id is not None
    assert agg.total_events == 10

    # 2. Query back
    stored = repo.get_behavior_aggregates(session_id=session_id)
    assert len(stored) == 1
    assert stored[0].session_id == session_id
    assert stored[0].sensitive_events_count == 2

    # 3. Save an expired aggregate (older than 30 days)
    old_time = now - timedelta(days=35)
    repo.save_behavior_aggregate(
        session_id=session_id,
        window_start_utc=old_time - timedelta(hours=1),
        window_end_utc=old_time,
        total_events=5,
        sensitive_events_count=0,
        blocked_events_count=0,
        restricted_dest_count=0,
    )

    assert len(repo.get_behavior_aggregates(session_id=session_id)) == 2

    # 4. Purge older than 30 days
    repo.purge_expired_records(days=30)
    remaining = repo.get_behavior_aggregates(session_id=session_id)
    assert len(remaining) == 1
    assert remaining[0].window_end_utc > old_time


# ============================================================================
# 3. End-to-End Orchestrator Pipeline with Live BehaviorRiskAgent
# ============================================================================


@pytest.mark.integration
def test_orchestrator_pipeline_with_behavior_signals(test_db_session):
    """Full AnalysisOrchestrator pipeline triggers behavior signals and elevates risk score."""
    session, session_factory = test_db_session
    repo = EventRepository(session)
    session_id = "sess-orch-pipeline-003"
    now = datetime.now(UTC)

    # Seed 3 prior blocked events within window (threshold is 2)
    for i in range(1, 4):
        _seed_test_event(
            repo,
            session_id,
            f"evt-seed-{i}",
            now - timedelta(minutes=10 * i),
            is_blocked=True,
        )

    # Configure orchestrator with live BehaviorRiskAgent bound to test DB
    settings = Settings(
        behavior_blocked_threshold=2,
        behavior_min_events_for_baseline=3,
    )
    behavior_agent = BehaviorRiskAgent(settings=settings, session_factory=session_factory)
    registry = create_default_agent_registry(
        overrides={"behavior_risk_agent": behavior_agent}
    )
    orchestrator = AnalysisOrchestrator(registry=registry, settings=settings)

    # Analyze new clean event for the same session
    current_event = NormalizedEvent(
        event_id="evt-current-clean",
        correlation_id="corr-current-clean",
        timestamp_utc=now.isoformat(),
        method="POST",
        destination_host="approved.corp.local",
        destination_port=443,
        sanitized_path="/memo",
        inspection_status=InspectionStatus.INSPECTED,
        pseudonymous_session_id=session_id,
        inspectable_content="A routine business message.",
    )

    response = orchestrator.analyze(current_event)

    # Check behavior agent result
    behavior_res = next(r for r in response.agent_results if r.agent_name == "behavior_risk_agent")
    assert behavior_res.status == AgentStatus.COMPLETED
    assert "BEHAVIOR_SIGNALS_DETECTED" in behavior_res.reason_codes

    # Check that SIG-BEHAV-BLOCKED-ATTEMPTS was emitted
    sig_rules = [f.rule_id for f in behavior_res.findings]
    assert SIG_BLOCKED_ATTEMPTS in sig_rules

    # Prove behavior signal contributed +20.0 to composite risk score
    assert response.risk_score >= 20.0
    orchestrator.shutdown()


# ============================================================================
# 4. Admin Behavioral Query API (/api/v1/admin/behavior/{session_id})
# ============================================================================


@pytest.mark.integration
def test_admin_behavior_endpoint_auth_enforced(integration_settings):
    """Admin behavior endpoint requires X-ARGUS-Admin-Key header."""
    app = create_analysis_app(settings=integration_settings)
    client = TestClient(app)

    # 1. Missing admin key -> 401
    resp = client.get("/api/v1/admin/behavior/sess-admin-check-001")
    assert resp.status_code == 401

    # 2. Invalid admin key -> 401
    resp = client.get(
        "/api/v1/admin/behavior/sess-admin-check-001",
        headers={ADMIN_KEY_HEADER: "wrong-admin-key"},
    )
    assert resp.status_code == 401


@pytest.mark.integration
def test_admin_behavior_endpoint_validation_and_audit(integration_settings, caplog):
    """Admin behavior endpoint rejects invalid session IDs and logs audit access."""
    app = create_analysis_app(settings=integration_settings)
    client = TestClient(app)
    headers = {ADMIN_KEY_HEADER: TEST_ADMIN_KEY}

    # 1. Invalid session ID (contains email PII) -> 400
    resp = client.get(
        "/api/v1/admin/behavior/alice@corp.internal",
        headers=headers,
    )
    assert resp.status_code == 400
    assert "Invalid pseudonymous session ID" in resp.json()["detail"]

    # 2. Valid session ID -> 200 and audit message logged
    with caplog.at_level("INFO"):
        resp = client.get(
            "/api/v1/admin/behavior/sess-valid-admin-001",
            headers=headers,
        )
    assert resp.status_code == 200
    data = resp.json()
    assert data["session_id"] == "sess-valid-admin-001"
    assert data["is_sufficient_history"] is False  # Cold start

    # Prove audit trail entry was recorded
    assert any("Admin access to behavioral history" in record.message for record in caplog.records)
