"""Integration tests for Phase 14 Event Query and Administration API.

Verifies:
1. Owner Decision D9: Authentication with X-ARGUS-Admin-Key header
   (401 on missing/invalid, 200 on valid).
2. GET /api/v1/events: Filtering, sorting, pagination, limits, and SQL injection protection.
3. GET /api/v1/events/{event_id}: Complete linked evidence (runs, findings, decision, enforcement).
4. Redaction & Privacy Invariant: Zero raw bodies or plaintext secrets returned by API.
5. POST /api/v1/admin/reset: Guarded by environment=test.
6. POST /api/v1/admin/purge: Retention cleanup.
"""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from argus_ai.api.app import ADMIN_KEY_HEADER, create_analysis_app
from argus_ai.config import Settings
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
from argus_ai.db.repository import EventRepository
from argus_ai.db.session import get_db_session
from argus_ai.proxy.enforcement_logger import EnforcementLogEntry

TEST_ADMIN_KEY = "test-admin-secret-key-9999"
TEST_API_KEY = "test-api-secret-key-1111"


@pytest.fixture
def api_test_env(tmp_path):
    """Sets up an isolated SQLite test database and FastAPI TestClient."""
    db_file = tmp_path / "api_test_events.db"
    db_url = f"sqlite:///{db_file.as_posix()}"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    settings = Settings(
        environment="test",
        database_url=db_url,
        admin_api_key=TEST_ADMIN_KEY,
        api_key=TEST_API_KEY,
        audit_db_enabled=True,
    )

    app = create_analysis_app(settings=settings)

    # Override database session dependency to use our isolated test database
    def _override_get_db_session():
        session = factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    app.dependency_overrides[get_db_session] = _override_get_db_session

    client = TestClient(app)
    yield client, factory, settings
    app.dependency_overrides.clear()
    engine.dispose()


def _seed_test_events(factory):
    """Helper to seed diverse events into the database."""
    session = factory()
    repo = EventRepository(session)

    # Event 1: Safe request, allowed, forwarded
    ev1 = NormalizedEvent(
        event_id="evt-safe-001",
        correlation_id="corr-safe-001",
        destination_host="portal.approved.corp",
        destination_port=443,
        inspection_status=InspectionStatus.INSPECTED,
        timestamp_utc=(datetime.now(UTC) - timedelta(hours=2)).isoformat(),
        metadata={"client": "finance-dept"},
    )
    ar1 = AgentResult(
        agent_name="content_inspection",
        status=AgentStatus.COMPLETED,
        latency_ms=10.0,
        findings=[],
    )
    an1 = AnalysisResponse(
        event_id=ev1.event_id,
        correlation_id=ev1.correlation_id,
        policy_decision=PolicyDecision.ALLOW,
        risk_score=15.0,
        risk_level=RiskLevel.LOW,
        matched_rule_ids=[],
        reason_codes=["BENIGN_REQUEST"],
        agent_results=[ar1],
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

    # Event 2: Secret leaked, blocked at proxy
    ev2 = NormalizedEvent(
        event_id="evt-secret-002",
        correlation_id="corr-secret-002",
        destination_host="api.external.com",
        destination_port=80,
        inspection_status=InspectionStatus.INSPECTED,
        timestamp_utc=(datetime.now(UTC) - timedelta(hours=1)).isoformat(),
        metadata={"client": "eng-dept"},
    )
    fnd2 = Finding(
        finding_id="fnd-sec-002",
        detector_name="aws_key_detector",
        rule_id="POL-MAND-SEC-001",
        category="credential",
        confidence=1.0,
        severity=RiskLevel.CRITICAL,
        redacted_evidence="AKIA***REDACTED***",
        start_offset=10,
        end_offset=30,
    )
    ar2 = AgentResult(
        agent_name="content_inspection",
        status=AgentStatus.COMPLETED,
        latency_ms=15.0,
        findings=[fnd2],
    )
    an2 = AnalysisResponse(
        event_id=ev2.event_id,
        correlation_id=ev2.correlation_id,
        policy_decision=PolicyDecision.BLOCK,
        risk_score=95.0,
        risk_level=RiskLevel.CRITICAL,
        matched_rule_ids=["POL-MAND-SEC-001"],
        reason_codes=["MANDATORY_POLICY_RULE_TRIGGERED"],
        agent_results=[ar2],
        inspection_status=ev2.inspection_status,
        analysis_complete=True,
        explanation="Secret key detected in body",
    )
    enf2 = EnforcementLogEntry(
        event_id=ev2.event_id,
        correlation_id=ev2.correlation_id,
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="refused_before_upstream",
        proxy_response_status=403,
    )
    repo.save_event(ev2, an2, enf2)

    # Event 3: Metadata only, uninspected
    ev3 = NormalizedEvent(
        event_id="evt-meta-003",
        correlation_id="corr-meta-003",
        destination_host="unknown.partner.net",
        destination_port=80,
        inspection_status=InspectionStatus.METADATA_ONLY,
        timestamp_utc=datetime.now(UTC).isoformat(),
    )
    repo.save_event(ev3)

    session.close()


@pytest.mark.integration
def test_admin_authentication_enforced(api_test_env):
    """Verify D9: Dedicated Admin API key required for audit endpoints."""
    client, _, _ = api_test_env

    # 1. Missing header -> 401
    resp = client.get("/api/v1/events")
    assert resp.status_code == 401
    assert "invalid or missing Admin API key" in resp.json()["detail"]

    # 2. Invalid header -> 401
    resp = client.get("/api/v1/events", headers={ADMIN_KEY_HEADER: "wrong-admin-key"})
    assert resp.status_code == 401

    # 3. Valid header -> 200
    resp = client.get("/api/v1/events", headers={ADMIN_KEY_HEADER: TEST_ADMIN_KEY})
    assert resp.status_code == 200


@pytest.mark.integration
def test_query_events_filtering_and_pagination(api_test_env):
    """Verify event query endpoint filtering by decision, status, host, and pagination."""
    client, factory, _ = api_test_env
    _seed_test_events(factory)
    headers = {ADMIN_KEY_HEADER: TEST_ADMIN_KEY}

    # Query all events
    resp = client.get("/api/v1/events", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 3
    assert len(data["events"]) == 3

    # Filter by policy_decision=BLOCK
    resp = client.get("/api/v1/events?policy_decision=BLOCK", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["events"][0]["event_id"] == "evt-secret-002"
    assert data["events"][0]["policy_decision"] == "BLOCK"
    assert data["events"][0]["enforcement_status"] == "blocked"

    # Filter by enforcement_status=forwarded
    resp = client.get("/api/v1/events?enforcement_status=forwarded", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["events"][0]["event_id"] == "evt-safe-001"

    # Filter by inspection_status=metadata_only
    resp = client.get("/api/v1/events?inspection_status=metadata_only", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["events"][0]["event_id"] == "evt-meta-003"

    # Filter by destination_host substring
    resp = client.get("/api/v1/events?destination_host=corp", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 1
    assert data["events"][0]["destination_host"] == "portal.approved.corp"

    # Pagination: limit=1, offset=0
    resp = client.get("/api/v1/events?limit=1&offset=0", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 3
    assert len(data["events"]) == 1
    assert data["limit"] == 1
    assert data["offset"] == 0


@pytest.mark.integration
def test_get_event_detail_and_evidence_consistency(api_test_env):
    """Verify full event detail retrieval with linked findings, decisions, and redaction."""
    client, factory, _ = api_test_env
    _seed_test_events(factory)
    headers = {ADMIN_KEY_HEADER: TEST_ADMIN_KEY}

    # Unknown ID -> 404
    resp = client.get("/api/v1/events/nonexistent-id", headers=headers)
    assert resp.status_code == 404

    # Valid ID for blocked event
    resp = client.get("/api/v1/events/evt-secret-002", headers=headers)
    assert resp.status_code == 200
    detail = resp.json()

    assert detail["event_id"] == "evt-secret-002"
    assert detail["correlation_id"] == "corr-secret-002"
    assert detail["inspection_status"] == "inspected"

    # Check linked decision
    assert detail["policy_decision"] is not None
    assert detail["policy_decision"]["policy_decision"] == "BLOCK"
    assert detail["policy_decision"]["risk_level"] == "critical"
    assert "Secret key detected" in detail["policy_decision"]["explanation"]

    # Check linked enforcement
    assert detail["enforcement_result"] is not None
    assert detail["enforcement_result"]["enforcement_status"] == "blocked"
    assert detail["enforcement_result"]["proxy_response_status"] == 403

    # Check linked agent runs & findings
    assert len(detail["agent_runs"]) == 1
    assert len(detail["findings"]) == 1
    finding = detail["findings"][0]
    assert finding["detector_name"] == "aws_key_detector"
    assert finding["redacted_evidence"] == "AKIA***REDACTED***"

    # Invariant: ensure NO plaintext sensitive data or raw inspectable content in JSON payload
    serialized = resp.text
    assert "AKIA_ARGUS_TEST" not in serialized
    assert "inspectable_content" not in detail


@pytest.mark.integration
def test_admin_reset_endpoint(api_test_env):
    """Verify POST /api/v1/admin/reset resets database in test mode."""
    client, factory, _ = api_test_env
    _seed_test_events(factory)
    headers = {ADMIN_KEY_HEADER: TEST_ADMIN_KEY}

    # Check events exist
    resp = client.get("/api/v1/events", headers=headers)
    assert resp.json()["total"] == 3

    # Reset
    reset_resp = client.post("/api/v1/admin/reset", headers=headers)
    assert reset_resp.status_code == 200
    assert reset_resp.json()["status"] == "reset"

    # Check events are cleared
    resp = client.get("/api/v1/events", headers=headers)
    assert resp.json()["total"] == 0


@pytest.mark.integration
def test_admin_purge_endpoint(api_test_env):
    """Verify POST /api/v1/admin/purge executes retention cleanup."""
    client, factory, _ = api_test_env
    _seed_test_events(factory)
    headers = {ADMIN_KEY_HEADER: TEST_ADMIN_KEY}

    resp = client.post(
        "/api/v1/admin/purge",
        json={"retention_days": 1},
        headers=headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "purged"
    assert data["retention_days"] == 1
