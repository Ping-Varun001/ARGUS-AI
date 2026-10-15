"""Integration test verifying Phase 14 Exit Gate: events survive restart.

Proves that:
1. Events, agent runs, structured findings, policy decisions, and enforcement outcomes
   persist across complete database engine restarts.
2. Tripartite statuses (policy_decision, inspection_status, enforcement_status) remain
   distinct and correctly associated after reconnection.
3. Linked evidence integrity is preserved across restarts.
"""

from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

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
from argus_ai.proxy.enforcement_logger import EnforcementLogEntry


@pytest.mark.integration
def test_events_and_linked_evidence_survive_restart(tmp_path: Path):
    """Exit Gate Verification: Events and tripartite statuses survive complete database restart."""
    db_file = tmp_path / "persistent_audit.db"
    db_url = f"sqlite:///{db_file.as_posix()}"

    # =========================================================================
    # STEP 1: INITIALIZE DATABASE AND WRITE AUDIT RECORD
    # =========================================================================
    engine1 = create_engine(db_url)
    Base.metadata.create_all(bind=engine1)
    factory1 = sessionmaker(bind=engine1, autoflush=False, expire_on_commit=False)
    session1 = factory1()
    repo1 = EventRepository(session1)

    event_id = "evt-restart-proof-001"
    correlation_id = "req-restart-proof-001"

    event = NormalizedEvent(
        event_id=event_id,
        correlation_id=correlation_id,
        source_type="proxy",
        method="POST",
        scheme="http",
        destination_host="secure-vault.corp.local",
        destination_port=8443,
        sanitized_path="/v1/vault/keys",
        content_type="application/json",
        content_length=512,
        inspection_status=InspectionStatus.INSPECTED,
        metadata={"client_agent": "argus-test-runner"},
    )

    finding = Finding(
        finding_id="fnd-restart-001",
        detector_name="bearer_token_detector",
        rule_id="POL-MAND-SEC-002",
        detector_version="1.0.0",
        category="credential",
        confidence=1.0,
        severity=RiskLevel.HIGH,
        redacted_evidence="Bearer sec-token-***REDACTED***",
        start_offset=12,
        end_offset=42,
    )

    agent_run = AgentResult(
        agent_name="content_inspection",
        status=AgentStatus.COMPLETED,
        latency_ms=8.5,
        findings=[finding],
        reason_codes=["SECRET_CREDENTIAL_MATCH"],
    )

    analysis_response = AnalysisResponse(
        event_id=event_id,
        correlation_id=correlation_id,
        policy_decision=PolicyDecision.BLOCK,
        risk_score=90.0,
        risk_level=RiskLevel.HIGH,
        matched_rule_ids=["POL-MAND-SEC-002"],
        reason_codes=["MANDATORY_POLICY_RULE_TRIGGERED"],
        agent_results=[agent_run],
        inspection_status=InspectionStatus.INSPECTED,
        analysis_complete=True,
        explanation="Bearer secret token detected in payload; request blocked.",
    )

    enforcement_result = EnforcementLogEntry(
        event_id=event_id,
        correlation_id=correlation_id,
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="refused_before_upstream",
        proxy_response_status=403,
        destination_test_receipt_id=None,
    )

    # Save to disk database
    repo1.save_event(event, analysis_response, enforcement_result)
    session1.close()

    # =========================================================================
    # STEP 2: SIMULATE COMPLETE RESTART / CRASH (DISPOSE ENGINE & CLOSE ALL CONNECTIONS)
    # =========================================================================
    engine1.dispose()
    del engine1
    del factory1
    del session1
    del repo1

    # Verify database file exists on disk
    assert db_file.exists()
    assert db_file.stat().st_size > 0

    # =========================================================================
    # STEP 3: RESTART ENGINE, RECONNECT FRESH SESSION, AND VERIFY PERSISTENCE
    # =========================================================================
    engine2 = create_engine(db_url)
    factory2 = sessionmaker(bind=engine2, autoflush=False, expire_on_commit=False)
    session2 = factory2()
    repo2 = EventRepository(session2)

    persisted_event = repo2.get_event_by_id(event_id)
    assert persisted_event is not None, "Event failed to survive restart!"

    # 1. Event metadata verification
    assert persisted_event.event_id == event_id
    assert persisted_event.correlation_id == correlation_id
    assert persisted_event.destination_host == "secure-vault.corp.local"
    assert persisted_event.destination_port == 8443
    assert persisted_event.sanitized_path == "/v1/vault/keys"

    # 2. Tripartite status separation survived restart
    assert persisted_event.inspection_status == "inspected"
    assert persisted_event.policy_decision is not None
    assert persisted_event.policy_decision.policy_decision == "BLOCK"
    assert persisted_event.enforcement_result is not None
    assert persisted_event.enforcement_result.enforcement_status == "blocked"

    # 3. Linked evidence integrity survived restart
    assert len(persisted_event.agent_runs) == 1
    run = persisted_event.agent_runs[0]
    assert run.agent_name == "content_inspection"
    assert run.status == "completed"
    assert run.latency_ms == 8.5

    assert len(persisted_event.findings) == 1
    persisted_finding = persisted_event.findings[0]
    assert persisted_finding.finding_id == "fnd-restart-001"
    assert persisted_finding.detector_name == "bearer_token_detector"
    assert persisted_finding.category == "credential"
    assert persisted_finding.redacted_evidence == "Bearer sec-token-***REDACTED***"
    assert persisted_finding.start_offset == 12
    assert persisted_finding.end_offset == 42

    # 4. Invariant: Transient inspectable content was never persisted
    assert not hasattr(persisted_event, "inspectable_content")

    session2.close()
    engine2.dispose()
