"""Unit tests for the append-only JSONL enforcement logger (Phase 11).

Verifies:
1. Append-only logging to JSONL format.
2. Mandatory correlation_id on every entry (missing ID raises ValueError).
3. Tripartite separation: policy_decision and enforcement_status are distinct fields.
4. Correct recording of failure-policy actions and reasons.
5. Privacy invariant: zero raw content, passwords, or tokens in serialized log.
6. Thread safety: concurrent log appends remain well-formed JSON lines.
7. Query operations: read_all() and get_by_correlation_id().
"""

import concurrent.futures
import json
from pathlib import Path

import pytest

from argus_ai.core.decisions import EnforcementStatus, InspectionStatus, PolicyDecision
from argus_ai.proxy.enforcement_logger import EnforcementLogEntry, EnforcementLogger


@pytest.fixture
def temp_log_file(tmp_path: Path) -> Path:
    """Fixture providing temporary path for JSONL enforcement log."""
    return tmp_path / "test_enforcement.jsonl"


def test_logger_write_and_read_single_entry(temp_log_file: Path):
    """Verify writing a valid entry and reading it back."""
    logger = EnforcementLogger(log_path=temp_log_file)

    entry = EnforcementLogEntry(
        event_id="evt-test-001",
        correlation_id="corr-test-001",
        policy_decision=PolicyDecision.ALLOW,
        enforcement_status=EnforcementStatus.FORWARDED,
        enforcement_action="forwarded_allowed",
        enforcement_error_code=None,
        proxy_response_status=200,
        destination_test_receipt_id="rec-001",
        is_failure_policy=False,
        failure_reason=None,
        matched_rule_ids=["RULE-ALLOW-CLEAN"],
        reason_codes=["DECISION_ROW_7_DEFAULT_ALLOW"],
        inspection_status=InspectionStatus.INSPECTED,
    )

    logger.log(entry)

    assert temp_log_file.exists()
    entries = logger.read_all()
    assert len(entries) == 1

    stored = entries[0]
    assert stored["event_id"] == "evt-test-001"
    assert stored["correlation_id"] == "corr-test-001"
    assert stored["policy_decision"] == "ALLOW"
    assert stored["enforcement_status"] == "forwarded"
    assert stored["enforcement_action"] == "forwarded_allowed"
    assert stored["is_failure_policy"] is False
    assert stored["matched_rule_ids"] == ["RULE-ALLOW-CLEAN"]
    assert stored["inspection_status"] == "inspected"


def test_logger_requires_correlation_id(temp_log_file: Path):
    """Verify that logging an entry without a valid correlation_id raises ValueError."""
    logger = EnforcementLogger(log_path=temp_log_file)

    entry = EnforcementLogEntry(
        event_id="evt-missing-id",
        correlation_id="",  # Empty
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="blocked_by_policy",
    )

    with pytest.raises(ValueError, match="must contain a valid correlation_id"):
        logger.log(entry)


def test_logger_failure_policy_recording(temp_log_file: Path):
    """Verify that failure-policy actions record is_failure_policy and failure_reason."""
    logger = EnforcementLogger(log_path=temp_log_file)

    entry = EnforcementLogEntry(
        event_id="evt-outage-001",
        correlation_id="corr-outage-001",
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="refused_by_failure_policy_fail_closed",
        enforcement_error_code="ANALYSIS_SERVICE_OUTAGE",
        proxy_response_status=503,
        is_failure_policy=True,
        failure_reason=(
            "Fail-closed refused all traffic due to ANALYSIS_SERVICE_OUTAGE: ConnectError"
        ),
        reason_codes=["FAILURE_POLICY_FAIL_CLOSED", "ANALYSIS_SERVICE_OUTAGE"],
        inspection_status=InspectionStatus.ANALYSIS_UNAVAILABLE,
    )

    logger.log(entry)

    lookup = logger.get_by_correlation_id("corr-outage-001")
    assert lookup is not None
    assert lookup["is_failure_policy"] is True
    assert "ConnectError" in lookup["failure_reason"]
    assert lookup["policy_decision"] == "BLOCK"
    assert lookup["enforcement_status"] == "blocked"
    assert lookup["proxy_response_status"] == 503


def test_logger_privacy_invariants_no_content_stored(temp_log_file: Path):
    """Verify that raw inspectable content, credentials, or tokens are absent from file."""
    logger = EnforcementLogger(log_path=temp_log_file)

    entry = EnforcementLogEntry(
        event_id="evt-privacy-001",
        correlation_id="corr-privacy-001",
        policy_decision=PolicyDecision.BLOCK,
        enforcement_status=EnforcementStatus.BLOCKED,
        enforcement_action="blocked_by_policy",
        matched_rule_ids=["RULE-SECRETS-BLOCK"],
        reason_codes=["SYNTHETIC_API_KEY_DETECTED"],
        inspection_status=InspectionStatus.INSPECTED,
    )

    logger.log(entry)

    raw_file_text = temp_log_file.read_text(encoding="utf-8")
    assert "inspectable_content" not in raw_file_text
    assert "password" not in raw_file_text.lower()
    assert "bearer" not in raw_file_text.lower()
    assert "secret_token" not in raw_file_text.lower()


def test_logger_concurrent_writes(temp_log_file: Path):
    """Verify that multi-threaded concurrent log appends do not interleave or corrupt JSON lines."""
    logger = EnforcementLogger(log_path=temp_log_file)
    count = 50

    def _write_one(idx: int):
        entry = EnforcementLogEntry(
            event_id=f"evt-concurrent-{idx}",
            correlation_id=f"corr-concurrent-{idx}",
            policy_decision=PolicyDecision.ALLOW,
            enforcement_status=EnforcementStatus.FORWARDED,
            enforcement_action="forwarded_allowed",
        )
        logger.log(entry)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(_write_one, i) for i in range(count)]
        concurrent.futures.wait(futures)

    entries = logger.read_all()
    assert len(entries) == count

    # Every single line in the file must parse as valid JSON
    with open(temp_log_file, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                parsed = json.loads(line)
                assert parsed["correlation_id"].startswith("corr-concurrent-")
