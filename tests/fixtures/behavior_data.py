"""Synthetic Behavioral Scenarios and Datasets for Calibration and Evaluation.

Separates calibration data from held-out validation data per Phase 15 exit gate.
Contains:
1. CALIBRATION_DATA: Synthetic scenarios used to tune/verify deterministic thresholds.
2. HELD_OUT_DATA: Independent unseen scenarios covering cold-start, sparse history,
   missing data, PII/poisoned session IDs, and multi-signal attacks.
"""

from typing import Any

# ============================================================================
# CALIBRATION DATASET
# ============================================================================

CALIBRATION_SCENARIOS: dict[str, dict[str, Any]] = {
    "calib_normal": {
        "session_id": "sess-calib-normal-001",
        "description": "Normal user activity within expected baseline frequency.",
        "summary": {
            "session_id": "sess-calib-normal-001",
            "window_seconds": 3600,
            "total_window_events": 5,
            "total_history_events": 8,
            "sensitive_events_count": 0,
            "blocked_events_count": 0,
            "restricted_dest_count": 0,
        },
        "expected_signals": [],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_EVALUATED_NORMAL",
    },
    "calib_sensitive_spike": {
        "session_id": "sess-calib-sens-002",
        "description": "Repeated sensitive attempts (3 attempts) reaching threshold.",
        "summary": {
            "session_id": "sess-calib-sens-002",
            "window_seconds": 3600,
            "total_window_events": 6,
            "total_history_events": 10,
            "sensitive_events_count": 3,
            "blocked_events_count": 0,
            "restricted_dest_count": 0,
        },
        "expected_signals": ["SIG-BEHAV-SENSITIVE-ATTEMPTS"],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_SIGNALS_DETECTED",
    },
    "calib_blocked_spike": {
        "session_id": "sess-calib-block-003",
        "description": "Repeated blocked attempts (2 blocks) reaching threshold.",
        "summary": {
            "session_id": "sess-calib-block-003",
            "window_seconds": 3600,
            "total_window_events": 4,
            "total_history_events": 6,
            "sensitive_events_count": 0,
            "blocked_events_count": 2,
            "restricted_dest_count": 0,
        },
        "expected_signals": ["SIG-BEHAV-BLOCKED-ATTEMPTS"],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_SIGNALS_DETECTED",
    },
    "calib_restricted_dest_spike": {
        "session_id": "sess-calib-restr-004",
        "description": "Repeated restricted destination accesses (3 accesses) reaching threshold.",
        "summary": {
            "session_id": "sess-calib-restr-004",
            "window_seconds": 3600,
            "total_window_events": 5,
            "total_history_events": 7,
            "sensitive_events_count": 0,
            "blocked_events_count": 0,
            "restricted_dest_count": 3,
        },
        "expected_signals": ["SIG-BEHAV-RESTRICTED-DEST"],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_SIGNALS_DETECTED",
    },
    "calib_frequency_burst": {
        "session_id": "sess-calib-freq-005",
        "description": "High-frequency burst (16 events vs baseline 15 threshold).",
        "summary": {
            "session_id": "sess-calib-freq-005",
            "window_seconds": 3600,
            "total_window_events": 16,
            "total_history_events": 20,
            "sensitive_events_count": 0,
            "blocked_events_count": 0,
            "restricted_dest_count": 0,
        },
        "expected_signals": ["SIG-BEHAV-FREQ-DEVIATION"],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_SIGNALS_DETECTED",
    },
}

# ============================================================================
# HELD-OUT VALIDATION DATASET
# ============================================================================

HELD_OUT_SCENARIOS: dict[str, dict[str, Any]] = {
    "heldout_cold_start": {
        "session_id": "sess-heldout-cold-001",
        "description": "Cold start: 0 prior events in session history.",
        "summary": {
            "session_id": "sess-heldout-cold-001",
            "window_seconds": 3600,
            "total_window_events": 1,
            "total_history_events": 0,
            "sensitive_events_count": 0,
            "blocked_events_count": 0,
            "restricted_dest_count": 0,
        },
        "expected_signals": [],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_INSUFFICIENT_HISTORY",
    },
    "heldout_sparse_history_1": {
        "session_id": "sess-heldout-sparse-002",
        "description": "Sparse history: 1 event only (below baseline threshold of 3).",
        "summary": {
            "session_id": "sess-heldout-sparse-002",
            "window_seconds": 3600,
            "total_window_events": 1,
            "total_history_events": 1,
            "sensitive_events_count": 1,
            "blocked_events_count": 0,
            "restricted_dest_count": 0,
        },
        "expected_signals": [],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_INSUFFICIENT_HISTORY",
    },
    "heldout_sparse_history_2": {
        "session_id": "sess-heldout-sparse-003",
        "description": "Sparse history: 2 events (below baseline threshold of 3).",
        "summary": {
            "session_id": "sess-heldout-sparse-003",
            "window_seconds": 3600,
            "total_window_events": 2,
            "total_history_events": 2,
            "sensitive_events_count": 0,
            "blocked_events_count": 1,
            "restricted_dest_count": 0,
        },
        "expected_signals": [],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_INSUFFICIENT_HISTORY",
    },
    "heldout_missing_session_id": {
        "session_id": None,
        "description": "No session ID provided in the request.",
        "summary": None,
        "expected_signals": [],
        "expected_status": "SKIPPED",
        "expected_reason": "BEHAVIOR_NO_SESSION_ID",
    },
    "heldout_invalid_session_pii_email": {
        "session_id": "sess-user-alice@example.com",
        "description": "Session ID containing email address PII.",
        "summary": None,
        "expected_signals": [],
        "expected_status": "SKIPPED",
        "expected_reason": "BEHAVIOR_INVALID_SESSION_ID",
    },
    "heldout_invalid_session_ip": {
        "session_id": "192.168.1.150",
        "description": "Session ID containing IP address instead of pseudonymous token.",
        "summary": None,
        "expected_signals": [],
        "expected_status": "SKIPPED",
        "expected_reason": "BEHAVIOR_INVALID_SESSION_ID",
    },
    "heldout_invalid_session_short": {
        "session_id": "short",
        "description": "Session ID below minimum 8-character length limit.",
        "summary": None,
        "expected_signals": [],
        "expected_status": "SKIPPED",
        "expected_reason": "BEHAVIOR_INVALID_SESSION_ID",
    },
    "heldout_sql_injection_attempt": {
        "session_id": "sess-test' OR '1'='1'--",
        "description": "Session ID containing SQL injection attempt.",
        "summary": None,
        "expected_signals": [],
        "expected_status": "SKIPPED",
        "expected_reason": "BEHAVIOR_INVALID_SESSION_ID",
    },
    "heldout_normal_benign_traffic": {
        "session_id": "sess-heldout-clean-010",
        "description": "Active user with 12 clean events, well within frequency baseline.",
        "summary": {
            "session_id": "sess-heldout-clean-010",
            "window_seconds": 3600,
            "total_window_events": 8,
            "total_history_events": 12,
            "sensitive_events_count": 0,
            "blocked_events_count": 0,
            "restricted_dest_count": 0,
        },
        "expected_signals": [],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_EVALUATED_NORMAL",
    },
    "heldout_compound_insider_threat": {
        "session_id": "sess-heldout-threat-011",
        "description": (
            "Compound insider threat: burst frequency + repeated sensitive "
            "attempts + repeated blocks."
        ),
        "summary": {
            "session_id": "sess-heldout-threat-011",
            "window_seconds": 3600,
            "total_window_events": 18,
            "total_history_events": 25,
            "sensitive_events_count": 4,
            "blocked_events_count": 3,
            "restricted_dest_count": 1,
        },
        "expected_signals": [
            "SIG-BEHAV-SENSITIVE-ATTEMPTS",
            "SIG-BEHAV-BLOCKED-ATTEMPTS",
            "SIG-BEHAV-FREQ-DEVIATION",
        ],
        "expected_status": "COMPLETED",
        "expected_reason": "BEHAVIOR_SIGNALS_DETECTED",
    },
}
