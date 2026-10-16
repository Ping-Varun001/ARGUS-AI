"""Live integration tests for ARGUS AI Proxy Enforcement and Failure Policy (Phase 11).

Verifies the complete end-to-end flow with real TCP network servers:
Test Client -> mitmproxy Proxy Gateway -> Analysis API (/api/v1/analyze)
                                       -> Controlled Destination Simulator

Mandatory test cases:
1. Safe request: ALLOW decision -> forwarded upstream -> destination receipt exists.
2. Prohibited request: BLOCK decision -> refused before upstream connection ->
   destination receipt confirmed absent via positive control check.
3. Advisory request: WARN decision -> forwarded_with_warning -> destination receipt exists
   with X-ARGUS-Warning header attached.
4. Escalated request: ESCALATE decision -> held/refused before upstream connection ->
   destination receipt confirmed absent via positive control check.
5. Analysis API outage (fail-closed): all in-scope traffic refused (HTTP 503) ->
   destination receipt confirmed absent via positive control check -> failure recorded.
6. Analysis API outage (fail-open): traffic forwarded (HTTP 200) -> destination receipt exists ->
   failure policy recorded in log.
7. Invalid analysis response: never silently becomes ALLOW under fail-closed.
8. Bypass detection: every test request ID must be recorded in proxy logs and JSONL audit.
9. Pseudonymous session ID normalization: X-ARGUS-Session-ID handled correctly.
"""

import socket
import threading
import time
from collections.abc import Generator
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Response

from argus_ai.api.app import create_analysis_app
from argus_ai.config import Settings
from argus_ai.destination_simulator.app import REQUEST_ID_HEADER, create_app
from argus_ai.destination_simulator.client import (
    AbsenceVerificationStatus,
    DestinationClient,
)
from argus_ai.destination_simulator.receipt_store import ReceiptStore
from argus_ai.proxy.addon import ArgusProxyAdapter
from argus_ai.proxy.enforcement_logger import EnforcementLogger
from argus_ai.proxy.server import ProxyServer

TEST_SHARED_SECRET = "test-phase-11-shared-secret-key-999"


def _get_free_port() -> int:
    """Allocate an unused local TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_port(port: int, timeout: float = 5.0) -> None:
    """Poll until a local TCP port is accepting connections."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Port 127.0.0.1:{port} failed to become ready within {timeout}s")


# ==============================================================================
# FIXTURES: Real TCP Servers
# ==============================================================================


@pytest.fixture(scope="module")
def destination_simulator() -> Generator[tuple[ReceiptStore, int], None, None]:
    """Run Destination Simulator on a dedicated TCP port."""
    dest_port = _get_free_port()
    store = ReceiptStore(is_test_mode=True)
    app = create_app(receipt_store=store, is_test_mode=True)

    config = uvicorn.Config(app, host="127.0.0.1", port=dest_port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name=f"dest-sim-{dest_port}")
    thread.start()

    _wait_for_port(dest_port)
    yield store, dest_port

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture(scope="module")
def analysis_service() -> Generator[int, None, None]:
    """Run live FastAPI Analysis API with real detectors and agents on a dedicated port."""
    api_port = _get_free_port()
    settings = Settings(
        environment="test",
        api_key=TEST_SHARED_SECRET,
        analysis_api_port=api_port,
        analysis_timeout_seconds=5.0,
    )
    app = create_analysis_app(settings=settings)

    config = uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name=f"analysis-api-{api_port}")
    thread.start()

    _wait_for_port(api_port)
    yield api_port

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture
def proxy_env(
    destination_simulator: tuple[ReceiptStore, int],
    analysis_service: int,
    tmp_path: Path,
) -> Generator[tuple[ProxyServer, ArgusProxyAdapter, DestinationClient, int, int], None, None]:
    """Run live mitmproxy gateway connected to Analysis API and Destination Simulator."""
    _, dest_port = destination_simulator
    api_port = analysis_service
    proxy_port = _get_free_port()
    enforcement_log_file = tmp_path / "enforcement.jsonl"
    logger_instance = EnforcementLogger(log_path=enforcement_log_file)

    settings = Settings(
        environment="test",
        api_key=TEST_SHARED_SECRET,
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=api_port,
        failure_policy="fail_closed",
        analysis_api_enabled=True,
        enforcement_log_path=str(enforcement_log_file),
        intercept_hosts=[
            "127.0.0.1",
            f"127.0.0.1:{dest_port}",
            "localhost",
            f"localhost:{dest_port}",
        ],
    )

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        enforcement_logger=logger_instance,
    )

    server = ProxyServer(
        settings=settings,
        addon=adapter,
        host="127.0.0.1",
        port=proxy_port,
    )
    server.start(timeout=10.0)

    dest_client = DestinationClient(base_url=f"http://127.0.0.1:{dest_port}")

    yield server, adapter, dest_client, proxy_port, dest_port

    server.stop(timeout=5.0)


# ==============================================================================
# SECTION 1: MANDATORY ENFORCEMENT INTEGRATION TESTS
# ==============================================================================


@pytest.mark.integration
def test_safe_request_allow_forwarded_destination_receipt_exists(proxy_env):
    """1. Safe request: ALLOW decision -> forwarded upstream -> receipt exists."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-e2e-safe-allow-001"

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    payload = {"order_id": 9948, "item": "Standard office supplies", "qty": 10}

    # Send request through the proxy
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            json=payload,
            headers={REQUEST_ID_HEADER: req_id},
        )

    assert resp.status_code == 200
    assert resp.json().get("status") == "received"

    # Proof of enforcement: destination receipt MUST exist
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id

    # Enforcement log assertion
    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["policy_decision"] == "ALLOW"
    assert log_entry["enforcement_status"] == "forwarded"
    assert log_entry["is_failure_policy"] is False

    # Bypass check: request ID recorded in proxy log
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_prohibited_request_block_refused_destination_absent(proxy_env):
    """2. Prohibited request: BLOCK decision -> refused with 403 -> receipt confirmed absent."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-e2e-block-secret-002"

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    # Synthetic AWS secret key triggers POL-MAND-SEC-001 mandatory BLOCK
    payload = {
        "description": "AWS access credential test",
        "api_key": "AKIA_ARGUS_TEST_1234567890ABCDEF",
        "secret": "ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef",
    }

    # Send through proxy
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            json=payload,
            headers={REQUEST_ID_HEADER: req_id},
        )

    # Proxy must intercept and return 403 Forbidden before any upstream forwarding
    assert resp.status_code == 403
    body = resp.json()
    assert body["policy_decision"] == "BLOCK"
    assert "blocked" in body["detail"].lower()
    assert resp.headers.get(REQUEST_ID_HEADER) == req_id

    # Enforcement Proof Standard: Run positive control check + bounded settle
    absence_result = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=0.5,
    )
    assert absence_result.status == AbsenceVerificationStatus.CONFIRMED_ABSENT

    # Enforcement log assertion
    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["policy_decision"] == "BLOCK"
    assert log_entry["enforcement_status"] == "blocked"
    assert log_entry["proxy_response_status"] == 403
    assert log_entry["is_failure_policy"] is False
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_warn_request_forwarded_with_warning_receipt_exists(proxy_env):
    """3. WARN request: forwarded_with_warning -> receipt exists with X-ARGUS-Warning."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-e2e-warn-advisory-003"

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    # Explicit test marker for advisory WARN
    payload = {
        "marker": "TEST_POLICY_TRIGGER_WARN",
        "note": "Contact billing administrator at admin-billing@corp.internal",
    }

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            json=payload,
            headers={REQUEST_ID_HEADER: req_id},
        )

    # Allowed with warning
    assert resp.status_code == 200
    assert "X-ARGUS-Warning" in resp.headers

    # Receipt exists at destination
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id
    assert "x-argus-warning" in receipt.headers

    # Enforcement log assertion
    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["policy_decision"] == "WARN"
    assert log_entry["enforcement_status"] == "forwarded_with_warning"
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_escalate_request_held_destination_absent(proxy_env):
    """4. ESCALATE request: held -> refused with 403 -> receipt confirmed absent."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-e2e-escalate-held-004"

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    # Explicit test marker for ESCALATE
    payload = {"trigger": "TEST_POLICY_TRIGGER_ESCALATE"}

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            json=payload,
            headers={REQUEST_ID_HEADER: req_id},
        )

    # Must be refused with 403 "held for review"
    assert resp.status_code == 403
    body = resp.json()
    assert body["policy_decision"] == "ESCALATE"
    assert "held for administrative review" in body["detail"].lower()

    # Absence verified with positive control check
    absence_result = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=0.5,
    )
    assert absence_result.status == AbsenceVerificationStatus.CONFIRMED_ABSENT

    # Enforcement log assertion
    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["policy_decision"] == "ESCALATE"
    assert log_entry["enforcement_status"] == "escalated"
    assert req_id in adapter.seen_request_ids


# ==============================================================================
# SECTION 2: FAILURE POLICY INTEGRATION TESTS (FAIL-CLOSED vs FAIL-OPEN)
# ==============================================================================


@pytest.mark.integration
def test_api_outage_fail_closed_refuses_traffic_and_records(
    destination_simulator: tuple[ReceiptStore, int],
    tmp_path: Path,
):
    """5. API outage under fail-closed: refuses all traffic (503) -> receipt absent."""
    _, dest_port = destination_simulator
    proxy_port = _get_free_port()
    closed_api_port = _get_free_port()  # Guaranteed unopened port

    enforcement_log_file = tmp_path / "outage_closed_enforcement.jsonl"
    logger_instance = EnforcementLogger(log_path=enforcement_log_file)

    settings = Settings(
        environment="test",
        api_key=TEST_SHARED_SECRET,
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=closed_api_port,  # Down / unreachable
        failure_policy="fail_closed",
        analysis_api_enabled=True,
        enforcement_log_path=str(enforcement_log_file),
        intercept_hosts=["127.0.0.1", f"127.0.0.1:{dest_port}"],
    )

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        enforcement_logger=logger_instance,
    )
    server = ProxyServer(settings=settings, addon=adapter, host="127.0.0.1", port=proxy_port)
    server.start(timeout=10.0)

    dest_client = DestinationClient(base_url=f"http://127.0.0.1:{dest_port}")
    req_id = "req-e2e-outage-fail-closed-005"
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    try:
        with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
            resp = client.post(
                dest_url,
                json={"message": "In-scope request during outage"},
                headers={REQUEST_ID_HEADER: req_id},
            )

        # Fail-closed refuses ALL in-scope requests when analysis is unavailable
        assert resp.status_code == 503
        body = resp.json()
        assert "fail-closed policy refused all in-scope traffic" in body["detail"]
        assert body["error_code"] == "ANALYSIS_SERVICE_OUTAGE"

        # Destination receipt must be absent (positive control verified)
        absence_result = dest_client.verify_absence_with_positive_control(
            target_request_id=req_id,
            settle_timeout_sec=0.5,
        )
        assert absence_result.status == AbsenceVerificationStatus.CONFIRMED_ABSENT

        # Enforcement log records that failure policy dictated the outcome
        log_entry = logger_instance.get_by_correlation_id(req_id)
        assert log_entry is not None
        assert log_entry["is_failure_policy"] is True
        assert log_entry["policy_decision"] == "BLOCK"
        assert log_entry["enforcement_status"] == "blocked"
        assert log_entry["enforcement_error_code"] == "ANALYSIS_SERVICE_OUTAGE"
        assert log_entry["proxy_response_status"] == 503
        assert req_id in adapter.seen_request_ids
    finally:
        server.stop(timeout=5.0)


@pytest.mark.integration
def test_api_outage_fail_open_forwards_traffic_and_records(
    destination_simulator: tuple[ReceiptStore, int],
    tmp_path: Path,
):
    """6. API outage under fail-open: forwards traffic (200) -> receipt exists -> logged."""
    _, dest_port = destination_simulator
    proxy_port = _get_free_port()
    closed_api_port = _get_free_port()

    enforcement_log_file = tmp_path / "outage_open_enforcement.jsonl"
    logger_instance = EnforcementLogger(log_path=enforcement_log_file)

    settings = Settings(
        environment="test",
        api_key=TEST_SHARED_SECRET,
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=closed_api_port,
        failure_policy="fail_open",  # Explicit fail-open mode
        analysis_api_enabled=True,
        enforcement_log_path=str(enforcement_log_file),
        intercept_hosts=["127.0.0.1", f"127.0.0.1:{dest_port}"],
    )

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        enforcement_logger=logger_instance,
    )
    server = ProxyServer(settings=settings, addon=adapter, host="127.0.0.1", port=proxy_port)
    server.start(timeout=10.0)

    dest_client = DestinationClient(base_url=f"http://127.0.0.1:{dest_port}")
    req_id = "req-e2e-outage-fail-open-006"
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    try:
        with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
            resp = client.post(
                dest_url,
                json={"message": "In-scope request during outage forwarded under fail-open"},
                headers={REQUEST_ID_HEADER: req_id},
            )

        assert resp.status_code == 200

        # Receipt must exist at destination
        receipt = dest_client.get_receipt(req_id)
        assert receipt is not None
        assert receipt.request_id == req_id

        # Enforcement log records failure policy determined the forwarding
        log_entry = logger_instance.get_by_correlation_id(req_id)
        assert log_entry is not None
        assert log_entry["is_failure_policy"] is True
        assert log_entry["policy_decision"] == "ALLOW"
        assert log_entry["enforcement_status"] == "forwarded"
        assert log_entry["enforcement_error_code"] == "ANALYSIS_SERVICE_OUTAGE"
        assert req_id in adapter.seen_request_ids
    finally:
        server.stop(timeout=5.0)


# ==============================================================================
# SECTION 3: INVALID RESPONSE & SECURITY INVARIANTS
# ==============================================================================


@pytest.mark.integration
def test_invalid_api_response_never_becomes_allow(
    destination_simulator: tuple[ReceiptStore, int],
    tmp_path: Path,
):
    """7. Malformed / 500 response from Analysis API triggers failure policy, never ALLOW."""
    _, dest_port = destination_simulator
    proxy_port = _get_free_port()
    mock_api_port = _get_free_port()

    # Faulty mock API returning 500
    mock_app = FastAPI()

    @mock_app.post("/api/v1/analyze")
    def faulty_analyze():
        return Response(content="Internal Server Error: DB crashed", status_code=500)

    config = uvicorn.Config(mock_app, host="127.0.0.1", port=mock_api_port, log_level="error")
    uvicorn_server = uvicorn.Server(config)
    api_thread = threading.Thread(target=uvicorn_server.run, daemon=True)
    api_thread.start()
    _wait_for_port(mock_api_port)

    enforcement_log_file = tmp_path / "invalid_api_enforcement.jsonl"
    logger_instance = EnforcementLogger(log_path=enforcement_log_file)

    settings = Settings(
        environment="test",
        api_key=TEST_SHARED_SECRET,
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=mock_api_port,
        failure_policy="fail_closed",
        analysis_api_enabled=True,
        enforcement_log_path=str(enforcement_log_file),
        intercept_hosts=["127.0.0.1", f"127.0.0.1:{dest_port}"],
    )

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        enforcement_logger=logger_instance,
    )
    server = ProxyServer(settings=settings, addon=adapter, host="127.0.0.1", port=proxy_port)
    server.start(timeout=10.0)

    dest_client = DestinationClient(base_url=f"http://127.0.0.1:{dest_port}")
    req_id = "req-e2e-invalid-api-007"
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    try:
        with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
            resp = client.post(
                dest_url,
                json={"message": "Testing faulty API error handling"},
                headers={REQUEST_ID_HEADER: req_id},
            )

        # Refused under fail-closed, never allowed through
        assert resp.status_code == 503

        absence_result = dest_client.verify_absence_with_positive_control(
            target_request_id=req_id,
            settle_timeout_sec=0.5,
        )
        assert absence_result.status == AbsenceVerificationStatus.CONFIRMED_ABSENT

        log_entry = logger_instance.get_by_correlation_id(req_id)
        assert log_entry is not None
        assert log_entry["is_failure_policy"] is True
        assert log_entry["policy_decision"] == "BLOCK"
        assert log_entry["enforcement_status"] == "blocked"
        assert log_entry["enforcement_error_code"] == "ANALYSIS_HTTP_500_ERROR"
    finally:
        server.stop(timeout=5.0)
        uvicorn_server.should_exit = True
        api_thread.join(timeout=3.0)


@pytest.mark.integration
def test_session_id_normalization_in_enforcement_flow(proxy_env):
    """8. Optional pseudonymous session ID extracted and normalized."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-e2e-session-id-008"

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            json={"content": "Session verification request"},
            headers={
                REQUEST_ID_HEADER: req_id,
                "X-ARGUS-Session-ID": "sess-pseudonymous-alpha-99",
            },
        )

    assert resp.status_code == 200

    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    assert "x-argus-session-id" in receipt.headers
    assert receipt.headers["x-argus-session-id"] == "sess-pseudonymous-alpha-99"
    assert req_id in adapter.seen_request_ids
