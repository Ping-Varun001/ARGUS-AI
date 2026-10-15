"""Live integration tests for Phase 12: Inspection Status, Limits, and Robust Request Handling.

Verifies the complete tripartite status, limit enforcement, and safe request handling:
1. inspected: Plain text & JSON -> ALLOW -> forwarded -> receipt exists.
2. inspected (compressed): Valid gzip text -> safe chunked decompression -> receipt exists.
3. metadata_only (empty body): HTTP GET with zero content_length -> forwarded -> receipt exists.
4. metadata_only (HTTPS CONNECT): Tunnel handshake -> metadata_only (never inspected/safe).
5. unsupported_content_type: Binary image/png -> allowed with limit recorded per D2.
6. unsupported_protocol: Streaming / WebSocket upgrade -> allowed with limit recorded per D2.
7. body_too_large (oversized raw body): Body > 1MB -> WARN -> forwarded_with_warning.
8. body_too_large (decompression bomb): Expansion ratio exceeded -> body_too_large -> WARN.
9. body_too_large (to unknown host): Raw body > 1MB -> BLOCK per D2 -> refused 403.
10. extraction_failed (corrupted gzip to approved host): Corrupted gzip stream -> WARN.
11. extraction_failed (corrupted gzip to unknown host): Corrupted gzip -> BLOCK per D2.
12. not_attempted (static asset): Request to static asset (.css) -> ALLOW per D2.
13. analysis_unavailable (API outage): Outage under fail-closed -> refused 503.
14. Log sanitization and privacy: Enforcement log verification across all 8 statuses.
"""

import gzip
import json
import socket
import threading
import time
from collections.abc import Generator
from pathlib import Path

import httpx
import pytest
import uvicorn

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

TEST_SHARED_SECRET = "test-phase-12-shared-secret-key-1010"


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
# FIXTURES
# ==============================================================================


@pytest.fixture(scope="module")
def destination_simulator() -> Generator[tuple[ReceiptStore, int], None, None]:
    """Run Destination Simulator on a dedicated TCP port."""
    dest_port = _get_free_port()
    store = ReceiptStore(is_test_mode=True)
    app = create_app(receipt_store=store, is_test_mode=True)

    config = uvicorn.Config(app, host="127.0.0.1", port=dest_port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name=f"dest-sim-p12-{dest_port}")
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
        max_request_body_bytes=100_000,  # 100 KB for test boundary
        max_decompressed_bytes=100_000,
        max_decompression_ratio=20.0,
    )
    app = create_analysis_app(settings=settings)

    config = uvicorn.Config(app, host="127.0.0.1", port=api_port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True, name=f"analysis-api-p12-{api_port}")
    thread.start()

    _wait_for_port(api_port)
    yield api_port

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture(scope="module")
def proxy_env(
    destination_simulator: tuple[ReceiptStore, int],
    analysis_service: int,
    tmp_path_factory: pytest.TempPathFactory,
) -> Generator[tuple[ProxyServer, ArgusProxyAdapter, DestinationClient, int, int], None, None]:
    """Run live mitmproxy gateway connected to Analysis API and Destination Simulator."""
    _, dest_port = destination_simulator
    api_port = analysis_service
    proxy_port = _get_free_port()
    tmp_dir = tmp_path_factory.mktemp("phase12")
    enforcement_log_file = tmp_dir / "enforcement_phase12.jsonl"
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
        max_request_body_bytes=100_000,  # 100 KB for test boundary
        max_decompressed_bytes=100_000,
        max_decompression_ratio=20.0,
        intercept_hosts=[
            "127.0.0.1",
            f"127.0.0.1:{dest_port}",
            "localhost",
            f"localhost:{dest_port}",
            "unknown-test.local",
            f"unknown-test.local:{dest_port}",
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
    server.start(timeout=5.0)

    dest_client = DestinationClient(base_url=f"http://127.0.0.1:{dest_port}")

    yield server, adapter, dest_client, proxy_port, dest_port

    server.stop(timeout=5.0)


# ==============================================================================
# INTEGRATION TESTS: ALL 8 INSPECTION STATUSES & ROBUST HANDLING
# ==============================================================================


@pytest.mark.integration
def test_e2e_status_inspected_plain_text(proxy_env):
    """1. Status inspected: Plain JSON payload forwarded cleanly to destination."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-inspected-001"

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    payload = {"task": "standard compliance report", "category": "finance", "pages": 12}

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            json=payload,
            headers={REQUEST_ID_HEADER: req_id},
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "inspected"
    assert log_entry["policy_decision"] == "ALLOW"
    assert log_entry["enforcement_status"] == "forwarded"


@pytest.mark.integration
def test_e2e_status_inspected_gzip_compressed(proxy_env):
    """2. Status inspected: Gzip-compressed payload cleanly decompressed and inspected."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-inspected-gzip-002"

    raw_json = json.dumps({"audit": "quarterly", "status": "approved", "code": 200}).encode("utf-8")
    compressed = gzip.compress(raw_json)

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            content=compressed,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
            },
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "inspected"
    assert log_entry["policy_decision"] == "ALLOW"
    assert log_entry["enforcement_status"] == "forwarded"


@pytest.mark.integration
def test_e2e_status_metadata_only_empty_body(proxy_env):
    """3. Status metadata_only: Zero-length body classified as metadata_only."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-metadata-empty-003"

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.get(
            dest_url,
            headers={REQUEST_ID_HEADER: req_id},
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "metadata_only"
    assert log_entry["policy_decision"] == "ALLOW"
    assert log_entry["enforcement_status"] == "forwarded"


@pytest.mark.integration
def test_e2e_status_metadata_only_https_connect_handshake(proxy_env):
    """4. Status metadata_only: HTTPS CONNECT tunnel is NEVER classified as inspected."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-connect-tunnel-004"

    # Send a raw HTTP CONNECT tunnel request directly through the proxy port
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect(("127.0.0.1", proxy_port))
        connect_req = (
            f"CONNECT 127.0.0.1:{dest_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{dest_port}\r\n"
            f"X-ARGUS-Request-ID: {req_id}\r\n"
            f"\r\n"
        )
        sock.sendall(connect_req.encode("ascii"))
        # Read the initial response line
        response_bytes = sock.recv(1024)
        status_line = response_bytes.decode("ascii", errors="replace").split("\r\n")[0]
        # mitmproxy responds to successful CONNECT with 200 Connection established
        assert "200" in status_line or "HTTP" in status_line
    finally:
        sock.close()

    # Give proxy async hook a moment to flush log
    time.sleep(0.15)

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    # Crucial security invariant: CONNECT must NEVER be inspected or claimed safe
    assert log_entry["inspection_status"] == "metadata_only"
    assert log_entry["policy_decision"] == "ALLOW"


@pytest.mark.integration
def test_e2e_status_unsupported_content_type(proxy_env):
    """5. Status unsupported_content_type: Binary image allowed with limit recorded per D2."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-unsupported-content-005"

    fake_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + (b"\x00" * 50)
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            content=fake_png,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "image/png",
            },
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "unsupported_content_type"
    # D2 Approved + unsupported_content_type -> ALLOW (limitation recorded)
    assert log_entry["policy_decision"] == "ALLOW"
    assert log_entry["enforcement_status"] == "forwarded"


@pytest.mark.integration
def test_e2e_status_unsupported_protocol_streaming_header(proxy_env):
    """6. Status unsupported_protocol: Unbuffered streaming allowed with limit recorded per D2."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-unsupported-proto-006"

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            content=b"event: ping\ndata: pong\n\n",
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "text/event-stream",
            },
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "unsupported_protocol"
    # D2 Approved + unsupported_protocol -> ALLOW (limitation recorded)
    assert log_entry["policy_decision"] == "ALLOW"
    assert log_entry["enforcement_status"] == "forwarded"


@pytest.mark.integration
def test_e2e_status_body_too_large_oversized_raw_approved_host(proxy_env):
    """7. Status body_too_large: Raw payload > limit to approved host -> WARN (with warning)."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-body-large-warn-007"

    # Configured max_request_body_bytes is 100,000 bytes; send 120,000 bytes
    large_payload = b"A" * 120_000
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            content=large_payload,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "text/plain",
            },
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    # Must have X-ARGUS-Warning header forwarded per D5
    assert "x-argus-warning" in receipt.headers

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "body_too_large"
    assert log_entry["policy_decision"] == "WARN"
    assert log_entry["enforcement_status"] == "forwarded_with_warning"


@pytest.mark.integration
def test_e2e_status_body_too_large_decompression_bomb_ratio(proxy_env):
    """8. Status body_too_large: Compression bomb with huge ratio -> WARN for approved host."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-bomb-ratio-008"

    # 50,000 zeros compress to ~80 bytes -> ratio > 600 (cap is 20.0)
    uncompressed = b"0" * 50_000
    bomb_bytes = gzip.compress(uncompressed)

    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            content=bomb_bytes,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "text/plain",
                "Content-Encoding": "gzip",
            },
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    assert "x-argus-warning" in receipt.headers

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "body_too_large"
    assert log_entry["policy_decision"] == "WARN"


@pytest.mark.integration
def test_e2e_status_body_too_large_to_unknown_host_blocked(proxy_env):
    """9. Status body_too_large: Body > limit to UNKNOWN host -> BLOCK per D2 -> refused 403."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-large-unknown-block-009"

    large_payload = b"B" * 120_000
    # Host unknown-test.local is in intercept_hosts but NOT in approved allow_list
    target_url = f"http://unknown-test.local:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            target_url,
            content=large_payload,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "text/plain",
            },
        )

    assert resp.status_code == 403
    body = resp.json()
    assert body["policy_decision"] == "BLOCK"
    assert resp.headers.get(REQUEST_ID_HEADER) == req_id

    # Enforcement proof: Positive control check verifies destination reachability
    res = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=1.0,
    )
    assert res.status == AbsenceVerificationStatus.CONFIRMED_ABSENT

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "body_too_large"
    assert log_entry["policy_decision"] == "BLOCK"
    assert log_entry["enforcement_status"] == "blocked"


@pytest.mark.integration
def test_e2e_status_extraction_failed_corrupted_gzip_approved(proxy_env):
    """10. Status extraction_failed: Corrupted gzip stream to approved host -> WARN per D2."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-corrupt-gzip-warn-010"

    corrupted_gzip = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03CORRUPTED_GARBAGE_PAYLOAD"
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            dest_url,
            content=corrupted_gzip,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
            },
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None
    assert "x-argus-warning" in receipt.headers

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "extraction_failed"
    assert log_entry["policy_decision"] == "WARN"
    assert log_entry["enforcement_status"] == "forwarded_with_warning"


@pytest.mark.integration
def test_e2e_status_extraction_failed_unknown_host_blocked(proxy_env):
    """11. Status extraction_failed: Corrupted gzip stream to UNKNOWN host -> BLOCK per D2."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-corrupt-gzip-unknown-block-011"

    corrupted_gzip = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03CORRUPTED_STREAM"
    target_url = f"http://unknown-test.local:{dest_port}/destination/synthetic"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            target_url,
            content=corrupted_gzip,
            headers={
                REQUEST_ID_HEADER: req_id,
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
            },
        )

    assert resp.status_code == 403
    body = resp.json()
    assert body["policy_decision"] == "BLOCK"

    # Enforcement proof: Positive control check verifies reachability
    res = dest_client.verify_absence_with_positive_control(
        target_request_id=req_id,
        settle_timeout_sec=1.0,
    )
    assert res.status == AbsenceVerificationStatus.CONFIRMED_ABSENT

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "extraction_failed"
    assert log_entry["policy_decision"] == "BLOCK"
    assert log_entry["enforcement_status"] == "blocked"


@pytest.mark.integration
def test_e2e_status_not_attempted_static_asset(proxy_env):
    """12. Status not_attempted: Static stylesheet asset bypasses inspection -> ALLOW per D2."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env
    req_id = "req-p12-status-not-attempted-static-012"

    dest_url = f"http://127.0.0.1:{dest_port}/static/styles.css"
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.get(
            dest_url,
            headers={REQUEST_ID_HEADER: req_id},
        )

    assert resp.status_code == 200
    receipt = dest_client.get_receipt(req_id)
    assert receipt is not None

    log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
    assert log_entry is not None
    assert log_entry["inspection_status"] == "not_attempted"
    assert log_entry["policy_decision"] == "ALLOW"
    assert log_entry["enforcement_status"] == "forwarded"


@pytest.mark.integration
def test_e2e_status_analysis_unavailable_fail_closed(
    destination_simulator: tuple[ReceiptStore, int],
    tmp_path: Path,
):
    """13. Status analysis_unavailable: Outage under fail-closed -> Refused 503."""
    _, dest_port = destination_simulator
    dead_api_port = _get_free_port()  # Port with no listening service
    proxy_port = _get_free_port()
    enforcement_log_file = tmp_path / "enforcement_outage.jsonl"
    logger_instance = EnforcementLogger(log_path=enforcement_log_file)

    settings = Settings(
        environment="test",
        api_key=TEST_SHARED_SECRET,
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=dead_api_port,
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
    server.start(timeout=5.0)
    dest_client = DestinationClient(base_url=f"http://127.0.0.1:{dest_port}")

    req_id = "req-p12-status-analysis-unavailable-013"
    dest_url = f"http://127.0.0.1:{dest_port}/destination/synthetic"

    try:
        with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
            resp = client.post(
                dest_url,
                json={"ping": "pong"},
                headers={REQUEST_ID_HEADER: req_id},
            )

        assert resp.status_code == 503
        assert resp.headers.get(REQUEST_ID_HEADER) == req_id

        res = dest_client.verify_absence_with_positive_control(
            target_request_id=req_id,
            settle_timeout_sec=1.0,
        )
        assert res.status == AbsenceVerificationStatus.CONFIRMED_ABSENT

        log_entry = adapter.enforcement_logger.get_by_correlation_id(req_id)
        assert log_entry is not None
        assert log_entry["inspection_status"] == "analysis_unavailable"
        assert log_entry["policy_decision"] == "BLOCK"
        assert log_entry["enforcement_status"] == "blocked"
        assert log_entry["is_failure_policy"] is True

    finally:
        server.stop(timeout=5.0)


@pytest.mark.integration
def test_e2e_log_sanitization_and_privacy_invariants(proxy_env):
    """14. Privacy Invariant: Audit log contains valid statuses and strictly ZERO raw content."""
    server, adapter, dest_client, proxy_port, dest_port = proxy_env

    # Read the entries recorded across tests 1-12
    entries = adapter.enforcement_records
    assert len(entries) >= 10

    # Collect all recorded inspection statuses
    recorded_statuses = {e.inspection_status.value for e in entries}
    # Verify accurate status tracking
    assert "inspected" in recorded_statuses
    assert "metadata_only" in recorded_statuses
    assert "unsupported_content_type" in recorded_statuses
    assert "unsupported_protocol" in recorded_statuses
    assert "body_too_large" in recorded_statuses
    assert "extraction_failed" in recorded_statuses
    assert "not_attempted" in recorded_statuses

    # Verify strict secret/content-free logging invariant
    for e in entries:
        dumped = json.dumps(e.model_dump())
        # Raw body content or bomb patterns must NEVER appear in logs
        assert "CORRUPTED_GARBAGE_PAYLOAD" not in dumped
        assert "BBBBBBBBBBBB" not in dumped
        assert "AAAAAAAAAAAA" not in dumped
