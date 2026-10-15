"""Integration tests for the ARGUS AI Minimal mitmproxy Adapter (Phase 10).

Verifies:
1. Safe request passes through proxy and appears in destination receipts.
2. Request ID passes through unchanged without adding a second copy.
3. Correlation IDs appear in sanitized lifecycle logs.
4. Clean proxy startup and shutdown.
5. Bypass detection: verifies request transit through proxy (destination receipt
   alone is insufficient; proxy log entry is required).
6. Upstream error handling: returns structured 502 Bad Gateway when upstream is down.
7. Unrelated traffic is not intercepted.
8. No sensitive headers, tokens, or cookies leaked in proxy logs.
"""

import logging
import socket
import threading
import time
from collections.abc import Generator

import httpx
import pytest
import uvicorn

from argus_ai.config import Settings
from argus_ai.destination_simulator.app import create_app
from argus_ai.destination_simulator.receipt_store import ReceiptStore
from argus_ai.logging_config import RedactionFilter, RequestIdFilter
from argus_ai.proxy.addon import ArgusProxyAdapter
from argus_ai.proxy.server import ProxyServer


def _get_free_port() -> int:
    """Allocate an unused local TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def destination_simulator() -> Generator[tuple[ReceiptStore, int], None, None]:
    """Start the Destination Simulator on a dedicated port in a daemon thread."""
    dest_port = _get_free_port()
    store = ReceiptStore(is_test_mode=True)
    app = create_app(receipt_store=store, is_test_mode=True)

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=dest_port,
        log_level="error",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(
        target=server.run,
        daemon=True,
        name=f"dest-sim-{dest_port}",
    )
    thread.start()

    # Wait for server readiness
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", dest_port), timeout=0.1):
                break
        except OSError:
            time.sleep(0.05)

    yield store, dest_port

    server.should_exit = True
    thread.join(timeout=3.0)


@pytest.fixture
def proxy_gateway(
    destination_simulator: tuple[ReceiptStore, int],
) -> Generator[tuple[ProxyServer, ArgusProxyAdapter, int], None, None]:
    """Start the mitmproxy ProxyServer pointing to the Destination Simulator."""
    _, dest_port = destination_simulator
    proxy_port = _get_free_port()

    settings = Settings(
        environment="test",
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        intercept_hosts=[
            "127.0.0.1",
            f"127.0.0.1:{dest_port}",
            "localhost",
            f"localhost:{dest_port}",
        ],
    )
    adapter = ArgusProxyAdapter(settings=settings)
    server = ProxyServer(
        settings=settings,
        addon=adapter,
        host="127.0.0.1",
        port=proxy_port,
    )
    server.start(timeout=5.0)

    yield server, adapter, proxy_port

    server.stop(timeout=5.0)


@pytest.mark.integration
def test_safe_request_forwarded_and_appears_in_destination_receipts(
    destination_simulator: tuple[ReceiptStore, int],
    proxy_gateway: tuple[ProxyServer, ArgusProxyAdapter, int],
):
    """1. Safe request passes through proxy and appears in destination receipts."""
    store, dest_port = destination_simulator
    _, adapter, proxy_port = proxy_gateway

    req_id = "test-phase10-safe-001"
    payload = {"message": "Safe test message through proxy", "status": "nominal"}

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            f"http://127.0.0.1:{dest_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": req_id},
            json=payload,
        )

    # 1. Verify proxy forwarded the response successfully
    assert resp.status_code == 200
    resp_data = resp.json()
    assert resp_data["status"] == "received"
    assert resp_data["request_id"] == req_id

    # 2. Verify independent destination receipt store records the request
    receipt = store.get(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id
    assert receipt.method == "POST"
    assert receipt.path == "/destination/synthetic"
    assert receipt.payload_size_bytes == resp_data["payload_size_bytes"]

    # 3. Verify correlation ID transited proxy
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_proxy_passes_request_id_unchanged_no_second_copy(
    destination_simulator: tuple[ReceiptStore, int],
    proxy_gateway: tuple[ProxyServer, ArgusProxyAdapter, int],
):
    """2. Proxy passes client request ID through unchanged without altering or adding copy."""
    store, dest_port = destination_simulator
    _, adapter, proxy_port = proxy_gateway

    req_id = "test-phase10-exact-id-999"

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            f"http://127.0.0.1:{dest_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": req_id},
            json={"data": "exact ID pass-through test"},
        )

    assert resp.status_code == 200
    receipt = store.get(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id
    # Ensure receipt store recorded exact header value
    assert receipt.headers.get("x-argus-request-id") == req_id
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_proxy_lifecycle_start_and_stop_cleanly():
    """3. Proxy service starts and stops cleanly with no hanging resources."""
    test_port = _get_free_port()
    server = ProxyServer(host="127.0.0.1", port=test_port)

    assert server.is_running is False
    with server:
        assert server.is_running is True
        # Verify socket can be connected
        with socket.create_connection(("127.0.0.1", test_port), timeout=1.0) as s:
            assert s is not None

    assert server.is_running is False
    assert server.thread is not None
    assert not server.thread.is_alive()


@pytest.mark.integration
def test_bypass_detection_requires_proxy_log_entry(
    destination_simulator: tuple[ReceiptStore, int],
    proxy_gateway: tuple[ProxyServer, ArgusProxyAdapter, int],
):
    """4. Bypass detection: prove distinction between proxied vs bypassed traffic."""
    store, dest_port = destination_simulator
    _, adapter, proxy_port = proxy_gateway

    proxied_id = "test-phase10-proxied-entry"
    bypassed_id = "test-phase10-bypassed-entry"

    # Request 1: Explicitly through proxy
    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp1 = client.post(
            f"http://127.0.0.1:{dest_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": proxied_id},
            json={"test": "through proxy"},
        )
    assert resp1.status_code == 200
    assert proxied_id in adapter.seen_request_ids
    assert store.get(proxied_id) is not None

    # Request 2: Direct to destination bypassing proxy
    with httpx.Client(timeout=5.0) as client:
        resp2 = client.post(
            f"http://127.0.0.1:{dest_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": bypassed_id},
            json={"test": "direct bypass"},
        )
    assert resp2.status_code == 200
    assert store.get(bypassed_id) is not None

    # CRITICAL: Bypassed request MUST NOT appear in proxy seen_request_ids
    assert bypassed_id not in adapter.seen_request_ids


@pytest.mark.integration
def test_unrelated_traffic_not_intercepted(
    destination_simulator: tuple[ReceiptStore, int],
    proxy_gateway: tuple[ProxyServer, ArgusProxyAdapter, int],
):
    """5. Do not intercept unrelated traffic outside configured scope."""
    _, adapter, proxy_port = proxy_gateway

    unrelated_req_id = "test-phase10-unrelated-traffic"

    # Destination on a port outside intercept scope
    unscoped_port = _get_free_port()

    # Manually pass flow to adapter to verify scope logic
    from mitmproxy.test import tflow

    flow = tflow.tflow()
    flow.request.host = "unrelated-domain.test"
    flow.request.port = unscoped_port
    flow.request.headers["X-ARGUS-Request-ID"] = unrelated_req_id

    assert adapter.is_in_scope(flow) is False
    assert unrelated_req_id not in adapter.seen_request_ids


@pytest.mark.integration
def test_upstream_error_handling_structured_502(
    proxy_gateway: tuple[ProxyServer, ArgusProxyAdapter, int],
):
    """6. Upstream connection failure returns structured 502 Bad Gateway."""
    _, adapter, proxy_port = proxy_gateway

    dead_port = _get_free_port()
    error_req_id = "test-phase10-upstream-fail"

    initial_errors = adapter.errors_handled

    with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
        resp = client.post(
            f"http://127.0.0.1:{dead_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": error_req_id},
            json={"msg": "destination is not running"},
        )

    assert resp.status_code == 502
    assert adapter.errors_handled > initial_errors
    assert "502 Bad Gateway" in resp.text
    assert "refused" in resp.text or "Upstream" in resp.text


@pytest.mark.integration
def test_no_sensitive_headers_or_tokens_logged(
    destination_simulator: tuple[ReceiptStore, int],
    proxy_gateway: tuple[ProxyServer, ArgusProxyAdapter, int],
    caplog: pytest.LogCaptureFixture,
):
    """7. Sensitive credentials/tokens in traffic are never leaked into proxy logs."""
    _, dest_port = destination_simulator
    _, _, proxy_port = proxy_gateway

    # Configure root logger with RedactionFilter and RequestIdFilter
    proxy_logger = logging.getLogger("argus_ai.proxy")
    proxy_logger.addFilter(RedactionFilter())
    proxy_logger.addFilter(RequestIdFilter())

    req_id = "test-phase10-privacy-auth-001"
    secret_token = "secret-bearer-token-xyz-123456"
    secret_cookie = "session_id=super-secret-cookie-789"

    with caplog.at_level(logging.INFO, logger="argus_ai.proxy"):
        with httpx.Client(proxy=f"http://127.0.0.1:{proxy_port}", timeout=5.0) as client:
            resp = client.post(
                f"http://127.0.0.1:{dest_port}/destination/synthetic",
                headers={
                    "X-ARGUS-Request-ID": req_id,
                    "Authorization": f"Bearer {secret_token}",
                    "Cookie": secret_cookie,
                },
                json={"sample": "data with credentials"},
            )

    assert resp.status_code == 200

    # Verify captured logs
    for record in caplog.records:
        log_text = record.getMessage()
        assert secret_token not in log_text
        assert "super-secret-cookie-789" not in log_text

    # Log text should contain correlation ID
    matching_logs = [r.getMessage() for r in caplog.records if req_id in r.getMessage()]
    assert len(matching_logs) > 0
