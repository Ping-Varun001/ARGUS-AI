"""Integration tests for web application -> live mitmproxy gateway flow.

Verifies:
1. Direct gateway health checks and direct browser visits to proxy port do not self-loop.
2. /api/v1/gateway/health reports live mitmproxy & destination availability accurately.
3. /api/v1/gateway/submit routes real-time web input through mitmproxy (no bypass):
   - Safe payload -> 200 ALLOW -> forwarded -> destination receipt received.
   - Secret leak -> 403 BLOCK -> POL-MAND-SEC-001 -> destination receipt confirmed absent.
   - Prohibited simulated host -> 403 BLOCK -> confirmed absent.
   - Restricted simulated host with warning -> 200 WARN -> forwarded_with_warning -> received.
4. /api/v1/gateway/submit-file inspects base64 file uploads as multipart through mitmproxy.
5. Gateway outage returns 503 without silently bypassing to destination.
6. SSRF/invalid target validation rejects invalid hosts or paths.
"""

import base64
import socket
import threading
import time
from collections.abc import Generator
from pathlib import Path

import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from argus_ai.api.app import create_analysis_app
from argus_ai.config import Settings
from argus_ai.destination_simulator.app import create_app as create_dest_app
from argus_ai.destination_simulator.receipt_store import ReceiptStore
from argus_ai.proxy.addon import ArgusProxyAdapter
from argus_ai.proxy.enforcement_logger import EnforcementLogger
from argus_ai.proxy.server import ProxyServer

TEST_API_KEY = "test-web-gateway-api-key-123"


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(f"Port 127.0.0.1:{port} did not open in {timeout}s")


@pytest.fixture(scope="module")
def web_gateway_env(tmp_path_factory: pytest.TempPathFactory) -> Generator[dict, None, None]:
    """Start live Destination Simulator, Analysis API, and mitmproxy Gateway."""
    tmp_dir: Path = tmp_path_factory.mktemp("web_gw")
    dest_port = _get_free_port()
    api_port = _get_free_port()
    proxy_port = _get_free_port()

    dest_store = ReceiptStore(is_test_mode=True)
    dest_app = create_dest_app(receipt_store=dest_store, is_test_mode=True)
    dest_server = uvicorn.Server(
        uvicorn.Config(dest_app, host="127.0.0.1", port=dest_port, log_level="error")
    )
    dest_thread = threading.Thread(target=dest_server.run, daemon=True)
    dest_thread.start()
    _wait_for_port(dest_port)

    settings = Settings(
        environment="test",
        api_key=TEST_API_KEY,
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=api_port,
        failure_policy="fail_closed",
        analysis_api_enabled=True,
        audit_db_enabled=False,
        enforcement_log_path=str(tmp_dir / "enforcement.jsonl"),
        intercept_hosts=[
            "127.0.0.1",
            f"127.0.0.1:{dest_port}",
            "localhost",
            f"localhost:{dest_port}",
            "approved.corp.local",
            "restricted.corp.local",
            "prohibited.test",
        ],
    )

    api_app = create_analysis_app(settings=settings)
    api_server = uvicorn.Server(
        uvicorn.Config(api_app, host="127.0.0.1", port=api_port, log_level="error")
    )
    api_thread = threading.Thread(target=api_server.run, daemon=True)
    api_thread.start()
    _wait_for_port(api_port)

    adapter = ArgusProxyAdapter(
        settings=settings,
        enable_analysis=True,
        enforcement_logger=EnforcementLogger(log_path=tmp_dir / "enforcement.jsonl"),
        listen_port=proxy_port,
    )
    proxy_server = ProxyServer(
        settings=settings,
        addon=adapter,
        host="127.0.0.1",
        port=proxy_port,
    )
    proxy_server.start(timeout=10.0)

    yield {
        "api_url": f"http://127.0.0.1:{api_port}",
        "proxy_url": f"http://127.0.0.1:{proxy_port}",
        "dest_url": f"http://127.0.0.1:{dest_port}",
        "proxy_port": proxy_port,
        "dest_port": dest_port,
        "adapter": adapter,
        "dest_store": dest_store,
    }

    proxy_server.stop(timeout=5.0)
    api_server.should_exit = True
    dest_server.should_exit = True
    api_thread.join(timeout=3.0)
    dest_thread.join(timeout=3.0)


@pytest.mark.integration
def test_direct_gateway_health_and_portal_do_not_loop(web_gateway_env: dict):
    """Direct HTTP hits to proxy port return gateway health or forward to portal without looping."""
    proxy_url = web_gateway_env["proxy_url"]
    with httpx.Client(timeout=5.0) as client:
        health_resp = client.get(f"{proxy_url}/gateway/health")
        assert health_resp.status_code == 200
        health_data = health_resp.json()
        assert health_data["status"] == "healthy"
        assert health_data["service"] == "mitmproxy_gateway"
        assert health_data["listen_port"] == web_gateway_env["proxy_port"]

        portal_resp = client.get(f"{proxy_url}/portal")
        assert portal_resp.status_code == 200
        assert "ARGUS AI Employee Activity Portal" in portal_resp.text


@pytest.mark.integration
def test_gateway_health_endpoint_reports_online(web_gateway_env: dict):
    """Analysis API /api/v1/gateway/health confirms live mitmproxy & destination availability."""
    with httpx.Client(timeout=5.0) as client:
        resp = client.get(f"{web_gateway_env['api_url']}/api/v1/gateway/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["gateway_available"] is True
    assert data["destination_available"] is True
    assert data["gateway_port"] == web_gateway_env["proxy_port"]


@pytest.mark.integration
def test_web_submit_safe_activity_routes_through_mitmproxy(web_gateway_env: dict):
    """Safe user activity submitted from web app transits mitmproxy and reaches destination."""
    adapter: ArgusProxyAdapter = web_gateway_env["adapter"]
    req_id = "web-int-safe-001"

    with httpx.Client(timeout=10.0) as client:
        resp = client.post(
            f"{web_gateway_env['api_url']}/api/v1/gateway/submit",
            json={
                "request_id": req_id,
                "session_id": "sess-web-test-01",
                "destination_host": "127.0.0.1",
                "payload": '{"employee": "Alex", "note": "Weekly engineering update"}',
            },
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["correlation_id"] == req_id
    assert data["proxy_http_status"] == 200
    assert data["policy_decision"] == "ALLOW"
    assert data["enforcement_status"] == "forwarded"
    assert data["destination_receipt_status"] == "received"
    assert data["destination_receipt_sha256"] is not None
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_web_submit_secret_blocked_before_destination(web_gateway_env: dict):
    """Secret leak submitted from web app is blocked by mitmproxy with confirmed absence."""
    adapter: ArgusProxyAdapter = web_gateway_env["adapter"]
    req_id = "web-int-block-002"

    with httpx.Client(timeout=10.0) as client:
        resp = client.post(
            f"{web_gateway_env['api_url']}/api/v1/gateway/submit",
            json={
                "request_id": req_id,
                "session_id": "sess-web-test-01",
                "destination_host": "127.0.0.1",
                "payload": '{"api_key": "ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef"}',
            },
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["correlation_id"] == req_id
    assert data["proxy_http_status"] == 403
    assert data["policy_decision"] == "BLOCK"
    assert data["enforcement_status"] == "blocked"
    assert "POL-MAND-SEC-001" in data["matched_rule_ids"]
    assert data["destination_receipt_status"] == "confirmed_absent"
    assert req_id in adapter.seen_request_ids


@pytest.mark.integration
def test_web_submit_simulated_prohibited_and_restricted_hosts(web_gateway_env: dict):
    """Simulated enterprise hosts are enforced and routed cleanly through mitmproxy."""
    with httpx.Client(timeout=10.0) as client:
        prohib_resp = client.post(
            f"{web_gateway_env['api_url']}/api/v1/gateway/submit",
            json={
                "request_id": "web-int-prohib-003",
                "destination_host": "prohibited.test",
                "payload": '{"note": "benign text to prohibited host"}',
            },
        )
        assert prohib_resp.status_code == 200
        prohib_data = prohib_resp.json()
        assert prohib_data["proxy_http_status"] == 403
        assert prohib_data["policy_decision"] == "BLOCK"
        assert "POL-MAND-PROHIB-001" in prohib_data["matched_rule_ids"]
        assert prohib_data["destination_receipt_status"] == "confirmed_absent"

        warn_resp = client.post(
            f"{web_gateway_env['api_url']}/api/v1/gateway/submit",
            json={
                "request_id": "web-int-warn-004",
                "destination_host": "restricted.corp.local",
                "payload": '{"marker": "TEST_POLICY_TRIGGER_WARN", "msg": "check"}',
            },
        )
        assert warn_resp.status_code == 200
        warn_data = warn_resp.json()
        assert warn_data["proxy_http_status"] == 200
        assert warn_data["policy_decision"] == "WARN"
        assert warn_data["enforcement_status"] == "forwarded_with_warning"
        assert warn_data["warning_header"] is not None
        assert warn_data["destination_receipt_status"] == "received"


@pytest.mark.integration
def test_web_submit_file_upload_enforced_through_gateway(web_gateway_env: dict):
    """Base64 file submission is dispatched as multipart/form-data through mitmproxy."""
    req_id = "web-int-file-005"
    secret_txt = base64.b64encode(
        b"Deployment key: ARGUS_TEST_KEY_1234567890abcdef1234567890abcdef"
    ).decode("ascii")

    with httpx.Client(timeout=10.0) as client:
        resp = client.post(
            f"{web_gateway_env['api_url']}/api/v1/gateway/submit-file",
            json={
                "request_id": req_id,
                "destination_host": "127.0.0.1",
                "filename": "config.txt",
                "file_mime_type": "text/plain",
                "content_base64": secret_txt,
            },
        )

    assert resp.status_code == 200
    data = resp.json()
    assert data["proxy_http_status"] == 403
    assert data["policy_decision"] == "BLOCK"
    assert data["destination_receipt_status"] == "confirmed_absent"


@pytest.mark.integration
def test_web_submit_when_gateway_down_returns_503_and_rejects_ssrf():
    """Offline gateway returns 503 instead of bypassing; invalid targets return 400."""
    dead_proxy_port = _get_free_port()
    dead_dest_port = _get_free_port()
    settings = Settings(
        environment="test",
        api_key=TEST_API_KEY,
        proxy_host="127.0.0.1",
        proxy_port=dead_proxy_port,
        destination_host="127.0.0.1",
        destination_port=dead_dest_port,
        audit_db_enabled=False,
    )
    app = create_analysis_app(settings=settings)
    client = TestClient(app)

    health_resp = client.get("/api/v1/gateway/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["gateway_available"] is False

    submit_resp = client.post(
        "/api/v1/gateway/submit",
        json={
            "destination_host": "127.0.0.1",
            "payload": '{"msg": "hello"}',
        },
    )
    assert submit_resp.status_code == 503
    assert "unavailable" in submit_resp.json()["detail"].lower()

    bad_host = client.post(
        "/api/v1/gateway/submit",
        json={
            "destination_host": "evil.com@127.0.0.1",
            "payload": "test",
        },
    )
    assert bad_host.status_code == 400

    bad_path = client.post(
        "/api/v1/gateway/submit",
        json={
            "destination_host": "127.0.0.1",
            "path": "/api/v1/admin/reset",
            "payload": "test",
        },
    )
    assert bad_path.status_code == 400
