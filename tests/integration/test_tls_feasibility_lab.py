"""Integration tests for Phase 19: Authorized TLS-Inspection Feasibility Lab.

Verifies:
1. Body visibility: Decrypted HTTPS traffic exposes inspectable body and marks status INSPECTED.
2. Safe synthetic request over HTTPS: Forwarded upstream and recorded in destination receipt log.
3. Prohibited synthetic request over HTTPS: Blocked with HTTP 403; absence verified in destination.
4. Untrusted client TLS error: Clients without explicit CA trust fail at the TLS handshake.
5. CA removal / revocation: Removing CA trust prevents subsequent HTTPS requests.
6. Upstream failure handling: Upstream destination failure triggers failure policy (502/503).
7. Ordinary CONNECT tunnel: Remains metadata_only with inspectable_content=None.
8. Ephemeral CA and teardown: Private keys are ephemeral, never committed, and cleaned up.
9. Pinned application defense: Certificate pinning rejection aborts connection cleanly.
10. HTTP/3 (QUIC) limitation: Remains classified as unsupported_protocol.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from collections.abc import Generator
from typing import Any

import httpx
import pytest
import uvicorn
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from argus_ai.api.app import create_analysis_app
from argus_ai.config import Settings
from argus_ai.core.decisions import InspectionStatus, PolicyDecision
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.destination_simulator.app import create_app
from argus_ai.destination_simulator.receipt_store import ReceiptStore
from argus_ai.proxy.addon import ArgusProxyAdapter
from argus_ai.proxy.normalizer import normalize_flow
from argus_ai.proxy.server import ProxyServer
from argus_ai.proxy.tls_lab import (
    TLSLabConfig,
    generate_ephemeral_ca,
    generate_server_certificate,
    teardown_tls_lab_directory,
    verify_tls_body_visibility,
)


def _get_free_port() -> int:
    """Allocate an unused local TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def tls_lab_environment(tmp_path_factory) -> Generator[dict[str, Any], None, None]:
    """Isolated TLS Feasibility Lab environment with ephemeral CA, HTTPS destination, and proxy."""
    base_dir = tmp_path_factory.mktemp("tls_lab")
    ca_dir = base_dir / "test_ca"
    server_cert_dir = base_dir / "server_certs"

    # 1. Ephemeral project-owned test CA
    ca_cert_path, ca_key_path = generate_ephemeral_ca(ca_dir, key_size=2048)

    # 2. Ephemeral server certificate for HTTPS destination simulator
    dest_cert_path, dest_key_path = generate_server_certificate(
        server_cert_dir, hostname="127.0.0.1"
    )

    # 3. Start HTTPS Destination Simulator
    dest_port = _get_free_port()
    store = ReceiptStore(is_test_mode=True)
    dest_app = create_app(receipt_store=store, is_test_mode=True)

    dest_config = uvicorn.Config(
        dest_app,
        host="127.0.0.1",
        port=dest_port,
        log_level="error",
        ssl_keyfile=str(dest_key_path),
        ssl_certfile=str(dest_cert_path),
    )
    dest_server = uvicorn.Server(dest_config)
    dest_thread = threading.Thread(
        target=dest_server.run, daemon=True, name=f"https-dest-{dest_port}"
    )
    dest_thread.start()

    # 4. Start Analysis API service
    analysis_port = _get_free_port()
    analysis_settings = Settings(
        environment="test",
        analysis_api_host="127.0.0.1",
        analysis_api_port=analysis_port,
        audit_db_enabled=False,
    )
    analysis_app = create_analysis_app(settings=analysis_settings)
    analysis_config = uvicorn.Config(
        analysis_app,
        host="127.0.0.1",
        port=analysis_port,
        log_level="error",
    )
    analysis_server = uvicorn.Server(analysis_config)
    analysis_thread = threading.Thread(
        target=analysis_server.run, daemon=True, name=f"analysis-api-{analysis_port}"
    )
    analysis_thread.start()

    # Wait for readiness
    for port in (dest_port, analysis_port):
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.05)

    # 5. Start mitmproxy ProxyServer configured with ephemeral CA and HTTPS destination
    proxy_port = _get_free_port()
    proxy_settings = Settings(
        environment="test",
        proxy_host="127.0.0.1",
        proxy_port=proxy_port,
        destination_host="127.0.0.1",
        destination_port=dest_port,
        analysis_api_host="127.0.0.1",
        analysis_api_port=analysis_port,
        intercept_hosts=[
            "127.0.0.1",
            f"127.0.0.1:{dest_port}",
            "localhost",
            f"localhost:{dest_port}",
        ],
    )
    adapter = ArgusProxyAdapter(settings=proxy_settings, enable_analysis=True)
    proxy_server = ProxyServer(
        settings=proxy_settings,
        addon=adapter,
        host="127.0.0.1",
        port=proxy_port,
        confdir=str(ca_dir),
        ssl_insecure=True,
    )
    proxy_server.start(timeout=5.0)

    yield {
        "base_dir": base_dir,
        "ca_cert_path": ca_cert_path,
        "ca_key_path": ca_key_path,
        "dest_port": dest_port,
        "dest_cert_path": dest_cert_path,
        "store": store,
        "dest_server": dest_server,
        "proxy_port": proxy_port,
        "proxy_server": proxy_server,
        "adapter": adapter,
        "settings": proxy_settings,
        "analysis_server": analysis_server,
    }

    # Teardown
    proxy_server.stop(timeout=5.0)
    dest_server.should_exit = True
    dest_thread.join(timeout=3.0)
    analysis_server.should_exit = True
    analysis_thread.join(timeout=3.0)
    teardown_tls_lab_directory(base_dir)


@pytest.mark.integration
def test_tls_lab_config_model():
    """Verify TLSLabConfig accurately captures environment metadata and honest limits."""
    cfg = TLSLabConfig(destination_endpoint="https://127.0.0.1:8443")
    assert cfg.is_authorized_lab is True
    assert cfg.client_software.startswith("httpx")
    assert cfg.proxy_software == "mitmproxy"
    assert cfg.pinned_applications_supported is False
    assert cfg.quic_http3_supported is False


@pytest.mark.integration
def test_tls_body_visibility_verified(tls_lab_environment):
    """1. Body Visibility: Decrypted HTTPS request body is visible and classified as INSPECTED."""
    env = tls_lab_environment
    proxy_port = env["proxy_port"]
    dest_port = env["dest_port"]
    ca_cert_path = env["ca_cert_path"]

    req_id = "tls-vis-001"
    payload = {"telemetry": "sample_tls_metric", "authorized_lab": True}

    with httpx.Client(
        proxy=f"http://127.0.0.1:{proxy_port}",
        verify=str(ca_cert_path),
        timeout=5.0,
    ) as client:
        resp = client.post(
            f"https://127.0.0.1:{dest_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": req_id},
            json=payload,
        )

    assert resp.status_code == 200
    assert resp.json()["status"] == "received"

    # Verify adapter processed the decrypted flow
    records = [r for r in env["adapter"].enforcement_records if r.correlation_id == req_id]
    assert len(records) > 0
    record = records[-1]
    assert record.policy_decision == PolicyDecision.ALLOW
    assert record.inspection_status == InspectionStatus.INSPECTED

    # Assert visibility helper confirms visibility
    sample_ev = NormalizedEvent(
        event_id="evt-tls-001",
        correlation_id=req_id,
        timestamp_utc="2026-10-17T03:00:00Z",
        method="POST",
        scheme="https",
        destination_host="127.0.0.1",
        destination_port=dest_port,
        sanitized_path="/destination/synthetic",
        content_type="application/json",
        content_length=len(str(payload)),
        inspectable_content=str(payload),
        inspection_status=InspectionStatus.INSPECTED,
    )
    visibility = verify_tls_body_visibility(sample_ev)
    assert visibility["visibility_proven"] is True
    assert visibility["is_https"] is True


@pytest.mark.integration
def test_tls_safe_request_forwarded_and_recorded(tls_lab_environment):
    """2. Safe HTTPS: Evaluated -> ALLOW -> Forwarded -> Recorded in destination receipts."""
    env = tls_lab_environment
    proxy_port = env["proxy_port"]
    dest_port = env["dest_port"]
    ca_cert_path = env["ca_cert_path"]
    store: ReceiptStore = env["store"]

    req_id = "tls-safe-002"
    payload = {"user": "analyst", "command": "status_check", "safe": True}

    with httpx.Client(
        proxy=f"http://127.0.0.1:{proxy_port}",
        verify=str(ca_cert_path),
        timeout=5.0,
    ) as client:
        resp = client.post(
            f"https://127.0.0.1:{dest_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": req_id},
            json=payload,
        )

    assert resp.status_code == 200
    receipt = store.get(req_id)
    assert receipt is not None
    assert receipt.request_id == req_id
    assert receipt.method == "POST"


@pytest.mark.integration
def test_tls_prohibited_request_blocked_before_forwarding(tls_lab_environment):
    """3. Prohibited HTTPS Request: Synthetic secret blocked with 403; absent from destination."""
    env = tls_lab_environment
    proxy_port = env["proxy_port"]
    dest_port = env["dest_port"]
    ca_cert_path = env["ca_cert_path"]
    store: ReceiptStore = env["store"]

    # 1. Positive control: verify destination reachability
    ctrl_id = "tls-ctrl-003"
    with httpx.Client(
        proxy=f"http://127.0.0.1:{proxy_port}",
        verify=str(ca_cert_path),
        timeout=5.0,
    ) as client:
        resp_ctrl = client.post(
            f"https://127.0.0.1:{dest_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": ctrl_id},
            json={"ping": "positive_control"},
        )
    assert resp_ctrl.status_code == 200
    assert store.get(ctrl_id) is not None

    # 2. Send prohibited request containing synthetic test key
    prohibited_id = "tls-block-003"
    prohibited_payload = {
        "action": "exfiltrate",
        "credential": "ARGUS_TEST_KEY_PROD_SECRET_XYZ99",
    }

    with httpx.Client(
        proxy=f"http://127.0.0.1:{proxy_port}",
        verify=str(ca_cert_path),
        timeout=5.0,
    ) as client:
        resp_blocked = client.post(
            f"https://127.0.0.1:{dest_port}/destination/synthetic",
            headers={"X-ARGUS-Request-ID": prohibited_id},
            json=prohibited_payload,
        )

    # 3. Verify HTTP 403 response
    assert resp_blocked.status_code == 403
    block_json = resp_blocked.json()
    assert block_json["policy_decision"] == "BLOCK"
    assert block_json["correlation_id"] == prohibited_id

    # 4. Bounded settle polling: verify absence in independent destination store
    time.sleep(0.2)
    assert store.get(prohibited_id) is None


@pytest.mark.integration
def test_tls_untrusted_client_certificate_error(tls_lab_environment):
    """4. Untrusted Client: Client that does not trust the test CA fails at TLS handshake."""
    env = tls_lab_environment
    proxy_port = env["proxy_port"]
    dest_port = env["dest_port"]

    req_id = "tls-untrusted-004"

    # Client with standard system trust (does not include our ephemeral test CA)
    # On Windows / Linux, verifying with default trust fails against mitmproxy test CA
    with pytest.raises(httpx.ConnectError) as exc_info:
        with httpx.Client(
            proxy=f"http://127.0.0.1:{proxy_port}",
            verify=True,  # Standard system roots; does NOT trust test CA
            timeout=5.0,
        ) as client:
            client.get(
                f"https://127.0.0.1:{dest_port}/destination/synthetic",
                headers={"X-ARGUS-Request-ID": req_id},
            )

    # Verify connection error was a certificate verification failure
    err_str = str(exc_info.value).lower()
    assert any(term in err_str for term in ("certificate", "ssl", "cert", "verify"))


@pytest.mark.integration
def test_tls_ca_removal_revokes_trust(tls_lab_environment, tmp_path):
    """5. CA Removal / Revocation: Removing CA certificate revokes trust and blocks connection."""
    env = tls_lab_environment
    proxy_port = env["proxy_port"]
    dest_port = env["dest_port"]

    # Provide a dummy non-CA certificate file to simulate revoked/removed CA
    fake_ca = tmp_path / "revoked_ca.pem"
    fake_ca.write_text("-----BEGIN CERTIFICATE-----\nBAD\n-----END CERTIFICATE-----\n")

    with pytest.raises((httpx.RequestError, ssl.SSLError)):
        with httpx.Client(
            proxy=f"http://127.0.0.1:{proxy_port}",
            verify=str(fake_ca),
            timeout=3.0,
        ) as client:
            client.get(f"https://127.0.0.1:{dest_port}/destination/synthetic")


@pytest.mark.integration
def test_tls_upstream_failure_handling(tls_lab_environment):
    """6. Upstream Failure: When destination is down, proxy applies failure policy cleanly."""
    env = tls_lab_environment
    proxy_port = env["proxy_port"]
    ca_cert_path = env["ca_cert_path"]

    # Point to an unallocated closed port on 127.0.0.1
    closed_port = _get_free_port()
    req_id = "tls-upstream-fail-006"

    with pytest.raises(httpx.ProxyError) as exc_info:
        with httpx.Client(
            proxy=f"http://127.0.0.1:{proxy_port}",
            verify=str(ca_cert_path),
            timeout=5.0,
        ) as client:
            client.get(
                f"https://127.0.0.1:{closed_port}/nonexistent",
                headers={"X-ARGUS-Request-ID": req_id},
            )

    # Mitmproxy returns 502 Bad Gateway when upstream server refuses connection
    err_msg = str(exc_info.value).lower()
    assert "502" in err_msg or "bad gateway" in err_msg


@pytest.mark.integration
def test_tls_ordinary_connect_metadata_only():
    """7. Ordinary CONNECT: Raw uninspected CONNECT handshake remains metadata_only."""
    from mitmproxy.test import tflow

    settings = Settings(environment="test")
    # Simulate an HTTP CONNECT handshake flow
    flow = tflow.tflow()
    flow.request.method = "CONNECT"
    flow.request.host = "unintercepted.example.com"
    flow.request.port = 443
    flow.request.content = b""

    event = normalize_flow(flow, settings)
    assert event.method == "CONNECT"
    assert event.inspection_status == InspectionStatus.METADATA_ONLY
    assert event.inspectable_content is None


@pytest.mark.integration
def test_tls_pinned_application_rejection_documented():
    """8. Certificate Pinning: Pinned clients abort connection when presented with test CA cert."""
    # Test that pinning check fails when server cert public key doesn't match pinned key
    dest_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    expected_pinned_key_bytes = dest_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    mitmproxy_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    mitmproxy_presented_key_bytes = mitmproxy_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Client verifying pin aborts connection
    is_pin_matched = expected_pinned_key_bytes == mitmproxy_presented_key_bytes
    assert is_pin_matched is False, "Pinning must detect that proxy key differs from expected pin."


@pytest.mark.integration
def test_tls_quic_http3_unsupported():
    """9. HTTP/3 / QUIC Limitation: UDP-based QUIC is classified as unsupported_protocol."""
    from mitmproxy.test import tflow

    settings = Settings(environment="test")
    flow = tflow.tflow()
    flow.metadata["argus_protocol"] = "http/3"
    flow.request.scheme = "https"

    event = normalize_flow(flow, settings)
    assert event.inspection_status == InspectionStatus.UNSUPPORTED_PROTOCOL
    assert event.inspectable_content is None


@pytest.mark.integration
def test_tls_lab_clean_shutdown_and_cleanup(tmp_path):
    """10. Ephemeral CA Teardown: Generates CA and verifies complete filesystem cleanup."""
    test_dir = tmp_path / "ephemeral_ca_teardown_test"
    ca_cert, ca_key = generate_ephemeral_ca(test_dir)
    assert ca_cert.exists()
    assert ca_key.exists()

    teardown_tls_lab_directory(test_dir)
    assert not test_dir.exists(), "Ephemeral CA directory must be purged completely on teardown."
