"""Unit tests for the ARGUS AI mitmproxy adapter addon.

Verifies:
- Lifecycle hooks (running, done).
- Correlation ID preservation and generation.
- Scope filtering (only intercepted destinations handled, unrelated traffic ignored).
- Response lifecycle logging and metrics.
- Upstream connection error handling and structured 502 Bad Gateway response generation.
"""

import json

import pytest
from mitmproxy.flow import Error
from mitmproxy.test import tflow

from argus_ai.config import Settings
from argus_ai.proxy.addon import ArgusProxyAdapter


@pytest.fixture
def default_adapter():
    """Create a fresh ArgusProxyAdapter instance with test settings."""
    cfg = Settings(
        environment="test",
        destination_host="127.0.0.1",
        destination_port=8081,
    )
    return ArgusProxyAdapter(settings=cfg)


@pytest.mark.unit
def test_addon_lifecycle_running_and_done(default_adapter):
    """Verify running and done lifecycle hooks update running state and stats."""
    assert default_adapter.is_running is False
    assert default_adapter.requests_handled == 0
    assert default_adapter.responses_forwarded == 0
    assert default_adapter.errors_handled == 0

    default_adapter.running()
    assert default_adapter.is_running is True

    default_adapter.done()
    assert default_adapter.is_running is False


@pytest.mark.unit
async def test_addon_request_preserves_existing_correlation_id(default_adapter):
    """Verify client-supplied X-ARGUS-Request-ID is preserved unchanged."""
    flow = tflow.tflow()
    flow.request.host = "127.0.0.1"
    flow.request.port = 8081
    flow.request.headers["X-ARGUS-Request-ID"] = "req-custom-client-001"

    await default_adapter.request(flow)

    assert flow.metadata.get("argus_in_scope") is True
    assert flow.metadata.get("argus_correlation_id") == "req-custom-client-001"
    assert flow.request.headers.get("X-ARGUS-Request-ID") == "req-custom-client-001"
    assert "req-custom-client-001" in default_adapter.seen_request_ids
    assert default_adapter.requests_handled == 1


@pytest.mark.unit
async def test_addon_request_generates_correlation_id_when_missing(default_adapter):
    """Verify proxy generates and tracks correlation ID when client provides none."""
    flow = tflow.tflow()
    flow.request.host = "127.0.0.1"
    flow.request.port = 8081
    if "X-ARGUS-Request-ID" in flow.request.headers:
        del flow.request.headers["X-ARGUS-Request-ID"]

    await default_adapter.request(flow)

    assert flow.metadata.get("argus_in_scope") is True
    generated_id = flow.metadata.get("argus_correlation_id")
    assert generated_id is not None
    assert generated_id.startswith("corr-")
    assert flow.request.headers.get("X-ARGUS-Request-ID") == generated_id
    assert generated_id in default_adapter.seen_request_ids
    assert default_adapter.requests_handled == 1


@pytest.mark.unit
async def test_addon_request_ignores_unrelated_traffic(default_adapter):
    """Verify unrelated external traffic is not intercepted or modified."""
    flow = tflow.tflow()
    flow.request.host = "external.unrelated.example.com"
    flow.request.port = 80
    flow.request.headers["X-ARGUS-Request-ID"] = "req-unrelated-001"

    await default_adapter.request(flow)

    assert flow.metadata.get("argus_in_scope") is False
    assert default_adapter.requests_handled == 0
    assert "req-unrelated-001" not in default_adapter.seen_request_ids


@pytest.mark.unit
async def test_addon_response_lifecycle_tracking(default_adapter):
    """Verify response hook updates forwarding metrics for in-scope flows."""
    flow = tflow.tflow()
    flow.request.host = "127.0.0.1"
    flow.request.port = 8081
    flow.request.headers["X-ARGUS-Request-ID"] = "req-resp-track-001"

    await default_adapter.request(flow)
    assert default_adapter.responses_forwarded == 0

    await default_adapter.response(flow)
    assert default_adapter.responses_forwarded == 1

    # Unscoped response should not increment counter
    unscoped_flow = tflow.tflow()
    unscoped_flow.request.host = "unrelated.domain"
    await default_adapter.request(unscoped_flow)
    await default_adapter.response(unscoped_flow)
    assert default_adapter.responses_forwarded == 1


@pytest.mark.unit
async def test_addon_error_handling_generates_502_bad_gateway(default_adapter):
    """Verify upstream connection errors return structured 502 Bad Gateway response."""
    flow = tflow.tflow()
    flow.request.host = "127.0.0.1"
    flow.request.port = 8081
    flow.request.headers["X-ARGUS-Request-ID"] = "req-error-001"

    await default_adapter.request(flow)
    flow.error = Error("Connection reset by peer")
    flow.response = None

    await default_adapter.error(flow)

    assert default_adapter.errors_handled == 1
    assert flow.response is not None
    assert flow.response.status_code == 502
    assert flow.response.headers.get("X-ARGUS-Request-ID") == "req-error-001"

    body = json.loads(flow.response.content.decode("utf-8"))
    assert body["error"] == "Bad Gateway"
    assert "Connection reset by peer" in body["detail"]
    assert body["correlation_id"] == "req-error-001"


@pytest.mark.unit
def test_addon_custom_intercept_hosts_filtering():
    """Verify custom intercept_hosts explicitly filters scope."""
    adapter = ArgusProxyAdapter(intercept_hosts=["api.special.corp", "destination.test:9000"])

    # In scope
    flow1 = tflow.tflow()
    flow1.request.host = "api.special.corp"
    flow1.request.port = 80
    assert adapter.is_in_scope(flow1) is True

    flow2 = tflow.tflow()
    flow2.request.host = "destination.test"
    flow2.request.port = 9000
    assert adapter.is_in_scope(flow2) is True

    # Out of scope
    flow3 = tflow.tflow()
    flow3.request.host = "127.0.0.1"
    flow3.request.port = 8081
    assert adapter.is_in_scope(flow3) is False
