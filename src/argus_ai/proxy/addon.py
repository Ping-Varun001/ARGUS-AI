"""ARGUS AI — Minimal mitmproxy Proxy Adapter Addon.

Integrates mitmproxy hooks to manage request lifecycle, correlation IDs,
lifecycle logging, upstream error handling, and safe forwarding to controlled destinations.
Enforces scope filtering to prevent intercepting unrelated traffic.
"""

import json
import logging
import uuid
from typing import Any

from mitmproxy import http

from argus_ai.config import Settings, get_settings
from argus_ai.destination_simulator.app import REQUEST_ID_HEADER
from argus_ai.logging_config import set_request_id_context

logger = logging.getLogger("argus_ai.proxy")


class ArgusProxyAdapter:
    """Thin mitmproxy addon managing safe forwarding and request lifecycle."""

    def __init__(
        self,
        settings: Settings | None = None,
        intercept_hosts: list[str] | set[str] | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.request_id_header = getattr(self.settings, "request_id_header", REQUEST_ID_HEADER)
        self.session_id_header = getattr(self.settings, "session_id_header", "X-ARGUS-Session-ID")

        # Configured intercept scope
        if intercept_hosts is not None:
            self._intercept_hosts: set[str] = {h.lower() for h in intercept_hosts}
        elif self.settings.intercept_hosts:
            self._intercept_hosts = {h.lower() for h in self.settings.intercept_hosts}
        else:
            # Default scope: destination simulator host:port and localhost targets
            dest_host = self.settings.destination_host.lower()
            dest_port = str(self.settings.destination_port)
            self._intercept_hosts = {
                dest_host,
                f"{dest_host}:{dest_port}",
                "127.0.0.1",
                f"127.0.0.1:{dest_port}",
                "localhost",
                f"localhost:{dest_port}",
                "approved.corp.local",
                "restricted.corp.local",
                "prohibited.test",
                "destination.local",
            }

        # Lifecycle and observable metrics
        self.is_running: bool = False
        self._seen_request_ids: list[str] = []
        self._requests_handled: int = 0
        self._responses_forwarded: int = 0
        self._errors_handled: int = 0

    @property
    def seen_request_ids(self) -> list[str]:
        """Return a copy of all correlation IDs processed by this adapter."""
        return list(self._seen_request_ids)

    @property
    def requests_handled(self) -> int:
        """Count of requests processed within intercept scope."""
        return self._requests_handled

    @property
    def responses_forwarded(self) -> int:
        """Count of upstream responses forwarded back to clients."""
        return self._responses_forwarded

    @property
    def errors_handled(self) -> int:
        """Count of upstream errors safely handled."""
        return self._errors_handled

    def is_in_scope(self, flow: http.HTTPFlow) -> bool:
        """Check whether flow destination is within the configured intercept scope.

        Excludes unrelated traffic to prevent unintended interception.
        """
        if not flow.request:
            return False

        host = flow.request.host.lower()
        port = str(flow.request.port)
        host_port = f"{host}:{port}"

        # Match exact host or host:port
        return host in self._intercept_hosts or host_port in self._intercept_hosts

    def running(self) -> None:
        """mitmproxy lifecycle hook: proxy server is running and ready."""
        self.is_running = True
        logger.info(
            "ARGUS AI Proxy Gateway started on %s:%s [scope=%d hosts]",
            self.settings.proxy_host,
            self.settings.proxy_port,
            len(self._intercept_hosts),
        )

    def done(self) -> None:
        """mitmproxy lifecycle hook: proxy server is shutting down."""
        self.is_running = False
        logger.info(
            "ARGUS AI Proxy Gateway shutdown complete [total_handled=%d, forwarded=%d, errors=%d]",
            self._requests_handled,
            self._responses_forwarded,
            self._errors_handled,
        )

    async def request(self, flow: http.HTTPFlow) -> None:
        """mitmproxy request hook: processes incoming HTTP requests."""
        if not self.is_in_scope(flow):
            flow.metadata["argus_in_scope"] = False
            logger.debug(
                "Proxy passing through unscoped flow: %s %s",
                flow.request.method if flow.request else "UNKNOWN",
                flow.request.url if flow.request else "UNKNOWN",
            )
            return

        flow.metadata["argus_in_scope"] = True
        self._requests_handled += 1

        # Extract or generate correlation ID
        client_req_id = flow.request.headers.get(self.request_id_header)
        if client_req_id and client_req_id.strip():
            correlation_id = client_req_id.strip()
        else:
            correlation_id = f"corr-{uuid.uuid4().hex[:16]}"
            flow.request.headers[self.request_id_header] = correlation_id

        flow.metadata["argus_correlation_id"] = correlation_id
        self._seen_request_ids.append(correlation_id)
        set_request_id_context(correlation_id)

        client_peer = "unknown"
        if flow.client_conn and flow.client_conn.peername:
            client_peer = f"{flow.client_conn.peername[0]}:{flow.client_conn.peername[1]}"

        logger.info(
            "Proxy received request: %s %s [correlation_id=%s, client=%s]",
            flow.request.method,
            flow.request.url,
            correlation_id,
            client_peer,
        )

        # In Phase 10: Safe forwarding passes through to upstream destination.
        # Deep inspection, policy decision engine, and blocking hooks attach in Phase 11.

    async def response(self, flow: http.HTTPFlow) -> None:
        """mitmproxy response hook: processes responses from upstream servers."""
        if not flow.metadata.get("argus_in_scope", False):
            return

        correlation_id = flow.metadata.get("argus_correlation_id") or flow.request.headers.get(
            self.request_id_header, "unknown"
        )
        set_request_id_context(correlation_id)
        status_code = flow.response.status_code if flow.response else "none"

        logger.info(
            "Proxy forwarded response: %s %s -> %s [correlation_id=%s]",
            flow.request.method,
            flow.request.url,
            status_code,
            correlation_id,
        )
        self._responses_forwarded += 1

    async def error(self, flow: http.HTTPFlow) -> None:
        """mitmproxy error hook: handles upstream connection failures safely."""
        if not flow.metadata.get("argus_in_scope", False):
            return

        correlation_id = flow.metadata.get("argus_correlation_id") or "unknown"
        set_request_id_context(correlation_id)
        err_msg = flow.error.msg if flow.error else "Unknown upstream proxy error"

        logger.error(
            "Proxy upstream error: %s for %s %s [correlation_id=%s]",
            err_msg,
            flow.request.method if flow.request else "UNKNOWN",
            flow.request.url if flow.request else "UNKNOWN",
            correlation_id,
        )
        self._errors_handled += 1

        # Provide a structured HTTP 502 Bad Gateway response to client
        body: dict[str, Any] = {
            "error": "Bad Gateway",
            "detail": f"Upstream connection failed: {err_msg}",
            "correlation_id": correlation_id,
        }
        flow.response = http.Response.make(
            502,
            json.dumps(body).encode("utf-8"),
            {
                "Content-Type": "application/json",
                self.request_id_header: correlation_id,
            },
        )
