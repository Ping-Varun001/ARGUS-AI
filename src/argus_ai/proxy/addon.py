"""ARGUS AI — mitmproxy Proxy Adapter Addon with Policy Enforcement (Phase 11).

Integrates mitmproxy hooks to:
1. Normalize supported request metadata and enforce body-size caps.
2. Call the Analysis API asynchronously with pre-shared secrets and strict timeouts.
3. Enforce deterministic policy decisions:
   - ALLOW: Safe forwarding to destination.
   - BLOCK: Refusal before upstream connection (HTTP 403 Forbidden).
   - WARN: Forwarded with warning (X-ARGUS-Warning header + metadata flag).
   - ESCALATE: Held before upstream connection (HTTP 403 Forbidden held for review).
4. Apply explicit fail-closed or fail-open failure policy on outages, timeouts,
   schema errors, auth failures, or internal proxy faults.
5. Write sanitized, append-only JSONL enforcement audit log entries.
"""

import asyncio
import json
import logging
from typing import Any

import httpx
from mitmproxy import http
from pydantic import ValidationError

from argus_ai.config import API_KEY_HEADER, Settings, get_settings
from argus_ai.core.decisions import EnforcementStatus, InspectionStatus, PolicyDecision
from argus_ai.core.normalized_event import NormalizedEvent
from argus_ai.core.policy_types import AnalysisResponse
from argus_ai.destination_simulator.app import REQUEST_ID_HEADER
from argus_ai.logging_config import set_request_id_context
from argus_ai.proxy.enforcement_logger import EnforcementLogEntry, EnforcementLogger
from argus_ai.proxy.normalizer import event_to_api_payload, normalize_flow

logger = logging.getLogger("argus_ai.proxy")


class ArgusProxyAdapter:
    """mitmproxy addon managing request lifecycle, analysis, and policy enforcement."""

    def __init__(
        self,
        settings: Settings | None = None,
        intercept_hosts: list[str] | set[str] | None = None,
        enable_analysis: bool | None = None,
        analysis_client: httpx.AsyncClient | None = None,
        enforcement_logger: EnforcementLogger | None = None,
        listen_port: int | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._listen_port = listen_port if listen_port is not None else self.settings.proxy_port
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

        # Analysis and Enforcement Configuration
        if enable_analysis is not None:
            self.enable_analysis: bool = enable_analysis
        else:
            self.enable_analysis = getattr(self.settings, "analysis_api_enabled", False)

        self._analysis_client = analysis_client
        self._internal_analysis_client: httpx.AsyncClient | None = None

        log_path = getattr(self.settings, "enforcement_log_path", "data/enforcement.jsonl")
        self.enforcement_logger = enforcement_logger or EnforcementLogger(log_path=log_path)
        if self.enforcement_logger.audit_service is None and getattr(
            self.settings, "audit_db_enabled", True
        ):
            from argus_ai.db.audit_service import AuditService

            self.enforcement_logger.audit_service = AuditService(settings=self.settings)

        # Lifecycle and observable metrics
        self.is_running: bool = False
        self._seen_request_ids: list[str] = []
        self._requests_handled: int = 0
        self._responses_forwarded: int = 0
        self._errors_handled: int = 0
        self._requests_blocked: int = 0
        self._requests_escalated: int = 0
        self._requests_warned: int = 0
        self._failure_policy_applied_count: int = 0
        self._enforcement_records: list[EnforcementLogEntry] = []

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

    @property
    def requests_blocked(self) -> int:
        """Count of requests blocked before forwarding."""
        return self._requests_blocked

    @property
    def requests_escalated(self) -> int:
        """Count of requests held/escalated before forwarding."""
        return self._requests_escalated

    @property
    def requests_warned(self) -> int:
        """Count of requests forwarded with advisory warning."""
        return self._requests_warned

    @property
    def failure_policy_applied_count(self) -> int:
        """Count of decisions governed by fail-closed/open failure policy."""
        return self._failure_policy_applied_count

    @property
    def enforcement_records(self) -> list[EnforcementLogEntry]:
        """Return a copy of all enforcement records generated in memory."""
        return list(self._enforcement_records)

    def is_in_scope(self, flow: http.HTTPFlow) -> bool:
        """Check whether flow destination is within the configured intercept scope.

        Excludes unrelated traffic to prevent unintended interception.
        """
        if not flow.request:
            return False

        if flow.request.headers.get("X-ARGUS-Route-Simulator", "").lower() == "true":
            return True

        host = flow.request.host.lower()
        port = str(flow.request.port)
        host_port = f"{host}:{port}"

        return host in self._intercept_hosts or host_port in self._intercept_hosts

    def _handle_direct_gateway_request(self, flow: http.HTTPFlow) -> bool:
        """Prevent proxy self-loops when a browser hits the gateway port directly.

        Returns True if the response was handled directly (e.g., /gateway/health).
        Otherwise rewrites self-targeting requests to the configured destination
        so they still traverse the full inspection and enforcement pipeline.
        """
        if not flow.request or flow.request.method == "CONNECT":
            return False

        host = (flow.request.host or "").lower()
        if host not in ("127.0.0.1", "localhost"):
            return False

        if flow.request.port != self._listen_port:
            return False

        if self._listen_port == self.settings.destination_port:
            return False

        clean_path = (flow.request.path or "/").split("?")[0]
        if clean_path in ("/health", "/gateway/health"):
            flow.metadata["argus_in_scope"] = False
            body = {
                "status": "healthy",
                "service": "mitmproxy_gateway",
                "listen_port": self._listen_port,
                "analysis_enabled": self.enable_analysis,
                "failure_policy": self.settings.failure_policy,
            }
            flow.response = http.Response.make(
                200,
                json.dumps(body).encode("utf-8"),
                {
                    "Content-Type": "application/json",
                    "Access-Control-Allow-Origin": "*",
                },
            )
            return True

        # Route direct gateway visits (e.g. http://127.0.0.1:8082/ or /portal)
        # to the controlled destination simulator instead of looping back to self.
        flow.request.host = self.settings.destination_host
        flow.request.port = self.settings.destination_port
        if clean_path == "/":
            flow.request.path = "/portal"
        return False

    def running(self) -> None:
        """mitmproxy lifecycle hook: proxy server is running and ready."""
        self.is_running = True
        try:
            import mitmproxy.ctx

            opts = getattr(mitmproxy.ctx, "options", None)
            ctx_port = getattr(opts, "listen_port", None)
            if isinstance(ctx_port, int) and ctx_port > 0:
                self._listen_port = ctx_port
        except Exception:
            pass
        logger.info(
            "ARGUS AI Proxy Gateway started on %s:%s [scope=%d hosts, analysis_enabled=%s]",
            self.settings.proxy_host,
            self._listen_port,
            len(self._intercept_hosts),
            self.enable_analysis,
        )

    def done(self) -> None:
        """mitmproxy lifecycle hook: proxy server is shutting down."""
        self.is_running = False
        if self._internal_analysis_client is not None:
            try:
                try:
                    loop = asyncio.get_running_loop()
                    loop.create_task(self._internal_analysis_client.aclose())
                except RuntimeError:
                    asyncio.run(self._internal_analysis_client.aclose())
            except Exception:
                pass
            self._internal_analysis_client = None

        logger.info(
            "ARGUS AI Proxy Gateway shutdown complete [handled=%d, forwarded=%d, "
            "blocked=%d, escalated=%d, warned=%d, errors=%d, failure_policy=%d]",
            self._requests_handled,
            self._responses_forwarded,
            self._requests_blocked,
            self._requests_escalated,
            self._requests_warned,
            self._errors_handled,
            self._failure_policy_applied_count,
        )

    async def _call_analysis_api(self, event: NormalizedEvent) -> AnalysisResponse:
        """Call the FastAPI analysis service asynchronously."""
        client = self._analysis_client or self._internal_analysis_client
        if client is None:
            client = httpx.AsyncClient(
                base_url=(
                    f"http://{self.settings.analysis_api_host}:{self.settings.analysis_api_port}"
                ),
                timeout=httpx.Timeout(self.settings.analysis_timeout_seconds),
            )
            self._internal_analysis_client = client

        payload = event_to_api_payload(event)
        headers = {
            API_KEY_HEADER: self.settings.api_key.get_secret_value(),
            "Content-Type": "application/json",
        }

        resp = await client.post("/api/v1/analyze", json=payload, headers=headers)
        if resp.status_code != 200:
            resp.raise_for_status()

        return AnalysisResponse.model_validate(resp.json())

    async def _handle_failure_policy(
        self,
        flow: http.HTTPFlow,
        event: NormalizedEvent,
        exc: Exception,
    ) -> None:
        """Apply configured failure policy when analysis is unavailable or invalid."""
        self._failure_policy_applied_count += 1

        # Classify sanitized error code
        if isinstance(exc, httpx.ConnectError | httpx.ConnectTimeout):
            error_code = "ANALYSIS_SERVICE_OUTAGE"
        elif isinstance(exc, httpx.TimeoutException):
            error_code = "ANALYSIS_SERVICE_TIMEOUT"
        elif isinstance(exc, httpx.HTTPStatusError):
            if exc.response.status_code == 401:
                error_code = "ANALYSIS_AUTH_FAILURE"
            elif exc.response.status_code == 413:
                error_code = "ANALYSIS_PAYLOAD_TOO_LARGE"
            elif exc.response.status_code == 422:
                error_code = "ANALYSIS_SCHEMA_VALIDATION_ERROR"
            else:
                error_code = f"ANALYSIS_HTTP_{exc.response.status_code}_ERROR"
        elif isinstance(exc, json.JSONDecodeError):
            error_code = "ANALYSIS_INVALID_JSON_RESPONSE"
        elif isinstance(exc, ValidationError):
            error_code = "ANALYSIS_SCHEMA_MISMATCH"
        else:
            error_code = "PROXY_INTERNAL_ANALYSIS_ERROR"

        logger.error(
            "Analysis failed for correlation_id=%s with %s: %s; applying failure_policy=%s",
            event.correlation_id,
            error_code,
            str(exc),
            self.settings.failure_policy,
        )

        if self.settings.failure_policy == "fail_closed":
            # Fail-closed refuses ALL in-scope traffic when analysis is unavailable
            body = {
                "error": "Service Unavailable",
                "detail": "Analysis unavailable: fail-closed policy refused all in-scope traffic.",
                "error_code": error_code,
                "correlation_id": event.correlation_id,
                "failure_policy": "fail_closed",
            }
            flow.response = http.Response.make(
                503,
                json.dumps(body).encode("utf-8"),
                {
                    "Content-Type": "application/json",
                    self.request_id_header: event.correlation_id,
                },
            )
            self._requests_blocked += 1
            entry = EnforcementLogEntry(
                event_id=event.event_id,
                correlation_id=event.correlation_id,
                policy_decision=PolicyDecision.BLOCK,
                enforcement_status=EnforcementStatus.BLOCKED,
                enforcement_action="refused_by_failure_policy_fail_closed",
                enforcement_error_code=error_code,
                proxy_response_status=503,
                destination_test_receipt_id=None,
                is_failure_policy=True,
                failure_reason=(
                    f"Fail-closed refused all traffic due to {error_code}: {type(exc).__name__}"
                ),
                matched_rule_ids=[],
                reason_codes=["FAILURE_POLICY_FAIL_CLOSED", error_code],
                inspection_status=InspectionStatus.ANALYSIS_UNAVAILABLE,
            )
        else:
            # Fail-open forwards all in-scope traffic
            entry = EnforcementLogEntry(
                event_id=event.event_id,
                correlation_id=event.correlation_id,
                policy_decision=PolicyDecision.ALLOW,
                enforcement_status=EnforcementStatus.FORWARDED,
                enforcement_action="forwarded_by_failure_policy_fail_open",
                enforcement_error_code=error_code,
                proxy_response_status=None,
                destination_test_receipt_id=None,
                is_failure_policy=True,
                failure_reason=(
                    f"Fail-open forwarded traffic despite {error_code}: {type(exc).__name__}"
                ),
                matched_rule_ids=[],
                reason_codes=["FAILURE_POLICY_FAIL_OPEN", error_code],
                inspection_status=InspectionStatus.ANALYSIS_UNAVAILABLE,
            )

        self._enforcement_records.append(entry)
        self.enforcement_logger.log(entry)

    async def request(self, flow: http.HTTPFlow) -> None:
        """mitmproxy request hook: normalizes request, calls analysis, and enforces policy."""
        if self._handle_direct_gateway_request(flow):
            return

        if not self.is_in_scope(flow):
            flow.metadata["argus_in_scope"] = False
            logger.debug(
                "Proxy passing through unscoped flow: %s %s",
                flow.request.method if flow.request else "UNKNOWN",
                flow.request.url if flow.request else "UNKNOWN",
            )
            return

        route_simulator = (
            flow.request.headers.get("X-ARGUS-Route-Simulator", "").lower() == "true"
        )
        if "X-ARGUS-Route-Simulator" in flow.request.headers:
            del flow.request.headers["X-ARGUS-Route-Simulator"]

        flow.metadata["argus_in_scope"] = True
        self._requests_handled += 1

        # Normalize request into standard NormalizedEvent
        event = normalize_flow(flow, self.settings)
        flow.metadata["argus_correlation_id"] = event.correlation_id
        flow.metadata["argus_event_id"] = event.event_id
        self._seen_request_ids.append(event.correlation_id)
        set_request_id_context(event.correlation_id)

        client_peer = "unknown"
        if flow.client_conn and flow.client_conn.peername:
            client_peer = f"{flow.client_conn.peername[0]}:{flow.client_conn.peername[1]}"

        logger.info(
            "Proxy received request: %s %s [correlation_id=%s, client=%s, status=%s]",
            flow.request.method,
            flow.request.url,
            event.correlation_id,
            client_peer,
            event.inspection_status.value,
        )

        # Baseline mode: if analysis is disabled, safely forward (Phase 10 behavior)
        if not self.enable_analysis:
            return

        # Phase 11: Call Analysis API and apply policy enforcement
        try:
            analysis = await self._call_analysis_api(event)
        except Exception as exc:
            await self._handle_failure_policy(flow, event, exc)
            return

        # Handle Deterministic Policy Decisions
        if analysis.policy_decision == PolicyDecision.ALLOW:
            if route_simulator:
                flow.request.host = self.settings.destination_host
                flow.request.port = self.settings.destination_port
            entry = EnforcementLogEntry(
                event_id=event.event_id,
                correlation_id=event.correlation_id,
                policy_decision=PolicyDecision.ALLOW,
                enforcement_status=EnforcementStatus.FORWARDED,
                enforcement_action="forwarded_allowed",
                enforcement_error_code=None,
                proxy_response_status=None,
                destination_test_receipt_id=None,
                is_failure_policy=False,
                failure_reason=None,
                matched_rule_ids=analysis.matched_rule_ids,
                reason_codes=analysis.reason_codes,
                inspection_status=analysis.inspection_status,
            )
            self._enforcement_records.append(entry)
            self.enforcement_logger.log(entry)

        elif analysis.policy_decision == PolicyDecision.BLOCK:
            # Refuse before any upstream connection!
            self._requests_blocked += 1
            body = {
                "error": "Forbidden",
                "detail": "Request blocked by policy.",
                "policy_decision": "BLOCK",
                "rule_ids": analysis.matched_rule_ids,
                "reason_codes": analysis.reason_codes,
                "correlation_id": event.correlation_id,
            }
            flow.response = http.Response.make(
                403,
                json.dumps(body).encode("utf-8"),
                {
                    "Content-Type": "application/json",
                    self.request_id_header: event.correlation_id,
                },
            )
            entry = EnforcementLogEntry(
                event_id=event.event_id,
                correlation_id=event.correlation_id,
                policy_decision=PolicyDecision.BLOCK,
                enforcement_status=EnforcementStatus.BLOCKED,
                enforcement_action="blocked_by_policy",
                enforcement_error_code=None,
                proxy_response_status=403,
                destination_test_receipt_id=None,
                is_failure_policy=False,
                failure_reason=None,
                matched_rule_ids=analysis.matched_rule_ids,
                reason_codes=analysis.reason_codes,
                inspection_status=analysis.inspection_status,
            )
            self._enforcement_records.append(entry)
            self.enforcement_logger.log(entry)

        elif analysis.policy_decision == PolicyDecision.WARN:
            if route_simulator:
                flow.request.host = self.settings.destination_host
                flow.request.port = self.settings.destination_port
            # Per confirmed D5: forwarded_with_warning (forward + flag + header)
            self._requests_warned += 1
            warning_header = (
                f"rules={','.join(analysis.matched_rule_ids)};"
                f"reasons={','.join(analysis.reason_codes)}"
            )
            flow.request.headers["X-ARGUS-Warning"] = warning_header
            flow.metadata["argus_warning"] = warning_header

            entry = EnforcementLogEntry(
                event_id=event.event_id,
                correlation_id=event.correlation_id,
                policy_decision=PolicyDecision.WARN,
                enforcement_status=EnforcementStatus.FORWARDED_WITH_WARNING,
                enforcement_action="forwarded_with_warning",
                enforcement_error_code=None,
                proxy_response_status=None,
                destination_test_receipt_id=None,
                is_failure_policy=False,
                failure_reason=None,
                matched_rule_ids=analysis.matched_rule_ids,
                reason_codes=analysis.reason_codes,
                inspection_status=analysis.inspection_status,
            )
            self._enforcement_records.append(entry)
            self.enforcement_logger.log(entry)

        elif analysis.policy_decision == PolicyDecision.ESCALATE:
            # Per confirmed D5: held, not forwarded, clear response, status escalated
            self._requests_escalated += 1
            body = {
                "error": "Forbidden",
                "detail": "Request held for administrative review.",
                "policy_decision": "ESCALATE",
                "rule_ids": analysis.matched_rule_ids,
                "reason_codes": analysis.reason_codes,
                "correlation_id": event.correlation_id,
            }
            flow.response = http.Response.make(
                403,
                json.dumps(body).encode("utf-8"),
                {
                    "Content-Type": "application/json",
                    self.request_id_header: event.correlation_id,
                },
            )
            entry = EnforcementLogEntry(
                event_id=event.event_id,
                correlation_id=event.correlation_id,
                policy_decision=PolicyDecision.ESCALATE,
                enforcement_status=EnforcementStatus.ESCALATED,
                enforcement_action="held_for_review_escalated",
                enforcement_error_code=None,
                proxy_response_status=403,
                destination_test_receipt_id=None,
                is_failure_policy=False,
                failure_reason=None,
                matched_rule_ids=analysis.matched_rule_ids,
                reason_codes=analysis.reason_codes,
                inspection_status=analysis.inspection_status,
            )
            self._enforcement_records.append(entry)
            self.enforcement_logger.log(entry)

    async def http_connect(self, flow: http.HTTPFlow) -> None:
        """mitmproxy http_connect hook: handles HTTP CONNECT tunnel handshakes."""
        await self.request(flow)

    async def response(self, flow: http.HTTPFlow) -> None:
        """mitmproxy response hook: processes responses from upstream servers."""
        if not flow.metadata.get("argus_in_scope", False):
            return

        correlation_id = flow.metadata.get("argus_correlation_id") or flow.request.headers.get(
            self.request_id_header, "unknown"
        )
        set_request_id_context(correlation_id)

        # Propagate warning header to client response if flagged
        warning_header = flow.metadata.get("argus_warning")
        if warning_header and flow.response:
            flow.response.headers["X-ARGUS-Warning"] = warning_header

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
