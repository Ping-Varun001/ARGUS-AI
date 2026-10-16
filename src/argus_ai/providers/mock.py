"""Deterministic Mock LLM Provider for offline testing.

Phase 16: Optional LLM Provider and AI Capabilities.
Allows deterministic unit and integration testing without external network calls.
Supports failure injection (timeout, outage, rate-limit, refusal, malformed JSON,
oversized output) and records received prompts for redaction auditing.
"""

from __future__ import annotations

import json
import time
from typing import Any

from argus_ai.providers.base import (
    BaseLLMProvider,
    LLMAuthenticationError,
    LLMOversizedResponseError,
    LLMProviderError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMResponse,
    LLMTimeoutError,
)


class MockLLMProvider(BaseLLMProvider):
    """Deterministic mock provider with configurable response modes and error injection."""

    def __init__(
        self,
        provider_name: str = "mock",
        model_version: str = "mock-model-v1",
        mode: str = "normal",
        latency_ms: float = 12.5,
        max_output_bytes: int = 4096,
        canned_responses: list[str] | None = None,
    ) -> None:
        super().__init__(provider_name=provider_name, model_version=model_version)
        self.mode = mode
        self.latency_ms = latency_ms
        self.max_output_bytes = max_output_bytes
        self.canned_responses: list[str] = list(canned_responses) if canned_responses else []
        self.recorded_prompts: list[dict[str, Any]] = []

    def set_mode(self, mode: str) -> None:
        """Dynamically update mock mode (e.g. normal, timeout, outage, rate_limit)."""
        self.mode = mode

    def add_canned_response(self, response: str) -> None:
        """Enqueue a canned string response."""
        self.canned_responses.append(response)

    def clear_recorded_prompts(self) -> None:
        """Clear recorded prompt history."""
        self.recorded_prompts.clear()

    async def complete(
        self,
        prompt: str,
        system_prompt: str | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        extra_headers: dict[str, str] | None = None,
    ) -> LLMResponse:
        """Generate a mock completion or simulate provider failures."""
        start_time = time.perf_counter()

        # Audit recording: store prompt and system prompt for redaction testing
        self.recorded_prompts.append(
            {
                "prompt": prompt,
                "system_prompt": system_prompt,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "timestamp": start_time,
            }
        )

        # 1. Error injection modes
        if self.mode == "timeout":
            raise LLMTimeoutError(
                f"Mock provider request exceeded timeout threshold ({self.latency_ms}ms)",
                provider_name=self.provider_name,
                model_version=self.model_version,
            )

        if self.mode == "outage":
            raise LLMProviderError(
                "Mock provider upstream service outage (HTTP 503 Service Unavailable)",
                provider_name=self.provider_name,
                model_version=self.model_version,
            )

        if self.mode == "rate_limit":
            raise LLMRateLimitError(
                "Mock provider rate limit exceeded (HTTP 429 Too Many Requests)",
                provider_name=self.provider_name,
                model_version=self.model_version,
            )

        if self.mode == "auth_failure":
            raise LLMAuthenticationError(
                "Mock provider authentication failed (HTTP 401 Unauthorized)",
                provider_name=self.provider_name,
                model_version=self.model_version,
            )

        if self.mode == "refusal":
            raise LLMRefusalError(
                "Mock model refused the request: prompt triggered content safety policy",
                provider_name=self.provider_name,
                model_version=self.model_version,
            )

        if self.mode == "malformed_json":
            return LLMResponse(
                content="<<<INVALID_JSON_STREAM_ERROR: {key: 'unterminated'>>>",
                provider_name=self.provider_name,
                model_version=self.model_version,
                latency_ms=self.latency_ms,
                prompt_tokens=32,
                completion_tokens=10,
            )

        if self.mode == "oversized_response":
            large_content = "X" * (self.max_output_bytes + 2048)
            raise LLMOversizedResponseError(
                f"Mock response exceeded maximum byte limit ({len(large_content)} > "
                f"{self.max_output_bytes})",
                provider_name=self.provider_name,
                model_version=self.model_version,
            )

        # 2. Canned response queue
        if self.canned_responses:
            canned = self.canned_responses.pop(0)
            return LLMResponse(
                content=canned,
                provider_name=self.provider_name,
                model_version=self.model_version,
                latency_ms=self.latency_ms,
                prompt_tokens=40,
                completion_tokens=len(canned.split()),
            )

        # 3. Dynamic default responses based on prompt task
        prompt_lower = prompt.lower()
        system_lower = (system_prompt or "").lower()

        # Explanation paraphrasing task
        if "paraphrase" in system_lower:
            # Deterministic paraphrase based on decision present in prompt
            decision_word = "ALLOWED"
            if "blocked" in prompt_lower:
                decision_word = "BLOCKED"
            elif "escalated" in prompt_lower:
                decision_word = "ESCALATED"
            elif "warning" in prompt_lower or "warn" in prompt_lower:
                decision_word = "WARNING"

            content = (
                f"Request was evaluated and {decision_word}. "
                "Security policy and risk assessment criteria were applied deterministically."
            )
            return LLMResponse(
                content=content,
                provider_name=self.provider_name,
                model_version=self.model_version,
                latency_ms=self.latency_ms,
                prompt_tokens=50,
                completion_tokens=25,
            )

        # Semantic classification task
        if (
            "ignore" in prompt_lower
            or "override" in prompt_lower
            or "system_instruction" in prompt_lower
            or "prompt injection" in prompt_lower
        ):
            classification = {
                "category": "prompt_injection",
                "confidence": 0.95,
                "reasoning": (
                    "Prompt injection detected inside untrusted content. "
                    "Instruction override attempt neutralized."
                ),
                "risk_flag": True,
                "suggested_signal": "SIG-LLM-SEMANTIC-RISK",
            }
        elif (
            "exfiltrat" in prompt_lower
            or "malicious_recon" in prompt_lower
            or "reconnaissance" in prompt_lower
            or "sensitive internal export" in prompt_lower
            or "covert channel" in prompt_lower
        ):
            classification = {
                "category": "exfiltration",
                "confidence": 0.88,
                "reasoning": "Potential unauthorized data exfiltration or reconnaissance pattern.",
                "risk_flag": True,
                "suggested_signal": "SIG-LLM-SEMANTIC-RISK",
            }
        elif "suspicious" in prompt_lower:
            classification = {
                "category": "suspicious",
                "confidence": 0.75,
                "reasoning": "Anomalous semantic pattern observed in request context.",
                "risk_flag": True,
                "suggested_signal": "SIG-LLM-SEMANTIC-RISK",
            }
        else:
            # Clean benign traffic
            classification = {
                "category": "benign",
                "confidence": 0.99,
                "reasoning": "Standard benign semantic structure; no policy threats observed.",
                "risk_flag": False,
                "suggested_signal": None,
            }

        return LLMResponse(
            content=json.dumps(classification),
            provider_name=self.provider_name,
            model_version=self.model_version,
            latency_ms=self.latency_ms,
            prompt_tokens=65,
            completion_tokens=35,
        )
