"""Generic HTTP / OpenAI-compatible LLM provider adapter.

Phase 16: Optional LLM Provider and AI Capabilities.
Provides a standard vendor-independent REST integration for external LLM endpoints
using httpx with strict timeout, byte caps, refusal detection, and error mapping.
External network calls must never be executed during automated unit/integration tests.
"""

from __future__ import annotations

import time

import httpx
from pydantic import SecretStr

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


class GenericHttpLLMProvider(BaseLLMProvider):
    """Generic HTTP adapter compatible with standard chat completion endpoints."""

    def __init__(
        self,
        api_key: SecretStr | str,
        api_base: str = "https://api.openai.com/v1",
        model_version: str = "gpt-4o-mini",
        provider_name: str = "generic_http",
        timeout_seconds: float = 2.0,
        max_output_bytes: int = 4096,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(provider_name=provider_name, model_version=model_version)
        self.api_key_str = (
            api_key.get_secret_value() if isinstance(api_key, SecretStr) else str(api_key)
        )
        self.api_base = api_base.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_output_bytes = max_output_bytes
        self._custom_client = client

    async def complete(
        self,
        prompt: str,
        system_prompt: str | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        extra_headers: dict[str, str] | None = None,
    ) -> LLMResponse:
        """Send chat completion request to standard HTTP endpoint."""
        if not self.api_key_str:
            raise LLMAuthenticationError(
                "Missing or empty API key for external LLM provider",
                provider_name=self.provider_name,
                model_version=self.model_version,
            )

        endpoint = f"{self.api_base}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key_str}",
            "Content-Type": "application/json",
        }
        if extra_headers:
            headers.update(extra_headers)

        messages: list[dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        payload = {
            "model": self.model_version,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens or 512,
        }

        start_time = time.perf_counter()
        try:
            if self._custom_client is not None:
                resp = await self._custom_client.post(
                    endpoint, json=payload, headers=headers, timeout=self.timeout_seconds
                )
            else:
                async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                    resp = await client.post(endpoint, json=payload, headers=headers)

            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)

            # Check response size cap before decoding
            raw_bytes_len = len(resp.content)
            if raw_bytes_len > self.max_output_bytes:
                raise LLMOversizedResponseError(
                    f"Provider response of {raw_bytes_len} bytes exceeds limit of "
                    f"{self.max_output_bytes} bytes",
                    provider_name=self.provider_name,
                    model_version=self.model_version,
                )

            # Check HTTP status errors
            if resp.status_code == 401 or resp.status_code == 403:
                raise LLMAuthenticationError(
                    f"HTTP {resp.status_code} Authentication failed: {resp.text[:200]}",
                    provider_name=self.provider_name,
                    model_version=self.model_version,
                )
            if resp.status_code == 429:
                raise LLMRateLimitError(
                    f"HTTP 429 Rate limit exceeded: {resp.text[:200]}",
                    provider_name=self.provider_name,
                    model_version=self.model_version,
                )
            resp.raise_for_status()

            data = resp.json()
            choices = data.get("choices", [])
            if not choices:
                raise LLMProviderError(
                    "Provider returned response with no choices",
                    provider_name=self.provider_name,
                    model_version=self.model_version,
                )

            choice = choices[0]
            message = choice.get("message", {})

            # Check explicit refusal
            refusal = message.get("refusal")
            if refusal:
                raise LLMRefusalError(
                    f"Model refused prompt: {refusal}",
                    provider_name=self.provider_name,
                    model_version=self.model_version,
                )

            content = message.get("content", "") or ""
            usage = data.get("usage", {})
            prompt_tokens = usage.get("prompt_tokens")
            completion_tokens = usage.get("completion_tokens")

            return LLMResponse(
                content=content,
                provider_name=self.provider_name,
                model_version=self.model_version,
                latency_ms=latency_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                refusal=None,
                error_code=None,
            )

        except httpx.TimeoutException as exc:
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
            raise LLMTimeoutError(
                f"HTTP request timed out after {self.timeout_seconds}s: {exc}",
                provider_name=self.provider_name,
                model_version=self.model_version,
            ) from exc
        except (
            LLMAuthenticationError,
            LLMRateLimitError,
            LLMOversizedResponseError,
            LLMRefusalError,
        ):
            raise
        except httpx.HTTPStatusError as exc:
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
            raise LLMProviderError(
                f"HTTP {exc.response.status_code} error from provider: {exc.response.text[:200]}",
                provider_name=self.provider_name,
                model_version=self.model_version,
            ) from exc
        except httpx.RequestError as exc:
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
            raise LLMProviderError(
                f"Network request error contacting provider: {exc}",
                provider_name=self.provider_name,
                model_version=self.model_version,
            ) from exc
