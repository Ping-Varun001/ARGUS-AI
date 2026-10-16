"""Vendor-independent LLM provider interface and response contracts.

Phase 16: Optional LLM Provider and AI Capabilities.
Provides an abstract base interface, standard structured response schema,
and typed exception hierarchy.
"""

from __future__ import annotations

import abc
import asyncio

from pydantic import BaseModel, ConfigDict, Field


class LLMProviderError(Exception):
    """Base exception for all LLM provider errors."""

    def __init__(self, message: str, provider_name: str = "", model_version: str = ""):
        super().__init__(message)
        self.message = message
        self.provider_name = provider_name
        self.model_version = model_version


class LLMTimeoutError(LLMProviderError):
    """Raised when an LLM provider request exceeds the timeout threshold."""


class LLMRateLimitError(LLMProviderError):
    """Raised when an LLM provider returns HTTP 429 (Too Many Requests)."""


class LLMRefusalError(LLMProviderError):
    """Raised when an LLM explicitly refuses the request (safety filter / refusal)."""


class LLMOversizedResponseError(LLMProviderError):
    """Raised when an LLM response exceeds the maximum configured byte limit."""


class LLMSchemaValidationError(LLMProviderError):
    """Raised when an LLM response fails JSON decoding or schema validation."""


class LLMAuthenticationError(LLMProviderError):
    """Raised when authentication credentials are missing or rejected (401/403)."""


class LLMResponse(BaseModel):
    """Standardized structured response from an LLM provider.

    Records the generated text, metadata, latency, and provenance.
    Inspectable prompt content must never be logged or echoed in raw form.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    content: str = Field(
        ...,
        description="Generated completion text from the model.",
    )
    provider_name: str = Field(
        ...,
        description="Name of the provider (e.g. 'mock', 'generic_http', 'openai').",
    )
    model_version: str = Field(
        ...,
        description="Model identifier/version used for completion.",
    )
    latency_ms: float = Field(
        ...,
        ge=0.0,
        description="Measured latency of the generation request in milliseconds.",
    )
    prompt_tokens: int | None = Field(
        default=None,
        description="Number of tokens in the prompt if reported by provider.",
    )
    completion_tokens: int | None = Field(
        default=None,
        description="Number of tokens in the completion if reported by provider.",
    )
    refusal: str | None = Field(
        default=None,
        description="Explanation if the model explicitly refused the prompt.",
    )
    error_code: str | None = Field(
        default=None,
        description="Error code if request completed with non-fatal degradation.",
    )


class BaseLLMProvider(abc.ABC):
    """Abstract vendor-independent interface for LLM completions."""

    def __init__(self, provider_name: str, model_version: str) -> None:
        self.provider_name = provider_name
        self.model_version = model_version

    @abc.abstractmethod
    async def complete(
        self,
        prompt: str,
        system_prompt: str | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        extra_headers: dict[str, str] | None = None,
    ) -> LLMResponse:
        """Asynchronously send completion request to the provider."""

    def complete_sync(
        self,
        prompt: str,
        system_prompt: str | None = None,
        max_tokens: int | None = None,
        temperature: float = 0.0,
        extra_headers: dict[str, str] | None = None,
    ) -> LLMResponse:
        """Synchronously execute completion request.

        Safe to call from synchronous agent pipelines.
        """
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                # Run in existing event loop via threadpool
                import concurrent.futures

                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(
                        asyncio.run,
                        self.complete(
                            prompt=prompt,
                            system_prompt=system_prompt,
                            max_tokens=max_tokens,
                            temperature=temperature,
                            extra_headers=extra_headers,
                        ),
                    )
                    return future.result()
            else:
                return loop.run_until_complete(
                    self.complete(
                        prompt=prompt,
                        system_prompt=system_prompt,
                        max_tokens=max_tokens,
                        temperature=temperature,
                        extra_headers=extra_headers,
                    )
                )
        except RuntimeError:
            return asyncio.run(
                self.complete(
                    prompt=prompt,
                    system_prompt=system_prompt,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    extra_headers=extra_headers,
                )
            )
