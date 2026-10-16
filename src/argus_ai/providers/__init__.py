"""LLM Provider abstractions and factory for Phase 16.

Provides vendor-independent interfaces, mock and HTTP adapters, and a centralized factory.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from argus_ai.providers.base import (
    BaseLLMProvider,
    LLMAuthenticationError,
    LLMOversizedResponseError,
    LLMProviderError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMResponse,
    LLMSchemaValidationError,
    LLMTimeoutError,
)
from argus_ai.providers.http_provider import GenericHttpLLMProvider
from argus_ai.providers.mock import MockLLMProvider

if TYPE_CHECKING:
    from argus_ai.config import Settings

logger = logging.getLogger("argus_ai.providers")


def get_llm_provider(settings: Settings | None = None) -> BaseLLMProvider | None:
    """Instantiate and return the configured LLM provider.

    Returns None if LLM capabilities are disabled in settings.
    """
    if settings is None:
        from argus_ai.config import get_settings

        settings = get_settings()

    if not settings.llm_enabled:
        return None

    provider_type = settings.llm_provider.lower().strip()

    if provider_type == "mock":
        return MockLLMProvider(
            provider_name="mock",
            model_version=settings.llm_model,
            latency_ms=10.0,
            max_output_bytes=settings.llm_max_output_bytes,
        )

    if provider_type in ("generic_http", "openai", "http"):
        api_key_val = settings.llm_api_key.get_secret_value()
        if not api_key_val:
            logger.warning(
                "llm_enabled is True with provider '%s' but llm_api_key is empty. "
                "Disabling provider by default.",
                provider_type,
            )
            return None

        return GenericHttpLLMProvider(
            api_key=settings.llm_api_key,
            api_base=settings.llm_api_base,
            model_version=settings.llm_model,
            provider_name=provider_type,
            timeout_seconds=settings.llm_timeout_seconds,
            max_output_bytes=settings.llm_max_output_bytes,
        )

    logger.warning("Unknown llm_provider '%s'; returning None.", provider_type)
    return None


__all__ = [
    "BaseLLMProvider",
    "GenericHttpLLMProvider",
    "LLMAuthenticationError",
    "LLMOversizedResponseError",
    "LLMProviderError",
    "LLMRateLimitError",
    "LLMRefusalError",
    "LLMResponse",
    "LLMSchemaValidationError",
    "LLMTimeoutError",
    "MockLLMProvider",
    "get_llm_provider",
]
