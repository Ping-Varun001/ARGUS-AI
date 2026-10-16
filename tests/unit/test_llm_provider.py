"""Unit tests for Phase 16 Vendor-Independent LLM Provider Interface.

Verifies:
1. Base contract and response model invariants.
2. MockLLMProvider normal generation, prompt recording, and failure simulation modes:
   - timeout
   - outage (HTTP 503)
   - rate limit (HTTP 429)
   - auth failure (HTTP 401)
   - refusal
   - malformed JSON
   - oversized response
3. GenericHttpLLMProvider with mock HTTP transport (100% offline, zero external calls).
4. get_llm_provider factory logic (disabled by default when credentials missing).
"""

from __future__ import annotations

import httpx
import pytest
from pydantic import SecretStr

from argus_ai.config import Settings
from argus_ai.providers import (
    GenericHttpLLMProvider,
    LLMAuthenticationError,
    LLMOversizedResponseError,
    LLMProviderError,
    LLMRateLimitError,
    LLMRefusalError,
    LLMResponse,
    LLMTimeoutError,
    MockLLMProvider,
    get_llm_provider,
)


@pytest.mark.unit
def test_response_schema_invariants():
    """LLMResponse requires content, provider_name, model_version, and non-negative latency."""
    resp = LLMResponse(
        content="{\"category\": \"benign\"}",
        provider_name="mock",
        model_version="mock-v1",
        latency_ms=15.4,
        prompt_tokens=20,
        completion_tokens=10,
    )
    assert resp.content == "{\"category\": \"benign\"}"
    assert resp.provider_name == "mock"
    assert resp.latency_ms == 15.4
    assert resp.prompt_tokens == 20


@pytest.mark.unit
def test_mock_provider_normal_completion():
    """Mock provider returns structured completion and records prompt for auditing."""
    provider = MockLLMProvider()
    resp = provider.complete_sync(
        prompt="Analyze request to internal server",
        system_prompt="You are a classifier",
    )
    assert isinstance(resp, LLMResponse)
    assert resp.provider_name == "mock"
    assert resp.latency_ms > 0
    assert len(provider.recorded_prompts) == 1
    assert "Analyze request" in provider.recorded_prompts[0]["prompt"]
    assert provider.recorded_prompts[0]["system_prompt"] == "You are a classifier"


@pytest.mark.unit
def test_mock_provider_canned_responses():
    """Mock provider returns canned responses in FIFO order."""
    provider = MockLLMProvider(canned_responses=["{\"result\": 1}", "{\"result\": 2}"])
    r1 = provider.complete_sync("p1")
    r2 = provider.complete_sync("p2")
    assert r1.content == "{\"result\": 1}"
    assert r2.content == "{\"result\": 2}"


@pytest.mark.unit
def test_mock_provider_timeout_simulation():
    """Mock provider raises LLMTimeoutError in timeout mode."""
    provider = MockLLMProvider(mode="timeout")
    with pytest.raises(LLMTimeoutError) as exc_info:
        provider.complete_sync("prompt")
    assert "timeout" in str(exc_info.value).lower()


@pytest.mark.unit
def test_mock_provider_outage_simulation():
    """Mock provider raises LLMProviderError in outage mode."""
    provider = MockLLMProvider(mode="outage")
    with pytest.raises(LLMProviderError) as exc_info:
        provider.complete_sync("prompt")
    assert "outage" in str(exc_info.value).lower()


@pytest.mark.unit
def test_mock_provider_rate_limit_simulation():
    """Mock provider raises LLMRateLimitError in rate_limit mode."""
    provider = MockLLMProvider(mode="rate_limit")
    with pytest.raises(LLMRateLimitError) as exc_info:
        provider.complete_sync("prompt")
    assert "rate limit" in str(exc_info.value).lower()


@pytest.mark.unit
def test_mock_provider_refusal_simulation():
    """Mock provider raises LLMRefusalError in refusal mode."""
    provider = MockLLMProvider(mode="refusal")
    with pytest.raises(LLMRefusalError) as exc_info:
        provider.complete_sync("prompt")
    assert "refused" in str(exc_info.value).lower()


@pytest.mark.unit
def test_mock_provider_oversized_response_simulation():
    """Mock provider raises LLMOversizedResponseError when byte cap is exceeded."""
    provider = MockLLMProvider(mode="oversized_response", max_output_bytes=512)
    with pytest.raises(LLMOversizedResponseError):
        provider.complete_sync("prompt")


@pytest.mark.unit
def test_mock_provider_malformed_json_simulation():
    """Mock provider returns non-JSON string in malformed_json mode."""
    provider = MockLLMProvider(mode="malformed_json")
    resp = provider.complete_sync("prompt")
    assert "INVALID_JSON" in resp.content


@pytest.mark.unit
def test_generic_http_provider_requires_api_key():
    """GenericHttpLLMProvider raises LLMAuthenticationError if api_key is empty."""
    provider = GenericHttpLLMProvider(api_key="")
    with pytest.raises(LLMAuthenticationError) as exc_info:
        provider.complete_sync("test")
    assert "missing or empty api key" in str(exc_info.value).lower()


@pytest.mark.unit
def test_generic_http_provider_mock_transport_success():
    """GenericHttpLLMProvider processes standard OpenAI-style JSON completions."""

    def mock_handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Authorization") == "Bearer test-secret-token"
        return httpx.Response(
            status_code=200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": (
                                '{"category": "benign", "confidence": 0.99, '
                                '"reasoning": "Clean", "risk_flag": false}'
                            ),
                        }
                    }
                ],
                "usage": {"prompt_tokens": 15, "completion_tokens": 8},
            },
        )

    transport = httpx.MockTransport(mock_handler)
    client = httpx.AsyncClient(transport=transport)
    provider = GenericHttpLLMProvider(
        api_key=SecretStr("test-secret-token"),
        client=client,
    )

    resp = provider.complete_sync("User prompt", system_prompt="System instructions")
    assert resp.provider_name == "generic_http"
    assert "benign" in resp.content
    assert resp.prompt_tokens == 15
    assert resp.completion_tokens == 8


@pytest.mark.unit
def test_generic_http_provider_mock_transport_errors():
    """GenericHttpLLMProvider maps HTTP 401, 429, and 500 cleanly to typed exceptions."""
    # 1. 401 Unauthorized
    t_401 = httpx.MockTransport(lambda req: httpx.Response(status_code=401, text="Invalid key"))
    p_401 = GenericHttpLLMProvider(api_key="key", client=httpx.AsyncClient(transport=t_401))
    with pytest.raises(LLMAuthenticationError):
        p_401.complete_sync("test")

    # 2. 429 Rate Limit
    t_429 = httpx.MockTransport(lambda req: httpx.Response(status_code=429, text="Rate exceeded"))
    p_429 = GenericHttpLLMProvider(api_key="key", client=httpx.AsyncClient(transport=t_429))
    with pytest.raises(LLMRateLimitError):
        p_429.complete_sync("test")

    # 3. 500 Internal Error
    t_500 = httpx.MockTransport(lambda req: httpx.Response(status_code=500, text="Internal Error"))
    p_500 = GenericHttpLLMProvider(api_key="key", client=httpx.AsyncClient(transport=t_500))
    with pytest.raises(LLMProviderError):
        p_500.complete_sync("test")


@pytest.mark.unit
def test_generic_http_provider_refusal_field():
    """GenericHttpLLMProvider raises LLMRefusalError when response contains refusal field."""

    def mock_refusal_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            json={
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "refusal": "I cannot answer this security request.",
                        }
                    }
                ],
            },
        )

    transport = httpx.MockTransport(mock_refusal_handler)
    provider = GenericHttpLLMProvider(api_key="key", client=httpx.AsyncClient(transport=transport))
    with pytest.raises(LLMRefusalError) as exc_info:
        provider.complete_sync("test")
    assert "refused" in str(exc_info.value).lower()


@pytest.mark.unit
def test_factory_disabled_by_default():
    """get_llm_provider returns None when llm_enabled=False."""
    settings = Settings(llm_enabled=False)
    provider = get_llm_provider(settings)
    assert provider is None


@pytest.mark.unit
def test_factory_mock_provider():
    """get_llm_provider returns MockLLMProvider when configured."""
    settings = Settings(llm_enabled=True, llm_provider="mock", llm_model="mock-v1")
    provider = get_llm_provider(settings)
    assert isinstance(provider, MockLLMProvider)
    assert provider.model_version == "mock-v1"


@pytest.mark.unit
def test_factory_http_provider_disabled_if_empty_key():
    """get_llm_provider returns None if http provider is requested without API key."""
    settings = Settings(llm_enabled=True, llm_provider="generic_http", llm_api_key=SecretStr(""))
    provider = get_llm_provider(settings)
    assert provider is None
