from __future__ import annotations

from dataclasses import dataclass

from src.ai import (
    LLMGateway,
    LLMProviderError,
    LLMProviderRateLimitError,
    LLMProviderTimeoutError,
    LLMRequest,
    LLMResponse,
    OpenAICompatibleProvider,
)


@dataclass
class FakeProvider:
    name: str
    content: str = "{}"
    configured: bool = True
    raises: Exception | None = None
    calls: int = 0

    @property
    def default_model(self) -> str:
        return f"{self.name}-model"

    @property
    def supports_streaming(self) -> bool:
        return False

    def is_configured(self) -> bool:
        return self.configured

    def generate(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        if self.raises is not None:
            raise self.raises
        return LLMResponse(
            content=self.content,
            provider=self.name,
            model=request.model or self.default_model,
        )


def test_gateway_falls_back_when_preferred_provider_fails() -> None:
    primary = FakeProvider("primary", raises=LLMProviderError("rate limited"))
    fallback = FakeProvider("fallback", content='{"ok": true}')
    gateway = LLMGateway([primary, fallback], fallback_order=["primary", "fallback"])

    response = gateway.generate(
        LLMRequest(messages=[{"role": "user", "content": "fix this"}]),
        preferred_provider="primary",
    )

    assert response.provider == "fallback"
    assert response.content == '{"ok": true}'
    assert primary.calls == 1
    assert fallback.calls == 1


def test_gateway_records_classified_error_codes_when_all_providers_fail() -> None:
    primary = FakeProvider("primary", raises=LLMProviderRateLimitError("too many requests"))
    fallback = FakeProvider("fallback", raises=LLMProviderTimeoutError("slow endpoint"))
    gateway = LLMGateway([primary, fallback], fallback_order=["primary", "fallback"])

    try:
        gateway.generate(LLMRequest(messages=[]), preferred_provider="primary")
    except LLMProviderError as exc:
        message = str(exc)
    else:
        raise AssertionError("expected provider failure")

    assert "primary(rate_limit)" in message
    assert "fallback(timeout)" in message


def test_gateway_skips_unconfigured_provider() -> None:
    primary = FakeProvider("primary", configured=False)
    fallback = FakeProvider("fallback", content='{"ok": true}')
    gateway = LLMGateway([primary, fallback], fallback_order=["primary", "fallback"])

    response = gateway.generate(LLMRequest(messages=[]), preferred_provider="primary")

    assert response.provider == "fallback"
    assert primary.calls == 0
    assert fallback.calls == 1


def test_openai_compatible_provider_classifies_timeout_error() -> None:
    provider = OpenAICompatibleProvider(
        name="openai",
        api_key="sk-test",
        base_url="https://api.openai.com/v1",
        default_model="gpt-4o-mini",
    )

    error = provider._classify_error(TimeoutError("request timed out"))

    assert isinstance(error, LLMProviderTimeoutError)
    assert error.error_code == "timeout"


def test_wp3_ollama_connection_error_does_not_fallback_to_cloud_by_default() -> None:
    ollama = FakeProvider("ollama", raises=ConnectionError("connection refused"))
    openai = FakeProvider("openai", content='{"ok": true}')
    deepseek = FakeProvider("deepseek", content='{"ok": true}')
    gateway = LLMGateway([ollama, deepseek, openai], fallback_order=["ollama", "deepseek", "openai"])

    try:
        gateway.generate(
            LLMRequest(messages=[{"role": "user", "content": "audit"}]),
            preferred_provider="ollama",
        )
    except LLMProviderError:
        pass
    else:
        raise AssertionError("Expected local Ollama failure without cloud fallback by default")

    assert ollama.calls == 1
    assert deepseek.calls == 0
    assert openai.calls == 0


def test_wp3_ollama_falls_back_to_cloud_only_when_explicitly_enabled(caplog) -> None:
    import logging

    ollama = FakeProvider("ollama", raises=ConnectionError("connection refused"))
    openai = FakeProvider("openai", content='{"ok": true}')
    gateway = LLMGateway(
        [ollama, openai],
        fallback_order=["ollama", "openai"],
        allow_cloud_fallback=True,
    )

    with caplog.at_level(logging.WARNING, logger="src.ai.llm_gateway"):
        response = gateway.generate(
            LLMRequest(messages=[{"role": "user", "content": "audit"}]),
            preferred_provider="ollama",
        )

    assert response.provider == "openai"
    assert ollama.calls == 1
    assert openai.calls == 1
    assert "openai" in caplog.text.lower()


def test_wp3_cloud_to_cloud_fallback_remains_enabled_by_default() -> None:
    deepseek = FakeProvider("deepseek", raises=LLMProviderRateLimitError("429"))
    openai = FakeProvider("openai", content='{"ok": true}')
    gateway = LLMGateway([deepseek, openai], fallback_order=["deepseek", "openai"])

    response = gateway.generate(
        LLMRequest(messages=[{"role": "user", "content": "audit"}]),
        preferred_provider="deepseek",
    )

    assert response.provider == "openai"
    assert deepseek.calls == 1
    assert openai.calls == 1
