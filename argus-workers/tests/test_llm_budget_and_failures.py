"""P3.1 — deterministic LLM budget, failure and key-leakage safeguards."""

from __future__ import annotations

import logging

from llm_client import LLMClient, LLMResponse
from llm_service import CostTracker, LLMService, LLMServiceConfig


class FakeClient:
    model = "fake-model"

    def __init__(self, responder, *, available=True, api_key="sk-fixture-secret-1234567890"):
        self.responder = responder
        self.available = available
        self.api_key = api_key
        self.calls = []

    def is_available(self):
        return self.available

    def chat_sync(self, **kwargs):
        self.calls.append(kwargs)
        return self.responder(**kwargs)


def test_cost_cap_prevents_usage_from_being_added_and_returns_fallback():
    tracker = CostTracker(max_cost_usd=0.25)
    client = FakeClient(
        lambda **_: LLMResponse(
            text='{"ok": true}',
            input_tokens=1000,
            output_tokens=1000,
            cost_usd=1.0,
        )
    )
    service = LLMService(
        client,
        config=LLMServiceConfig(max_cost_usd=0.25),
        cost_tracker=tracker,
    )
    result = service.chat_json(system_prompt="s", user_prompt="u", max_tokens=64)
    assert result["_fallback"] is True
    assert "Cost cap exceeded" in result["_reason"]
    assert tracker.total == 0.0
    assert len(client.calls) == 1


def test_provider_timeout_returns_fallback_without_crashing():
    client = FakeClient(lambda **_: (_ for _ in ()).throw(TimeoutError("provider timed out")))
    service = LLMService(client)
    result = service.chat_json(system_prompt="s", user_prompt="u", timeout=5)
    assert result["_fallback"] is True
    assert "provider timed out" in result["_reason"]


def test_malformed_json_returns_explicit_fallback():
    client = FakeClient(
        lambda **_: LLMResponse(
            text="this is not json",
            input_tokens=10,
            output_tokens=5,
            cost_usd=0.0,
        )
    )
    service = LLMService(client)
    result = service.chat_json(system_prompt="s", user_prompt="u", max_tokens=32)
    assert result["_fallback"] is True
    assert "JSON parse error" in result["_reason"]


def test_unavailable_provider_returns_fallback_without_calling_provider():
    client = FakeClient(lambda **_: None, available=False)
    service = LLMService(client)
    result = service.chat_json(system_prompt="s", user_prompt="u")
    assert result["_fallback"] is True
    assert client.calls == []


def test_request_token_cap_and_timeout_reach_provider_client():
    client = FakeClient(
        lambda **_: LLMResponse(
            text='{"ok": true}', input_tokens=12, output_tokens=4, cost_usd=0.0
        )
    )
    service = LLMService(
        client,
        config=LLMServiceConfig(timeout=77, max_cost_usd=1.0),
        cost_tracker=CostTracker(max_cost_usd=1.0),
    )
    result = service.chat_json(
        system_prompt="s", user_prompt="u", max_tokens=64, timeout=9
    )
    assert result == {"ok": True}
    assert client.calls[0]["max_tokens"] == 64
    assert client.calls[0]["timeout"] == 9
    assert client.calls[0]["response_format"] == {"type": "json_object"}
    assert service.last_input_tokens == 12
    assert service.last_output_tokens == 4


def test_provider_errors_and_response_snippets_do_not_leak_api_key(caplog):
    secret = "sk-very-secret-live-key-9876543210"

    def fail(**_):
        raise RuntimeError(f"provider rejected Authorization: Bearer {secret}")

    client = FakeClient(fail, api_key=secret)
    service = LLMService(client)
    with caplog.at_level(logging.WARNING):
        result = service.chat_json(system_prompt="s", user_prompt="u")
    assert result["_fallback"] is True
    serialized = repr(result)
    assert secret not in serialized
    assert "[REDACTED]" in serialized
    assert all(secret not in record.getMessage() for record in caplog.records)

    echo_client = FakeClient(
        lambda **_: LLMResponse(
            text=f'not json but key={secret}',
            input_tokens=2,
            output_tokens=2,
            cost_usd=0.0,
        ),
        api_key=secret,
    )
    echo_service = LLMService(echo_client)
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        echo_result = echo_service.chat_json(system_prompt="s", user_prompt="u")
    assert echo_result["_fallback"] is True
    assert secret not in repr(echo_result)
    assert all(secret not in record.getMessage() for record in caplog.records)


def test_unknown_key_prefix_warning_does_not_include_key_material(monkeypatch, caplog):
    secret = "customprefix-very-secret-value-123456"
    for name in (
        "LLM_PROVIDER",
        "LLM_MODEL",
        "LLM_API_URL",
        "LLM_API_KEY",
        "ARGUS_ALLOW_AMBIENT_LLM_ENV",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("LLM_API_KEY", secret)
    with caplog.at_level(logging.WARNING):
        client = LLMClient(api_key=secret)
    assert client.is_available() is True
    assert all(secret not in record.getMessage() for record in caplog.records)
    assert all(secret[:8] not in record.getMessage() for record in caplog.records)
