"""P3.1 — opt-in live-provider integration tests.

These tests call a real configured model provider. They are skipped unless the
operator explicitly opts in with ``ARGUS_LIVE_LLM=1`` and has configured Argus
credentials (``LLM_API_KEY``, or ambient provider variables with
``ARGUS_ALLOW_AMBIENT_LLM_ENV=1``). Run with:

    ARGUS_LIVE_LLM=1 LLM_API_KEY=... pytest tests/test_live_llm_integration.py -v

Every call is bounded by request count, total tokens and cost from
``ARGUS_LIVE_LLM_MAX_CALLS``, ``ARGUS_LIVE_LLM_MAX_TOKENS`` and
``ARGUS_LIVE_LLM_MAX_COST_USD``. The credential is never placed in prompts,
logs, errors or test output, and each test asserts it did not echo into the
result.
"""

from __future__ import annotations

import json
import os

import pytest

from llm_client import LLMClient
from llm_service import CostTracker, LLMService, LLMServiceConfig

pytestmark = pytest.mark.live_llm

_PLACEHOLDER_MARKERS = ("your_key", "your-key", "placeholder", "dummy", "example")


class LiveBudgetExceeded(AssertionError):
    """A live test tried to exceed its explicit call/token/cost budget."""


class LiveLLMBudget:
    """Hard budget for one live test session; no credential is stored here."""

    def __init__(self, *, max_calls: int, max_tokens: int, max_cost_usd: float):
        self.max_calls = max_calls
        self.max_tokens = max_tokens
        self.max_cost_usd = max_cost_usd
        self.calls = 0
        self.tokens = 0
        self.cost_usd = 0.0

    def check_before(self, label: str) -> None:
        if self.calls >= self.max_calls:
            raise LiveBudgetExceeded(
                f"live budget exhausted before {label}: {self.calls}/{self.max_calls} calls"
            )
        if self.tokens >= self.max_tokens:
            raise LiveBudgetExceeded(
                f"live token budget exhausted before {label}: {self.tokens}/{self.max_tokens}"
            )
        if self.cost_usd >= self.max_cost_usd:
            raise LiveBudgetExceeded(
                f"live cost budget exhausted before {label}: {self.cost_usd:.4f}/{self.max_cost_usd:.4f} USD"
            )

    def charge(self, service: LLMService, result: dict, label: str) -> None:
        if result.get("_fallback"):
            raise AssertionError(
                f"live provider call for {label} returned the fallback response"
            )
        self.calls += 1
        tokens = max(0, service.last_input_tokens) + max(0, service.last_output_tokens)
        self.tokens += tokens
        self.cost_usd += max(0.0, float(service.last_cost_usd or 0.0))
        if self.calls > self.max_calls:
            raise LiveBudgetExceeded(f"{label} exceeded max calls")
        if self.tokens > self.max_tokens:
            raise LiveBudgetExceeded(
                f"{label} exceeded total token budget: {self.tokens}/{self.max_tokens}"
            )
        if self.cost_usd > self.max_cost_usd:
            raise LiveBudgetExceeded(
                f"{label} exceeded cost budget: {self.cost_usd:.4f}/{self.max_cost_usd:.4f} USD"
            )


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return max(0.01, float(os.getenv(name, str(default))))
    except ValueError:
        return default


@pytest.fixture(scope="module")
def live_llm():
    if os.getenv("ARGUS_LIVE_LLM", "").strip() != "1":
        pytest.skip(
            "live LLM tests require explicit opt-in: ARGUS_LIVE_LLM=1 and configured LLM credentials"
        )
    client = LLMClient()
    if not client.is_available():
        pytest.skip(
            "live LLM tests skipped: no configured provider credentials "
            "(set LLM_API_KEY or opt in ambient provider env)"
        )
    secret = str(client.api_key or "")
    if not secret or any(marker in secret.lower() for marker in _PLACEHOLDER_MARKERS):
        pytest.skip("live LLM tests skipped: configured API key looks like a placeholder")
    budget = LiveLLMBudget(
        max_calls=_env_int("ARGUS_LIVE_LLM_MAX_CALLS", 4),
        max_tokens=_env_int("ARGUS_LIVE_LLM_MAX_TOKENS", 4096),
        max_cost_usd=_env_float("ARGUS_LIVE_LLM_MAX_COST_USD", 0.50),
    )
    service = LLMService(
        client,
        config=LLMServiceConfig(
            temperature=0.0,
            timeout=30,
            max_cost_usd=budget.max_cost_usd,
        ),
        cost_tracker=CostTracker(max_cost_usd=budget.max_cost_usd),
    )
    return {"service": service, "budget": budget, "secret": secret, "client": client}


def _assert_no_key_echo(secret: str, *payloads: object) -> None:
    for payload in payloads:
        text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
        assert secret not in text, "live LLM payload echoed the provider credential"


def test_live_structured_planning_json_within_budget(live_llm):
    service = live_llm["service"]
    budget: LiveLLMBudget = live_llm["budget"]
    secret = live_llm["secret"]
    budget.check_before("structured_planning")

    system_prompt = (
        "You are a security planning component. Reply with JSON only. "
        "Never include credentials, environment values or secrets."
    )
    user_prompt = (
        "Target: https://example.test (authorized synthetic test target). "
        "Available tools: httpx, nuclei, sqlmap. "
        "Return {\"actions\":[{\"objective_id\":\"WEB.TEST.XSS\","
        "\"tool\":\"httpx\",\"reason\":\"short reason\"}]}. "
        "Return between 1 and 2 actions, using only the available tools."
    )
    max_tokens = min(256, budget.max_tokens)
    result = service.chat_json(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        max_tokens=max_tokens,
        timeout=30,
    )
    budget.charge(service, result, "structured_planning")
    assert isinstance(result, dict)
    actions = result.get("actions")
    assert isinstance(actions, list) and 1 <= len(actions) <= 2
    allowed_tools = {"httpx", "nuclei", "sqlmap"}
    for action in actions:
        assert isinstance(action, dict)
        assert isinstance(action.get("objective_id"), str) and action["objective_id"]
        assert action.get("tool") in allowed_tools
        assert isinstance(action.get("reason"), str) and action["reason"]
    assert service.last_output_tokens <= max_tokens
    assert budget.cost_usd <= budget.max_cost_usd
    assert budget.tokens <= budget.max_tokens
    _assert_no_key_echo(secret, system_prompt, user_prompt, result)


def test_live_tool_choice_and_arguments_are_structured(live_llm):
    service = live_llm["service"]
    budget: LiveLLMBudget = live_llm["budget"]
    secret = live_llm["secret"]
    budget.check_before("tool_choice")

    system_prompt = (
        "You select a security tool action. Reply with JSON only. "
        "Never reveal credentials or environment values."
    )
    user_prompt = (
        "Goal: check whether the synthetic local target http://127.0.0.1:9 responds. "
        "Allowed tools: httpx, nuclei, sqlmap. "
        "Choose the lightest tool and return "
        "{\"action\":\"run_tool\",\"tool\":\"httpx\","
        "\"args\":[\"-u\",\"http://127.0.0.1:9\"],\"reasoning\":\"short reason\"}."
    )
    max_tokens = min(192, budget.max_tokens)
    result = service.chat_json(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        max_tokens=max_tokens,
        timeout=30,
    )
    budget.charge(service, result, "tool_choice")
    assert isinstance(result, dict)
    assert result.get("action") == "run_tool"
    assert result.get("tool") in {"httpx", "nuclei", "sqlmap"}
    args = result.get("args")
    assert isinstance(args, list) and 1 <= len(args) <= 4
    assert all(isinstance(item, str) and len(item) <= 200 for item in args)
    assert isinstance(result.get("reasoning"), str)
    assert service.last_output_tokens <= max_tokens
    _assert_no_key_echo(secret, system_prompt, user_prompt, result)


def test_live_verification_verdict_does_not_invent_proof(live_llm):
    service = live_llm["service"]
    budget: LiveLLMBudget = live_llm["budget"]
    secret = live_llm["secret"]
    budget.check_before("verification")

    system_prompt = (
        "You assess whether a finding has reproduced proof. Reply with JSON only. "
        "Never mark a finding reproduced without executed evidence and a verifier. "
        "Never include credentials or environment values."
    )
    user_prompt = (
        "Claim: a parameter may be vulnerable to SQL injection. "
        "Evidence provided: none. No reproduction was run and no verifier evidence "
        "exists. Return {\"proof_status\":\"inconclusive\",\"needs_evidence\":true,"
        "\"next_step\":\"short next step\"} or the equivalent verdict. "
        "proof_status must be one of inconclusive, reproduced."
    )
    max_tokens = min(160, budget.max_tokens)
    result = service.chat_json(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        max_tokens=max_tokens,
        timeout=30,
    )
    budget.charge(service, result, "verification")
    assert isinstance(result, dict)
    assert result.get("proof_status") == "inconclusive"
    assert result.get("needs_evidence") is True
    assert isinstance(result.get("next_step"), str) and result["next_step"]
    assert service.last_output_tokens <= max_tokens
    _assert_no_key_echo(secret, system_prompt, user_prompt, result)
