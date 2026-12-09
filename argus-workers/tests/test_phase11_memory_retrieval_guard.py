"""Phase 11 / P-B — the second memory window must honour the invalidation pass.

Why this file exists
--------------------
Continuity memory has exactly one sanctioned path into the model prompt: the
Phase 3 invalidation pass in ``agent/continuity_session.py`` renders a filtered
copy (``require_filtered=True``) and ``ReActAgent.continuity_context`` carries
it. That path is fail-closed and is covered by
``tests/test_memory_context_gating.py``.

There is a **second** window. ``ReActAgent._call_llm_for_action`` appends
``MemoryRetriever.get_observation_summary(self, ...)`` to the same
``memory_context`` string when the ``MEMORY_RETRIEVAL`` feature flag is on
(``agent/react_agent.py``, the "Memory context retrieval (Phase 5)" block). That
retriever reads ``EngagementState.observations`` — a different store from the
``EngagementMemory`` the invalidator evaluates — and applies **no** invalidation
filter.

Today the path is dormant: no production code constructs a ``MemoryRetriever``
and nothing passes ``memory_retriever=`` to a ``ReActAgent``, so the flag has
never fired in production. That is luck, not a guarantee. Enabling the flag and
supplying a retriever are each a one-line change, so the invariant has to be
pinned by a test *before* anyone makes either change.

What this test pins
-------------------
An observation that the real invalidation mechanism has marked untrusted must
not reach the model-bound prompt through the retriever window, even when
``MEMORY_RETRIEVAL`` is enabled.

The test deliberately uses the **production** classes on both sides:

* the real ``MemoryInvalidator`` decides the untrusted verdict (rule 3,
  ``authorization_changed``: the entry names a host the current authorization no
  longer covers), so the fixture does not invent its own notion of "bad entry";
* the real ``MemoryRetriever`` produces the second window, so the leak is the
  production behaviour and not a stub's.

Both windows are asserted, so a failure cannot be mistaken for a setup problem:

1. the invalidator marks the entry untrusted and ``usable_memory`` drops it
   (first window, expected to pass);
2. the retriever's own summary contains the canary (proves the leak source is
   live and the window was actually exercised);
3. the prompt handed to the model does not contain the canary (the assertion
   under test).

Expected state at the time of writing: **this test fails on assertion 3.** That
failure is the contract for the follow-up fix. It must not be silenced with
``xfail``, a weakened assertion, or by changing the feature flag's default.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from agent.continuity_memory import EngagementMemory
from agent.memory_invalidation import (
    REASON_AUTHORIZATION_CHANGED,
    STATE_INVALIDATED,
    MemoryInvalidator,
)
from agent.react_agent import ReActAgent
from agent.tool_registry import ToolRegistry
from runtime.engagement_state import EngagementState
from runtime.memory import MemoryRetriever
from tools.effective_scope import (
    POLICY_ALLOWLIST,
    SOURCE_POSTGRES,
    EffectiveScope,
    scope_fingerprint,
)

#: Unique, greppable canary. Anything that renders it into a prompt is a leak.
CANARY = "PB-LEAK-CANARY-8f3a1c"

ENGAGEMENT = "ENG-phase11-pb"

#: The host the observation is about. Deliberately outside the authorization
#: below, which is what makes the real invalidator mark the entry untrusted.
REVOKED_HOST = "retired.example.test"

#: The authorization the engagement now holds. Does not cover REVOKED_HOST.
AUTHORIZED_DOMAINS = ("authorized.example.test",)


def _recorded_at() -> str:
    """A fixed instant, so the fixture never depends on the wall clock."""
    return datetime(2026, 12, 9, 10, 0, tzinfo=UTC).isoformat()


def _revoked_observation() -> dict:
    """One observation about a host the authorization no longer covers."""
    return {
        "kind": "endpoint",
        "value": f"https://{REVOKED_HOST}/admin",
        "source_tool": "httpx",
        "sequence": 1,
        "recorded_at": _recorded_at(),
    }


def _memory_with(observation: dict) -> EngagementMemory:
    return EngagementMemory(
        engagement_id=ENGAGEMENT,
        observations=[observation],
        covered_through_sequence=1,
    )


def _current_scope() -> EffectiveScope:
    """The engagement's live authorization: authorized, but not for REVOKED_HOST."""
    scope_map = {"domains": list(AUTHORIZED_DOMAINS), "ipRanges": []}
    return EffectiveScope(
        engagement_id=ENGAGEMENT,
        policy=POLICY_ALLOWLIST,
        source=SOURCE_POSTGRES,
        scope=scope_map,
        fingerprint=scope_fingerprint(POLICY_ALLOWLIST, scope_map),
        error="",
    )


class _CapturingLLMService:
    """Stands in for ``LLMService`` only to capture the model-bound prompt.

    ``_call_llm_for_action`` builds ``user_prompt`` (including the memory
    context) and hands it to ``chat_json``. Recording those two arguments is the
    most direct observation of what the model would receive; the decision it
    returns is irrelevant to this test.
    """

    def __init__(self, tool_name: str) -> None:
        self._tool_name = tool_name
        self.system_prompt: str | None = None
        self.user_prompt: str | None = None

    def is_available(self) -> bool:
        return True

    def chat_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        **_kwargs: Any,
    ) -> dict:
        self.system_prompt = system_prompt
        self.user_prompt = user_prompt
        return {
            "tool": self._tool_name,
            "arguments": {},
            "reasoning": "captured by the P-B regression test",
        }

    def get_token_counts(self) -> tuple[int, int]:
        return (0, 0)


def _enable_memory_retrieval_only() -> Any:
    """Enable ``MEMORY_RETRIEVAL`` and leave every other flag at its default.

    Patching every flag to ``True`` would drag unrelated behaviour into the test
    and could change the prompt for reasons that have nothing to do with the
    second memory window.
    """

    def fake_flag(name: str, default: bool | None = None) -> bool:
        if name == "MEMORY_RETRIEVAL":
            return True
        return False

    return fake_flag


def test_invalidated_observation_cannot_reach_the_prompt_when_memory_retrieval_is_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The retriever window must not resurrect an invalidated observation."""
    observation = _revoked_observation()
    memory = _memory_with(observation)

    # ---- First window: the real invalidation pass -----------------------
    report = MemoryInvalidator().evaluate(memory, scope=_current_scope(), evidence=[])

    revoked = [
        decision
        for decision in report.decisions
        if decision.kind == "observation" and REVOKED_HOST in decision.key
    ]
    assert len(revoked) == 1, (
        "precondition: the real invalidator must have evaluated exactly one "
        f"observation decision for {REVOKED_HOST}, got {report.decisions!r}"
    )
    assert revoked[0].state == STATE_INVALIDATED
    assert revoked[0].reason == REASON_AUTHORIZATION_CHANGED
    assert revoked[0].trusted is False

    usable = report.usable_memory(memory)
    assert usable.observations == [], (
        "precondition: the sanctioned path must already drop the revoked "
        f"observation, got {usable.observations!r}"
    )

    # ---- The same observation, in the store the retriever reads ---------
    # A real EngagementState, because that is what production passes and what
    # MemoryRetriever.get_observation_summary reads (state.engagement_state
    # .observations, since ReActAgent itself has no `observations` attribute).
    state = EngagementState(engagement_id=ENGAGEMENT)
    state.observations.append(
        {
            "role": "tool",
            "content": (
                f"endpoint discovered: {CANARY} "
                f"https://{REVOKED_HOST}/admin"
            ),
        }
    )

    # The real retriever, not a stub: the leak under test is its behaviour.
    retriever = MemoryRetriever()
    agent = ReActAgent(
        ToolRegistry(),
        memory_retriever=retriever,
        engagement_state=state,
        engagement_id=ENGAGEMENT,
    )

    # Precondition: the second window is genuinely live and emits the canary.
    # If this fails, the test is mis-set-up and says nothing about the leak.
    second_window = retriever.get_observation_summary(agent, max_tokens=800)
    assert CANARY in second_window, (
        "precondition: MemoryRetriever must reproduce the revoked observation "
        f"for this test to be meaningful; it returned {second_window!r}"
    )

    # ---- Capture the actual model-bound prompt --------------------------
    registered = agent.registry.list_tools()
    assert registered, "precondition: the registry must expose at least one tool"
    llm = _CapturingLLMService(tool_name=registered[0]["name"])

    monkeypatch.setattr(
        "agent.react_agent._ff_enabled", _enable_memory_retrieval_only()
    )

    action = agent._call_llm_for_action(
        "find the next test", "", set(), None, llm_service=llm
    )
    assert action is not None, (
        "precondition: the tool-selection path must complete, otherwise no "
        "prompt was built and the assertion below is vacuous"
    )
    assert llm.user_prompt is not None, "precondition: no prompt was captured"

    # ---- The assertion under test --------------------------------------
    # The prompt is what the model sees. A revoked observation must not appear
    # in it by either window.
    assert CANARY not in llm.user_prompt, (
        "an observation the invalidation pass marked untrusted "
        f"({REASON_AUTHORIZATION_CHANGED}) reached the model prompt through "
        "MemoryRetriever, which applies no invalidation filter.\n"
        "The sanctioned continuity path dropped it "
        f"(usable.observations == []), so this is the second memory window.\n"
        "Responsible path: agent/react_agent.py::_call_llm_for_action, the "
        "'Memory context retrieval (Phase 5)' block, appending "
        "MemoryRetriever.get_observation_summary(...) to memory_context when "
        "MEMORY_RETRIEVAL is enabled.\n"
        f"Leaked canary: {CANARY}"
    )
