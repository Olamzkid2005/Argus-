"""Phase 11 / P-B — the second memory window must honour the invalidation pass.

Why this file exists
--------------------
Continuity memory has exactly one sanctioned path into the model prompt: the
Phase 3 invalidation pass in ``agent/continuity_session.py`` renders a filtered
copy (``require_filtered=True``) and ``ReActAgent.continuity_context`` carries
it. That path is fail-closed and is covered by
``tests/test_memory_context_gating.py``.

There used to be a **second** window. ``ReActAgent._call_llm_for_action``
appended ``MemoryRetriever.get_observation_summary(self, ...)`` to the same
``memory_context`` string when the ``MEMORY_RETRIEVAL`` feature flag was on.
That retriever reads ``EngagementState.observations`` — a different store from
the ``EngagementMemory`` the invalidator evaluates — and applied **no**
invalidation filter, so an entry the invalidator had marked untrusted could
reappear in the prompt through it.

The path was dormant in production: nothing constructed a ``MemoryRetriever``
and nothing passed ``memory_retriever=`` to a ``ReActAgent``. That was luck, not
a guarantee — each was a one-line change away from being live.

What this test pins
-------------------
An observation that the real invalidation mechanism has marked untrusted must
not reach the model-bound prompt, even when ``MEMORY_RETRIEVAL`` is enabled.

The test deliberately uses the **production** classes on both sides:

* the real ``MemoryInvalidator`` decides the untrusted verdict (rule 3,
  ``authorization_changed``: the entry names a host the current authorization no
  longer covers), so the fixture does not invent its own notion of "bad entry";
* the real ``MemoryRetriever`` produces the raw window, so the fixture does not
  invent its own notion of "leaky retriever".

Four assertions, in order, so a failure cannot be mistaken for a setup problem:

1. the invalidator marks the entry untrusted and ``usable_memory`` drops it
   (sanctioned path);
2. the standalone retriever's own summary still contains the canary, proving
   the class is unfiltered **by design** and must therefore never be wired into
   the prompt;
3. ``ReActAgent`` exposes no memory-retrieval injection point — the dormant
   kwarg is gone, so the window cannot be reopened by passing a retriever;
4. with ``MEMORY_RETRIEVAL`` enabled, the prompt handed to the model does not
   contain the canary. The flag is still a registered feature flag, so this is
   the assertion that keeps it from ever gating a second prompt window again.

History: this test was written first and **failed** at assertion 4 while the
second window existed (Phase 11.1.2, draft PR #69). It passes unchanged once
Phase 11.2.1 removed the window. The security invariant — ``CANARY not in
prompt`` — has never been weakened, xfailed, or skipped.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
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
    """A recent instant, inside the observation TTL, so authority is the reason."""
    return (datetime.now(UTC) - timedelta(hours=1)).isoformat()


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
        return name == "MEMORY_RETRIEVAL"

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

    # The real retriever, not a stub: the class is unfiltered by design, which
    # is exactly why it must never be wired into the prompt.
    retriever = MemoryRetriever()
    agent = ReActAgent(
        ToolRegistry(),
        engagement_state=state,
        engagement_id=ENGAGEMENT,
    )

    # ---- Assertion 2: the raw retriever still emits the canary ----------
    # The retriever is not broken and was not "fixed" by agents. It renders
    # state.observations verbatim. That is its job, and it is why the agent must
    # not call it. If this ever stops holding, the class changed and this test's
    # premise needs revisiting.
    raw_window = retriever.get_observation_summary(state, max_tokens=800)
    assert CANARY in raw_window, (
        "premise: MemoryRetriever renders state.observations verbatim and must "
        "therefore still expose the invalidated observation when called "
        f"directly; it returned {raw_window!r}"
    )

    # ---- Assertion 3: no injection point on the agent -------------------
    # The dormant kwarg is gone. Re-adding it must fail here rather than
    # silently reintroduce a second memory window.
    assert not hasattr(agent, "memory_retriever"), (
        "ReActAgent must not hold a memory retriever: memory reaches the "
        "prompt only through the invalidation-filtered continuity context"
    )
    with pytest.raises(TypeError):
        ReActAgent(
            ToolRegistry(),
            memory_retriever=retriever,
            engagement_state=state,
            engagement_id=ENGAGEMENT,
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

    # ---- Assertion 4: enabling the flag cannot reopen the bypass --------
    # This is the security invariant. The flag is still a registered feature
    # flag; flipping it must confer no prompt window at all.
    assert CANARY not in llm.user_prompt, (
        "an observation the invalidation pass marked untrusted "
        f"({REASON_AUTHORIZATION_CHANGED}) reached the model prompt while "
        "MEMORY_RETRIEVAL was enabled.\n"
        "The sanctioned continuity path dropped it "
        f"(usable.observations == []), and the raw retriever still renders it "
        f"({raw_window!r}), so something wired the raw retriever back into "
        "prompt construction.\n"
        "Responsible area: agent/react_agent.py::_call_llm_for_action, the "
        "memory-context block. There must be exactly one window there, and it "
        "must be the invalidation-filtered continuity context.\n"
        f"Leaked canary: {CANARY}"
    )


def test_the_sanctioned_window_still_reaches_the_prompt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The guard above must not be satisfied by starving the prompt of memory.

    Assertion 4 in the main test checks the canary is absent. On its own that
    would also be true if memory were simply never injected, which would defeat
    the feature rather than secure it. This test pins the other half: the
    invalidation-filtered continuity context **is** rendered into the model
    prompt, and the raw, unfiltered retriever output is not.

    Together the two tests say: exactly one memory window, and it is the
    filtered one.
    """
    observation = _revoked_observation()
    memory = _memory_with(observation)
    report = MemoryInvalidator().evaluate(memory, scope=_current_scope(), evidence=[])
    usable = report.usable_memory(memory)

    # Must be empty here: the whole point is the canary cannot be in it.
    assert usable.observations == []

    # The same observation, raw, as the retriever would render it.
    state = EngagementState(engagement_id=ENGAGEMENT)
    state.observations.append(
        {"role": "tool", "content": f"endpoint discovered: {CANARY} https://{REVOKED_HOST}/admin"}
    )
    raw_window = MemoryRetriever().get_observation_summary(state, max_tokens=800)
    assert CANARY in raw_window

    # A filtered continuity context carrying a marker that is *not* the canary.
    marker = "CONTINUITY-MARKER-filtered-ok"
    agent = ReActAgent(
        ToolRegistry(),
        engagement_state=state,
        engagement_id=ENGAGEMENT,
        continuity_context=f"{marker}",
    )

    registered = agent.registry.list_tools()
    assert registered
    llm = _CapturingLLMService(tool_name=registered[0]["name"])
    monkeypatch.setattr(
        "agent.react_agent._ff_enabled", _enable_memory_retrieval_only()
    )

    agent._call_llm_for_action("find the next test", "", set(), None, llm_service=llm)
    assert llm.user_prompt is not None

    # The sanctioned window is live: its content reaches the model.
    assert marker in llm.user_prompt, (
        "the invalidation-filtered continuity context must still reach the "
        "prompt; if it does not, the main guard is passing only because memory "
        "is never injected"
    )
    # The second window is gone: its content does not.
    assert CANARY not in llm.user_prompt
