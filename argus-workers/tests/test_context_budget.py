"""Tests for the Phase 10 25% context reserve.

The reserve exists so a long engagement cannot hand a provider a prompt with no
room left to answer in. These tests pin the two things that make it real: the
floor cannot be lowered by a small output cap or disabled by a ratio, and the
trim is contiguous and recent rather than silently overrunning the window.
"""

from __future__ import annotations

import math
from types import SimpleNamespace

import pytest

from runtime.context_budget import (
    CHARS_PER_TOKEN,
    DEFAULT_CONTEXT_WINDOW,
    DEFAULT_RESERVE_RATIO,
    MODEL_CONTEXT_WINDOWS,
    ContextBudget,
    context_window_for,
    estimate_tokens,
    fit_within,
)


class TestContextReserve:
    """The reserve is a floor, not a target, and cannot be switched off."""

    def test_a_quarter_of_the_window_is_reserved(self):
        budget = ContextBudget(window=128_000)
        assert budget.reserved == 32_000
        assert budget.usable == 96_000

    def test_the_default_ratio_is_a_quarter(self):
        assert DEFAULT_RESERVE_RATIO == 0.25

    def test_a_larger_output_cap_raises_the_reserve(self):
        budget = ContextBudget(window=128_000, output_tokens=50_000)
        assert budget.reserved == 50_000
        assert budget.usable == 78_000

    def test_a_smaller_output_cap_does_not_lower_the_reserve(self):
        budget = ContextBudget(window=128_000, output_tokens=100)
        assert budget.reserved == 32_000

    def test_the_reserve_never_exceeds_the_window(self):
        budget = ContextBudget(window=1000, output_tokens=5000)
        assert budget.reserved == 1000
        assert budget.usable == 0

    def test_the_reserve_cannot_be_disabled(self):
        with pytest.raises(ValueError, match="cannot be disabled"):
            ContextBudget(window=128_000, reserve_ratio=0)

    def test_reserving_the_whole_window_is_refused(self):
        with pytest.raises(ValueError, match="between 0 and 1"):
            ContextBudget(window=128_000, reserve_ratio=1.0)

    def test_a_non_positive_window_is_refused(self):
        with pytest.raises(ValueError, match="positive int"):
            ContextBudget(window=0)

    def test_a_negative_output_cap_is_refused(self):
        with pytest.raises(ValueError, match="non-negative"):
            ContextBudget(window=1000, output_tokens=-1)

    def test_the_budget_serialises_its_limits(self):
        assert ContextBudget(window=1000, output_tokens=100).to_dict() == {
            "window": 1000,
            "reserve_ratio": 0.25,
            "reserved": 250,
            "usable": 750,
            "output_tokens": 100,
        }


class TestModelWindows:
    """Per-provider windows, with a conservative fallback."""

    def test_a_dated_model_name_matches_its_prefix(self):
        assert context_window_for("claude-3-5-sonnet-20241022") == 200_000

    def test_the_longest_prefix_wins(self):
        assert (
            context_window_for("gpt-4.1-mini")
            == MODEL_CONTEXT_WINDOWS["gpt-4.1-mini"]
        )

    def test_an_unknown_model_gets_the_conservative_default(self):
        assert context_window_for("some-self-hosted-model") == DEFAULT_CONTEXT_WINDOW

    def test_an_empty_model_is_unknown(self):
        assert context_window_for("") == DEFAULT_CONTEXT_WINDOW

    def test_the_environment_override_wins(self, monkeypatch):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "8000")
        assert context_window_for("gpt-4o") == 8000

    def test_a_malformed_override_is_refused(self, monkeypatch):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "lots")
        with pytest.raises(ValueError, match="not an integer"):
            context_window_for("gpt-4o")

    def test_a_non_positive_override_is_refused(self, monkeypatch):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "0")
        with pytest.raises(ValueError, match="positive"):
            context_window_for("gpt-4o")

    def test_a_small_window_actually_binds(self, monkeypatch):
        # The reserve is only useful when the window is small enough to matter.
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "8000")
        budget = ContextBudget.for_model("any-model")
        assert budget.usable == 6000
        assert budget.usable < budget.window

    def test_for_model_defaults_to_the_configured_agent_model(self, monkeypatch):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "64000")
        budget = ContextBudget.for_model()
        assert budget.window == 64_000
        assert budget.usable == 48_000


class TestTokenEstimate:
    """The fallback is approximate, never below the old prose ratio, and
    deliberately pessimistic on the shapes prose ratio undercounts."""

    def test_empty_text_costs_nothing(self):
        assert estimate_tokens("") == 0

    def test_the_estimate_rounds_up(self):
        assert estimate_tokens("a" * CHARS_PER_TOKEN) == 1
        assert estimate_tokens("a" * (CHARS_PER_TOKEN + 1)) == 2

    def test_ordinary_prose_stays_at_the_prose_ratio(self):
        prose = "The quick brown fox jumps over the lazy dog. " * 5
        assert estimate_tokens(prose) == math.ceil(len(prose) / CHARS_PER_TOKEN)

    def test_python_source_is_not_undercounted(self):
        source = "def add(a, b):\n    return a + b\n"
        assert estimate_tokens(source) > math.ceil(len(source) / CHARS_PER_TOKEN)

    def test_json_tool_output_is_not_undercounted(self):
        payload = '{"endpoint": "/api/users", "status": 200, "ok": true}'
        assert estimate_tokens(payload) > math.ceil(len(payload) / CHARS_PER_TOKEN)

    def test_dense_symbols_are_counted_individually(self):
        symbols = "}}}}))))]]]]"
        assert estimate_tokens(symbols) == len(symbols)
        assert estimate_tokens(symbols) > math.ceil(
            len(symbols) / CHARS_PER_TOKEN
        )

    def test_long_urls_are_not_undercounted(self):
        url = (
            "https://example.com/api/v1/users?token=abcdef0123456789"
            "&redirect=/dashboard/settings"
        )
        assert estimate_tokens(url) > math.ceil(len(url) / CHARS_PER_TOKEN)

    def test_opaque_identifiers_count_at_two_characters(self):
        identifier = "a3f9c2d8e1b7"
        assert estimate_tokens(identifier) >= math.ceil(len(identifier) / 2)

    def test_the_structural_count_never_lowers_the_old_estimate(self):
        for text in (
            "a",
            "hello world",
            "x = 1",
            '{"a": [1, 2, 3]}',
            "https://example.com",
            "variable_name_with_underscores",
        ):
            assert estimate_tokens(text) >= math.ceil(len(text) / CHARS_PER_TOKEN)


class TestFitWithin:
    """Trimming is recent, contiguous and never overruns the budget."""

    def test_the_newest_entries_are_kept(self):
        entries = ["a" * 8, "b" * 8, "c" * 8]  # 2 tokens each
        kept, dropped = fit_within(entries, budget_tokens=4)
        assert kept == ["b" * 8, "c" * 8]
        assert dropped == 1

    def test_the_window_is_contiguous(self):
        # The newest fits, the middle does not, and the oldest must not be
        # re-admitted across the gap.
        kept, dropped = fit_within(["x" * 4, "y" * 100, "z" * 4], budget_tokens=2)
        assert kept == ["z" * 4]
        assert dropped == 2

    def test_a_zero_budget_drops_everything(self):
        assert fit_within(["a"], budget_tokens=0) == ([], 1)

    def test_a_negative_budget_drops_everything(self):
        assert fit_within(["a"], budget_tokens=-5) == ([], 1)

    def test_an_oversized_newest_entry_is_dropped_not_overrun(self):
        kept, dropped = fit_within(["a" * 100], budget_tokens=1)
        assert kept == []
        assert dropped == 1

    def test_a_custom_counter_is_used(self):
        kept, _ = fit_within(
            ["aa", "bb"], budget_tokens=1, count_tokens=lambda _text: 1
        )
        assert kept == ["bb"]

    def test_only_the_newest_tail_is_kept(self):
        kept, dropped = fit_within(["a"] * 10, budget_tokens=3)
        assert len(kept) == 3
        assert dropped == 7

    def test_an_empty_history_is_unchanged(self):
        assert fit_within([], budget_tokens=10) == ([], 0)


class TestAgentContextReserve:
    """The agent's prompt builder actually applies the reserve."""

    @staticmethod
    def _agent_with_history(entries: int = 40):
        from agent_loop import ReActAgent, ToolRegistry

        agent = ReActAgent(ToolRegistry(), max_iterations=1)
        for _ in range(entries):
            agent.add_to_history("tool", "x" * 2000)  # ~500 tokens each
        return agent

    def test_the_agent_context_fits_a_small_window(self, monkeypatch):
        # 4000-token window -> 3000 usable after the 25% reserve.
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "4000")
        agent = self._agent_with_history()
        assert estimate_tokens(agent.get_context()) <= 3000

    def test_an_explicit_larger_cap_is_still_capped_by_the_reserve(self, monkeypatch):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "4000")
        agent = self._agent_with_history()
        context = agent.get_context(max_tokens=100_000)
        assert estimate_tokens(context) <= 3000

    def test_a_large_window_respects_the_configured_agent_cap(self, monkeypatch):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "1000000")
        agent = self._agent_with_history()
        # The reserve is a ceiling; the configured cap is the binding limit.
        assert estimate_tokens(agent.get_context()) <= 6000

    def test_the_reserve_keeps_the_most_recent_observation(self, monkeypatch):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "4000")
        agent = self._agent_with_history(entries=5)
        agent.add_to_history("tool", "NEWEST-OBSERVATION")
        assert "NEWEST-OBSERVATION" in agent.get_context()

    # ── EngagementState path ──────────────────────────────────────────–

    @staticmethod
    def _engagement_state(observations):
        return SimpleNamespace(
            observations=observations,
            get_context=lambda max_entries=6: "\n".join(
                f"[{entry['role']}]: {entry['content']}"
                for entry in observations[-max_entries:]
            ),
        )

    @staticmethod
    def _engagement_observations(count: int = 8):
        filler = '{"key": "value"}, ' * 80
        return [{"role": "tool", "content": filler} for _ in range(count)]

    @staticmethod
    def _enable_engagement_state(monkeypatch):
        monkeypatch.setattr(
            "agent.react_agent._ff_enabled", lambda *args, **kwargs: True
        )

    def test_the_engagement_state_path_applies_the_reserve(self, monkeypatch):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "4000")
        agent = self._agent_with_history(entries=1)
        observations = self._engagement_observations()
        observations[2]["content"] = "OLDEST-MARKER " + observations[2]["content"]
        observations[-1]["content"] += " NEWEST-MARKER"
        agent.engagement_state = self._engagement_state(observations)
        self._enable_engagement_state(monkeypatch)

        context = agent.get_context()

        assert "NEWEST-MARKER" in context
        assert "OLDEST-MARKER" not in context
        assert estimate_tokens(context) <= 3000

    def test_the_engagement_state_path_ignores_a_larger_explicit_cap(
        self, monkeypatch
    ):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "4000")
        agent = self._agent_with_history(entries=1)
        agent.engagement_state = self._engagement_state(
            self._engagement_observations()
        )
        self._enable_engagement_state(monkeypatch)

        context = agent.get_context(max_tokens=100_000)

        assert estimate_tokens(context) <= 3000

    def test_the_engagement_state_path_respects_the_configured_cap(
        self, monkeypatch
    ):
        monkeypatch.setenv("LLM_CONTEXT_WINDOW", "1000000")
        agent = self._agent_with_history(entries=1)
        observations = self._engagement_observations()
        observations[2]["content"] = "OLDEST-MARKER " + observations[2]["content"]
        agent.engagement_state = self._engagement_state(observations)
        self._enable_engagement_state(monkeypatch)

        context = agent.get_context()

        # The reserve is a ceiling, not a target: 6000 configured tokens are
        # enough for all six recent observations, so none is dropped.
        assert "OLDEST-MARKER" in context
        assert estimate_tokens(context) <= 6000
