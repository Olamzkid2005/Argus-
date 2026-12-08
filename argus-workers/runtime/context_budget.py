"""The 25% context reserve every Python LLM path must leave (Phase 10, S12).

The source recommendation is to reserve capacity for what the next turn needs —
observations, errors, replanning, tool results, verification and reporting —
rather than filling the provider's window with history and discovering the
overflow when the call fails. The TUI implements this in
``packages/opencode/src/session/overflow.ts`` (``usable()``) and
``session/compaction.ts`` (``preserveRecentBudget``); the worker path had no
equivalent, so a long engagement could hand the provider a prompt with no room
left to answer in.

Two numbers matter and they are deliberately separate:

* **the reserve** — a fraction of the model's window (25% by default) held back
  for everything the model still has to say and do. It is a *floor*: a larger
  configured output cap raises it, a smaller one does not lower it.
* **the budget** — what remains for the prompt. Callers may impose a stricter
  cap (the agent's ``context_max_tokens`` is much smaller than any modern
  window); the reserve is the ceiling, never the target.

The reserve is not optional. ``ContextBudget`` refuses a ratio outside
``(0, 1)`` so a caller cannot silently disable it by passing zero, and an
unknown model gets the *smallest* sensible window rather than an optimistic one:
a window that is too large under-reserves, which is the failure direction this
module exists to prevent.

Token counts here are an approximation, not a tokeniser. No provider tokeniser
is available in the worker's dependency set, so :func:`estimate_tokens` takes
the larger of the prose ratio (4 characters per token) and a structural count
that charges punctuation, symbols, newlines and opaque identifiers. Prose sits
at the prose ratio; code, JSON and URLs sit above it, because that is where the
old ratio undercounted enough to overrun a prompt. The result is still only an
estimate and can be wrong in either direction; callers must not treat it as a
guarantee of the provider's count.
"""

from __future__ import annotations

import logging
import math
import os
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass

logger = logging.getLogger(__name__)

#: Characters per token in the prose floor estimate. English prose sits near
#: this; code, JSON and symbol-dense text tokenise worse, which the structural
#: count below corrects.
CHARS_PER_TOKEN = 4

#: A run of word characters, a single symbol/non-ASCII character, or a run of
#: whitespace. The structural estimator charges one unit per symbol and per
#: newline/indentation run, and scales word runs by length.
_TOKEN_UNIT = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]|\s+")

#: Length at which a mixed letter/digit run is treated as an opaque identifier
#: (hash, token, base64) rather than a word: those tokenise near 2 chars/token.
_OPAQUE_RUN_LENGTH = 8

#: The fraction of a model's window held back for the next turn.
DEFAULT_RESERVE_RATIO = 0.25

#: Window assumed for a model this module does not recognise. Chosen as the
#: smallest window among the providers Argus targets, so an unknown model
#: reserves at least as much as it needs instead of more than it has.
DEFAULT_CONTEXT_WINDOW = 128_000

#: Best-effort context windows, keyed by a model-name prefix. Matched by the
#: longest prefix so ``claude-3-5-sonnet-20241022`` finds ``claude-3-5-sonnet``.
#: Values are the provider's documented input window at the time of writing; the
#: reserve tolerates a stale value in the safe direction (a smaller real window
#: means the prompt is too big, so update the table when a provider changes).
MODEL_CONTEXT_WINDOWS: dict[str, int] = {
    "gpt-4o": 128_000,
    "gpt-4o-mini": 128_000,
    "gpt-4.1": 1_047_576,
    "gpt-4.1-mini": 1_047_576,
    "gpt-4.1-nano": 1_047_576,
    "o1": 200_000,
    "o3": 200_000,
    "o4-mini": 200_000,
    "claude-3-5-sonnet": 200_000,
    "claude-3-5-haiku": 200_000,
    "claude-3-7-sonnet": 200_000,
    "claude-sonnet-4": 200_000,
    "claude-opus-4": 200_000,
    "gemini-1.5": 1_048_576,
    "gemini-2": 1_048_576,
    "deepseek": 128_000,
}


def context_window_for(model: str | None) -> int:
    """Resolve the context window for *model*.

    Precedence: ``LLM_CONTEXT_WINDOW`` in the environment (an operator override
    for a provider not listed here), then the longest matching prefix in
    :data:`MODEL_CONTEXT_WINDOWS`, then :data:`DEFAULT_CONTEXT_WINDOW`.
    """
    override = os.getenv("LLM_CONTEXT_WINDOW")
    if override:
        try:
            value = int(override)
        except (TypeError, ValueError):
            raise ValueError(
                f"LLM_CONTEXT_WINDOW is not an integer: {override!r}"
            ) from None
        if value <= 0:
            raise ValueError(f"LLM_CONTEXT_WINDOW must be positive, got {value}")
        return value

    name = (model or "").strip().lower()
    matches = [
        (prefix, window)
        for prefix, window in MODEL_CONTEXT_WINDOWS.items()
        if name.startswith(prefix)
    ]
    if matches:
        return max(matches, key=lambda item: len(item[0]))[1]
    return DEFAULT_CONTEXT_WINDOW


@dataclass(frozen=True)
class ContextBudget:
    """How much of a model's window the prompt may use.

    Attributes:
        window: The model's input window in tokens.
        reserve_ratio: Fraction held back for the next turn; must be in (0, 1).
        output_tokens: The response cap the caller configured. A cap larger than
            the reserve raises it — an answer that needs 40k tokens needs the
            prompt to leave 40k — and a smaller one never lowers it.
    """

    window: int
    reserve_ratio: float = DEFAULT_RESERVE_RATIO
    output_tokens: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.window, int) or self.window <= 0:
            raise ValueError(f"context window must be a positive int, got {self.window!r}")
        if not (0 < self.reserve_ratio < 1):
            raise ValueError(
                "reserve_ratio must be between 0 and 1 exclusive; the context "
                f"reserve cannot be disabled (got {self.reserve_ratio!r})"
            )
        if self.output_tokens < 0:
            raise ValueError(
                f"output_tokens must be non-negative, got {self.output_tokens!r}"
            )

    @property
    def reserved(self) -> int:
        """Tokens held back: the larger of the ratio and the output cap."""
        return min(
            self.window,
            max(int(self.window * self.reserve_ratio), self.output_tokens),
        )

    @property
    def usable(self) -> int:
        """Tokens available to the prompt."""
        return self.window - self.reserved

    @classmethod
    def for_model(
        cls,
        model: str | None = None,
        *,
        reserve_ratio: float = DEFAULT_RESERVE_RATIO,
        output_tokens: int = 0,
    ) -> ContextBudget:
        """Build the budget for *model* (defaulting to the configured agent model)."""
        if model is None:
            from config.constants import LLM_AGENT_MODEL

            model = LLM_AGENT_MODEL
        return cls(
            window=context_window_for(model),
            reserve_ratio=reserve_ratio,
            output_tokens=output_tokens,
        )

    def to_dict(self) -> dict:
        return {
            "window": self.window,
            "reserve_ratio": self.reserve_ratio,
            "reserved": self.reserved,
            "usable": self.usable,
            "output_tokens": self.output_tokens,
        }


def _structural_tokens(text: str) -> int:
    """Count token-like units, penalising the shapes the prose ratio misses."""
    total = 0
    for match in _TOKEN_UNIT.finditer(text):
        unit = match.group()
        if unit[0].isspace():
            # A single space is absorbed into the next word; indentation and
            # line breaks cost a token of their own.
            if unit != " ":
                total += 1
            continue
        if len(unit) == 1:
            total += 1
            continue
        has_alpha = any(character.isalpha() for character in unit)
        has_digit = any(character.isdigit() for character in unit)
        if len(unit) >= _OPAQUE_RUN_LENGTH and has_alpha and has_digit:
            total += math.ceil(len(unit) / 2)
        else:
            total += math.ceil(len(unit) / 5)
    return total


def estimate_tokens(text: str) -> int:
    """Approximate the provider's token count for *text* (0 for empty input).

    No provider tokeniser is available here, so this is the larger of two
    approximations:

    * the prose ratio, ``ceil(len(text) / 4)``;
    * a structural count: one per punctuation/symbol or non-ASCII character,
      one per newline or indentation run, ``len/5`` per word, and ``len/2``
      for an opaque mixed letter/digit identifier.

    Taking the larger keeps the estimate at or above the old prose ratio — it
    never makes an underestimate worse — and raises it where code, JSON, URLs
    and dense symbols tokenise far worse than prose. It is still approximate in
    both directions: a provider may count more, so a caller must leave its own
    safety margin rather than treat this as a guarantee.
    """
    if not text:
        return 0
    return max(math.ceil(len(text) / CHARS_PER_TOKEN), _structural_tokens(text))


def fit_within(
    entries: Sequence[str],
    *,
    budget_tokens: int,
    count_tokens: Callable[[str], int] = estimate_tokens,
) -> tuple[list[str], int]:
    """Keep the newest *entries* that fit in *budget_tokens*.

    The window is contiguous and recent: entries are taken from the end until
    the next one would exceed the budget, then the scan stops. Older entries are
    not re-admitted after a large one, because a gap in the middle of an
    observation history is more misleading than dropping the older tail.

    Args:
        entries: Observation strings, oldest first.
        budget_tokens: The token allowance for these entries.
        count_tokens: The counter to use; default is the character estimate.

    Returns:
        ``(kept, dropped)`` where ``kept`` is oldest-first and never exceeds the
        budget. A single entry larger than the whole budget yields ``([], n)``:
        the caller must say so rather than silently overrun the window.
    """
    entries = list(entries)
    if budget_tokens <= 0:
        return [], len(entries)
    kept: list[str] = []
    used = 0
    for entry in reversed(entries):
        cost = count_tokens(entry)
        if used + cost > budget_tokens:
            break
        kept.append(entry)
        used += cost
    kept.reverse()
    return kept, len(entries) - len(kept)
