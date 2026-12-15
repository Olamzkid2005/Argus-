"""
LLM Service - Unified interface for LLM interactions.

Hides: provider dispatch, prompt building, JSON parsing and schema validation,
retry with exponential backoff, per-engagement cost tracking and enforcement,
and a single fallback strategy used by all callers.

Replaces scattered LLM call logic in:
- agent/react_agent.py (_call_llm_for_action)
- llm_synthesizer.py (synthesize)
- llm_report_generator.py (generate_report)
"""

import json
import logging
import re
import time as _time
from collections.abc import Callable
from dataclasses import dataclass

from config.constants import (
    LLM_AGENT_TEMPERATURE,
    LLM_AGENT_TIMEOUT_SECONDS,
)
from llm_client import LLMClient, LLMResponse

logger = logging.getLogger(__name__)


def _scan_openers(text: str) -> list[int]:
    """Return candidate JSON-start positions (``{`` preferred, then ``[``).

    Object literals are far more common in structured LLM output than arrays,
    so all ``{`` positions are tried before any ``[`` positions.
    """
    positions: list[int] = []
    for idx, ch in enumerate(text):
        if ch == "{":
            positions.append(idx)
    for idx, ch in enumerate(text):
        if ch == "[" and idx not in positions:
            positions.append(idx)
    return positions


class CostTracker:
    """Tracks cumulative LLM cost per engagement.

    M-v4-18: exceeded() accepts an optional estimate parameter to check
    whether the cost cap would be exceeded *before* adding the cost.
    This prevents the first call that pushes over the cap from being
    processed in full (the overshoot pattern).
    """

    def __init__(self, max_cost_usd: float = 5.00):  # Blocker 4: raised from $0.25
        self.total = 0.0
        self.max_cost = max_cost_usd

    def add(self, cost: float):
        self.total += cost

    def exceeded(self, estimated_cost: float = 0.0) -> bool:
        """Check if total cost has exceeded the cap, optionally including
        an estimated upcoming cost to prevent overshoot (M-v4-18).

        Args:
            estimated_cost: If provided, checks whether total + estimated_cost
                           would exceed the cap, preventing the first overshoot.

        Returns:
            True if the cap is exceeded (or would be exceeded).
        """
        return (self.total + estimated_cost) > self.max_cost


@dataclass
class LLMServiceConfig:
    """Configuration for LLMService."""

    temperature: float = LLM_AGENT_TEMPERATURE
    timeout: int = LLM_AGENT_TIMEOUT_SECONDS
    max_cost_usd: float = 5.00  # Blocker 4: raised from $0.25


class LLMService:
    """
    One interface for all LLM interactions.

    Usage:
        service = LLMService(llm_client)
        result = service.chat_json(
            system_prompt=SYSTEM_PROMPT,
            user_prompt="...",
            max_tokens=2000,
        )
    """

    def __init__(
        self,
        llm_client: LLMClient,
        config: LLMServiceConfig | None = None,
        cost_tracker: "CostTracker" = None,
    ):
        self._client = llm_client
        self._config = config or LLMServiceConfig()
        self._cost_tracker = cost_tracker or CostTracker(
            max_cost_usd=self._config.max_cost_usd
        )
        # Token tracking for governance integration (blocker 48)
        self._last_input_tokens: int = 0
        self._last_output_tokens: int = 0
        self._last_cost_usd: float = 0.0

    @property
    def last_input_tokens(self) -> int:
        """Input tokens from the most recent successful LLM call."""
        return self._last_input_tokens

    @property
    def last_cost_usd(self) -> float:
        """Actual cost of the most recent LLM call, for the budget ledger."""
        return self._last_cost_usd

    @property
    def last_output_tokens(self) -> int:
        """Output tokens from the most recent successful LLM call."""
        return self._last_output_tokens

    def is_available(self) -> bool:
        """Check if the underlying LLM client is available for use."""
        return self._client is not None and self._client.is_available()

    def _sanitise(self, text: object) -> str:
        """Remove the configured API key and known secret patterns from text."""
        value = str(text or "")
        key = getattr(self._client, "api_key", None)
        if isinstance(key, str) and len(key) >= 4:
            value = value.replace(key, "[REDACTED]")
        try:
            from utils.logging_utils import redact_string

            value = redact_string(value)
        except Exception:  # noqa: BLE001 - redaction must not break a call
            pass
        return value

    def chat_json(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        max_tokens: int = 500,
        temperature: float | None = None,
        timeout: float | None = None,
        on_usage: "Callable[[int, int], None] | None" = None,
    ) -> dict | list:
        """
        Call LLM and return parsed JSON dict.

        Tracks actual input/output token counts from the LLM response
        (blocker 48). These are accessible via last_input_tokens and
        last_output_tokens properties.

        Returns a dict (never None, never raises). On error, returns a fallback dict.
        """
        from utils.logging_utils import ScanLogger

        slog = ScanLogger("llm_service")
        slog.llm_start(
            self._client.model if hasattr(self._client, "model") else "unknown",
            system_prompt[:60],
        )
        start = _time.time()

        self._last_cost_usd = 0.0

        if not self._client.is_available():
            slog.llm_result("LLM not available")
            return self._fallback("LLM not available")

        try:
            raw = self._client.chat_sync(
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                temperature=temperature or self._config.temperature,
                max_tokens=max_tokens,
                response_format={"type": "json_object"},
                # The caller may clamp this to the engagement deadline; the
                # configured timeout remains the default.
                timeout=timeout if timeout is not None else self._config.timeout,
            )

            response_text = raw.text if isinstance(raw, LLMResponse) else str(raw)
            cost = raw.cost_usd if isinstance(raw, LLMResponse) else 0.0

            # Report actual provider-reported token usage to the caller as soon
            # as it is known, before any fallback path can discard the call.
            # The invocation is synchronous, so a shared meter records the
            # right counts for this call rather than reading racy instance
            # attributes from another thread later.
            if isinstance(raw, LLMResponse):
                self._last_input_tokens = raw.input_tokens
                self._last_output_tokens = raw.output_tokens
                if on_usage is not None:
                    try:
                        on_usage(raw.input_tokens, raw.output_tokens)
                    except Exception:  # noqa: BLE001 — accounting must not fail a call
                        logger.debug("on_usage callback failed", exc_info=True)

            if self._cost_tracker.exceeded(cost):
                logger.warning(
                    "Cost cap would be exceeded ($%.4f + %.4f), using fallback",
                    self._cost_tracker.total,
                    cost,
                )
                return self._fallback("Cost cap exceeded")

            self._cost_tracker.add(cost)
            self._last_cost_usd = cost

            try:
                parsed = self._extract_json(response_text)
                if parsed is None:
                    logger.warning(
                        "LLM returned non-JSON response (%.200r...), using fallback",
                        self._sanitise(response_text)[:200],
                    )
                    return self._fallback(
                        "JSON parse error: no JSON object recovered"
                    )
                duration_ms = int((_time.time() - start) * 1000)
                # Track actual token counts for governance (blocker 48)
                if isinstance(raw, LLMResponse):
                    self._last_input_tokens = raw.input_tokens
                    self._last_output_tokens = raw.output_tokens
                tokens = raw.output_tokens if isinstance(raw, LLMResponse) else 0
                slog.llm_complete(
                    self._client.model if hasattr(self._client, "model") else "unknown",
                    duration_ms=duration_ms,
                    tokens=tokens,
                    cost=cost,
                )
                # Validate that the response is a dict or list (callers expect structured data)
                if not isinstance(parsed, (dict, list)):
                    logger.warning(
                        "LLM returned unexpected type %s, using fallback",
                        type(parsed).__name__,
                    )
                    return self._fallback(
                        "Unexpected response type (expected dict or list)"
                    )
                return parsed
            except ValueError as e:
                reason = self._sanitise(e)
                logger.warning(
                    "LLM returned non-JSON response (%.200r...), using fallback: %s",
                    self._sanitise(response_text)[:200],
                    reason,
                )
                return self._fallback(f"JSON parse error: {reason}")

        except Exception as e:
            reason = self._sanitise(e)
            slog.llm_result("Failed: %s", reason)
            logger.warning("LLM call failed: %s", reason)
            return self._fallback(reason)

    @staticmethod
    def _extract_json(response_text: str) -> dict | list | None:
        """Parse JSON from an LLM response, tolerating production quirks.

        Even with ``response_format={"type": "json_object"}``, models routinely
        wrap the payload in markdown fences (````` ```json ... ``` `````) or pad it
        with prose. Recovery ladder:

        1. Direct ``json.loads``
        2. Strip a single ````` ```json ... ``` ````` fence
        3. Extract the first balanced ``{...}``/``[...]`` block via brace matching
        4. ``json5``-style cleanup (trailing commas, single quotes) as a last resort

        Returns the parsed object, or ``None`` when no JSON could be recovered.
        """
        text = (response_text or "").strip()
        if not text:
            return None

        # 1. Direct parse
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass

        # 2. Markdown-fenced block
        if "```" in text:
            m = re.search(
                r"```(?:json)?\s*(.+?)```", text, re.DOTALL | re.IGNORECASE
            )
            if m:
                try:
                    return json.loads(m.group(1).strip())
                except json.JSONDecodeError:
                    pass

        # 3. First balanced {...} / [...] block (prose-wrapped JSON).
        # Skips braces that appear inside prose (e.g. "See {note} the plan:")
        # by trying each candidate start position in order.
        for start in _scan_openers(text):
            opener = text[start]
            closer = "}" if opener == "{" else "]"
            depth = 0
            in_str = False
            escape = False
            for i in range(start, len(text)):
                ch = text[i]
                if in_str:
                    if escape:
                        escape = False
                    elif ch == "\\":
                        escape = True
                    elif ch == '"':
                        in_str = False
                    continue
                if ch == '"':
                    in_str = True
                elif ch == opener:
                    depth += 1
                elif ch == closer:
                    depth -= 1
                    if depth == 0:
                        candidate = text[start : i + 1]
                        try:
                            return json.loads(candidate)
                        except json.JSONDecodeError:
                            # Not the JSON we want (unbalanced prose brace) —
                            # keep scanning from the next candidate opener.
                            break

        # 4. Last resort: json5-ish cleanup (trailing commas, single quotes)
        try:
            import json5  # type: ignore  # optional dependency

            return json5.loads(text)
        except ImportError:
            pass
        except Exception:
            pass

        return None

    def _fallback(self, reason: str) -> dict:
        """Single fallback response for all callers."""
        from utils.logging_utils import ScanLogger

        reason = self._sanitise(reason)

        # Phase 12 / DEF-001: a fallback is placeholder output, not analysis.
        # Record it so the run outcome cannot report full success.
        try:
            from assessment_outcome import record_llm_failure

            record_llm_failure(reason)
        except Exception:  # noqa: BLE001 — accounting must not fail a call
            logger.debug("Could not record LLM fallback", exc_info=True)

        slog = ScanLogger("llm_service")
        slog.warn("Fallback: %s", reason)
        logger.warning(
            "LLM service using FALLBACK response — reason: %s. "
            "All downstream analysis will be placeholder data.",
            reason,
        )
        return {
            "_fallback": True,
            "_reason": reason,
            "_error": True,  # signal to callers that this is NOT real analysis
            "executive_summary": f"Analysis unavailable ({reason}). This is an automated fallback — do not treat as real analysis.",
            "risk_level": "unknown",  # unknown, not medium — don't mask failures
            "priority_findings": [],
            "attack_chains": [],
            "fp_candidates": [],
            "analyst_notes": f"LLM unavailable: {reason}",
        }
