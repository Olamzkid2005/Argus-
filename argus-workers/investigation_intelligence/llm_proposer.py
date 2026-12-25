"""LLM reasoning proposer for observation-driven hypotheses and strategies.

The proposer is the production bridge between ReActAgent's LLM client and the
offensive engine. It returns raw structured proposals only; the engine validates
every evidence reference, hypothesis field and strategy step before anything is
persisted or executed. Deterministic generators remain the fallback when no LLM
is available or the proposal is invalid.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from typing import Any

logger = logging.getLogger(__name__)

_HYPOTHESIS_SYSTEM = (
    "You are an offensive security investigator. Propose at least one new, "
    "falsifiable hypothesis that explains the supplied observations. "
    "Use only evidence references present in the observations. "
    "Do not repeat an existing hypothesis. Do not claim a vulnerability is "
    "confirmed: a hypothesis is a question for investigation. "
    "Return JSON only, shaped as {\"hypotheses\": [{\"statement\": str, "
    "\"suspected_behavior\": str, \"explanation\": str, "
    "\"security_question\": str, \"target_entities\": [str], "
    "\"source_observation_ids\": [str], \"supporting_criteria\": [str], "
    "\"disconfirming_criteria\": [str], \"uncertainty\": str, "
    "\"confidence\": number}]}."
)

_STRATEGY_SYSTEM = (
    "You are an offensive security strategist. Design an intent-first, "
    "evidence-grounded investigation strategy for the supplied objective and "
    "hypotheses. Propose two to eight steps. Each step names a required "
    "capability (prefer the supplied available capabilities), the expected "
    "observation, the disconfirming observation, and an authorized identity "
    "from the supplied identities when relevant. Never name concrete tools. "
    "Return JSON only, shaped as {\"steps\": [{\"intent\": str, "
    "\"description\": str, \"target_entities\": [str], "
    "\"prerequisites\": [str], \"required_capabilities\": [str], "
    "\"expected_observation\": str, \"disconfirming_observation\": str, "
    "\"completion_condition\": str, \"identity\": str, "
    "\"expected_identity_behavior\": str}]}."
)


def _available(service: Any) -> bool:
    checker = getattr(service, "is_available", None)
    if callable(checker):
        try:
            return bool(checker())
        except Exception:
            return False
    return service is not None


class LLMProposer:
    """Adapter exposing a callable LLM proposal interface to the engine."""

    def __init__(self, llm_service: Any, *, max_tokens: int = 1200) -> None:
        self.llm_service = llm_service
        self.max_tokens = max_tokens

    def __call__(self, request: Mapping[str, Any]) -> Any:
        if not isinstance(request, Mapping) or not _available(self.llm_service):
            return None
        if "objective" in request:
            system = _STRATEGY_SYSTEM
        elif "observations" in request:
            system = _HYPOTHESIS_SYSTEM
        else:
            return None
        payload = dict(request)
        # Bound untrusted text so a tool output cannot smuggle instructions.
        user = json.dumps(payload, sort_keys=True, default=str)[:24_000]
        try:
            result = self.llm_service.chat_json(
                system,
                user,
                max_tokens=self.max_tokens,
                temperature=0.0,
            )
        except Exception as exc:  # noqa: BLE001 - deterministic fallback covers failures
            logger.debug("LLM proposer failed: %s", exc)
            return None
        if isinstance(result, Mapping) and result.get("_fallback"):
            return None
        return result


def build_llm_proposer(
    llm_client: Any = None,
    *,
    llm_service: Any = None,
    max_tokens: int = 1200,
) -> LLMProposer | None:
    """Build a proposer when a live LLM client/service is available."""
    service = llm_service
    if service is None and llm_client is not None:
        try:
            from llm_service import LLMService

            service = LLMService(llm_client=llm_client)
        except Exception as exc:  # noqa: BLE001 - optional wiring
            logger.debug("Could not build LLMService for proposer: %s", exc)
            return None
    if service is None or not _available(service):
        return None
    return LLMProposer(service, max_tokens=max_tokens)


__all__ = ["LLMProposer", "build_llm_proposer"]
