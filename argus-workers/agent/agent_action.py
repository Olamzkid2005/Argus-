"""
Agent Action - A decision the agent made to call a tool.
"""

import uuid


class AgentAction:
    """An action the agent decided to take."""

    def __init__(
        self,
        tool: str,
        arguments: dict,
        reasoning: str = "",
        cost_usd: float = 0.0,
        action_id: str | None = None,
        confidence: float = 0.5,
        estimated_runtime: int = 300,
        expected_signal: str = "",
        input_tokens: int = 0,
        output_tokens: int = 0,
        source: str = "",
        hypothesis_tested: str = "",
        expected_result: str = "",
    ):
        self.action_id = action_id or str(uuid.uuid4())
        self.tool = tool
        self.arguments = arguments
        self.reasoning = reasoning
        # LLM clients can return a Decimal cost; adding that to the float
        # accumulator later raised "Decimal + float" and silently sent every
        # subsequent selection to the deterministic fallback.
        self.cost_usd = float(cost_usd or 0.0)
        self.confidence = confidence
        self.estimated_runtime = estimated_runtime
        self.expected_signal = expected_signal
        # What this action is meant to establish: the hypothesis it tests and
        # the observable result that would confirm or refute it. Used by the
        # post-run review step so an outcome is judged against an expectation
        # instead of a fixed confidence rule.
        self.hypothesis_tested = str(hypothesis_tested or "")
        self.expected_result = str(expected_result or "")
        # Actual LLM token counts from the response (blocker 48)
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        # Who chose this tool: "llm" when the LLM selected it, "" (or another
        # value) when it came from deterministic ordering. Audit code needs
        # provenance, not whether an LLM happened to be reachable.
        self.source = source

    def to_dict(self) -> dict:
        return {
            "action_id": self.action_id,
            "tool": self.tool,
            "arguments": self.arguments,
            "reasoning": self.reasoning,
            "cost_usd": self.cost_usd,
            "confidence": self.confidence,
            "estimated_runtime": self.estimated_runtime,
            "expected_signal": self.expected_signal,
            "hypothesis_tested": self.hypothesis_tested,
            "expected_result": self.expected_result,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "source": self.source,
        }
