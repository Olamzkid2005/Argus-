"""
AgentRuntime — Clean facade over ReActAgent + runtime modules.

Wires together:
- ReActAgent (LLM-driven tool selection loop)
- EngagementState (canonical state tracking)
- ExecutionEngine (tool dispatch with middleware chain)
- Governance (safety controls)

Memory context is not wired here. The agent renders only the invalidation-
filtered `continuity_context`; the dormant `MemoryRetriever` prompt window was
removed in Phase 11.2.1 (see `agent/react_agent.py::_call_llm_for_action`).

Usage:
    runtime = AgentRuntime(
        engagement_id="...",
        tool_runner=tool_runner,
        llm_client=llm_client,
    )
    results = runtime.run_phase("scan", target="https://example.com")
"""

import logging
from typing import Any

logger = logging.getLogger(__name__)


class AgentRuntime:
    """
    Clean facade integrating ReActAgent with runtime modules.

    Single entry point for running an agent-driven engagement phase.
    Automatically wires EngagementState, ExecutionEngine and Governance when
    available.
    """

    def __init__(
        self,
        engagement_id: str,
        tool_runner: Any,
        llm_client: Any = None,
        phase: str = "scan",
        mode: str | None = None,
        authorized_scope: list[str] | None = None,
        decision_repo: Any = None,
        governance: Any | None = None,
        engagement_state: Any | None = None,
    ):
        self.engagement_id = engagement_id
        self.tool_runner = tool_runner
        self.llm_client = llm_client
        self.phase = phase
        self.mode = mode
        self.authorized_scope = authorized_scope
        self.decision_repo = decision_repo
        self.governance = governance
        self.engagement_state = engagement_state

        # Lazy imports to avoid circular deps
        self._react_agent: Any | None = None
        self._execution_engine: Any | None = None

    def _ensure_agent(self) -> Any:
        """Create or return the ReActAgent instance with all wiring."""
        if self._react_agent is not None:
            return self._react_agent

        from .react_agent import ReActAgent
        from .tool_registry import ToolRegistry

        registry = ToolRegistry()

        # SPEC is attached when it is enabled for this deployment. Its recall
        # is advisory and its learning is off the primary path, so a missing or
        # broken experience store can never stop the assessment.
        spec_service = None
        try:
            from feature_flags import is_enabled

            if is_enabled("SPEC_SELF_LEARNING", default=False):
                from spec.service import get_spec_service

                spec_service = get_spec_service()
        except Exception as exc:  # noqa: BLE001 - experience is an optimisation
            import logging

            logging.getLogger(__name__).debug("SPEC could not be attached: %s", exc)

        agent = ReActAgent(
            registry=registry,
            llm_client=self.llm_client,
            decision_repo=self.decision_repo,
            engagement_id=self.engagement_id,
            phase=self.phase,
            mode=self.mode,
            governance=self.governance,
            engagement_state=self.engagement_state,
            spec_service=spec_service,
        )
        agent.set_tool_runner(self.tool_runner)

        # AEE owns the execution lifecycle: authorization, dispatch, timeout,
        # normalisation and recording. The registry keeps schema validation and
        # the tool's own auth/session handling; it just no longer calls the tool
        # itself, so there is one dispatch path instead of a monkeypatched one.
        from runtime import ExecutionEngine
        from runtime.rate_limiter import PER_HOST_LIMITER

        scope_validator = None
        if self.authorized_scope:
            from tools.scope_validator import ScopeValidator

            scope_validator = ScopeValidator(
                self.engagement_id,
                {"domains": self.authorized_scope},
            )

        engine = ExecutionEngine(
            dispatcher=lambda name, _args, kwargs, timeout: registry.dispatch(
                name, kwargs, timeout
            ),
            scope_validator=scope_validator,
            engagement_state=self.engagement_state,
            rate_limiter=PER_HOST_LIMITER,
        )
        registry.set_execution_engine(engine)
        self._execution_engine = engine

        self._react_agent = agent
        return agent

    def run_phase(
        self,
        phase: str,
        task: str,
        recon_context: Any = None,
    ) -> list[Any]:
        """
        Run a single phase of the engagement.

        Args:
            phase: Phase name ("scan", "recon", etc.)
            task: Task description (e.g., "scan: https://example.com")
            recon_context: ReconContext for LLM tool selection

        Returns:
            List of tool execution results (AgentResult objects)
        """
        agent = self._ensure_agent()
        agent.set_phase(phase)
        results = agent.run(
            task=task,
            recon_context=recon_context,
        )
        return results

    def set_candidate_list(self, candidate_list) -> None:
        """Pass a CandidateList from recon for agent reasoning."""
        agent = self._ensure_agent()
        agent.set_candidate_list(candidate_list)

    def cancel(self) -> None:
        """Signal the agent to stop."""
        if self._react_agent:
            self._react_agent.cancel()
