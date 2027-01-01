"""
ReAct Agent - LLM-driven tool selection and execution loop.

Flow:
1. LLM receives full recon context + rich tool descriptions
2. LLM selects the best tool and explains its reasoning
3. Tool executes; meaningful output summary fed back to LLM
4. LLM decides next tool (or stops when coverage is complete)

Key design decisions:
- set_tool_runner() reads real descriptions from tool_definitions.py SSOT
- observation history records actual output content, not just "succeeded/failed"
- Zero-finding stop uses output length, not AgentResult.findings (which is always [])
- Repo scans use REPO_TOOL_SELECTION_SYSTEM_PROMPT automatically
"""

import hashlib
import json
import logging
import os
import re
import time
import urllib.parse
import uuid
from typing import Any

from agent.auth_context import AuthContext
from config.constants import (
    LLM_AGENT_CONTEXT_MAX_TOKENS,
    LLM_AGENT_MAX_COST_USD,
    LLM_AGENT_MAX_ITERATIONS,
    LLM_AGENT_MAX_TOKENS_PLAN,
    LLM_AGENT_TEMPERATURE,
    LLM_AGENT_ZERO_FINDING_STOP,
)
from feature_flags import is_enabled as _ff_enabled
from llm_service import LLMService
from runtime.context_budget import ContextBudget, estimate_tokens, fit_within
from runtime.degradation_awareness import DegradationAwareness, DegradationLevel
from runtime.engagement_budget import (
    STOP_BUDGET,
    EngagementBudgetLedger,
    PostgresBudgetLedgerStore,
)
from runtime.engagement_state import OBSERVATION_TRUNCATION_LIMIT
from streaming import emit_error_hint
from utils.error_hints import ErrorHint
from utils.logging_utils import ScanLogger

from .action_policy import ActionPolicy, CoveragePolicy
from .agent_action import AgentAction
from .agent_prompts import (
    BUGBOUNTY_TOOL_SELECTION_SYSTEM_PROMPT,
    CANDIDATE_PROPOSAL_SYSTEM_PROMPT,
    REPLAN_SYSTEM_PROMPT,
    REPO_TOOL_SELECTION_SYSTEM_PROMPT,
    RESULT_REVIEW_SYSTEM_PROMPT,
    SELF_CRITIQUE_SYSTEM_PROMPT,
    _append_reasoning_profile,
    _build_hypotheses_section,
    _load_bugbounty_context,
    _sanitize_for_llm,
    build_observation_summary,
    build_tech_aware_system_prompt,
    build_tool_selection_prompt,
)
from .agent_result import AgentResult
from .auth_sessions import (
    AuthExpiredError,
    AuthSessionError,
    EngagementAuthSessions,
    get_engagement_sessions,
    persist_auth_context,
    redact_arguments,
)
from .engagement_observations import (
    extract_structured_observations,
    get_observation_store,
)
from .reasoning_profiles import (
    build_reasoning_profile_directive,
    build_reasoning_profile_guidance,
    select_reasoning_profile,
)
from .tool_arguments import build_tool_argv
from .tool_outcome_memory import get_tool_outcome_memory
from .tool_registry import ToolRegistry

logger = logging.getLogger(__name__)

# Error markers that mean the test never ran cleanly, so the outcome is
# INCONCLUSIVE rather than negative evidence. Matched case-insensitively
# against the AgentResult error + output text. Kept as substrings (not
# regex) so new transports fail open to inconclusive, not to refuted.
_INCONCLUSIVE_ERROR_MARKERS = (
    "network_unreachable",
    "timeout",
    "timed out",
    "connection",
    "refused",
    "unreachable",
    "dns",
    "temporarily unavailable",
    "try again",
    "scope violation",
    "blocked by scope",
    "out of scope",
)


def _failure_is_inconclusive(result) -> bool:
    """True when a failed tool result carries no evidential value.

    Transport failures, timeouts and scope blocks say the experiment did
    not execute — they must not decay hypothesis confidence.
    """
    text = f"{getattr(result, 'error', '') or ''} {getattr(result, 'output', '') or ''}".lower()
    return any(m in text for m in _INCONCLUSIVE_ERROR_MARKERS)


# Markers of a STRUCTURED, explicit negative: the tool ran its tests and
# states the outcome. Anything else (empty output, a stray "no ..."
# sentence, a crash dump) is NEUTRAL — it must not falsify a hypothesis.
# Our shims print "Clean negative." / "does not seem to be injectable"
# only after executing their differentials; other scanners use the rest.
_EXPLICIT_NEGATIVE_MARKERS = (
    "clean negative",
    "does not seem to be injectable",
    "does not appear to be injectable",
    "no injection point",
    "not injectable",
    "not vulnerable",
    "no vulnerabilit",
    "no vulnerability",
    "0 injection point",
    "no findings",
    "nothing found",
)


def _is_explicit_negative(output: str) -> bool:
    """True only when the tool states an explicit negative result."""
    return any(m in (output or "").lower() for m in _EXPLICIT_NEGATIVE_MARKERS)


#: Output text that means the tool never got to test anything, even when the
#: process exited 0: missing binary, rejected arguments, a crash dump.
_EXECUTION_FAILURE_MARKERS = (
    "not installed",
    "not found in path",
    "no such file",
    "invalid argument",
    "invalid arguments",
    "unrecognized arguments",
    "usage:",
    "traceback (most recent call last)",
    "tool_error",
    "invocation rejected",
)


def classify_experiment(result) -> str:
    """Authoritative outcome of one tool invocation.

    HIT          — the tool succeeded and produced findings.
    CLEAN        — the tool ran and stated an explicit negative result.
    INCONCLUSIVE — the test could not establish an outcome.
    FAILED       — the tool or the execution failed before testing.

    Only HIT and CLEAN are evidence. A FAILED run (missing binary, invalid
    arguments, parser crash, rejected invocation) must never be read as "the
    vulnerability is absent": those are exactly the cases where the test never
    happened. Structured fields decide; output text is only the last-resort
    signal for CLEAN, and an execution-failure marker always wins over it.
    """
    output = str(getattr(result, "output", "") or "")
    if not getattr(result, "success", False):
        return "INCONCLUSIVE" if _failure_is_inconclusive(result) else "FAILED"
    lowered = output.lower()
    if any(m in lowered for m in _EXECUTION_FAILURE_MARKERS):
        return "FAILED"
    if getattr(result, "findings", None):
        return "HIT"
    if _is_explicit_negative(output):
        return "CLEAN"
    return "INCONCLUSIVE"


def _endpoint_host(value: str) -> str:
    """Hostname of an endpoint/URL/URL fragment ('' when there is none)."""
    text = str(value or "").strip().lower()
    if not text:
        return ""
    try:
        split = urllib.parse.urlsplit(
            text if "://" in text else "http://" + text.split("/", 1)[0]
        )
    except ValueError:
        return ""
    return split.hostname or ""


def _normalize_endpoint(value: str) -> tuple[str, str, int, str]:
    """Comparable (scheme, host, port, path) for an endpoint or URL.

    Host equality alone is not endpoint equality: ``/api/users`` and
    ``/api/admin`` share a host but are different endpoints. Query strings and
    fragments are excluded (they select a representation, not the endpoint),
    default ports are made explicit, and a trailing slash is normalised.
    """
    text = str(value or "").strip().lower()
    if not text:
        return ("", "", 0, "")
    if "://" not in text:
        text = "http://" + text
    try:
        split = urllib.parse.urlsplit(text)
        port = split.port
    except ValueError:
        return ("", "", 0, "")
    scheme = (split.scheme or "http").lower()
    host = (split.hostname or "").lower()
    if port is None:
        port = 443 if scheme == "https" else 80
    path = urllib.parse.unquote(split.path or "/")
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1:
        path = path.rstrip("/")
    return (scheme, host, port, path)


def _mentioned_host(text: str) -> str:
    """First hostname-looking token in free text ('' when there is none)."""
    match = re.search(r"\b([a-z0-9][a-z0-9.\-]*\.[a-z]{2,})\b", str(text or "").lower())
    return match.group(1) if match else ""


def _finding_family(finding: dict) -> str:
    family = str(finding.get("type") or finding.get("family") or "").upper()
    if not family:
        return ""
    if family.startswith("SQLI") or family.startswith("SQL_INJECTION"):
        family = "SQL_INJECTION"
    try:
        from models.finding_types import normalize_finding_type  # type: ignore

        return str(normalize_finding_type(family)).upper()
    except Exception:
        return family


def _finding_supports_hypothesis(finding: dict, hypothesis: dict) -> bool:
    """True when a new finding is actually about this hypothesis.

    A HIT must not boost an unrelated hypothesis just because both exist.
    Family overlap alone is not evidence: ``type:SQLI:host:app-one`` is about
    app-one, so a SQL injection on app-two is a different root cause. Host- and
    endpoint-scoped hypotheses therefore require that context to match, and
    only id/endpoint/parameter matches or a genuinely unscoped family (CWE)
    can support them.
    """
    if not isinstance(finding, dict) or not isinstance(hypothesis, dict):
        return False
    if finding.get("id") in (hypothesis.get("finding_ids") or []):
        return True
    desc = str(hypothesis.get("description") or "").lower()
    endpoint = str(finding.get("endpoint") or finding.get("url") or "").lower()
    host = _endpoint_host(endpoint)
    if endpoint and endpoint in desc:
        return True
    param = str(finding.get("parameter") or finding.get("param") or "").lower()
    found_family = _finding_family(finding)
    root = str(hypothesis.get("root_cause_key") or "").lower()

    # Grouped by CWE: the component class is the hypothesis, intentionally
    # across hosts, so matched family is the right test.
    if root.startswith("cwe:"):
        cwe = str(finding.get("cwe_id") or finding.get("cwe") or "").lower()
        if cwe and f"cwe:{cwe.replace('cwe-', '')}" == root:
            return True
        return bool(found_family) and found_family.lower() in root

    # type:<FAMILY>:host:<host> — both must match; a same-family finding on
    # another host is a different root cause.
    match = re.search(r":host:([^:\s]+)$", root)
    if match:
        family = root.split(":")[1] if root.startswith("type:") else ""
        same_family = bool(found_family) and found_family.lower() == family
        return bool(host) and host == match.group(1) and same_family

    # shared_endpoint:<url> — the exact same endpoint (scheme, host, port and
    # path), not merely the same host and not a parent path.
    if root.startswith("shared_endpoint:"):
        target = root.split(":", 1)[1]
        return bool(endpoint) and _normalize_endpoint(endpoint) == _normalize_endpoint(target)

    # shared_param:<name> — the parameter is the shared component; if the
    # description names the host, the finding must be there too.
    if root.startswith("shared_param:"):
        shared = root.split(":", 1)[1]
        if not param or param != shared:
            return False
        mentioned = _mentioned_host(desc)
        return not mentioned or mentioned == host

    # Unscoped family-only hypothesis: overlap is all there is to go on.
    return bool(root and found_family and found_family.lower() == root)


class _DoneSentinel:
    """Sentinel value returned when LLM signals __done__."""

    # The class body is intentionally just the docstring — Python allows this.


_DONE = _DoneSentinel()

#: Phase names a task string may be prefixed with (``"scan: https://…"``).
#: Only these are treated as a prefix: ``"https://host:8080"`` and
#: ``"host:8080"`` are targets, not phases whose colon starts a target.
TASK_PHASES = frozenset(
    {"recon", "scan", "deep_scan", "auth_focused_scan", "repo_scan", "analyze", "report"}
)


def parse_task_target(task: str) -> tuple[str, str]:
    """Split a task string into ``(phase, canonical_target)``.

    This is the one parse every planning path uses (D3): the deterministic
    fallback previously received the whole ``"scan: https://host"`` string as
    the tool's ``target``, so an offline or degraded run fed every scanner an
    invalid URL. The original task string is still what identifies the phase
    and what the model reasons about; only the target travels to the tool.

    Returns ``("", "")`` when the task names no target, so a caller refuses to
    plan rather than scanning the literal word ``"scan"``.
    """
    text = (task or "").strip()
    if not text:
        return "", ""
    if ":" in text:
        prefix, remainder = text.split(":", 1)
        if prefix.strip().lower() in TASK_PHASES:
            target = remainder.strip()
            # "scan:" with nothing after it is a phase, not a target.
            return prefix.strip().lower(), target
    if text.lower() in TASK_PHASES:
        return text.lower(), ""
    return "", text


class _DirectToolPayload(Exception):
    """A model answered the Blitz plan prompt with a direct tool choice."""

    def __init__(self, payload: dict):
        super().__init__("direct tool decision")
        self.payload = payload


def _legacy_react_blitz_enabled() -> bool:
    """Whether the retired in-ReAct Blitz planner bridge is explicitly enabled.

    Blitz has one canonical execution path: the TypeScript assessment driver
    invokes the ``blitz_phase`` RPC, which runs ``agent.blitz.supervisor``.
    The older single-agent bridge in this file (``plan_wave`` / ``replan_wave``
    inside ``_call_llm_for_action``) was a second Blitz path and also ran in
    ordinary ReAct planning. It stays opt-in for historical debugging only.
    """
    raw = os.getenv("ARGUS_LEGACY_REACT_BLITZ_PLANNER", "")
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _make_bridge_planner(llm_service: Any, extra_system: str = ""):
    """Blitz planner variant wired into the single-agent loop.

    It keeps the real ``BlitzPlanner.plan_wave`` / ``review_wave`` /
    ``replan_wave`` pipeline, appends the advisory reasoning lens to the plan
    system prompt, and lets a legacy direct-tool JSON response (from a small
    model or a scripted test client) pass through as a tool decision instead
    of being rejected as a malformed plan.
    """
    from .blitz.models import BlitzPlanError
    from .blitz.planner import BlitzPlanner

    class _BridgePlanner(BlitzPlanner):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._extra_system = extra_system
            self.last_payload: Any = None

        def _chat(self, system: str, user: str):
            if self._extra_system:
                system = f"{system.rstrip()}\n\n{self._extra_system}\n"
            try:
                payload = super()._chat(system, user)
            except BlitzPlanError:
                self.last_payload = {"_fallback": True}
                raise
            self.last_payload = payload
            if isinstance(payload, dict) and "tool" in payload and not any(
                key in payload for key in ("phase", "agents", "delegate")
            ):
                raise _DirectToolPayload(payload)
            return payload

    return _BridgePlanner(llm_service=llm_service)


class ReActAgent:
    """
    ReAct (Reasoning + Acting) Agent Loop.

    The agent:
    1. Receives a task description and the full recon context
    2. Has access to tools via ToolRegistry (with real descriptions from SSOT)
    3. In each iteration, calls the LLM to pick the next tool
    4. Feeds meaningful output summaries back so the LLM can reason about results
    5. Stops only when coverage rules are met — not on empty tool output

    Phase management (folded from CoordinatorAgent):
    - PHASE_AGENTS: maps phase names to descriptions and tool lists
    - VALID_TRANSITIONS: defines allowed phase transitions
    - create_for_phase(): creates a configured ReActAgent for a given phase
    """

    _phase_tools_loaded = False

    @classmethod
    def _ensure_phase_tools(cls):
        """Lazy-load PHASE_TOOLS and PHASE_AGENTS from tool_definitions SSOT.

        An empty PHASE_TOOLS is never a valid loaded state, so it is rebuilt
        even when the flag says loaded: a test that swaps the dict and restores
        it, or code that clears it, would otherwise leave every later reader
        short-circuited on an empty cache.
        """
        if not cls._phase_tools_loaded or not cls.PHASE_TOOLS:
            from tool_definitions import build_phase_tools_dict, get_tools_for_phase

            cls.PHASE_TOOLS = build_phase_tools_dict()
            cls.PHASE_AGENTS = {
                phase: {
                    "description": f"{phase.capitalize().replace('_', ' ')}",
                    "tools": [t.name for t in get_tools_for_phase(phase)],
                }
                for phase in [
                    "recon",
                    "scan",
                    "deep_scan",
                    "repo_scan",
                    "analyze",
                    "report",
                ]
            }
            cls._phase_tools_loaded = True

    PHASE_TOOLS: dict[str, list[str]] = {}
    PHASE_AGENTS: dict[str, dict[str, Any]] = {}

    VALID_TRANSITIONS = {
        "recon": ["scan"],
        "scan": ["analyze", "deep_scan"],
        "deep_scan": ["analyze"],
        "repo_scan": ["scan"],
        "analyze": ["report", "recon"],
        "report": [],
    }

    @classmethod
    def create_for_phase(
        cls,
        phase: str,
        tool_runner=None,
        engagement_id: str = None,
        llm_client=None,
        decision_repo=None,
        mode: str | None = None,
        governance=None,
        engagement_state=None,
        degradation_awareness=None,
        continuity_context: str = "",
        spec_service=None,
        collaboration_handle: Any = None,
    ) -> "ReActAgent":
        """
        Create a ReActAgent for a specific phase with tools pre-registered.

        Args:
            phase: Phase name (recon, scan, repo_scan, analyze, report)
            tool_runner: Optional ToolRunner instance to register real tools
            engagement_id: Optional engagement ID for context
            llm_client: Optional LLMClient for LLM-driven tool selection
            decision_repo: Optional AgentDecisionRepository for logging
            mode: Optional mode ('bugbounty' for Bug-Reaper methodology)
            governance: Optional Governance instance for safety controls
            engagement_state: Optional EngagementState for canonical state
            degradation_awareness: Optional DegradationAwareness for self-diagnosis

        Returns:
            Configured ReActAgent
        """
        registry = ToolRegistry()

        agent = cls(
            registry,
            llm_client=llm_client,
            decision_repo=decision_repo,
            engagement_id=engagement_id,
            phase=phase,
            mode=mode,
            governance=governance,
            engagement_state=engagement_state,
            degradation_awareness=degradation_awareness,
            continuity_context=continuity_context,
            spec_service=spec_service,
            collaboration_handle=collaboration_handle,
        )
        # Register through the same path an existing agent uses. The phase
        # factory used to carry a near-copy of this loop that skipped login and
        # register (they need the agent instance for auth context) and never
        # injected an authenticated session, so agents created here could not
        # log in and never sent sessions to the tools that support them.
        if tool_runner:
            agent.set_tool_runner(tool_runner)
        # The phase factory is a production construction path (used by the
        # coordinator and the orchestrator's agent-first scan). Route it through
        # the same attach helper as AgentRuntime and the MCP server so SPEC
        # recall/learning and Incremental Intelligence are available here too.
        try:
            from spec.service import attach_spec

            attach_spec(agent)
        except Exception as exc:  # noqa: BLE001 - experience is an optimisation
            logger.debug("SPEC could not be attached to phase agent: %s", exc)
        return agent

    def __init__(
        self,
        registry: ToolRegistry,
        max_iterations: int = LLM_AGENT_MAX_ITERATIONS,
        llm_client: Any = None,
        decision_repo: Any = None,
        engagement_id: str = None,
        phase: str = "scan",
        mode: str | None = None,
        governance: Any = None,
        engagement_state: Any = None,
        degradation_awareness: Any = None,
        budget_ledger: Any = None,
        continuity_context: str = "",
        spec_service: Any = None,
        replan_db_path: Any = None,
        collaboration_handle: Any = None,
    ):
        self.registry = registry
        self._tool_runner = None
        self._collaboration_handle = None
        self._collaboration_runtime = None
        self._max_iterations = max_iterations
        self.max_iterations = max_iterations
        self.llm_client = llm_client
        self.decision_repo = decision_repo
        self.engagement_id = engagement_id
        # DecisionCheckpoint repository used for crash/retry replay. The
        # read path (get_by_action_id) is consulted before planning each
        # iteration; it works on PostgreSQL and local SQLite.
        self._decision_checkpoint_repo: Any = None
        self.governance = governance
        # Already filtered by the Phase 3 invalidation pass in `agent_start`.
        self.continuity_context = str(continuity_context or "")
        # SPEC: recalled verified experience for the current objective. It is
        # procedural intelligence rendered into the selection prompt; it grants
        # no authorization and does not replace the agent's own reasoning.
        self.spec_service = spec_service
        self.spec_recall_text: str = ""
        # Incremental Intelligence: cross-engagement historical hypotheses for
        # the current objective (attached by ``attach_spec`` alongside SPEC, or
        # injected directly). Never a finding and never authorization.
        self.incremental_intelligence: Any = None
        self.incremental_intelligence_text: str = ""
        self._incremental_recalled_for: str = ""
        self._incremental_intelligence_ids: dict[str, Any] = {}
        # The objective SPEC was last consulted for, so one iteration does not
        # re-query the store for the same objective.
        self._spec_recalled_for: str = ""
        # The top recalled experience for this objective: a later failure of
        # this procedure is attributed to it, not to an unrelated call.
        self._spec_recalled_experience_id: str = ""
        # The recalled record itself, so a failure can be matched against its
        # actual procedure steps instead of merely "something was recalled".
        self._spec_recalled_record: Any = None
        # Bounded, redacted action history for the current objective, from
        # which a multi-step procedure is built.
        self._spec_history: list[dict] = []
        # Resolved once: None = not resolved yet, "" = unresolved (fail closed).
        self._spec_tenant_cache: str | None = None
        self.engagement_state = engagement_state
        # Fallback history list when EngagementState is not provided
        self.history: list[dict] = []
        # Automatic context compaction state (P2.2). Optional state injected by
        # the orchestrator (scope, SPEC, graphs) is preserved verbatim.
        self._context_compaction_manager = None
        self._compacted_context_summary: str = ""
        self._last_compaction_error: str = ""
        self._compaction_state: dict[str, Any] = {}
        self._task_objective: str = ""
        self._phase = phase
        self._mode = mode
        self._candidate_list = None
        self._cancelled = False
        self._auth_context: AuthContext | None = None
        # Latest recon context from run(), read lazily by tool closures that
        # were registered before the loop started (e.g. web_scanner tech stack).
        self._recon_context: Any = None
        # Tracks consecutive LLM tool selection failures for alerting
        self._llm_failure_count = 0
        # DegradationAwareness — the system's sense of self
        self._degradation_awareness = degradation_awareness
        # Adaptive plan text from the orchestrator's WorkflowPlanner
        self._adaptive_plan_text: str = ""
        # Untrusted methodology guidance selected by the planner for this phase.
        # Rendered into the selection prompt as delimited reference data only.
        self._skill_guidance: str = ""
        # Domain-specific reasoning profile resolved from phase/recon signals
        # before tool selection. Advisory lens only: it grants no authority and
        # cannot add or change the tool catalogue.
        self._reasoning_profile_text: str = ""
        # Compact system-prompt directive naming the same active lens. The
        # system prompt and the user selection prompt share one advisory stance
        # without duplicating the full profile block.
        self._reasoning_profile_directive: str = ""
        self._reasoning_profile_override: str = ""
        self.reasoning_profile_id: str = ""
        # Stage 5.1: whole-action identity, bounded revisits and coverage.
        self.action_policy = ActionPolicy()
        self.coverage_policy = CoveragePolicy()
        self._stop_requested = False
        self.last_stop_decision = None
        self.last_budget_stop = None
        # Structured observations are engagement-keyed and survive phases.
        self.observation_store = get_observation_store()
        # Offensive investigation engine (objective -> strategy -> capability ->
        # result -> revision). It is wired lazily into the ordinary planning
        # path once an engagement-scoped repository is available; it is not
        # behind an opt-in feature flag.
        self._offensive_engine: Any = None
        self._offensive_repo: Any = None
        self._offensive_engine_disabled = False
        self._offensive_context: dict[str, Any] = {}
        self._offensive_actions: dict[str, dict[str, Any]] = {}
        self._offensive_notes: list[dict[str, Any]] = []
        self._offensive_last_decision: dict[str, Any] | None = None
        self._offensive_last_result: dict[str, Any] | None = None
        # Stage 6.1: one cumulative budget for the engagement, including the
        # wall-clock deadline and failed/fallback LLM accounting. Persisted when
        # a real engagement has a store; tests inject an in-memory ledger.
        self.budget = budget_ledger or self._build_budget_ledger(engagement_id)
        # Stage 5.2: identity-scoped sessions, never one shared AuthContext.
        # The per-engagement store is process-wide so a login performed by a
        # wrapper tool is visible to the next tool call in this process.
        self.auth_sessions = (
            get_engagement_sessions(engagement_id)
            if engagement_id
            else EngagementAuthSessions()
        )
        # Phase 6: publish the registry so the engagement policy can read a *safe
        # snapshot* of the session state (identity and timing only, never a token)
        # when it decides whether authenticated testing may start.
        if engagement_id:
            try:
                from runtime.engagement_policy import register_auth_sessions

                register_auth_sessions(engagement_id, self.auth_sessions)
            except Exception:  # noqa: BLE001 - policy wiring must not block the agent
                pass
        self._current_identity = ""
        self._active_identity = ""
        if self._degradation_awareness is None and engagement_id:
            try:
                self._degradation_awareness = DegradationAwareness(engagement_id)
            except Exception:
                self._degradation_awareness = None
        # Cross-engagement tool outcome memory: (tech signature, tool,
        # outcome, noise) reorders candidates from real past results.
        self.tool_outcome_memory = get_tool_outcome_memory()
        # Hypotheses created inside the loop from new findings (active question).
        self._in_loop_hypotheses: list[dict] = []
        self._in_loop_hypothesis_ids: set[str] = set()
        self._hypothesis_persisted_ids: set[str] = set()
        self._hypothesis_store = None
        self._hypothesis_store_loaded = False
        # In-loop outcome tracking and loop controls.
        self._tool_outcomes: dict[str, dict[str, Any]] = {}
        self._selection_count = 0
        self._fresh_finding_pending = False
        self._outcome_hashes: dict[str, int] = {}
        self._outcome_history: list[dict[str, Any]] = []
        self._replan_required = False
        self._replan_attempts: list[dict[str, Any]] = []
        #: WP2 free-form inconclusive results create durable attempts/requests.
        self.replan_db_path = replan_db_path
        self._free_form_replans: list[dict[str, Any]] = []
        self._free_form_replan_attempts: list[dict[str, Any]] = []
        self._critiqued_signatures: set[str] = set()
        self._last_review: dict[str, Any] | None = None
        self._last_self_critique: dict[str, Any] | None = None
        self._known_findings: list[dict[str, Any]] = []
        # Blitz planner bridge state (single-agent path).
        self._blitz_attempted = False
        self._blitz_plan: Any = None
        self._blitz_wave = 0
        self._blitz_existing_ids: set[str] = set()
        self._blitz_reports: list[Any] = []
        self._blitz_reported_ids: set[str] = set()
        self._blitz_spec_results: list[Any] = []
        self._blitz_active_spec: Any = None
        self._blitz_plan_summary = ""
        self._blitz_last_report: Any = None
        # AEE tools are structured, engagement-keyed, and need no ToolRunner.
        # They never expose a host shell; scripts run through the restricted
        # subprocess backend and their results are persisted as artifacts.
        if self.engagement_id:
            self.register_aee_tools()
            if collaboration_handle is not None:
                self._attach_collaboration(collaboration_handle)
            else:
                try:
                    self._ensure_collaboration()
                except Exception as exc:  # noqa: BLE001 - collaboration is additive
                    logger.debug("collaboration runtime unavailable: %s", exc)

    def _attach_collaboration(self, handle: Any) -> None:
        from agent.collaboration.tools import register_collaboration_tools

        self._collaboration_handle = handle
        self._collaboration_runtime = handle.runtime
        register_collaboration_tools(self, handle)

    def _ensure_collaboration(self):
        if self._collaboration_handle is not None:
            return self._collaboration_handle
        if not self.engagement_id:
            return None
        import os

        if (os.environ.get("ARGUS_COLLABORATION_DISABLED") or "") == "1":
            return None
        from agent.collaboration.runtime import CollaborativeRuntime

        runtime = CollaborativeRuntime(
            executor_factory=self._child_executor_factory
        )
        objective = self._task_objective or f"{self._phase} free conversation"
        handle = runtime.root_for_session(
            self.engagement_id,
            session_key=f"conversation:{self._phase}",
            role="Authority Coordinator",
            objective=objective,
            execution_mode="conversation",
            target=self._collaboration_target(),
            # The main conversation agent uses its own scope/policy-gated tool
            # registry; the collaboration grant starts unrestricted and every
            # delegated child narrows or inherits it explicitly.
            tool_authorization=["*"],
        )
        self._collaboration_runtime = runtime
        self._attach_collaboration(handle)
        return handle

    def _collaboration_target(self) -> str:
        recon = getattr(self, "_recon_context", None)
        if recon is not None:
            target = getattr(recon, "target", None)
            if target:
                return str(target)
        task = str(getattr(self, "_task_objective", "") or "")
        return task if task.startswith("http") else ""

    def _child_executor_factory(self, child_record: dict[str, Any], child_handle: Any):
        def _run_child(record: dict[str, Any], handle: Any) -> dict[str, Any]:
            child = ReActAgent.create_for_phase(
                self._phase,
                tool_runner=self._tool_runner,
                engagement_id=self.engagement_id,
                llm_client=self.llm_client,
                decision_repo=self.decision_repo,
                mode=self._mode,
                governance=self.governance,
                engagement_state=self.engagement_state,
                degradation_awareness=self._degradation_awareness,
                continuity_context=self.continuity_context,
                spec_service=self.spec_service,
                collaboration_handle=handle,
            )
            results = child.run(
                task=str(record.get("objective") or ""),
                recon_context=self._recon_context,
                _reset_history=True,
            )
            findings = []
            evidence_refs = []
            for result in results or []:
                for finding in getattr(result, "findings", None) or []:
                    if isinstance(finding, dict):
                        findings.append(dict(finding))
                for ref in getattr(result, "evidence_refs", None) or ():
                    evidence_refs.append(str(ref))
            summary = "; ".join(
                str(getattr(r, "output", "") or "")[:200]
                for r in (results or [])
                if getattr(r, "output", "")
            )[:600]
            return {
                "status": "completed",
                "summary": summary or f"{handle.agent_id} completed objective",
                "findings": findings,
                "evidence_refs": evidence_refs,
            }

        return _run_child

    def register_aee_tools(self) -> None:
        """Register the structured AEE tools (idempotent).

        A deployment that has no AEE package installed keeps its existing tool
        set: a missing optional subsystem must not break agent construction.
        """
        try:
            from aee.agent_tools import build_aee_tools
        except Exception:
            logger.warning("AEE tools are unavailable", exc_info=True)
            return
        for name, (func, metadata) in build_aee_tools().items():
            if self.registry.get_tool(name) is None:
                self.registry.register(name, func, metadata)

    @staticmethod
    def _build_budget_ledger(engagement_id: str | None):
        import os

        def _env_float(name: str, default: float | None = None):
            raw = os.environ.get(name)
            if not raw:
                return default
            try:
                return float(raw)
            except ValueError:
                return default

        def _env_int(name: str):
            raw = os.environ.get(name)
            if not raw:
                return None
            try:
                return int(raw)
            except ValueError:
                return None

        store = None
        if engagement_id and os.environ.get("DATABASE_URL"):
            try:
                store = PostgresBudgetLedgerStore()
            except Exception:
                store = None
        return EngagementBudgetLedger(
            engagement_id or "",
            deadline_at=os.environ.get("ARGUS_DEADLINE_AT") or None,
            max_seconds=_env_float("ARGUS_MAX_RUNTIME_SECONDS"),
            max_cost_usd=_env_float("ARGUS_MAX_COST_USD", LLM_AGENT_MAX_COST_USD),
            max_tool_calls=_env_int("ARGUS_MAX_TOOL_CALLS"),
            max_llm_calls=_env_int("ARGUS_MAX_LLM_CALLS"),
            store=store,
        )

    def _record_llm_outcome(self, result, llm_service) -> None:
        """Record one LLM call in the engagement ledger (Stage 6.1 item 1).

        Fallback/malformed/failed calls are recorded too, not only priced
        successes — otherwise the persisted usage understates what a run spent.
        """
        tokens_in = int(getattr(llm_service, "last_input_tokens", 0) or 0)
        tokens_out = int(getattr(llm_service, "last_output_tokens", 0) or 0)
        cost = getattr(llm_service, "last_cost_usd", None)
        if isinstance(result, dict) and result.get("_fallback"):
            reason = str(result.get("_reason", ""))
            self.budget.record_llm_call(
                success=False,
                fallback=True,
                reason=reason,
                input_tokens=tokens_in,
                output_tokens=tokens_out,
                cost_usd=cost if cost else None,
            )
            return
        if result is None:
            self.budget.record_llm_call(
                success=False,
                reason="no decision returned",
                input_tokens=tokens_in,
                output_tokens=tokens_out,
                cost_usd=cost if cost else None,
            )
            return
        self.budget.record_llm_call(
            success=True,
            input_tokens=tokens_in,
            output_tokens=tokens_out,
            cost_usd=cost if cost is not None else None,
        )

    def set_budget_ledger(self, ledger) -> None:
        """Attach the engagement budget (tests and resumed runs)."""
        self.budget = ledger

    def budget_status(self) -> dict:
        return self.budget.status()

    def set_candidate_list(self, candidate_list) -> None:
        """Accept a CandidateList from the scan phase for agent reasoning."""
        self._candidate_list = candidate_list

    def set_auth_context(self, ctx: AuthContext, identity: str | None = None) -> None:
        """Store an authenticated AuthContext for subsequent tool calls.

        Stage 5.2: when an engagement and identity are known the context is
        stored identity-scoped, so a second login does not replace the first
        and a tool can be handed exactly one user's session. The same helper
        the AbstractTool wrappers use does the store and subprocess-env
        publication, so both login paths behave identically and never write
        credentials to ``os.environ``.
        """
        identity = identity or getattr(ctx, "email", "") or "default"
        self._current_identity = identity
        self._auth_context = ctx
        persist_auth_context(
            self.engagement_id or "",
            ctx,
            identity=identity,
            sessions=self.auth_sessions,
            save_checkpoint=False,
        )

    def current_auth_identity(self, identity: str | None = None) -> str:
        """The identity whose session this action may use ('' when untagged).

        Mirrors ``auth_context_for`` resolution so the auth environment handed
        to a subprocess always belongs to the same user the tool is acting as.
        """
        return (
            identity
            or getattr(self, "_active_identity", "")
            or self._current_identity
            or ""
        )

    def auth_context_for(self, identity: str | None = None) -> AuthContext | None:
        """The AuthContext of exactly this identity (Stage 5.2 item 4).

        A named identity with no scoped session fails closed with
        ``AuthSessionError``: it never borrows the last authenticated
        identity's session. The legacy single context is returned only when
        no identity applies (no engagement-scoped identity was named).
        """
        identity = identity or getattr(self, "_active_identity", "") or self._current_identity
        if self.engagement_id and identity:
            session = self.auth_sessions.get(self.engagement_id, identity)
            if session is not None:
                if session.expired:
                    raise AuthExpiredError(
                        self.engagement_id,
                        identity,
                        "session is marked expired",
                    )
                return session.context
            raise AuthSessionError(
                "unknown-identity",
                f"no authentication session for {identity or 'unknown identity'} "
                f"in engagement {self.engagement_id}",
            )
        return self._auth_context

    @staticmethod
    def _identity_for_action(arguments: dict | None) -> str:
        """Which identity an action names, if any.

        Includes the real login/register ``extra`` JSON parameter, whose
        ``email``/``username`` field names the identity being authenticated.
        """
        if not isinstance(arguments, dict):
            return ""
        for key in ("identity", "email", "username", "user"):
            value = arguments.get(key)
            if isinstance(value, str) and value:
                return value
        extra = arguments.get("extra")
        if isinstance(extra, str) and extra.strip():
            try:
                import json as _json

                parsed = _json.loads(extra)
            except (TypeError, ValueError):
                parsed = None
            if isinstance(parsed, dict):
                for key in ("identity", "email", "username", "user"):
                    value = parsed.get(key)
                    if isinstance(value, str) and value:
                        return value
        return ""

    def _resolve_execution_identity(self, symbolic: str):
        """Resolve an offensive action's identity against configured sessions."""
        from investigation_intelligence.identity_contract import (
            configured_identities,
            resolve_identity,
        )

        engine = self._get_offensive_engine()
        configured = configured_identities(
            (getattr(engine, "identities", []) or [])
            + list(self.auth_sessions.identities(self.engagement_id or ""))
        ) if engine is not None else self.auth_sessions.identities(
            self.engagement_id or ""
        )
        return resolve_identity(symbolic, configured)

    def _tool_has_identity_parameter(self, tool: str) -> bool:
        """Whether a registered tool explicitly accepts an identity argument."""
        try:
            for metadata in self.registry.list_tools() or []:
                if not isinstance(metadata, dict) or metadata.get("name") != tool:
                    continue
                for param in metadata.get("parameters") or []:
                    if isinstance(param, dict) and str(param.get("name") or "") in {
                        "identity",
                        "email",
                        "username",
                        "user",
                    }:
                        return True
        except Exception:
            return False
        return False

    def auth_headers_for(self, identity: str | None = None) -> dict[str, str]:
        """Headers for exactly this identity, never a mixed or other session."""
        identity = identity or self._current_identity
        if self.engagement_id and identity:
            return self.auth_sessions.headers_for(self.engagement_id, identity)
        ctx = self._auth_context
        if ctx is None:
            return {}
        headers: dict[str, str] = {}
        if ctx.cookie_string:
            headers["Cookie"] = ctx.cookie_string
        if ctx.authorization:
            headers["Authorization"] = ctx.authorization
        return headers

    def verify_auth_session(self, identity: str | None = None, check=None, refresh=None):
        """Verify (and at most once refresh) a stored identity session."""
        identity = identity or self._current_identity
        if not self.engagement_id or not identity:
            raise ValueError("auth session verification requires an engagement and identity")
        return self.auth_sessions.verify(self.engagement_id, identity, check, refresh)

    def request_stop(self) -> None:
        """Ask the loop to stop; honoured only when coverage is complete."""
        self._stop_requested = True

    def set_skill_guidance(self, guidance: str) -> None:
        """Attach planner-selected, sanitised skill reference material.

        The text is already bounded and labelled untrusted by
        `agent_prompts.build_skill_guidance`. It informs reasoning; it is not
        added to the system prompt and cannot alter the tool catalogue.
        """
        self._skill_guidance = guidance or ""

    def set_reasoning_profile(self, guidance: str) -> None:
        """Attach an explicit, pre-rendered domain reasoning profile.

        Advisory only. ``agent.reasoning_profiles.build_reasoning_profile_guidance``
        renders the standard block; a caller may supply its own text. When set,
        it takes precedence over automatic phase/recon resolution.
        """
        self._reasoning_profile_override = guidance or ""
        self._reasoning_profile_text = self._reasoning_profile_override
        self._reasoning_profile_directive = self._reasoning_profile_override
        self.reasoning_profile_id = ""

    def _registry_capabilities(self) -> list[str]:
        """Capability labels declared by the tools currently in the registry."""
        values: list[str] = []
        try:
            for entry in self.registry.list_tools():
                caps = entry.get("capabilities") if isinstance(entry, dict) else None
                if isinstance(caps, str):
                    values.append(caps)
                elif isinstance(caps, (list, tuple, set)):
                    values.extend(str(cap) for cap in caps if cap)
        except Exception:  # pragma: no cover - diagnostic only
            pass
        return values

    @staticmethod
    def _recon_reasoning_signals(recon_context: Any) -> list[str]:
        """Translate structured recon facts into domain-selection signals.

        Only facts already present on ``ReconContext`` are used; nothing is
        inferred from prose or from tools that did not run.
        """
        if recon_context is None:
            return []

        def present(name: str) -> bool:
            try:
                return bool(getattr(recon_context, name, None))
            except Exception:  # pragma: no cover - defensive
                return False

        signals: list[str] = []
        if present("has_api") or present("api_endpoints"):
            signals += ["api", "endpoint"]
        if present("has_login_page") or present("auth_endpoints"):
            signals += ["login", "authentication"]
        if present("has_file_upload"):
            signals += ["file upload"]
        if present("parameter_bearing_urls"):
            signals += ["injection", "parameter"]
        if present("open_ports"):
            signals += ["port", "service", "network"]
        if present("subdomains"):
            signals += ["subdomain"]
        if str(getattr(recon_context, "scan_type", "") or "").lower() == "repo":
            signals += ["repository", "source", "code"]
        if any(
            present(name)
            for name in (
                "has_ai_chatbot",
                "ai_endpoints",
                "llm_provider_detected",
                "ai_surface_categories",
                "has_mcp_servers",
                "has_agent_frameworks",
                "has_vector_stores",
            )
        ):
            signals += ["ai", "llm"]
        if present("has_hardcoded_secrets"):
            signals += ["secrets"]
        if present("dependency_vulns_count"):
            signals += ["dependency"]
        if present("has_source_access"):
            signals += ["source"]
        return signals

    def refresh_reasoning_profile(
        self, task: str = "", recon_context: Any = None
    ) -> str:
        """Resolve the domain reasoning profile for the next selection.

        Deterministic and advisory: phase affinity plus objective, technology,
        capability and recon signals. Never raises into the selection loop and
        never changes tool eligibility, scope or governance. An explicit
        override from :meth:`set_reasoning_profile` always wins.
        """
        if self._reasoning_profile_override:
            self._reasoning_profile_text = self._reasoning_profile_override
            return self._reasoning_profile_text
        try:
            phase = self._phase or parse_task_target(task)[0]
            tech_stack = (
                list(getattr(recon_context, "tech_stack", None) or [])
                if recon_context is not None
                else []
            )
            selection = select_reasoning_profile(
                phase=phase,
                objective=task,
                tech_stack=tech_stack,
                capabilities=self._registry_capabilities(),
                recon_signals=self._recon_reasoning_signals(recon_context),
            )
            if selection is None:
                self._reasoning_profile_text = ""
                self._reasoning_profile_directive = ""
                self.reasoning_profile_id = ""
                return ""
            self.reasoning_profile_id = selection.profile.id
            self._reasoning_profile_text = build_reasoning_profile_guidance(
                selection
            )
            self._reasoning_profile_directive = build_reasoning_profile_directive(
                selection
            )
            return self._reasoning_profile_text
        except Exception as exc:
            logger.debug("Reasoning profile resolution skipped: %s", exc)
            return self._reasoning_profile_text

    def set_required_coverage(self, tools: list[str]) -> None:
        self.coverage_policy = CoveragePolicy(tools)

    def cancel(self) -> None:
        """Signal the agent to stop after the current iteration."""
        self._cancelled = True

    def add_to_history(self, role: str, content: str, data: dict = None):
        """Add an entry to the agent's history/context.

        When EngagementState is available, delegates to state.add_observation()
        for canonical state tracking. Otherwise falls back to self.history.

        Content is truncated to 2000 chars to prevent unbounded token growth
        from large tool outputs (nuclei can produce thousands of JSON lines).
        """
        max_history_entry = 2000
        if (
            _ff_enabled("ENGAGEMENT_STATE", default=False)
            and self.engagement_state is not None
            and hasattr(self.engagement_state, "add_observation")
        ):
            self.engagement_state.add_observation(
                role, content[:max_history_entry], data
            )
        else:
            self.history.append(
                {
                    "role": role,
                    "content": content[:max_history_entry],
                    "data": data or {},
                    "timestamp": time.time(),
                }
            )
            # Cap history to OBSERVATION_TRUNCATION_LIMIT entries to prevent
            # memory growth. When EngagementState is active, observations are
            # delegated to it and this branch is NOT reached — see the `if`
            # check above. The limit is imported from engagement_state.py so
            # both layers are always coordinated (blocker 49).
            if len(self.history) > OBSERVATION_TRUNCATION_LIMIT:
                dropped = len(self.history) - OBSERVATION_TRUNCATION_LIMIT
                logger.warning(
                    "Agent history truncated: %d entries dropped from engagement %s — "
                    "LLM may lose context of earlier tool results.",
                    dropped,
                    self.engagement_id,
                )
                self.history = self.history[-OBSERVATION_TRUNCATION_LIMIT:]

    def _summarize_historical_findings(self) -> str:
        """
        Build a compact summary of ALL findings across the full engagement history.

        Blocker 11 fix: Instead of only showing the last 6 observations,
        this scans every history entry for severity markers, finding counts,
        and failure signals to give the LLM a big-picture view.

        Returns a short 2-4 line summary string, or empty string if no data.
        """
        re.compile(
            r"(CRITICAL|HIGH|MEDIUM|LOW|INFO|FAILED|found\s+(\d+)\s+result)",
            re.IGNORECASE,
        )

        source = self.history
        if (
            _ff_enabled("ENGAGEMENT_STATE", default=False)
            and self.engagement_state is not None
            and hasattr(self.engagement_state, "observations")
        ):
            try:
                source = self.engagement_state.observations
            except Exception:
                pass

        severity_counts: dict[str, int] = {
            "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0,
        }
        total_results = 0
        tools_run = 0
        tools_failed = 0
        tools_clean = 0
        tool_names_run: list[str] = []

        for entry in source:
            content = ""
            if isinstance(entry, dict):
                content = str(entry.get("content", ""))
            elif isinstance(entry, str):
                content = entry
            else:
                continue

            # Count tool runs from observation role entries
            if (
                isinstance(entry, dict)
                and entry.get("role") == "observation"
            ):
                tools_run += 1

            # Extract "found N result(s)" from observation text
            result_match = re.search(r"found (\d+) result", content, re.IGNORECASE)
            if result_match:
                count = int(result_match.group(1))
                total_results += count

            # Extract failed tools
            if "FAILED" in content.upper():
                tools_failed += 1
                # Extract tool name from prefix
                if ":" in content[:60]:
                    tool_name = content.split(":", 1)[0].strip()
                    if tool_name:
                        tool_names_run.append(f"{tool_name}[failed]")

            # Detect clean runs
            if "no output produced" in content.lower():
                tools_clean += 1
                if ":" in content[:60]:
                    tool_name = content.split(":", 1)[0].strip()
                    if tool_name:
                        tool_names_run.append(f"{tool_name}[clean]")

            # Count severity mentions in content
            for sev in severity_counts:
                # Count occurrences of severity label
                count = len(re.findall(rf"\b{sev}\b", content.upper()))
                severity_counts[sev] += count

        parts: list[str] = []

        # Total findings count
        if total_results > 0 or sum(severity_counts.values()) > 0:
            sev_str = ", ".join(
                f"{k}={v}" for k, v in severity_counts.items() if v > 0
            )
            parts.append(
                f"Cumulative results: {total_results} tool finding(s) "
                f"({sev_str})"
            )

        # Tools summary
        if tools_run > 0:
            parts.append(
                f"Tools run: {tools_run} total "
                f"({tools_failed} failed, {tools_clean} clean, "
                f"{tools_run - tools_failed - tools_clean} had output)"
            )

        # Tool names with status (compact, max 5)
        if tool_names_run:
            names_str = ", ".join(tool_names_run[:10])
            if len(tool_names_run) > 10:
                names_str += f" ... and {len(tool_names_run) - 10} more"
            parts.append(f"Tools: {names_str}")

        if not parts:
            return ""

        result = "=== CUMULATIVE FINDINGS SUMMARY (all observations) ===\n"
        result += "\n".join(parts)
        return result

    def _build_context_compaction_state(self, task: str) -> dict[str, Any]:
        """Structured state that automatic compaction must preserve."""
        state = dict(self._compaction_state or {})
        state.setdefault("objective", task or self._task_objective)
        if not state.get("authorized_scope") and self.engagement_id:
            try:
                from tools.effective_scope import resolve_effective_scope

                state["authorized_scope"] = resolve_effective_scope(
                    self.engagement_id
                ).reference()
            except Exception:
                state.setdefault("authorized_scope", {})
        else:
            state.setdefault("authorized_scope", {})
        state.setdefault("policy_constraints", {})
        state.setdefault("current_task", task or self._task_objective)
        state.setdefault("current_state", self._phase)
        findings = state.get("findings")
        if findings is None:
            findings = []
            engagement_state = self.engagement_state
            raw_findings = getattr(engagement_state, "findings", None)
            if isinstance(raw_findings, list):
                findings = [
                    f for f in raw_findings if isinstance(f, dict)
                ]
            state["findings"] = findings
        state.setdefault("decisions", [])
        state.setdefault("evidence_refs", [])
        state.setdefault("failed_approaches", [])
        state.setdefault("successful_approaches", [])
        state.setdefault("spec", {})
        state.setdefault("asset_graph", {})
        state.setdefault("investigation_graph", {})
        state.setdefault("outstanding_questions", [])
        state.setdefault("dependencies", [])
        return state

    def _maybe_compact_context(self, task: str) -> bool:
        """Compact automatically before the usable context limit is reached.

        Returns True when a compaction pass ran. Persistence failures are
        recorded and logged (never reported as successful); the caller keeps
        using the existing bounded context path.
        """
        if not self.engagement_id:
            return False
        from agent.context_compaction import ContextCompactionManager

        if self._context_compaction_manager is None:
            self._context_compaction_manager = ContextCompactionManager(
                self.engagement_id,
                max_context_tokens=LLM_AGENT_CONTEXT_MAX_TOKENS,
            )
        manager = self._context_compaction_manager
        engagement_state = getattr(self, "engagement_state", None)
        observations = getattr(engagement_state, "observations", None)
        if (
            _ff_enabled("ENGAGEMENT_STATE", default=False)
            and engagement_state is not None
            and isinstance(observations, list)
        ):
            # Canonical observations are the source of truth whenever the
            # flag is enabled. The first compaction replaces ``history`` with a
            # one-entry summary, so falling back to ``history`` here would make
            # every later compaction ignore newly recorded observations.
            entries = list(observations)
        else:
            entries = list(self.history)
            if not entries and engagement_state is not None and isinstance(
                observations, list
            ):
                entries = list(observations)
        if not manager.should_compact(entries, extra_text=self.continuity_context):
            return False
        state = self._build_context_compaction_state(task)
        state["tool_results"] = entries[-10:]
        try:
            outcome = manager.compact(entries, state)
        except Exception as exc:  # noqa: BLE001 - keep the run alive, visibly
            self._last_compaction_error = str(exc)
            logger.error(
                "Automatic context compaction failed for engagement %s: %s",
                self.engagement_id,
                exc,
            )
            return False
        self._last_compaction_error = ""
        self._compacted_context_summary = outcome.summary_text
        # Replace the verbose turn history with the structured summary. The
        # summary already carries bounded tool-result references and state.
        self.history = [
            {
                "role": "system",
                "content": outcome.summary_text,
                "data": {
                    "compacted": True,
                    "compaction_count": outcome.context.compaction_count,
                    "covered_message_count": outcome.context.covered_message_count,
                },
                "timestamp": time.time(),
            }
        ]
        return True

    def get_context(self, max_tokens: int | None = None) -> str:
        """
        Build observation history string from tool results.
        Trims to stay under token budget — keeps most recent entries.

        Blocker 11 fix: Prepends a cumulative findings summary from ALL
        history entries so the LLM can see CRITICAL/HIGH findings regardless
        of how many tools have run since. Falls back to recent-only truncation
        only when the token budget is exhausted.

        Phase 10: the budget is capped by the 25% context reserve for the
        configured model (``runtime.context_budget``), so the prompt can never
        consume the room the next turn needs for its answer, tool results,
        errors and verification. The reserve is a ceiling, not a target: the
        configured ``context_max_tokens`` is usually far smaller. It applies to
        both sources: the EngagementState observations and the ``self.history``
        fallback.

        When EngagementState is available, reads from state.observations
        for canonical state tracking. Falls back to self.history.
        """
        budget = ContextBudget.for_model()
        configured = (
            max_tokens if max_tokens is not None else LLM_AGENT_CONTEXT_MAX_TOKENS
        )
        effective = min(configured, budget.usable)

        if (
            _ff_enabled("ENGAGEMENT_STATE", default=False)
            and self.engagement_state is not None
            and hasattr(self.engagement_state, "get_context")
        ):
            compacted = self._compacted_context_summary
            if compacted:
                compacted_tokens = estimate_tokens(compacted)
                remaining = max(0, effective - compacted_tokens)
                detail = self._engagement_state_context(remaining, budget)
                return f"{compacted}\n\n{detail}" if detail else compacted
            return self._engagement_state_context(effective, budget)

        # Build cumulative summary from full history (Blocker 11 fix)
        summary = (
            self._compacted_context_summary
            or self._summarize_historical_findings()
        )
        summary_tokens = estimate_tokens(summary)

        recent = self.history[-6:]  # last 6 entries (up from 5)
        entry_strings = [f"[{e['role']}]: {e['content']}" for e in recent]
        fitted, dropped = fit_within(
            entry_strings, budget_tokens=max(0, effective - summary_tokens)
        )
        if dropped:
            logger.warning(
                "Context trimmed: %d recent observation(s) dropped to fit the "
                "%d-token budget (%d of %d tokens reserved for the next turn)",
                dropped,
                effective,
                budget.reserved,
                budget.window,
            )

        if not fitted:
            return summary
        body = "\n".join(fitted)
        if summary:
            return summary + "\n\n=== DETAILED OBSERVATIONS (most recent) ===\n" + body
        return body

    def _engagement_state_context(
        self, budget_tokens: int, budget: ContextBudget
    ) -> str:
        """EngagementState observations, trimmed to the same reserve.

        ``EngagementState.get_context`` keeps the newest six observations but
        has no idea how large the model's window is, so returning it directly
        let this path bypass the reserve the other path honours. The recent
        observations are read as entries and run through the same contiguous
        trim, which keeps the newest ones that fit instead of dropping the
        block wholesale.
        """
        observations = getattr(self.engagement_state, "observations", None)
        if isinstance(observations, list):
            entries = [
                f"[{entry.get('role')}]: {entry.get('content')}"
                for entry in observations[-6:]
                if isinstance(entry, dict)
            ]
        else:  # a state object without the stored list still gets a ceiling
            entries = [self.engagement_state.get_context(max_entries=6)]

        fitted, dropped = fit_within(entries, budget_tokens=budget_tokens)
        if dropped:
            logger.warning(
                "EngagementState context trimmed: %d observation(s) dropped to "
                "fit the %d-token budget (%d of %d tokens reserved for the "
                "next turn)",
                dropped,
                budget_tokens,
                budget.reserved,
                budget.window,
            )
        return "\n".join(fitted)

    def set_phase(self, phase: str):
        """Set the current phase to determine which tools to use."""
        self._ensure_phase_tools()
        self._phase = phase

    def can_transition_to(self, next_phase: str) -> bool:
        """Check if transition to next phase is valid."""
        return next_phase in self.VALID_TRANSITIONS.get(self._phase, [])

    def transition_to(self, next_phase: str) -> bool:
        """Transition to next phase if valid."""
        if not self.can_transition_to(next_phase):
            logger.warning(
                "Invalid phase transition: %s -> %s",
                self._phase,
                next_phase,
            )
            return False
        self._phase = next_phase
        return True

    def set_tool_runner(self, tool_runner):
        """
        Register all tools from a ToolRunner instance.

        FIX: reads real descriptions and parameter schemas from tool_definitions.py
        so the LLM receives meaningful tool information, not generic "Run <tool>" strings.
        """
        self._tool_runner = tool_runner
        self._ensure_phase_tools()

        # Import SSOT so we can read real descriptions
        try:
            from tool_definitions import TOOLS
        except ImportError:
            TOOLS = {}  # noqa: N806

        phase_tools = self.PHASE_TOOLS.get(self._phase, [])

        # Agent-internal engines (finding_correlation_engine,
        # attack_path_generator, vulnerability_knowledge_engine,
        # evidence_intelligence_engine, ...) are Python callables; their
        # declared ``phases`` only steer the deterministic pipeline. The
        # orchestrator creates the ReAct agent for a single phase (``scan``),
        # so registering only ``PHASE_TOOLS[phase]`` hid every
        # analyze/report/recon engine from the registry, from the
        # AVAILABLE TOOLS prompt section, and therefore from the LLM's
        # reachable set. Offer every agent-internal tool in addition to the
        # phase's own tools so the model can actually select them.
        try:
            from tool_definitions import is_agent_internal_tool, is_command_only_tool

            agent_internal = [
                name
                for name in TOOLS
                if is_agent_internal_tool(name) and not is_command_only_tool(name)
            ]
        except Exception:
            offered_tools = list(phase_tools)
        else:
            offered_tools = [
                name
                for name in dict.fromkeys([*phase_tools, *agent_internal])
                if not is_command_only_tool(name)
            ]

        for tool_name in offered_tools:

            def make_runner(tn):
                def run_tool(target: str = "", **kwargs):
                    timeout = kwargs.pop("timeout", 300)
                    extra = kwargs.pop("args", []) or []
                    # Named parameters the registry validated must reach the
                    # binary as their declared flags; a bare target alone drops
                    # them and misplaces targets that are flags (-u).
                    args = build_tool_argv(tn, target=target, parameters=kwargs)
                    args.extend(str(arg) for arg in extra)
                    # Inject auth context for tools that support it.
                    # Identity-scoped: the session injected is the one the
                    # current action names, never simply the last login.
                    scope_identity = self.current_auth_identity(
                        self._identity_for_action(kwargs)
                    )
                    auth_context = self.auth_context_for(scope_identity)
                    if auth_context:
                        from agent.auth_injectors import inject_auth

                        args = inject_auth(tn, args, auth_context)
                    # Credentials go to this child only, and only when the
                    # tool's implementation reads them. Identity is resolved
                    # per invocation, so two sessions can never cross.
                    from agent import auth_env as _auth_env

                    overlay = (
                        _auth_env.env_for(scope_identity, self.engagement_id or "")
                        if auth_context and _auth_env.tool_accepts_auth(tn)
                        else {}
                    )
                    return tool_runner.run(tn, args, timeout=timeout,
                                           env_overlay=overlay)

                run_tool.__name__ = tn
                return run_tool

            def make_auth_tool(tn):
                """Factory for register/login tools that wire AuthContext."""

                def run_auth_tool(target: str = "", **kwargs):
                    import requests

                    # The real login/register schema exposes one JSON "extra"
                    # parameter. Parse it so the adapter receives the selected
                    # identity's credentials without a test-only signature.
                    extra_raw = kwargs.pop("extra", None)
                    if isinstance(extra_raw, str) and extra_raw.strip():
                        try:
                            parsed_extra = json.loads(extra_raw)
                        except (TypeError, ValueError):
                            parsed_extra = {}
                        if isinstance(parsed_extra, dict):
                            kwargs = {**parsed_extra, **kwargs}
                    elif isinstance(extra_raw, dict):
                        kwargs = {**extra_raw, **kwargs}
                    login_url = kwargs.pop("login_url", None)
                    http_session = requests.Session()
                    # Never seed one identity's session as the base context for
                    # another identity's login.
                    if tn == "register":
                        from agent.tools.register_tool import run_register

                        result, ctx = run_register(
                            target=target,
                            http_session=http_session,
                            auth_context=None,
                            engagement_id=self.engagement_id or "",
                        )
                    else:
                        from agent.tools.login_tool import run_login

                        email = kwargs.pop("email", None)
                        password = kwargs.pop("password", None)
                        result, ctx = run_login(
                            target=target,
                            http_session=http_session,
                            auth_context=None,
                            email=email,
                            password=password,
                            login_url=login_url,
                        )
                    if ctx and ctx.is_authenticated():
                        scope_identity = (
                            self.current_auth_identity()
                            or getattr(ctx, "email", "")
                            or self._current_identity
                        )
                        self.set_auth_context(ctx, identity=scope_identity)
                        # Persist identity-scoped for Celery retry resilience
                        # and for a sibling process (checkpoint hydration).
                        if self.engagement_id:
                            from agent.auth_checkpoint import save_auth_checkpoint

                            save_auth_checkpoint(
                                self.engagement_id,
                                ctx,
                                identity=scope_identity,
                            )
                    return result

                run_auth_tool.__name__ = tn
                return run_auth_tool

            if self.registry.get_tool(tool_name) is None:
                # Pull real description and parameters from SSOT
                tool_def = TOOLS.get(tool_name)
                if tool_def:
                    description = tool_def.description
                    try:
                        parameters = [
                            {
                                "name": p.name,
                                "description": p.description,
                                "required": p.required,
                            }
                            for p in tool_def.parameters
                        ]
                    except Exception:
                        parameters = []
                else:
                    description = f"Security tool: {tool_name}"
                    parameters = [
                        {
                            "name": "target",
                            "description": "Target URL or path",
                            "required": True,
                        }
                    ]

                # register and login are agent-internal tools — use make_auth_tool
                if tool_name in ("register", "login"):
                    tool_fn = make_auth_tool(tool_name)
                else:
                    tool_fn = make_runner(tool_name)

                metadata: dict[str, Any] = {
                    "name": tool_name,
                    "description": description,
                    "parameters": parameters,
                }
                if tool_def is not None:
                    risk = getattr(tool_def, "risk_level", None)
                    if risk:
                        metadata["risk_level"] = str(
                            getattr(risk, "value", risk)
                        ).lower()
                    caps = getattr(tool_def, "capabilities", None)
                    if caps:
                        metadata["capabilities"] = [
                            str(cap) for cap in caps if cap
                        ]
                self.registry.register(tool_name, tool_fn, metadata)

        # web_scanner is an in-process scanner, not an executable: the
        # ToolRunner binary path would resolve nothing and report
        # NOT_INSTALLED (the swarm path already special-cases this). The
        # SSOT loop above now lists web_scanner among the scan phase tools,
        # so it would register a binary stub that shadows the real scanner —
        # (re-)register the in-process implementation unconditionally so the
        # LLM's selection actually executes.
        def run_web_scanner(target: str = "", **kwargs):
            try:
                timeout = min(int(kwargs.pop("timeout", 300) or 300), 300)
            except (TypeError, ValueError):
                timeout = 300
            from tools.web_scanner import WebScanner

            # Thread the same context the deterministic and swarm paths
            # already pass: identity-scoped auth session (never just the
            # last login), recon tech stack, and LLM payload generation.
            # Read lazily — this closure runs during the loop, after any
            # login/register actions have populated the auth context.
            session = None
            try:
                auth_ctx = self.auth_context_for()
                session = getattr(auth_ctx, "session", None)
            except AuthExpiredError as exc:
                return AgentResult(
                    tool="web_scanner",
                    success=False,
                    error=str(exc),
                )
            except AuthSessionError as exc:
                return AgentResult(
                    tool="web_scanner",
                    success=False,
                    error=str(exc),
                )
            except Exception:
                session = None
            tech_stack = list(
                getattr(self._recon_context, "tech_stack", None) or []
            )
            payload_gen = None
            if self.llm_client is not None:
                try:
                    from tools.llm_payload_generator import (
                        LLMPayloadGenerator,
                    )

                    payload_gen = LLMPayloadGenerator(self.llm_client)
                except Exception:
                    payload_gen = None
            scanner_kwargs: dict = {
                "engagement_id": self.engagement_id or "",
                "timeout": timeout,
            }
            if tech_stack:
                scanner_kwargs["tech_stack"] = tech_stack
            if payload_gen is not None:
                scanner_kwargs["llm_payload_generator"] = payload_gen
            if session is not None:
                scanner_kwargs["session"] = session
            findings = WebScanner(**scanner_kwargs).scan(target)
            return AgentResult(
                tool="web_scanner",
                success=bool(findings),
                output=f"web_scanner found {len(findings)} finding(s)",
                findings=findings,
            )

        self.registry.register(
            "web_scanner",
            run_web_scanner,
            {
                "name": "web_scanner",
                "description": (
                    "In-process web vulnerability scanner for access-control, "
                    "authentication and API checks."
                ),
                "parameters": [
                    {
                        "name": "target",
                        "description": "Target URL or path",
                        "required": True,
                    }
                ],
            },
        )

    # ── Reasoning upgrade helpers ─────────────────────────────────────

    def _get_hypothesis_store(self):
        """Shared Blitz hypothesis store for dedup and rejected claims."""
        if not self._hypothesis_store_loaded:
            self._hypothesis_store_loaded = True
            try:
                from .blitz.hypotheses import HypothesisStore

                self._hypothesis_store = HypothesisStore(
                    engagement_id=self.engagement_id or "",
                    persist=bool(self.engagement_id),
                )
            except Exception as exc:
                logger.debug("Hypothesis store unavailable: %s", exc)
                self._hypothesis_store = None
        return self._hypothesis_store

    def _tech_stack(self, recon_context: Any = None) -> list[str]:
        ctx = recon_context if recon_context is not None else self._recon_context
        stack = getattr(ctx, "tech_stack", None) if ctx is not None else None
        if not stack:
            return []
        if isinstance(stack, str):
            return [stack] if stack.strip() else []
        try:
            return [str(item) for item in stack if str(item or "").strip()]
        except TypeError:
            return []

    def _next_experiment_for(self, hypothesis: dict) -> str:
        """The next verification tool for a hypothesis, skipping clean tools."""
        if not isinstance(hypothesis, dict):
            return ""
        suggested: list[str] = []
        for step in hypothesis.get("verification_steps") or []:
            if isinstance(step, dict) and step.get("tool"):
                name = str(step["tool"])
                if name not in suggested:
                    suggested.append(name)
        if not suggested:
            suggested = [
                str(name)
                for name in (hypothesis.get("suggested_tools") or [])
                if name
            ]
        tried_clean = {
            str(exp.get("tool"))
            for exp in (hypothesis.get("experiments") or [])
            if isinstance(exp, dict) and exp.get("outcome") == "CLEAN"
        }
        explicit = str(hypothesis.get("next_experiment") or "").strip()
        if explicit and explicit not in tried_clean:
            return explicit
        remaining = [name for name in suggested if name not in tried_clean]
        return remaining[0] if remaining else ""

    def _resolve_hypotheses(
        self, hypotheses: list[dict] | None
    ) -> list[dict]:
        """Active hypotheses for the next decision: state + in-loop, filtered.

        Rejected claims recorded in the shared ``HypothesisStore`` are skipped
        until materially new evidence exists. Sorted by confidence.
        """
        if not _ff_enabled("HYPOTHESIS_ENGINE", default=True):
            return []
        merged: list[dict] = []
        seen_ids: set[str] = set()
        seen_desc: set[str] = set()

        def _add(item: Any) -> None:
            if not isinstance(item, dict):
                return
            desc = str(item.get("description") or "").strip()
            if not desc:
                return
            hid = str(item.get("id") or "")
            key = desc.lower()
            if (hid and hid in seen_ids) or key in seen_desc:
                return
            merged.append(item)
            if hid:
                seen_ids.add(hid)
            seen_desc.add(key)

        for item in hypotheses or []:
            _add(item)
        if (
            hypotheses is None
            and self.engagement_state is not None
            and hasattr(self.engagement_state, "get_active_hypotheses")
        ):
            try:
                for item in self.engagement_state.get_active_hypotheses(
                    max_count=10
                ) or []:
                    _add(item)
            except Exception as exc:
                logger.debug("Failed to load hypotheses from state: %s", exc)
        for item in self._in_loop_hypotheses:
            _add(item)
        store = self._get_hypothesis_store()
        result: list[dict] = []
        for item in merged:
            h = dict(item)
            desc = str(h.get("description") or "").strip()
            status = str(h.get("status") or "UNVERIFIED").upper()
            if status in (
                "CONFIRMED",
                "VERIFIED",
                "REJECTED",
                "FALSIFIED",
                "RULED_OUT",
            ):
                continue
            if store is not None:
                try:
                    refs = [str(x) for x in (h.get("finding_ids") or []) if x]
                    skip, _record = store.should_skip(
                        desc,
                        evidence_refs=refs,
                        endpoint=str(h.get("endpoint") or ""),
                    )
                    if skip:
                        continue
                except Exception:
                    pass
            h["next_experiment"] = self._next_experiment_for(h)
            result.append(h)
        result.sort(key=lambda x: x.get("confidence", 0) or 0, reverse=True)
        return result[:10]

    def _tool_fits_recon(self, tool_name: str) -> bool:
        """True when the tool's SSOT gate is satisfied by current recon."""
        recon = self._recon_context
        if recon is None:
            return True
        try:
            from tool_definitions import TOOLS, evaluate_gate

            if tool_name not in TOOLS:
                return True
            return bool(evaluate_gate(tool_name, recon))
        except Exception:
            return True

    def _build_compact_state_block(
        self,
        task: str,
        tried_tools: set,
        hypotheses: list[dict] | None,
    ) -> str:
        """Compact, ranked state block for tool selection prompts.

        Covers assets, endpoints with parameters, tools tried with outcome,
        open hypotheses and untested surface. Bounded so it survives the
        prompt cap even when earlier sections are cut.
        """
        recon = self._recon_context
        tech = self._tech_stack(recon)
        assets: list[str] = []
        if recon is not None:
            target_url = str(getattr(recon, "target_url", "") or "")
            if target_url:
                assets.append(target_url)
            try:
                for endpoint in (getattr(recon, "live_endpoints", None) or [])[:6]:
                    if endpoint:
                        assets.append(str(endpoint))
                for endpoint in (getattr(recon, "api_endpoints", None) or [])[:4]:
                    if endpoint:
                        assets.append(str(endpoint))
            except Exception:
                pass
        endpoints: list[str] = []
        params: list[str] = []
        finding_titles: list[str] = []
        failures: list[str] = []
        try:
            if self.engagement_id:
                for record in self.observation_store.records(self.engagement_id):
                    value = str(getattr(record, "value", "") or "")
                    kind = str(getattr(record, "kind", "") or "")
                    if not value:
                        continue
                    if kind == "endpoint":
                        endpoints.append(value)
                        if value not in assets:
                            assets.append(value)
                    elif kind == "parameter":
                        params.append(value)
                    elif kind == "finding":
                        finding_titles.append(value)
                    elif kind == "failure":
                        failures.append(value)
        except Exception:
            pass
        tool_lines: list[str] = []
        for name, stats in sorted(
            self._tool_outcomes.items(),
            key=lambda kv: (-int(kv[1].get("runs", 0)), kv[0]),
        ):
            tool_lines.append(
                f"{name} x{int(stats.get('runs', 0))}: "
                f"findings={int(stats.get('findings', 0))}, "
                f"last={stats.get('last_outcome', '?')}"
            )
        if not tool_lines and tried_tools:
            tool_lines = [f"{name}: tried" for name in sorted(tried_tools)]
        hyp_lines: list[str] = []
        for h in sorted(
            (hypotheses or []),
            key=lambda item: item.get("confidence", 0) if isinstance(item, dict) else 0,
            reverse=True,
        ):
            if not isinstance(h, dict):
                continue
            if str(h.get("status") or "UNVERIFIED").upper() != "UNVERIFIED":
                continue
            desc = str(h.get("description") or "")[:120]
            nxt = self._next_experiment_for(h) or "none"
            conf = float(h.get("confidence", 0) or 0)
            hyp_lines.append(f"[{conf:.2f}] {desc} -> next={nxt}")
        untested: list[str] = []
        try:
            registered = [
                meta.get("name", "")
                for meta in self.registry.list_tools()
                if meta.get("name")
            ]
            phase_key = self._phase or parse_task_target(task)[0] or "scan"
            planned = list(self.PHASE_TOOLS.get(phase_key, []))
            pool = list(dict.fromkeys([*planned, *registered]))
            tried = set(tried_tools or ())
            untested = [
                name
                for name in pool
                if name in registered
                and name not in tried
                and self._tool_fits_recon(name)
            ]
        except Exception:
            untested = []
        lines: list[str] = []
        if tech:
            lines.append("Tech: " + ", ".join(tech[:8]))
        if assets:
            lines.append("Assets: " + ", ".join(dict.fromkeys(assets))[:260])
        if endpoints:
            lines.append("Endpoints: " + ", ".join(dict.fromkeys(endpoints))[:220])
        if params:
            lines.append("Parameters: " + ", ".join(dict.fromkeys(params))[:160])
        if finding_titles:
            lines.append("Findings: " + "; ".join(finding_titles[:5])[:240])
        if failures:
            lines.append("Failures: " + "; ".join(failures[:3])[:180])
        if tool_lines:
            lines.append("Tools tried: " + "; ".join(tool_lines[:8])[:300])
        if hyp_lines:
            lines.append("Open hypotheses: " + "; ".join(hyp_lines[:4])[:320])
        if untested:
            lines.append("Untested: " + ", ".join(untested[:12])[:240])
        return "\n".join(lines)[:1500]

    def _is_risky_tool(self, tool_name: str) -> bool:
        """True when the registry declares this tool high or critical risk."""
        try:
            for meta in self.registry.list_tools():
                if meta.get("name") == tool_name:
                    risk = str(meta.get("risk_level") or "").strip().lower()
                    return risk in ("high", "critical")
        except Exception:
            return False
        return False

    def _action_from_decision(
        self, decision: Any
    ) -> "AgentAction | _DoneSentinel | None":
        if not isinstance(decision, dict):
            return None
        if decision.get("_fallback"):
            logger.warning("LLM fallback: %s", decision.get("_reason"))
            return None
        tool_name = decision.get("tool")
        if tool_name is None:
            return None
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise ValueError(f"Malformed tool name: {tool_name!r}")
        tool_name = tool_name.strip()
        if tool_name == "__done__":
            return _DONE
        if not self.registry.get_tool(tool_name):
            logger.warning("LLM selected unknown tool '%s', falling back", tool_name)
            raise ValueError(f"Unknown tool: {tool_name}")
        arguments = decision.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise ValueError(
                f"Malformed arguments for tool '{tool_name}': "
                f"expected object, got {type(arguments).__name__}"
            )
        reasoning = decision.get("reasoning", "")
        if not isinstance(reasoning, str):
            reasoning = "" if reasoning is None else str(reasoning)
        hypothesis_tested = decision.get("hypothesis_tested", "")
        if not isinstance(hypothesis_tested, str):
            hypothesis_tested = (
                "" if hypothesis_tested is None else str(hypothesis_tested)
            )
        expected_result = decision.get("expected_result", "")
        if not isinstance(expected_result, str):
            expected_result = (
                "" if expected_result is None else str(expected_result)
            )
        return AgentAction(
            tool=tool_name,
            arguments=arguments,
            reasoning=reasoning,
            cost_usd=decision.get("cost_usd", 0.0),
            # Provenance for the audit trail: this tool was chosen by the
            # LLM, not the deterministic ordering below.
            source="llm",
            hypothesis_tested=hypothesis_tested.strip()[:400],
            expected_result=expected_result.strip()[:400],
        )

    def _replan_context_text(self) -> str:
        lines = [
            "The last action produced the same result as an earlier action. "
            "Do NOT repeat it: choose a materially different tool or different "
            "arguments that add new evidence."
        ]
        for item in self._outcome_history[-5:]:
            lines.append(
                f"  - {item.get('tool')} ({item.get('outcome')}): "
                f"{str(item.get('summary', ''))[:160]}"
            )
        tried = sorted(set(self.action_policy.executed_tools))
        if tried:
            lines.append("Tools already executed: " + ", ".join(tried[:30]))
        try:
            store = self._get_hypothesis_store()
            if store is not None:
                rejected = [
                    str(record.get("claim", ""))[:160]
                    for record in store.rejected()[-5:]
                ]
                if rejected:
                    lines.append(
                        "Rejected hypotheses (do not retry without new evidence):"
                    )
                    lines.extend(f"  - {claim}" for claim in rejected)
        except Exception:
            pass
        return "\n".join(lines)[:1500]

    def _get_system_prompt(
        self, recon_context: Any = None, reasoning_profile: str = ""
    ) -> str:
        """
        Return the correct system prompt based on scan type and mode.
        - bugbounty mode → Bug-Reaper ROI-ordered methodology
        - repo scans → SAST-focused prompt
        - default → standard webapp scanning prompt with tech-stack highlights

        An optional compact ``reasoning_profile`` directive is appended to
        every variant, so the advisory domain lens applies to the system
        prompt too. Empty leaves the prompt unchanged.
        """
        # Bug-Reaper mode takes priority
        if self._mode == "bugbounty":
            return _append_reasoning_profile(
                BUGBOUNTY_TOOL_SELECTION_SYSTEM_PROMPT, reasoning_profile
            )

        if (
            recon_context
            and hasattr(recon_context, "scan_type")
            and recon_context.scan_type == "repo"
        ):
            return _append_reasoning_profile(
                REPO_TOOL_SELECTION_SYSTEM_PROMPT, reasoning_profile
            )

        return build_tech_aware_system_prompt(
            recon_context, reasoning_profile=reasoning_profile
        )

    # ── Blitz planner bridge (single-agent path) ──────────────────────

    def _blitz_plan_limits(self):
        from .blitz.models import BlitzLimits

        return BlitzLimits.from_env()

    def _build_phase_context(
        self,
        task: str,
        recon_context: Any,
        hypotheses: list[dict] | None,
        tried_tools: set,
        context: str = "",
    ):
        """Bounded PhaseContext for the Blitz planner, with the active question."""
        from .blitz.planner import MAX_TOOLS_IN_PROMPT, PhaseContext

        recon_dict: dict[str, Any] = {}
        if recon_context is not None:
            structured = None
            if hasattr(recon_context, "to_llm_structured"):
                try:
                    structured = recon_context.to_llm_structured()
                except Exception:
                    structured = None
            if isinstance(structured, dict):
                recon_dict = dict(structured)
            elif hasattr(recon_context, "to_llm_summary"):
                try:
                    recon_dict = {"summary": str(recon_context.to_llm_summary() or "")}
                except Exception:
                    recon_dict = {}
            target_url = str(getattr(recon_context, "target_url", "") or "")
            if target_url:
                recon_dict["target_url"] = target_url
        tech = self._tech_stack(recon_context)
        if tech:
            recon_dict["tech_stack"] = tech
        if self._reasoning_profile_text:
            # Included in recon so the reasoning lens precedes the tool block.
            recon_dict["reasoning_profile"] = self._reasoning_profile_text[:2000]
        notes: list[str] = ["=== AVAILABLE TOOLS ==="]
        if hypotheses:
            rendered = _build_hypotheses_section(hypotheses)
            if rendered:
                for line in rendered.splitlines():
                    notes.append(line[:390] + ("…" if len(line) > 390 else ""))
        state_block = self._build_compact_state_block(task, tried_tools, hypotheses)
        if state_block:
            notes.append("=== COMPACT STATE ===")
            notes.extend(line[:390] for line in state_block.splitlines())
        if tried_tools:
            notes.append("Already tried: " + ", ".join(sorted(tried_tools))[:390])
        if context:
            notes.append("Observations: " + " ".join(str(context).split())[:390])
        target = (
            str(getattr(recon_context, "target_url", "") or "")
            if recon_context is not None
            else ""
        ) or parse_task_target(task)[1]
        phase = self._phase or parse_task_target(task)[0] or "scan"
        return PhaseContext(
            phase=phase,
            target=target,
            capabilities=tuple(self._registry_capabilities()),
            tools=tuple(self.registry.list_tools()[:MAX_TOOLS_IN_PROMPT]),
            findings=tuple(self._known_findings[:40]),
            recon=recon_dict,
            notes=tuple(notes),
            phase_index=0,
            phase_total=1,
        )

    def _format_blitz_plan(self, plan: Any, active_spec: Any = None) -> str:
        lines: list[str] = []
        reasoning = str(getattr(plan, "reasoning", "") or "")[:500]
        if reasoning:
            lines.append(f"Supervisor reasoning: {reasoning}")
        if getattr(plan, "delegate", False) and getattr(plan, "agents", ()):
            lines.append(
                f"Wave {getattr(plan, 'wave', 0)} objectives ({len(plan.agents)}):"
            )
            for agent in sorted(plan.agents, key=lambda a: a.priority):
                marker = (
                    "ACTIVE"
                    if active_spec is not None and agent.id == active_spec.id
                    else "pending"
                )
                lines.append(
                    f"  - [{marker}] {agent.id} ({agent.role}): {agent.objective} | "
                    f"tools={', '.join(agent.tools) or 'any'}"
                )
        else:
            lines.append("No delegation: execute directly.")
        return "\n".join(lines)

    def _set_active_blitz_spec_from_plan(self, plan: Any) -> None:
        self._blitz_active_spec = None
        if getattr(plan, "delegate", False) and getattr(plan, "agents", ()):
            pending = [
                agent
                for agent in plan.agents
                if agent.id not in self._blitz_reported_ids
            ]
            pending.sort(key=lambda a: a.priority)
            if pending:
                self._blitz_active_spec = pending[0]
        self._blitz_plan_summary = self._format_blitz_plan(
            plan, self._blitz_active_spec
        )

    def _blitz_active_plan_text(self) -> str:
        parts: list[str] = []
        if self._blitz_plan_summary:
            parts.append(self._blitz_plan_summary)
        spec = self._blitz_active_spec
        if spec is not None:
            parts.append(
                f"ACTIVE OBJECTIVE [{spec.id}] {spec.objective} | role={spec.role} | "
                f"tools={', '.join(spec.tools) or 'any permitted tool'} | "
                f"instructions={spec.instructions[:400]}"
            )
        return "\n".join(parts)[:1800]

    def _blitz_plan_decision(
        self,
        task: str,
        recon_context: Any,
        hypotheses: list[dict] | None,
        tried_tools: set,
        llm_service: LLMService,
        context: str = "",
    ):
        """Run ``plan_wave`` once; accept a direct tool reply for backcompat."""
        from .blitz.models import BlitzPlanError

        planner = None
        try:
            planner = _make_bridge_planner(
                llm_service, extra_system=self._reasoning_profile_directive
            )
            phase_context = self._build_phase_context(
                task, recon_context, hypotheses, tried_tools, context
            )
            try:
                plan = planner.plan_wave(
                    phase_context, wave=0, existing_ids=set(self._blitz_existing_ids)
                )
                if isinstance(planner.last_payload, dict):
                    self._record_llm_outcome(planner.last_payload, llm_service)
                self._blitz_plan = plan
                self._blitz_wave = 0
                self._blitz_reports = []
                self._blitz_reported_ids = set()
                self._blitz_spec_results = []
                self._blitz_last_report = None
                self._blitz_existing_ids.update(plan.agent_ids)
                self._set_active_blitz_spec_from_plan(plan)
                logger.info(
                    "Blitz planner: wave 0 delegate=%s agents=%s",
                    plan.delegate,
                    plan.agent_ids,
                )
                return "plan", plan
            except _DirectToolPayload as direct:
                self._record_llm_outcome(direct.payload, llm_service)
                return "direct", direct.payload
            except BlitzPlanError as exc:
                payload = planner.last_payload if planner is not None else None
                if (
                    isinstance(payload, dict)
                    and payload.get("tool")
                    and not payload.get("_fallback")
                ):
                    self._record_llm_outcome(payload, llm_service)
                    return "direct", payload
                self._record_llm_outcome(
                    payload if isinstance(payload, dict) else None, llm_service
                )
                logger.debug(
                    "Blitz plan not usable (%s); continuing with single-agent selection",
                    exc,
                )
                return None, None
        except Exception as exc:
            logger.debug("Blitz planning skipped: %s", exc)
            return None, None

    def _blitz_replan_decision(
        self,
        task: str,
        recon_context: Any,
        hypotheses: list[dict] | None,
        tried_tools: set,
        llm_service: LLMService,
        context: str = "",
    ):
        """Run Blitz ``replan_wave`` when a repeat outcome follows a plan."""
        from .blitz.models import BlitzAgentReport, BlitzPlanError

        spec = self._blitz_active_spec
        if self._blitz_plan is None or spec is None:
            return None, None
        planner = None
        try:
            report = self._blitz_last_report
            if report is None:
                report = BlitzAgentReport(
                    agent_id=spec.id,
                    role=spec.role,
                    phase=self._phase or "scan",
                    objective=spec.objective,
                    status="stalled",
                    summary="Repeated tool outcome detected in the single-agent loop.",
                    errors=["stagnation: repeated result"],
                )
            planner = _make_bridge_planner(
                llm_service, extra_system=self._reasoning_profile_directive
            )
            phase_context = self._build_phase_context(
                task, recon_context, hypotheses, tried_tools, context
            )
            try:
                plan = planner.replan_wave(
                    phase_context,
                    wave=self._blitz_wave + 1,
                    report=report,
                    previous_spec=spec,
                    attempts=list(self._replan_attempts),
                    existing_ids=set(self._blitz_existing_ids),
                    stall={
                        "reason": "repeated tool result",
                        "signals": [
                            item.get("summary", "")
                            for item in self._outcome_history[-3:]
                        ],
                    },
                )
                if isinstance(planner.last_payload, dict):
                    self._record_llm_outcome(planner.last_payload, llm_service)
                self._blitz_wave += 1
                self._blitz_plan = plan
                self._blitz_existing_ids.update(plan.agent_ids)
                self._blitz_reported_ids = set()
                self._blitz_spec_results = []
                self._set_active_blitz_spec_from_plan(plan)
                logger.info("Blitz planner: replanned wave %d", self._blitz_wave)
                return "plan", plan
            except _DirectToolPayload as direct:
                self._record_llm_outcome(direct.payload, llm_service)
                return "direct", direct.payload
            except BlitzPlanError as exc:
                payload = planner.last_payload if planner is not None else None
                if (
                    isinstance(payload, dict)
                    and payload.get("tool")
                    and not payload.get("_fallback")
                ):
                    self._record_llm_outcome(payload, llm_service)
                    return "direct", payload
                self._record_llm_outcome(
                    payload if isinstance(payload, dict) else None, llm_service
                )
                logger.debug("Blitz replan not usable: %s", exc)
                return None, None
        except Exception as exc:
            logger.debug("Blitz replan skipped: %s", exc)
            return None, None

    def _advance_blitz_plan(self, action: AgentAction, result: AgentResult) -> None:
        """Execute step: track objective progress and review finished waves."""
        spec = self._blitz_active_spec
        if spec is None or self._blitz_plan is None:
            return
        permitted = tuple(getattr(spec, "tools", ()) or ())
        if permitted and action.tool not in permitted:
            return
        self._blitz_spec_results.append((action, result))
        try:
            limits = self._blitz_plan_limits()
            budget = max(1, int(getattr(limits, "tool_budget_per_agent", 5) or 5))
        except Exception:
            budget = 5
        executed_tools = set(self.action_policy.executed_tools)
        permitted_remaining = [t for t in permitted if t not in executed_tools]
        done = len(self._blitz_spec_results) >= budget or (
            permitted and not permitted_remaining
        )
        if not done:
            return
        try:
            from .blitz.models import BlitzAgentReport, BlitzToolExecution
        except Exception:
            self._blitz_active_spec = None
            return
        findings: list[dict] = []
        executions: list[Any] = []
        for act, res in self._blitz_spec_results:
            for finding in getattr(res, "findings", None) or []:
                if isinstance(finding, dict):
                    findings.append(dict(finding))
            try:
                args = getattr(act, "arguments", None) or {}
                executions.append(
                    BlitzToolExecution(
                        execution_id=str(
                            getattr(act, "action_id", "") or uuid.uuid4()
                        ),
                        tool=str(getattr(act, "tool", "")),
                        args=tuple(str(v) for v in args.values()),
                        target=str(args.get("target", "") or ""),
                        success=bool(getattr(res, "success", False)),
                        findings_count=len(getattr(res, "findings", None) or []),
                        output_snippet=str(getattr(res, "output", "") or "")[:200],
                        error=str(getattr(res, "error", "") or "")[:200],
                    )
                )
            except Exception:
                pass
        report = BlitzAgentReport(
            agent_id=spec.id,
            role=spec.role,
            phase=self._phase or "scan",
            objective=spec.objective,
            status="completed",
            summary=(
                f"Executed {len(executions)} tool(s); findings={len(findings)}; "
                f"result={bool(getattr(result, 'success', False))}"
            ),
            findings=findings,
            evidence_refs=[execution.execution_id for execution in executions],
            tool_executions=executions,
        )
        self._blitz_reports.append(report)
        self._blitz_reported_ids.add(spec.id)
        self._blitz_last_report = report
        self._blitz_spec_results = []
        self._blitz_active_spec = None
        pending = [
            agent
            for agent in (self._blitz_plan.agents or ())
            if agent.id not in self._blitz_reported_ids
        ]
        if pending:
            pending.sort(key=lambda agent: agent.priority)
            self._blitz_active_spec = pending[0]
            self._blitz_plan_summary = self._format_blitz_plan(
                self._blitz_plan, self._blitz_active_spec
            )
            return
        self._blitz_review_wave()

    def _blitz_review_wave(self) -> None:
        """Phase review: ask Blitz ``review_wave`` for a next wave or closure."""
        plan = self._blitz_plan
        if plan is None:
            return
        try:
            limits = self._blitz_plan_limits()
            max_waves = int(getattr(limits, "max_waves_per_phase", 2) or 2)
            if self._blitz_wave + 1 >= max_waves:
                self._blitz_plan_summary = (
                    "Wave review skipped: max waves reached for this phase."
                )
                return
            llm_client = self.llm_client
            if (
                not llm_client
                or not hasattr(llm_client, "is_available")
                or not llm_client.is_available()
            ):
                return
            llm_service = LLMService(llm_client=llm_client)
            planner = _make_bridge_planner(
                llm_service, extra_system=self._reasoning_profile_directive
            )
            phase_context = self._build_phase_context(
                self._task_objective or "",
                self._recon_context,
                self._resolve_hypotheses(None),
                set(self.action_policy.executed_tools),
                "",
            )
            next_plan = planner.review_wave(
                phase_context,
                wave=self._blitz_wave + 1,
                reports=list(self._blitz_reports),
                synthesis={
                    "confirmed": 0,
                    "suspected": len(self._blitz_reports),
                    "gaps": [],
                },
                existing_ids=set(self._blitz_existing_ids),
            )
            if isinstance(planner.last_payload, dict):
                self._record_llm_outcome(planner.last_payload, llm_service)
            self._blitz_wave += 1
            self._blitz_plan = next_plan
            self._blitz_existing_ids.update(next_plan.agent_ids)
            self._blitz_reported_ids = set()
            self._blitz_spec_results = []
            self._set_active_blitz_spec_from_plan(next_plan)
            if next_plan.agents:
                logger.info(
                    "Blitz review requested a new wave: %s", next_plan.agent_ids
                )
            else:
                self._blitz_plan_summary = (
                    "Wave review complete: no further delegation "
                    f"({str(next_plan.reasoning or '')[:300]})"
                )
        except _DirectToolPayload:
            logger.debug("Blitz wave review returned a direct tool payload; ignored")
        except Exception as exc:
            logger.debug("Blitz wave review skipped: %s", exc)

    # ── Two-pass decisions and self-critique ──────────────────────────

    def _should_two_pass(self) -> bool:
        """Hard choices use a proposal pass before the selection pass."""
        return (
            self._selection_count == 0
            or self._fresh_finding_pending
            or self._replan_required
        )

    def _two_pass_decision(
        self,
        task: str,
        context: str,
        tried_tools: set,
        recon_context: Any,
        hypotheses: list[dict] | None,
        llm_service: LLMService,
        system_prompt: str,
        build_prompt,
        active_plan_text: str,
        replan_context: str,
        chat,
    ):
        """Pass 1 proposes 2-3 candidates with questions; pass 2 picks the
        cheapest decisive test. A legacy direct-tool JSON reply is accepted
        as the decision so small models and scripted tests still work."""
        try:
            candidate_prompt = (
                build_prompt(
                    active_plan=active_plan_text,
                    replan_context=replan_context,
                )
                + "\n\n=== DECISION TASK ===\n"
                "Before selecting a tool, state the single question the next "
                "test must answer and propose 2-3 candidate tools that could "
                "answer it. Return ONLY JSON: {\"question\": \"...\", "
                "\"candidates\": [{\"tool\": \"...\", \"question\": \"...\", "
                "\"cost\": \"low|medium|high\"}]}"
            )
            proposal_system = CANDIDATE_PROPOSAL_SYSTEM_PROMPT
            if self._reasoning_profile_directive:
                proposal_system = (
                    proposal_system.rstrip()
                    + "\n\n"
                    + self._reasoning_profile_directive
                    + "\n"
                )
            proposal = chat(proposal_system, candidate_prompt)
            if not isinstance(proposal, dict) or proposal.get("_fallback"):
                if isinstance(proposal, dict):
                    logger.warning(
                        "LLM candidate proposal fallback: %s",
                        proposal.get("_reason"),
                    )
                return None, True
            if "tool" in proposal:
                # Legacy / direct selection JSON: accept it as the decision.
                return proposal, False
            raw_candidates = proposal.get("candidates")
            if not isinstance(raw_candidates, list) or not raw_candidates:
                return None, True
            candidates: list[dict] = []
            seen: set[str] = set()
            tried = set(tried_tools or ())
            for item in raw_candidates[:5]:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("tool") or "").strip()
                if not name or name in seen or not self.registry.get_tool(name):
                    continue
                if name in tried:
                    continue
                seen.add(name)
                candidates.append(
                    {
                        "tool": name,
                        "question": str(
                            item.get("question") or proposal.get("question") or ""
                        )[:240],
                        "cost": str(item.get("cost") or "")[:20],
                    }
                )
                if len(candidates) >= 3:
                    break
            if not candidates:
                return None, True
            # Cross-engagement evidence orders the candidates; stable ties
            # keep the model's proposal order.
            ordered_names = self.tool_outcome_memory.rank_tools(
                self._tech_stack(recon_context), [c["tool"] for c in candidates]
            )
            by_name = {c["tool"]: c for c in candidates}
            candidates = [by_name[name] for name in ordered_names if name in by_name]
            selection_prompt = build_prompt(
                active_plan=active_plan_text,
                replan_context=replan_context,
                candidates=candidates,
            )
            selection_prompt += (
                "\n\n=== QUESTION TO ANSWER ===\n"
                + str(proposal.get("question") or "Choose the cheapest decisive test.")[:400]
            )
            decision = chat(system_prompt, selection_prompt)
            if not isinstance(decision, dict) or decision.get("_fallback"):
                return None, True
            return decision, False
        except Exception as exc:
            logger.debug("Two-pass decision failed: %s", exc)
            return None, True

    def _maybe_self_critique(
        self,
        action: AgentAction,
        task: str,
        hypotheses: list[dict] | None,
        llm_service: LLMService,
        recon_context: Any,
        tried_tools: set,
        active_plan_text: str,
        chat,
    ) -> AgentAction:
        """One cheap call before a risky tool: does this answer the question,
        and is a cheaper test available? Fails open and runs once per action."""
        try:
            if not self._is_risky_tool(action.tool):
                return action
            signature = (
                f"{action.tool}:"
                f"{json.dumps(action.arguments or {}, sort_keys=True, default=str)}"
            )
            if signature in self._critiqued_signatures:
                return action
            self._critiqued_signatures.add(signature)
            question = action.hypothesis_tested or ""
            if not question and hypotheses:
                top = max(
                    (h for h in hypotheses if isinstance(h, dict)),
                    key=lambda h: h.get("confidence", 0) or 0,
                    default={},
                )
                question = str(top.get("description") or "")
            if not question:
                question = action.reasoning or (
                    f"Does {action.tool} answer the current objective?"
                )
            tool_lines: list[str] = []
            for meta in self.registry.list_tools()[:40]:
                name = meta.get("name")
                if name:
                    tool_lines.append(
                        f"  - {name}: {str(meta.get('description', ''))[:100]}"
                    )
            parts = [
                f"Proposed action: {action.tool} "
                f"{json.dumps(action.arguments or {}, default=str)[:400]}",
                f"Stated question / hypothesis: {question[:400]}",
                f"Expected result: {(action.expected_result or 'not stated')[:300]}",
                f"Reasoning: {(action.reasoning or '')[:400]}",
            ]
            hyp_section = _build_hypotheses_section(hypotheses) if hypotheses else ""
            if hyp_section:
                parts.append(hyp_section)
            parts.append("AVAILABLE TOOLS:\n" + "\n".join(tool_lines))
            parts.append(
                "Answer: does this action answer the stated question, and is a "
                "cheaper test available? Return ONLY JSON with proceed, reason, "
                "alternative_tool, alternative_arguments."
            )
            payload = chat(
                SELF_CRITIQUE_SYSTEM_PROMPT,
                "\n\n".join(parts),
                max_tokens=min(600, LLM_AGENT_MAX_TOKENS_PLAN),
            )
            if not isinstance(payload, dict) or payload.get("_fallback"):
                return action
            reason = str(payload.get("reason") or "")[:240]
            alternative = str(payload.get("alternative_tool") or "").strip()
            proceed = payload.get("proceed", True)
            self._last_self_critique = {
                "tool": action.tool,
                "proceed": bool(proceed) if isinstance(proceed, bool) else True,
                "alternative_tool": alternative,
                "reason": reason,
            }
            if (
                alternative
                and alternative != action.tool
                and alternative != "__done__"
                and self.registry.get_tool(alternative)
                and alternative not in set(tried_tools or ())
            ):
                alt_args = payload.get("alternative_arguments")
                if not isinstance(alt_args, dict) or not alt_args:
                    alt_args = action.arguments
                notice = f" [self-critique: {reason}]" if reason else ""
                logger.info(
                    "Self-critique replaced risky action %s with %s: %s",
                    action.tool,
                    alternative,
                    reason,
                )
                return AgentAction(
                    tool=alternative,
                    arguments=alt_args,
                    reasoning=(action.reasoning + notice).strip()[:1000],
                    cost_usd=action.cost_usd,
                    source="llm",
                    hypothesis_tested=action.hypothesis_tested,
                    expected_result=action.expected_result,
                )
            if proceed is False:
                logger.info(
                    "Self-critique flagged risky action %s: %s",
                    action.tool,
                    reason or "no alternative offered",
                )
            return action
        except Exception as exc:
            logger.debug("Self-critique skipped: %s", exc)
            return action

    def _call_llm_for_action(
        self,
        _task: str,
        context: str,
        tried_tools: set,
        recon_context: Any,
        llm_service: LLMService | None = None,
        hypotheses: list[dict] | None = None,
    ) -> "AgentAction | _DoneSentinel | None":
        """
        Call LLM to decide next tool via LLMService.
        Returns _DONE, AgentAction, or None on failure.

        When LLMService is used, this method also tracks actual token
        counts from the LLM response so they can be passed to Governance
        (blocker 48). The counts are stored on the action if governance
        is active.

        Args:
            hypotheses: Optional list of active hypotheses to guide tool selection
        """
        if not llm_service or not llm_service.is_available():
            return None

        recon_structured = (
            recon_context.to_llm_structured()
            if hasattr(recon_context, "to_llm_structured")
            else "{}"
        )
        recon_summary = (
            recon_context.to_llm_summary()
            if hasattr(recon_context, "to_llm_summary")
            else str(recon_context)
        )

        # Sanitize recon context to prevent prompt injection from attacker-controlled data
        # (e.g., reflected XSS payloads, crawled endpoints with injected content).
        # Uses the comprehensive _sanitize_for_llm() from agent_prompts which handles
        # backtick fences, prompt override patterns, and command injection patterns (H-v4-07).
        # Structured observations discovered so far (Stage 5.1 item 1): the next
        # choice sees endpoints, parameters, auth, findings and failures from
        # earlier executions, keyed by engagement rather than phase-local prose.
        observed_section = (
            self.observation_store.prompt_section(self.engagement_id)
            if getattr(self, "engagement_id", "")
            else "No structured observations have been recorded yet."
        )
        recon_section = f"""=== RECON FINDINGS (STRUCTURED) ===
{_sanitize_for_llm(str(recon_structured))}

=== RECON SUMMARY (PROSE) ===
{_sanitize_for_llm(str(recon_summary))}

=== STRUCTURED OBSERVATIONS (ENGAGEMENT {self.engagement_id or "unknown"}) ===
{_sanitize_for_llm(observed_section)}"""

        # Load Bug-Reaper methodology context in bug bounty mode
        bugbounty_context = ""
        if self._mode == "bugbounty":
            bugbounty_context = _load_bugbounty_context(recon_context, tried_tools)

        # Extract target_profile from recon_context if available
        _target_profile = (
            recon_context.target_profile
            if hasattr(recon_context, "target_profile")
            else None
        )

        # ── Memory context (Phase 5) ──
        #
        # Exactly one memory window reaches the model, and it is the one the
        # Phase 3 invalidation pass already filtered (`continuity_context`,
        # produced with `require_filtered=True` in `agent/continuity_session.py`).
        #
        # There used to be a second window here: when `MEMORY_RETRIEVAL` was
        # enabled and a `MemoryRetriever` had been injected, this method
        # appended `memory_retriever.get_observation_summary(self, ...)` to
        # `_memory_context`. That summary renders `state.observations` directly
        # and applies no invalidation filter, so an entry the invalidator had
        # marked untrusted (for example after an authorization change) could
        # reappear in the prompt through it. The path was dormant in production
        # -- nothing constructs a `MemoryRetriever` or injects one -- but it was
        # one flag flip away from being live, and it gave memory a second,
        # unfiltered route to the model.
        #
        # It is removed rather than filtered. Filtering would have meant
        # threading an invalidation verdict into the agent and trusting it to
        # sanitise rendered free text, which cannot be done reliably and would
        # have created a second memory authority beside the continuity session.
        # Memory reaches this prompt only through the evidence gate, and
        # `MEMORY_RETRIEVAL` no longer confers a prompt window at all.
        #
        # Guarded by `tests/test_phase11_memory_retrieval_guard.py`.
        _memory_context = ""
        if self.continuity_context:
            _memory_context = (
                "=== EVIDENCE-GATED CONTINUITY MEMORY ===\n"
                f"{self.continuity_context}\n"
            )

        # ── Active question: state + in-loop hypotheses (flag-gated only) ──
        _hypotheses = self._resolve_hypotheses(hypotheses)

        # Resolve the domain reasoning profile for this selection. Advisory
        # lens only; it cannot add tools or alter scope/governance.
        self.refresh_reasoning_profile(task=_task, recon_context=recon_context)

        state_block = ""
        try:
            state_block = self._build_compact_state_block(
                _task, tried_tools, _hypotheses
            )
        except Exception:
            logger.debug("Compact state block failed", exc_info=True)
        outcome_guidance = ""
        try:
            outcome_guidance = self.tool_outcome_memory.guidance(
                self._tech_stack(recon_context)
            )
        except Exception:
            outcome_guidance = ""

        def _build_prompt(*, active_plan="", replan_context="", candidates=None):
            return build_tool_selection_prompt(
                recon_section,
                self.registry.list_tools(),
                tried_tools,
                context,  # observation history
                target_profile=_target_profile,
                bugbounty_context=bugbounty_context,
                candidate_list=self._candidate_list,
                memory_context=_memory_context,
                hypotheses=_hypotheses,
                adaptive_plan=self._adaptive_plan_text,
                skill_guidance=self._skill_guidance,
                spec_recall=self.spec_recall_text,
                reasoning_profile=self._reasoning_profile_text,
                state_block=state_block,
                tool_outcome_guidance=outcome_guidance,
                active_plan=active_plan,
                replan_context=replan_context,
                candidates=candidates,
            )

        system_prompt = self._get_system_prompt(
            recon_context, reasoning_profile=self._reasoning_profile_directive
        )

        def _chat(sys_prompt, prompt, max_tokens=LLM_AGENT_MAX_TOKENS_PLAN):
            payload = llm_service.chat_json(
                system_prompt=sys_prompt,
                user_prompt=prompt,
                max_tokens=max_tokens,
                temperature=LLM_AGENT_TEMPERATURE,
                # No in-flight model call may outlive the engagement deadline.
                timeout=self.budget.bounded_timeout(300) or 1,
            )
            self._record_llm_outcome(payload, llm_service)
            return payload

        try:
            decision = None
            active_plan_text = self._blitz_active_plan_text()
            replan_context = (
                self._replan_context_text() if self._replan_required else ""
            )

            # ── Legacy Blitz planner bridge (opt-in only) ──
            # Canonical Blitz runs through blitz_phase -> agent.blitz.supervisor.
            if (
                _legacy_react_blitz_enabled()
                and recon_context is not None
                and not self._blitz_attempted
                and not self._replan_required
            ):
                self._blitz_attempted = True
                kind, payload = self._blitz_plan_decision(
                    _task,
                    recon_context,
                    _hypotheses,
                    tried_tools,
                    llm_service,
                    context,
                )
                if kind == "direct":
                    decision = payload
                elif kind == "plan":
                    active_plan_text = self._blitz_active_plan_text()

            # ── Repeat outcome: legacy Blitz replan_wave (opt-in only) ──
            if (
                _legacy_react_blitz_enabled()
                and decision is None
                and self._replan_required
                and self._blitz_plan is not None
                and recon_context is not None
            ):
                kind, payload = self._blitz_replan_decision(
                    _task,
                    recon_context,
                    _hypotheses,
                    tried_tools,
                    llm_service,
                    context,
                )
                if kind == "direct":
                    decision = payload
                elif kind == "plan":
                    active_plan_text = self._blitz_active_plan_text()

            # ── Two-pass decisions for hard choices ──
            if (
                decision is None
                and not self._replan_required
                and self._should_two_pass()
            ):
                decision, failed = self._two_pass_decision(
                    _task,
                    context,
                    tried_tools,
                    recon_context,
                    _hypotheses,
                    llm_service,
                    system_prompt,
                    _build_prompt,
                    active_plan_text,
                    replan_context,
                    _chat,
                )
                if failed:
                    return None

            # ── Normal selection, or the replan prompt after a repeat ──
            if decision is None:
                user_prompt = _build_prompt(
                    active_plan=active_plan_text,
                    replan_context=replan_context,
                )
                if self._replan_required:
                    replan_system = REPLAN_SYSTEM_PROMPT
                    if self._reasoning_profile_directive:
                        replan_system = (
                            replan_system.rstrip()
                            + "\n\n"
                            + self._reasoning_profile_directive
                            + "\n"
                        )
                    decision = _chat(replan_system, user_prompt)
                else:
                    decision = _chat(system_prompt, user_prompt)

            action_or_done = self._action_from_decision(decision)
            if action_or_done is None or isinstance(action_or_done, _DoneSentinel):
                return action_or_done

            # ── Cheap self-critique before risky tools ──
            action = self._maybe_self_critique(
                action_or_done,
                _task,
                _hypotheses,
                llm_service,
                recon_context,
                tried_tools,
                active_plan_text,
                _chat,
            )
            self._selection_count += 1
            self._fresh_finding_pending = False
            return action

        except Exception as e:
            self.budget.record_llm_call(success=False, reason=str(e)[:200])
            logger.warning(
                "LLM tool selection failed: %s. Using deterministic fallback.",
                e,
            )
            return None

    def record_decision(self, action: AgentAction, iteration: int) -> None:
        """Persist one agent decision to ``agent_decisions``.

        `was_fallback` records provenance, not reachability: an LLM that is
        configured but returned nothing sends the agent to deterministic
        ordering, and that decision used to be stored as `was_fallback=False` —
        making a fallback look agentic in exactly the failure mode the column
        exists to expose. Tokens come from the action, which now always carries
        the counts from the LLM response.

        Called the moment the action is chosen so that decisions which never
        execute (scope-blocked, governance-stopped, budget-exhausted) are still
        auditable.
        """
        if not self.decision_repo or not self.engagement_id:
            return
        try:
            llm_client = self.llm_client
            provider = str(getattr(llm_client, "provider", "") or "") or None
            model = str(getattr(llm_client, "model", "") or "") or None
            self.decision_repo.log_decision(
                engagement_id=self.engagement_id,
                phase=self._phase,
                iteration=iteration,
                tool_selected=action.tool,
                # Stage 5.2 item 6: decision arguments are persisted, so a
                # password/token in them must never reach the audit log.
                arguments=redact_arguments(action.arguments),
                reasoning=action.reasoning,
                was_fallback=self.is_fallback_action(action),
                input_tokens=getattr(action, "input_tokens", 0) or None,
                output_tokens=getattr(action, "output_tokens", 0) or None,
                llm_provider=provider,
                llm_model=model,
            )
        except Exception as e:
            logger.warning("Failed to log decision: %s", e)

    @staticmethod
    def is_fallback_action(action: AgentAction) -> bool:
        """Whether the deterministic planner chose this tool, not the LLM.

        Both audit records (`agent_decisions` and the SSE decision event) must
        answer "did the engine choose this?", and the only honest source for
        that is who produced the action. The earlier rule — "is an LLM client
        configured and reachable?" — reported an LLM failure as an agentic
        decision: with a client present but returning nothing, the agent falls
        back to deterministic ordering and the row still said
        `was_fallback=False`.
        """
        return getattr(action, "source", "") not in ("llm", "replay")

    def _deterministic_plan(
        self,
        task: str,
        tried_tools: set,
        target: str | None = None,
        hypotheses: list[dict] | None = None,
    ) -> AgentAction | None:
        """Fallback: deterministic, evidence-based planning without an LLM.

        ``task`` identifies the phase and is preserved for reasoning; the tool
        receives ``target`` — the canonical parsed target — never the
        phase-prefixed task string (D3). Order of preference:
        1. the NEXT_EXPERIMENT of the highest-confidence open hypothesis;
        2. phase tools whose SSOT recon gate fits the tech stack, ranked by
           cross-engagement outcome memory (ties keep phase order);
        3. remaining registered tools, gated and ranked the same way.
        """
        self._ensure_phase_tools()
        phase_tools = None

        for phase_name, tools in self.PHASE_TOOLS.items():
            if task.lower().startswith(phase_name + ":") or task.lower() == phase_name:
                phase_tools = tools
                break

        # One canonical target: callers pass what they parsed, this method
        # parses only when nothing was handed to it.
        plan_target = target if target is not None else parse_task_target(task)[1]
        if not plan_target:
            logger.warning(
                "Deterministic fallback refused: task %r names no target to authorize",
                task,
            )
            return None

        tried = set(tried_tools or ())

        # 1. Hypothesis-driven: put the open question's NEXT_EXPERIMENT first.
        try:
            active = self._resolve_hypotheses(hypotheses)
        except Exception:
            active = list(hypotheses or [])
        for hypothesis in sorted(
            active,
            key=lambda h: h.get("confidence", 0) if isinstance(h, dict) else 0,
            reverse=True,
        ):
            if not isinstance(hypothesis, dict):
                continue
            if str(hypothesis.get("status") or "UNVERIFIED").upper() != "UNVERIFIED":
                continue
            next_tool = self._next_experiment_for(hypothesis)
            if not next_tool or next_tool in tried:
                continue
            if not self.registry.get_tool(next_tool):
                continue
            if not self._tool_fits_recon(next_tool):
                continue
            return AgentAction(
                next_tool,
                {"target": plan_target},
                f"Hypothesis next experiment: {str(hypothesis.get('description') or '')[:120]}",
                hypothesis_tested=str(hypothesis.get("description") or "")[:400],
                expected_result="confirm or refute the hypothesis",
            )

        def _ordered(names: list[str]) -> list[str]:
            try:
                ranked = self.tool_outcome_memory.rank_tools(
                    self._tech_stack(), names
                )
            except Exception:
                ranked = list(names)
            return [
                name
                for name in ranked
                if name
                and name not in tried
                and self.registry.get_tool(name)
                and self._tool_fits_recon(name)
            ]

        if not phase_tools:
            available = [t["name"] for t in self.registry.list_tools()]
            for tool in _ordered(available):
                return AgentAction(tool, {"target": plan_target}, f"Trying {tool}")
            return None

        for tool_name in _ordered(list(phase_tools)):
            return AgentAction(
                tool_name, {"target": plan_target}, f"Phase tool: {tool_name}"
            )

        remaining = [
            tool_meta.get("name", "")
            for tool_meta in self.registry.list_tools()
            if tool_meta.get("name") and tool_meta.get("name") not in phase_tools
        ]
        for tool_name in _ordered(remaining):
            return AgentAction(
                tool_name, {"target": plan_target}, f"Registered tool: {tool_name}"
            )

        return None

    def _validate_arguments(self, action: AgentAction) -> bool:
        """Validate tool arguments against schema, including target scope.

        Authorization is fail-closed (D7). An action whose engagement, scope or
        validator cannot be established is refused rather than allowed: the
        previous behaviour returned ``True`` for an unregistered tool and
        skipped the scope check entirely when ``load_authorized_scope`` raised
        or returned nothing, which turned a database outage into unrestricted
        execution. ``ScopeValidator.validate_target`` is the same gate the tool
        runner and swarm use, including the documented
        ``ARGUS_ALLOW_UNSCOPED=1`` development opt-in and the
        ``ARGUS_ALLOWED_TARGETS`` fallback for local (SQLite) engagements.
        """
        if not isinstance(getattr(action, "arguments", None), dict):
            logger.warning(
                "Blocked action for tool '%s': arguments must be an object, got %s",
                getattr(action, "tool", ""),
                type(getattr(action, "arguments", None)).__name__,
            )
            return False

        tool_meta = None
        for t in self.registry.list_tools():
            if t.get("name") == action.tool:
                tool_meta = t
                break

        if not tool_meta:
            logger.warning(
                "Blocked action for unregistered tool '%s': no schema and no "
                "authorization can be established",
                action.tool,
            )
            return False

        params = tool_meta.get("parameters", [])
        for param in params:
            if param.get("required", False):
                param_name = param.get("name", "")
                if param_name not in action.arguments:
                    logger.warning(
                        "Missing required param '%s' for %s", param_name, action.tool
                    )
                    return False

        # Validate target is not internal/SSRF target AND is in engagement scope
        # (SSOT: ScopeValidator). Consolidated from the inline IP/hostname check
        # that was duplicated from tools/scope_validator.py into this method.

        _target_params = ["target", "url", "host", "hostname", "domain", "endpoint"]
        _requested_targets = [
            (param_name, action.arguments.get(param_name))
            for param_name in _target_params
            if action.arguments.get(param_name)
        ]
        # A tool that reaches no target has no scope decision to make; its
        # authorization is the permission/action-policy layer's job. Every
        # action that does name a target must be authorized before execution.
        if not _requested_targets:
            return True

        for param_name, target in _requested_targets:
            if not self._validate_target_scope(action.tool, param_name, target):
                return False

        return True

    def _validate_target_scope(
        self, tool_name: str, param_name: str, target: Any
    ) -> bool:
        """Authorize one target value against the engagement's scope.

        Fail-closed: an unknown target type, missing engagement, unreadable
        scope, unavailable validator or refused target all return False. Used
        by every execution path that contacts a target, including the auth
        checkpoint restore before the planning loop starts.
        """
        if not isinstance(target, str):
            logger.warning(
                "Blocked tool '%s': target parameter '%s' must be a string, got %s",
                tool_name,
                param_name,
                type(target).__name__,
            )
            return False

        # An autonomous action has to name the engagement it is authorized for;
        # without it no scope can be resolved and nothing may execute.
        if not self.engagement_id:
            logger.warning(
                "Blocked tool '%s': no engagement identity, so no authorized "
                "scope can be established for target '%s'",
                tool_name,
                target,
            )
            return False

        # A scope that cannot be loaded is a denial, not a reason to skip
        # validation: the validator itself applies the ARGUS_ALLOW_UNSCOPED /
        # ARGUS_ALLOWED_TARGETS policy.
        from urllib.parse import urlparse

        from tools.scope_validator import ScopeValidator, ScopeViolationError

        try:
            from orchestrator_pkg.engagement import EngagementService

            _authorized_scope = EngagementService.load_authorized_scope(
                self.engagement_id
            )
        except Exception as e:
            logger.warning(
                "Blocked tool '%s': could not load the authorized scope for "
                "engagement %s (%s) — failing closed",
                tool_name,
                self.engagement_id,
                e,
            )
            return False

        try:
            _scope_validator = ScopeValidator(self.engagement_id, _authorized_scope)
        except Exception as e:
            logger.warning(
                "Blocked tool '%s': scope validator unavailable for engagement %s "
                "(%s) — failing closed",
                tool_name,
                self.engagement_id,
                e,
            )
            return False

        # Step 1: SSRF / internal target check
        hostname = urlparse(target).hostname
        if not hostname:
            # urlparse treats scheme-less targets (e.g. "169.254.169.254")
            # as paths — .hostname is None. Use raw split instead.
            hostname = target.split("/")[0].split(":")[0]

        # Internal targets are permitted only with BOTH the operator's explicit
        # opt-in (ARGUS_ALLOW_INTERNAL_TARGETS) and an explicit scope entry;
        # cloud metadata/link-local stay blocked regardless. Opt-in alone is
        # not authorization, and the decision travels the same way as for any
        # other target (the engagement validator).
        try:
            _authorized_internal = _scope_validator.is_in_scope(target)
        except Exception:
            _authorized_internal = False
        if ScopeValidator.is_blocked_internal_target(
            hostname, authorized=_authorized_internal
        ):
            logger.warning(
                "Blocked internal target '%s' (param=%s) for tool '%s' — "
                "requires ARGUS_ALLOW_INTERNAL_TARGETS=1 and an explicit "
                "scope entry",
                target,
                param_name,
                tool_name,
            )
            return False

        # Step 2: Engagement scope validation (fail closed)
        try:
            _scope_validator.validate_target(target)
        except ScopeViolationError as _e:
            logger.warning(
                "Blocked out-of-scope target '%s' (param=%s) for tool '%s': %s",
                target,
                param_name,
                tool_name,
                _e,
            )
            return False
        except Exception as e:
            logger.warning(
                "Blocked tool '%s': scope validation failed for '%s' "
                "(param=%s): %s — failing closed",
                tool_name,
                target,
                param_name,
                e,
            )
            return False
        return True

    def plan_next_phase(
        self,
        findings: list[dict],
        phase: str = "",
        target: str = "",
        llm_client: Any = None,
    ) -> dict:
        """
        Given all findings from completed phases, determine the next capabilities
        that should be applied. This is the Phase 1.2 LLM-driven replanning hook
        that closes the feedback loop from findings to tool selection.

        Uses the LLM to analyze accumulated findings and suggest a ranked list of
        capabilities for the next phase. Falls back to deterministic phase ordering
        when no LLM is available.

        Args:
            findings: All findings accumulated so far (list of finding dicts)
            phase: The phase that just completed (e.g. "recon", "scan")
            target: The target URL or hostname
            llm_client: Optional LLM client override

        Returns:
            dict with:
                - next_capabilities: list[str] — suggested capabilities for next phase
                - reasoning: str — LLM reasoning or fallback explanation
                - stop: bool — whether the LLM suggests stopping assessment
        """
        llm_client = llm_client or self.llm_client

        # If no LLM, use deterministic phase progression
        if (
            not llm_client
            or not hasattr(llm_client, "is_available")
            or not llm_client.is_available()
        ):
            return self._deterministic_next_phase(findings, phase)

        try:
            from llm_service import LLMService

            llm_service = LLMService(llm_client=llm_client)

            # Build a concise summary of findings for the LLM
            finding_summaries = []
            severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
            finding_types = set()

            for f in findings:
                f_type = f.get("type", f.get("subtype", "UNKNOWN"))
                f_sev = str(f.get("severity", "INFO")).upper()
                f_endpoint = f.get("endpoint", f.get("url", ""))

                finding_types.add(f_type)
                if f_sev in severity_counts:
                    severity_counts[f_sev] += 1

                if f_sev in ("CRITICAL", "HIGH"):
                    finding_summaries.append(
                        f"- [{f_sev}] {f_type} at {f_endpoint}"
                    )

            # Cap finding summaries to prevent token overflow
            if len(finding_summaries) > 20:
                finding_summaries = finding_summaries[:20]
                finding_summaries.append(f"- ... and {len(findings) - 20} more")

            severities = ", ".join(f"{k}={v}" for k, v in severity_counts.items() if v > 0)
            unique_types = ", ".join(sorted(finding_types)[:15])

            system_prompt = """You are an autonomous red-team assessment planner. Your job is to analyze
accumulated findings and decide what capabilities the next phase of the assessment
should use. Available capability categories include:

- WEB_RECON: Subdomain discovery, endpoint enumeration, tech fingerprinting
- VULN_SCAN: General vulnerability scanning (nuclei, nikto)
- DEEP_SCAN: Deep/aggressive scanning (sqlmap, testssl, commix)
- AUTH_TEST: Authentication/authorization testing
- XSS_DETECTION: Cross-site scripting detection
- SQLI_DETECTION: SQL injection detection
- SSRF_DETECTION: Server-side request forgery detection
- LFI_DETECTION: Local file inclusion detection
- PRIVESC_DETECTION: Privilege escalation detection
- POST_EXPLOIT: Post-exploitation (credential replay, lateral movement)
- EXPLOIT_CHAIN: Attack chain exploitation
- REPORT: Report generation
- SCAN_DIFF: Differential scan analysis

Respond with JSON: {"next_capabilities": ["CAPABILITY_1", ...], "reasoning": "...", "stop": false}
Set stop=true only if the assessment is complete (all findings gathered, no further probing needed).
"""

            user_prompt = f"""=== COMPLETED PHASE ===
{phase or 'unknown'}

=== TARGET ===
{target or 'unknown'}

=== FINDING SUMMARY ===
{_sanitize_for_llm(str(severities))}
Unique finding types: {_sanitize_for_llm(unique_types)}
Total findings: {len(findings)}

Top findings:
{_sanitize_for_llm(chr(10).join(finding_summaries) if finding_summaries else 'No HIGH/CRITICAL findings')}

Based on these findings, what capabilities should the next phase use?
"""

            result = llm_service.chat_json(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                # Small schema (capability names + short reasoning): a local
                # CPU-served model emits ~4 tok/s, so every output token is
                # ~15s of wall time against the plan-call deadline.
                max_tokens=150,
                temperature=0.3,
                timeout=self.budget.bounded_timeout(300) or 1,
            )
            self._record_llm_outcome(result, llm_service)

            if not isinstance(result, dict):
                return self._deterministic_next_phase(findings, phase)

            if result.get("_fallback"):
                logger.warning(
                    "LLM phase planning fallback: %s", result.get("_reason")
                )
                return self._deterministic_next_phase(findings, phase)

            next_caps = result.get("next_capabilities", [])
            reasoning = result.get("reasoning", "LLM-determined next capabilities")
            stop = result.get("stop", False)

            logger.info(
                "plan_next_phase: suggested capabilities=%s, stop=%s, reasoning=%s",
                next_caps,
                stop,
                reasoning[:100],
            )

            return {
                "next_capabilities": next_caps,
                "reasoning": reasoning,
                "stop": stop,
            }

        except Exception as e:
            logger.warning("LLM phase planning failed: %s. Using deterministic fallback.", e)
            return self._deterministic_next_phase(findings, phase)

    def _deterministic_next_phase(
        self,
        findings: list[dict],
        phase: str = "",
    ) -> dict:
        """Fallback: deterministic phase progression when LLM is unavailable.

        Maps the completed phase to the standard next capabilities based on
        the canonical assessment pipeline, respecting any HIGH/CRITICAL findings
        that warrant deeper investigation.
        """
        # Default phase progression map
        phase_to_next_capabilities: dict[str, list[str]] = {
            "recon": ["VULN_SCAN", "AUTH_TEST"],
            "scan": ["DEEP_SCAN", "XSS_DETECTION", "SQLI_DETECTION"],
            "deep_scan": ["POST_EXPLOIT", "EXPLOIT_CHAIN"],
            "repo_scan": ["VULN_SCAN"],
            "analyze": ["REPORT"],
            "report": [],
        }

        phase_lower = phase.lower().strip() if phase else ""

        # Check for HIGH/CRITICAL findings — suggest deeper inspection
        has_critical = any(
            str(f.get("severity", "")).upper() in ("CRITICAL", "HIGH")
            for f in findings
        )

        next_caps = list(phase_to_next_capabilities.get(phase_lower, ["VULN_SCAN"]))

        if has_critical and phase_lower in ("recon", "scan", "deep_scan", "analyze"):
            # Add exploit/post-exploit capabilities when critical findings exist
            if "EXPLOIT_CHAIN" not in next_caps:
                next_caps.append("EXPLOIT_CHAIN")
            if "POST_EXPLOIT" not in next_caps:
                next_caps.append("POST_EXPLOIT")

        stop = phase_lower in ("report",) or not next_caps

        return {
            "next_capabilities": next_caps,
            "reasoning": f"Deterministic phase progression from '{phase_lower}': {len(next_caps)} next capability(ies)",
            "stop": stop,
        }

    # ── SPEC integration ───────────────────────────────────────────────
    #
    # Recall happens before planning; learning happens after a concluded
    # execution. Both are advisory: neither authorizes a tool, widens scope nor
    # bypasses the execution gate, and both are failure-isolated so a broken
    # experience store can never stop an assessment.

    #: Maximum steps retained for one learned procedure.
    SPEC_MAX_PROCEDURE_STEPS = 8
    #: Maximum tool invocations kept in the objective's action history.
    SPEC_MAX_HISTORY = 16

    def _spec_tenant(self) -> str:
        """The authoritative tenant of this engagement, resolved once.

        An unresolved tenant is the empty string: recall and learning then fail
        closed instead of reading or writing across tenants.
        """
        if self._spec_tenant_cache is None:
            tenant = ""
            if self.engagement_id:
                try:
                    from spec.tenancy import resolve_engagement_tenant

                    tenant = resolve_engagement_tenant(
                        str(self.engagement_id), require=False
                    )
                except Exception as exc:  # noqa: BLE001 - unresolved is fail-closed
                    logger.debug("SPEC tenant unresolved: %s", exc)
            self._spec_tenant_cache = tenant
        return self._spec_tenant_cache

    def _spec_environment(self, target: str = ""):
        """Build an environment profile from facts Argus actually knows.

        Platform, OS and service version are only filled when the recon
        context states them. Unknown is left empty and reported as unknown by
        the matcher; it is never inferred from a stored procedure.
        """
        from spec.models import EnvironmentProfile

        tools = [
            t.get("name", "")
            for t in self.registry.list_tools()
            if t.get("name")
        ]
        environment = EnvironmentProfile(available_tools=tools)
        recon = self._recon_context
        if recon is not None:
            for item in (getattr(recon, "tech_stack", None) or []):
                text = str(item or "").strip()
                if not text:
                    continue
                lowered = text.lower()
                if "windows" in lowered:
                    environment.operating_system = "windows"
                elif "linux" in lowered or "ubuntu" in lowered or "debian" in lowered:
                    environment.operating_system = "linux"
                match = re.match(r"^([A-Za-z][\w.+-]*)[\s/]+v?([\d][\w.\-]*)?", text)
                if match and not environment.service:
                    environment.service = match.group(1)
                    if match.group(2):
                        environment.service_version = match.group(2)
            if getattr(recon, "languages_detected", None):
                environment.platform = "source repository"
        if getattr(self, "_auth_context", None) is not None:
            environment.initial_access = "authenticated session"
            environment.privileges = ["authenticated"]
        elif target:
            environment.initial_access = "unauthenticated assessment"
        return environment

    def _spec_recall(self, task: str, target: str = "") -> None:
        """Consult SPEC once for the current objective, before planning.

        The recalled experience id is kept so a later failure of *this*
        procedure can be attributed to it, rather than to an unrelated call.
        """
        if self.spec_service is None:
            objective = str(task or "").strip()
            if objective != getattr(self, "_incremental_recalled_for", ""):
                self.spec_recall_text = ""
            self._incremental_intelligence_recall(task, target)
            return
        objective = str(task or "").strip()
        if not objective or objective == self._spec_recalled_for:
            self._incremental_intelligence_recall(objective, target)
            return
        self._spec_recalled_for = objective
        # A new objective starts a new action history.
        self._spec_history = []
        self._spec_recalled_experience_id = ""
        self._spec_recalled_record = None
        try:
            environment = self._spec_environment(target)
            result = self.spec_service.recall_for_objective(
                objective,
                environment=environment,
                available_tools=[
                    t.get("name", "")
                    for t in self.registry.list_tools()
                    if t.get("name")
                ],
                engagement_id=str(self.engagement_id or ""),
            )
            self.spec_recall_text = result.packet
            if result.applicable:
                self._spec_recalled_record = result.applicable[0].record
                self._spec_recalled_experience_id = (
                    result.applicable[0].record.experience_id
                )
            if result.packet:
                logger.info(
                    "SPEC recalled %d applicable experience(s) for %r",
                    len(result.applicable),
                    objective[:80],
                )
        except Exception as exc:  # noqa: BLE001 - experience must never break a run
            logger.debug("SPEC recall failed: %s", exc)
            self.spec_recall_text = ""
        self._incremental_intelligence_recall(objective, target)

    def _incremental_intelligence_recall(self, task: str, target: str = "") -> None:
        """Recall relevant historical intelligence for this objective once.

        The packet is appended to ``spec_recall_text`` so the existing
        selection prompt carries it as historical hypotheses alongside verified
        SPEC experience. It never changes scope, tool availability or policy.
        """
        objective = str(task or "").strip()
        if not objective or objective == getattr(self, "_incremental_recalled_for", ""):
            return
        self._incremental_recalled_for = objective
        self.incremental_intelligence_text = ""
        self._incremental_intelligence_ids = {}
        service = getattr(self, "incremental_intelligence", None)
        if service is None:
            return
        try:
            environment = self._spec_environment(target)
            recon = getattr(self, "_recon_context", None)
            explicit = {
                "environment": {
                    "platform": environment.platform,
                    "operating_system": environment.operating_system,
                    "service": environment.service,
                    "service_version": environment.service_version,
                    "initial_access": environment.initial_access,
                    "privileges": list(environment.privileges),
                },
            }
            # The agent registry lists agent-level tools (for example AEE
            # helpers), not every security tool an approved execution can run.
            # Filtering historical procedures by those names would reject valid
            # angles; the executor's authorization and policy gates decide what
            # actually runs.
            result = service.retrieve(
                str(self.engagement_id or ""),
                objective=objective,
                context=explicit,
                recon_context=recon,
                purpose="agent_prompt",
                limit=3,
            )
            if not getattr(result, "packet", ""):
                return
            self.incremental_intelligence_text = result.packet
            for evaluation in getattr(result, "recommendations", []) or []:
                record = getattr(evaluation, "record", None)
                if record is not None:
                    self._incremental_intelligence_ids.setdefault(
                        record.intelligence_id, record
                    )
            if self.spec_recall_text:
                self.spec_recall_text = (
                    f"{self.spec_recall_text}\n\n{result.packet}"
                )
            else:
                self.spec_recall_text = result.packet
            logger.info(
                "Incremental Intelligence recalled %d historical hypothesis(es) for %r",
                len(getattr(result, "recommendations", []) or []),
                objective[:80],
            )
        except Exception as exc:  # noqa: BLE001 - intelligence never breaks a run
            logger.debug("Incremental Intelligence recall failed: %s", exc)
            self.incremental_intelligence_text = ""

    def _note_incremental_intelligence(
        self,
        action: AgentAction,
        result: AgentResult,
        outcome: str,
        *,
        decision_override: str = "",
    ) -> None:
        """Record how a recalled historical hypothesis was used in this run."""
        service = getattr(self, "incremental_intelligence", None)
        recalled = getattr(self, "_incremental_intelligence_ids", None) or {}
        if service is None or not recalled:
            return
        tool = str(getattr(action, "tool", "") or "").strip().lower()
        for intelligence_id, record in recalled.items():
            tools = {
                str(entry).strip().lower()
                for entry in (getattr(record, "tool_sequence", None) or [])
                if str(entry).strip()
            }
            if not tool or tool not in tools:
                continue
            decision = decision_override or (
                "attempted_failed" if outcome == "FAILED" else "applied"
            )
            try:
                service.record_usage(
                    str(self.engagement_id or ""),
                    intelligence_id,
                    decision=decision,
                    purpose="agent",
                    detail={
                        "tool": tool,
                        "phase": self._phase,
                        "outcome": outcome,
                        "success": bool(getattr(result, "success", False)),
                    },
                )
            except Exception:  # noqa: BLE001 - usage is non-fatal
                logger.debug("Incremental Intelligence usage could not be recorded")

    def _spec_record_step(
        self, action: AgentAction, result: AgentResult
    ) -> None:
        """Append one executed action to the objective's bounded history.

        Every action that actually ran is kept, whatever it concluded
        (HIT/CLEAN/INCONCLUSIVE), so the stored procedure is the real ordered
        sequence and not a curated one with the gaps removed. An action that
        never ran (``FAILED``: missing binary, rejected arguments) is not a
        step and is excluded.

        Arguments are redacted *before* they are held, and target-specific
        keys are dropped: the reusable part of a step is what it did, not
        against which customer host or with which credential.
        """
        outcome = classify_experiment(result)
        if outcome == "FAILED":
            return
        try:
            from agent.auth_sessions import redact_arguments

            safe_arguments = redact_arguments(action.arguments or {})
        except Exception:  # noqa: BLE001 - redaction failure means no parameters
            safe_arguments = {}
        finding_types = sorted(
            {
                str(f.get("type") or "")
                for f in (getattr(result, "findings", None) or [])
                if isinstance(f, dict) and f.get("type")
            }
        )
        # The summary is tool output: redact it now, not only at persistence, so
        # the in-memory history never holds a secret either.
        try:
            from spec.redaction import sanitize_text

            summary = sanitize_text(str(getattr(result, "output", "") or ""))[:300]
        except Exception:  # noqa: BLE001 - no summary rather than a raw one
            summary = ""
        self._spec_history.append(
            {
                "action_id": str(getattr(action, "action_id", "") or ""),
                "tool": str(action.tool or ""),
                "source": str(getattr(action, "source", "") or "execution"),
                "parameters": {
                    key: value
                    for key, value in (safe_arguments or {}).items()
                    if key not in ("target", "url", "engagement_id")
                },
                "outcome": outcome,
                "finding_types": finding_types,
                "summary": summary,
            }
        )
        del self._spec_history[: -self.SPEC_MAX_HISTORY]

    @staticmethod
    def _canonical_proof_from_finding(finding: dict) -> dict:
        """The canonical verifier provenance a promoted finding carries.

        Read from the fields ``finding_promoter`` / ``verification_agent``
        actually write (top-level proof fields and ``evidence``). A nested
        ``verification`` dictionary is deliberately *not* consulted: a tool can
        put anything there.
        """
        if not isinstance(finding, dict):
            return {}
        evidence = finding.get("evidence")
        if not isinstance(evidence, dict):
            evidence = {}

        def pick(*keys: str) -> str:
            for key in keys:
                for source in (finding, evidence):
                    value = source.get(key)
                    if value not in (None, ""):
                        return str(value)
            return ""

        refs = finding.get("proof_evidence_refs") or evidence.get(
            "proof_evidence_refs"
        ) or []
        if not isinstance(refs, list):
            refs = [refs]
        if not refs:
            try:
                from database.verification_provenance import captured_artifact_refs

                refs = captured_artifact_refs(evidence)
            except Exception:  # noqa: BLE001 - no refs means no proof
                refs = []
        real_http = evidence.get("real_http")
        if real_http is None:
            real_http = finding.get("real_http")
        return {
            "proof_status": pick("proof_status"),
            # The tool that produced the finding: the canonical gate uses it to
            # refuse a scanner's self-reported proof.
            "source_tool": pick("source_tool"),
            "contract_id": pick("verification_contract_id", "contract_id"),
            "contract_version": pick(
                "verification_contract_version", "contract_version"
            ),
            "verifier_id": pick("verifier_id"),
            "verifier_version": pick("verifier_version"),
            "timestamp": pick("verification_timestamp"),
            "verification_result_id": pick("verification_result_id"),
            "real_http": real_http,
            "evidence_refs": [str(ref) for ref in refs if ref],
            "verification_result": pick("verification_status", "status"),
        }

    def _spec_associate_proof(
        self, action: AgentAction, result: AgentResult
    ) -> tuple[dict, dict | None]:
        """The canonical proof on this result and the step that produced it.

        A finding is associated only when its provenance points at a recorded
        step: the same action id, or a finding type the step reported. Anything
        else returns ``({}, None)``, so an unrelated verified finding cannot
        retroactively bless a sequence it did not come from.
        """
        action_id = str(getattr(action, "action_id", "") or "")
        for finding in getattr(result, "findings", None) or []:
            proof = self._canonical_proof_from_finding(finding)
            if not proof.get("proof_status"):
                continue
            finding_type = str(finding.get("type") or "")
            for entry in reversed(self._spec_history):
                same_action = action_id and entry.get("action_id") == action_id
                same_type = finding_type and finding_type in entry.get(
                    "finding_types", []
                )
                if same_action or same_type:
                    return proof, entry
        return {}, None

    def _spec_learn(self, action: AgentAction, result: AgentResult) -> None:
        """Report an execution outcome to SPEC's learner.

        Two kinds of signal:

        * a **concluded** execution (HIT or explicit CLEAN) builds the
          objective's action history; a verified finding on it is submitted
          with that bounded, multi-step procedure;
        * a **failed replay of a recalled procedure** is submitted as an
          attributed failure, so the stale path can act on it. An unrelated
          tool failure is not submitted at all.

        The learner decides whether the outcome is verified; this method never
        marks anything successful.
        """
        try:
            outcome_for_intelligence = classify_experiment(result)
            self._note_incremental_intelligence(
                action, result, outcome_for_intelligence
            )
        except Exception:  # noqa: BLE001 - usage history is non-fatal
            pass
        if self.spec_service is None:
            return
        try:
            tenant_id = self._spec_tenant()
            if not tenant_id:
                return
            outcome = classify_experiment(result)

            if outcome == "FAILED":
                # Only a failure of a step in the procedure the agent was
                # following is a contradiction; an unrelated failed tool, a
                # blocked dispatch or an infrastructure error proves nothing.
                if (
                    self._spec_recalled_record is not None
                    and not result.success
                    and self._spec_failure_attributable(action, result)
                ):
                    self._spec_submit_failure(action, result, tenant_id)
                return

            # Every action that ran is a step, whatever it concluded.
            self._spec_record_step(action, result)
            if outcome not in ("HIT", "CLEAN"):
                return

            # A verified finding must be attributable to a step of *this*
            # objective's history. If no canonical proof is on the result, or
            # it cannot be associated with a recorded step, the history is
            # diagnostic only: an arbitrary sequence is never promoted just
            # because a later finding was verified.
            proof, proving_step = self._spec_associate_proof(action, result)
            if not proof or proving_step is None:
                self._spec_submit_diagnostic(action, result, tenant_id)
                return

            from spec.learner import OutcomeSubmission
            from spec.models import ProcedureStep

            window = self._spec_history[-self.SPEC_MAX_PROCEDURE_STEPS :]
            steps = [
                ProcedureStep(
                    stage=entry["source"],
                    tool=entry["tool"],
                    parameters=entry["parameters"],
                    expected_observation=entry["summary"][:200],
                )
                for entry in window
            ]
            submission = OutcomeSubmission(
                engagement_id=str(self.engagement_id or ""),
                action_id=str(getattr(action, "action_id", "") or ""),
                # The technical category, never a bare tool name: the finding's
                # own family when known, else the registry's method category.
                category=self._spec_category(action, result),
                objective=self._spec_objective(),
                tool=action.tool,
                tool_sequence=[entry["tool"] for entry in window],
                steps=steps,
                rationale=(
                    f"{len(steps)} step(s) ran for this objective; step "
                    f"{proving_step['tool']} produced the verified finding"
                ),
                environment=self._spec_environment(),
                proof_status=proof["proof_status"],
                verification_contract_id=proof["contract_id"],
                verification_contract_version=proof["contract_version"],
                verifier_id=proof["verifier_id"],
                verifier_version=proof["verifier_version"],
                verification_timestamp=proof["timestamp"],
                verification_result_id=proof.get("verification_result_id", ""),
                source_tool=proof.get("source_tool", ""),
                real_http=proof["real_http"],
                evidence_refs=proof["evidence_refs"],
                tool_execution_refs=[str(getattr(action, "action_id", "") or "")],
                verification_result=proof["verification_result"],
                evidence_engagement_id=str(self.engagement_id or ""),
                independently_verified=True,
                actual_result=str(getattr(result, "output", "") or "")[:1000],
            )
            self.spec_service.submit_outcome(
                submission,
                tenant_id=tenant_id,
                recalled_experience_id=self._spec_recalled_experience_id,
            )
            # The historical hypothesis, if any, was independently verified in
            # THIS engagement; record usage only (the new knowledge itself is
            # accumulated later from the SPEC record).
            try:
                self._note_incremental_intelligence(
                    action,
                    result,
                    outcome,
                    decision_override="independently_verified_in_engagement",
                )
            except Exception:  # noqa: BLE001 - usage history is non-fatal
                pass
        except Exception as exc:  # noqa: BLE001 - learning is off the critical path
            logger.debug("SPEC learning submission failed: %s", exc)

    def _spec_objective(self) -> str:
        return str(self._spec_recalled_for or self._phase or "assessment")[:200]

    @staticmethod
    def _spec_category(action: AgentAction, result: AgentResult) -> str:
        """The technical category of an outcome.

        A finding family is the most specific answer; otherwise the method
        category the tool registry records for the tool. The tool name is the
        last resort and is never confused with a policy method category.
        """
        for finding in getattr(result, "findings", None) or []:
            if isinstance(finding, dict):
                family = str(finding.get("type") or finding.get("family") or "")
                if family:
                    return family.lower()
        try:
            from spec.matcher import method_categories_for_tools

            methods = method_categories_for_tools([str(action.tool or "")])
            if methods:
                return sorted(methods)[0]
        except Exception:  # noqa: BLE001 - category is descriptive
            pass
        return str(action.tool or "")

    def _spec_failure_attributable(
        self, action: AgentAction, result: AgentResult
    ) -> bool:
        """Whether this failure is about a step of the recalled procedure."""
        record = self._spec_recalled_record
        if record is None:
            return False
        if str(record.objective or "").strip().lower() != self._spec_objective().strip().lower():
            return False
        tool = str(action.tool or "").strip().lower()
        if not tool:
            return False
        procedure_tools = {str(t).strip().lower() for t in record.tool_sequence if t}
        procedure_tools |= {str(s.tool).strip().lower() for s in record.steps if s.tool}
        if tool not in procedure_tools:
            return False
        error = str(getattr(result, "error", "") or "").strip().lower()
        if not error:
            return False
        # A blocked/refused/infrastructure failure says the step did not run.
        from spec.learner import _failure_is_meaningful

        return _failure_is_meaningful(
            type("Failure", (), {"failure_kind": "procedure_step", "error": error})()
        )

    def _spec_submit_failure(
        self, action: AgentAction, result: AgentResult, tenant_id: str
    ) -> None:
        """Submit a failure that genuinely contradicts the recalled procedure."""
        from spec.learner import OutcomeSubmission
        from spec.models import ProcedureStep

        record = self._spec_recalled_record
        tool = str(action.tool or "")
        stage = ""
        if record is not None:
            for step in record.steps or []:
                if str(step.tool or "").strip().lower() == tool.strip().lower():
                    stage = str(step.stage or "")
                    break
        submission = OutcomeSubmission(
            engagement_id=str(self.engagement_id or ""),
            action_id=str(getattr(action, "action_id", "") or ""),
            category=str(getattr(record, "category", "") or action.tool or ""),
            objective=self._spec_objective(),
            tool=tool,
            tool_sequence=list(getattr(record, "tool_sequence", None) or [tool]),
            steps=list(getattr(record, "steps", None) or [ProcedureStep(stage="replay", tool=tool)]),
            environment=self._spec_environment(),
            evidence_engagement_id=str(self.engagement_id or ""),
            error=str(getattr(result, "error", "") or "")[:300],
            actual_result=str(getattr(result, "output", "") or "")[:500],
            failed=True,
            failed_step_stage=stage,
            failure_kind="procedure_step",
        )
        self.spec_service.submit_outcome(
            submission,
            tenant_id=tenant_id,
            recalled_experience_id=self._spec_recalled_experience_id,
        )

    def _spec_submit_diagnostic(
        self, action: AgentAction, result: AgentResult, tenant_id: str
    ) -> None:
        """Record a concluded but unverified execution as diagnostic history."""
        from spec.learner import OutcomeSubmission

        submission = OutcomeSubmission(
            engagement_id=str(self.engagement_id or ""),
            action_id=str(getattr(action, "action_id", "") or ""),
            category=str(action.tool or ""),
            objective=self._spec_objective(),
            tool=str(action.tool or ""),
            tool_sequence=[entry["tool"] for entry in self._spec_history],
            environment=self._spec_environment(),
            evidence_engagement_id=str(self.engagement_id or ""),
            actual_result=str(getattr(result, "output", "") or "")[:500],
        )
        self.spec_service.submit_outcome(submission, tenant_id=tenant_id)

    # ── Offensive investigation engine integration ───────────────────────

    def _offensive_credentials_for(self, identity: str) -> dict[str, Any]:
        """In-memory credential provider for the offensive identity adapter."""
        from investigation_intelligence.identity_contract import (
            identity_credentials,
        )

        credentials = identity_credentials(identity, self._offensive_context)
        provider = getattr(self, "_offensive_credential_provider", None)
        if callable(provider):
            try:
                supplied = provider(identity)
                if isinstance(supplied, dict):
                    merged = {**credentials, **supplied}
                    return merged
            except Exception:
                pass
        return credentials

    def _has_valid_identity_session(self, identity: str) -> bool:
        """Whether this engagement already holds a valid session for identity."""
        identity = str(identity or "").strip()
        if not identity or not self.engagement_id:
            return False
        try:
            session = self.auth_sessions.get(self.engagement_id, identity)
            if session is None or getattr(session, "expired", False):
                return False
            context = getattr(session, "context", None)
            return context is not None and bool(
                getattr(context, "session", None)
                or getattr(context, "authorization", "")
                or getattr(context, "cookie_string", "")
            )
        except Exception:
            return False

    def set_offensive_context(self, **values: Any) -> None:
        """Attach authorized engagement context for the investigation engine.

        Recognised keys include target_url, identities (explicitly configured
        authorized test identities), owner_identity, environment and
        context_profile. This is context only; it grants no execution authority.
        """
        for key, value in values.items():
            if value not in (None, "", [], {}):
                self._offensive_context[key] = value
        if self._offensive_engine is not None:
            self._offensive_engine.context.update(self._offensive_context)
            if values.get("identities"):
                from investigation_intelligence.identity_contract import (
                    configured_identities,
                )

                self._offensive_engine.identities = configured_identities(
                    values["identities"]
                )
                self._offensive_engine.generator.identities = list(
                    self._offensive_engine.identities
                )
                self._offensive_engine.resolver.available_identities = set(
                    self._offensive_engine.identities
                )

    def _get_offensive_engine(self):
        """Return the live offensive engine, or None when no store exists."""
        if self._offensive_engine is not None:
            return self._offensive_engine
        if self._offensive_engine_disabled or not self.engagement_id:
            return None
        import os

        repo = self._offensive_repo
        try:
            if repo is None:
                configured = any(
                    os.getenv(name)
                    for name in (
                        "ARGUS_INVESTIGATION_DB",
                        "ARGUS_LOCAL_MODE",
                        "DATABASE_URL",
                    )
                )
                if not configured:
                    # No engagement database configured yet. Do not mark the
                    # engine disabled: a later phase may attach one.
                    return None
                from database.investigation_repository import (
                    InvestigationRepository,
                )

                repo = InvestigationRepository()
                self._offensive_repo = repo
            from investigation_intelligence.offensive_engine import (
                OffensiveInvestigationEngine,
            )
            from investigation_intelligence.strategies import RevisionBudget

            context = dict(self._offensive_context)
            recon = getattr(self, "_recon_context", None)
            if not context.get("target_url") and recon is not None:
                candidate = str(getattr(recon, "target_url", "") or "")
                if candidate:
                    context["target_url"] = candidate
            identities = [
                str(item).strip()
                for item in (context.get("identities") or [])
                if str(item).strip()
            ]
            try:
                identities = list(
                    dict.fromkeys(
                        [
                            *identities,
                            *self.auth_sessions.identities(self.engagement_id),
                        ]
                    )
                )
            except Exception:
                pass
            from investigation_intelligence.llm_proposer import build_llm_proposer

            proposer = build_llm_proposer(
                llm_client=getattr(self, "llm_client", None),
                budget=self.budget,
            )
            canonical_graph = None
            configured_graph = context.get("canonical_graph")
            if configured_graph is not None:
                canonical_graph = configured_graph
            else:
                import os

                if os.getenv("DATABASE_URL") and os.getenv(
                    "ARGUS_LOCAL_MODE", ""
                ).lower() not in ("1", "true"):
                    try:
                        # The graph write surface is dispatcher-owned: build the
                        # graph through the orchestrator's allow-listed factory
                        # rather than importing the repository here.
                        from orchestrator_pkg.planning.engagement_intelligence import (
                            EngagementIntelligenceRuntime,
                        )
                        from orchestrator_pkg.planning.spec_graph_activation import (
                            DualGraphActivator,
                        )

                        graph_obj = EngagementIntelligenceRuntime._default_graph()
                        if graph_obj is not None:
                            canonical_graph = DualGraphActivator(
                                graph_obj,
                                str(self.engagement_id),
                            )
                    except Exception:
                        canonical_graph = None
            engine = OffensiveInvestigationEngine(
                repo,
                engagement_id=str(self.engagement_id),
                registry=self.registry,
                observation_store=self.observation_store,
                spec_service=self.spec_service,
                incremental_intelligence=getattr(
                    self, "incremental_intelligence", None
                ),
                identities=identities,
                context=context,
                llm_proposer=proposer,
                canonical_graph=canonical_graph,
                budget=RevisionBudget(
                    max_revisions=int(context.get("max_strategy_revisions", 3)),
                    max_executions=int(context.get("max_investigation_executions", 18)),
                    stagnation_limit=int(context.get("stagnation_limit", 3)),
                    retry_limit=int(context.get("retry_limit", 2)),
                ),
                agent_id="react-agent",
                auth_sessions=self.auth_sessions,
                credential_provider=self._offensive_credentials_for,
            )
            self._offensive_engine = engine
            try:
                engine.start_retry_worker()
            except Exception:
                pass
            return engine
        except Exception as exc:  # noqa: BLE001 - engine failure must not break run
            logger.debug("Offensive engine unavailable: %s", exc)
            self._offensive_engine_disabled = True
            self._offensive_notes.append(
                {"kind": "degraded", "reason": f"offensive engine unavailable: {exc}"}
            )
            return None

    def _offensive_next_action(
        self, task: str, target: str = ""
    ) -> AgentAction | None:
        """Ask the investigation engine for the next governed action.

        Returns an AgentAction when an objective has an executable strategy
        step. Returns None for idle/blocked/awaiting-verification states so the
        existing LLM/deterministic plan can cover other work without bypassing
        the objective lifecycle (the state is recorded in _offensive_notes).
        """
        engine = self._get_offensive_engine()
        if engine is None:
            return None
        try:
            if (
                target
                and not engine.context.get("target_url")
                and str(target).startswith(("http://", "https://"))
            ):
                engine.context["target_url"] = str(target)
            decision = engine.next_action()
        except Exception as exc:  # noqa: BLE001 - never break the agent loop
            logger.debug("Offensive next_action failed: %s", exc)
            self._offensive_notes.append(
                {"kind": "error", "stage": "next_action", "reason": str(exc)}
            )
            return None
        self._offensive_last_decision = decision
        self._offensive_notes.append(
            {
                "kind": "decision",
                "type": decision.get("type"),
                "objective_id": decision.get("objective_id"),
                "strategy_id": decision.get("strategy_id"),
                "step_id": decision.get("step_id"),
                "reason": decision.get("reason"),
            }
        )
        if len(self._offensive_notes) > 200:
            del self._offensive_notes[:-200]
        if decision.get("type") != "tool":
            return None
        tool = str(decision.get("tool") or "")
        arguments = dict(decision.get("arguments") or {})
        if not tool or self.registry.get_tool(tool) is None:
            logger.debug(
                "Offensive engine proposed unregistered tool %r; refusing", tool
            )
            return None
        reasoning = (
            f"Offensive investigation objective {decision.get('objective_id')}: "
            f"{decision.get('security_question') or ''} | step "
            f"{decision.get('step_intent') or decision.get('step_id')}: "
            f"{decision.get('expected_observation') or ''} "
            f"(strategy {decision.get('strategy_id')} rev {decision.get('strategy_revision')})"
        )
        action = AgentAction(
            tool=tool,
            arguments=arguments,
            reasoning=reasoning[:500],
            source="offensive_engine",
            hypothesis_tested=str(decision.get("security_question") or ""),
            expected_result=str(decision.get("expected_observation") or ""),
            confidence=0.7,
        )
        action._offensive_action = decision  # type: ignore[attr-defined]
        action._offensive_identity = decision.get("identity") or ""  # type: ignore[attr-defined]
        self._offensive_actions[action.action_id] = decision
        return action

    def _offensive_after_result(
        self, action: AgentAction, result: AgentResult
    ) -> dict[str, Any] | None:
        """Feed an execution result into the observation/strategy lifecycle."""
        engine = self._get_offensive_engine()
        if engine is None:
            return None
        try:
            carried = getattr(action, "_offensive_action", None)
            if carried is None:
                carried = self._offensive_actions.get(
                    getattr(action, "action_id", "")
                )
            if carried is not None:
                obj_id = str(carried.get("objective_id") or "").strip()
                strat_id = str(carried.get("strategy_id") or "").strip()
                step_id = str(carried.get("step_id") or "").strip()
                if obj_id:
                    # Link concrete findings back to the objective that drove
                    # them so the verification/report hooks can close the
                    # objective lifecycle end to end.
                    try:
                        result.objective_id = obj_id
                        result.strategy_id = strat_id
                        result.step_id = step_id
                    except Exception:
                        pass
                    for finding in getattr(result, "findings", None) or []:
                        if not isinstance(finding, dict):
                            continue
                        finding.setdefault("objective_id", obj_id)
                        if strat_id:
                            finding.setdefault("strategy_id", strat_id)
                        if step_id:
                            finding.setdefault("step_id", step_id)
                        evidence = finding.get("evidence")
                        if isinstance(evidence, dict):
                            evidence = dict(evidence)
                            evidence.setdefault("objective_id", obj_id)
                            finding["evidence"] = evidence
                        elif evidence is None:
                            finding["evidence"] = {"objective_id": obj_id}
                summary = engine.record_result(carried, result)
                try:
                    hypotheses = summary.get("hypotheses_created") or None
                    if hypotheses:
                        engine.create_objectives_from_hypotheses(hypotheses)
                    if not summary.get("graph_objectives"):
                        engine.analyze_graph()
                except Exception:
                    pass
                self._offensive_last_result = summary
                self._offensive_notes.append(
                    {
                        "kind": "result",
                        "objective_id": carried.get("objective_id"),
                        "objective_status": summary.get("objective_status"),
                        "verdict": (summary.get("evaluation") or {}).get("verdict"),
                    }
                )
                if len(self._offensive_notes) > 200:
                    del self._offensive_notes[:-200]
                return summary
            # Ordinary (LLM/deterministic) actions still feed the same
            # observation -> hypothesis -> objective -> graph pipeline.
            arguments = redact_arguments(action.arguments)
            summary_text = build_observation_summary(action.tool, result)
            records = extract_structured_observations(
                str(self.engagement_id),
                action.tool,
                arguments,
                success=bool(getattr(result, "success", False)),
                summary=summary_text,
                result=result,
                action_id=getattr(action, "action_id", ""),
                identity=self._identity_for_action(action.arguments),
            )
            ingestion = engine.ingest_observations(records)
            hypotheses = ingestion.get("hypotheses_created") or None
            if hypotheses:
                engine.create_objectives_from_hypotheses(hypotheses)
            engine.analyze_graph()
            summary = {
                "observations": ingestion.get("observations") or [],
                "hypotheses_created": ingestion.get("hypotheses_created") or [],
            }
            self._offensive_last_result = summary
            return summary
        except Exception as exc:  # noqa: BLE001 - reasoning failure is non-fatal
            logger.debug("Offensive result processing failed: %s", exc)
            self._offensive_notes.append(
                {"kind": "error", "stage": "record_result", "reason": str(exc)}
            )
            return None

    def offensive_investigation_status(self) -> dict[str, Any]:
        """Expose the persisted investigation state for traces and tests."""
        engine = self._get_offensive_engine()
        if engine is None:
            return {"available": False, "notes": list(self._offensive_notes)}
        return {
            "available": True,
            "objectives": self._offensive_repo.list_objectives(
                str(self.engagement_id)
            ),
            "hypotheses": self._offensive_repo.list_hypotheses(
                str(self.engagement_id)
            ),
            "strategies": self._offensive_repo.list_strategies(
                str(self.engagement_id)
            ),
            "metrics": engine.metrics_summary(),
            "notes": list(self._offensive_notes),
        }

    def plan_next_action(
        self,
        task: str,
        context: str,
        tried_tools: set[str] | None = None,
        recon_context: Any = None,
        llm_client: Any = None,
        hypotheses: list[dict] | None = None,
        target: str | None = None,
    ) -> AgentAction | None:
        """
        Decide the next action.
        LLM branch: uses rich tool descriptions + recon context to select intelligently.
        Fallback: deterministic phase-based iteration (zero regression).

        Args:
            task: Task description, e.g. ``"scan: https://example.com"``.
            context: Observation context string.
            tried_tools: Set of tool names already tried.
            recon_context: ReconContext for LLM tool selection.
            llm_client: Optional LLM client override.
            hypotheses: Optional list of active hypotheses to guide tool selection.
            target: Canonical parsed target. When omitted it is parsed from
                *task* with :func:`parse_task_target`, so the deterministic
                fallback never receives the phase-prefixed task (D3).
        """
        tried_tools = tried_tools or set()
        llm_client = llm_client or self.llm_client

        # Stage 6.1 item 2: a hard budget/deadline/cancel stop ends the run.
        # No LLM call and no deterministic fallback may run past it.
        budget_stop = self.budget.stop_reason(cancelled=self._cancelled)
        if budget_stop:
            logger.info("Budget stop (%s) — no further action selected", budget_stop)
            self.last_budget_stop = budget_stop
            return None

        # Stage 5.1 item 3: a stop decision is explicit. It is honoured when the
        # required coverage is complete; otherwise the run continues and the
        # deferral (with the missing capabilities) is recorded, never silently
        # overridden.
        if self._stop_requested:
            stop_decision = self.coverage_policy.can_stop(
                True, self.action_policy.executed_tools
            )
            self.last_stop_decision = stop_decision
            if stop_decision.stop:
                logger.info("Stop decision honoured: %s", stop_decision.reason)
                return None
            logger.info("Stop deferred: %s", stop_decision.reason)
        # Set when the LLM proposed a tool that must not run again; the
        # deterministic plan is used instead and the generic "returned None"
        # diagnostics are suppressed so the log says what actually happened.
        rejection: str | None = None

        # Honour the policy DegradationAwareness already states: when its LLM
        # success rate drops below 50% the recommendation is "switching to
        # deterministic tool ordering". Nothing consumed that recommendation, so
        # a run whose selections kept being refused kept buying LLM calls that
        # could not change the outcome — including re-proposing tools it had
        # already finished with. Once the rate is that low the deterministic
        # plan is strictly better: it is free and it skips tried tools.
        llm_ordering_disabled = False
        if self._degradation_awareness is not None:
            try:
                _da_status = self._degradation_awareness.get_status()
                llm_ordering_disabled = (
                    _da_status.level == DegradationLevel.DEGRADED
                    and _da_status.llm_success_rate < 0.5
                )
            except Exception as exc:  # pragma: no cover - diagnostic only
                logger.debug("Degradation status unavailable: %s", exc)

        # Default offensive investigation path: an active objective with a
        # resolved strategy step is selected before generic LLM tool choice.
        # The objective/strategy lifecycle is deterministic and works without
        # an LLM; every concrete action still passes the governance checks in
        # run() before dispatch.
        offensive_action = self._offensive_next_action(task, target or "")
        if offensive_action is not None:
            return offensive_action

        if (
            not llm_ordering_disabled
            and llm_client
            and hasattr(llm_client, "is_available")
            and llm_client.is_available()
            and recon_context
        ):
            llm_service = LLMService(llm_client=llm_client)
            action = self._call_llm_for_action(
                task,
                context,
                tried_tools,
                recon_context,
                llm_service=llm_service,
                hypotheses=hypotheses,
            )
            if isinstance(action, _DoneSentinel):
                # A model stop is a stop decision, not an override of required
                # coverage: honour it only when the required capabilities ran,
                # otherwise defer it and continue with the deterministic plan.
                stop_decision = self.coverage_policy.can_stop(
                    True, self.action_policy.executed_tools
                )
                self.last_stop_decision = stop_decision
                if stop_decision.stop:
                    if self._degradation_awareness is not None:
                        self._degradation_awareness.record_llm_result(success=True)
                    return None
                logger.info("LLM stop deferred: %s", stop_decision.reason)
                rejection = stop_decision.reason
            elif action is not None:
                # Stage 5.1 item 3: dedupe by whole action, not by tool name.
                # An identical call is refused; the same tool with different
                # arguments (a newly discovered endpoint) is a legitimate
                # revisit, bounded per tool.
                policy_decision = self.action_policy.check(
                    action.tool, action.arguments
                )
                if not policy_decision.allowed or (
                    action.tool in tried_tools and not policy_decision.revisit
                ):
                    rejection = (
                        policy_decision.reason
                        if not policy_decision.allowed
                        else f"re-selected already-tried tool '{action.tool}'"
                    )
                    self._llm_failure_count += 1
                    logger.warning(
                        "LLM %s (failure #%d) — ignoring the selection and using "
                        "the deterministic plan. Tried so far: %s",
                        rejection,
                        self._llm_failure_count,
                        ", ".join(sorted(tried_tools)) or "none",
                    )
                    if self._degradation_awareness is not None:
                        self._degradation_awareness.record_llm_result(success=False)
                else:
                    # LLM succeeded — reset failure counter
                    self._llm_failure_count = 0
                    # Record LLM success for DegradationAwareness
                    if self._degradation_awareness is not None:
                        self._degradation_awareness.record_llm_result(success=True)
                    # Attach actual LLM token counts to the action (blocker 48).
                    # Unconditional: these are the audit record of what the call
                    # cost, so they must not depend on the GOVERNANCE_V2 flag —
                    # agent_decisions stored NULL tokens for every decision while
                    # this was gated, leaving cost_usd permanently 0.
                    if hasattr(llm_service, "last_input_tokens"):
                        action.input_tokens = llm_service.last_input_tokens
                    if hasattr(llm_service, "last_output_tokens"):
                        action.output_tokens = llm_service.last_output_tokens
                    assert isinstance(action, AgentAction)
                    # A new action clears the repeat flag: the replan request
                    # was answered.
                    self._replan_required = False
                    return action
            else:
                # LLM was attempted but returned None — record failure
                if self._degradation_awareness is not None:
                    self._degradation_awareness.record_llm_result(success=False)

        # Blocker 31: LLM → deterministic fallback should not be silent.
        # When the LLM is available but returned None (failed/fallback),
        # log a warning so operators can detect degraded performance.
        # Guard: only warn if we actually TRIED the LLM (recon_context was present).
        if (
            rejection is None
            and not llm_ordering_disabled
            and llm_client
            and hasattr(llm_client, "is_available")
            and llm_client.is_available()
            and recon_context
        ):
            self._llm_failure_count += 1
            logger.warning(
                "LLM tool selection returned None (failure #%d) — falling back to "
                "deterministic plan for %s. Check LLM availability and response format "
                "if this recurs.",
                self._llm_failure_count,
                task[:80],
            )
            # Emit an error hint so the UI knows the agent is running in degraded mode
            try:
                if self.engagement_id:
                    _hint = ErrorHint(
                        summary="Agent running in degraded mode",
                        detail=(
                            f"LLM returned no valid tool selection after "
                            f"{self._llm_failure_count} consecutive attempt(s). "
                            f"Falling back to deterministic tool ordering."
                        ),
                        remediation=(
                            "The LLM may be unavailable, rate-limited, or returning "
                            "unparseable responses. Verify API key and quota. "
                            "The assessment continues with deterministic tools "
                            "but may have reduced coverage."
                        ),
                        tool="react_agent",
                    )
                    emit_error_hint(self.engagement_id, _hint)
            except Exception:
                logger.debug("Failed to emit fallback error hint", exc_info=True)

        fallback = self._deterministic_plan(
            task,
            tried_tools,
            target=target,
            hypotheses=self._resolve_hypotheses(hypotheses),
        )
        if fallback is None:
            return None
        fallback_decision = self.action_policy.check(
            fallback.tool, fallback.arguments
        )
        if fallback_decision.allowed:
            self._replan_required = False
            return fallback
        # The next-best deterministic tool may still be fresh; otherwise stop
        # rather than replay a refused action.
        alternate = self._deterministic_plan(
            task,
            tried_tools | {fallback.tool},
            target=target,
            hypotheses=self._resolve_hypotheses(hypotheses),
        )
        if alternate is not None and self.action_policy.check(
            alternate.tool, alternate.arguments
        ).allowed:
            self._replan_required = False
            return alternate
        logger.info(
            "Action policy refused the deterministic fallback: %s",
            fallback_decision.reason,
        )
        return None

    def _persist_hypothesis_update(self, hyp_id: str, updates: dict) -> None:
        """Persist one hypothesis update; skip IDs that never reached the DB."""
        from exceptions import HypothesisPersistenceError

        if not hyp_id:
            return
        if (
            hyp_id in self._in_loop_hypothesis_ids
            and hyp_id not in self._hypothesis_persisted_ids
        ):
            return
        try:
            from database.repositories.hypothesis_repository import (
                HypothesisRepository,
            )

            HypothesisRepository().update(hyp_id, updates)
        except Exception as e:
            raise HypothesisPersistenceError(
                f"Postgres update failed for {hyp_id}",
            ) from e

    def _sync_in_loop_hypothesis(
        self, hyp_id: Any, description: Any, updates: dict
    ) -> None:
        desc_key = str(description or "").strip().lower()
        for local in self._in_loop_hypotheses:
            if not isinstance(local, dict):
                continue
            if (hyp_id and str(local.get("id")) == str(hyp_id)) or (
                desc_key
                and str(local.get("description") or "").strip().lower()
                == desc_key
            ):
                local.update(dict(updates))

    def _generate_hypotheses_from_new_findings(
        self, action: AgentAction, result: AgentResult
    ) -> list[dict]:
        """Create 1-3 in-loop hypotheses from new findings (cheap, rule-based).

        Uses the deterministic HypothesisEngine first and adds a rule-based
        fallback for HIGH/CRITICAL mapped findings with a runnable next test.
        Rejected claims in the shared store are not re-created. Persistence is
        best effort; failure never breaks the loop.
        """
        if not _ff_enabled("HYPOTHESIS_ENGINE", default=True):
            return []
        raw_findings = [
            finding
            for finding in (getattr(result, "findings", None) or [])
            if isinstance(finding, dict)
        ]
        if not raw_findings:
            return []
        action_args = getattr(action, "arguments", None)
        target = ""
        if isinstance(action_args, dict):
            target = str(
                action_args.get("target") or action_args.get("url") or ""
            )
        normalized: list[dict] = []
        for index, finding in enumerate(raw_findings[:12]):
            item = dict(finding)
            fid = str(item.get("id") or "").strip()
            if not fid:
                fid = f"finding-{action.tool}-{uuid.uuid4().hex[:8]}-{index}"
                item["id"] = fid
            if not item.get("endpoint") and item.get("url"):
                item["endpoint"] = item["url"]
            if not item.get("endpoint") and target:
                item["endpoint"] = target
            ftype = str(
                item.get("type")
                or item.get("subtype")
                or item.get("category")
                or ""
            ).strip()
            if ftype:
                item["type"] = ftype
            title = str(
                item.get("title")
                or item.get("name")
                or item.get("description")
                or ""
            ).strip()
            if title and not item.get("title"):
                item["title"] = title
            if not item.get("description"):
                item["description"] = title or ftype or "finding"
            # A finding with no severity does not open a new question by itself.
            if not item.get("severity"):
                continue
            normalized.append(item)
        if not normalized:
            return []
        generated: list[dict] = []
        try:
            from tools.hypothesis_engine import HypothesisEngine

            generated = list(
                HypothesisEngine().generate(
                    normalized, self.engagement_id or "local"
                )
                or []
            )
        except Exception:
            generated = []
        # Rule-based fallback for mapped HIGH/CRITICAL findings the engine did
        # not cover (e.g. one finding with no engine verification tool yet).
        try:
            from models.finding_types import (
                VERIFICATION_TOOL_MAP,
                normalize_finding_type,
            )

            registered = {
                meta.get("name") for meta in self.registry.list_tools()
            }
            if len(generated) < 3:
                for item in normalized:
                    if len(generated) >= 3:
                        break
                    severity = str(item.get("severity", "")).upper()
                    ftype = str(item.get("type") or "")
                    if not ftype:
                        continue
                    family = normalize_finding_type(ftype)
                    tools = [
                        tool
                        for tool in (VERIFICATION_TOOL_MAP.get(family) or [])
                        if tool in registered
                    ]
                    if not tools:
                        continue
                    endpoint = str(item.get("endpoint") or target or "target")
                    desc = f"{family} indicated by {action.tool} at {endpoint}"
                    if any(
                        str(h.get("description", "")).strip().lower()
                        == desc.lower()
                        for h in generated
                        if isinstance(h, dict)
                    ):
                        continue
                    fid_list = [str(item["id"])] if item.get("id") else []
                    source_id = fid_list[0] if fid_list else action.tool
                    generated.append(
                        {
                            "id": str(uuid.uuid4()),
                            "engagement_id": self.engagement_id or "",
                            "description": desc,
                            "root_cause_key": f"type:{family}:source:{source_id}",
                            "source_finding_id": fid_list[0] if fid_list else None,
                            "confidence": (
                                0.65
                                if severity == "CRITICAL"
                                else 0.55
                                if severity == "HIGH"
                                else 0.45
                            ),
                            "status": "UNVERIFIED",
                            "verification_steps": [
                                {
                                    "description": f"Run {tools[0]} to verify {family}",
                                    "tool": tools[0],
                                    "arguments": {"target": endpoint},
                                    "expected": "findings support the hypothesis",
                                }
                            ],
                            "finding_ids": fid_list,
                            "supporting_finding_ids": [],
                            "refuting_finding_ids": [],
                            "suggested_tools": tools,
                        }
                    )
        except Exception:
            logger.debug("Rule-based hypothesis fallback failed", exc_info=True)
        created: list[dict] = []
        store = self._get_hypothesis_store()
        registered_names = {
            meta.get("name") for meta in self.registry.list_tools()
        }
        existing_descs = {
            str(h.get("description") or "").strip().lower()
            for h in (self._in_loop_hypotheses or [])
            if isinstance(h, dict)
        }
        if self.engagement_state is not None:
            try:
                for h in self.engagement_state.hypotheses:
                    if isinstance(h, dict):
                        existing_descs.add(
                            str(h.get("description") or "").strip().lower()
                        )
            except Exception:
                pass
        existing_finding_ids = {
            str(f)
            for h in self._in_loop_hypotheses
            if isinstance(h, dict)
            for f in (h.get("finding_ids") or [])
        }
        for raw in generated:
            if len(created) >= 3:
                break
            if not isinstance(raw, dict):
                continue
            desc = str(raw.get("description") or "").strip()
            if not desc:
                continue
            hypothesis = dict(raw)
            hypothesis.setdefault("id", str(uuid.uuid4()))
            hypothesis.setdefault("engagement_id", self.engagement_id or "")
            hypothesis.setdefault("confidence", 0.5)
            hypothesis.setdefault("status", "UNVERIFIED")
            hypothesis.setdefault("finding_ids", [])
            hypothesis.setdefault("supporting_finding_ids", [])
            hypothesis.setdefault("refuting_finding_ids", [])
            steps = hypothesis.get("verification_steps") or []
            suggested = [
                str(tool)
                for tool in (hypothesis.get("suggested_tools") or [])
                if tool
            ]
            if not suggested:
                suggested = [
                    str(step.get("tool"))
                    for step in steps
                    if isinstance(step, dict) and step.get("tool")
                ]
            runnable = [tool for tool in suggested if tool in registered_names]
            if not runnable:
                continue  # no runnable next test -> no active question
            if action.tool in runnable and len(runnable) > 1:
                runnable = [tool for tool in runnable if tool != action.tool] + [
                    action.tool
                ]
            hypothesis["suggested_tools"] = runnable
            if not steps:
                endpoint = str(
                    (hypothesis.get("finding_ids") or [""])[0] or target or ""
                )
                hypothesis["verification_steps"] = [
                    {
                        "description": f"Run {runnable[0]} to test: {desc}",
                        "tool": runnable[0],
                        "arguments": {"target": endpoint or target},
                        "expected": "findings support the hypothesis",
                    }
                ]
            key = desc.lower()
            if key in existing_descs:
                continue
            finding_keys = {
                str(fid)
                for fid in (hypothesis.get("finding_ids") or [])
                if fid
            }
            if finding_keys and finding_keys & existing_finding_ids:
                continue
            if store is not None:
                try:
                    refs = sorted(finding_keys)
                    skip, _record = store.should_skip(
                        desc,
                        evidence_refs=refs,
                        endpoint=str(hypothesis.get("endpoint") or ""),
                    )
                    if skip:
                        continue
                except Exception:
                    pass
                try:
                    store.register(
                        desc,
                        status="introduced",
                        evidence_refs=sorted(finding_keys),
                        endpoint=str(hypothesis.get("endpoint") or ""),
                        reason=f"generated from {action.tool} finding",
                    )
                except Exception:
                    pass
            hypothesis["source"] = "in_loop"
            hyp_id = str(hypothesis.get("id"))
            persisted = False
            if self.engagement_id:
                try:
                    from database.repositories.hypothesis_repository import (
                        HypothesisRepository,
                    )

                    HypothesisRepository().create(hypothesis)
                    persisted = True
                except Exception as exc:
                    logger.debug("In-loop hypothesis not persisted: %s", exc)
            if persisted:
                self._hypothesis_persisted_ids.add(hyp_id)
            self._in_loop_hypothesis_ids.add(hyp_id)
            self._in_loop_hypotheses.append(hypothesis)
            if (
                self.engagement_state is not None
                and hasattr(self.engagement_state, "add_hypothesis")
            ):
                try:
                    self.engagement_state.add_hypothesis(dict(hypothesis))
                except Exception:
                    pass
            existing_descs.add(key)
            existing_finding_ids.update(finding_keys)
            created.append(hypothesis)
        if created:
            logger.info(
                "In-loop hypothesis generation created %d hypothesis(es) from %s findings",
                len(created),
                len(normalized),
            )
        return created

    def _review_result_against_expectation(
        self,
        action: AgentAction,
        result: AgentResult,
        hypotheses: list[dict] | None,
    ) -> dict | None:
        """Short LLM review: did the result match, contradict or stay inconclusive?

        Runs only when the action stated a hypothesis or expected result, so
        legacy/scripted tool selections do not add a model call.
        """
        expectation = str(getattr(action, "expected_result", "") or "").strip()
        tested = str(getattr(action, "hypothesis_tested", "") or "").strip()
        if not expectation and not tested:
            return None
        llm_client = self.llm_client
        if (
            not llm_client
            or not hasattr(llm_client, "is_available")
            or not llm_client.is_available()
        ):
            return None
        try:
            llm_service = LLMService(llm_client=llm_client)
            output = str(getattr(result, "output", "") or "")
            error = str(getattr(result, "error", "") or "")
            findings = getattr(result, "findings", None) or []
            finding_titles: list[str] = []
            for finding in findings[:8]:
                if isinstance(finding, dict):
                    title = (
                        finding.get("title")
                        or finding.get("type")
                        or finding.get("name")
                        or "finding"
                    )
                    finding_titles.append(str(title))
            parts = [
                f"Tool: {action.tool}",
                "Arguments: "
                + _sanitize_for_llm(
                    json.dumps(action.arguments or {}, default=str)
                )[:500],
                "Hypothesis tested: "
                + (_sanitize_for_llm(tested) if tested else "(not stated)"),
                "Expected result: "
                + (_sanitize_for_llm(expectation) if expectation else "(not stated)"),
                f"Execution success: {bool(getattr(result, 'success', False))}",
                f"Outcome class: {classify_experiment(result)}",
                f"Findings count: {len(findings)}",
            ]
            if finding_titles:
                parts.append("Findings: " + "; ".join(finding_titles)[:500])
            if error:
                parts.append("Error: " + _sanitize_for_llm(error)[:400])
            if output:
                parts.append(
                    "Output summary:\n" + _sanitize_for_llm(output[:1500])
                )
            if hypotheses:
                section = _build_hypotheses_section(hypotheses)
                if section:
                    parts.append(section)
            parts.append(
                "Decide whether the result matched, contradicted or is "
                "inconclusive for the hypothesis. Return ONLY JSON with "
                "verdict, reason, confidence_delta."
            )
            payload = llm_service.chat_json(
                system_prompt=RESULT_REVIEW_SYSTEM_PROMPT,
                user_prompt="\n\n".join(parts),
                max_tokens=LLM_AGENT_MAX_TOKENS_PLAN,
                temperature=LLM_AGENT_TEMPERATURE,
                timeout=self.budget.bounded_timeout(300) or 1,
            )
            self._record_llm_outcome(payload, llm_service)
            if not isinstance(payload, dict) or payload.get("_fallback"):
                return None
            verdict = str(payload.get("verdict") or "").strip().lower()
            if verdict not in ("match", "contradict", "inconclusive"):
                return None
            try:
                delta = float(payload.get("confidence_delta", 0.0) or 0.0)
            except (TypeError, ValueError):
                delta = 0.0
            delta = max(-0.30, min(0.30, delta))
            review = {
                "verdict": verdict,
                "reason": str(payload.get("reason") or "")[:300],
                "confidence_delta": delta,
                "tool": action.tool,
                "hypothesis_tested": tested,
            }
            self._last_review = review
            if verdict == "inconclusive":
                try:
                    self._record_inconclusive_replan(action, result, review)
                except Exception as exc:  # noqa: BLE001 - planning memory is non-fatal
                    logger.debug("Inconclusive replan record failed: %s", exc)
            return review
        except Exception as exc:
            logger.debug("Result review skipped: %s", exc)
            return None

    def _effective_replan_db_path(self) -> Any:

        path = getattr(self, "replan_db_path", None)
        if path is not None:
            value = str(path)
            return value or None
        for name in ("ARGUS_REPLAN_DB_PATH", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
            value = str(__import__("os").getenv(name) or "").strip()
            if value:
                return value
        return None

    @staticmethod
    def _free_form_objective_id(engagement_id: str, phase: str) -> str:
        cleaned = str(engagement_id or "").strip() or "engagement:free-form"
        try:
            from supervision.objectives import primary_objective

            canonical = primary_objective(cleaned)
            found = str((canonical or {}).get("id") or "").strip()
            if found and found.lower() != "root":
                return found
        except Exception:  # noqa: BLE001
            pass
        return f"{cleaned}:free-form:{phase or 'scan'}"

    @staticmethod
    def _free_form_approach(
        action: AgentAction,
        objective_id: str,
        task: str,
        *,
        target: str = "",
    ) -> dict[str, Any]:
        from supervision import contract as work_contract

        args = dict(getattr(action, "arguments", None) or {})
        tool = str(getattr(action, "tool", None) or "unknown")
        endpoint = str(
            args.get("endpoint") or args.get("url") or args.get("target") or target
        )
        parameter = str(
            args.get("parameter") or args.get("query") or args.get("path") or ""
        )
        if "json" in args or "body" in args or "payload" in args:
            input_class = "json_body"
        elif "data" in args or "form" in args:
            input_class = "form_payload"
        else:
            input_class = "query_parameters" if parameter else "tool_arguments"
        auth_context = str(
            args.get("auth_context")
            or args.get("auth")
            or args.get("session")
            or ("authenticated" if args.get("token") else "default")
        )
        approach = {
            "hypothesis": str(
                getattr(action, "hypothesis_tested", "")
                or task
                or f"Investigate with {tool}"
            ),
            "objective": objective_id,
            "tool": tool,
            "tools": [tool],
            "input_class": input_class,
            "endpoint": endpoint,
            "parameter": parameter,
            "auth_context": auth_context,
            "target": str(args.get("target") or target),
            "work_item_id": f"free_form:{tool}",
        }
        approach["fingerprint"] = work_contract.approach_fingerprint(approach)
        return approach

    def _record_inconclusive_replan(
        self,
        action: AgentAction,
        result: AgentResult,
        review: dict[str, Any] | None = None,
        *,
        outcome_kind: str | None = None,
    ) -> dict[str, Any] | None:
        """Record a free-form failed/inconclusive result and resolve a replan."""
        from supervision import contract as work_contract

        engagement_id = str(getattr(self, "engagement_id", "") or "").strip()
        if not engagement_id:
            return None
        if getattr(self, "_blitz_active_spec", None) is not None:
            # A Blitz wave owns report-level replanning for its subagent.
            return None
        outcome = str(outcome_kind or classify_experiment(result) or "inconclusive").lower()
        if outcome not in {"failed", "inconclusive", "timeout", "rejected"}:
            outcome = "inconclusive"
        phase = str(getattr(self, "_phase", "") or "scan")
        objective_id = self._free_form_objective_id(engagement_id, phase)
        task = str(getattr(self, "_task_objective", "") or "")
        args = dict(getattr(action, "arguments", None) or {})
        first_target = ""
        for key in ("target", "url", "endpoint"):
            if args.get(key):
                first_target = str(args[key])
                break
        approach = self._free_form_approach(
            action, objective_id, task, target=first_target
        )
        reason = str(
            (review or {}).get("reason")
            or getattr(result, "error", None)
            or getattr(result, "output", "")
            or "inconclusive result"
        )[:1000]
        tool = str(getattr(action, "tool", None) or "unknown")
        signature = "|".join(
            [
                str(getattr(action, "action_id", "") or ""),
                tool,
                json.dumps(args, sort_keys=True, default=str),
                phase,
                str(getattr(self, "_selection_count", 0)),
            ]
        )
        if getattr(self, "_last_free_form_signature", "") == signature:
            replans = getattr(self, "_free_form_replans", []) or []
            return dict(replans[-1]) if replans else None
        self._last_free_form_signature = signature
        try:
            import json as _json

            digest_material = _json.dumps(
                {
                    "tool": tool,
                    "arguments": args,
                    "reason": reason,
                    "iteration": getattr(self, "_selection_count", 0),
                },
                sort_keys=True,
                default=str,
            )
        except Exception:
            digest_material = f"{tool}|{reason}"
        digest = hashlib.sha256(digest_material.encode("utf-8", "ignore")).hexdigest()[:24]
        occurrence = f"free_form:{engagement_id}:{phase}:{tool}:{digest}"
        path = self._effective_replan_db_path()
        if path is not None:
            from supervision import replanning as replan_service

            recorded = replan_service.record_failure_and_replan(
                engagement_id=engagement_id,
                objective_id=objective_id,
                work_item_id=f"free_form:{phase}:{tool}",
                agent_id=str(getattr(self, "agent_id", "") or "react-agent"),
                outcome=outcome,
                failure_class=work_contract.classify_failure(outcome, reason=reason),
                reason=reason,
                observed_result=str(getattr(result, "output", "") or reason)[:2000],
                hypothesis=str(approach.get("hypothesis") or ""),
                expected_signal=str(
                    getattr(action, "expected_result", "")
                    or getattr(action, "hypothesis_tested", "")
                    or task
                    or "Discriminating evidence for the active hypothesis"
                )[:2000],
                technique_fingerprint=approach,
                evidence_refs=[
                    f"free_form:{phase}:{tool}:{digest}",
                    *[
                        str(ref)
                        for ref in (getattr(result, "evidence_refs", None) or [])[:3]
                        if str(ref).strip()
                    ],
                ],
                source="free_form",
                occurrence_key=occurrence,
                db_path=path,
            )
        else:
            attempt_id = f"attempt-{digest}"
            request_id = f"replan-{digest}"
            recorded = {
                "attempt": {
                    "attempt_id": attempt_id,
                    "engagement_id": engagement_id,
                    "objective_id": objective_id,
                    "work_item_id": f"free_form:{phase}:{tool}",
                    "outcome": outcome,
                    "failure_class": work_contract.classify_failure(outcome, reason=reason),
                    "technique_fingerprint": approach,
                    "hypothesis": str(approach.get("hypothesis") or ""),
                    "observed_result": reason,
                    "replan_request_id": request_id,
                },
                "request": {
                    "request_id": request_id,
                    "engagement_id": engagement_id,
                    "objective_id": objective_id,
                    "work_item_id": f"free_form:{phase}:{tool}",
                    "attempt_id": attempt_id,
                    "failure_class": "inconclusive",
                    "source": "free_form",
                    "failed_fingerprint": str(approach.get("fingerprint") or ""),
                    "reason": reason,
                    "status": "open",
                    "decision": "",
                },
                "limit_reached": False,
            }
        journal = {
            "attempt": recorded.get("attempt") or {},
            "request": recorded.get("request") or {},
            "limit_reached": bool(recorded.get("limit_reached")),
            "attempt_id": str((recorded.get("attempt") or {}).get("attempt_id") or ""),
            "request_id": str((recorded.get("request") or {}).get("request_id") or ""),
            "objective_id": objective_id,
            "approach": approach,
            "path": path,
        }
        if not hasattr(self, "_free_form_replan_attempts"):
            self._free_form_replan_attempts = []
        if not hasattr(self, "_free_form_replans"):
            self._free_form_replans = []
        self._free_form_replan_attempts.append(dict(journal["attempt"]))
        if journal["limit_reached"]:
            journal["resolved"] = False
            journal["alternative_work_item_id"] = ""
            self._free_form_replans.append(dict(journal))
            return journal
        # Propose a distinct next tool/input/auth approach from the registry.
        candidate_tools: list[str] = []
        try:
            for tool_meta in self.registry.list_tools():
                name = str((tool_meta or {}).get("name") or "")
                if name and name != tool and name not in candidate_tools:
                    candidate_tools.append(name)
        except Exception:
            candidate_tools = []
        candidate_tools = candidate_tools[:4] or ["alternate_tool"]
        failed_tools = [tool]
        prior = [
            {
                "hypothesis": str(approach.get("hypothesis") or ""),
                "objective": objective_id,
                "tool": tool,
                "input_class": str(approach.get("input_class") or ""),
                "endpoint": str(approach.get("endpoint") or ""),
                "parameter": str(approach.get("parameter") or ""),
                "auth_context": str(approach.get("auth_context") or ""),
                "target": str(approach.get("target") or ""),
                "fingerprint": str(approach.get("fingerprint") or ""),
            }
        ]
        chosen: dict[str, Any] | None = None
        for index, next_tool in enumerate(candidate_tools):
            alt = {
                "hypothesis": (
                    f"Different approach after inconclusive attempt "
                    f"{journal['attempt_id']}: use {next_tool} with a different "
                    "input class or auth context"
                ),
                "objective": objective_id,
                "tool": next_tool,
                "tools": [next_tool],
                "input_class": (
                    "alternate_json_body" if index % 2 == 0 else "alternate_form_payload"
                ),
                "endpoint": f"{first_target}#alternate-{index + 1}" if first_target else f"alternate-endpoint-{index + 1}",
                "parameter": f"alternate_parameter_{index + 1}",
                "auth_context": "fresh_session" if index % 2 == 0 else "unauth_control",
                "target": first_target,
                "work_item_id": f"free_form:{phase}:{next_tool}:alternative-{index + 1}",
            }
            if alt["tool"] in failed_tools and alt["input_class"] == approach.get("input_class"):
                continue
            alt["fingerprint"] = work_contract.approach_fingerprint(alt)
            try:
                work_contract.validate_alternative_approach(
                    alt, prior, failed_attempt=approach
                )
            except work_contract.ContractViolation:
                continue
            chosen = alt
            break
        if chosen is None:
            journal["resolved"] = False
            journal["alternative_work_item_id"] = ""
            journal["blocker_id"] = ""
            if journal["request_id"] and path is not None:
                from supervision import replanning as replan_service

                try:
                    blocked = replan_service.block_request_without_alternative(
                        journal["request_id"],
                        reason="no distinct free-form alternative candidate",
                        db_path=path,
                    )
                    journal["request"] = blocked.get("request") or journal["request"]
                    journal["blocker_id"] = str(
                        ((blocked.get("blocker") or {}).get("blocker_id")) or ""
                    )
                except Exception as exc:  # noqa: BLE001 - request stays visible
                    logger.debug("Free-form exhausted blocker failed: %s", exc)
            self._free_form_replans.append(dict(journal))
            return journal
        request = dict(journal["request"])
        resolved: dict[str, Any] = {}
        if journal["request_id"] and path is not None:
            from supervision import replanning as replan_service

            try:
                resolved = replan_service.resolve_replan_request(
                    journal["request_id"],
                    alternative_work_item_id=str(chosen.get("work_item_id") or ""),
                    alternative_approach=chosen,
                    resolution_note=(
                        f"free-form agent proposed {chosen.get('work_item_id')} "
                        f"naming inconclusive attempt {journal['attempt_id']} with "
                        f"tool {chosen.get('tool')} and input class "
                        f"{chosen.get('input_class')}"
                    ),
                    db_path=path,
                )
                request = dict(resolved.get("request") or request)
            except Exception as exc:  # noqa: BLE001 - leave request open
                logger.debug("Free-form replan resolution failed: %s", exc)
        else:
            request.update(
                {
                    "status": "resolved",
                    "decision": "alternative",
                    "next_work_item_id": chosen.get("work_item_id"),
                    "alternative_fingerprint": chosen.get("fingerprint"),
                    "resolution_note": (
                        f"alternative {chosen.get('work_item_id')} names "
                        f"inconclusive attempt {journal['attempt_id']}"
                    ),
                }
            )
        record = {
            "request_id": journal["request_id"],
            "attempt_id": journal["attempt_id"],
            "objective_id": objective_id,
            "request": request,
            "alternative_work_item_id": chosen.get("work_item_id"),
            "alternative_approach": chosen,
            "resolution_note": request.get("resolution_note"),
            "blocker_id": "",
            "resolved": str(request.get("status") or "") == "resolved",
        }
        self._free_form_replans.append(record)
        self._replan_required = True
        self._replan_attempts.append(
            {
                "objective": str(getattr(self, "_task_objective", ""))[:300],
                "tools": [tool],
                "fingerprint": str(approach.get("fingerprint") or ""),
                "outcome": "inconclusive",
                "alternative_work_item_id": chosen.get("work_item_id"),
                "alternative_tool": chosen.get("tool"),
                "replan_request_id": journal["request_id"],
                "attempt_id": journal["attempt_id"],
            }
        )
        self._replan_attempts = self._replan_attempts[-8:]
        return record

    def _record_outcome_and_stagnation(
        self, action: AgentAction, result: AgentResult, observation: str
    ) -> None:
        """Hash (tool, arguments, result summary) and flag repeats for replan.

        Also records the tool's outcome in the in-run map and in the
        cross-engagement (tech signature, tool, outcome, noise) memory.
        """
        args = getattr(action, "arguments", None) or {}
        summary = str(observation or "")[:500]
        try:
            material = json.dumps(
                {"tool": action.tool, "arguments": args, "summary": summary},
                sort_keys=True,
                default=str,
                separators=(",", ":"),
            )
        except Exception:
            material = f"{action.tool}|{summary}"
        digest = hashlib.sha256(
            material.encode("utf-8", "ignore")
        ).hexdigest()
        count = int(self._outcome_hashes.get(digest, 0)) + 1
        self._outcome_hashes[digest] = count
        outcome_label = classify_experiment(result)
        self._outcome_history.append(
            {
                "tool": action.tool,
                "arguments": dict(args) if isinstance(args, dict) else {},
                "summary": summary[:200],
                "hash": digest,
                "outcome": outcome_label,
                "iteration": len(self._outcome_history),
            }
        )
        self._outcome_history = self._outcome_history[-20:]
        if count > 1:
            self._replan_required = True
            self._replan_attempts.append(
                {
                    "objective": str(getattr(self, "_task_objective", ""))[:300],
                    "tools": [action.tool],
                    "fingerprint": digest,
                    "outcome": summary[:200],
                }
            )
            self._replan_attempts = self._replan_attempts[-8:]
            logger.info(
                "Repeat result detected for %s (x%d) — replan required",
                action.tool,
                count,
            )
        entry = self._tool_outcomes.setdefault(
            action.tool, {"runs": 0, "findings": 0, "outcomes": {}}
        )
        finding_count = self._extract_finding_count(result)
        entry["runs"] = int(entry.get("runs", 0)) + 1
        entry["findings"] = int(entry.get("findings", 0)) + finding_count
        entry.setdefault("outcomes", {})[outcome_label] = (
            int(entry.get("outcomes", {}).get(outcome_label, 0)) + 1
        )
        entry["last_outcome"] = outcome_label
        try:
            memory_outcome = {
                "HIT": "HIT",
                "CLEAN": "CLEAN",
                "FAILED": "FAILED",
            }.get(outcome_label, "INCONCLUSIVE")
            self.tool_outcome_memory.record(
                self._tech_stack(),
                action.tool,
                memory_outcome,
                findings_count=finding_count,
                noise=bool(outcome_label == "CLEAN" and finding_count == 0),
            )
        except Exception:
            logger.debug("Tool outcome memory record failed", exc_info=True)
        if (
            outcome_label in {"INCONCLUSIVE", "FAILED"}
            and str(getattr(self, "engagement_id", "") or "").strip()
            and getattr(self, "_blitz_active_spec", None) is None
        ):
            failure_text = (
                f"{getattr(result, 'error', '') or ''} "
                f"{getattr(result, 'output', '') or ''}"
            ).lower()
            derived_outcome = (
                "timeout"
                if "timeout" in failure_text or "timed out" in failure_text
                else "failed"
                if outcome_label == "FAILED"
                else "inconclusive"
            )
            try:
                self._record_inconclusive_replan(
                    action,
                    result,
                    {"reason": summary or outcome_label.lower()},
                    outcome_kind=derived_outcome,
                )
            except Exception:
                logger.debug("Free-form failure replan record failed", exc_info=True)

    def _review_targets_hypothesis(
        self, hypothesis: dict, tool_name: str, action: AgentAction | None
    ) -> bool:
        tested = (
            str(getattr(action, "hypothesis_tested", "") or "").strip().lower()
            if action is not None
            else ""
        )
        desc = str(hypothesis.get("description") or "").strip().lower()
        hid = str(hypothesis.get("id") or "").strip().lower()
        if tested:
            if hid and (tested == hid or hid in tested):
                return True
            if desc and (tested in desc or desc in tested):
                return True
            tested_words = set(re.findall(r"[a-z0-9_]{4,}", tested))
            desc_words = set(re.findall(r"[a-z0-9_]{4,}", desc))
            return bool(
                tested_words
                and desc_words
                and len(tested_words & desc_words) >= 2
            )
        return tool_name in [
            str(tool) for tool in (hypothesis.get("suggested_tools") or []) if tool
        ]

    def _updates_from_review(
        self,
        hypothesis: dict,
        tool_name: str,
        result: AgentResult,
        review: dict,
    ) -> dict | None:
        """Confidence/status update driven by the review verdict."""
        prior = [
            exp
            for exp in (hypothesis.get("experiments") or [])
            if isinstance(exp, dict)
        ][-20:]
        suggested = [
            str(tool)
            for tool in (hypothesis.get("suggested_tools") or [])
            if tool
        ]
        verdict = str(review.get("verdict") or "").strip().lower()
        reason = str(review.get("reason") or "")[:300]
        try:
            delta = float(review.get("confidence_delta", 0.0) or 0.0)
        except (TypeError, ValueError):
            delta = 0.0
        delta = max(-0.30, min(0.30, delta))
        prior_conf = float(hypothesis.get("confidence", 0.5) or 0.5)
        review_tag = {"verdict": verdict, "reason": reason, "tool": tool_name}
        if verdict == "match":
            if delta <= 0:
                delta = 0.1
            supporting = list(hypothesis.get("supporting_finding_ids") or [])
            for finding in getattr(result, "findings", None) or []:
                if (
                    isinstance(finding, dict)
                    and finding.get("id")
                    and _finding_supports_hypothesis(finding, hypothesis)
                ):
                    fid = str(finding["id"])
                    if fid not in supporting:
                        supporting.append(fid)
            new_conf = max(0.0, min(1.0, prior_conf + delta))
            updates: dict[str, Any] = {
                "confidence": new_conf,
                "supporting_finding_ids": supporting,
                "experiments": prior
                + [
                    {
                        "tool": tool_name,
                        "outcome": "HIT",
                        "verdict": "match",
                        "reason": reason,
                    }
                ],
                "last_review": review_tag,
            }
            if new_conf >= 0.85:
                updates["status"] = "CONFIRMED"
            return updates
        if verdict == "contradict":
            delta = abs(delta) if delta else 0.15
            new_conf = max(0.0, min(1.0, prior_conf - delta))
            clean_tools = {
                str(exp.get("tool"))
                for exp in prior
                if exp.get("outcome") == "CLEAN"
            } | {tool_name}
            refuting = list(hypothesis.get("refuting_finding_ids") or [])
            if tool_name not in refuting:
                refuting.append(tool_name)
            updates = {
                "confidence": new_conf,
                "refuting_finding_ids": refuting,
                "experiments": prior
                + [
                    {
                        "tool": tool_name,
                        "outcome": "CLEAN",
                        "verdict": "contradict",
                        "reason": reason,
                    }
                ],
                "last_review": review_tag,
            }
            suggested_set = set(suggested) or {tool_name}
            if clean_tools >= suggested_set or new_conf <= 0.2:
                updates["status"] = "REJECTED"
            return updates
        if verdict == "inconclusive":
            return {
                "experiments": prior
                + [
                    {
                        "tool": tool_name,
                        "outcome": "INCONCLUSIVE",
                        "verdict": "inconclusive",
                        "reason": reason,
                    }
                ],
                "last_review": review_tag,
            }
        return None

    def _apply_hypothesis_update(
        self,
        hypothesis: dict,
        hyp_id: Any,
        in_state: bool,
        updates: dict,
        *,
        persist: bool = True,
    ) -> None:
        """Apply one update to state/DB (when applicable) and in-loop copies."""
        from copy import deepcopy

        if persist and in_state:
            self._persist_hypothesis_update(str(hyp_id), updates)
        if self.engagement_state is not None and in_state and hyp_id:
            self.engagement_state.update_hypothesis(hyp_id, updates)
        else:
            hypothesis.update(deepcopy(updates))
        self._sync_in_loop_hypothesis(
            hyp_id, hypothesis.get("description"), updates
        )

    def _record_hypothesis_status_in_store(
        self, hypothesis: dict, updates: dict
    ) -> None:
        status = str((updates or {}).get("status") or "").upper()
        if status not in ("CONFIRMED", "REJECTED"):
            return
        store = self._get_hypothesis_store()
        if store is None:
            return
        desc = str(hypothesis.get("description") or "").strip()
        if not desc:
            return
        try:
            refs = [
                str(fid)
                for fid in (hypothesis.get("finding_ids") or [])
                if fid
            ]
            if status == "REJECTED":
                reason = str(
                    (updates.get("last_review") or {}).get("reason")
                    or "all suggested tools returned clean results"
                )
                store.record_rejection(
                    desc,
                    reason=reason,
                    evidence_refs=refs,
                    endpoint=str(hypothesis.get("endpoint") or ""),
                )
            else:
                store.register(
                    desc,
                    status="supported",
                    evidence_refs=refs,
                    endpoint=str(hypothesis.get("endpoint") or ""),
                )
        except Exception:
            logger.debug(
                "Hypothesis store status update failed", exc_info=True
            )

    def _update_hypotheses_from_result(
        self,
        tool_name: str,
        result: AgentResult,
        review: dict | None = None,
        action: AgentAction | None = None,
    ) -> None:
        """Update hypothesis state after a tool result.

        Called after each tool execution in run(). Evaluates whether the
        tool result confirms or refutes active hypotheses and updates
        their confidence and status accordingly.

        Writes to Postgres first, then in-memory cache. Skips cache update
        on Postgres failure (snapshot-before-mutation pattern).
        """
        from copy import deepcopy

        from exceptions import HypothesisPersistenceError

        state = self.engagement_state
        state_hypotheses = (
            list(getattr(state, "hypotheses", []) or []) if state is not None else []
        )
        hypotheses = list(state_hypotheses)
        in_loop = list(getattr(self, "_in_loop_hypotheses", []) or [])
        if in_loop:
            known_ids = {
                str(h.get("id"))
                for h in hypotheses
                if isinstance(h, dict) and h.get("id")
            }
            known_desc = {
                str(h.get("description") or "").strip().lower()
                for h in hypotheses
                if isinstance(h, dict)
            }
            for local in in_loop:
                if not isinstance(local, dict):
                    continue
                lid = str(local.get("id") or "")
                ldesc = str(local.get("description") or "").strip().lower()
                if (lid and lid in known_ids) or (ldesc and ldesc in known_desc):
                    continue
                hypotheses.append(local)
        if not hypotheses:
            return
        state_ids = {
            str(h.get("id"))
            for h in state_hypotheses
            if isinstance(h, dict) and h.get("id")
        }
        snapshot = deepcopy(state_hypotheses) if state is not None else None
        try:
            for h in hypotheses:
                if not isinstance(h, dict):
                    continue
                if h.get("status") != "UNVERIFIED":
                    continue
                suggested = h.get("suggested_tools", [])
                if review is None:
                    if tool_name not in suggested:
                        continue
                elif not self._review_targets_hypothesis(h, tool_name, action):
                    continue
                hyp_id = h.get("id")
                if not hyp_id:
                    continue
                in_state = str(hyp_id) in state_ids

                prior_experiments = [e for e in (h.get("experiments") or [])
                                     if isinstance(e, dict)][-20:]
                if review is not None:
                    # Expectation-driven update: the review verdict, not a
                    # fixed +/- rule, moves confidence and status.
                    review_updates = self._updates_from_review(
                        h, tool_name, result, review
                    )
                    if review_updates is None:
                        continue
                    self._apply_hypothesis_update(
                        h, hyp_id, in_state, review_updates
                    )
                    self._record_hypothesis_status_in_store(h, review_updates)
                    try:
                        from metrics import increment_counter

                        if review_updates.get("status") == "CONFIRMED":
                            increment_counter("hypothesis.confirmed")
                        elif review_updates.get("status") == "REJECTED":
                            increment_counter("hypothesis.rejected")
                    except Exception:
                        logger.debug(
                            "Failed to emit hypothesis metrics", exc_info=True
                        )
                    logger.debug(
                        "Hypothesis %s: reviewed %s -> verdict=%s confidence=%s status=%s",
                        hyp_id,
                        tool_name,
                        review.get("verdict"),
                        review_updates.get("confidence", h.get("confidence")),
                        review_updates.get("status", h.get("status")),
                    )
                    continue
                if result.success and getattr(result, "findings", None):
                    # Relevance gate: only findings actually about THIS
                    # hypothesis boost it. An unrelated HIT elsewhere is not
                    # evidence for this belief.
                    relevant = [
                        f for f in (getattr(result, "findings", []) or [])
                        if isinstance(f, dict) and f.get("id")
                        and _finding_supports_hypothesis(f, h)
                    ]
                    if not relevant:
                        logger.debug(
                            "Hypothesis %s: %d finding(s) from %s are unrelated — no boost",
                            hyp_id, len(getattr(result, "findings", []) or []),
                            tool_name,
                        )
                        continue
                    updates = {
                        "confidence": min(
                            1.0, h.get("confidence", 0.5) + 0.1
                        ),
                        "supporting_finding_ids": h.get(
                            "supporting_finding_ids", []
                        )
                        + [f.get("id") for f in relevant],
                        "experiments": prior_experiments + [{
                            "tool": tool_name, "outcome": "HIT",
                        }],
                    }
                    if updates["confidence"] >= 0.85:
                        updates["status"] = "CONFIRMED"
                elif not result.success:
                    # No decay here, ever. A failed execution — timeout, missing
                    # binary, bad arguments, crash, rejected invocation — is not
                    # a negative result. It is recorded (FAILED / INCONCLUSIVE)
                    # so the next experiment retries it, and confidence is left
                    # exactly where it was.
                    outcome = classify_experiment(result)
                    updates = {
                        "experiments": prior_experiments + [{
                            "tool": tool_name, "outcome": outcome,
                        }],
                    }
                    self._apply_hypothesis_update(h, hyp_id, in_state, updates)
                    self._record_hypothesis_status_in_store(h, updates)
                    logger.debug(
                        "Hypothesis %s: %s %s result (%s) — confidence unchanged",
                        hyp_id,
                        outcome.lower(),
                        tool_name,
                        (getattr(result, "error", "") or "")[:120],
                    )
                    continue
                else:
                    # Tool succeeded but no findings: ONLY a structured,
                    # explicit negative counts as refuting evidence. A bare
                    # "no ..." sentence or empty output may mean the test
                    # never ran (parser miss, crash mid-run) — treating that
                    # as CLEAN would falsify real hypotheses on noise.
                    outcome = classify_experiment(result)
                    if outcome != "CLEAN":
                        # FAILED (e.g. "tool not installed" on a nominally
                        # successful process), INCONCLUSIVE or an unrelated
                        # HIT: record the attempt, change no belief.
                        if outcome in ("FAILED", "INCONCLUSIVE"):
                            self._apply_hypothesis_update(
                                h,
                                hyp_id,
                                in_state,
                                {"experiments": prior_experiments + [{
                                    "tool": tool_name, "outcome": outcome,
                                }]},
                                persist=False,
                            )
                        continue
                    clean_tools = {e["tool"] for e in prior_experiments
                                   if e.get("outcome") == "CLEAN"} | {tool_name}
                    updates = {
                        "confidence": max(
                            0.0, h.get("confidence", 0.5) - 0.15
                        ),
                        "refuting_finding_ids": h.get(
                            "refuting_finding_ids", []
                        ) + [tool_name],
                        "experiments": prior_experiments + [{
                            "tool": tool_name, "outcome": "CLEAN",
                        }],
                    }
                    suggested_set = set(suggested) or {tool_name}
                    if clean_tools >= suggested_set:
                        updates["status"] = "REJECTED"
                        logger.info(
                            "Hypothesis %s falsified: all suggested tools clean (%s)",
                            hyp_id, sorted(clean_tools),
                        )
                    elif updates["confidence"] <= 0.2:
                        updates["status"] = "REJECTED"

                self._apply_hypothesis_update(h, hyp_id, in_state, updates)
                self._record_hypothesis_status_in_store(h, updates)

                # Emit metrics
                try:
                    from metrics import increment_counter

                    if updates.get("status") == "CONFIRMED":
                        increment_counter("hypothesis.confirmed")
                    elif updates.get("status") == "REJECTED":
                        increment_counter("hypothesis.rejected")
                except Exception:
                    logger.debug("Failed to emit hypothesis metrics", exc_info=True)

        except HypothesisPersistenceError:
            # Revert in-memory cache on Postgres write failure
            if state is not None and snapshot is not None:
                state.hypotheses = snapshot
                state._hypothesis_write_failures += 1
            logger.warning(
                "Hypothesis update failed — reverted to last-known-good state",
                extra={"tool": tool_name},
                exc_info=True,
            )
        except Exception as e:
            if state is not None and snapshot is not None:
                state.hypotheses = snapshot
                state._hypothesis_write_failures += 1
            logger.exception(
                "Unexpected error in _update_hypotheses_from_result — reverted: %s",
                e,
            )

    def _decision_checkpoints(self):
        """Resolve the decision-checkpoint repository for this run."""
        if self._decision_checkpoint_repo is None:
            from runtime.decision_checkpoint import DecisionCheckpointRepository

            self._decision_checkpoint_repo = DecisionCheckpointRepository()
        return self._decision_checkpoint_repo

    def _decision_action_id(
        self, task: str, context: str, iteration: int
    ) -> str:
        """Stable action identity for retry-safe decision replay.

        The key is derived from the engagement, phase, task, iteration and the
        observation context the decision was made from. A retried attempt at
        the same point resolves to the same UUID and can retrieve the persisted
        decision through ``get_by_action_id`` instead of re-prompting the LLM.
        """
        material = "|".join(
            [
                str(self.engagement_id or ""),
                str(self._phase or ""),
                str(task or ""),
                str(iteration),
                hashlib.sha256(str(context or "").encode("utf-8")).hexdigest(),
            ]
        )
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"argus-decision:{material}"))

    @staticmethod
    def _decision_replay_available() -> bool:
        from database.connection import local_mode_active

        if local_mode_active():
            import os

            return bool(os.getenv("ARGUS_LOCAL_DB"))
        import os

        return bool(os.getenv("DATABASE_URL"))

    def _replay_decision_checkpoint(self, action_id: str):
        """Return ``(AgentAction, checkpoint_id)`` for an interrupted decision.

        Only unresolved (``None``) or previously failed (``False``) execution
        is replayed; a decision that already succeeded is never replayed.
        """
        if not self.engagement_id or not action_id:
            return None
        if not self._decision_replay_available():
            return None
        try:
            stored = self._decision_checkpoints().get_by_action_id(action_id)
        except Exception as e:
            logger.debug("Failed to read DecisionCheckpoint: %s", e)
            return None
        if stored is None or str(stored.engagement_id) != str(self.engagement_id):
            return None
        if stored.execution_success is True:
            return None
        if not self.registry.get_tool(stored.selected_tool):
            # The tool is no longer available; re-planning is safer than
            # replaying an action the registry cannot dispatch.
            return None
        action = AgentAction(
            tool=stored.selected_tool,
            arguments=dict(stored.arguments or {}),
            reasoning="Replayed persisted decision after interrupted execution",
            cost_usd=stored.tool_cost_usd,
            action_id=stored.action_id,
            source="replay",
        )
        logger.info(
            "Replaying persisted decision %s (%s) after interrupted execution",
            stored.checkpoint_id,
            stored.selected_tool,
        )
        return action, stored.checkpoint_id

    def _persist_decision_checkpoint(
        self,
        action: AgentAction,
        observation_context: str,
        reasoning: str,
        *,
        iteration: int = 0,
    ) -> str | None:
        """Persist a DecisionCheckpoint for replay safety.

        This ensures that on retry, the original decision is replayed rather
        than making a new LLM call.

        Returns:
            checkpoint_id if persisted, None otherwise
        """
        from runtime import DecisionCheckpoint

        try:
            checkpoint = DecisionCheckpoint.from_action(
                action=action,
                observation_context=observation_context,
                reasoning=reasoning or action.reasoning,
                state_version=iteration,
                engagement_id=self.engagement_id or "",
            )
            if not self._decision_checkpoints().save(checkpoint):
                return None
            return checkpoint.checkpoint_id
        except Exception as e:
            logger.debug("Failed to persist DecisionCheckpoint: %s", e)
            return None

    def _execute_with_recovery(self, action: AgentAction) -> AgentResult:
        """Execute a tool with graceful degradation on failure.

        Blocker 10 fix: When a tool fails, try recovery strategies before
        marking it as permanently failed:
        - Timeout: retry with 2x timeout
        - Generic failure: retry once
        - Persistent failure: return failure result (no blind spot)

        Args:
            action: The AgentAction containing tool and arguments.

        Returns:
            AgentResult with execution outcome.
        """
        from config.constants import TOOL_TIMEOUT_DEFAULT

        tool = action.tool
        # Execution-boundary authorization: a delegated agent can only run a
        # tool its persisted grant permits. Collaboration meta-tools are
        # governed by the delegation authority itself.
        if self._collaboration_handle is not None:
            from agent.collaboration.tools import COLLABORATION_TOOL_NAMES

            if tool not in COLLABORATION_TOOL_NAMES and not self._collaboration_handle.is_tool_authorized(tool):
                message = f"Tool '{tool}' is not authorized for agent {self._collaboration_handle.agent_id}"
                logger.warning(message)
                return AgentResult(tool=tool, success=False, error=message)
        args = dict(action.arguments or {}) if isinstance(action.arguments, dict) else {}
        explicit_identity = str(getattr(action, "_offensive_identity", "") or "")
        if explicit_identity:
            engine = self._get_offensive_engine()
            if (
                tool in ("login", "register")
                and not self._tool_has_identity_parameter(tool)
                and self._has_valid_identity_session(explicit_identity)
            ):
                return AgentResult(
                    tool=tool,
                    success=True,
                    output=json.dumps(
                        {
                            "authenticated": True,
                            "identity": explicit_identity,
                            "reused_session": True,
                        }
                    ),
                )
            if tool == "http_request" and not self._tool_has_identity_parameter(tool):
                # Real http_request has no identity parameter: inject only the
                # selected identity's session headers for this call.
                try:
                    headers = self.auth_headers_for(explicit_identity)
                except Exception:
                    headers = {}
                if headers:
                    existing = args.get("headers")
                    if isinstance(existing, str):
                        try:
                            parsed = json.loads(existing)
                        except (TypeError, ValueError):
                            parsed = {}
                        existing = parsed if isinstance(parsed, dict) else {}
                    merged = dict(existing or {}) if isinstance(existing, dict) else {}
                    for key, value in headers.items():
                        merged[key] = value
                    args["headers"] = merged
            elif tool in ("login", "register") and not self._tool_has_identity_parameter(tool):
                credentials = (
                    engine.credentials_for(explicit_identity)
                    if engine is not None
                    else {}
                )
                extra_raw = args.get("extra")
                if isinstance(extra_raw, str) and extra_raw.strip():
                    try:
                        parsed_extra = json.loads(extra_raw)
                    except (TypeError, ValueError):
                        parsed_extra = {}
                    extra = dict(parsed_extra) if isinstance(parsed_extra, dict) else {}
                elif isinstance(extra_raw, dict):
                    extra = dict(extra_raw)
                else:
                    extra = {}
                for key in ("email", "username"):
                    if not extra.get(key):
                        extra[key] = explicit_identity
                for key in ("password", "email", "username", "login_url", "headers"):
                    if credentials.get(key) not in (None, "") and key not in extra:
                        extra[key] = credentials[key]
                for key in ("password", "email", "username", "login_url"):
                    if credentials.get(key) not in (None, ""):
                        extra[key] = credentials[key]
                args["extra"] = json.dumps(extra, sort_keys=True)
        original_timeout = args.pop("timeout", TOOL_TIMEOUT_DEFAULT)
        try:
            original_timeout = float(original_timeout)
        except (TypeError, ValueError):
            original_timeout = float(TOOL_TIMEOUT_DEFAULT)
        if original_timeout <= 0:
            original_timeout = float(TOOL_TIMEOUT_DEFAULT)
        max_retries = 2

        last_error = ""
        for attempt in range(max_retries + 1):
            timeout = original_timeout * (2 ** attempt) if attempt > 0 else original_timeout
            # Stage 6.1 item 2: no tool may run past the engagement deadline,
            # including the doubled timeout of a retry.
            timeout = self.budget.bounded_timeout(timeout) or 1

            _retry_args = args.copy()
            try:
                result = self.registry.call(tool, timeout=timeout, **_retry_args)

                # Check if the result indicates success
                if getattr(result, "success", False):
                    return result

                # Tool ran but failed — check if retryable
                error_msg = getattr(result, "error", "") or getattr(result, "stderr", "") or ""
                last_error = error_msg[:200]

                # Rejected before dispatch (schema/argument validation): the
                # same arguments will be rejected again, so do not spend a
                # retry — or a longer timeout — on them.
                if getattr(result, "retryable", None) is False:
                    logger.warning(
                        "Tool '%s' rejected its arguments (not retryable): %s",
                        tool, last_error[:120],
                    )
                    return AgentResult(tool=tool, success=False, error=last_error)

                if attempt >= max_retries:
                    logger.warning(
                        "Tool '%s' failed after %d attempts (last error: %s) — "
                        "creating blind spot result",
                        tool, attempt + 1, last_error,
                    )
                    return AgentResult(
                        tool=tool,
                        success=False,
                        error=f"Failed after {attempt + 1} attempt(s): {last_error}",
                    )

                # Check if this failure type is retryable
                if self._is_retryable_failure(error_msg):
                    logger.info(
                        "Tool '%s' attempt %d failed (retryable: %s) — "
                        "retrying with timeout=%ds",
                        tool, attempt + 1, last_error[:80], timeout,
                    )
                    continue
                else:
                    # Non-retryable failure (scope, security, etc.)
                    logger.warning(
                        "Tool '%s' failed with non-retryable error: %s",
                        tool, last_error[:120],
                    )
                    return AgentResult(
                        tool=tool,
                        success=False,
                        error=f"Non-retryable: {last_error}",
                    )

            except Exception as exc:
                exc_msg = str(exc)[:200]
                last_error = exc_msg

                if attempt >= max_retries:
                    logger.warning(
                        "Tool '%s' raised exception after %d attempts: %s",
                        tool, attempt + 1, exc_msg,
                    )
                    return AgentResult(
                        tool=tool,
                        success=False,
                        error=f"Exception after {attempt + 1} attempt(s): {exc_msg}",
                    )

                if self._is_retryable_exception(exc):
                    logger.info(
                        "Tool '%s' exception on attempt %d (retryable: %s) — "
                        "retrying with timeout=%ds",
                        tool, attempt + 1, exc_msg[:80], timeout,
                    )
                    continue
                logger.warning(
                    "Tool '%s' failed with non-retryable exception: %s",
                    tool, exc_msg[:120],
                )
                return AgentResult(
                    tool=tool,
                    success=False,
                    error=f"Non-retryable exception: {exc_msg}",
                )

        # Should not reach here, but safeguard
        return AgentResult(
            tool=tool,
            success=False,
            error=f"Fatal after {max_retries + 1} attempts: {last_error}",
        )

    @staticmethod
    def _is_retryable_failure(error_msg: str) -> bool:
        """Check if a tool failure is transient/retryable."""
        err = error_msg.lower()
        retryable_patterns = [
            "timeout", "timed out",
            "connection", "reset",
            "temporary", "unavailable",
            "too many", "rate limit",
            "503", "502", "504",
            "interrupted", "broken pipe",
            "empty response",
        ]
        return any(p in err for p in retryable_patterns)

    @staticmethod
    def _is_retryable_exception(exc: Exception) -> bool:
        """Check if an exception from tool execution is retryable."""
        exc_name = type(exc).__name__.lower()
        exc_str = str(exc).lower()

        retryable_types = [
            "timeout", "connection", "interrupted",
            "temporary", "unavailable",
        ]
        if any(t in exc_name or t in exc_str for t in retryable_types):
            return True

        retryable_exceptions = (
            TimeoutError,
            ConnectionError,
            ConnectionResetError,
            ConnectionRefusedError,
            ConnectionAbortedError,
        )
        return bool(isinstance(exc, retryable_exceptions))

    @staticmethod
    def _extract_finding_count(result: Any) -> int:
        """Extract finding count from an AgentResult.

        Inspects result.findings first (most direct), then falls back
        to parsing result.output as JSON for tools that produce
        structured output without explicit finding objects.

        Args:
            result: AgentResult from tool execution.

        Returns:
            Number of findings (0 if none or can't determine).
        """
        # Most direct: result.findings attribute
        findings = getattr(result, "findings", None)
        if findings:
            return len(findings)

        # Fallback: parse output as JSON
        output = getattr(result, "output", None)
        if output:
            try:
                import json
                data = json.loads(output)
                if isinstance(data, list):
                    return len(data)
                if isinstance(data, dict):
                    return len(data.get("findings", data.get("results", [])) or [])
            except (json.JSONDecodeError, TypeError, ValueError):
                pass

        return 0

    def run(
        self,
        task: str,
        initial_context: dict = None,
        recon_context: Any = None,
        _reset_history: bool = True,
    ) -> list[AgentResult]:
        """
        Run the agent loop for a given task.

        Args:
            task: Task description (e.g., "scan: https://example.com")
            initial_context: Initial context data
            recon_context: ReconContext for LLM tool selection
            _reset_history: Reset history before starting (default True).
                            Set False when running within run_lifecycle() to
                            preserve context across phases.

        Returns:
            List of tool execution results
        """
        slog = ScanLogger("agent", engagement_id=self.engagement_id or "")
        slog.phase_header(f"AGENT RUN: {task[:80]}")
        if _reset_history:
            self.history = []
        self._task_objective = str(task or "")
        # ── Per-run reasoning state ──
        self._tool_outcomes = {}
        self._selection_count = 0
        self._fresh_finding_pending = False
        self._outcome_hashes = {}
        self._outcome_history = []
        self._replan_required = False
        self._replan_attempts = []
        self._critiqued_signatures = set()
        self._last_review = None
        self._last_self_critique = None
        self._known_findings = []
        self._blitz_attempted = False
        self._blitz_plan = None
        self._blitz_wave = 0
        self._blitz_reports = []
        self._blitz_reported_ids = set()
        self._blitz_spec_results = []
        self._blitz_active_spec = None
        self._blitz_plan_summary = ""
        self._blitz_last_report = None
        self._blitz_existing_ids = set()
        if _reset_history:
            self._in_loop_hypotheses = []
            self._in_loop_hypothesis_ids = set()
            self._hypothesis_persisted_ids = set()
        # Extract and store adaptive plan text from initial context. Secret
        # material is never written into history or prompts.
        if initial_context:
            from investigation_intelligence.context_safety import (
                is_sensitive_key,
                sanitize_value,
            )

            self._adaptive_plan_text = initial_context.get("adaptive_plan", "")
            remaining = {
                k: sanitize_value(v)
                for k, v in initial_context.items()
                if k not in {"adaptive_plan", "recon_context"}
                and not is_sensitive_key(k)
            }
            remaining = {
                k: v for k, v in remaining.items() if v not in (None, "", [], {})
            }
            if remaining:
                self.add_to_history("system", f"Initial context: {remaining}")
        results = []
        tried_tools: set[str] = set()
        total_cost_usd = 0.0
        empty_output_consecutive = 0  # FIX: track empty output, not findings count

        # Stash for lazily-registered tool closures (web_scanner reads the
        # tech stack from here at call time, after registration).
        self._recon_context = recon_context

        self._ensure_phase_tools()

        # Parse initial_target robustly: only split on first colon if the prefix
        # is a known phase name. Otherwise treat the whole task as the target,
        # avoiding mangling URLs like "https://example.com:8080" → "//example.com:8080".
        _task_phase, _parsed_target = parse_task_target(task)
        initial_target = _parsed_target or task
        # Carry explicitly configured identities/context into the offensive
        # engine. Nothing here authorizes execution; it scopes reasoning.
        if isinstance(initial_context, dict):
            for key in (
                "identities",
                "target_url",
                "owner_identity",
                "environment",
                "context_profile",
                "max_strategy_revisions",
                "max_investigation_executions",
                "stagnation_limit",
                "retry_limit",
                "max_path_depth",
                "max_paths",
                "max_path_objectives",
                "objective_lease_seconds",
                "identity_credentials",
                "credentials",
                "identity_config",
                "authenticated_identities",
            ):
                value = initial_context.get(key)
                if value not in (None, "", [], {}):
                    self._offensive_context[key] = value
        if str(initial_target).startswith(("http://", "https://")):
            self._offensive_context.setdefault("target_url", str(initial_target))
        self._offensive_actions = {}
        self._offensive_notes = []

        # Restore AuthContext from checkpoint if available (Celery retry resilience)
        if self._auth_context is None and self.engagement_id:
            try:
                from agent.auth_checkpoint import load_auth_checkpoint

                checkpoint = load_auth_checkpoint(self.engagement_id)
                if checkpoint and checkpoint.email and checkpoint.password:
                    if not self._validate_target_scope(
                        "login", "target", initial_target
                    ):
                        slog.warning(
                            "Auth checkpoint restore refused: target %s is not "
                            "authorized for engagement %s",
                            initial_target,
                            self.engagement_id,
                        )
                        raise RuntimeError("auth checkpoint target is out of scope")
                    import concurrent.futures

                    import requests

                    from agent.tools.login_tool import run_login

                    http_session = requests.Session()

                    def _restore_login():
                        return run_login(
                            target=initial_target,
                            http_session=http_session,
                            email=checkpoint.email,
                            password=checkpoint.password,
                        )

                    _login_pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
                    try:
                        login_future = _login_pool.submit(_restore_login)
                        result, ctx = login_future.result(timeout=30)
                        if ctx and ctx.is_authenticated():
                            self.set_auth_context(ctx)
                            slog.info(
                                "Auth session restored from checkpoint for %s",
                                checkpoint.email,
                            )
                    except concurrent.futures.TimeoutError:
                        slog.warning(
                            "Auth checkpoint restore timed out after 30s for %s",
                            checkpoint.email,
                        )
                        # Gap 9.8: Emit auth_error hint when checkpoint restore fails silently
                        try:
                            if self.engagement_id:
                                _hint = ErrorHint(
                                    summary="Auth checkpoint restore timed out",
                                    detail=(
                                        f"Login restoration for {checkpoint.email} timed out "
                                        f"after 30s. The agent will continue without authentication."
                                    ),
                                    remediation=(
                                        "The saved authentication session could not be restored. "
                                        "The target may be rate-limiting login attempts or the "
                                        "credentials may no longer be valid. Try providing fresh "
                                        "credentials for this engagement."
                                    ),
                                    tool="react_agent",
                                )
                                emit_error_hint(self.engagement_id, _hint)
                        except Exception:
                            logger.debug("Failed to emit auth checkpoint error hint", exc_info=True)
                    finally:
                        # Blocker 33: shutdown(wait=False) + cancel_futures=True ensures
                        # the executor's worker threads are interrupted immediately rather
                        # than lingering until garbage collection.
                        _login_pool.shutdown(wait=False, cancel_futures=True)
            except Exception as exc:
                slog.warning("Failed to restore auth checkpoint: %s", exc)

        for iteration in range(self.max_iterations):
            # Stage 6.1 item 2: the deadline, cumulative budget and cancellation
            # all stop the loop here — before another model or tool call starts,
            # and without falling through to a deterministic remainder.
            budget_stop = self.budget.stop_reason(cancelled=self._cancelled)
            if budget_stop:
                self.last_budget_stop = budget_stop
                logger.info(
                    "Agent: budget stop (%s) at iteration %d", budget_stop, iteration
                )
                break

            # Check if engagement state signals completion
            if (
                _ff_enabled("ENGAGEMENT_STATE", default=False)
                and self.engagement_state is not None
                and hasattr(self.engagement_state, "is_complete")
                and self.engagement_state.is_complete()
            ):
                logger.info(
                    "Agent: engagement %s is in terminal state — stopping",
                    self.engagement_id,
                )
                break

            # Check DegradationAwareness — CRITICAL level means stop engagement
            if self._degradation_awareness is not None:
                da_status = self._degradation_awareness.get_status()
                if da_status.level == DegradationLevel.CRITICAL:
                    logger.warning(
                        "DegradationAwareness: %s — stopping agent for engagement %s",
                        da_status.recommended_action,
                        self.engagement_id,
                    )
                    break

            plan_kwargs: dict[str, Any] = {"tried_tools": tried_tools}
            if recon_context is not None:
                plan_kwargs["recon_context"] = recon_context
            if self.llm_client is not None:
                plan_kwargs["llm_client"] = self.llm_client

            # Active question: state + in-loop hypotheses, controlled by
            # HYPOTHESIS_ENGINE (on by default), filtered by rejected claims.
            _active_hypotheses = self._resolve_hypotheses(None)
            plan_kwargs["hypotheses"] = _active_hypotheses

            # ── SPEC recall (before planning) ──
            # Verified procedures from earlier engagements are presented as a
            # baseline for the agent's own reasoning. They authorize nothing:
            # the action still passes scope validation and the policy gate.
            self._spec_recall(task, initial_target)

            # Automatic context compaction before the provider window is full.
            self._maybe_compact_context(task)

            observation_context = self.get_context()
            action_id = (
                self._decision_action_id(task, observation_context, iteration)
                if self.engagement_id
                else None
            )
            replayed = (
                self._replay_decision_checkpoint(action_id) if action_id else None
            )
            checkpoint_id = None
            if replayed is not None:
                action, checkpoint_id = replayed
            else:
                action = self.plan_next_action(
                    task,
                    observation_context,
                    # The canonical target, parsed once at the top of run(). The
                    # fallback planner must never receive "scan: <url>" (D3).
                    target=initial_target,
                    **plan_kwargs,
                )

            if action is None:
                logger.info("Agent: no more actions at iteration %d", iteration)
                break

            # Bind the chosen action to its stable retry identity before it is
            # persisted/executed, so a retry at the same point can find it.
            if action_id and checkpoint_id is None:
                action.action_id = action_id

            # Record what the engine chose, as soon as it has chosen.
            #
            # This used to run at the *end* of the iteration, so every path that
            # leaves the body early dropped the decision: a tool blocked by
            # scope validation, governance, or budget produced no audit row at
            # all. That is backwards — a blocked tool is the single most
            # interesting decision to record, and it silently made an LLM-driven
            # run look like it had made no choices (the LLM's nuclei selections
            # were exactly the rows missing from a live scan, while the
            # deterministic phase-tool iterations that *did* execute were the
            # only ones present).
            self.record_decision(action, iteration)

            # ── Track cost regardless of governance mode ──
            # Cost tracking must run BEFORE the governance cost guard check, so it's
            # not lost when GOVERNANCE_V2 is active (which previously skipped the
            # legacy `else` branch containing `total_cost_usd += ...`).
            total_cost_usd += getattr(action, "cost_usd", 0.0)

            # ── Governance check (Phase 6) ──
            # When GOVERNANCE_V2 flag is enabled and a Governance instance
            # is provided, use unified safety controls instead of ad-hoc cost guard.
            # Fix (blocker 29): Always check the REAL cost against max_cost_usd,
            # even in GOVERNANCE_V2 mode, to prevent unbounded cost accumulation.
            if (
                _ff_enabled("GOVERNANCE_V2", default=False)
                and self.governance is not None
            ):
                can_proceed, reason = self.governance.check(action)
                if not can_proceed:
                    logger.warning(
                        "Governance: %s — engagement %s, switching to deterministic for remaining tools",
                        reason,
                        self.engagement_id,
                    )
                    # Run remaining phase tools deterministically before
                    # shutdown. They still go through the same scope validation
                    # and bounded execution as any other action — a governance
                    # stop is not an authorization bypass or a deadline escape.
                    for tool_name in self.PHASE_TOOLS.get(self._phase, []):
                        if (
                            tool_name in tried_tools
                            or self.registry.get_tool(tool_name) is None
                        ):
                            continue
                        if self.budget.stop_reason(cancelled=self._cancelled):
                            self.last_budget_stop = self.budget.stop_reason(
                                cancelled=self._cancelled
                            )
                            break
                        remainder_action = AgentAction(
                            tool=tool_name,
                            arguments={"target": initial_target},
                            reasoning=f"Deterministic remainder: {tool_name}",
                            source="deterministic",
                        )
                        if not self._validate_arguments(remainder_action):
                            remainder_result = AgentResult(
                                tool=tool_name,
                                success=False,
                                error=f"Blocked by scope validation: {tool_name}",
                            )
                        else:
                            remainder_result = self._execute_with_recovery(
                                remainder_action
                            )
                            self.budget.record_tool_call()
                        tried_tools.add(tool_name)
                        results.append(remainder_result)
                    break

            # Blocker 4/29 fix: Cost guard applies when Governance is NOT active.
            # When GOVERNANCE_V2 is enabled, Governance.check() already handles the
            # cost check with its own (configurable) max_cost_usd. This ad-hoc guard
            # is the fallback for the legacy path where Governance is not in use.
            # The cap was raised from $0.25 to $5.00 because the original caused the
            # agent to silently switch to deterministic mode mid-engagement.
            if not (
                _ff_enabled("GOVERNANCE_V2", default=False)
                and self.governance is not None
            ) and total_cost_usd > LLM_AGENT_MAX_COST_USD:
                # Stage 6.1 item 2: a hard cost stop has no deterministic
                # remainder. Running every remaining phase tool after the budget
                # is exhausted is exactly the unbounded spend the budget exists
                # to prevent.
                self.last_budget_stop = STOP_BUDGET
                logger.warning(
                    "Cost guard: $%.4f exceeds $%.4f (engagement %s) — stopping, "
                    "no deterministic remainder will run.",
                    total_cost_usd,
                    LLM_AGENT_MAX_COST_USD,
                    self.engagement_id,
                )
                break

            slog.agent_iteration(
                iteration,
                action.tool,
                action.reasoning[:80] if action.reasoning else "",
                cost=action.cost_usd,
            )
            logger.info(
                "Agent iteration %d: %s — %s (cost: $%.6f)",
                iteration,
                action.tool,
                action.reasoning[:80] if action.reasoning else "no reasoning",
                action.cost_usd,
            )

            # ── Persist DecisionCheckpoint for replay safety (Phase 2) ──
            # A replayed checkpoint already has a durable row; only new
            # decisions are inserted.
            if checkpoint_id is None:
                checkpoint_id = self._persist_decision_checkpoint(
                    action,
                    observation_context,
                    action.reasoning,
                    iteration=iteration,
                )

            # Emit agent decision event for frontend reasoning feed
            try:
                from streaming import emit_agent_decision

                if self.engagement_id:
                    emit_agent_decision(
                        engagement_id=self.engagement_id,
                        iteration=iteration,
                        tool=action.tool,
                        reasoning=action.reasoning,
                        # Same provenance rule as agent_decisions: the
                        # deterministic plan after an LLM failure is a fallback.
                        was_fallback=self.is_fallback_action(action),
                    )
            except Exception:
                logger.warning(
                    "Agent: failed to emit decision event (non-fatal)", exc_info=True
                )

            # Stage 5.2 item 4: remember which identity this action is for, so
            # auth injection and verifiers use that user's session only. An
            # offensive action's explicit identity comes from the identity
            # contract, not from a test-only tool argument.
            explicit_offensive_identity = str(
                getattr(action, "_offensive_identity", "") or ""
            )
            if explicit_offensive_identity:
                execution_resolution = self._resolve_execution_identity(
                    explicit_offensive_identity
                )
                if not execution_resolution.resolved:
                    result = AgentResult(
                        tool=action.tool,
                        success=False,
                        error=(
                            "REQUIRES_OPERATOR_INPUT: "
                            + execution_resolution.reason
                        ),
                    )
                    tried_tools.add(action.tool)
                    results.append(result)
                    try:
                        self._offensive_after_result(action, result)
                    except Exception:
                        logger.debug(
                            "Offensive result processing failed after identity block",
                            exc_info=True,
                        )
                    continue
                self._active_identity = execution_resolution.identity
                explicit_offensive_identity = execution_resolution.identity
            else:
                self._active_identity = self._identity_for_action(action.arguments)

            # Fail closed when the selected identity has no usable credentials or
            # session for a real authentication/HTTP adapter. Never borrow the
            # other identity's session.
            execution_error = ""
            if explicit_offensive_identity:
                engine = self._get_offensive_engine()
                if action.tool in ("login", "register") and not self._tool_has_identity_parameter(
                    action.tool
                ):
                    credentials = (
                        engine.credentials_for(explicit_offensive_identity)
                        if engine is not None
                        else {}
                    )
                    has_secret = any(
                        credentials.get(key)
                        for key in (
                            "password",
                            "headers",
                            "cookie",
                            "cookies",
                            "authorization",
                            "bearer",
                        )
                    )
                    if not has_secret and not self._has_valid_identity_session(
                        explicit_offensive_identity
                    ):
                        execution_error = (
                            "REQUIRES_OPERATOR_INPUT: no credentials configured "
                            f"for identity {explicit_offensive_identity}"
                        )
                elif action.tool == "http_request" and not self._tool_has_identity_parameter(
                    "http_request"
                ):
                    try:
                        self.auth_headers_for(explicit_offensive_identity)
                    except Exception as exc:
                        execution_error = (
                            "REQUIRES_OPERATOR_INPUT: no valid session for identity "
                            f"{explicit_offensive_identity}: {exc}"
                        )
            if execution_error:
                result = AgentResult(
                    tool=action.tool, success=False, error=execution_error
                )
                tried_tools.add(action.tool)
                results.append(result)
                try:
                    self._offensive_after_result(action, result)
                except Exception:
                    logger.debug(
                        "Offensive result processing failed after session block",
                        exc_info=True,
                    )
                continue

            # Execute tool with scope validation
            if not self._validate_arguments(action):
                logger.warning(
                    "Blocked tool %s due to scope validation failure", action.tool
                )
                result = AgentResult(
                    tool=action.tool,
                    success=False,
                    error=f"Blocked by scope validation: {action.tool}",
                )
                tried_tools.add(action.tool)
                results.append(result)
                try:
                    self._offensive_after_result(action, result)
                except Exception:
                    logger.debug(
                        "Offensive result processing failed after scope block",
                        exc_info=True,
                    )
                continue
            # ── Execute tool with graceful degradation recovery ──
            # Blocker 10 fix: When a tool fails (timeout, exception, empty output),
            # try recovery strategies before marking it as permanently failed:
            # 1. Timeout → retry with 2x timeout
            # 2. Generic failure → retry once
            # 3. Persistent failure → mark as tried and continue
            # This prevents a single tool failure from creating a permanent blind spot.
            if (
                _ff_enabled("GOVERNANCE_V2", default=False)
                and self.governance is not None
            ):
                self.governance.start_active_timer()
            try:
                result = self._execute_with_recovery(action)
                self.budget.record_tool_call()
            finally:
                if (
                    _ff_enabled("GOVERNANCE_V2", default=False)
                    and self.governance is not None
                ):
                    self.governance.stop_active_timer()
            tried_tools.add(action.tool)
            results.append(result)

            # ── SPEC learning (after meaningful execution) ──
            # Queued to the background learner; it independently decides what
            # qualifies as verified experience. Never blocks the loop.
            self._spec_learn(action, result)

            # ── Record tool result with DegradationAwareness (Blocker #1 Phase 3) ──
            # Feeds finding counts into the rolling window so the system can
            # detect degraded tool performance (e.g., tools consistently
            # producing zero findings despite functioning normally).
            if self._degradation_awareness is not None:
                finding_count = self._extract_finding_count(result)
                self._degradation_awareness.record_tool_result(
                    action.tool, finding_count
                )

            # ── Record tool execution in EngagementState ──
            # When the execution boundary is attached it has already recorded
            # this execution (with its own execution id); recording it again
            # here would double the history the budget and context read.
            _engine_owns_recording = (
                getattr(self.registry, "execution_engine", None) is not None
            )
            if (
                not _engine_owns_recording
                and _ff_enabled("ENGAGEMENT_STATE", default=False)
                and self.engagement_state is not None
                and hasattr(self.engagement_state, "record_tool_execution")
            ):
                from runtime import ToolExecutionRecord

                try:
                    record = ToolExecutionRecord(
                        tool=action.tool,
                        args=action.arguments,
                        timestamp=time.time(),
                        result_summary=str(result.output)[:500]
                        if hasattr(result, "output") and result.output
                        else "",
                        execution_cost=getattr(action, "cost_usd", 0.0),
                        success=getattr(result, "success", False),
                        failure_state=getattr(result, "stderr", "")[:200]
                        if not getattr(result, "success", True)
                        else "",
                    )
                    self.engagement_state.record_tool_execution(record)
                except Exception as e:
                    logger.debug("Failed to record tool execution in state: %s", e)

            # Mark checkpoint execution result
            if checkpoint_id:
                try:
                    from runtime.decision_checkpoint import DecisionCheckpointRepository

                    repo = DecisionCheckpointRepository()
                    repo.mark_execution_result(
                        checkpoint_id,
                        success=result.success,
                        error=result.stderr
                        if hasattr(result, "stderr") and not result.success
                        else "",
                    )
                except Exception as e:
                    logger.debug("Failed to mark checkpoint result: %s", e)

            # ── Record result with governance (Phase 6) ──
            if (
                _ff_enabled("GOVERNANCE_V2", default=False)
                and self.governance is not None
            ):
                # Pass actual token counts when available (blocker 48)
                actual_input = getattr(result, 'input_tokens', None)
                actual_output = getattr(result, 'output_tokens', None)
                self.governance.record_result(
                    result,
                    action,
                    actual_input_tokens=actual_input,
                    actual_output_tokens=actual_output,
                )
                # Check low-signal threshold
                is_low_signal, signal_reason = self.governance.check_low_signal()
                if is_low_signal:
                    logger.warning(
                        "Governance: %s — stopping agent for engagement %s",
                        signal_reason,
                        self.engagement_id,
                    )
                    break

                # Blocker 9: Check diminishing returns
                should_stop_dr, dr_reason = self.governance.check_diminishing_returns()
                if should_stop_dr:
                    logger.warning(
                        "Governance: %s — stopping agent for engagement %s",
                        dr_reason,
                        self.engagement_id,
                    )
                    break

            # ── Adaptive stop criteria (Blocker #1 Phase 3) ──
            # When GOVERNANCE_V2 is active, Governance handles stop decisions
            # via check_low_signal() and check_diminishing_returns().
            # When not active, use DegradationAwareness to adjust thresholds:
            # - HEALTHY: use configured LLM_AGENT_ZERO_FINDING_STOP (4)
            # - DEGRADED: require more evidence (6+ consecutive empty, 8+ tools)
            # - No DegradationAwareness: original hardcoded behavior
            if not (
                _ff_enabled("GOVERNANCE_V2", default=False)
                and self.governance is not None
            ):
                if result.success:
                    # Safely handle non-string output (e.g. dict from tool wrappers)
                    raw_output = result.output
                    if not isinstance(raw_output, str):
                        try:
                            raw_output = str(raw_output)
                        except Exception:
                            raw_output = ""
                    output_content = (raw_output or "").strip()
                    if len(output_content) < 30:
                        if output_content.startswith(("{", "[")):
                            import json as _json

                            try:
                                _json.loads(output_content)
                                empty_output_consecutive = 0
                            except (ValueError, _json.JSONDecodeError):
                                empty_output_consecutive += 1
                        else:
                            empty_output_consecutive += 1
                        logger.info(
                            "Agent: %s produced little/no output (%d consecutive)",
                            action.tool,
                            empty_output_consecutive,
                        )
                    else:
                        empty_output_consecutive = 0

                # Adaptive thresholds based on system health
                if self._degradation_awareness is not None:
                    da_status = self._degradation_awareness.get_status()
                    if da_status.level == DegradationLevel.DEGRADED:
                        # Degraded mode: be more forgiving — don't stop early
                        degraded_threshold = max(LLM_AGENT_ZERO_FINDING_STOP + 2, 6)
                        degraded_min_tools = 8
                        if (
                            empty_output_consecutive >= degraded_threshold
                            and len(tried_tools) >= degraded_min_tools
                        ):
                            logger.info(
                                "Agent (degraded mode): %d consecutive empty tools "
                                "after %d runs — stopping",
                                empty_output_consecutive,
                                len(tried_tools),
                            )
                            break
                    else:
                        # Healthy mode: use configured threshold
                        if (
                            empty_output_consecutive >= LLM_AGENT_ZERO_FINDING_STOP
                            and len(tried_tools) >= 4
                        ):
                            logger.info(
                                "Agent: %d consecutive empty tools after %d runs — stopping",
                                empty_output_consecutive,
                                len(tried_tools),
                            )
                            break
                else:
                    # No DegradationAwareness: original hardcoded behavior
                    if (
                        empty_output_consecutive >= LLM_AGENT_ZERO_FINDING_STOP
                        and len(tried_tools) >= 4
                    ):
                        logger.info(
                            "Agent: %d consecutive empty tools after %d runs — stopping",
                            empty_output_consecutive,
                            len(tried_tools),
                        )
                        break

            # FIX: build meaningful observation from actual output content
            observation = build_observation_summary(action.tool, result)
            self.add_to_history("observation", observation)

            # Stage 5.1: one executed action, one signature recorded, and typed
            # observations stored for the engagement (endpoints, parameters,
            # auth, findings, failures) so later phases and decisions see them.
            self.action_policy.record(action.tool, action.arguments)
            if self.engagement_id:
                records = extract_structured_observations(
                    self.engagement_id,
                    action.tool,
                    redact_arguments(action.arguments),
                    success=result.success,
                    summary=observation,
                    result=result,
                    action_id=getattr(action, "action_id", ""),
                    identity=getattr(action, "_offensive_identity", "")
                    or self._identity_for_action(action.arguments),
                )
                self.observation_store.record_many(records)

            # ── Reasoning hooks after tool result ──
            if getattr(result, "findings", None):
                self._fresh_finding_pending = True
                for finding in result.findings:
                    if isinstance(finding, dict) and len(self._known_findings) < 40:
                        self._known_findings.append(dict(finding))
            try:
                self._record_outcome_and_stagnation(action, result, observation)
            except Exception:
                logger.debug("Outcome/stagnation tracking failed", exc_info=True)
            try:
                self._advance_blitz_plan(action, result)
            except Exception:
                logger.debug("Blitz plan progress failed", exc_info=True)

            review = None
            if _ff_enabled("HYPOTHESIS_ENGINE", default=True) and (
                getattr(action, "hypothesis_tested", "")
                or getattr(action, "expected_result", "")
            ):
                try:
                    review = self._review_result_against_expectation(
                        action, result, self._resolve_hypotheses(None)
                    )
                except Exception:
                    review = None
            # ── Update hypothesis state after tool result ──
            if _ff_enabled("HYPOTHESIS_ENGINE", default=True):
                try:
                    self._update_hypotheses_from_result(
                        action.tool, result, review=review, action=action
                    )
                except Exception:
                    logger.debug("Hypothesis update failed", exc_info=True)
                # ── Active question: 1-3 in-loop hypotheses from new findings ──
                try:
                    new_hypotheses = self._generate_hypotheses_from_new_findings(
                        action, result
                    )
                    if new_hypotheses:
                        self._fresh_finding_pending = True
                except Exception:
                    logger.debug(
                        "In-loop hypothesis generation failed", exc_info=True
                    )

            # ── Offensive investigation engine: observation -> objective ->
            # strategy -> capability -> revision lifecycle ──
            try:
                self._offensive_after_result(action, result)
            except Exception:
                logger.debug(
                    "Offensive result processing failed", exc_info=True
                )

            # Track execution iteration in EngagementState
            if (
                _ff_enabled("ENGAGEMENT_STATE", default=False)
                and self.engagement_state is not None
            ):
                try:
                    self.engagement_state.execution_iteration = iteration + 1
                except Exception as e:
                    logger.debug("Failed to track execution iteration: %s", e)

        slog.agent_complete(tools_ran=len(results), total_cost=total_cost_usd)
        return results

    def run_lifecycle(
        self,
        target: str,
        phases: list[str] | None = None,
        recon_context: Any = None,
        tool_runner=None,
    ) -> dict[str, list[AgentResult]]:
        """
        Run the full engagement lifecycle across multiple phases.

        A single agent instance transitions through each phase, preserving
        context across phases via EngagementState (when enabled) or history.
        Tools are reloaded per phase from the phase-specific tool set.

        This is the Phase 2 "True ReAct Loop" — the agent manages the full
        recon -> scan -> analyze -> report lifecycle rather than handling
        only scan-phase tool selection.

        Args:
            target: Target URL or identifier
            phases: List of phases to run (default: all standard phases)
            recon_context: ReconContext for LLM tool selection
            tool_runner: ToolRunner for registering phase-specific tools

        Returns:
            Dict mapping phase names to lists of AgentResults
        """
        if phases is None:
            phases = ["recon", "scan", "analyze", "report"]

        self._ensure_phase_tools()
        lifecycle_results: dict[str, list[AgentResult]] = {}

        for phase in phases:
            if self._cancelled:
                logger.info("Agent lifecycle: cancelled at phase %s", phase)
                break

            # Load phase-specific tools
            self.set_phase(phase)
            if tool_runner is not None:
                self.set_tool_runner(tool_runner)

            task_desc = self.PHASE_AGENTS.get(phase, {}).get("description", phase)
            logger.info(
                "Agent lifecycle: running phase '%s' — %s",
                phase,
                task_desc,
            )

            # Run the phase with history preserved across phases
            # (EngagementState provides the canonical cross-phase context;
            #  self.history carries the fallback context when state is absent.)
            phase_results = self.run(
                task=f"{phase}: {target}",
                recon_context=recon_context,
                _reset_history=False,
            )
            lifecycle_results[phase] = phase_results

            # Check if EngagementState signals terminal state
            if (
                _ff_enabled("ENGAGEMENT_STATE", default=False)
                and self.engagement_state is not None
                and hasattr(self.engagement_state, "is_complete")
                and self.engagement_state.is_complete()
            ):
                logger.info(
                    "Agent lifecycle: engagement %s is terminal — "
                    "stopping after phase %s",
                    self.engagement_id,
                    phase,
                )
                break

            # Log phase transition
            if phase != phases[-1]:
                try:
                    from streaming import emit_thinking

                    if self.engagement_id:
                        emit_thinking(
                            self.engagement_id,
                            f"Phase {phase} complete — transitioning to "
                            f"{phases[phases.index(phase) + 1]}...",
                        )
                except Exception as e:
                    logger.debug("Failed to emit phase transition thinking: %s", e)

        logger.info(
            "Agent lifecycle complete for %s — ran %d phases",
            self.engagement_id,
            len(lifecycle_results),
        )
        return lifecycle_results
