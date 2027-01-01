"""
Agent Session Store — In-memory state persistence for hybrid LLM planning.

Each assessment phase gets one session. Sessions live in-memory on the
Python MCP server (ephemeral per assessment). Long-term persistence is
via SQLite tool_execution_log — the session store is a performance
optimization, not a durability requirement.
"""

from __future__ import annotations

import copy
import logging
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from uuid import uuid4

logger = logging.getLogger(__name__)


@dataclass
class ToolExecution:
    """Record of a single tool execution within an agent session."""

    tool: str
    arguments: dict
    reasoning: str
    success: bool
    duration_ms: int
    finding_count: int
    summary: str
    # Non-secret identity label the action used, when one was named. This is
    # provenance metadata only; secret values are redacted before recording.
    identity: str = ""
    # Canonical tool_execution_log fields (D3).
    target: str = ""
    outcome_class: str = ""
    error: str = ""


@dataclass
class AgentSession:
    """State container for one assessment phase."""

    session_id: str
    target: str
    phase: str
    created_at: int
    tech_stack: list[str]
    last_accessed_at: int = 0
    tool_history: list[ToolExecution] = field(default_factory=list)
    observations: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    current_plan: list[str] | None = None
    plan_step: int = 0
    trigger: str | None = None
    # Shared iteration counter for TS/Python coordination (blocker 32)
    execution_iteration: int = 0
    # Engagement this phase belongs to. The driver passes it in `agent_init`;
    # without it the agent cannot load the persisted ReconContext (so the LLM
    # selection branch never reacts to recon) and cannot record decisions.
    engagement_id: str = ""
    # Who authored `current_plan`: "llm" or "deterministic". Overall provenance
    # for logs; the audit trail uses the per-step `plan_sources` instead, since
    # a plan can start with engine choices and end with deterministic ones.
    plan_source: str = ""
    # Per-step provenance, parallel to `current_plan`: "llm" for a tool the
    # engine chose, "deterministic" for one the fallback order supplied.
    plan_sources: list[str] = field(default_factory=list)
    # Per-step arguments, parallel to `current_plan` (Stage 5.1 item 2). A step
    # is (tool, arguments), so the choice's arguments reach the executor instead
    # of being discarded when the plan is reduced to tool names.
    plan_arguments: list[dict] = field(default_factory=list)
    # Action signatures already issued (signature -> tool) and how many times
    # each tool ran. Dedupe is by whole action, not by tool name, so a revisit
    # with different arguments is a different action (Stage 5.1 item 3).
    action_signatures: dict[str, str] = field(default_factory=dict)
    action_counts: dict[str, int] = field(default_factory=dict)
    # Tool names that actually executed, for required-coverage accounting.
    executed_tools: list[str] = field(default_factory=list)
    stop_requested: bool = False
    required_coverage: list[str] = field(default_factory=list)
    # Structured, engagement-keyed observations mirrored on the session so the
    # replan prompt can include discovered endpoints/parameters (Stage 5.1).
    structured_observations: list[dict] = field(default_factory=list)
    # 2.2 protocol: exactly one advancement owner. `agent_next` issues an
    # action (with a stable action_id); `agent_observe` only acknowledges it.
    # The last issued action is remembered so an observation for an unknown
    # or already-consumed action can be rejected instead of silently skipped.
    last_action_id: str = ""
    last_action_tool: str = ""
    action_counter: int = 0
    # Stage 3: the full response for the outstanding action, so a retried
    # `agent_next` returns the same action instead of consuming another plan
    # step. Runtime cache only — the journal is the durable record.
    last_action_payload: dict = field(default_factory=dict)
    # Stable logical execution identity for this session (survives restarts).
    continuity_id: str = ""
    # Plan identity of the plan currently being executed.
    plan_id: str = ""
    # Evidence-gated continuity packet from `agent_start`, already filtered by
    # the Phase 3 invalidation pass. Empty means no filtered packet was
    # available; it is not an invitation to reconstruct raw memory.
    memory_context: str = ""
    # Reference knowledge selected by the driver's planner for this phase.
    # Each entry is metadata plus a bounded document body. It is UNTRUSTED
    # reference material: it informs method choice and never grants tools,
    # scope or authorization.
    skills: list[dict] = field(default_factory=list)
    # Skill ids actually delivered, for provenance on plans and decision logs.
    skill_ids: list[str] = field(default_factory=list)
    # Tools the driver's registry considers eligible for this phase (beyond the
    # pre-resolved pipeline). Selection only: dispatch and authorization remain
    # on the driver/AEE side.
    selection_tools: list[dict] = field(default_factory=list)


class AgentSessionStore:
    """In-memory store for agent sessions keyed by session_id.

    Sessions are ephemeral — they live for the duration of one assessment
    phase and are discarded when the assessment completes.
    """

    # Class-level guard to prevent unbounded eviction-thread accumulation.
    # Each AgentSessionStore instance would otherwise spawn a new daemon
    # thread, which becomes a problem if multiple instances are created
    # (e.g. during test fixtures or if the MCP server singleton pattern
    # is bypassed). The thread is daemon=True so it won't prevent shutdown.
    _eviction_thread_started: bool = False

    def __init__(self) -> None:
        self._sessions: dict[str, AgentSession] = {}
        self._lock = threading.Lock()
        # Use 2-hour TTL to cover the maximum assessment phase duration (7200s).
        # Actively-used sessions are never evicted because every access method
        # bumps last_accessed_at.
        self._eviction_ttl = 7200  # 2 hours
        self._last_eviction = time.time()
        self._start_eviction_loop()

    def create(
        self,
        target: str,
        phase: str,
        tech_stack: list[str] | None = None,
        engagement_id: str | None = None,
    ) -> str:
        """Create a new agent session and return its session_id.

        Args:
            target: The target being assessed (URL, repo path, etc.).
            phase: The assessment phase (e.g. \"recon\", \"vuln-scan\").
            tech_stack: Technology stack detected for the target.
            engagement_id: Engagement this phase belongs to, so the persisted
                recon context can be loaded and decisions can be recorded.

        Returns:
            A unique session identifier (uuid4 hex string).
        """
        self._evict_expired()
        now = int(time.time())
        session_id = uuid4().hex
        with self._lock:
            self._sessions[session_id] = AgentSession(
                session_id=session_id,
                target=target,
                phase=phase,
                created_at=now,
                last_accessed_at=now,
                tech_stack=tech_stack or [],
                engagement_id=engagement_id or "",
            )
        return session_id

    def _touch(self, session: AgentSession) -> None:
        """Update the last_accessed_at timestamp on a session."""
        session.last_accessed_at = int(time.time())

    def _evict_expired(self) -> None:
        """Remove sessions that have exceeded the TTL.

        Uses last_accessed_at to determine expiry — actively-used sessions
        are never evicted mid-scan. Falls back to created_at if
        last_accessed_at is 0 (legacy sessions from prior runs).
        """
        now = time.time()
        if now - self._last_eviction < 300:  # only evict every 5 mins
            return
        self._last_eviction = now
        with self._lock:
            expired = [
                sid
                for sid, s in self._sessions.items()
                if (
                    s.last_accessed_at > 0
                    and now - s.last_accessed_at > self._eviction_ttl
                )
                or (
                    s.last_accessed_at == 0
                    and now - s.created_at > self._eviction_ttl
                )
            ]
            for sid in expired:
                del self._sessions[sid]

    def _start_eviction_loop(self) -> None:
        """Start the background eviction thread (singleton via class-level guard)."""
        if AgentSessionStore._eviction_thread_started:
            return
        AgentSessionStore._eviction_thread_started = True

        def _loop():
            while True:
                time.sleep(300)
                self._evict_expired()

        t = threading.Thread(target=_loop, daemon=True)
        t.start()

    def get(self, session_id: str) -> AgentSession:
        """Retrieve a copy of a session by ID.

        Returns a deep copy so callers cannot mutate the session's internal
        state (tool_history, findings, observations) outside the store lock.
        Use the dedicated mutation methods (add_execution, add_observation,
        etc.) to modify session state safely.

        Args:
            session_id: The session identifier.

        Returns:
            A copy of the AgentSession.

        Raises:
            ValueError: If the session does not exist.
        """
        with self._lock:
            if session_id not in self._sessions:
                raise ValueError(f"Session {session_id} not found")
            self._touch(self._sessions[session_id])
            return copy.deepcopy(self._sessions[session_id])

    def _get_and_touch(self, session_id: str) -> AgentSession:
        """Get the live session under lock and update last_accessed_at.

        Internal helper for mutation methods. Returns the live object
        (safe because the caller already holds the lock).
        """
        session = self._sessions.get(session_id)
        if session is None:
            raise ValueError(f"Session {session_id} not found")
        self._touch(session)
        return session

    def add_execution(self, session_id: str, execution: ToolExecution) -> None:
        """Record a tool execution in the session history.

        This is the single Python-side writer of ``tool_execution_log``. The
        TypeScript runtime writes the same canonical row shape through
        EngagementStore.recordToolExecution for TUI-native tools.

        Args:
            session_id: The session identifier.
            execution: The ToolExecution to append.

        Raises:
            ValueError: If the session does not exist.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.tool_history.append(execution)
            engagement_id = session.engagement_id
        self._persist_tool_execution(engagement_id, execution)

    def _persist_tool_execution(self, engagement_id: str, execution: ToolExecution) -> None:
        """Write one canonical row to the local SQLite tool_execution_log.

        Requires an engagement id: an unattributed execution cannot be tied to
        an engagement store, so it is not written. Persistence failures are
        logged, never hidden; telemetry must not fail the tool path.
        """
        engagement_id = (engagement_id or "").strip()
        tool_name = (execution.tool or "").strip()
        if not engagement_id or not tool_name:
            return
        target = str(execution.target or "")
        target_type = (
            "url"
            if target.lower().startswith(("http://", "https://"))
            else "ip"
            if target and all(part.isdigit() for part in target.split(".")) and target.count(".") == 3
            else "host"
            if target
            else "unknown"
        )
        outcome_class = str(
            execution.outcome_class
            or ("EXECUTION_COMPLETED" if execution.success else "EXECUTION_FAILED")
        )
        try:
            from database.sqlite_backend import _ensure_tables, local_db_path

            db_path = local_db_path()
            db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(db_path))
            try:
                _ensure_tables(conn)
                conn.execute(
                    """INSERT INTO tool_execution_log
                       (id, engagement_id, tool_name, target_type, capability,
                        succeeded, duration_ms, target, outcome_class, error, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        f"texec-{uuid4().hex}",
                        engagement_id,
                        tool_name[:200],
                        target_type,
                        "",
                        1 if execution.success else 0,
                        max(0, int(execution.duration_ms or 0)),
                        target[:500],
                        outcome_class[:100],
                        str(execution.error or "")[:1000],
                        int(time.time() * 1000),
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        except Exception as exc:  # noqa: BLE001 - logged, not silent
            logger.warning(
                "tool_execution_log write failed for session tool %s: %s", tool_name, exc
            )

    def add_observation(self, session_id: str, observation: str) -> None:
        """Add an LLM-readable observation summary to the session.

        Args:
            session_id: The session identifier.
            observation: Summary text of tool output.

        Raises:
            ValueError: If the session does not exist.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.observations.append(observation)

    def set_plan(
        self,
        session_id: str,
        plan: list[str],
        sources: list[str] | None = None,
        argument_map: list[dict] | None = None,
    ) -> None:
        """Set the current hybrid plan for the session and reset step counter.

        Args:
            session_id: The session identifier.
            plan: Ordered list of tool names to execute.
            sources: Per-step provenance parallel to ``plan`` ("llm" or
                "deterministic"). Defaults to deterministic for every step:
                an unlabelled plan must not read as engine-chosen.

        Raises:
            ValueError: If the session does not exist.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.current_plan = plan
            session.plan_sources = (
                list(sources) if sources else ["deterministic"] * len(plan)
            )
            session.plan_arguments = (
                [dict(argument_map[i]) if i < len(argument_map) else {} for i in range(len(plan))]
                if argument_map
                else [{} for _ in plan]
            )
            session.plan_step = 0

    def set_plan_provenance(self, session_id: str, source: str) -> None:
        """Record the plan's overall provenance: "llm" or "deterministic".

        Informational: the audit trail labels each step from `plan_sources`.
        This is for logs and callers that need a single-word summary of whether
        the engine contributed to the plan at all.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.plan_source = source

    def advance_plan(self, session_id: str) -> str | None:
        """Return the next tool name in the plan, or None if complete.

        When the plan is exhausted the caller should invoke the LLM to
        produce a new plan or mark the phase as done.

        Args:
            session_id: The session identifier.

        Returns:
            The next tool name, or None if all steps have been consumed.

        Raises:
            ValueError: If the session does not exist.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            if session.current_plan is not None and session.plan_step < len(
                session.current_plan
            ):
                tool = session.current_plan[session.plan_step]
                session.plan_step += 1
                return tool
        return None

    def advance_plan_with_source(self, session_id: str) -> tuple[str, str] | None:
        """Return the next tool and who chose it, or None if the plan is done.

        Prefer this over ``advance_plan`` when the caller must label the step in
        the audit trail: a plan can mix engine choices with deterministic ones,
        and only the step's own source answers "did the engine choose this?".

        Args:
            session_id: The session identifier.

        Returns:
            ``(tool_name, source)``, or None if all steps have been consumed.

        Raises:
            ValueError: If the session does not exist.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            if session.current_plan is not None and session.plan_step < len(
                session.current_plan
            ):
                index = session.plan_step
                tool = session.current_plan[index]
                source = (
                    session.plan_sources[index]
                    if index < len(session.plan_sources)
                    else "deterministic"
                )
                session.plan_step += 1
                return tool, source
        return None

    def advance_plan_entry(self, session_id: str) -> tuple[str, str, dict] | None:
        """Return the next ``(tool, source, arguments)``, or None if complete.

        Stage 5.1 item 2: the arguments chosen with the tool travel with it.
        A plan stored as names only yields an empty argument map, which the
        caller fills with the session target.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            if session.current_plan is not None and session.plan_step < len(
                session.current_plan
            ):
                index = session.plan_step
                tool = session.current_plan[index]
                source = (
                    session.plan_sources[index]
                    if index < len(session.plan_sources)
                    else "deterministic"
                )
                arguments = (
                    dict(session.plan_arguments[index])
                    if index < len(session.plan_arguments)
                    else {}
                )
                session.plan_step += 1
                return tool, source, arguments
        return None

    def record_action_signature(self, session_id: str, tool: str, signature: str) -> None:
        """Remember an issued action's signature and count the tool's runs."""
        with self._lock:
            session = self._get_and_touch(session_id)
            session.action_signatures[signature] = tool
            session.action_counts[tool] = session.action_counts.get(tool, 0) + 1

    def action_signatures(self, session_id: str) -> dict[str, str]:
        with self._lock:
            session = self._get_and_touch(session_id)
            return dict(session.action_signatures)

    def action_counts(self, session_id: str) -> dict[str, int]:
        with self._lock:
            session = self._get_and_touch(session_id)
            return dict(session.action_counts)

    def record_executed_tool(self, session_id: str, tool: str) -> None:
        with self._lock:
            session = self._get_and_touch(session_id)
            if tool and tool not in session.executed_tools:
                session.executed_tools.append(tool)

    def session_ids_for_engagement(self, engagement_id: str) -> list[str]:
        """Return session ids belonging to an engagement, for budget status."""
        if not engagement_id:
            return []
        with self._lock:
            return [
                session.session_id
                for session in self._sessions.values()
                if getattr(session, "engagement_id", "") == engagement_id
            ]

    def executions_for_engagement(self, engagement_id: str) -> list[ToolExecution]:
        """Return copies of tool executions for every session of an engagement.

        The worker's session ledger is the authoritative record of what hybrid
        actions actually ran; TypeScript checkpoints reconcile against this
        instead of assuming their dispatched count survived intact.
        """
        if not engagement_id:
            return []
        with self._lock:
            executions: list[ToolExecution] = []
            for session in self._sessions.values():
                if getattr(session, "engagement_id", "") == engagement_id:
                    executions.extend(copy.deepcopy(session.tool_history))
            return executions

    def set_required_coverage(self, session_id: str, required: list[str]) -> None:
        with self._lock:
            session = self._get_and_touch(session_id)
            session.required_coverage = [str(item) for item in (required or []) if str(item)]

    def merge_skills(self, session_id: str, skills: list[dict], limit: int = 5) -> list[str]:
        """Merge mid-phase rediscovered skills into the session, deduped by id.

        Returns the ids actually added. Existing documents are never replaced:
        a skill already delivered for this phase stays the document the phase
        started with.
        """
        added: list[str] = []
        with self._lock:
            session = self._get_and_touch(session_id)
            known = {str(item.get("id", "")) for item in session.skills}
            for skill in skills or []:
                skill_id = str(skill.get("id", ""))
                if not skill_id or skill_id in known:
                    continue
                if len(session.skills) >= limit:
                    break
                session.skills.append(copy.deepcopy(skill))
                known.add(skill_id)
                added.append(skill_id)
            session.skill_ids = [
                str(item.get("id", "")) for item in session.skills if item.get("id")
            ]
        return added

    def set_selection_tools(self, session_id: str, tools: list[dict]) -> None:
        """Record the driver-eligible tools this phase's worker may choose from.

        The list is advisory for *selection*: the driver still dispatches and
        authorizes every action, and an unknown tool name is rejected before
        dispatch.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.selection_tools = copy.deepcopy(tools or [])

    def set_skills(self, session_id: str, skills: list[dict]) -> None:
        """Attach planner-selected skill guidance to a session.

        The entries are reference data. Nothing here registers a tool or
        changes authorization; the planning code treats them as untrusted
        methodological material.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.skills = copy.deepcopy(skills or [])
            session.skill_ids = [
                str(item.get("id", "")) for item in session.skills if item.get("id")
            ]

    def set_stop_requested(self, session_id: str, requested: bool = True) -> None:
        with self._lock:
            session = self._get_and_touch(session_id)
            session.stop_requested = bool(requested)

    def add_structured_observations(self, session_id: str, observations: list[dict]) -> int:
        """Append structured observations to the session, deduplicated by value."""
        added = 0
        with self._lock:
            session = self._get_and_touch(session_id)
            existing = {
                (record.get("kind"), record.get("value"))
                for record in session.structured_observations
            }
            for record in observations or []:
                key = (record.get("kind"), record.get("value"))
                if key in existing:
                    continue
                session.structured_observations.append(dict(record))
                existing.add(key)
                added += 1
        return added

    def record_issued_action(
        self,
        session_id: str,
        tool: str,
        *,
        action_id: str = "",
        payload: dict | None = None,
    ) -> str:
        """Remember the action just issued by `agent_next` and return its id.

        The id is stable for the observation that follows: exactly one
        outstanding action exists per session, so a second `agent_next`
        without an intervening `agent_observe` replaces it and the older
        id becomes unknown.

        Stage 3: when a durable continuity session is present the caller passes
        the deterministic `action_id` (derived from continuity/plan/step) and the
        full response as `payload`, so a retried request can return the same
        action rather than issuing a different one.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.action_counter += 1
            issued = action_id or f"{session_id[:8]}-{session.action_counter:04d}"
            session.last_action_id = issued
            session.last_action_tool = tool
            session.last_action_payload = dict(payload or {})
            return issued

    def issued_action_payload(self, session_id: str) -> dict:
        """The outstanding action's full response, or {} when none is issued."""
        with self._lock:
            session = self._get_and_touch(session_id)
            return dict(session.last_action_payload)

    def set_last_issued_payload(self, session_id: str, payload: dict) -> None:
        with self._lock:
            session = self._get_and_touch(session_id)
            session.last_action_payload = dict(payload or {})

    def clear_issued_action(self, session_id: str) -> None:
        """Mark the outstanding action consumed after a durable acknowledgement."""
        with self._lock:
            session = self._get_and_touch(session_id)
            session.last_action_payload = {}

    def set_plan_position(self, session_id: str, index: int) -> int:
        """Restore the plan cursor after a restart (does not consume a step)."""
        with self._lock:
            session = self._get_and_touch(session_id)
            session.plan_step = max(0, min(int(index), len(session.current_plan or [])))
            return session.plan_step

    def set_continuity(self, session_id: str, continuity_id: str, plan_id: str = "") -> None:
        with self._lock:
            session = self._get_and_touch(session_id)
            session.continuity_id = continuity_id or ""
            if plan_id:
                session.plan_id = plan_id

    def set_memory_context(self, session_id: str, memory_context: str) -> None:
        """Attach the already-filtered continuity packet to one session."""
        with self._lock:
            session = self._get_and_touch(session_id)
            session.memory_context = str(memory_context or "")

    def validate_observed_action(
        self, session_id: str, action_id: str | None, tool: str | None
    ) -> str | None:
        """Return an error message when the observed action is unknown.

        `None` means the observation may be recorded. Callers without an
        `action_id` (pre-protocol drivers) are still accepted so the
        acknowledgement path stays backward compatible; once an id is
        issued, an explicit but mismatched id is rejected.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            if not action_id:
                return None
            if not session.last_action_id:
                return f"Unknown action '{action_id}': no action was issued for this session"
            if action_id != session.last_action_id:
                return (
                    f"Unknown action '{action_id}': expected outstanding "
                    f"action '{session.last_action_id}' (tool '{session.last_action_tool}')"
                )
            if tool and tool != session.last_action_tool:
                return (
                    f"Tool mismatch for action '{action_id}': observed '{tool}' "
                    f"but issued '{session.last_action_tool}'"
                )
            return None

    def add_finding(self, session_id: str, finding: dict) -> None:
        """Append a finding to the session's accumulated findings.

        Args:
            session_id: The session identifier.
            finding: A NormalizedFinding-compatible dict produced by a tool.

        Raises:
            ValueError: If the session does not exist.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.findings.append(finding)

    def increment_iteration(self, session_id: str) -> int:
        """Increment the shared TS/Python iteration counter.

        Returns the new iteration count after incrementing.
        Allows both TS and Python sides to track shared progress
        through the assessment phase (blocker 32).

        Args:
            session_id: The session identifier.

        Returns:
            The new iteration count.

        Raises:
            ValueError: If the session does not exist.
        """
        with self._lock:
            session = self._get_and_touch(session_id)
            session.execution_iteration += 1
            return session.execution_iteration

    def get_iteration(self, session_id: str) -> int:
        """Get the current shared iteration count without modifying it.

        Args:
            session_id: The session identifier.

        Returns:
            The current iteration count, or 0 if session not found.
        """
        session = self._sessions.get(session_id)
        if session is None:
            return 0
        with self._lock:
            self._touch(session)
            return session.execution_iteration

    def cancel(self, session_id: str) -> bool:
        """Signal a session to stop (blocker 38).

        Sets the ``_cancelled`` attribute on the session object so that
        the ReActAgent loop can check it on the next iteration and
        terminate gracefully.

        If the session does not exist, returns False (no-op).

        Args:
            session_id: The session to cancel.

        Returns:
            True if the session was found and cancelled, False otherwise.
        """
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return False
            object.__setattr__(session, '_cancelled', True)
            return True

    def set_ts_max_iterations(self, session_id: str, max_iterations: int) -> bool:
        """Set the TS-side max iterations limit on a session (blocker 32).

        The TypeScript executor communicates its ARGUS_HYBRID_MAX_ITERATIONS
        so the Python side can cap the iteration limit with min(). This is
        stored as ``ts_max_iterations`` on the session object.

        If the session does not exist, returns False (no-op).

        Args:
            session_id: The session to configure.
            max_iterations: The max iterations from the TS executor.

        Returns:
            True if the session was found and updated, False otherwise.
        """
        with self._lock:
            session = self._sessions.get(session_id)
            if session is None:
                return False
            object.__setattr__(session, 'ts_max_iterations', max_iterations)
            return True
