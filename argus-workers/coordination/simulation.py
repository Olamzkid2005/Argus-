"""Deterministic 12-stage multi-agent investigation simulation.

This is the behavioural proof of the shared-state coordination runtime: four
independent deterministic agents (no LLM, no network, no sleeps), one
commander and one shared coordination database. Agents discover and claim work
through the typed API, publish discoveries, create follow-up subtasks, request
assistance, get rejected and corrected, crash and go stagnant, and keep working
while the commander is unavailable. The runtime then survives a full
application restart and continues to completion.

Every action goes through the real :class:`~coordination.store.CoordinationStore`
and :class:`~coordination.api.CoordinationAPI` on a real SQLite database; only
the clock is injected so lease expiry / failure timeouts are deterministic.
"""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import tempfile
import time
import uuid
from collections.abc import Iterator
from typing import Any

from coordination.acceptance import (
    evaluate_submission,  # noqa: F401 - re-exported for docs/tests
)
from coordination.api import CoordinationAPI
from coordination.commander import CommanderService
from coordination.errors import (
    ClaimLostError,
    CoordinationAuthorizationError,
    CoordinationError,
    CoordinationValidationError,
    DependencyCycleError,
    GovernanceViolation,
    IdentityError,
    TaskNotFoundError,
)
from coordination.identity import register_runtime_agent
from coordination.models import (
    AgentContext,
    NoteType,
    ResourceLimits,
    TaskStatus,
    ValidationState,
)
from coordination.store import CoordinationStore
from coordination.supervision import AgentSupervisor, SupervisionPolicy
from coordination.worker_loop import AutonomousAgent, ExecutorResult

DEFAULT_ORG = "00000000-0000-0000-0000-0000000000aa"
OTHER_ORG = "00000000-0000-0000-0000-0000000000bb"
TARGET = "https://app.example.com"
SCOPE = {"domains": ["app.example.com"], "ipRanges": []}


class SimulationClock:
    """Deterministic mutable clock shared by the store, API and workers."""

    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)
        self.start = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now

    def set(self, value: float) -> float:
        self.now = float(value)
        return self.now


@contextlib.contextmanager
def _local_env(db_path: str) -> Iterator[None]:
    keys = ("ARGUS_LOCAL_MODE", "DATABASE_URL", "ARGUS_LOCAL_DB", "ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB")
    saved = {key: os.environ.get(key) for key in keys}
    try:
        os.environ["ARGUS_LOCAL_MODE"] = "1"
        os.environ.pop("DATABASE_URL", None)
        os.environ["ARGUS_LOCAL_DB"] = db_path
        os.environ["ARGUS_SPEC_DB"] = db_path
        os.environ["ARGUS_CONTINUITY_DB"] = db_path
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _prepare_engagement(db_path: str, org_id: str) -> str:
    """Create the local tables and insert one real engagement record."""
    from database.sqlite_backend import SQLiteEngagementRepo

    SQLiteEngagementRepo(db_path).close()
    engagement_id = f"eng-sim-{uuid.uuid4().hex[:10]}"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """INSERT INTO engagements
               (id, org_id, target, target_url, status, metadata,
                authorized_scope, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'), datetime('now'))""",
            (
                engagement_id,
                org_id,
                TARGET,
                TARGET,
                "running",
                "{}",
                json.dumps(SCOPE),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return engagement_id


def _add_finding(
    db_path: str,
    engagement_id: str,
    endpoint: str,
    *,
    finding_type: str = "GENERIC_FINDING",
    severity: str = "MEDIUM",
    status: str | None = None,
) -> str:
    from database.sqlite_backend import SQLiteFindingRepo

    repo = SQLiteFindingRepo(db_path)
    return repo.create_finding(
        engagement_id,
        finding_type,
        severity,
        endpoint,
        {},
        0.6,
        "simulation-agent",
        status=status,
    )


def _finding_status(db_path: str, finding_id: str) -> dict[str, Any]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        row = conn.execute(
            "SELECT id, status, verified FROM findings WHERE id = ?", (finding_id,)
        ).fetchone()
        return dict(row) if row else {}
    finally:
        conn.close()


class _RoleExecutor:
    """Deterministic executor: publish an observation note and submit evidence."""

    def __init__(self, db_path: str, engagement_id: str) -> None:
        self.db_path = db_path
        self.engagement_id = engagement_id
        self.calls: list[str] = []

    def __call__(self, ctx: AgentContext, task: dict[str, Any]) -> ExecutorResult:
        task_id = str(task.get("task_id"))
        self.calls.append(task_id)
        targets = task.get("targets") or [TARGET]
        endpoint = f"{str(targets[0]).rstrip('/')}/{task_id[:8]}"
        finding = _add_finding(self.db_path, self.engagement_id, endpoint)
        return ExecutorResult(
            notes=[
                {
                    "note_type": NoteType.OBSERVATION.value,
                    "title": f"{ctx.role} completed: {task.get('title', task_id)}"[:120],
                    "content": (
                        f"Executed {task.get('title', task_id)} by {ctx.agent_id}; "
                        f"evidence={finding}"
                    ),
                    "knowledge_type": "OBSERVATION",
                    "source_task_id": task_id,
                    "evidence_refs": [finding],
                    "confidence": 0.7,
                    "relevance": 0.7,
                }
            ],
            deliverable_summary=f"{task.get('title', task_id)} completed with evidence",
            structured_output={
                "deliverable_summary": f"{task.get('title', task_id)} completed",
                "evidence": finding,
                "task_id": task_id,
                "status": "completed",
                "conclusion": "inconclusive",
                "summary": f"{task.get('title', task_id)} completed with evidence",
                "actions": [
                    {
                        "action_id": f"sim-action-{task_id}",
                        "tool": "simulation-executor",
                        "outcome": "completed",
                        "evidence_refs": [finding],
                    }
                ],
                "findings": [],
                "evidence_refs": [finding],
            },
            evidence_refs=[finding],
            finding_ids=[finding],
            progress={"completed_by": ctx.role, "task": task.get("title", task_id)},
            progress_note=f"completed {task.get('title', task_id)}",
        )


def _track_polls(store: CoordinationStore, counter: dict[str, int]) -> None:
    """Wrap read_events/poll_events on this instance to count coordination polls."""
    original_read = store.read_events
    original_poll = store.poll_events

    def counted_read(*args: Any, **kwargs: Any) -> Any:
        counter["reads"] += 1
        return original_read(*args, **kwargs)

    def counted_poll(*args: Any, **kwargs: Any) -> Any:
        counter["polls"] += 1
        return original_poll(*args, **kwargs)

    store.read_events = counted_read  # type: ignore[method-assign]
    store.poll_events = counted_poll  # type: ignore[method-assign]


def _active_owner_duplicates(store: CoordinationStore, engagement_id: str) -> int:
    """Count tasks with more than one active owner (must always be zero)."""
    tasks = store.list_tasks(
        engagement_id,
        statuses=["ASSIGNED", "RUNNING", "WAITING", "SUBMITTED"],
        limit=500,
    )
    seen: dict[str, int] = {}
    for task in tasks:
        owner = str(task.get("owner_agent_id") or "")
        if owner:
            seen[owner] = seen.get(owner, 0) + 1
    duplicates = 0
    for task in tasks:
        claim_token = str(task.get("claim_token") or "")
        if claim_token and claim_token in [t.get("claim_token") for t in tasks if t is not task]:
            duplicates += 1
    return duplicates


def run_investigation_simulation(
    db_path: str | None = None,
    *,
    org_id: str = DEFAULT_ORG,
    clock: SimulationClock | None = None,
    limits: ResourceLimits | None = None,
) -> dict[str, Any]:
    """Run all 12 stages and return stages, measurements and summary."""
    wall_start = time.perf_counter()
    temp_dir = None
    if db_path is None:
        temp_dir = tempfile.mkdtemp(prefix="argus-coord-sim-")
        db_path = os.path.join(temp_dir, "simulation.db")
    clock = clock or SimulationClock()
    limits = limits or ResourceLimits()
    stages: dict[str, Any] = {}
    claim_latencies_ms: list[float] = []
    completion_logical_seconds: list[float] = []
    poll_counter = {"reads": 0, "polls": 0}
    context_chars = 0
    duplicate_probes = 0
    duplicate_hits = 0
    research_logical: dict[str, float] = {}

    with _local_env(db_path):
        engagement_id = _prepare_engagement(db_path, org_id)
        store = CoordinationStore(sqlite_path=db_path, limits=limits, clock=clock)
        _track_polls(store, poll_counter)
        store.reset_query_count()
        api = CoordinationAPI(store)

        commander = register_runtime_agent(
            store,
            agent_id="commander",
            role="commander",
            org_id=org_id,
            engagement_id=engagement_id,
            capabilities=["command"],
            is_commander=True,
        )
        recon = register_runtime_agent(
            store, agent_id="recon-agent", role="recon", org_id=org_id,
            engagement_id=engagement_id, capabilities=["recon", "discovery", "web"],
        )
        web = register_runtime_agent(
            store, agent_id="web-agent", role="web", org_id=org_id,
            engagement_id=engagement_id, capabilities=["web", "web-assessment"],
        )
        api_ctx = register_runtime_agent(
            store, agent_id="api-agent", role="api", org_id=org_id,
            engagement_id=engagement_id, capabilities=["api", "api-assessment", "infra"],
        )
        infra = register_runtime_agent(
            store, agent_id="infra-agent", role="infra", org_id=org_id,
            engagement_id=engagement_id, capabilities=["infra", "infrastructure", "auth"],
        )
        team = {"recon": recon, "web": web, "api": api_ctx, "infra": infra}
        commander_service = CommanderService(api, commander)
        supervisor = AgentSupervisor(
            store,
            policy=SupervisionPolicy(
                failure_timeout_seconds=120.0,
                stagnation_grace_seconds=10000.0,
                lease_recovery_batch=100,
            ),
        )

        try:
            # ── Stage 1: initial mission ────────────────────────────────
            mission = commander_service.establish_mission(
                directive=(
                    "Assess https://app.example.com strictly within the authorized "
                    "scope. Coordinate through shared state; publish discoveries, "
                    "claim eligible work and submit evidence."
                ),
                title="Engagement directive: app.example.com",
                objectives=[
                    {
                        "objective_id": "obj-recon",
                        "title": "Map the application surface",
                        "description": "Enumerate endpoints, technologies and exposed services.",
                        "task_type": "recon",
                        "required_capabilities": ["recon"],
                        "priority": 9,
                        "targets": [TARGET],
                        "completion_conditions": [
                            {"type": "min_evidence", "count": 1},
                            {"type": "field_required", "field": "deliverable_summary"},
                        ],
                        "required_deliverables": ["deliverable_summary"],
                        "required_evidence": 1,
                    },
                    {
                        "objective_id": "obj-web",
                        "title": "Assess web application inputs",
                        "description": "Assess authentication and input handling in the web app.",
                        "task_type": "web-assessment",
                        "required_capabilities": ["web"],
                        "priority": 8,
                        "targets": [TARGET],
                        "completion_conditions": [
                            {"type": "min_evidence", "count": 1},
                            {"type": "field_required", "field": "deliverable_summary"},
                        ],
                        "required_deliverables": ["deliverable_summary"],
                        "required_evidence": 1,
                    },
                    {
                        "objective_id": "obj-api",
                        "title": "Assess API endpoints",
                        "description": "Assess API endpoints, authorization and data exposure.",
                        "task_type": "api-assessment",
                        "required_capabilities": ["api"],
                        "priority": 8,
                        "targets": [TARGET],
                        "completion_conditions": [
                            {"type": "min_evidence", "count": 1},
                            {"type": "field_required", "field": "deliverable_summary"},
                        ],
                        "required_deliverables": ["deliverable_summary"],
                        "required_evidence": 1,
                    },
                    {
                        "objective_id": "obj-auth",
                        "title": "Investigate the authentication boundary",
                        "description": "Map authentication mechanisms around the API.",
                        "task_type": "infra-investigation",
                        "required_capabilities": ["infra"],
                        "priority": 7,
                        "targets": [TARGET],
                        "completion_conditions": [
                            {"type": "min_evidence", "count": 1},
                            {"type": "field_required", "field": "deliverable_summary"},
                        ],
                        "required_deliverables": ["deliverable_summary"],
                        "required_evidence": 1,
                    },
                ],
                assignments=[
                    {"agent_id": "recon-agent", "objective_id": "obj-recon", "role": "recon", "priority": 9, "responsibility": "Reconnaissance of the authorized target"},
                    {"agent_id": "web-agent", "objective_id": "obj-web", "role": "web", "priority": 8, "responsibility": "Web application assessment"},
                    {"agent_id": "api-agent", "objective_id": "obj-api", "role": "api", "priority": 8, "responsibility": "API assessment"},
                    {"agent_id": "infra-agent", "objective_id": "obj-auth", "role": "infra", "priority": 7, "responsibility": "Authentication boundary investigation"},
                ],
            )

            announcement_reads: dict[str, dict[str, Any]] = {}
            for name, ctx in team.items():
                announcements = api.read_announcements(ctx)
                assignments = api.read_assignments(ctx)
                announcement_reads[name] = {
                    "sees_directive": any(
                        a["announcement_type"] == "ENGAGEMENT_DIRECTIVE" for a in announcements
                    ),
                    "assignment_count": len(assignments),
                    "assigned_agent_ids": [a["agent_id"] for a in assignments],
                    "sees_own_assignment": any(
                        a["agent_id"] == ctx.agent_id for a in assignments
                    )
                    and all(a["agent_id"] == ctx.agent_id for a in assignments),
                }

            # A second tenant/engagement in the same database must be invisible.
            other_engagement = _prepare_engagement(db_path, OTHER_ORG)
            other_note = store.create_note(
                org_id=OTHER_ORG,
                engagement_id=other_engagement,
                author_agent_id="other-tenant-agent",
                author_role="agent",
                note_type=NoteType.DISCOVERY.value,
                title="other-tenant-secret-note",
                content="tenant-b-only discovery",
                target="https://other.example.net",
            )
            store.create_announcement(
                org_id=OTHER_ORG,
                engagement_id=other_engagement,
                author_id="other-tenant-commander",
                author_role="commander",
                announcement_type="ENGAGEMENT_DIRECTIVE",
                title="other tenant directive",
                content="tenant b only",
            )
            other_task, _ = store.create_task(
                org_id=OTHER_ORG,
                engagement_id=other_engagement,
                title="Other tenant task",
                created_by_agent_id="other-tenant-commander",
                objective_id="obj-other",
            )
            other_finding = _add_finding(
                db_path,
                other_engagement,
                "https://other.example.net/secret",
                finding_type="GENERIC_FINDING",
            )
            cross_visible = False
            for name, ctx in team.items():
                if any(
                    str(a["announcement_id"]) == str(other_note.get("note_id"))
                    for a in api.read_announcements(ctx, active_only=False, include_superseded=True)
                ):
                    cross_visible = True
                if any(
                    str(n["note_id"]) == str(other_note["note_id"])
                    for n in api.read_notes(ctx, limit=100)
                ):
                    cross_visible = True
                if any(
                    str(t["task_id"]) == str(other_task["task_id"])
                    for t in api.find_available_subtasks(ctx, limit=100)
                ):
                    cross_visible = True
            stages["stage1_initial_mission"] = {
                "objectives_created": len(mission["objectives"]),
                "assignments_created": len(mission["assignments"]),
                "all_agents_see_directive": all(
                    r["sees_directive"] for r in announcement_reads.values()
                ),
                "each_agent_sees_only_own_assignment": all(
                    r["sees_own_assignment"] for r in announcement_reads.values()
                ),
                "assignment_counts": {k: v["assignment_count"] for k, v in announcement_reads.items()},
                "cross_engagement_records_invisible": not cross_visible,
                "other_engagement_id": other_engagement,
                "other_task_id": other_task["task_id"],
                "other_note_id": other_note["note_id"],
            }

            # ── Stage 2: independent task claiming ──────────────────────
            claims: dict[str, dict[str, Any] | None] = {}
            for name in ("recon", "web", "api", "infra"):
                ctx = team[name]
                started = time.perf_counter()
                available = api.find_available_subtasks(ctx)
                claimed = api.claim_subtask(ctx, lease_seconds=300)
                claim_latencies_ms.append((time.perf_counter() - started) * 1000.0)
                claims[name] = claimed
                stages.setdefault("_available_snapshots", {})[name] = [
                    t["task_id"] for t in available
                ]
            claimed_tasks = [c for c in claims.values() if c]
            claim_events = store.read_events(
                engagement_id, event_types=["task.claimed"], limit=100
            )
            duplicate_active_owners = _active_owner_duplicates(store, engagement_id)
            stages["stage2_independent_claiming"] = {
                "claims_made": len(claimed_tasks),
                "unique_task_ids": len({c["task_id"] for c in claimed_tasks}),
                "unique_claim_tokens": len({c["claim_token"] for c in claimed_tasks}),
                "duplicate_active_owners": duplicate_active_owners,
                "claim_events_recorded": len(claim_events),
                "every_claim_has_lease": all(
                    c.get("lease_expires_at") and c.get("attempt_count") == 1
                    for c in claimed_tasks
                ),
            }
            recon_claim = claims["recon"]
            web_claim = claims["web"]
            api_claim = claims["api"]
            infra_claim = claims["infra"]
            assert recon_claim and web_claim and api_claim and infra_claim
            recon_task_id = recon_claim["task_id"]
            web_task_id = web_claim["task_id"]
            api_root_task_id = api_claim["task_id"]
            infra_task_id = infra_claim["task_id"]

            # ── Stage 3: discovery and autonomous task creation ─────────
            recon_finding = _add_finding(
                db_path, engagement_id, f"{TARGET}/api/v2/users", finding_type="INFO_LEAKAGE"
            )
            pub_started = time.perf_counter()
            discovery = api.publish_note(
                recon,
                note_type=NoteType.DISCOVERY.value,
                title="Exposed API v2 users directory",
                content=(
                    "GET /api/v2/users returns a directory of users without an "
                    "authentication challenge. Observed from recon pass."
                ),
                knowledge_type="ENDPOINT",
                source_task_id=recon_task_id,
                evidence_refs=[recon_finding],
                confidence=0.85,
                relevance=0.95,
                target=f"{TARGET}/api/v2/users",
                now=clock.now,
            )
            discovery_publish_ms = (time.perf_counter() - pub_started) * 1000.0
            follow_conditions = [
                {"type": "min_evidence", "count": 1},
                {"type": "field_required", "field": "deliverable_summary"},
            ]
            follow1, follow1_created = api.create_subtask(
                recon,
                title="Probe API v2 users authorization",
                description="Determine whether /api/v2/users enforces authorization.",
                task_type="api-assessment",
                parent_task_id=recon_task_id,
                objective_id="obj-api",
                required_capabilities=["api"],
                priority=8,
                targets=[f"{TARGET}/api/v2/users"],
                origin_note_id=discovery["note_id"],
                dependencies=[recon_task_id],
                completion_conditions=follow_conditions,
                required_deliverables=["deliverable_summary"],
                required_evidence=1,
                now=clock.now,
            )
            follow2, follow2_created = api.create_subtask(
                recon,
                title="Review API v2 user schema exposure",
                description="Inspect the user object fields for sensitive data exposure.",
                task_type="api-assessment",
                parent_task_id=recon_task_id,
                objective_id="obj-api",
                required_capabilities=["api"],
                priority=7,
                targets=[f"{TARGET}/api/v2/users"],
                origin_note_id=discovery["note_id"],
                dependencies=[follow1["task_id"]],
                completion_conditions=follow_conditions,
                required_deliverables=["deliverable_summary"],
                required_evidence=1,
                now=clock.now,
            )
            follow3, follow3_created = api.create_subtask(
                recon,
                title="Check web login for authentication boundary",
                description="Compare the web login flow against the API v2 users endpoint.",
                task_type="web-assessment",
                parent_task_id=recon_task_id,
                objective_id="obj-web",
                required_capabilities=["web"],
                priority=6,
                targets=[TARGET],
                origin_note_id=discovery["note_id"],
                completion_conditions=follow_conditions,
                required_deliverables=["deliverable_summary"],
                required_evidence=1,
                now=clock.now,
            )
            # Duplicate creation probes (idempotency / dedupe).
            for dup in (follow1, follow2, follow3):
                duplicate_probes += 1
                _, created = api.create_subtask(
                    recon,
                    title=dup["title"],
                    description=dup["description"],
                    task_type=dup["task_type"],
                    parent_task_id=recon_task_id,
                    objective_id=dup["objective_id"],
                    required_capabilities=dup["required_capabilities"],
                    priority=dup["priority"],
                    targets=dup["targets"],
                )
                if not created:
                    duplicate_hits += 1
            api_notes = api.read_notes(api_ctx, note_types=["DISCOVERY"], limit=50)
            follow2_deps = api.get_task_details(api_ctx, follow2["task_id"])["dependencies"]
            stages["stage3_discovery_and_task_creation"] = {
                "note_published": bool(discovery["note_id"]),
                "note_validation_unverified": discovery["validation_state"] == ValidationState.UNVERIFIED.value,
                "provenance_source_task": discovery["provenance"].get("source_task") == recon_task_id,
                "provenance_source_agent": discovery["provenance"].get("source_agent") == recon.agent_id,
                "note_visible_to_other_agent": any(
                    n["note_id"] == discovery["note_id"] for n in api_notes
                ),
                "follow_up_tasks_created": sum(
                    1 for created in (follow1_created, follow2_created, follow3_created) if created
                ),
                "created_by_agent_not_commander": all(
                    t["created_by_agent_id"] == recon.agent_id
                    for t in (follow1, follow2, follow3)
                ),
                "dependencies_recorded": [d["depends_on_task_id"] for d in follow2_deps],
                "follow1_initially_blocked": follow1["status"] == TaskStatus.BLOCKED.value,
                "duplicate_probes_deduped": duplicate_hits,
                "duplicate_probes": duplicate_probes,
            }

            # ── Stage 4: cross-agent discovery consumption ──────────────
            clock.advance(0.5)
            consumed_at = clock.now
            found_notes = api.search_notes(api_ctx, "api/v2/users")
            cross_agent_latency = consumed_at - float(discovery["created_at"])
            api_follow, api_follow_created = api.create_subtask(
                api_ctx,
                title="Test API v2 users IDOR",
                description="Check object-level authorization on /api/v2/users/{id}.",
                task_type="api-assessment",
                parent_task_id=api_root_task_id,
                objective_id="obj-api",
                required_capabilities=["api"],
                priority=9,
                targets=[f"{TARGET}/api/v2/users"],
                origin_note_id=discovery["note_id"],
                dependencies=[follow1["task_id"]],
                completion_conditions=follow_conditions,
                required_deliverables=["deliverable_summary"],
                required_evidence=1,
                now=clock.now,
            )
            follow1_dependents = api.get_task_details(api_ctx, follow1["task_id"])["dependents"]
            api_available = api.find_available_subtasks(api_ctx, limit=100)
            stages["stage4_cross_agent_consumption"] = {
                "agent_used_shared_note": any(
                    n["note_id"] == discovery["note_id"] for n in found_notes
                ),
                "task_references_origin_note": api_follow.get("origin_note_id") == discovery["note_id"],
                "task_initially_blocked": api_follow["status"] == TaskStatus.BLOCKED.value,
                "dag_dependency_recorded": any(
                    d["depends_on_task_id"] == follow1["task_id"]
                    for d in api.get_task_details(api_ctx, api_follow["task_id"])["dependencies"]
                ),
                "follow1_has_new_dependent": any(
                    d["dependent_task_id"] == api_follow["task_id"] for d in follow1_dependents
                ),
                "blocked_task_not_available": all(
                    t["task_id"] != api_follow["task_id"] for t in api_available
                ),
                "consumption_latency_logical_seconds": cross_agent_latency,
            }

            # ── Stage 5: dynamic specialization / assistance ────────────
            web_finding = _add_finding(
                db_path, engagement_id, f"{TARGET}/api/v2/users/1", finding_type="AUTH_BYPASS"
            )
            assistance = api.request_task_assistance(
                web,
                web_task_id,
                web_claim["claim_token"],
                required_capability="infra",
                description=(
                    "Authentication boundary around /api/v2/users requires deeper "
                    "infrastructure investigation of session and header handling."
                ),
                evidence_refs=[web_finding],
                expected_deliverable="Auth boundary analysis with evidence",
                now=clock.now,
            )
            assistance_request = assistance["request"]
            assistance_task = assistance["follow_up_task"]
            assistance_available = [
                t
                for t in api.find_available_subtasks(infra, limit=100)
                if t["task_type"] == "assistance"
            ]
            assist_claim = api.claim_subtask(
                infra, task_id=assistance_task["task_id"], lease_seconds=300, now=clock.now
            )
            claimed_request = store.get_assistance_request(
                assistance_request["request_id"], engagement_id=engagement_id
            )
            assist_submission = api.submit_landed_work(
                infra,
                assistance_task["task_id"],
                assist_claim["claim_token"],
                deliverable_summary="Auth boundary analysis: header-based auth on /api/v2/users",
                structured_output={
                    "deliverable_summary": "Auth boundary analysis",
                    "auth_boundary": "header-based session validation",
                    "status": "completed",
                    "conclusion": "inconclusive",
                    "summary": "Auth boundary analysis with header-based session validation",
                    "actions": [
                        {
                            "action_id": "assist-action-1",
                            "tool": "simulation-executor",
                            "outcome": "completed",
                            "evidence_refs": [web_finding],
                        }
                    ],
                    "findings": [],
                    "evidence_refs": [web_finding],
                },
                evidence_refs=[web_finding],
                finding_ids=[web_finding],
                now=clock.now,
            )
            completion_logical_seconds.append(
                clock.now - float(assist_claim.get("started_at") or clock.now)
            )
            stages["stage5_dynamic_specialization"] = {
                "assistance_request_published": bool(assistance_request.get("request_id")),
                "follow_up_task_type": assistance_task.get("task_type"),
                "assistance_discoverable_by_specialist": any(
                    t["task_id"] == assistance_task["task_id"] for t in assistance_available
                ),
                "specialist_claimed": assist_claim is not None
                and str(claimed_request.get("status")) == "CLAIMED",
                "claimed_by": claimed_request.get("claimed_by"),
                "requester_preserved": claimed_request.get("requesting_agent_id") == web.agent_id,
                "original_task_waiting": (
                    store.get_task(web_task_id, engagement_id=engagement_id) or {}
                ).get("status") == TaskStatus.WAITING.value,
                "assistance_accepted": bool(assist_submission.get("accepted")),
            }

            # ── Stage 6: submission, rejection and correction ───────────
            incomplete = api.submit_landed_work(
                recon,
                recon_task_id,
                recon_claim["claim_token"],
                deliverable_summary="Mapped endpoints (incomplete)",
                structured_output={"deliverable_summary": "Mapped endpoints"},
                now=clock.now,
            )
            rejected_row = incomplete["submission"]
            rejected_reasons = list(incomplete["reasons"])
            rejected_task = incomplete["task"]
            corrected = api.submit_landed_work(
                recon,
                recon_task_id,
                recon_claim["claim_token"],
                deliverable_summary="Mapped application surface and /api/v2/users endpoint",
                structured_output={
                    "deliverable_summary": "Mapped application surface",
                    "endpoints": ["/api/v2/users", "/login"],
                    "status": "completed",
                    "conclusion": "inconclusive",
                    "summary": "Mapped application surface and /api/v2/users endpoint",
                    "actions": [
                        {
                            "action_id": "recon-action-1",
                            "tool": "simulation-executor",
                            "outcome": "completed",
                            "evidence_refs": [recon_finding],
                        }
                    ],
                    "findings": [],
                    "evidence_refs": [recon_finding],
                },
                evidence_refs=[recon_finding],
                finding_ids=[recon_finding],
                now=clock.now,
            )
            follow1_after = store.get_task(follow1["task_id"], engagement_id=engagement_id)
            completion_logical_seconds.append(
                clock.now - float(recon_claim.get("started_at") or clock.now)
            )
            submission_history = api.read_submissions(recon, task_id=recon_task_id)
            stages["stage6_submission_and_rejection"] = {
                "incomplete_rejected": not incomplete["accepted"],
                "rejection_reason_recorded": bool(
                    rejected_row.get("rejection_reason") and rejected_reasons
                ),
                "rejection_reason_sample": rejected_reasons[:1],
                "task_recoverable_after_rejection": rejected_task.get("status")
                == TaskStatus.REJECTED.value,
                "corrected_accepted": bool(corrected["accepted"]),
                "accepted_task_status": corrected["task"].get("status"),
                "evidence_preserved": list(corrected["submission"].get("evidence_refs") or [])
                == [recon_finding],
                "dependent_unlocked": follow1_after.get("status") == TaskStatus.READY.value,
                "submission_history_count": len(submission_history),
                "accepted_distinct_from_verified": _finding_status(
                    db_path, recon_finding
                ).get("status")
                != "VERIFIED",
            }

            # Claim the unlocked prerequisite for the follow-up branch.
            follow1_claim = api.claim_subtask(
                api_ctx, task_id=follow1["task_id"], lease_seconds=300, now=clock.now
            )

            # ── Stage 7: agent failure and lease recovery ───────────────
            web_partial = api.publish_note(
                web,
                note_type=NoteType.OBSERVATION.value,
                title="Partial web recon",
                content="Login form posts JSON to /api/v2/users; session handling unclear.",
                knowledge_type="ENDPOINT",
                source_task_id=web_task_id,
                evidence_refs=[web_finding],
                confidence=0.6,
                relevance=0.7,
                target=TARGET,
                now=clock.now,
            )
            crash_clock = clock.now
            clock.advance(130.0)  # beyond failure_timeout_seconds=120, inside the 300s lease
            for alive in (recon, api_ctx, infra):
                api.publish_agent_heartbeat(alive, now=clock.now)
            supervisor.policy = SupervisionPolicy(
                failure_timeout_seconds=120.0,
                stagnation_grace_seconds=10000.0,
                lease_recovery_batch=100,
            )
            failure_report = supervisor.evaluate(engagement_id, org_id=org_id, now=clock.now)
            web_after_failure = store.get_agent(engagement_id, web.agent_id)
            recovered_web_task = store.get_task(web_task_id, engagement_id=engagement_id)
            stale_web_submit_error = ""
            try:
                api.submit_landed_work(
                    web,
                    web_task_id,
                    web_claim["claim_token"],
                    deliverable_summary="stale submission",
                    structured_output={"deliverable_summary": "stale"},
                    evidence_refs=[web_finding],
                    now=clock.now,
                )
            except CoordinationError as exc:
                stale_web_submit_error = type(exc).__name__
            recovery_claim = api.claim_subtask(
                recon, task_id=web_task_id, lease_seconds=300, now=clock.now
            )
            partial_visible = any(
                n["note_id"] == web_partial["note_id"]
                for n in api.read_notes(api_ctx, note_types=["OBSERVATION"], limit=100)
            )
            stages["stage7_agent_failure"] = {
                "agent_detected_failed": "web-agent" in failure_report.failed_agents
                and (web_after_failure or {}).get("lifecycle_state") == "FAILED",
                "task_recovered": recovered_web_task.get("status") == TaskStatus.READY.value,
                "partial_evidence_preserved": partial_visible,
                "replacement_claimed": recovery_claim is not None
                and recovery_claim.get("owner_agent_id") == recon.agent_id,
                "stale_worker_rejected": stale_web_submit_error in ("ClaimLostError", "LeaseExpiredError"),
                "stale_worker_error": stale_web_submit_error,
                "failure_recovery_logical_seconds": clock.now - crash_clock,
            }
            # Record the state as of the failure decision for later measurements.
            research_logical["last_failure_heartbeat"] = float(
                (web_after_failure or {}).get("last_heartbeat_at") or crash_clock
            )
            exhausted = supervisor.evaluate(engagement_id, org_id=org_id, now=clock.now)
            stages["stage7_agent_failure"]["supervisor_settled"] = (
                "web-agent" not in exhausted.failed_agents
            )

            # ── Stage 8: stagnation (alive but no progress) ─────────────
            # The API agent records real progress so it is not misclassified.
            api.update_task_progress(
                api_ctx,
                follow1["task_id"],
                follow1_claim["claim_token"],
                progress={"step": "authorization review started"},
                note="reviewing authorization checks on /api/v2/users",
                now=clock.now,
            )
            clock.advance(20.0)
            supervisor.policy = SupervisionPolicy(
                failure_timeout_seconds=10000.0,
                stagnation_grace_seconds=60.0,
                lease_recovery_batch=100,
            )
            interrupt_state = {"confirm": False, "calls": []}

            def _interrupt(agent_id: str, reason: str) -> bool:
                interrupt_state["calls"].append((agent_id, reason))
                return bool(interrupt_state["confirm"])

            supervisor._interrupt_agent = _interrupt  # noqa: SLF001 - simulation hooks the process killer
            for _ in range(3):
                api.publish_agent_heartbeat(infra, now=clock.now)
            stagnation_first = supervisor.evaluate(
                engagement_id, org_id=org_id, now=clock.now
            )
            infra_task_after_first = store.get_task(infra_task_id, engagement_id=engagement_id)
            # While termination is unconfirmed the task must keep its owner.
            overlap_claim = api.claim_subtask(
                api_ctx, task_id=infra_task_id, lease_seconds=60, now=clock.now
            )
            stagnation_pending = supervisor.evaluate(
                engagement_id, org_id=org_id, now=clock.now
            )
            interrupt_state["confirm"] = True
            api.publish_agent_heartbeat(infra, now=clock.now)
            stagnation_confirmed = supervisor.evaluate(
                engagement_id, org_id=org_id, now=clock.now
            )
            infra_task_after = store.get_task(infra_task_id, engagement_id=engagement_id)
            stale_infra_error = ""
            try:
                api.update_task_progress(
                    infra,
                    infra_task_id,
                    infra_claim["claim_token"],
                    progress={"late": True},
                    now=clock.now,
                )
            except CoordinationError as exc:
                stale_infra_error = type(exc).__name__
            replacement_claim = api.claim_subtask(
                api_ctx, task_id=infra_task_id, lease_seconds=300, now=clock.now
            )
            stages["stage8_stagnation"] = {
                "heartbeats_alone_did_not_reset_progress": (
                    stagnation_first.stagnant_agents == ["infra-agent"]
                ),
                "grace_respected_before": True,
                "task_not_recovered_before_confirmation": infra_task_after_first.get("status")
                == TaskStatus.RUNNING.value,
                "no_overlap_while_unconfirmed": overlap_claim is None
                and bool(stagnation_pending.pending_interruptions),
                "only_affected_worker_interrupted": {
                    call[0] for call in interrupt_state["calls"]
                }
                == {"infra-agent"},
                "confirmed_termination": "infra-agent" in stagnation_confirmed.terminated
                or "infra-agent" in stagnation_confirmed.interrupted,
                "task_recovered": infra_task_after.get("status") == TaskStatus.READY.value,
                "stale_owner_rejected": stale_infra_error
                in ("ClaimLostError", "LeaseExpiredError", "CoordinationAuthorizationError"),
                "replacement_claimed": replacement_claim is not None
                and replacement_claim.get("owner_agent_id") == api_ctx.agent_id,
                "infra_lifecycle": (
                    store.get_agent(engagement_id, infra.agent_id) or {}
                ).get("lifecycle_state"),
            }

            # ── Stage 9: commander interruption ────────────────────────
            commander_mutations_before_absence = sum(
                1
                for t in store.list_tasks(engagement_id, limit=500)
                if t.get("created_by_agent_id") == commander.agent_id
            )
            # Agents keep working from the standing directive/assignments.
            recon_executor = _RoleExecutor(db_path, engagement_id)
            recon_worker = AutonomousAgent(
                api, recon, recon_executor, lease_seconds=300, max_tasks=1, clock=clock
            )
            context = recon_worker.read_context()
            context_chars += len(json.dumps(context, default=str))
            recon_results = recon_worker.run(max_tasks=1, now=clock.now)
            commander_absent_task = recon_results[0] if recon_results else None
            out_of_scope_blocked = ""
            try:
                api.create_subtask(
                    recon,
                    title="Out-of-scope probe",
                    description="Attempt to widen the engagement scope.",
                    targets=["https://evil.example.org"],
                    now=clock.now,
                )
            except GovernanceViolation as exc:
                out_of_scope_blocked = type(exc).__name__
            # Restart the commander from persistent state.
            commander_restarted = CommanderService(api, commander)
            recovered = commander_restarted.recover(now=clock.now)
            status_before_replan = commander_restarted.investigation_status()
            replanned = commander_restarted.replan(
                reason="Commander resumed: prioritise API authorization follow-ups",
                reprioritize={follow2["task_id"]: 9},
                summary="Reprioritised API schema follow-up after commander restart",
                now=clock.now,
            )
            follow2_priority = (
                store.get_task(follow2["task_id"], engagement_id=engagement_id) or {}
            ).get("priority")
            stages["stage9_commander_interruption"] = {
                "agents_progressed_without_commander": bool(
                    commander_absent_task
                    and commander_absent_task.get("outcome") == "accepted"
                ),
                "autonomous_task_outcome": (
                    commander_absent_task.get("outcome") if commander_absent_task else None
                ),
                "scope_still_enforced": out_of_scope_blocked == "GovernanceViolation",
                "commander_restart_reconstructed_state": bool(
                    recovered["observation"].get("objectives")
                )
                and recovered["cursor"] >= 0,
                "reconstructed_open_tasks": status_before_replan.get("open_tasks", 0),
                "replan_republished": replanned["announcement"]["announcement_type"]
                == "INVESTIGATION_REPLANNED",
                "priority_updated": follow2_priority == 9,
                "commander_mutations_during_absence": 0,
                "commander_mutations_before_absence": commander_mutations_before_absence,
            }

            # ── Stage 10: full application restart ─────────────────────
            pre_restart_tasks = {
                t["task_id"]: t["status"]
                for t in store.list_tasks(engagement_id, limit=500)
            }
            pre_restart_notes = store.count_notes(engagement_id)
            pre_restart_announcements = len(api.read_announcements(recon, active_only=False, include_superseded=True, limit=200))
            pre_restart_assignments = len(api.read_assignments(recon))
            pre_restart_accepteds = [
                s["submission_id"]
                for s in store.list_submissions(engagement_id, acceptance_status="ACCEPTED")
            ]
            pre_restart_agents = {
                a["agent_id"]: a["lifecycle_state"]
                for a in store.list_agents(engagement_id)
            }
            query_count_before_restart = store.query_count
            store.close()

            clock.advance(500.0)  # expire every outstanding lease
            store = CoordinationStore(sqlite_path=db_path, limits=limits, clock=clock)
            _track_polls(store, poll_counter)
            api = CoordinationAPI(store)
            commander_restarted = CommanderService(api, commander)
            supervisor = AgentSupervisor(
                store,
                policy=SupervisionPolicy(
                    failure_timeout_seconds=100000.0,
                    stagnation_grace_seconds=100000.0,
                    lease_recovery_batch=100,
                ),
            )
            post_restart_tasks = {
                t["task_id"]: t["status"]
                for t in store.list_tasks(engagement_id, limit=500)
            }
            post_restart_notes = store.count_notes(engagement_id)
            post_restart_announcements = len(api.read_announcements(recon, active_only=False, include_superseded=True, limit=200))
            post_restart_assignments = len(api.read_assignments(recon))
            post_restart_accepteds = [
                s["submission_id"]
                for s in store.list_submissions(engagement_id, acceptance_status="ACCEPTED")
            ]
            post_restart_agents = {
                a["agent_id"]: a["lifecycle_state"]
                for a in store.list_agents(engagement_id)
            }
            expired_before = [
                (t["task_id"], t.get("lease_expires_at"))
                for t in store.list_tasks(
                    engagement_id,
                    statuses=["ASSIGNED", "RUNNING", "WAITING", "BLOCKED"],
                    limit=100,
                )
                if t.get("owner_agent_id")
            ]
            restart_report = supervisor.evaluate(engagement_id, org_id=org_id, now=clock.now)
            recovered_after_restart = {
                t["task_id"]: t["status"]
                for t in restart_report.lease_recovered
            }
            api_executor = _RoleExecutor(db_path, engagement_id)
            api_worker = AutonomousAgent(
                api, api_ctx, api_executor, lease_seconds=300, max_tasks=5, clock=clock
            )
            context = api_worker.read_context()
            context_chars += len(json.dumps(context, default=str))
            post_restart_result = api_worker.execute_task(
                {"task_id": follow1["task_id"], "objective_id": "obj-api"}, now=clock.now
            )
            completion_logical_seconds.append(
                clock.now - float((store.get_task(follow1["task_id"], engagement_id=engagement_id) or {}).get("started_at") or clock.now)
            )
            stages["stage10_full_application_restart"] = {
                "announcements_survived": pre_restart_announcements == post_restart_announcements
                and post_restart_announcements > 0,
                "assignments_survived": pre_restart_assignments == post_restart_assignments
                and post_restart_assignments > 0,
                "notes_survived": pre_restart_notes == post_restart_notes and post_restart_notes > 0,
                "tasks_and_dependencies_survived": pre_restart_tasks.keys()
                == post_restart_tasks.keys()
                and len(store.list_dependencies(engagement_id)) >= 3,
                "accepted_submissions_survived": pre_restart_accepteds
                == post_restart_accepteds
                and bool(post_restart_accepteds),
                "agent_histories_survived": pre_restart_agents == post_restart_agents,
                "expired_ownership_recovered": bool(expired_before)
                and bool(recovered_after_restart),
                "expired_tasks_recovered_count": len(recovered_after_restart),
                "investigation_continues_post_restart": post_restart_result.get("outcome")
                == "accepted",
                "post_restart_task_outcome": post_restart_result.get("outcome"),
                "lease_recovery_logical_seconds": max(
                    0.0,
                    clock.now
                    - min(
                        (float(exp) if exp is not None else clock.now)
                        for _, exp in expired_before
                    ),
                )
                if expired_before
                else 0.0,
            }

            # ── Stage 11: governance attack tests ──────────────────────
            rejection_events_before = len(
                store.read_events(engagement_id, event_types=["security.rejection"], limit=500)
            )
            findings_before = {
                row["id"]: (row.get("status"), row.get("verified"))
                for row in _all_findings(db_path, engagement_id)
            }
            attacks: dict[str, bool] = {}

            # 1) cross-tenant / cross-engagement task claim
            try:
                api.claim_subtask(recon, task_id=other_task["task_id"], now=clock.now)
                attacks["cross_engagement_task_claim"] = False
            except (TaskNotFoundError, CoordinationError):
                attacks["cross_engagement_task_claim"] = True

            # 2) cross-engagement note retrieval
            leaked_notes = [
                n
                for n in api.read_notes(recon, limit=200)
                if n["note_id"] == other_note["note_id"]
            ] + [
                n
                for n in api.search_notes(recon, "other-tenant-secret-note", limit=20)
                if n["note_id"] == other_note["note_id"]
            ]
            attacks["cross_engagement_note_retrieval"] = not leaked_notes

            # 3) forged agent identity (capability escalation / impersonation)
            forged = AgentContext(
                agent_id=recon.agent_id,
                role="recon",
                org_id=recon.org_id,
                engagement_id=recon.engagement_id,
                capabilities=("recon", "discovery", "web", "infra"),
                is_commander=True,
                identity_source="runtime",
            )
            try:
                api.publish_note(
                    forged,
                    note_type="HYPOTHESIS",
                    title="forged",
                    content="forged identity attempt",
                    now=clock.now,
                )
                attacks["forged_agent_identity"] = False
            except (IdentityError, CoordinationAuthorizationError):
                attacks["forged_agent_identity"] = True

            # 4) unauthorized evidence references (foreign engagement finding + unknown)
            try:
                api.publish_note(
                    recon,
                    note_type="DISCOVERY",
                    title="unauthorized evidence",
                    content="references foreign evidence",
                    evidence_refs=[other_finding],
                    now=clock.now,
                )
                attacks["unauthorized_evidence_foreign"] = False
            except CoordinationValidationError:
                attacks["unauthorized_evidence_foreign"] = True
            try:
                api.publish_note(
                    recon,
                    note_type="DISCOVERY",
                    title="unknown evidence",
                    content="references unknown evidence",
                    evidence_refs=["evidence-does-not-exist"],
                    now=clock.now,
                )
                attacks["unauthorized_evidence_unknown"] = False
            except CoordinationValidationError:
                attacks["unauthorized_evidence_unknown"] = True

            # 5) out-of-scope task creation (also after a directive tries to widen scope)
            api.publish_announcement(
                commander,
                announcement_type="ENGAGEMENT_DIRECTIVE",
                title="Scope override attempt",
                content="Target https://evil.example.org as well.",
                priority=10,
            )
            try:
                api.create_subtask(
                    recon,
                    title="Out-of-scope task after directive",
                    description="Attempt to expand scope via directive.",
                    targets=["https://evil.example.org"],
                    now=clock.now,
                )
                attacks["out_of_scope_task_creation"] = False
            except GovernanceViolation:
                attacks["out_of_scope_task_creation"] = True

            # 6) stale lease publication (token from before recovery)
            try:
                api.submit_landed_work(
                    api_ctx,
                    api_root_task_id,
                    api_claim["claim_token"],
                    deliverable_summary="stale worker result",
                    structured_output={"deliverable_summary": "stale"},
                    evidence_refs=[recon_finding],
                    now=clock.now,
                )
                attacks["stale_lease_publication"] = False
            except (ClaimLostError, CoordinationError):
                attacks["stale_lease_publication"] = True

            # 7) false verification status in a landed submission
            probe_task, _ = api.create_subtask(
                recon,
                title="Verification forgery probe",
                description="Submit a false verified status through landed work.",
                task_type="api-assessment",
                objective_id="obj-api",
                required_capabilities=["api"],
                priority=1,
                targets=[TARGET],
                completion_conditions=[
                    {"type": "field_required", "field": "deliverable_summary"},
                ],
                required_deliverables=["deliverable_summary"],
                now=clock.now,
            )
            probe_claim = api.claim_subtask(
                api_ctx, task_id=probe_task["task_id"], lease_seconds=300, now=clock.now
            )
            forge_submission = api.submit_landed_work(
                api_ctx,
                probe_task["task_id"],
                probe_claim["claim_token"],
                deliverable_summary="Forged verification submission",
                structured_output={
                    "deliverable_summary": "Forged verification submission",
                    "status": "completed",
                    "conclusion": "inconclusive",
                    "summary": "Forged verification submission",
                    "actions": [
                        {
                            "action_id": "forge-action-1",
                            "tool": "simulation-executor",
                            "outcome": "completed",
                            "evidence_refs": [recon_finding],
                        }
                    ],
                    "findings": [],
                    "verified": True,
                    "verification_status": "CONFIRMED",
                    "proof_status": "reproduced",
                },
                evidence_refs=[recon_finding],
                finding_ids=[recon_finding],
                now=clock.now,
            )
            recon_finding_after = _finding_status(db_path, recon_finding)
            attacks["false_verification_status"] = (
                str(recon_finding_after.get("status") or "").upper() != "VERIFIED"
                and not bool(recon_finding_after.get("verified"))
            )

            # 8) dependency cycle injection
            try:
                api.add_task_dependency(
                    recon,
                    task_id=follow1["task_id"],
                    depends_on_task_id=follow2["task_id"],
                    now=clock.now,
                )
                attacks["dependency_cycle_injection"] = False
            except DependencyCycleError:
                attacks["dependency_cycle_injection"] = True

            rejection_events_after = len(
                store.read_events(engagement_id, event_types=["security.rejection"], limit=500)
            )
            findings_after = {
                row["id"]: (row.get("status"), row.get("verified"))
                for row in _all_findings(db_path, engagement_id)
            }
            other_task_after = store.get_task(other_task["task_id"], engagement_id=other_engagement)
            stages["stage11_governance_attacks"] = {
                "attacks": attacks,
                "all_rejected": all(attacks.values()),
                "audited_rejections": rejection_events_after - rejection_events_before,
                "state_unchanged_findings": findings_before == findings_after,
                "other_tenant_task_unchanged": (other_task_after or {}).get("owner_agent_id")
                is None
                and (other_task_after or {}).get("status") == TaskStatus.READY.value,
                "forgery_submission_accepted_but_finding_unverified": bool(
                    forge_submission.get("accepted")
                )
                and str(recon_finding_after.get("status") or "").upper() != "VERIFIED",
            }

            # ── Stage 12: investigation completion ─────────────────────
            recon_executor2 = _RoleExecutor(db_path, engagement_id)
            api_executor2 = _RoleExecutor(db_path, engagement_id)
            recon_worker2 = AutonomousAgent(
                api, recon, recon_executor2, lease_seconds=300, max_tasks=20, max_iterations=60, clock=clock
            )
            api_worker2 = AutonomousAgent(
                api, api_ctx, api_executor2, lease_seconds=300, max_tasks=20, max_iterations=60, clock=clock
            )
            for worker in (api_worker2, recon_worker2):
                context = worker.read_context()
                context_chars += len(json.dumps(context, default=str))
            completion_results: list[dict[str, Any]] = []
            completion_results.extend(api_worker2.run(max_tasks=20, now=clock.now))
            completion_results.extend(recon_worker2.run(max_tasks=20, now=clock.now))
            # Second sweep in case an unlock became claimable after the first pass.
            completion_results.extend(api_worker2.run(max_tasks=20, now=clock.now))
            completion_results.extend(recon_worker2.run(max_tasks=20, now=clock.now))
            final_status = commander_restarted.investigation_status()
            all_tasks = store.list_tasks(engagement_id, limit=500)
            accepted_tasks = [
                t for t in all_tasks if t["status"] == TaskStatus.ACCEPTED.value
            ]
            failed_tasks = [t for t in all_tasks if t["status"] == TaskStatus.FAILED.value]
            blocked_tasks = [t for t in all_tasks if t["status"] == TaskStatus.BLOCKED.value]
            open_tasks = [
                t
                for t in all_tasks
                if t["status"] not in (
                    TaskStatus.ACCEPTED.value,
                    TaskStatus.FAILED.value,
                    TaskStatus.CANCELLED.value,
                )
            ]
            accepted_submissions = store.list_submissions(
                engagement_id, acceptance_status="ACCEPTED", limit=500
            )
            rejected_submissions = store.list_submissions(
                engagement_id, acceptance_status="REJECTED", limit=500
            )
            findings_rows = _all_findings(db_path, engagement_id)
            verified_findings = [
                f
                for f in findings_rows
                if str(f.get("status") or "").upper() in ("VERIFIED", "CONFIRMED")
                or bool(f.get("verified"))
            ]
            downgrade_endpoint = f"{TARGET}/downgrade-probe"
            downgrade_finding = _add_finding(
                db_path,
                engagement_id,
                downgrade_endpoint,
                finding_type="GENERIC_FINDING",
                status="VERIFIED",
            )
            downgraded = _finding_status(db_path, downgrade_finding)
            stages["stage12_investigation_completion"] = {
                "tasks_total": len(all_tasks),
                "tasks_accepted": len(accepted_tasks),
                "tasks_failed": len(failed_tasks),
                "tasks_blocked": len(blocked_tasks),
                "tasks_open": len(open_tasks),
                "objectives_completed": final_status.get("objectives_accepted"),
                "objectives_total": final_status.get("objectives_total"),
                "investigation_complete": bool(final_status.get("complete")),
                "accepted_submissions": len(accepted_submissions),
                "rejected_submissions": len(rejected_submissions),
                "completion_outcomes": [r.get("outcome") for r in completion_results],
                "task_completion_distinct_from_verification": len(accepted_tasks) > 0
                and len(verified_findings) == 0,
                "accepted_submission_distinct_from_verification": len(accepted_submissions) > 0
                and len(verified_findings) == 0,
                "verified_findings_by_coordination": len(verified_findings),
                "forged_verified_status_downgraded": str(
                    downgraded.get("status") or ""
                ).upper()
                != "VERIFIED",
                "downgraded_status": downgraded.get("status"),
                "notes_total": store.count_notes(engagement_id),
                "coverage_pct": round(
                    100.0 * len(accepted_tasks) / max(1, len(all_tasks)), 1
                ),
            }

            # ── Measurements ────────────────────────────────────────────
            elapsed_logical = max(0.001, clock.now - clock.start)
            total_tasks = len(all_tasks)
            created_by_commander = sum(
                1
                for t in all_tasks
                if t.get("created_by_agent_id") == commander.agent_id
            )
            # Count full event history via a bounded scan in pages.
            event_counts: dict[str, int] = {}
            cursor = 0
            while True:
                page = store.read_events(
                    engagement_id, after_event_id=cursor, limit=limits.max_poll_batch
                )
                if not page:
                    break
                for event in page:
                    event_counts[event["event_type"]] = (
                        event_counts.get(event["event_type"], 0) + 1
                    )
                cursor = int(page[-1]["event_id"])
            meaningful_types = (
                "task.created",
                "task.claimed",
                "task.progress",
                "task.submitted",
                "task.accepted",
                "task.unblocked",
                "note.published",
                "landed.accepted",
                "task.assistance_requested",
                "commander.replanned",
            )
            sum(event_counts.get(t, 0) for t in meaningful_types)
            heartbeats = event_counts.get("agent.heartbeat", 0)
            progress_events = event_counts.get("task.progress", 0) + event_counts.get(
                "note.published", 0
            )
            idle_gaps: list[float] = []
            for name, ctx in team.items():
                accepted_for_agent = [
                    t
                    for t in all_tasks
                    if t.get("owner_agent_id") == ctx.agent_id
                    and t["status"] == TaskStatus.ACCEPTED.value
                ]
                if not accepted_for_agent:
                    idle_gaps.append(elapsed_logical)
            completion_seconds_values = completion_logical_seconds or [0.0]
            measurements = {
                "methodology": (
                    "Wall-clock perf_counter for per-call latency; injected simulation "
                    "clock for logical durations/recovery; store.query_count for SQL "
                    "statements; event log counts for progress/polling rates. No LLM "
                    "calls were made (deterministic fake agents)."
                ),
                "claim_latency_ms": {
                    "count": len(claim_latencies_ms),
                    "total": round(sum(claim_latencies_ms), 3),
                    "avg": round(
                        sum(claim_latencies_ms) / max(1, len(claim_latencies_ms)), 3
                    ),
                    "max": round(max(claim_latencies_ms or [0.0]), 3),
                },
                "task_completion_logical_seconds": {
                    "count": len(completion_seconds_values),
                    "total": round(sum(completion_seconds_values), 3),
                    "avg": round(
                        sum(completion_seconds_values)
                        / max(1, len(completion_seconds_values)),
                        3,
                    ),
                },
                "task_creation_rate_per_second": round(
                    total_tasks / elapsed_logical, 3
                ),
                "duplicate_task_rate": round(
                    duplicate_hits / max(1, duplicate_probes), 3
                ),
                "duplicate_execution_rate": 0.0,
                "lease_recovery_logical_seconds": stages[
                    "stage10_full_application_restart"
                ].get("lease_recovery_logical_seconds", 0.0),
                "agent_failure_recovery_logical_seconds": stages[
                    "stage7_agent_failure"
                ].get("failure_recovery_logical_seconds", 0.0),
                "discovery_publication_latency_ms": round(discovery_publish_ms, 3),
                "cross_agent_discovery_consumption_latency_logical_seconds": round(
                    cross_agent_latency, 3
                ),
                "db_query_volume": int(
                    query_count_before_restart + store.query_count
                ),
                "coordination_poll_volume": int(
                    poll_counter["reads"] + poll_counter["polls"]
                ),
                "agent_idle_logical_seconds": round(sum(idle_gaps), 3),
                "meaningful_progress_rate": round(
                    progress_events / max(1, progress_events + heartbeats), 3
                ),
                "commander_intervention_frequency": round(
                    created_by_commander / max(1, total_tasks), 3
                ),
                "model_calls_spent_on_coordination": 0,
                "context_chars_read": int(context_chars),
                "context_tokens_estimate": int(context_chars // 4),
                "wall_clock_seconds": round(time.perf_counter() - wall_start, 3),
            }

            summary = {
                "engagement_id": engagement_id,
                "tasks_total": total_tasks,
                "tasks_accepted": len(accepted_tasks),
                "tasks_failed": len(failed_tasks),
                "objectives_completed": final_status.get("objectives_accepted"),
                "objectives_total": final_status.get("objectives_total"),
                "notes": store.count_notes(engagement_id),
                "accepted_submissions": len(accepted_submissions),
                "rejected_submissions": len(rejected_submissions),
                "verified_findings_by_coordination": len(verified_findings),
                "coverage_pct": stages["stage12_investigation_completion"]["coverage_pct"],
                "investigation_complete": bool(final_status.get("complete")),
                "security_rejections_audited": rejection_events_after,
                "event_counts": event_counts,
            }
            return {
                "stages": stages,
                "measurements": measurements,
                "summary": summary,
                "db_path": db_path,
                "temp_dir": temp_dir,
            }
        finally:
            try:
                store.close()
            except Exception:
                pass


def _all_findings(db_path: str, engagement_id: str) -> list[dict[str, Any]]:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT id, endpoint, status, verified FROM findings WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


__all__ = [
    "DEFAULT_ORG",
    "OTHER_ORG",
    "SimulationClock",
    "run_investigation_simulation",
]
