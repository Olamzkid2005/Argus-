"""Shared fixtures/helpers for coordination-runtime tests.

Every coordination test runs against a real SQLite database in a temp directory
(the same file that also holds the real ``engagements``/``findings`` tables), a
real :class:`CoordinationStore`, a real :class:`CoordinationAPI`, and the real
governance gate. Nothing about the coordination behaviour is mocked; only the
clock is injected so lease expiry and stagnation are deterministic.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from coordination.api import CoordinationAPI
from coordination.governance import GovernanceGate
from coordination.identity import register_runtime_agent
from coordination.models import AgentContext, ResourceLimits
from coordination.store import CoordinationStore

DEFAULT_ORG = "00000000-0000-0000-0000-000000000001"
DEFAULT_SCOPE = {"domains": ["app.example.com"], "ipRanges": []}
START_CLOCK = 1_700_000_000.0


class Clock:
    """Deterministic mutable clock shared by the store and API."""

    def __init__(self, start: float = START_CLOCK) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now

    def set(self, value: float) -> float:
        self.now = float(value)
        return self.now


@dataclass
class CoordinationHarness:
    db_path: str
    org_id: str
    engagement_id: str
    store: CoordinationStore
    api: CoordinationAPI
    clock: Clock
    _agents: dict[str, AgentContext] = field(default_factory=dict)
    _env_restore: dict[str, str | None] = field(default_factory=dict)

    # -- agents ------------------------------------------------------------

    def add_agent(
        self,
        agent_id: str,
        role: str,
        capabilities: Iterable[str] | None = None,
        *,
        is_commander: bool = False,
        org_id: str | None = None,
        engagement_id: str | None = None,
    ) -> AgentContext:
        ctx = register_runtime_agent(
            self.store,
            agent_id=agent_id,
            role=role,
            org_id=org_id or self.org_id,
            engagement_id=engagement_id or self.engagement_id,
            capabilities=list(capabilities or []),
            is_commander=is_commander,
        )
        self._agents[agent_id] = ctx
        return ctx

    def add_commander(self, agent_id: str = "commander") -> AgentContext:
        return self.add_agent(
            agent_id, "commander", ["command"], is_commander=True
        )

    # -- evidence ----------------------------------------------------------

    def add_finding(
        self,
        endpoint: str = "https://app.example.com/api/users",
        *,
        finding_type: str = "xss",
        severity: str = "MEDIUM",
        source_tool: str = "test-tool",
        engagement_id: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> str:
        from database.sqlite_backend import SQLiteFindingRepo

        repo = SQLiteFindingRepo(self.db_path)
        return repo.create_finding(
            engagement_id or self.engagement_id,
            finding_type,
            severity,
            endpoint,
            evidence or {},
            0.6,
            source_tool,
        )

    def add_other_engagement(self, *, org_id: str | None = None) -> str:
        from supervision.objectives import set_original_goal
        from tests.incremental_support import new_engagement

        engagement_id = new_engagement(
            self.db_path,
            org_id=org_id or self.org_id,
            authorized_scope=DEFAULT_SCOPE,
        )
        set_original_goal(
            engagement_id,
            "Assess the authorized engagement and report verified findings",
            target="app.example.com",
            db_path=self.db_path,
        )
        return engagement_id

    # -- time --------------------------------------------------------------

    def advance(self, seconds: float) -> float:
        return self.clock.advance(seconds)

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        try:
            self.store.close()
        except Exception:
            pass
        for key, value in self._env_restore.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def make_harness(
    tmp_path: Any,
    *,
    limits: ResourceLimits | None = None,
    clock: Clock | None = None,
    org_id: str = DEFAULT_ORG,
    authorized_scope: dict[str, Any] | None = None,
    governance: GovernanceGate | None = None,
    engagement_metadata: dict[str, Any] | None = None,
    discovery_ingestor: Any = None,
    env: bool = True,
) -> CoordinationHarness:
    """Build a real coordination stack on a temp SQLite database."""
    from tests.incremental_support import new_engagement

    db_path = str(tmp_path / f"coord-{uuid.uuid4().hex[:8]}.db")
    if env:
        restore: dict[str, str | None] = {}
        for key, value in (
            ("ARGUS_LOCAL_MODE", "1"),
            ("DATABASE_URL", None),
            ("ARGUS_LOCAL_DB", db_path),
            ("ARGUS_SPEC_DB", db_path),
            ("ARGUS_CONTINUITY_DB", db_path),
        ):
            restore[key] = os.environ.get(key)
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    else:
        restore = {}
    engagement_id = new_engagement(
        db_path,
        org_id=org_id,
        authorized_scope=authorized_scope if authorized_scope is not None else DEFAULT_SCOPE,
        metadata=engagement_metadata,
    )
    clock = clock or Clock()
    store = CoordinationStore(
        sqlite_path=db_path, limits=limits or ResourceLimits(), clock=clock
    )
    api = CoordinationAPI(
        store,
        governance=governance,
        discovery_ingestor=discovery_ingestor,
    )
    from supervision.objectives import create_objective, set_original_goal

    set_original_goal(
        engagement_id,
        "Assess the authorized engagement and report verified findings",
        target="app.example.com",
        db_path=db_path,
    )
    for legacy_id in (
        "obj-1",
        "obj-2",
        "obj-api",
        "obj-auth",
        "obj-blocked",
        "obj-cancel",
        "obj-cancel-dep",
        "obj-cycle",
        "obj-dedupe",
        "obj-deps",
        "obj-derived",
        "obj-enum",
        "obj-evidence",
        "obj-fail-dep",
        "obj-flood",
        "obj-foreign",
        "obj-infra",
        "obj-login",
        "obj-ops",
        "obj-priority",
        "obj-ready",
        "obj-recon",
        "obj-restart",
        "obj-tree",
        "obj-web",
    ):
        create_objective(
            engagement_id,
            f"Supporting work for {legacy_id}",
            objective_id=legacy_id,
            kind="task",
            required_outcome=f"Complete the supporting outcome for {legacy_id}",
            required=False,
            db_path=db_path,
        )
    return CoordinationHarness(
        db_path=db_path,
        org_id=org_id,
        engagement_id=engagement_id,
        store=store,
        api=api,
        clock=clock,
        _env_restore=restore,
    )


def standard_team(harness: CoordinationHarness) -> dict[str, AgentContext]:
    """Commander + four specialist agents matching the simulation scenario."""
    return {
        "commander": harness.add_commander("commander"),
        "recon": harness.add_agent("recon-agent", "recon", ["recon", "discovery"]),
        "web": harness.add_agent("web-agent", "web", ["web", "web-assessment"]),
        "api": harness.add_agent("api-agent", "api", ["api", "api-assessment"]),
        "infra": harness.add_agent(
            "infra-agent", "infra", ["infra", "infrastructure", "auth"]
        ),
    }


def assign_standard_team(
    harness: CoordinationHarness, team: dict[str, AgentContext]
) -> None:
    api = harness.api
    commander = team["commander"]
    api.create_assignment(
        commander,
        agent_id=team["recon"].agent_id,
        role="recon",
        responsibility="Reconnaissance of the authorized target",
        objective_id="obj-recon",
        priority=9,
    )
    api.create_assignment(
        commander,
        agent_id=team["web"].agent_id,
        role="web",
        responsibility="Web application assessment",
        objective_id="obj-web",
        priority=8,
    )
    api.create_assignment(
        commander,
        agent_id=team["api"].agent_id,
        role="api",
        responsibility="API assessment",
        objective_id="obj-api",
        priority=8,
    )
    api.create_assignment(
        commander,
        agent_id=team["infra"].agent_id,
        role="infra",
        responsibility="Infrastructure and authentication investigation",
        objective_id="obj-infra",
        priority=7,
    )


__all__ = [
    "Clock",
    "CoordinationHarness",
    "DEFAULT_ORG",
    "DEFAULT_SCOPE",
    "START_CLOCK",
    "assign_standard_team",
    "make_harness",
    "standard_team",
]
