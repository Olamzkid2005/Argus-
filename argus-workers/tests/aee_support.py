"""Shared builders for AEE tests (not a test module)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from aee import (
    AEEManager,
    ExecutionBudget,
    ExecutionRequest,
    RestrictedSubprocessBackend,
    ScriptRequest,
    TaskArtifactStore,
    WorkspaceManager,
)

ENGAGEMENT = "eng-aee"
TASK = "task-aee"
AGENT = "agent-aee"


def build_bundle(
    base: Path,
    *,
    budget: ExecutionBudget | None = None,
    network: bool = False,
    egress: str = "",
    scope_validator_factory=None,
) -> SimpleNamespace:
    workspace = WorkspaceManager(base / "workspaces")
    store = TaskArtifactStore(str(base / "artifacts"))
    backend = RestrictedSubprocessBackend(
        network_isolation_probe=lambda: network,
        # Tests state the enforcement they are exercising. The production
        # backend probes the host when no probe is injected.
        egress_confinement_probe=lambda: egress,
    )
    manager = AEEManager(
        workspace_manager=workspace,
        backend=backend,
        artifact_store=store,
        budget=budget,
        scope_validator_factory=scope_validator_factory,
    )
    return SimpleNamespace(
        manager=manager,
        workspace=workspace,
        store=store,
        backend=backend,
    )


def make_request(
    *,
    engagement_id: str = ENGAGEMENT,
    task_id: str = TASK,
    agent_id: str = AGENT,
    objective: str = "assess the authorized target",
    authorized_targets: tuple[str, ...] = ("example.com",),
    requested_capabilities: tuple[str, ...] = (),
    timeout_seconds: int = 30,
    require_enforced_isolation: tuple[str, ...] = (),
    correlation_id: str = "",
) -> ExecutionRequest:
    return ExecutionRequest(
        engagement_id=engagement_id,
        task_id=task_id,
        agent_id=agent_id,
        objective=objective,
        authorized_targets=authorized_targets,
        requested_capabilities=requested_capabilities,
        timeout_seconds=timeout_seconds,
        require_enforced_isolation=require_enforced_isolation,
        correlation_id=correlation_id,
    )


def make_script(
    *,
    task_id: str = TASK,
    agent_id: str = AGENT,
    filename: str = "probe.py",
    content: str = "print('ok')",
    purpose: str = "test",
    environment: dict[str, str] | None = None,
) -> ScriptRequest:
    return ScriptRequest(
        script_id="script-test",
        task_id=task_id,
        agent_id=agent_id,
        filename=filename,
        runtime="python3",
        content=content,
        purpose=purpose,
        environment=environment or {},
    )


def provision(
    bundle: SimpleNamespace,
    *,
    task_id: str = TASK,
    capabilities: tuple[str, ...] = (),
    targets: tuple[str, ...] = ("example.com",),
):
    return bundle.manager.request_environment(
        make_request(
            task_id=task_id,
            authorized_targets=targets,
            requested_capabilities=capabilities,
        )
    )


def session_with_script(
    bundle: SimpleNamespace,
    content: str,
    *,
    task_id: str = TASK,
    filename: str = "probe.py",
    capabilities: tuple[str, ...] = (),
):
    """A READY session plus a script already written into its workspace."""
    session = provision(bundle, task_id=task_id, capabilities=capabilities)
    path = Path(session.workspace_path) / filename
    path.write_text(content, encoding="utf-8")
    script = make_script(task_id=task_id, filename=filename, content=content)
    return session, script
