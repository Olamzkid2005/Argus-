"""Workspace isolation tests for AEE (Stage 2)."""

from __future__ import annotations

import stat
from concurrent.futures import ThreadPoolExecutor

import pytest

from aee.contracts import ContractError, WorkspaceError
from aee.workspace import WorkspaceManager


def manager(tmp_path) -> WorkspaceManager:
    return WorkspaceManager(tmp_path / "workspaces")


def test_two_tasks_get_different_workspaces(tmp_path):
    wm = manager(tmp_path)
    first = wm.provision("eng-1", "task-a", "sess-a")
    second = wm.provision("eng-1", "task-b", "sess-b")

    assert first != second
    assert first.parent.name == "task-a"
    assert second.parent.name == "task-b"
    assert first.is_dir() and second.is_dir()


def test_workspace_and_parents_are_owner_only(tmp_path):
    wm = manager(tmp_path)
    workspace = wm.provision("eng-1", "task-a", "sess-a")
    assert stat.S_IMODE(workspace.stat().st_mode) == 0o700
    assert stat.S_IMODE(workspace.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(wm.base_dir.stat().st_mode) == 0o700


def test_cannot_name_another_tasks_workspace(tmp_path):
    wm = manager(tmp_path)
    first = wm.provision("eng-1", "task-a", "sess-a")
    wm.provision("eng-1", "task-b", "sess-b")

    with pytest.raises(WorkspaceError, match="does not belong"):
        wm.validate(first, session_id="sess-b")


@pytest.mark.parametrize(
    "identifier", ["../escape", "a/b", "a\\b", "..", "", "x" * 200]
)
def test_traversal_identifiers_are_rejected(tmp_path, identifier):
    wm = manager(tmp_path)
    with pytest.raises(ContractError):
        wm.provision("eng-1", identifier, "sess-a")
    with pytest.raises(ContractError):
        wm.provision(identifier, "task-a", "sess-a")
    with pytest.raises(ContractError):
        wm.provision("eng-1", "task-a", identifier)


def test_symlink_escape_is_rejected(tmp_path):
    wm = manager(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    wm.base_dir.mkdir(parents=True, exist_ok=True)
    (wm.base_dir / "engagements").symlink_to(outside, target_is_directory=True)

    with pytest.raises(WorkspaceError, match="symlink"):
        wm.provision("eng-1", "task-a", "sess-a")

    # A resolved path outside the root never validates, even if it exists.
    escaped = outside / "engagements" / "eng-1" / "tasks" / "task-a" / "sess-a"
    escaped.mkdir(parents=True)
    with pytest.raises(WorkspaceError):
        wm.validate(escaped)


def test_destroy_refuses_outside_path(tmp_path):
    wm = manager(tmp_path)
    outside = tmp_path / "not-a-workspace"
    outside.mkdir()
    with pytest.raises(WorkspaceError):
        wm.destroy(outside)
    assert outside.exists()


def test_destroy_is_idempotent(tmp_path):
    wm = manager(tmp_path)
    workspace = wm.provision("eng-1", "task-a", "sess-a")
    assert wm.destroy(workspace)["removed"] is True
    assert not workspace.exists()
    report = wm.destroy(workspace)
    assert report["removed"] is False
    assert report["reason"] == "missing"


def test_concurrent_provisioning_does_not_collide(tmp_path):
    wm = manager(tmp_path)

    def provision(index: int):
        return wm.provision("eng-1", f"task-{index}", f"sess-{index}")

    with ThreadPoolExecutor(max_workers=8) as pool:
        paths = list(pool.map(provision, range(16)))

    assert len({str(path) for path in paths}) == 16
    assert all(path.is_dir() for path in paths)


def test_same_session_id_cannot_be_reused(tmp_path):
    wm = manager(tmp_path)
    wm.provision("eng-1", "task-a", "sess-a")
    with pytest.raises(WorkspaceError, match="already exists"):
        wm.provision("eng-1", "task-a", "sess-a")
