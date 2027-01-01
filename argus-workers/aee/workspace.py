"""Task-scoped workspace provisioning and validation.

Every task gets its own directory tree, created with owner-only permissions.
The session id is the leaf, so two tasks can never share a writable workspace
even when they run concurrently for the same engagement.

Path validation is explicit because a workspace path is the one value that
crosses trust boundaries (the agent can read it, the backend uses it as cwd).
Changing cwd is not filesystem isolation; this module only guarantees the
workspace's own boundaries, and the backend capability report says what else
is and is not enforced.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

from .contracts import WorkspaceError, require_identifier

_WORKSPACE_MODE = 0o700


class WorkspaceManager:
    """Create, validate and destroy per-session workspaces under one root."""

    def __init__(self, base_dir: str | Path | None = None):
        raw = base_dir or (os.getenv("AEE_WORKSPACE_BASE") or "").strip()
        if not raw:
            from utils.argus_paths import argus_data_dir

            raw = str(argus_data_dir() / "aee" / "workspaces")
        self.base_dir = Path(raw).expanduser().resolve()

    # ----- provisioning -----

    def provision(self, engagement_id: str, task_id: str, session_id: str) -> Path:
        """Create a fresh workspace and return its path.

        Raises ``WorkspaceError`` when the target exists: reusing another
        task's directory is never the safe answer, even if the name collides.
        """
        require_identifier(engagement_id, "engagement_id")
        require_identifier(task_id, "task_id")
        require_identifier(session_id, "session_id")

        root = (
            self.base_dir
            / "engagements"
            / engagement_id
            / "tasks"
            / task_id
            / session_id
        )
        self._ensure_secure_parents(root.parent)
        try:
            root.mkdir(mode=_WORKSPACE_MODE)
        except FileExistsError as exc:
            raise WorkspaceError(f"workspace already exists: {root}") from exc
        except OSError as exc:
            raise WorkspaceError(f"could not create workspace {root}: {exc}") from exc
        self._chmod(root)
        (root / "tmp").mkdir(mode=_WORKSPACE_MODE, exist_ok=True)
        (root / "home").mkdir(mode=_WORKSPACE_MODE, exist_ok=True)
        return root

    def _ensure_secure_parents(self, path: Path) -> None:
        """Create parents under the root and keep them owner-only.

        A symlink anywhere in the chain is rejected instead of followed: a
        planted link could otherwise redirect a later task's workspace.
        """
        self.base_dir.mkdir(parents=True, mode=_WORKSPACE_MODE, exist_ok=True)
        self._chmod(self.base_dir)
        current = self.base_dir
        for part in path.relative_to(self.base_dir).parts:
            current = current / part
            if current.is_symlink():
                raise WorkspaceError(f"workspace parent is a symlink: {current}")
            if not current.exists():
                try:
                    current.mkdir(mode=_WORKSPACE_MODE)
                except FileExistsError:
                    # Another provisioner created it between the check and
                    # mkdir; that is a benign race, not a collision.
                    if current.is_symlink() or not current.is_dir():
                        raise WorkspaceError(
                            f"workspace parent is not a directory: {current}"
                        ) from None
                except OSError as exc:
                    raise WorkspaceError(
                        f"could not create workspace parent {current}: {exc}"
                    ) from exc
            elif not current.is_dir():
                raise WorkspaceError(f"workspace parent is not a directory: {current}")
            self._chmod(current)

    @staticmethod
    def _chmod(path: Path) -> None:
        try:
            os.chmod(path, _WORKSPACE_MODE)
        except OSError as exc:
            raise WorkspaceError(f"could not secure workspace path {path}: {exc}") from exc

    # ----- validation -----

    def validate(self, path: str | Path, *, session_id: str | None = None) -> Path:
        """Resolve *path* and prove it stays inside this manager's root.

        ``resolve()`` follows symlinks, so a link pointing outside the root is
        rejected here. The leaf is also required to equal ``session_id`` when
        one is given, which stops one task from naming another's directory.
        """
        try:
            resolved = Path(path).resolve()
        except OSError as exc:
            raise WorkspaceError(f"workspace path cannot be resolved: {path}") from exc
        base = self.base_dir
        if resolved == base or not resolved.is_relative_to(base):
            raise WorkspaceError(f"workspace path escapes the AEE root: {path}")
        relative = resolved.relative_to(base)
        # engagements/<engagement>/tasks/<task>/<session>
        if len(relative.parts) < 5 or relative.parts[0] != "engagements":
            raise WorkspaceError(f"path is not a task workspace: {path}")
        if session_id is not None and resolved.name != session_id:
            raise WorkspaceError(
                f"workspace {resolved} does not belong to session {session_id}"
            )
        return resolved

    def is_within(self, path: str | Path) -> bool:
        try:
            self.validate(path)
        except WorkspaceError:
            return False
        return True

    # ----- teardown -----

    def destroy(self, path: str | Path) -> dict:
        """Remove a workspace, refusing to touch anything outside the root."""
        resolved = self.validate(path)
        if not resolved.exists():
            return {"path": str(resolved), "removed": False, "reason": "missing"}
        try:
            shutil.rmtree(resolved)
        except OSError as exc:
            return {"path": str(resolved), "removed": False, "reason": str(exc)}
        return {"path": str(resolved), "removed": True, "reason": ""}

    def session_dirs(self) -> list[Path]:
        """All provisioned session directories, including abandoned ones."""
        root = self.base_dir / "engagements"
        if not root.exists():
            return []
        found: list[Path] = []
        for engagement_dir in sorted(root.iterdir()):
            tasks = engagement_dir / "tasks"
            if not tasks.is_dir():
                continue
            for task_dir in sorted(tasks.iterdir()):
                if not task_dir.is_dir():
                    continue
                for session_dir in sorted(task_dir.iterdir()):
                    if session_dir.is_dir():
                        found.append(session_dir)
        return found
