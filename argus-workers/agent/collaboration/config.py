"""Delegation limits configuration shared by Blitz and free conversation.

Resolution order (highest first):

1. ``ARGUS_DELEGATION_MAX_DEPTH`` / ``ARGUS_DELEGATION_MAX_DIRECT_CHILDREN``
2. environment overlay file named by ``ARGUS_DELEGATION_CONFIG``
3. project ``argus.config.yaml`` (``delegation.max_depth`` /
   ``delegation.max_direct_children``) in the current directory or the
   repository root
4. user ``~/.argus/config.yaml`` (or ``$ARGUS_DATA_DIR/config.yaml``)
5. worker config ``argus-workers/config/argus_config.yaml``
6. defaults: depth 3, direct children 5

The values written by the TUI ``/config`` overlay live in the same project/user
YAML files, so a change is visible to both execution modes on the next
delegation request.  Values are re-read on every request (no stale cache) so a
configuration change applies immediately without destroying existing agents.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_MAX_DEPTH = 3
DEFAULT_MAX_DIRECT_CHILDREN = 5

#: Sanity ceiling so a typo cannot ask for an unbounded hierarchy.
MAX_CONFIGURED_DEPTH = 10
MAX_CONFIGURED_CHILDREN = 50

ENV_MAX_DEPTH = "ARGUS_DELEGATION_MAX_DEPTH"
ENV_MAX_CHILDREN = "ARGUS_DELEGATION_MAX_DIRECT_CHILDREN"


class DelegationConfigError(ValueError):
    """A configured delegation limit is invalid or unsupported."""


@dataclass(frozen=True)
class DelegationConfig:
    max_depth: int = DEFAULT_MAX_DEPTH
    max_direct_children: int = DEFAULT_MAX_DIRECT_CHILDREN
    source: str = "default"

    def as_dict(self) -> dict[str, Any]:
        return {
            "max_depth": self.max_depth,
            "max_direct_children": self.max_direct_children,
            "source": self.source,
        }


def validate_limits(
    max_depth: Any, max_direct_children: Any, *, source: str = "config"
) -> DelegationConfig:
    """Validate both limits; reject negative/unsupported values."""
    if isinstance(max_depth, bool) or max_depth is None:
        raise DelegationConfigError(f"{source}: max_depth must be an integer")
    if isinstance(max_direct_children, bool) or max_direct_children is None:
        raise DelegationConfigError(
            f"{source}: max_direct_children must be an integer"
        )
    try:
        depth = int(max_depth)
    except (TypeError, ValueError) as exc:
        raise DelegationConfigError(f"{source}: max_depth must be an integer") from exc
    try:
        children = int(max_direct_children)
    except (TypeError, ValueError) as exc:
        raise DelegationConfigError(
            f"{source}: max_direct_children must be an integer"
        ) from exc
    if str(depth) != str(max_depth).strip() and not isinstance(max_depth, int):
        raise DelegationConfigError(f"{source}: max_depth must be an integer")
    if str(children) != str(max_direct_children).strip() and not isinstance(
        max_direct_children, int
    ):
        raise DelegationConfigError(
            f"{source}: max_direct_children must be an integer"
        )
    if depth < 0:
        raise DelegationConfigError(
            f"{source}: max_depth cannot be negative (got {depth})"
        )
    if children < 1:
        raise DelegationConfigError(
            f"{source}: max_direct_children must be at least 1 (got {children})"
        )
    if depth > MAX_CONFIGURED_DEPTH:
        raise DelegationConfigError(
            f"{source}: max_depth {depth} exceeds supported maximum "
            f"{MAX_CONFIGURED_DEPTH}"
        )
    if children > MAX_CONFIGURED_CHILDREN:
        raise DelegationConfigError(
            f"{source}: max_direct_children {children} exceeds supported maximum "
            f"{MAX_CONFIGURED_CHILDREN}"
        )
    return DelegationConfig(
        max_depth=depth, max_direct_children=children, source=source
    )


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - malformed config must not crash the agent
        return {}
    return data if isinstance(data, dict) else {}


def _delegation_section(data: dict[str, Any]) -> dict[str, Any]:
    section = data.get("delegation")
    if isinstance(section, dict):
        return section
    return {}


def _candidate_paths() -> list[tuple[Path, str]]:
    paths: list[tuple[Path, str]] = []
    explicit = (os.environ.get("ARGUS_DELEGATION_CONFIG") or "").strip()
    if explicit:
        paths.append((Path(explicit), "env:ARGUS_DELEGATION_CONFIG"))
    cwd_project = Path.cwd() / "argus.config.yaml"
    paths.append((cwd_project, "project"))
    # Repository root when the worker runs from argus-workers/
    repo_project = Path.cwd().parent / "argus.config.yaml"
    paths.append((repo_project, "project"))
    data_dir = (os.environ.get("ARGUS_DATA_DIR") or "").strip()
    if data_dir:
        paths.append((Path(data_dir) / "config.yaml", "user"))
    else:
        paths.append((Path.home() / ".argus" / "config.yaml", "user"))
    paths.append(
        (
            Path(__file__).resolve().parents[2] / "config" / "argus_config.yaml",
            "worker",
        )
    )
    return paths


def _find_value(
    candidate: dict[str, Any], aliases: tuple[str, ...]
) -> Any | None:
    for key in aliases:
        if key in candidate and candidate[key] is not None:
            return candidate[key]
    return None


def get_delegation_config() -> DelegationConfig:
    """Return the effective delegation limits, reread from configuration."""
    depth_raw: Any = None
    children_raw: Any = None
    source = "default"

    env_depth = (os.environ.get(ENV_MAX_DEPTH) or "").strip()
    env_children = (os.environ.get(ENV_MAX_CHILDREN) or "").strip()
    if env_depth:
        depth_raw = env_depth
        source = f"env:{ENV_MAX_DEPTH}"
    if env_children:
        children_raw = env_children
        source = f"env:{ENV_MAX_CHILDREN}"

    if depth_raw is None or children_raw is None:
        for path, label in _candidate_paths():
            data = _read_yaml(path)
            section = _delegation_section(data)
            if not section:
                # Tolerate keys at the top level as well.
                section = data
            if depth_raw is None:
                value = _find_value(
                    section, ("max_depth", "max_delegation_depth", "delegation_depth")
                )
                if value is not None:
                    depth_raw = value
                    source = label
            if children_raw is None:
                value = _find_value(
                    section,
                    (
                        "max_direct_children",
                        "max_children_per_agent",
                        "max_children",
                    ),
                )
                if value is not None:
                    children_raw = value
                    source = label
            if depth_raw is not None and children_raw is not None:
                break

    return validate_limits(
        DEFAULT_MAX_DEPTH if depth_raw is None else depth_raw,
        DEFAULT_MAX_DIRECT_CHILDREN if children_raw is None else children_raw,
        source=source,
    )
