"""Graph backend factory (G1).

The production exploration graph (``database.graph_repository`` +
``database.dispatcher_graph``) is PostgreSQL-only. Local (SQLite) runs use the
adapter in ``database.sqlite_graph``. Callers must go through this factory so
local mode never tries to open a PostgreSQL connection (which raises
``LocalModeError``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def local_graph_mode() -> bool:
    from database.connection import local_mode_active

    return bool(local_mode_active())


def create_graph_repository(db_path: str | Path | None = None) -> Any:
    """Return the graph repository for the active backend."""
    if local_graph_mode():
        from database.sqlite_graph import SQLiteGraphRepository

        return SQLiteGraphRepository(db_path)
    from database.graph_repository import ExplorationGraphRepository

    return ExplorationGraphRepository()


def create_dispatcher_graph(db_path: str | Path | None = None) -> Any:
    """Return the dispatcher-owned graph surface for the active backend."""
    if local_graph_mode():
        from database.sqlite_graph import LocalDispatcherGraph

        return LocalDispatcherGraph(db_path)
    from database.dispatcher_graph import DispatcherGraph

    return DispatcherGraph(create_graph_repository(db_path))


__all__ = ["local_graph_mode", "create_graph_repository", "create_dispatcher_graph"]
