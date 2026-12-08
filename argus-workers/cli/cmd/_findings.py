"""Shared read-only findings access for the analyst commands.

Phase 4 adds analyst-facing views (``surface``, ``triage``, ``chain``) over
finding records that already exist. They all resolve the engagement and its
findings the same way, so the lookup lives here once instead of three times.

The commands are read-only: nothing in this module dispatches a tool, writes a
finding, or decides authorization. Scope decisions stay with
``tools.scope_validator.authorize_target`` and ``tools.effective_scope``; the
memory commands use the continuity journal, not these repos.
"""

from __future__ import annotations

import argparse
import contextlib
from collections.abc import Iterator
from typing import Any

import cli._local_mode as local_mode


class EngagementNotFound(LookupError):
    """The engagement id does not exist in the selected database."""


def resolve_db_path(args: argparse.Namespace) -> str:
    """Path used by the local (SQLite) backend for this command."""
    return local_mode._apply_local_mode(
        bool(getattr(args, "local", False)), getattr(args, "db", None)
    )


@contextlib.contextmanager
def local_engagement(
    args: argparse.Namespace, engagement_id: str, *, limit: int = 1000
) -> Iterator[tuple[dict[str, Any], list[dict[str, Any]], int]]:
    """Yield ``(engagement, findings, total)`` from the local SQLite store.

    Raises :class:`EngagementNotFound` when the id is unknown. The repositories
    are closed on exit even when the caller raises.
    """
    from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

    db_path = resolve_db_path(args)
    eng_repo = SQLiteEngagementRepo(db_path)
    finding_repo = SQLiteFindingRepo(db_path)
    try:
        engagement = eng_repo.find_by_id(engagement_id)
        if engagement is None:
            raise EngagementNotFound(engagement_id)
        findings, total = finding_repo.get_findings_by_engagement(
            engagement_id, limit=limit
        )
        yield engagement, findings, total
    finally:
        for repo in (eng_repo, finding_repo):
            try:
                repo.close()
            except Exception:  # noqa: BLE001 - cleanup must not mask the result
                pass


def finding_evidence(finding: dict[str, Any]) -> dict[str, Any]:
    """Return a finding's evidence as a dict, whatever the row stored."""
    evidence = finding.get("evidence")
    if isinstance(evidence, dict):
        return evidence
    if isinstance(evidence, str) and evidence:
        import json

        try:
            parsed = json.loads(evidence)
        except (TypeError, ValueError):
            return {"raw": evidence}
        return parsed if isinstance(parsed, dict) else {"raw": evidence}
    return {}


def endpoint_of(finding: dict[str, Any]) -> str:
    return str(finding.get("endpoint") or "").strip()


def host_of(endpoint: str) -> str:
    """Hostname for an endpoint, tolerating a bare host or an empty value."""
    from urllib.parse import urlparse

    if not endpoint:
        return ""
    parsed = urlparse(endpoint if "//" in endpoint else f"//{endpoint}")
    return (parsed.hostname or endpoint.split("/")[0] or "").lower()


def severity_rank(severity: str) -> int:
    return {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}.get(
        str(severity or "").upper(), 0
    )
