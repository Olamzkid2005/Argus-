"""One run owns one engagement, and the run's findings and evidence land in it.

The failure this pins: a free-form TUI run executed tools with no engagement
identity, so findings were returned to the model and never stored, and nothing
was written under the engagement's evidence directory.
"""

from __future__ import annotations

import io
import json
import os
import sys
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKERS))
sys.path.insert(0, str(WORKERS / "tools"))
sys.path.insert(0, str(WORKERS / "tools" / "scripts"))

import run_engagement  # noqa: E402


@pytest.fixture()
def store(tmp_path, monkeypatch):
    """A fresh assessment store and evidence root for each test."""
    db = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    # The tenant resolver reads the continuity store first (see
    # spec.tenancy._local_tenant); point it at the same file so the test
    # exercises the production layout — one store, one engagement.
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    return db


def _rows(db: Path, engagement_id: str) -> list[dict]:
    from database.sqlite_backend import SQLiteFindingRepo

    repo = SQLiteFindingRepo(str(db))
    try:
        result = repo.get_findings_by_engagement(engagement_id)
    finally:
        repo.close()
    # The SQLite backend answers ``(rows, count)``; the PostgreSQL one answers
    # a bare list. Accept both so the assertion is about the rows only.
    return result[0] if isinstance(result, tuple) else result


def _engagement_count(db: Path) -> int:
    import sqlite3

    conn = sqlite3.connect(str(db))
    try:
        return conn.execute("SELECT COUNT(*) FROM engagements").fetchone()[0]
    finally:
        conn.close()


def test_a_run_reuses_one_engagement_and_never_forks(store):
    engagement_id = run_engagement.create_engagement("https://target.test")

    assert engagement_id
    assert run_engagement.ensure_engagement(engagement_id, "https://target.test") == engagement_id
    assert _engagement_count(store) == 1


def test_attach_run_stores_every_finding_and_writes_evidence(store):
    engagement_id = run_engagement.create_engagement("https://target.test")
    findings = [
        {
            "title": "Exposed spec",
            "type": "AI_ENDPOINT_EXPOSURE",
            "severity": "medium",
            "confidence": "high",
            "endpoint": "https://target.test/static/openapi.json",
            "tool": "ai-surface",
        },
        {
            "title": "No issue",
            "type": "AI_SURFACE_NEGATIVE",
            "severity": "info",
            "confidence": "low",
            "endpoint": "https://target.test",
            "tool": "ai-surface",
        },
    ]

    attached = run_engagement.attach_run(
        engagement_id, "ai-surface", "https://target.test", findings
    )

    evidence_file = Path(attached["evidence_file"])
    assert evidence_file.is_file()
    assert evidence_file.parent.name == engagement_id
    stored = json.loads(evidence_file.read_text(encoding="utf-8"))
    assert stored["engagement_id"] == engagement_id
    assert len(stored["findings"]) == 2

    rows = _rows(store, engagement_id)
    assert len(rows) == 2
    assert all(row["evidence"]["evidence_file"] == str(evidence_file) for row in rows)


def test_the_run_engagement_has_an_authoritative_tenant(store):
    engagement_id = run_engagement.create_engagement("https://target.test")

    from spec.tenancy import resolve_engagement_tenant

    assert resolve_engagement_tenant(engagement_id, require=True) == "local"


def test_delegate_shim_attaches_the_run_to_its_engagement(store, monkeypatch):
    import delegate_shim as ds

    engagement_id = run_engagement.create_engagement("https://target.test")
    finding = {
        "title": "AI surface exposed",
        "type": "AI_ENDPOINT_EXPOSURE",
        "severity": "medium",
        "confidence": "high",
        "endpoint": "https://target.test/openapi.json",
        "tool": "ai-surface",
    }
    monkeypatch.setitem(ds.RUNNERS, "ai-surface", lambda tool, target: [dict(finding)])
    monkeypatch.setenv("ARGUS_ENGAGEMENT_ID", engagement_id)
    monkeypatch.setattr(
        sys,
        "argv",
        ["delegate_shim.py", "--tool", "ai-surface", "--target", "https://target.test"],
    )
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)

    assert ds.main() == 0

    printed = json.loads(stdout.getvalue())
    assert printed[0]["evidence"]["evidence_file"]
    assert Path(printed[0]["evidence"]["evidence_file"]).is_file()
    assert len(_rows(store, engagement_id)) == 1
