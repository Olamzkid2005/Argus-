"""End-to-end wiring tests for the shared-state coordination runtime.

These assert that live Argus execution paths reach the coordination package:
tool runs write agents/tasks/notes, the intelligence brief reads coordination
state and adapters, and the CLI operator view renders that live state.
"""

from __future__ import annotations

import io
import json
import sqlite3
import sys
from unittest.mock import patch

from coordination.observability import CoordinationObservability
from coordination.runtime import coordination_block, record_tool_run
from tools import run_engagement


def _seed_engagement(db_path, engagement_id="eng-wire", org_id="local"):
    from database.sqlite_backend import _ensure_tables

    conn = sqlite3.connect(str(db_path))
    try:
        _ensure_tables(conn)
        conn.execute(
            """INSERT INTO engagements (id, org_id, target, target_url, status)
               VALUES (?, ?, ?, ?, ?)""",
            (
                engagement_id,
                org_id,
                "https://app.example.test",
                "https://app.example.test",
                "active",
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _snapshot(db_path, engagement_id):
    from coordination.store import CoordinationStore

    store = CoordinationStore(sqlite_path=str(db_path))
    try:
        return CoordinationObservability(store).snapshot(engagement_id)
    finally:
        store.close()


def test_record_tool_run_populates_coordination_store(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    evidence_file = data_dir / "evidence" / "eng-wire" / "httpx-1.json"
    evidence_file.parent.mkdir(parents=True, exist_ok=True)
    evidence_file.write_text(json.dumps({"target": "https://app.example.test"}))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data_dir))

    db_path = tmp_path / "assessments.db"
    _seed_engagement(db_path)

    result = record_tool_run(
        "eng-wire",
        tool="httpx",
        outcome_class="FINDING",
        evidence_ref=str(evidence_file),
        finding_ids=["finding-1"],
        finding_count=1,
        target="https://app.example.test",
        db_path=db_path,
    )
    assert result["recorded"] is True, result
    assert result["task_id"]
    assert result["note_id"]

    snapshot = _snapshot(db_path, "eng-wire")
    assert any(agent.get("agent_id") == "argus-runtime" for agent in snapshot["agents"])
    assert snapshot["tasks"]
    assert snapshot["notes"]
    assert any(task.get("title", "").startswith("httpx") for task in snapshot["tasks"])

    # Deduplication keeps a replayed run from creating a second task.
    again = record_tool_run(
        "eng-wire",
        tool="httpx",
        outcome_class="FINDING",
        evidence_ref=str(evidence_file),
        finding_count=1,
        target="https://app.example.test",
        db_path=db_path,
    )
    assert again["task_id"] == result["task_id"]
    assert len(_snapshot(db_path, "eng-wire")["tasks"]) == len(snapshot["tasks"])


def test_attach_run_writes_coordination_state_visible_to_cli(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data_dir))
    db_path = tmp_path / "eng.db"

    run_engagement.attach_run(
        "eng-attach",
        "httpx",
        "https://app.example.test",
        [],
        db_path=db_path,
    )

    snapshot = _snapshot(db_path, "eng-attach")
    assert any(agent.get("agent_id") == "argus-runtime" for agent in snapshot["agents"])
    assert snapshot["tasks"]

    from cli.main import main

    out = io.StringIO()
    with patch.object(sys, "argv", ["argus", "coordination", "eng-attach", "--db", str(db_path), "--json"]):
        with patch("sys.stdout", out):
            rc = main()
    assert rc == 0
    rendered = json.loads(out.getvalue())
    assert rendered["tasks"]
    assert rendered["agents"]


def test_coordination_block_reads_state_and_intelligence(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data_dir))
    db_path = tmp_path / "assessments.db"
    _seed_engagement(db_path, "eng-brief")

    result = record_tool_run(
        "eng-brief",
        tool="nuclei",
        outcome_class="FINDING",
        finding_count=1,
        target="https://app.example.test",
        db_path=db_path,
    )
    assert result["recorded"] is True, result

    block = coordination_block(
        "eng-brief",
        objective="test",
        target="https://app.example.test",
        db_path=db_path,
    )
    assert block["available"] is True
    assert block["agents"] >= 1
    assert block["tasks"] >= 1
    assert block["notes"] >= 1
    assert "intelligence" in block
    assert "recall" in block["intelligence"]
    assert "retrieve" in block["intelligence"]


def test_build_brief_includes_coordination_block(tmp_path):
    from tools.run_intel_brief import build_brief

    db_path = tmp_path / "assessments.db"
    _seed_engagement(db_path, "eng-brief2")

    brief = build_brief(
        "eng-brief2",
        db_path=db_path,
        graph=None,
        max_objectives=2,
    )
    assert brief["available"] is True
    assert "coordination" in brief
    assert brief["coordination"]["available"] is True


def test_supervision_cli_dispatches_bridge_command(monkeypatch):
    from cli.main import main

    out = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO("{\"status_code\": 200}"))
    with patch.object(sys, "argv", ["argus", "supervision", "classify"]):
        with patch("sys.stdout", out):
            rc = main()
    assert rc == 0
    parsed = json.loads(out.getvalue())
    assert "error" not in parsed
