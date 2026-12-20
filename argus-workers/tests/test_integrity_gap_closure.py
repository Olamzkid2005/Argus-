"""Regression tests for the investigation-integrity gap closure."""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(WORKERS))
sys.path.insert(0, str(WORKERS / "tools"))

from database.sqlite_backend import SQLiteFindingRepo  # noqa: E402
from orchestrator_pkg.planning.spec_graph_activation import SpecActivation  # noqa: E402
from runtime.response_provenance import classify_text_provenance  # noqa: E402
from tools import run_engagement  # noqa: E402
from tools.ctf_ledger import (  # noqa: E402
    apply_updates,
    infer_flag_total,
    ledger_summary,
    load_ledger,
    looks_like_ctf_objective,
)
from tools.run_agent_tool import _attach_to_engagement  # noqa: E402
from tools.run_intel_brief import (  # noqa: E402
    _application_dependency_model,
    build_brief,
)


@pytest.fixture()
def store(tmp_path, monkeypatch):
    db = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    return db


def test_ctf_detection_accepts_find_four_flags_wording():
    assert looks_like_ctf_objective("find the 4 flags in this public lab") is True
    assert looks_like_ctf_objective("locate all flags on the target") is True
    assert looks_like_ctf_objective("Assess the target for security vulnerabilities") is False
    assert infer_flag_total("find the 4 flags in this public lab") == 4


def test_ctf_flag_format_persists_and_is_inferred(tmp_path):
    db = tmp_path / "ctf-format.db"
    explicit = apply_updates(
        "eng-format",
        objective="find the 4 flags in this public lab",
        flags_total=4,
        flag_format="HTB{...}",
        db_path=db,
    )
    assert explicit["flag_format"] == "HTB{...}"
    assert explicit["errors"] == []
    reloaded = load_ledger("eng-format", db_path=db)
    assert reloaded["flag_format"] == "HTB{...}"
    summary = ledger_summary(reloaded)
    assert summary["flag_format"] == "HTB{...}"
    assert summary["flag_format_missing"] is False

    inferred = apply_updates(
        "eng-infer",
        flags_total=1,
        flag_updates=[
            {
                "flag_id": "flag-1",
                "status": "captured",
                "value": "flag{one}",
                "evidence_ref": "evidence/flag-1.txt",
            }
        ],
        db_path=db,
    )
    assert inferred["flag_format"] == "flag{...}"
    assert ledger_summary(inferred)["flag_format_missing"] is False


def test_build_brief_auto_tracks_ctf_objective_and_format(tmp_path):
    db = tmp_path / "brief-gap.db"
    repo = SQLiteFindingRepo(str(db))
    repo.close()
    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            """INSERT INTO engagements (id, org_id, target, target_url, status)
               VALUES (?, ?, ?, ?, ?)""",
            ("eng-gap", "local", "https://ctf.example.test", "https://ctf.example.test", "active"),
        )
        conn.commit()
    finally:
        conn.close()
    brief = build_brief(
        "eng-gap",
        db_path=db,
        graph=None,
        activation=SpecActivation.load(availability=lambda _name: True),
        objective="find the 4 flags in this public lab",
        flag_format="flag{...}",
        max_objectives=1,
    )
    ctf = brief["ctf"]
    assert ctf["tracked"] is True
    assert ctf["total_flags"] == 4
    assert ctf["flag_format"] == "flag{...}"
    assert ctf["flag_format_missing"] is False
    todos = [item["content"] for item in brief["suggested_todos"]]
    assert any("flag-1" in item for item in todos)
    assert not any("Record the CTF flag format" in item for item in todos)


def test_tool_outcome_classes_cover_all_failure_and_defense_modes(store):
    engagement_id = run_engagement.create_engagement("https://target.test", db_path=store)
    cases = [
        (
            "rejected",
            [{"type": "XSS", "endpoint": "https://target.test/a", "status": "REJECTED"}],
            {},
            "TESTED_AND_NEGATIVE",
        ),
        (
            "blocked",
            [
                {
                    "type": "WAF_BLOCK",
                    "endpoint": "https://target.test/b",
                    "evidence": {"proof_status": "blocked", "blocked_reason": "waf challenge"},
                }
            ],
            {},
            "BLOCKED_BY_DEFENSE",
        ),
        (
            "unsupported",
            [
                {
                    "type": "JWT",
                    "endpoint": "https://target.test/c",
                    "evidence": {"proof_status": "unsupported"},
                }
            ],
            {},
            "VERIFIER_UNSUPPORTED",
        ),
        (
            "inconclusive",
            [
                {
                    "type": "JWT",
                    "endpoint": "https://target.test/d",
                    "evidence": {"proof_status": "inconclusive"},
                }
            ],
            {},
            "INCONCLUSIVE",
        ),
        ("failed", [], {"outcome_class": "EXECUTION_FAILED", "error": "tool crashed"}, "EXECUTION_FAILED"),
        ("clean", [], {}, "TESTED_NO_FINDINGS"),
    ]
    for tool, findings, kwargs, expected in cases:
        attached = run_engagement.attach_run(
            engagement_id, tool, "https://target.test", findings, db_path=store, **kwargs
        )
        assert attached["outcome_class"] == expected

    conn = sqlite3.connect(str(store))
    try:
        rows = conn.execute(
            "SELECT tool, outcome_class, error FROM tool_run_outcomes WHERE engagement_id = ? ORDER BY rowid",
            (engagement_id,),
        ).fetchall()
    finally:
        conn.close()
    assert [row[1] for row in rows] == [case[3] for case in cases]
    failed_row = next(row for row in rows if row[0] == "failed")
    assert failed_row[2] == "tool crashed"


def test_run_agent_tool_attaches_empty_clean_run(store):
    engagement_id = run_engagement.create_engagement("https://target.test", db_path=store)
    attached = _attach_to_engagement(engagement_id, "httpx", "https://target.test", [])
    assert attached is not None
    assert attached["outcome_class"] == "TESTED_NO_FINDINGS"
    conn = sqlite3.connect(str(store))
    try:
        count = conn.execute(
            "SELECT COUNT(*) FROM tool_run_outcomes WHERE engagement_id = ? AND tool = ?",
            (engagement_id, "httpx"),
        ).fetchone()[0]
    finally:
        conn.close()
    assert count == 1


def test_subagent_result_is_persisted_and_updated(store):
    engagement_id = run_engagement.create_engagement("https://target.test", db_path=store)
    first = run_engagement.record_subagent_result(
        engagement_id,
        "task-1",
        parent_session_id="parent-1",
        agent="general",
        objective="probe v1 JWT",
        status="running",
        db_path=store,
    )
    assert first["stored"] is True
    run_engagement.record_subagent_result(
        engagement_id,
        "task-1",
        parent_session_id="parent-1",
        agent="general",
        objective="probe v1 JWT",
        status="completed",
        output="HS256 key confusion works on /api/partner/v1",
        db_path=store,
    )
    conn = sqlite3.connect(str(store))
    try:
        rows = conn.execute(
            "SELECT task_id, status, output, parent_session_id FROM subagent_results WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchall()
    finally:
        conn.close()
    assert rows == [
        (
            "task-1",
            "completed",
            "HS256 key confusion works on /api/partner/v1",
            "parent-1",
        )
    ]

    script = WORKERS / "tools" / "record_subagent_result.py"
    payload = {
        "engagement_id": engagement_id,
        "task_id": "task-2",
        "agent": "recon",
        "status": "completed",
        "output": "final answer from stdin",
    }
    proc = subprocess.run(
        [sys.executable, str(script), "--json"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        cwd=str(WORKERS),
        env={**os.environ, "ARGUS_RUN_DB": str(store), "ARGUS_DATA_DIR": str(store.parent / "data")},
    )
    assert proc.returncode == 0, proc.stderr
    conn = sqlite3.connect(str(store))
    try:
        row = conn.execute(
            "SELECT status, output FROM subagent_results WHERE engagement_id = ? AND task_id = ?",
            (engagement_id, "task-2"),
        ).fetchone()
    finally:
        conn.close()
    assert row == ("completed", "final answer from stdin")


def test_text_provenance_and_response_evidence_key():
    text = (
        "HTTP/2 403\nserver: cloudflare\ncf-ray: abc-123\ncf-mitigated: challenge\n\n"
        "Just a moment..."
    )
    provenance = classify_text_provenance(text)
    assert provenance is not None
    assert provenance["layer"] == "challenge"
    assert provenance["origin_reached"] is False
    assert classify_text_provenance("plain command output without http metadata") is None

    engagement = "eng-prov"
    # attach_run also accepts a response object under the common response keys.
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "assessments.db"
        stored = run_engagement.attach_run(
            engagement,
            "curl",
            "https://target.test",
            [
                {
                    "type": "WAF_BLOCK",
                    "endpoint": "https://target.test/x",
                    "evidence": {
                        "response": {
                            "status_code": 403,
                            "headers": {"Server": "cloudflare", "CF-Mitigated": "challenge"},
                            "body_preview": "Just a moment...",
                        }
                    },
                }
            ],
            db_path=db,
        )
        evidence = json.loads(Path(stored["evidence_file"]).read_text(encoding="utf-8"))
        assert evidence["response_provenance"][0]["layer"] == "challenge"


def test_application_model_includes_objects_identities_and_hypothesis_urls():
    findings = [
        {
            "id": "f-obj",
            "type": "BOLA",
            "endpoint": "https://app.example.test/api/partner/v1/commissions",
            "evidence": {
                "business_objects": ["statement"],
                "identity": "partner",
                "depends_on": ["https://app.example.test/api/partner/v1/export"],
                "chain": ["statement", "export"],
            },
        }
    ]
    hypotheses = [
        {
            "id": "hyp-url",
            "description": "Check https://app.example.test/api/partner/v1/export for partner id leaks",
        }
    ]
    model = _application_dependency_model(findings, hypotheses)
    components = {item["id"]: item for item in model["components"]}
    edges = {(edge["from"], edge["to"], edge["type"]) for edge in model["dependencies"]}
    assert components["object:statement"]["kind"] == "object"
    assert components["identity:partner"]["kind"] == "identity"
    assert components["component:statement"]["kind"] == "component"
    assert components["component:export"]["kind"] == "component"
    assert (
        "endpoint:https://app.example.test/api/partner/v1/commissions",
        "object:statement",
        "accesses",
    ) in edges
    assert (
        "endpoint:https://app.example.test/api/partner/v1/commissions",
        "identity:partner",
        "uses_identity",
    ) in edges
    assert (
        "endpoint:https://app.example.test/api/partner/v1/commissions",
        "endpoint:https://app.example.test/api/partner/v1/export",
        "depends_on",
    ) in edges
    assert (
        "hypothesis:hyp-url",
        "endpoint:https://app.example.test/api/partner/v1/export",
        "tests",
    ) in edges
