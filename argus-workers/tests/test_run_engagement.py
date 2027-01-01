"""One run owns one engagement, and the run's findings and evidence land in it.

The failure this pins: a free-form TUI run executed tools with no engagement
identity, so findings were returned to the model and never stored, and nothing
was written under the engagement's evidence directory.
"""

from __future__ import annotations

import io
import json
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
    # Evidence is written as a package under
    # <data>/engagements/<engagement_id>/artifacts/<package>/.
    assert evidence_file.parents[2].name == engagement_id
    assert Path(attached["manifest_file"]).is_file()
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


def _attach_finding() -> dict:
    return {
        "title": "AI surface exposed",
        "type": "AI_ENDPOINT_EXPOSURE",
        "severity": "medium",
        "confidence": "high",
        "endpoint": "https://target.test/openapi.json",
        "tool": "ai-surface",
    }


def test_a_failed_attach_is_reported_and_never_looks_like_a_clean_run(store, monkeypatch):
    """BUG-004: persistence failure must be visible, and must not be exit 0.

    The scan itself succeeded, so the tool is still a success — but a run whose
    findings and evidence were not written is reported as exit 3 (the TUI keeps
    the result and surfaces the reason). A silent exit 0 is what made a lost run
    indistinguishable from a recorded one.
    """
    import delegate_shim as ds

    engagement_id = run_engagement.create_engagement("https://target.test")
    monkeypatch.setitem(ds.RUNNERS, "ai-surface", lambda tool, target: [_attach_finding()])
    monkeypatch.setenv("ARGUS_ENGAGEMENT_ID", engagement_id)

    # A real persistence failure, not a patched helper: the configured store is
    # a directory, so opening it as SQLite fails inside ``attach_run``. The shim
    # loads ``run_engagement.py`` as its own module, so patching the imported
    # one would not reach it.
    for name in ("ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.setenv(name, str(store.parent))
    monkeypatch.setattr(
        sys,
        "argv",
        ["delegate_shim.py", "--tool", "ai-surface", "--target", "https://target.test"],
    )
    stdout, stderr = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.setattr(sys, "stderr", stderr)

    assert ds.main() == 3

    # The scan result is intact: the model still sees the findings.
    assert json.loads(stdout.getvalue())[0]["type"] == "AI_ENDPOINT_EXPOSURE"
    # And the reason is stated, not swallowed.
    assert "could not attach the run" in stderr.getvalue()


def test_no_engagement_is_refused_before_running(store, monkeypatch):
    import delegate_shim as ds

    def must_not_run(_tool, _target):
        raise AssertionError("an unbound delegate must not execute")

    monkeypatch.setitem(ds.RUNNERS, "ai-surface", must_not_run)
    monkeypatch.delenv("ARGUS_ENGAGEMENT_ID", raising=False)
    monkeypatch.setattr(
        sys,
        "argv",
        ["delegate_shim.py", "--tool", "ai-surface", "--target", "https://target.test"],
    )
    out, err = io.StringIO(), io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    monkeypatch.setattr(sys, "stderr", err)

    assert ds.main() == 2
    assert out.getvalue() == ""
    assert "refusing to run 'ai-surface' without an engagement id" in err.getvalue()


def test_attach_writes_the_evidence_file_before_the_rows_so_evidence_always_resolves(store):
    """Every stored finding's ``evidence_file`` points at a file that exists."""
    db = store
    engagement_id = run_engagement.create_engagement("https://target.test")
    attached = run_engagement.attach_run(
        engagement_id, "ai-surface", "https://target.test", [_attach_finding()]
    )
    assert Path(attached["evidence_file"]).is_file()

    for row in _rows(db, engagement_id):
        evidence = row.get("evidence") or {}
        if isinstance(evidence, str):
            evidence = json.loads(evidence)
        assert evidence.get("evidence_file"), "a persisted finding has no evidence reference"
        assert Path(evidence["evidence_file"]).is_file(), "an evidence reference does not resolve"


def test_reattaching_the_same_finding_upserts_instead_of_duplicating(store):
    """A re-run of the same tool updates one row, so learning stays idempotent."""
    db = store
    engagement_id = run_engagement.create_engagement("https://target.test")
    for _ in range(2):
        result = run_engagement.attach_run(
            engagement_id, "ai-surface", "https://target.test", [_attach_finding()]
        )
        assert result["findings"] == 1
    rows = _rows(db, engagement_id)
    assert len(rows) == 1, f"a re-run produced {len(rows)} rows for one finding"


def _verified_proof() -> dict:
    return {
        "proof_status": "reproduced",
        "proof_evidence_refs": ["evidence/f-1.png"],
        "verification_status": "CONFIRMED",
        "verification_contract_id": "sql-injection-differential-response",
        "verification_contract_version": "1.0.0",
        "verifier_id": "finding_verifier.sqli_differential",
        "verifier_version": "1.0.0",
        "verification_timestamp": "2026-12-03T00:00:00+00:00",
        "real_http": True,
        "artifacts": [{"path": "evidence/f-1.png", "type": "response"}],
    }


def test_attach_run_writes_the_verifier_verdict_onto_the_original_row(store):
    """A verified result updates the scanner row and sets the SQLite flag."""
    engagement_id = run_engagement.create_engagement("https://target.test")
    scan = {
        "title": "SQL injection in search",
        "type": "SQL_INJECTION",
        "severity": "HIGH",
        "endpoint": "https://target.test/search?q=1",
        "source_tool": "nuclei",
        "evidence": {"payload": "' OR 1=1"},
    }
    run_engagement.attach_run(engagement_id, "nuclei", "https://target.test", [scan])
    rows = _rows(store, engagement_id)
    assert len(rows) == 1
    assert rows[0]["status"] == "UNVERIFIED"
    assert not rows[0]["verified"]

    verdict = {
        **scan,
        "source_tool": "nuclei",
        "status": "CONFIRMED",
        "verification_status": "CONFIRMED",
        "evidence": {**scan["evidence"], **_verified_proof()},
    }
    run_engagement.attach_run(engagement_id, "verification_agent", "https://target.test", [verdict])
    rows = _rows(store, engagement_id)
    assert len(rows) == 1, "the verdict created a detached duplicate row"
    assert rows[0]["status"] == "CONFIRMED"
    assert rows[0]["verified"] is True

    # A later scanner re-report without a verdict must not erase the proof.
    run_engagement.attach_run(engagement_id, "nuclei", "https://target.test", [dict(scan)])
    rows = _rows(store, engagement_id)
    assert rows[0]["status"] == "CONFIRMED"
    assert rows[0]["verified"] is True

    # A newer authoritative verifier verdict may downgrade the row.
    rejected = {
        **scan,
        "source_tool": "nuclei",
        "status": "REJECTED",
        "verification_status": "REJECTED",
        "evidence": {**scan["evidence"], "proof_status": "not_reproduced"},
    }
    run_engagement.attach_run(engagement_id, "verification_agent", "https://target.test", [rejected])
    rows = _rows(store, engagement_id)
    assert len(rows) == 1
    assert rows[0]["status"] == "REJECTED"
    assert rows[0]["verified"] is False


def test_attach_run_records_outcome_class_and_persists_hypotheses(store):
    import sqlite3

    engagement_id = run_engagement.create_engagement("https://target.test")
    attached = run_engagement.attach_run(
        engagement_id,
        "httpx",
        "https://target.test",
        [],
        hypotheses=[
            {
                "id": "hyp-1",
                "description": "Partner API v1 may accept HS256 with the public PEM",
                "suggested_objective_ids": ["jwt", "verification"],
                "confidence": 0.7,
                "status": "UNVERIFIED",
            }
        ],
    )
    assert attached["outcome_class"] == "TESTED_NO_FINDINGS"
    assert attached["hypotheses"] == 1
    evidence = json.loads(Path(attached["evidence_file"]).read_text(encoding="utf-8"))
    assert evidence["outcome_class"] == "TESTED_NO_FINDINGS"
    assert evidence["hypotheses"][0]["id"] == "hyp-1"

    # The same hypothesis id updates in place instead of duplicating.
    run_engagement.attach_run(
        engagement_id,
        "verification-agent",
        "https://target.test",
        [],
        hypotheses=[
            {
                "id": "hyp-1",
                "description": "Confirmed: v1 accepts HS256 with the public PEM",
                "confidence": 0.95,
                "status": "CONFIRMED",
            }
        ],
    )
    conn = sqlite3.connect(str(store))
    try:
        rows = conn.execute(
            "SELECT id, description, confidence, status FROM hypotheses WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchall()
    finally:
        conn.close()
    assert len(rows) == 1
    assert rows[0][0] == "hyp-1"
    assert rows[0][1].startswith("Confirmed:")
    assert rows[0][2] == pytest.approx(0.95)
    assert rows[0][3] == "CONFIRMED"


def test_attach_run_accepts_numeric_parser_severity(store):
    """The parser pipeline emits numeric severities (0-4); they map to labels."""
    engagement_id = run_engagement.create_engagement("https://target.test")
    finding = {
        "title": "Numeric severity",
        "type": "SCAN_RESULT",
        "severity": 3,
        "endpoint": "https://target.test",
        "tool": "assessment_orchestrator",
    }
    run_engagement.attach_run(
        engagement_id, "assessment_orchestrator", "https://target.test", [finding]
    )
    rows = _rows(store, engagement_id)
    assert len(rows) == 1
    assert rows[0]["severity"] == "HIGH"


def test_lookup_engagement_is_read_only_and_matches_target(store):
    engagement_id = run_engagement.create_engagement("https://target.test")
    row = run_engagement.lookup_engagement(engagement_id)
    assert row is not None
    assert row["id"] == engagement_id
    assert row["target"] == "https://target.test"
    # Unknown or malformed ids are a clean absence, never an exception.
    assert run_engagement.lookup_engagement("00000000-0000-0000-0000-000000000000") is None
    assert run_engagement.lookup_engagement("") is None
    assert run_engagement.lookup_engagement("not-an-id") is None


def test_lookup_engagement_cli_reports_found_and_missing(store, capsys):
    engagement_id = run_engagement.create_engagement("https://target.test")
    original = sys.argv
    try:
        sys.argv = ["run_engagement.py", "--lookup", engagement_id]
        assert run_engagement.main() == 0
        found = json.loads(capsys.readouterr().out)
        assert found["found"] is True
        assert found["engagement"]["id"] == engagement_id

        sys.argv = ["run_engagement.py", "--lookup", "00000000-0000-0000-0000-000000000000"]
        assert run_engagement.main() == 0
        missing = json.loads(capsys.readouterr().out)
        assert missing["found"] is False
    finally:
        sys.argv = original
