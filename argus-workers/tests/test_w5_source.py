"""W5 acceptance tests: source target mode, route correlation and static proofs."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest
import requests

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from security_verification import route_correlation, source_mode, static_proofs
from tests.tool_verification_support import fixture_url
from tools import run_engagement

SOURCE_REPO = WORKERS / "test_fixtures" / "source-lab" / "repo"
CORRELATION_REPO = WORKERS / "test_fixtures" / "correlation-repo"


def _line_of(rel: str, needle: str) -> int:
    lines = (SOURCE_REPO / rel).read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines, start=1):
        if needle in line:
            return index
    raise AssertionError(f"{needle!r} not found in {rel}")


@pytest.fixture(autouse=True)
def _isolated_w5(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("ARGUS_SOURCE_ROOTS", raising=False)
    yield


# ── W5.1 source target mode and honest coverage ─────────────────────────


def test_url_only_engagement_does_not_run_source_tools_and_is_not_clean():
    state = source_mode.source_state("ENG-w51-url", target="https://app.example")
    assert state["state"] == "not_assessable"
    assert state["source_tools_allowed"] is False
    assert "URL-only" in state["reason"]
    result = source_mode.run_source_scan(
        "ENG-w51-url", target="https://app.example", repo_path=None
    )
    assert result["executed"] is False
    assert result["coverage_status"] == "not_assessable"
    assert result["findings"] == []
    assert result["source_tools_run"] == []
    coverage = result["coverage"]["objectives"]
    assert coverage
    for value in coverage.values():
        assert value["coverage_status"] in {"not_assessable", "unsupported"}
        assert value["reason"]
        assert value["coverage_status"] not in {"verified", "clean", "assessable"}


def test_missing_unauthorized_and_unsupported_source_are_reported_honestly(tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    missing = source_mode.source_state(
        "ENG-w51-missing",
        target="https://app.example",
        repo_path=allowed / "does-not-exist",
        allowed_roots=[allowed],
    )
    assert missing["state"] == "not_assessable"
    assert "does not exist" in missing["reason"]

    outside = tmp_path / "outside"
    outside.mkdir()
    blocked = source_mode.source_state(
        "ENG-w51-blocked",
        target="https://app.example",
        repo_path=outside,
        allowed_roots=[allowed],
    )
    assert blocked["state"] == "blocked"
    assert blocked["source_tools_allowed"] is False

    unsupported_dir = tmp_path / "unsupported"
    unsupported_dir.mkdir()
    (unsupported_dir / "notes.txt").write_text("hello", encoding="utf-8")
    unsupported = source_mode.source_state(
        "ENG-w51-unsupported",
        target="https://app.example",
        repo_path=unsupported_dir,
        allowed_roots=[tmp_path],
    )
    assert unsupported["state"] == "unsupported"
    coverage = source_mode.source_coverage_states(
        "ENG-w51-unsupported",
        target="https://app.example",
        repo_path=unsupported_dir,
        allowed_roots=[tmp_path],
    )["objectives"]
    assert coverage
    assert all(v["coverage_status"] == "unsupported" for v in coverage.values())


def test_authorized_source_scan_runs_tools_and_binds_findings_to_engagement():
    target = "https://source-lab.example"
    engagement_id = run_engagement.create_engagement(target)
    result = source_mode.run_source_scan(
        engagement_id,
        target=target,
        repo_path=SOURCE_REPO,
        allowed_roots=[WORKERS / "test_fixtures"],
        attach=True,
    )
    assert result["state"] == "authorized", result
    assert result["executed"] is True
    assert result["source_tools_run"]
    types = {f["type"] for f in result["findings"]}
    assert {"EXPOSED_SECRET", "SQL_INJECTION", "CLIENT_CONTROLLED_CURRENCY", "AI_PROMPT_CONFIG_EXPOSURE"} <= types
    attachment = result["attachment"]
    assert attachment is not None
    assert Path(attachment["evidence_file"]).is_file()
    assert attachment["findings"] > 0
    import sqlite3

    conn = sqlite3.connect(str(run_engagement.default_db_path()))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM findings WHERE engagement_id = ?", (engagement_id,)
        ).fetchall()
    finally:
        conn.close()
    assert rows
    assert any(row["type"] == "EXPOSED_SECRET" for row in rows)
    stored = json.loads(rows[0]["evidence"])
    assert "source_scan" in stored["evidence_file"]
    assert result["coverage"]["source_state"]["state"] == "authorized"


def test_repo_scan_module_exposes_authorized_source_entry_point():
    from orchestrator_pkg.repo_scan import execute_source_scan

    class _Orchestrator:
        engagement_id = "ENG-w51-orch"

    result = execute_source_scan(
        _Orchestrator(),
        "https://app.example",
        repo_path=SOURCE_REPO,
        allowed_roots=[WORKERS / "test_fixtures"],
    )
    assert result["state"] == "authorized"
    assert result["executed"] is True
    assert result["findings"]


# ── W5.2 route correlation and combined provenance ──────────────────────


def test_payment_controller_links_to_live_finding_without_duplicates():
    target = fixture_url("correlation-repo")
    live = requests.get(f"{target}/api/payments/42", timeout=8)
    assert live.status_code == 200
    assert live.json()["owner"] == "alice"
    source_lines = (CORRELATION_REPO / "app.py").read_text(encoding="utf-8").splitlines()
    body_line = next(
        i for i, line in enumerate(source_lines, start=1) if "return jsonify(payment)" in line
    )
    admin_line = next(
        i for i, line in enumerate(source_lines, start=1) if '"/admin/export"' in line
    )
    routes = route_correlation.extract_routes(CORRELATION_REPO)
    assert any(r["route"] == "/api/payments/{id}" and r["method"] == "GET" for r in routes)
    source_findings = [
        {
            "type": "BOLA",
            "file": "app.py",
            "line": body_line,
            "message": "Payment ownership is never checked before returning the payment",
            "type_detail": "missing object-level authorization",
        },
        {
            "type": "BROKEN_ACCESS_CONTROL",
            "file": "app.py",
            "line": admin_line,
            "route": "/admin/export",
            "method": "GET",
            "message": "Admin export route has no authorization check",
        },
    ]
    live_findings = [
        {
            "id": "live-pay-1",
            "type": "BOLA",
            "endpoint": f"{target}/api/payments/42",
            "method": "GET",
            "response": live.json(),
        },
        {
            "id": "live-other-1",
            "type": "XSS",
            "endpoint": f"{target}/api/other/9",
            "method": "GET",
        },
    ]
    result = route_correlation.correlate_findings(
        CORRELATION_REPO, source_findings, live_findings, commit="abc123"
    )
    correlated = [i for i in result["items"] if i["correlation_status"] == "correlated"]
    assert len(correlated) == 1
    item = correlated[0]
    provenance = item["provenance"]
    assert provenance["file"] == "app.py"
    assert provenance["line"] == body_line
    assert provenance["commit"] == "abc123"
    assert provenance["route"] == "/api/payments/{id}"
    assert provenance["method"] == "GET"
    assert provenance["object_type"] == "payment"
    assert provenance["live_finding_id"] == "live-pay-1"
    assert item["snippet_sha256"]
    assert item["live_evidence"]["response"]["owner"] == "alice"
    assert item["source_evidence"]["message"]
    # The matching live finding appears once as correlated, not as a duplicate.
    assert result["correlated_count"] == 1
    assert not any(
        i["correlation_status"] == "live_only"
        and i["live_evidence"]["id"] == "live-pay-1"
        for i in result["items"]
    )
    source_only = [i for i in result["items"] if i["correlation_status"] == "source_only"]
    assert len(source_only) == 1
    assert source_only[0]["route"] == "/admin/export"
    assert source_only[0]["live_finding_id"] is None
    live_only = [i for i in result["items"] if i["correlation_status"] == "live_only"]
    assert len(live_only) == 1
    assert live_only[0]["live_finding_id"] == "live-other-1"


# ── W5.3 static proof contracts ─────────────────────────────────────────


def _proof(finding: dict, verifier, *, commit="commit-w53", allowed_roots=None):
    return verifier(
        finding,
        SOURCE_REPO,
        commit=commit,
        allowed_roots=allowed_roots or [WORKERS / "test_fixtures"],
    )


def test_static_proofs_require_file_line_commit_and_snippet_hash():
    cases = [
        ("plaintext", static_proofs.verify_plaintext_credential_storage, 'PASSWORD = "hunter2-super-secret"'),
        ("plaintext_card", static_proofs.verify_plaintext_credential_storage, 'CARD_NUMBER = "4111 1111 1111 1111"'),
        ("sqli", static_proofs.verify_code_sqli, 'SELECT * FROM users WHERE id = {user_id}'),
        ("secret", static_proofs.verify_hardcoded_secret, 'API_KEY = "sk_live_1234567890abcdef"'),
        ("currency", static_proofs.verify_client_controlled_currency, 'balance = balance * float(rate)'),
        ("ai_config", static_proofs.verify_ai_prompt_config_exposure, 'SYSTEM_PROMPT = "You are a helpful bank assistant'),
    ]
    for name, verifier, needle in cases:
        line = _line_of("app.py", needle)
        finding = {"file": "app.py", "line": line, "evidence": {}}
        verdict = _proof(finding, verifier)
        assert verdict.reproduced is True, (name, verdict)
        evidence = verdict.evidence
        assert evidence["file"] == "app.py"
        assert evidence["line"] == line
        assert evidence["commit"] == "commit-w53"
        assert evidence["snippet_sha256"] == hashlib.sha256(evidence["snippet"].encode()).hexdigest()
        assert evidence["authorized_root"]
        assert verdict.evidence_refs
        finding_out = verdict.findings[0]
        assert finding_out["evidence"]["snippet_sha256"] == evidence["snippet_sha256"]

    # Missing source -> unsupported, never verified.
    missing = static_proofs.verify_code_sqli(
        {"file": "app.py", "line": 1},
        SOURCE_REPO / "missing",
        commit="abc",
        allowed_roots=[WORKERS / "test_fixtures"],
    )
    assert missing.supported is False
    assert missing.reproduced is None
    # Missing line/file evidence -> unsupported.
    no_line = static_proofs.verify_hardcoded_secret(
        {"file": "app.py"}, SOURCE_REPO, commit="abc", allowed_roots=[WORKERS / "test_fixtures"]
    )
    assert no_line.supported is False
    # Unsupported language -> unsupported.
    txt = SOURCE_REPO / "notes.txt"
    txt.write_text("password = 'plain-text-secret'\n", encoding="utf-8")
    try:
        unsupported = static_proofs.verify_plaintext_credential_storage(
            {"file": "notes.txt", "line": 1},
            SOURCE_REPO,
            commit="abc",
            allowed_roots=[WORKERS / "test_fixtures"],
        )
        assert unsupported.supported is False
        assert "unsupported" in unsupported.reason.lower()
    finally:
        txt.unlink()
    # Commit is required when the repository is not a git checkout.
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "app.py").write_text('API_KEY = "sk_live_1234567890abcdef"\n', encoding="utf-8")
        no_commit = static_proofs.verify_hardcoded_secret(
            {"file": "app.py", "line": 1}, root, commit="", allowed_roots=[root]
        )
        assert no_commit.supported is False
        assert "commit" in no_commit.reason.lower()
    # Unauthorized root -> blocked.
    blocked = static_proofs.verify_hardcoded_secret(
        {"file": "app.py", "line": _line_of("app.py", "API_KEY")},
        SOURCE_REPO,
        commit="abc",
        allowed_roots=[WORKERS / "test_fixtures" / "w2-lab"],
    )
    assert blocked.blocked is True
    assert blocked.supported is False


def test_static_proof_negative_controls():
    controls = [
        (
            static_proofs.verify_plaintext_credential_storage,
            'DB_PASSWORD = os.environ.get("DB_PASSWORD", "")',
        ),
        (
            static_proofs.verify_code_sqli,
            'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
        ),
        (
            static_proofs.verify_hardcoded_secret,
            'DB_PASSWORD = os.environ.get("DB_PASSWORD", "")',
        ),
        (
            static_proofs.verify_client_controlled_currency,
            "RATE_TABLE = {\"USD\": 1, \"EUR\": 0.9}",
        ),
        (
            static_proofs.verify_ai_prompt_config_exposure,
            'SYSTEM_PROMPT_SAFE = "You are a helpful assistant."',
        ),
    ]
    for verifier, needle in controls:
        line = _line_of("app.py", needle)
        verdict = _proof({"file": "app.py", "line": line}, verifier)
        assert verdict.reproduced is False, (verifier.__name__, verdict)
        assert verdict.findings == []
        assert verdict.control_refs


def test_static_contract_categories_are_registered():
    from tools.verification.contracts import contract_by_id

    for contract_id, category in {
        "static-plaintext-credential-storage": "static_credential_storage",
        "static-code-sql-injection": "static_code_sqli",
        "static-hardcoded-secret": "static_secret",
        "static-client-controlled-currency": "static_client_currency",
        "static-ai-prompt-config-exposure": "static_ai_config",
    }.items():
        contract = contract_by_id(contract_id)
        assert contract is not None
        assert contract.category == category
        assert contract.supports("python")


def test_semgrep_runs_through_tool_runner_parses_findings_and_reports_partial_errors(monkeypatch):
    from tool_core.result import ToolStatus, UnifiedToolResult

    target = "https://source-lab.example"
    engagement_id = run_engagement.create_engagement(target)
    semgrep_stdout = json.dumps(
        {
            "results": [
                {
                    "check_id": "argus.test.hardcoded-secret",
                    "path": str((SOURCE_REPO / "app.py").resolve()),
                    "start": {"line": 1},
                    "extra": {
                        "severity": "ERROR",
                        "lines": "SECRET = 'test'",
                        "message": "Hardcoded secret in source",
                    },
                }
            ],
            "errors": [],
        }
    )

    def semgrep_run(self, *args, **kwargs):
        completed = UnifiedToolResult(
            tool_name="semgrep",
            stdout=semgrep_stdout,
            stderr="",
            exit_code=0,
            status=ToolStatus.SUCCESS,
        )
        completed.mark_finished()
        return completed

    # The ToolRunner path is exercised with a controlled result so the test does
    # not depend on whether semgrep is installed on the host.
    monkeypatch.setattr(
        source_mode.shutil,
        "which",
        lambda name: "/usr/bin/semgrep" if name == "semgrep" else None,
    )
    monkeypatch.setattr("tools.tool_runner.ToolRunner.run", semgrep_run)
    result = source_mode.run_source_scan(
        engagement_id,
        target=target,
        repo_path=SOURCE_REPO,
        allowed_roots=[WORKERS / "test_fixtures"],
        attach=False,
    )
    assert "semgrep" in result["source_tools_run"]
    assert result["semgrep_available"] is True
    assert result["incomplete_reason"] == ""
    semgrep_findings = [
        finding for finding in result["findings"] if str(finding["type"]).startswith("SEMGREP_")
    ]
    assert semgrep_findings
    finding = semgrep_findings[0]
    assert finding["evidence"]["file"]
    assert finding["evidence"]["line"] > 0
    assert finding["evidence"]["rule_id"]
    assert finding.get("requires_verification") is True

    # A scope/policy refusal from ToolRunner is reported as incomplete, not clean.

    def blocked_run(self, *args, **kwargs):
        blocked = UnifiedToolResult(
            tool_name="semgrep",
            stdout="",
            stderr="Target rejected: out of scope",
            exit_code=1,
            status=ToolStatus.SCOPE_ERROR,
        )
        blocked.mark_finished()
        return blocked

    monkeypatch.setattr("tools.tool_runner.ToolRunner.run", blocked_run)
    blocked = source_mode.run_source_scan(
        "ENG-w51-blocked-semgrep",
        target=target,
        repo_path=SOURCE_REPO,
        allowed_roots=[WORKERS / "test_fixtures"],
        attach=False,
    )
    assert "semgrep_incomplete" in blocked["source_tools_run"]
    assert "partial" in blocked["incomplete_reason"]
    coverage = blocked["coverage"]["objectives"]
    assert coverage and all(
        value["coverage_status"] == "not_assessable" for value in coverage.values()
    )


def test_source_scan_correlates_with_live_finding_and_object_map():
    from security_verification.object_map import (
        MappedObject,
        ObjectMap,
        save_object_map,
    )

    target = "https://source-lab.example"
    engagement_id = run_engagement.create_engagement(target)
    object_map = ObjectMap(
        engagement_id=engagement_id,
        target=target,
        objects=[
            MappedObject(
                endpoint=f"{target}/api/lookup/7",
                method="GET",
                object_type="lookup",
                object_id="7",
                owner="bob",
                role="owner",
                other_identity_access={"role": "accessor", "received_owner_data": True},
            )
        ],
    )
    save_object_map(object_map)
    live_findings = [
        {
            "id": "live-sqli-1",
            "type": "SQL_INJECTION",
            "endpoint": f"{target}/api/lookup/7",
            "method": "GET",
            "response": {"error": "sql syntax error"},
        }
    ]
    result = source_mode.run_source_scan(
        engagement_id,
        target=target,
        repo_path=SOURCE_REPO,
        allowed_roots=[WORKERS / "test_fixtures"],
        attach=False,
        live_findings=live_findings,
    )
    correlation = result["correlation"]
    assert correlation["correlated_count"] >= 1
    assert result["correlation_file"]
    assert Path(result["correlation_file"]).is_file()
    correlated = [
        item for item in correlation["items"] if item["correlation_status"] == "correlated"
    ]
    item = correlated[0]
    provenance = item["provenance"]
    assert provenance["file"] == "app.py"
    assert provenance["line"] > 0
    assert provenance["route"] == "/api/lookup/{id}"
    assert provenance["method"] == "GET"
    assert provenance["object_type"] == "lookup"
    assert provenance["live_finding_id"] == "live-sqli-1"
    assert item["runtime_object"]["endpoint"].endswith("/api/lookup/7")
    assert item["snippet_sha256"]
    assert any(
        entry["correlation_status"] == "source_only" for entry in correlation["items"]
    )
    assert not any(
        entry["correlation_status"] == "live_only"
        and entry["live_finding_id"] == "live-sqli-1"
        for entry in correlation["items"]
    )
    # Source findings keep route provenance so source_context/evidence consumers
    # see the same link instead of a disconnected correlation artifact.
    sql_findings = [
        finding
        for finding in result["findings"]
        if finding["type"] == "SQL_INJECTION"
        and finding["evidence"].get("file") == "app.py"
    ]
    assert sql_findings
    attached_items = [
        finding["evidence"]["route_correlation"]
        for finding in sql_findings
        if "route_correlation" in finding["evidence"]
    ]
    correlated_attached = [
        item for item in attached_items if item["correlation_status"] == "correlated"
    ]
    assert correlated_attached
    attached = correlated_attached[0]
    assert attached["provenance"]["route"] == "/api/lookup/{id}"
    assert attached["live_finding_id"] == "live-sqli-1"
