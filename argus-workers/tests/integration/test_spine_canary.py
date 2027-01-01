"""Gate-1 spine canary.

Runs the real Python and TypeScript writers against one temporary
``ARGUS_DATA_DIR`` and checks the eight spine metrics from the Gate-1 spec:

    M1 verification_results rows
    M2 findings WHERE verified=1
    M3 real ArtifactStore.createPackage -> verifyPackage round-trip
    M4 evidence_packages rows (at the writer's actual DB path)
    M5 tool_execution_log rows in argus.db
    M6 skill_invocations rows
    M7 coord_tasks WHERE status<>'READY'
    M8 fail a phase, resume, re-read: phase stays FAILED, task not COMPLETED

The target is a loopback HTTP fixture owned by this test. Nothing here reads or
writes ``~/.argus``.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import uuid
from pathlib import Path

import pytest

from database.repositories.verification_repository import VerificationRepository
from database.sqlite_backend import SQLiteFindingRepo
from orchestrator_pkg.orchestrator import Orchestrator
from orchestrator_pkg.persistence.finding_persistence_service import (
    FindingPersistenceService,
)
from tests.verification_support import serve, vulnerable_sqli_handler
from tool_core.base import ToolContext
from tools.verification_agent import VerificationAgent

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TS_HELPER = (
    _REPO_ROOT
    / "Argus-Tui"
    / "packages"
    / "opencode"
    / "test"
    / "argus"
    / "integration"
    / "spine-canary-runner.ts"
)


@pytest.fixture(autouse=True)
def _canary_env(tmp_path, monkeypatch):
    data_dir = tmp_path / "argus-data"
    data_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data_dir))
    for key in (
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
        "ARGUS_COORD_DB",
        "ARGUS_SKILL_LIBRARY",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_VERIFICATION_TEST_ENV", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)

    import post_finding_hooks

    monkeypatch.setattr(
        post_finding_hooks, "fire_finding_webhooks", lambda *a, **k: None
    )

    from tools.verification import evidence_collector

    real_init = evidence_collector.VerificationEvidenceCollector.__init__

    def _init(self, output_dir=None):
        real_init(self, output_dir or str(tmp_path / "verification-evidence"))

    monkeypatch.setattr(
        evidence_collector.VerificationEvidenceCollector, "__init__", _init
    )
    return tmp_path, data_dir


def _enable_loopback_engine(monkeypatch):
    """Use the real ReproductionEngine with the test-only loopback opt-in."""
    from tools.verification import reproduction_engine
    from tools.verification.http_guard import VerificationTargetGuard

    real_engine = reproduction_engine.ReproductionEngine

    def _guard_factory(**kwargs):
        return VerificationTargetGuard(
            engagement_id=kwargs.get("engagement_id"),
            mode=kwargs.get("mode", "allowlist"),
            allowed_targets=["127.0.0.1"],
            blocked_targets=kwargs.get("blocked_targets"),
            allow_internal=True,
        )

    def _engine():
        return real_engine(allow_internal=True, guard_factory=_guard_factory)

    monkeypatch.setattr(reproduction_engine, "ReproductionEngine", _engine)


def _run_python_verification_pipeline(assessments_db: Path, base_url: str, monkeypatch):
    """Real finding save -> verification -> persistence writes M1/M2."""
    engagement_id = f"eng-canary-{uuid.uuid4().hex[:12]}"
    finding_repo = SQLiteFindingRepo(str(assessments_db))
    verification_repo = VerificationRepository()
    try:
        service = FindingPersistenceService(
            engagement_id=engagement_id,
            finding_repo=finding_repo,
            classify_finding_type_fn=lambda _: {
                "owasp_category": "A03",
                "cwe_id": "CWE-89",
            },
        )
        _enable_loopback_engine(monkeypatch)
        endpoint = f"{base_url}/search?q=1"
        finding = {
            "type": "SQL_INJECTION",
            "severity": "HIGH",
            "endpoint": endpoint,
            "parameter": "q",
            "confidence": 0.4,
            "source_tool": "nuclei",
            "status": "PENDING",
            "evidence": {"payload": "' OR '1'='1"},
        }
        assert service.save([finding]) == 0
        saved_id = str(finding["id"])
        ctx = ToolContext(target=base_url, engagement_id=engagement_id)
        ctx._verification_input = [Orchestrator._verification_payload_finding(finding)]
        ctx._verification_repo = verification_repo
        result = VerificationAgent().execute(ctx)
        confirmed = next(
            item for item in result.findings if item.get("record_kind") == "finding"
        )
        assert confirmed["status"] == "CONFIRMED", confirmed.get("verification_reason")
        assert service.save(result.findings) == 0
        return engagement_id, saved_id
    finally:
        verification_repo.close()
        finding_repo.close()


def _run_ts_helper(data_dir: Path, base_url: str, result_path: Path) -> dict:
    if not _TS_HELPER.is_file():
        return {"helperError": f"missing TS helper: {_TS_HELPER}"}
    home_dir = data_dir.parent / "home"
    xdg = data_dir.parent / "xdg"
    home_dir.mkdir(parents=True, exist_ok=True)
    xdg.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(
        {
            "ARGUS_DATA_DIR": str(data_dir),
            "ARGUS_ALLOW_PLAINTEXT_FALLBACK": "1",
            "ARGUS_KEYCHAIN_SERVICE": f"argus-spine-canary-{os.getpid()}",
            "ARGUS_KEYCHAIN_ACCOUNT": "master-key",
            "ARGUS_LOCAL_MODE": "1",
            "ARGUS_VERIFICATION_TEST_ENV": "1",
            "CANARY_TARGET_URL": base_url,
            "CANARY_RESULT_PATH": str(result_path),
            "HOME": str(home_dir),
            "XDG_DATA_HOME": str(xdg / "share"),
            "XDG_CACHE_HOME": str(xdg / "cache"),
            "XDG_CONFIG_HOME": str(xdg / "config"),
            "XDG_STATE_HOME": str(xdg / "state"),
        }
    )
    for key in (
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
        "ARGUS_COORD_DB",
        "DATABASE_URL",
    ):
        env.pop(key, None)
    try:
        proc = subprocess.run(
            ["bun", "run", str(_TS_HELPER)],
            cwd=str(_TS_HELPER.parents[3]),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except Exception as exc:  # noqa: BLE001 - report as a canary diagnostic
        return {"helperError": f"{type(exc).__name__}: {exc}"}
    if not result_path.is_file():
        return {
            "helperError": "TS helper produced no result file",
            "returncode": proc.returncode,
            "stdout": proc.stdout[-2000:],
            "stderr": proc.stderr[-4000:],
        }
    try:
        data = json.loads(result_path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {
            "helperError": f"invalid TS helper result: {exc}",
            "returncode": proc.returncode,
            "stdout": proc.stdout[-2000:],
            "stderr": proc.stderr[-4000:],
        }
    data["returncode"] = proc.returncode
    if proc.stderr.strip():
        data["stderrTail"] = proc.stderr[-2000:]
    return data


def _count(db_path: Path | str, sql: str) -> tuple[int, str]:
    path = Path(str(db_path))
    if not path.is_file():
        return 0, f"database missing: {path}"
    try:
        with sqlite3.connect(str(path)) as conn:
            row = conn.execute(sql).fetchone()
        return int(row[0] if row and row[0] is not None else 0), ""
    except sqlite3.Error as exc:
        return 0, f"{type(exc).__name__}: {exc}"


def _scalar(db_path: Path | str, sql: str) -> tuple[str | None, str]:
    path = Path(str(db_path))
    if not path.is_file():
        return None, f"database missing: {path}"
    try:
        with sqlite3.connect(str(path)) as conn:
            row = conn.execute(sql).fetchone()
        return (None if row is None else str(row[0])), ""
    except sqlite3.Error as exc:
        return None, f"{type(exc).__name__}: {exc}"


def test_gate1_spine_canary(_canary_env, monkeypatch):
    tmp_path, data_dir = _canary_env
    data_dir = data_dir.resolve()
    assessments_db = data_dir / "assessments" / "assessments.db"
    root_db = data_dir / "argus.db"

    pipeline_error = ""
    python_engagement_id = ""
    saved_finding_id = ""

    ts_result: dict = {}
    # The fixture creates the default local-store parent, as a real operator
    # install does. The writers still have to create the tables and rows.
    assessments_db.parent.mkdir(parents=True, exist_ok=True)
    with serve(vulnerable_sqli_handler()) as base_url:
        try:
            python_engagement_id, saved_finding_id = _run_python_verification_pipeline(
                assessments_db, base_url, monkeypatch
            )
        except Exception as exc:  # noqa: BLE001 - keep checking other metrics
            pipeline_error = f"{type(exc).__name__}: {exc}"

        ts_result = _run_ts_helper(data_dir, base_url, tmp_path / "ts-result.json")

    metrics: dict[str, dict] = {}

    # M1: verification_results rows in assessments.db.
    m1_count, m1_error = _count(
        assessments_db, "SELECT COUNT(*) FROM verification_results"
    )
    metrics["M1"] = {
        "name": "verification_results rows",
        "db": str(assessments_db),
        "query": "SELECT COUNT(*) FROM verification_results",
        "value": m1_count,
        "pass": m1_count >= 1,
        "error": m1_error or pipeline_error,
    }

    # M2: verified findings in assessments.db.
    m2_count, m2_error = _count(
        assessments_db, "SELECT COUNT(*) FROM findings WHERE verified=1"
    )
    metrics["M2"] = {
        "name": "verified findings",
        "db": str(assessments_db),
        "query": "SELECT COUNT(*) FROM findings WHERE verified=1",
        "value": m2_count,
        "pass": m2_count >= 1,
        "error": m2_error or pipeline_error,
    }

    # M3: real ArtifactStore.createPackage -> verifyPackage round-trip.
    m3_info = ts_result.get("m3", {}) if isinstance(ts_result, dict) else {}
    m3_manifest = str(m3_info.get("manifestPath") or "")
    m3_exists = bool(m3_manifest) and Path(m3_manifest).is_file()
    m3_inside_temp = bool(m3_manifest) and str(Path(m3_manifest).resolve()).startswith(
        str(data_dir)
    )
    m3_intact = bool(m3_info.get("intact"))
    m3_error = str(m3_info.get("error") or "")
    if ts_result.get("helperError"):
        m3_error = m3_error or str(ts_result["helperError"])
    metrics["M3"] = {
        "name": "evidence package self-verifies (real createPackage -> verifyPackage)",
        "manifest_path": m3_manifest,
        "file_exists": m3_exists,
        "path_inside_argus_data_dir": m3_inside_temp,
        "valid": m3_info.get("valid"),
        "integrity": m3_info.get("integrity"),
        "pending_condition": "INTACT",
        "pass": m3_exists and m3_inside_temp and m3_intact,
        "error": m3_error
        or ("" if m3_intact else f"verifyPackage result: {m3_info.get('integrity')}"),
    }

    # M4: evidence_packages rows at the DB path saveEvidencePackage really targets.
    m4_info = ts_result.get("m4", {}) if isinstance(ts_result, dict) else {}
    m4_writer_db = str(m4_info.get("writerDbPath") or "")
    m4_root_db = str(m4_info.get("rootDbPath") or root_db)
    m4_writer_count, m4_writer_error = _count(
        m4_writer_db, "SELECT COUNT(*) FROM evidence_packages"
    )
    m4_root_count, m4_root_error = _count(
        m4_root_db, "SELECT COUNT(*) FROM evidence_packages"
    )
    m4_error = str(m4_info.get("error") or "") or m4_writer_error
    if ts_result.get("helperError"):
        m4_error = m4_error or str(ts_result["helperError"])
    metrics["M4"] = {
        "name": "evidence_packages rows",
        "resolved_writer_db_path": m4_writer_db,
        "writer_db_query": "SELECT COUNT(*) FROM evidence_packages",
        "writer_db_value": m4_writer_count,
        "root_argus_db_path": m4_root_db,
        "root_argus_db_value": m4_root_count,
        "root_argus_db_error": m4_root_error,
        "pass": bool(m4_writer_db) and m4_writer_count >= 1,
        "error": m4_error,
    }

    # M5: tool_execution_log rows in argus.db (exact spec location).
    m5_info = ts_result.get("m5", {}) if isinstance(ts_result, dict) else {}
    m5_writer_db = str(m5_info.get("writerDbPath") or "")
    m5_root_count, m5_root_error = _count(
        root_db, "SELECT COUNT(*) FROM tool_execution_log"
    )
    m5_writer_count, m5_writer_error = _count(
        m5_writer_db, "SELECT COUNT(*) FROM tool_execution_log"
    )
    m5_error = m5_root_error
    if ts_result.get("helperError"):
        m5_error = m5_error or str(ts_result["helperError"])
    metrics["M5"] = {
        "name": "tool execution log in argus.db",
        "db": str(root_db),
        "query": "SELECT COUNT(*) FROM tool_execution_log",
        "value": m5_root_count,
        "writer_targeted_db_path": m5_writer_db,
        "writer_targeted_db_value": m5_writer_count,
        "writer_targeted_db_error": m5_writer_error,
        "pass": m5_root_count >= 1,
        "error": m5_error or str(m5_info.get("error") or ""),
    }

    # M6: skill delivery receipts through the real skill activation path.
    m6_error = ""
    try:
        from supervision import capabilities

        index = capabilities.load_skill_index() or {}
        skills = [item for item in index.get("skills") or [] if isinstance(item, dict)]
        assert skills, "bundled skill library has no skills"
        skill = skills[0]
        skill_id = str(skill.get("id") or "")
        skill_phase = str((skill.get("phases") or ["recon"])[0])
        receipt = capabilities.activate_skill(
            python_engagement_id or f"eng-canary-m6-{uuid.uuid4().hex[:12]}",
            skill_id,
            phase=skill_phase,
            reason="Gate-1 spine canary",
            db_path=assessments_db,
        )
        if not receipt.get("loaded"):
            m6_error = f"skill did not load: {receipt.get('reason') or receipt}"
    except Exception as exc:  # noqa: BLE001
        m6_error = f"{type(exc).__name__}: {exc}"
    m6_count, m6_count_error = _count(
        assessments_db, "SELECT COUNT(*) FROM skill_invocations"
    )
    metrics["M6"] = {
        "name": "skill delivery receipts",
        "db": str(assessments_db),
        "query": "SELECT COUNT(*) FROM skill_invocations",
        "value": m6_count,
        "pass": m6_count >= 1,
        "error": m6_error or m6_count_error,
    }

    # M7: coordination tasks moved past READY through the real runtime wiring.
    m7_error = ""
    m7_result: dict = {}
    try:
        from coordination.runtime import record_tool_run
        from tools import run_engagement

        m7_eng = run_engagement.create_engagement(
            "http://127.0.0.1", db_path=assessments_db
        )
        evidence_file = data_dir / "evidence" / m7_eng / "canary-evidence.json"
        evidence_file.parent.mkdir(parents=True, exist_ok=True)
        evidence_file.write_text(json.dumps({"target": "http://127.0.0.1"}), encoding="utf-8")
        m7_result = record_tool_run(
            m7_eng,
            tool="spine_canary_probe",
            outcome_class="FINDING",
            evidence_ref=str(evidence_file),
            finding_ids=[saved_finding_id or "canary-finding"],
            finding_count=1,
            target="http://127.0.0.1",
            db_path=assessments_db,
        )
        if not m7_result.get("recorded"):
            m7_error = f"record_tool_run not recorded: {m7_result}"
    except Exception as exc:  # noqa: BLE001
        m7_error = f"{type(exc).__name__}: {exc}"
    m7_count, m7_count_error = _count(
        assessments_db,
        "SELECT COUNT(*) FROM coord_tasks WHERE status<>'READY'",
    )
    metrics["M7"] = {
        "name": "coordination tasks progress",
        "db": str(assessments_db),
        "query": "SELECT COUNT(*) FROM coord_tasks WHERE status<>'READY'",
        "value": m7_count,
        "writer_result": m7_result,
        "pass": m7_count >= 1,
        "error": m7_error or m7_count_error,
    }

    # M8: behavioural ledger honesty. Re-read the phase and task rows from the
    # TS per-engagement database after resumeCommand.
    m8_info = ts_result.get("m8", {}) if isinstance(ts_result, dict) else {}
    m8_db = str(m8_info.get("dbPath") or "")
    m8_phase_status, m8_phase_error = _scalar(
        m8_db, "SELECT status FROM phases WHERE id='phase-scan'"
    )
    m8_task_status, m8_task_error = _scalar(
        m8_db, "SELECT status FROM assessment_tasks WHERE id='task-phase-scan'"
    )
    m8_phase_status = m8_phase_status or m8_info.get("phaseStatus")
    m8_task_status = m8_task_status or m8_info.get("taskStatus")
    m8_error = (
        str(m8_info.get("error") or "")
        or str(m8_info.get("resumeError") or "")
        or m8_phase_error
        or m8_task_error
    )
    if ts_result.get("helperError"):
        m8_error = m8_error or str(ts_result["helperError"])
    m8_pass = m8_phase_status == "FAILED" and m8_task_status not in (
        None,
        "COMPLETED",
    )
    metrics["M8"] = {
        "name": "ledger honesty after failed phase resume",
        "db": m8_db,
        "phase_status": m8_phase_status,
        "task_status": m8_task_status,
        "expected": "phase=FAILED and task!=COMPLETED",
        "executions": m8_info.get("executions"),
        "resume_message": m8_info.get("message"),
        "pass": m8_pass,
        "error": m8_error,
    }

    failed = [key for key, value in metrics.items() if not value["pass"]]
    report = {
        "argus_data_dir": str(data_dir),
        "root_db": str(root_db),
        "assessments_db": str(assessments_db),
        "python_pipeline": {
            "engagement_id": python_engagement_id,
            "finding_id": saved_finding_id,
            "error": pipeline_error,
        },
        "ts_helper": ts_result,
        "metrics": metrics,
        "failed": failed,
        "passed": [key for key in metrics if key not in failed],
    }
    print("SPINE_CANARY_REPORT " + json.dumps(report, indent=2, default=str))
    assert not failed, f"Gate-1 spine canary failures: {', '.join(failed)}"
