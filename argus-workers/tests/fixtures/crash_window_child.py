"""Child process for the Phase 12.4 Python degradation crash-window tests.

argv: <mode> <scenario> <db_path> <out_path> [engagement_id]

The child runs the real CLI code (`cmd_assess` / `cmd_resume`) against the real
SQLite engagement repos and the real SQLite checkpoint manager. Only the
orchestrator and the startup health check are test doubles: no live scanners or
LLM provider exist on this host.

Termination contract for ``mode=fresh``: the checkpoint manager wrapper
terminates the process *immediately after* the first checkpoint that carries a
phase-failed degradation entry is durably written, before the next ordinary
phase-boundary checkpoint and before any finalization write. That is exactly the
window Phase 12.4 closes.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# Child is launched as a script; make the argus-workers root importable.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

MODE, SCENARIO, DB_PATH, OUT_PATH = sys.argv[1:5]
ENGAGEMENT_ID = sys.argv[5] if len(sys.argv) > 5 else None
TARGET = "https://app.example.test/"
SCOPE = {
    "ARGUS_LOCAL_MODE": "1",
    "ARGUS_SCOPE_MODE": "allowlist",
    "ARGUS_ALLOWED_TARGETS": "app.example.test",
    "ARGUS_ALLOW_INTERNAL_TARGETS": "1",
    "ARGUS_LLM_ENABLED": "0",
}

_FAILURE_PHASE = "recon" if SCENARIO == "exception-recon" else "scan"


def _prepare_env() -> None:
    os.environ.update(SCOPE)
    os.environ.pop("DATABASE_URL", None)
    os.environ.pop("ARGUS_ALLOW_UNSCOPED", None)


def _write_engagement_id(engagement_id: str) -> None:
    with open(OUT_PATH + ".id", "w") as fh:
        fh.write(engagement_id)


class _FakeOrch:
    def __init__(self, engagement_id: str):
        self.engagement_id = engagement_id
        self.engagement_repo = None
        self.finding_repo = None

    def run(self, job):
        phase = job.get("type")
        if MODE == "fresh" and phase == _FAILURE_PHASE:
            if SCENARIO == "status-failed":
                return {
                    "status": "failed",
                    "findings_count": 0,
                    "reason": "scanner returned failure: tool exited 1",
                }
            raise RuntimeError("scanner exploded: tool exited 1")
        return {"status": "completed", "findings_count": 0}


def _install_fakes() -> None:
    import cli._local_mode as local_mode

    local_mode._run_startup_health_check = lambda: []
    local_mode._output_results = lambda *args, **kwargs: None

    def _fake_get_orchestrator(engagement_id, db_path=None, trace_id=None):
        _write_engagement_id(engagement_id)
        return _FakeOrch(engagement_id)

    local_mode._get_orchestrator = _fake_get_orchestrator


def _install_crash_on_ledger() -> None:
    """Terminate right after a checkpoint carrying a phase-failed entry."""
    from database.sqlite_checkpoint import SQLiteCheckpointManager

    real_save = SQLiteCheckpointManager.save_checkpoint
    state = {"crashed": False}

    def _save(self, engagement_id, phase, data):
        checkpoint_id = real_save(self, engagement_id, phase, data)
        if state["crashed"]:
            return checkpoint_id
        entries = data.get("degradation_ledger") if isinstance(data, dict) else None
        if isinstance(entries, list) and any(
            isinstance(entry, dict) and entry.get("category") == "phase-failed"
            for entry in entries
        ):
            state["crashed"] = True
            # Hard termination: no finally blocks, no outcome write.
            os._exit(2)
        return checkpoint_id

    SQLiteCheckpointManager.save_checkpoint = _save


def _fresh() -> None:
    import argparse

    from cli.cmd.assess import cmd_assess

    _prepare_env()
    _install_fakes()
    _install_crash_on_ledger()
    args = argparse.Namespace(
        target=TARGET,
        local=False,
        db=DB_PATH,
        aggressiveness="moderate",
        format="json",
        llm_refine=False,
        output=None,
    )
    cmd_assess(args)
    # Reaching here means the ledger checkpoint never carried the failure.
    raise SystemExit(7)


def _resume() -> None:
    import argparse

    from cli.cmd.resume import cmd_resume
    from database.sqlite_backend import SQLiteEngagementRepo
    from database.sqlite_checkpoint import SQLiteCheckpointManager

    _prepare_env()
    _install_fakes()

    captured: dict = {}
    real_delete = SQLiteCheckpointManager.delete_checkpoints

    def _capture_before_delete(self, engagement_id):
        try:
            latest = self.load_latest_checkpoint(engagement_id)
            captured["ledger"] = (latest or {}).get("data", {}).get("degradation_ledger")
        except Exception:
            captured["ledger"] = None
        return real_delete(self, engagement_id)

    SQLiteCheckpointManager.delete_checkpoints = _capture_before_delete

    args = argparse.Namespace(
        engagement_id=ENGAGEMENT_ID,
        local=False,
        db=DB_PATH,
        llm_refine=False,
        output=None,
    )
    exit_code = cmd_resume(args)
    repo = SQLiteEngagementRepo(DB_PATH)
    eng = repo.find_by_id(ENGAGEMENT_ID) or {}
    metadata = eng.get("metadata") or {}
    if isinstance(metadata, str):
        metadata = json.loads(metadata)
    outcome = metadata.get("outcome") or {}
    repo.close()
    with open(OUT_PATH, "w") as fh:
        json.dump(
            {
                "exit_code": exit_code,
                "status": outcome.get("status"),
                "limitations": outcome.get("limitations", []),
                "reasons": outcome.get("reasons", []),
                "engagement_status": eng.get("status"),
                "ledger": captured.get("ledger"),
            },
            fh,
        )


if MODE == "fresh":
    _fresh()
else:
    _resume()
