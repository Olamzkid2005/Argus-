"""Child process for Phase 12.3 Python real-restart tests.

argv: <mode> <scenario> <db_path> <out_path> [engagement_id]

The child executes the real CLI command code (`cmd_assess` or `cmd_resume`)
against the real SQLite repos/checkpoint manager. Only the orchestrator and
startup health check are test doubles because no live scanners/LLM provider
are available on this host.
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


def _prepare_env() -> None:
    os.environ.update(SCOPE)
    os.environ.pop("DATABASE_URL", None)
    os.environ.pop("ARGUS_ALLOW_UNSCOPED", None)


def _write_engagement_id(engagement_id: str) -> None:
    with open(OUT_PATH + ".id", "w") as fh:
        fh.write(engagement_id)


class _CoveragePlan:
    def get_coverage_report(self):
        return {
            "coverage_pct": 0.5,
            "activated_count": 1,
            "total_phases": 2,
            "coverage_gaps": [
                {
                    "name": "exploit",
                    "reason": "no installed tool provides capability code_analysis",
                }
            ],
            "degradations": [],
        }


def _install_fakes() -> None:
    import cli._local_mode as local_mode

    local_mode._run_startup_health_check = lambda: []
    local_mode._output_results = lambda *args, **kwargs: None

    class _FakeOrch:
        def __init__(self, engagement_id: str):
            self.engagement_id = engagement_id
            self.engagement_repo = None
            self.finding_repo = None
            if SCENARIO == "capability":
                self._adaptive_plan = _CoveragePlan()

        def run(self, job):
            phase = job.get("type")
            if phase == "recon":
                if SCENARIO == "llm":
                    from llm_service import LLMService

                    class _DeadClient:
                        model = "dead-model"

                        def is_available(self) -> bool:
                            return True

                        def chat_sync(self, **kwargs):
                            raise RuntimeError(
                                "LLM call failed (non-retryable): HTTP 403"
                            )

                    result = LLMService(llm_client=_DeadClient()).chat_json(
                        "system", "user"
                    )
                    assert result.get("_fallback") is True
                return {"status": "completed", "findings_count": 0}

            if phase == "scan":
                if SCENARIO == "verification" and self.finding_repo is not None:
                    self.finding_repo.create_finding(
                        engagement_id=self.engagement_id,
                        finding_type="sqli",
                        severity="HIGH",
                        endpoint=TARGET + "item?id=1",
                        evidence={"parameter": "id"},
                        confidence=0.3,
                        source_tool="test_scanner",
                        status="PENDING",
                    )
                return {"status": "completed", "findings_count": 1}

            if phase == "analyze" and MODE == "fresh":
                # Hard crash before finalization, after the previous phase
                # checkpoint has been committed.
                os._exit(0)
            return {"status": "completed", "findings_count": 0}

    def _fake_get_orchestrator(engagement_id, db_path=None, trace_id=None):
        _write_engagement_id(engagement_id)
        return _FakeOrch(engagement_id)

    local_mode._get_orchestrator = _fake_get_orchestrator

    if SCENARIO == "verification" and MODE == "fresh":
        # Make the real _auto_verify_findings path observe a verifier failure.
        import tools.finding_verifier as finding_verifier

        async def _broken_verify(*args, **kwargs):
            raise RuntimeError("verifier temporary failure")

        finding_verifier.verify_finding = _broken_verify


def _fresh() -> None:
    import argparse

    from cli.cmd.assess import cmd_assess

    _prepare_env()
    _install_fakes()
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
    # For fresh mode, os._exit in analyze must already have happened.
    raise SystemExit(2)


def _resume() -> None:
    import argparse

    from cli.cmd.resume import cmd_resume
    from database.sqlite_backend import SQLiteEngagementRepo

    _prepare_env()
    _install_fakes()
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
            },
            fh,
        )


if MODE == "fresh":
    _fresh()
else:
    _resume()
