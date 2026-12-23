#!/usr/bin/env python3
"""Generate inspectable scenario traces and performance measurements for AISIP-01.

Run from the repository worktree:

    argus-workers/.venv/bin/python argus-workers/tools/supervision_evidence.py
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

WORKERS = Path(__file__).resolve().parent.parent
PROJECT_ROOT = WORKERS.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))
if str(WORKERS / "tools") not in sys.path:
    sys.path.insert(0, str(WORKERS / "tools"))

os.environ["ARGUS_LOCAL_MODE"] = "1"

from supervision import capabilities, objectives, progress, subagents  # noqa: E402
from tools import run_engagement, run_intel_brief  # noqa: E402
from tools.ctf_ledger import apply_updates  # noqa: E402

BASE = datetime(2026, 12, 22, 10, 0, tzinfo=UTC)
OUT_DIR = PROJECT_ROOT / "docs" / "reports" / "autonomous-investigation-supervision" / "evidence"


def at(seconds: float) -> str:
    return (BASE + timedelta(seconds=seconds)).isoformat()


def fresh(tmp: Path, name: str) -> tuple[Path, str]:
    db = tmp / f"{name}.db"
    data = tmp / f"{name}-data"
    os.environ["ARGUS_RUN_DB"] = str(db)
    os.environ["ARGUS_DATA_DIR"] = str(data)
    engagement_id = run_engagement.create_engagement("https://app.example.test", db_path=db)
    return db, engagement_id


def event_names(db: Path, engagement_id: str) -> list[str]:
    import sqlite3

    conn = sqlite3.connect(str(db))
    try:
        rows = conn.execute(
            "SELECT event_type FROM supervision_events WHERE engagement_id = ? ORDER BY created_at, rowid",
            (engagement_id,),
        ).fetchall()
    finally:
        conn.close()
    return sorted({str(row[0]) for row in rows})


def insert_finding(db: Path, engagement_id: str, finding_id: str) -> None:
    import sqlite3

    conn = sqlite3.connect(str(db))
    try:
        conn.execute(
            """INSERT INTO findings
               (id, engagement_id, type, title, severity, confidence, endpoint, evidence,
                source_tool, status, verified, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                finding_id,
                engagement_id,
                "auth_bypass",
                "Verified partner JWT confusion",
                "HIGH",
                0.9,
                f"https://app.example.test/finding/{finding_id}",
                json.dumps({"verification_result_id": "vr-1", "proof_status": "reproduced", "evidence_file": "/tmp/ev.json"}),
                "finding_verifier",
                "verified",
                1,
                at(0),
                at(0),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def scenario_a(tmp: Path) -> dict[str, Any]:
    db, eng = fresh(tmp, "scen-a")
    subagents.start_subagent(
        eng, "scen-a", parent_agent_id="parent", agent="general", objective="Map partner API",
        limits={"stagnation_seconds": 50, "hard_runtime_seconds": 500}, db_path=db, now_ts=at(0),
    )
    subagents.publish_progress(
        eng, "scen-a",
        {"tools_invoked": ["httpx"], "endpoints_examined": ["https://app.example.test/api/partner/v1"],
         "new_evidence": ["EVIDENCE: partner login endpoint"], "next_proposed_action": "Test JWT"},
        db_path=db, now_ts=at(5),
    )
    state = subagents.get_subagent_state(eng, "scen-a", db_path=db)
    assert state["progress"]["revision"] == 2
    subagents.record_redirect(eng, "scen-a", "Test JWT alg confusion first", db_path=db, now_ts=at(6))
    checkpoint = subagents.request_checkpoint(eng, "scen-a", reason="scenario checkpoint", db_path=db, now_ts=at(7))
    assert checkpoint["saved"] is True
    stopped = subagents.terminate_subagent(eng, "scen-a", reason="operator_terminated", db_path=db, now_ts=at(8))
    assert stopped["status"] == "cancelled"
    found = subagents.get_findings_evidence(eng, "scen-a", db_path=db)
    assert found["found"] and found["latest_checkpoint"]
    names = event_names(db, eng)
    required = {
        "subagent.started", "subagent.progress", "subagent.evidence.discovered",
        "subagent.redirected", "subagent.checkpoint.requested", "subagent.checkpoint.saved",
        "subagent.termination.requested", "subagent.terminated",
    }
    assert required <= set(names), sorted(required - set(names))
    return {
        "title": "Live supervision: progress, inspect, redirect, checkpoint, terminate",
        "assertions": ["progress revision 2 recorded", "redirect recorded", "checkpoint saved",
                       "termination status cancelled", "evidence and checkpoint preserved after terminate"],
        "events": names,
        "final_lifecycle_status": stopped["status"],
        "preserved_evidence": len(found["new_evidence"]),
    }


def scenario_b(tmp: Path) -> dict[str, Any]:
    db, eng = fresh(tmp, "scen-b")
    objectives.set_original_goal(eng, "Find the 4 flags in this public lab", target="https://app.example.test", db_path=db)
    subagents.start_subagent(
        eng, "scen-b-old", agent="general", objective="Test JWT",
        limits={"stagnation_seconds": 5, "checkpoint_grace_seconds": 2, "hard_runtime_seconds": 500},
        db_path=db, now_ts=at(0),
    )
    subagents.publish_progress(eng, "scen-b-old", {"new_evidence": ["EVIDENCE: old clue"]}, db_path=db, now_ts=at(1))
    first = subagents.supervise_subagent(eng, "scen-b-old", now_ts=at(7), db_path=db)
    assert first["action"] == "checkpoint" and first["reason"] == "stagnation"
    subagents.request_checkpoint(eng, "scen-b-old", reason="stagnation", db_path=db, now_ts=at(7))
    second = subagents.supervise_subagent(eng, "scen-b-old", now_ts=at(10), db_path=db)
    assert second["action"] == "replace"
    prep = subagents.prepare_replacement(eng, "scen-b-old", db_path=db, now_ts=at(10))
    assert prep["allowed"] is True
    assert prep["handover"]["original_objective"] == "Find the 4 flags in this public lab"
    started = subagents.start_subagent(
        eng, "scen-b-new", agent="general", objective="Continue JWT", replacement_of="scen-b-old",
        db_path=db, now_ts=at(11),
    )
    assert started["lifecycle"]["metadata"]["limits"]["stagnation_seconds"] == 5.0
    old = subagents.get_subagent_state(eng, "scen-b-old", db_path=db)
    assert old["lifecycle"]["status"] == "replaced" and old["lifecycle"]["replaced_by"] == "scen-b-new"
    duplicate = subagents.prepare_replacement(eng, "scen-b-old", db_path=db, now_ts=at(12))
    assert duplicate["allowed"] is False and "duplicate" in duplicate["reason"]
    names = event_names(db, eng)
    assert "subagent.recovered" in names
    return {
        "title": "Stagnation to checkpoint, handover, single replacement and duplicate block",
        "assertions": ["stagnation requested checkpoint", "grace honoured then replace recommended",
                       "handover preserved goal/evidence", "old lifecycle replaced_by new",
                       "duplicate replacement blocked", "recovered event emitted"],
        "events": names,
        "supervision_sequence": [first["action"], second["action"]],
        "old_status": old["lifecycle"]["status"],
        "duplicate_blocked_reason": duplicate["reason"],
    }


def scenario_c(tmp: Path) -> dict[str, Any]:
    db, eng = fresh(tmp, "scen-c")
    objectives.set_original_goal(eng, "Find partner API auth bypass", target="https://app.example.test", db_path=db)
    for index in range(3):
        progress.record_tool_call(
            eng, "curl", endpoint="https://app.example.test/api/v1/profile",
            outcome_class="INCONCLUSIVE", response_class="auth_401", now_ts=at(index), db_path=db,
        )
    evaluation = progress.evaluate_investigation(eng, now_ts=at(400), db_path=db)
    assert evaluation["detected"] is True
    result = progress.replan_investigation(eng, now_ts=at(400), max_consecutive=1, cooldown_seconds=0, db_path=db)
    assert result["replanned"] is True
    progress.record_replan_outcome(eng, result["decision_id"], "material_progress", db_path=db)
    blocked = progress.replan_investigation(
        eng, now_ts=at(401), force=True, max_consecutive=1, max_total=1, cooldown_seconds=0, db_path=db
    )
    assert blocked["replanned"] is False and blocked["blocker"]["explicit"] is True
    names = event_names(db, eng)
    for required in (
        "investigation.stagnation.detected", "investigation.replan.started",
        "investigation.strategy.changed", "investigation.blocker.recorded",
        "investigation.replan.blocked",
    ):
        assert required in names, required
    return {
        "title": "Deterministic stagnation, strategy switch, bounds and explicit blocker",
        "assertions": ["stagnation reasons detected", "strategy switched", "outcome recorded resets counter",
                       "budget exhausted emits explicit blocker", "blocker objective recorded"],
        "events": names,
        "trigger_reasons": evaluation["reasons"],
        "selected_strategy": result["selected_strategy"].get("strategy_key"),
        "selected_tools": result["tools"],
        "blocker_reason": blocked["blocker"]["reason"],
    }


def scenario_d(tmp: Path) -> dict[str, Any]:
    db, eng = fresh(tmp, "scen-d")
    classes = {
        "401": progress.classify_response(401)["class"],
        "403": progress.classify_response(403)["class"],
        "404": progress.classify_response(404)["class"],
        "429": progress.classify_response(429)["class"],
        "5xx": progress.classify_response(503)["class"],
        "timeout": progress.classify_response(timed_out=True)["class"],
        "tool_failure": progress.classify_response(tool_failure=True)["class"],
    }
    assert len(set(classes.values())) == 7
    applied = progress.apply_response_consequence(
        eng, status_code=429, endpoint="https://app.example.test/api", tool="httpx", base_rps=10.0, db_path=db
    )
    assert applied["backpressure"]["applied"] is True
    created = progress.upsert_hypothesis(eng, "JWT HS256 key confusion on partner API", hypothesis_id="hyp-d", db_path=db)
    assert created["created"] is True
    duplicate = progress.upsert_hypothesis(eng, "jwt hs256 key confusion on partner api!", db_path=db)
    assert duplicate["duplicate"] is True and duplicate["hypothesis_id"] == "hyp-d"
    rejected = progress.reject_hypothesis(
        eng, "hyp-d", rationale="Partner endpoint rejects HS256 even with tenant key",
        evidence_fingerprint="fp-d-1", test_performed="HS256 confusion", endpoint="https://app.example.test/api",
        tool="jwt_tool", db_path=db,
    )
    assert rejected["recorded"] is True
    same = progress.reopen_hypothesis(eng, "hyp-d", new_evidence_fingerprint="fp-d-1", db_path=db)
    assert same["reopened"] is False
    reopened = progress.reopen_hypothesis(eng, "hyp-d", new_evidence_fingerprint="fp-d-2", db_path=db)
    assert reopened["reopened"] is True
    names = event_names(db, eng)
    assert "subagent.hypothesis.rejected" in names and "investigation.hypothesis.reopened" in names
    return {
        "title": "Distinct failure classes, shared rate backpressure, canonical hypothesis dedupe/reject/reopen",
        "assertions": ["7 distinct response classes", "429 applied shared budget backpressure",
                       "reworded hypothesis deduped", "rejection required provenance",
                       "same fingerprint did not reopen; new fingerprint reopened"],
        "events": names,
        "classification": classes,
        "effective_rps_after_429": applied["backpressure"]["effective_rps"],
        "negative_result_id": rejected["negative_result"]["id"],
    }


def scenario_e(tmp: Path) -> dict[str, Any]:
    db, eng = fresh(tmp, "scen-e")
    discovery = capabilities.discover_capabilities(
        eng, "Test JWT token security on partner API", "https://app.example.test",
        domain="authentication", db_path=db,
    )
    assert discovery["available"] is True and discovery["available_tools"]
    assert discovery["authorization"] == {"grants_execution": False}
    skill = capabilities.select_skill_for_investigation(
        eng, "Test JWT token security on partner API", "https://app.example.test",
        domain="authentication", db_path=db,
    )
    assert skill["loaded"] is True, skill
    assert skill["receipt_id"] and skill["mapped_tools"], skill.get("missing_dependencies")
    tool = skill["mapped_tools"][0]
    capabilities.record_tool_selection(eng, tool, reason="selected by loaded skill", task_id="scen-e", db_path=db)
    capabilities.record_tool_execution(
        eng, tool, outcome="completed", outcome_class="INCONCLUSIVE",
        evidence_refs=["evidence/scen-e.json"], task_id="scen-e", db_path=db,
    )
    receipts = capabilities.list_skill_invocations(eng, db_path=db)
    assert receipts and receipts[0]["loaded"] is True and receipts[0]["executed"] is True
    names = event_names(db, eng)
    for required in ("skill.selected", "skill.loaded", "tool.selected", "tool.execution.completed"):
        assert required in names, required
    return {
        "title": "Capability discovery, context skill activation, governed tool receipt and skill completion",
        "assertions": ["capability map available without execution grant", "skill loaded with real receipt",
                       "mapped tool selected and executed via governed receipt",
                       "skill marked executed only after mapped tool execution"],
        "events": names,
        "skill_id": skill["skill_id"],
        "mapped_tool": tool,
        "receipt_id": skill["receipt_id"],
        "policy_source": discovery["policy"].get("source"),
    }


def scenario_f(tmp: Path) -> dict[str, Any]:
    db, eng = fresh(tmp, "scen-f")
    text = "Capture all 4 CTF flags"
    objectives.set_original_goal(eng, text, target="https://app.example.test", db_path=db)
    apply_updates(eng, objective=text, flags_total=4, flag_format="flag{...}", db_path=db)
    blocked = objectives.finalize_engagement(eng, db_path=db)
    assert blocked["completed"] is False
    insert_finding(db, eng, "scen-f-finding")
    audit = objectives.objective_audit(eng, db_path=db)
    assert audit["findings_cannot_satisfy_flags"] is True and audit["complete"] is False
    for index in range(1, 5):
        apply_updates(
            eng, objective=text, flags_total=4, flag_format="flag{...}",
            flag_updates=[{"flag_id": f"flag-{index}", "status": "captured",
                           "value": f"flag{{scenario-value-{index}}}", "evidence_ref": f"evidence/scen-f-{index}.txt"}],
            db_path=db,
        )
    audit = objectives.objective_audit(eng, db_path=db)
    assert audit["complete"] is True and audit["ctf"]["verified_flag_objectives"] == 4
    done = objectives.finalize_engagement(eng, db_path=db)
    assert done["completed"] is True
    names = event_names(db, eng)
    assert "engagement.completed" in names and "engagement.completion.blocked" in names
    return {
        "title": "CTF four-flag objective ledger, evidence gates, completion block and finalization",
        "assertions": ["one objective per declared flag", "completion blocked while flags unresolved",
                       "verified finding did not satisfy flag", "4 captured flags verified exact value+evidence",
                       "independent audit complete", "engagement.completed emitted"],
        "events": names,
        "audit_total": audit["total"],
        "audit_verified": audit["verified"],
        "ctf_consistent": audit["ctf"]["consistent"],
        "flag_values_verified": 4,
    }


def stats(samples: list[float]) -> dict[str, float]:
    if not samples:
        return {}
    ordered = sorted(samples)
    p95_index = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return {
        "samples": len(ordered),
        "min_ms": round(min(ordered), 3),
        "median_ms": round(statistics.median(ordered), 3),
        "mean_ms": round(statistics.mean(ordered), 3),
        "p95_ms": round(ordered[p95_index], 3),
        "max_ms": round(max(ordered), 3),
    }


def timed(fn: Callable[[], Any], n: int) -> tuple[list[float], Any]:
    samples: list[float] = []
    last: Any = None
    for _ in range(n):
        start = time.perf_counter()
        last = fn()
        samples.append((time.perf_counter() - start) * 1000.0)
    return samples, last


def measure_performance(tmp: Path) -> dict[str, Any]:
    db, eng = fresh(tmp, "perf")
    objectives.set_original_goal(eng, "Find the 4 flags in this public lab", target="https://app.example.test", db_path=db)
    measurements: dict[str, Any] = {}
    counter = {"n": 0}

    def start_once():
        counter["n"] += 1
        return subagents.start_subagent(
            eng, f"perf-task-{counter['n']}", agent="general", objective="Benchmark task",
            limits={"stagnation_seconds": 5, "hard_runtime_seconds": 500}, db_path=db, now_ts=at(counter["n"]),
        )

    samples, last_started = timed(start_once, 20)
    measurements["start_subagent"] = stats(samples)

    progress_samples = []
    for index in range(1, 11):
        def publish_once(i=index):
            return subagents.publish_progress(
                eng, "perf-task-1",
                {"new_evidence": [f"EVIDENCE: benchmark clue {i}"], "tools_invoked": ["httpx"]},
                db_path=db, now_ts=at(100 + i),
            )
        samples, _ = timed(publish_once, 1)
        progress_samples.extend(samples)
    measurements["publish_progress"] = stats(progress_samples)
    measurements["list_subagents"] = stats(timed(lambda: subagents.list_subagents(eng, active_only=True, db_path=db), 20)[0])
    measurements["inspect_subagent_state"] = stats(timed(lambda: subagents.get_subagent_state(eng, "perf-task-1", db_path=db), 20)[0])
    measurements["request_checkpoint"] = stats(timed(lambda: subagents.request_checkpoint(eng, "perf-task-1", reason="benchmark", db_path=db), 10)[0])
    measurements["terminate_subagent"] = stats(
        timed(lambda: subagents.terminate_subagent(eng, "perf-task-2", reason="operator_terminated", db_path=db), 1)[0]
    )

    obj_counter = {"n": 0}

    def create_obj_once():
        obj_counter["n"] += 1
        return objectives.create_objective(eng, f"Benchmark objective {obj_counter['n']}", objective_id=f"perf-obj-{obj_counter['n']}", db_path=db)

    measurements["create_objective"] = stats(timed(create_obj_once, 20)[0])
    measurements["objective_audit"] = stats(timed(lambda: objectives.objective_audit(eng, db_path=db), 10)[0])

    ctf_db, ctf_eng = fresh(tmp, "perf-ctf")
    measurements["ctf_seed_four_flags"] = stats(
        timed(lambda: apply_updates(ctf_eng, objective="Capture 4 flags", flags_total=4, flag_format="flag{...}", db_path=ctf_db), 5)[0]
    )

    capability_samples = []
    discovery_samples = []
    for phase in ("recon", "replan", "verify", "explore", "report"):
        def discover(p=phase):
            return capabilities.discover_capabilities(
                eng, "Test JWT token security on partner API", "https://app.example.test",
                phase=p, domain="authentication", db_path=db,
            )
        capability_samples.extend(timed(discover, 1)[0])
        discovery_samples.extend(timed(discover, 1)[0])
    measurements["capability_discovery"] = stats(discovery_samples)
    skill = capabilities.select_skill_for_investigation(
        eng, "Test JWT token security on partner API", "https://app.example.test",
        phase="bench", domain="authentication", db_path=db,
    )
    skill_id = skill.get("skill_id", "")
    activation_samples = []
    if skill_id:
        activation_samples, _ = timed(
            lambda: capabilities.activate_skill(eng, skill_id, phase="bench", dedupe=False, db_path=db), 5
        )
    measurements["skill_activation_with_real_load"] = stats(activation_samples)

    classify_start = time.perf_counter()
    for _ in range(200):
        for code in (401, 403, 404, 429, 500):
            progress.classify_response(code)
    classify_total_ms = (time.perf_counter() - classify_start) * 1000.0
    measurements["classify_response_1000_calls"] = {
        "samples": 1,
        "total_ms": round(classify_total_ms, 3),
        "per_call_us": round((classify_total_ms / 1000.0) * 1000.0, 3),
    }

    replan_samples = []
    for index in range(2):
        rdb, reng = fresh(tmp, f"perf-replan-{index}")
        objectives.set_original_goal(reng, "Find partner API auth bypass", target="https://app.example.test", db_path=rdb)
        for k in range(3):
            progress.record_tool_call(
                reng, "curl", endpoint="https://app.example.test/api/v1/profile",
                outcome_class="INCONCLUSIVE", response_class="auth_401", now_ts=at(k), db_path=rdb,
            )

        def replan_once(db_path=rdb, engagement=reng):
            return progress.replan_investigation(
                engagement, now_ts=at(400), max_consecutive=2, cooldown_seconds=0, db_path=db_path
            )

        replan_samples.extend(timed(replan_once, 1)[0])
    measurements["replan_investigation"] = stats(replan_samples)

    brief_samples = []
    bdb, beng = fresh(tmp, "perf-brief")
    objectives.set_original_goal(beng, "Find the 4 flags in this public lab", target="https://app.example.test", db_path=bdb)
    apply_updates(beng, objective="Find the 4 flags in this public lab", flags_total=4, flag_format="flag{...}", db_path=bdb)

    def brief_once():
        return run_intel_brief.build_brief(
            beng, target="https://app.example.test", objective="Find the 4 flags in this public lab",
            db_path=bdb, graph=None, max_objectives=5,
        )

    brief_samples, brief = timed(brief_once, 2)
    measurements["build_brief_with_supervision"] = stats(brief_samples)
    measurements["build_brief_available"] = bool(brief.get("available"))
    measurements["build_brief_supervision_available"] = bool((brief.get("supervision") or {}).get("available"))

    cli_env = {
        **os.environ,
        "ARGUS_RUN_DB": str(db),
        "ARGUS_DATA_DIR": str(tmp / "perf-data"),
        "ARGUS_LOCAL_MODE": "1",
        "ARGUS_PYTHON": sys.executable,
    }
    cli_samples = []
    for _ in range(5):
        cmd = [
            sys.executable,
            str(WORKERS / "tools" / "subagent_supervision.py"),
            "state",
            "--json",
        ]
        started = time.perf_counter()
        completed = subprocess.run(
            cmd, input=json.dumps({"engagement_id": eng, "task_id": "perf-task-1"}),
            text=True, capture_output=True, cwd=str(WORKERS), env=cli_env, timeout=20,
        )
        assert completed.returncode == 0, completed.stderr
        cli_samples.append((time.perf_counter() - started) * 1000.0)
    measurements["python_cli_state_roundtrip"] = stats(cli_samples)
    return measurements


def git_info() -> dict[str, str]:
    def run(*args: str) -> str:
        try:
            return subprocess.check_output(["git", *args], cwd=str(PROJECT_ROOT), text=True, stderr=subprocess.DEVNULL).strip()
        except Exception:
            return ""

    return {
        "branch": run("rev-parse", "--abbrev-ref", "HEAD"),
        "commit": run("rev-parse", "HEAD"),
        "dirty": "yes" if run("status", "--porcelain") else "no",
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="argus-supervision-evidence-"))
    try:
        scenarios = []
        scenario_started = time.perf_counter()
        for name, fn in (
            ("A", scenario_a),
            ("B", scenario_b),
            ("C", scenario_c),
            ("D", scenario_d),
            ("E", scenario_e),
            ("F", scenario_f),
        ):
            start = time.perf_counter()
            try:
                result = fn(tmp)
                status = "passed"
            except Exception as exc:  # noqa: BLE001 - evidence captures failures honestly
                result = {"error": f"{type(exc).__name__}: {exc}"}
                status = "failed"
            scenarios.append(
                {
                    "scenario": name,
                    "status": status,
                    "duration_ms": round((time.perf_counter() - start) * 1000.0, 3),
                    **result,
                }
            )
        scenario_doc = {
            "programme": "AISIP-01 Autonomous Investigation Supervision",
            "generated_at": datetime.now(UTC).isoformat(),
            "git": git_info(),
            "environment": {
                "python": sys.version.split()[0],
                "platform": platform.platform(),
                "cwd": str(PROJECT_ROOT),
            },
            "scenarios": scenarios,
            "total_duration_ms": round((time.perf_counter() - scenario_started) * 1000.0, 3),
            "passed": sum(1 for item in scenarios if item["status"] == "passed"),
            "failed": sum(1 for item in scenarios if item["status"] != "passed"),
        }
        (OUT_DIR / "scenarios.json").write_text(json.dumps(scenario_doc, indent=2, sort_keys=True), encoding="utf-8")

        perf_started = time.perf_counter()
        measurements = measure_performance(tmp)
        perf_doc = {
            "programme": "AISIP-01 Autonomous Investigation Supervision",
            "generated_at": datetime.now(UTC).isoformat(),
            "git": git_info(),
            "environment": {
                "python": sys.version.split()[0],
                "platform": platform.platform(),
                "cpu_count": os.cpu_count(),
            },
            "measurements": measurements,
            "total_duration_ms": round((time.perf_counter() - perf_started) * 1000.0, 3),
            "notes": [
                "Local SQLite temp DB; timings include schema checks and Python overhead.",
                "Skill activation loads the real skill document from the bundled library and computes its hash.",
                "Python CLI roundtrip measures subprocess spawn plus one state query.",
            ],
        }
        (OUT_DIR / "performance.json").write_text(json.dumps(perf_doc, indent=2, sort_keys=True), encoding="utf-8")
        print(json.dumps({
            "scenarios": {"passed": scenario_doc["passed"], "failed": scenario_doc["failed"],
                          "output": str(OUT_DIR / "scenarios.json")},
            "performance": {"output": str(OUT_DIR / "performance.json"),
                            "total_duration_ms": perf_doc["total_duration_ms"]},
        }, indent=2))
        return 0 if scenario_doc["failed"] == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
