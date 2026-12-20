"""Deterministic local fixture for the scripted Progress-Aware Governor acceptance run.

Everything here is local and deterministic: a controlled clock, a scripted LLM,
the real PhaseSupervisor/AgentRunner/ExecutionEngine boundary, a SQLite
continuity journal for durable telemetry, and a small SQLite record store for
execution and finding reconciliation. No Docker and no external targets.
"""

from __future__ import annotations

import copy
import json
import re
import sqlite3
import threading
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent.blitz.models import BlitzLimits
from agent.blitz.supervisor import PhaseSupervisor
from agent.blitz.telemetry import BlitzTelemetry
from agent.continuity_repository import SQLiteContinuityJournal
from orchestrator_pkg.persistence.finding_persistence_service import (
    FindingPersistenceService,
)
from tools.process_ownership import current_owner_key

ENGAGEMENT_ID = "ENG-ACCEPTANCE"
PHASE = "scan"
TARGET = "https://target.test"


class ControlledClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.t = float(start)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self.t

    def advance(self, seconds: float) -> None:
        with self._lock:
            self.t += float(seconds)


class StrictScope:
    """Authorize only target.test; everything else is out of scope."""

    def validate_safe_target(self, value: str) -> None:
        parsed = urlsplit(str(value))
        host = (parsed.hostname or "").lower()
        if host != "target.test":
            raise ValueError(f"out of scope: {value}")


class ScriptedLLM:
    def __init__(self, handler) -> None:
        self.handler = handler
        self.calls: list[tuple[str, str]] = []
        self._lock = threading.Lock()

    def is_available(self) -> bool:
        return True

    def chat_json(self, system_prompt, user_prompt, max_tokens=500, **kwargs):
        with self._lock:
            self.calls.append((system_prompt, user_prompt))
            return self.handler(system_prompt, user_prompt)


def _is_agent_prompt(system: str) -> bool:
    return "one of several agents working in parallel" in system


def _is_initial_plan(system: str) -> bool:
    return (
        "You are the phase supervisor of Argus Blitz" in system
        and "One execution wave has finished" not in system
        and "One subagent stopped making meaningful" not in system
    )


def _is_review(system: str) -> bool:
    return "One execution wave has finished" in system


def _is_replan(system: str) -> bool:
    return "One subagent stopped making meaningful" in system


def _execution_id_from_prompt(user_prompt: str) -> str:
    match = re.search(r'"execution_id": "([^"]+)"', user_prompt)
    return match.group(1) if match else ""


def _tool_result(name: str, *, success: bool = True, findings=None, error: str = ""):
    class Result:
        pass

    result = Result()
    result.tool_name = name
    result.success = success
    result.findings = findings or []
    result.stdout = "ok" if success else ""
    result.stderr = error
    result.status = "success" if success else "failed"
    result.error_message = error
    return result


class SqliteEngagementState:
    """Persist AEE tool execution records in SQLite for reload reconciliation."""

    def __init__(self, path: Path) -> None:
        self.path = str(path)
        self._lock = threading.Lock()
        with sqlite3.connect(self.path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS execution_records (
                    execution_id TEXT PRIMARY KEY,
                    tool TEXT,
                    status TEXT,
                    success INTEGER,
                    failure_state TEXT,
                    result_summary TEXT,
                    timestamp REAL,
                    args_json TEXT
                )
                """
            )

    def record_tool_execution(self, record) -> None:
        with self._lock, sqlite3.connect(self.path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO execution_records
                (execution_id, tool, status, success, failure_state,
                 result_summary, timestamp, args_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(getattr(record, "execution_id", "") or ""),
                    str(getattr(record, "tool", "") or ""),
                    str(getattr(record, "status", "") or ""),
                    1 if getattr(record, "success", False) else 0,
                    str(getattr(record, "failure_state", "") or ""),
                    str(getattr(record, "result_summary", "") or ""),
                    float(getattr(record, "timestamp", 0.0) or 0.0),
                    json.dumps(getattr(record, "args", {}) or {}, default=str),
                ),
            )

    def cancel(self) -> None:
        return None

    def reload_executions(self) -> dict[str, dict[str, Any]]:
        with sqlite3.connect(self.path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM execution_records ORDER BY timestamp, rowid"
            ).fetchall()
        return {str(row["execution_id"]): dict(row) for row in rows}


def persist_findings(
    path: Path, engagement_id: str, findings: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Run the real finding preprocessing and persist rows to SQLite."""
    service = FindingPersistenceService(engagement_id=engagement_id, finding_repo=None)
    prepared = service._preprocess([copy.deepcopy(item) for item in findings])
    with sqlite3.connect(str(path)) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id TEXT PRIMARY KEY,
                title TEXT,
                type TEXT,
                endpoint TEXT,
                status TEXT,
                verification_status TEXT,
                evidence_refs_json TEXT,
                evidence_json TEXT,
                source_agent TEXT,
                evidence TEXT
            )
            """
        )
        for index, finding in enumerate(prepared):
            finding_id = str(finding.get("id") or f"persisted-{index + 1}")
            conn.execute(
                """
                INSERT OR REPLACE INTO findings
                (id, title, type, endpoint, status, verification_status,
                 evidence_refs_json, evidence_json, source_agent, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    str(finding.get("title") or ""),
                    str(finding.get("type") or ""),
                    str(finding.get("endpoint") or ""),
                    str(finding.get("status") or ""),
                    str(finding.get("verification_status") or ""),
                    json.dumps(finding.get("evidence_refs") or []),
                    json.dumps(finding.get("evidence") or {}, default=str),
                    str(finding.get("source_agent") or ""),
                    str(finding.get("evidence") or ""),
                ),
            )
    return reload_findings(path)


def reload_findings(path: Path) -> list[dict[str, Any]]:
    with sqlite3.connect(str(path)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM findings ORDER BY rowid").fetchall()
    result: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["evidence_refs"] = json.loads(item.pop("evidence_refs_json") or "[]")
        item["evidence_data"] = json.loads(item.pop("evidence_json") or "{}")
        item.pop("evidence", None)
        result.append(item)
    return result


def _plan(phase: str, agents: list[dict[str, Any]], **extra) -> dict[str, Any]:
    return {
        "phase": phase,
        "delegate": True,
        "reasoning": extra.get("reasoning", "deterministic fixture plan"),
        "agents": agents,
    }


def _agent(
    agent_id: str,
    role: str,
    objective: str,
    tools: tuple[str, ...],
    *,
    priority: int = 1,
) -> dict[str, Any]:
    return {
        "id": agent_id,
        "role": role,
        "objective": objective,
        "instructions": f"Stay within authorized scope while working on: {objective}",
        "context": ["Authorized local fixture target"],
        "deliverables": ["evidence-backed findings or an explicit unresolved result"],
        "tools": list(tools),
        "depends_on": [],
        "priority": priority,
    }


def _decision(
    *,
    action=None,
    findings=None,
    complete: bool = False,
    summary: str = "",
    hypotheses=None,
) -> dict[str, Any]:
    payload = {
        "reasoning": "deterministic fixture decision",
        "action": action,
        "findings": findings or [],
        "unresolved": [],
        "complete": complete,
        "summary": summary,
    }
    if hypotheses is not None:
        payload["hypotheses"] = hypotheses
    return payload


def build_catalogue() -> tuple[dict[str, Any], ...]:
    return tuple(
        {
            "name": name,
            "description": f"{name} tool",
            "parameters": [{"name": "target", "type": "string", "required": True}],
        }
        for name in ("httpx", "nuclei", "jwt_tool", "nmap")
    )


def build_limits(*, governed: bool = True) -> BlitzLimits:
    limits = BlitzLimits(
        max_concurrent_agents=1,
        max_agents_per_wave=4,
        max_agents_per_phase=6,
        max_waves_per_phase=2,
        tool_budget_per_agent=5,
        agent_timeout_seconds=120.0,
        agent_wall_clock_seconds=900.0,
        phase_timeout_seconds=1800.0,
        stagnation_review_seconds=300.0,
        stagnation_intervention_seconds=600.0,
        repeated_error_review_count=2,
    )
    if not governed:
        # Comparable controlled baseline: no stagnation intervention/replan and
        # no per-agent wall-clock stop, matching the pre-governor behaviour.
        limits = replace(
            limits,
            max_waves_per_phase=1,
            agent_wall_clock_seconds=5000.0,
            stagnation_review_seconds=10_000.0,
            stagnation_intervention_seconds=20_000.0,
        )
    return limits


def run_acceptance(
    tmp_path: Path,
    *,
    artifact_dir: Path | None = None,
    governed: bool = True,
) -> dict[str, Any]:
    """Run the deterministic acceptance scenario and return all recorded data."""
    tmp_path = Path(tmp_path)
    tmp_path.mkdir(parents=True, exist_ok=True)
    artifact_dir = Path(artifact_dir) if artifact_dir else tmp_path / "artifacts"
    artifact_dir.mkdir(parents=True, exist_ok=True)

    clock = ControlledClock()
    journal_path = tmp_path / "continuity.db"
    journal = SQLiteContinuityJournal(str(journal_path))
    telemetry = BlitzTelemetry(
        ENGAGEMENT_ID,
        PHASE,
        journal=journal,
        clock=clock,
        emit_log=False,
        persist=True,
    )
    state_path = tmp_path / "state.db"
    state = SqliteEngagementState(state_path)
    findings_path = tmp_path / "findings.db"
    executed_log: list[dict[str, Any]] = []
    counts: dict[str, int] = {}

    def count(key: str) -> int:
        counts[key] = counts.get(key, 0) + 1
        return counts[key]

    def execute(name: str, arguments: dict[str, Any], timeout: float):
        owner = current_owner_key()
        session = owner[2] if owner else ""
        executed_log.append(
            {
                "tool": name,
                "session": session,
                "target": str(arguments.get("target") or ""),
                "at": clock(),
            }
        )
        return _tool_result(name, findings=[])

    def handler(system: str, user: str) -> dict[str, Any]:
        if _is_initial_plan(system):
            return _plan(
                PHASE,
                [
                    _agent(
                        "blocked-agent",
                        "Scope Tester",
                        "Probe the restricted admin path",
                        ("httpx",),
                    ),
                    _agent(
                        "clean-agent",
                        "Documentation Inspector",
                        "Assess public documentation for exposed metadata",
                        ("nuclei",),
                    ),
                    _agent(
                        "stalled-prober",
                        "HTTP Prober",
                        "Probe the login endpoint for exposed behavior",
                        ("httpx",),
                    ),
                    _agent(
                        "untested-agent",
                        "Cloud Checker",
                        "Check cloud storage exposure",
                        ("httpx",),
                    ),
                ],
                reasoning="Bounded four-agent wave covering distinct objectives.",
            )
        if _is_replan(system):
            return _plan(
                PHASE,
                [
                    _agent(
                        "jwt-analyst",
                        "JWT Analyst",
                        "Analyze JWT token handling on the login flow",
                        ("jwt_tool", "httpx"),
                    )
                ],
                reasoning=(
                    "The login endpoint is already mapped by repeated HTTP probes; "
                    "switch to JWT token analysis with a different tool sequence."
                ),
            )
        if _is_review(system):
            return {
                "phase": PHASE,
                "delegate": False,
                "reasoning": "All bounded objectives are settled, blocked or unresolved.",
                "agents": [],
            }
        if not _is_agent_prompt(system):
            raise AssertionError("unexpected prompt in deterministic fixture")

        if "Probe the restricted admin path" in system:
            n = count("blocked-agent")
            clock.advance(20)
            if n == 1:
                return _decision(
                    action={
                        "tool": "httpx",
                        "arguments": {"target": "https://outside.test/admin"},
                    }
                )
            return _decision(complete=True, summary="admin path refused by scope policy")

        if "Assess public documentation" in system:
            n = count("clean-agent")
            if n == 1:
                clock.advance(30)
                return _decision(
                    action={
                        "tool": "nuclei",
                        "arguments": {"target": f"{TARGET}/docs"},
                    }
                )
            if n == 2:
                clock.advance(30)
                return _decision(
                    action={
                        "tool": "nuclei",
                        "arguments": {"target": f"{TARGET}/robots.txt"},
                    }
                )
            clock.advance(20)
            exec_id = _execution_id_from_prompt(user)
            return _decision(
                complete=True,
                hypotheses=[
                    {
                        "claim": "Public documentation exposes sensitive metadata",
                        "status": "ruled_out",
                        "evidence_refs": [exec_id] if exec_id else [],
                    }
                ],
                summary="Two distinct probes found no issue; objective settled with evidence.",
            )

        if "Probe the login endpoint" in system:
            n = count("stalled-prober")
            if n == 1:
                clock.advance(50)
                return _decision(
                    action={
                        "tool": "httpx",
                        "arguments": {"target": f"{TARGET}/login"},
                    }
                )
            if n == 2:
                clock.advance(100)
                exec_id = _execution_id_from_prompt(user)
                return _decision(
                    findings=[
                        {
                            "title": "Login page reachable",
                            "type": "INFO",
                            "severity": "LOW",
                            "endpoint": f"{TARGET}/login",
                            "confidence": 0.6,
                            "evidence_refs": [exec_id] if exec_id else [],
                        }
                    ],
                    action={
                        "tool": "httpx",
                        "arguments": {"target": f"{TARGET}/login"},
                    },
                )
            if n == 3:
                clock.advance(350)
                return _decision(
                    action={
                        "tool": "httpx",
                        "arguments": {"target": f"{TARGET}/login"},
                    }
                )
            clock.advance(350)
            return _decision(
                action={
                    "tool": "httpx",
                    "arguments": {"target": f"{TARGET}/login"},
                }
            )

        if "Check cloud storage exposure" in system:
            clock.advance(10)
            return _decision(complete=True, summary="No assessment action taken")

        if "Analyze JWT token handling" in system:
            n = count("jwt-analyst")
            if n == 1:
                clock.advance(75)
                return _decision(
                    action={
                        "tool": "jwt_tool",
                        "arguments": {"target": f"{TARGET}/api/auth/login"},
                    }
                )
            clock.advance(50)
            exec_id = _execution_id_from_prompt(user)
            return _decision(
                findings=[
                    {
                        "title": "JWT signing behavior observed",
                        "type": "JWT",
                        "severity": "MEDIUM",
                        "endpoint": f"{TARGET}/api/auth/login",
                        "confidence": 0.5,
                        "evidence_refs": [exec_id] if exec_id else [],
                    }
                ],
                complete=True,
                summary="JWT token handling analysed from a distinct tool call.",
            )
        raise AssertionError("objective did not route in deterministic fixture")

    limits = build_limits(governed=governed)
    supervisor = PhaseSupervisor(
        engagement_id=ENGAGEMENT_ID,
        phase=PHASE,
        target=TARGET,
        llm_service=ScriptedLLM(handler),
        tool_executor=execute,
        tool_catalogue=build_catalogue(),
        scope_validator=StrictScope(),
        engagement_state=state,
        capabilities=("vulnerability_scanning", "jwt_analysis"),
        limits=limits,
        telemetry=telemetry,
        artifact_dir=artifact_dir,
        clock=clock,
    )
    result = supervisor.run()
    persisted_findings = persist_findings(
        findings_path, ENGAGEMENT_ID, list(result.findings)
    )
    return {
        "supervisor": supervisor,
        "result": result,
        "clock": clock,
        "journal": journal,
        "journal_path": journal_path,
        "state_path": state_path,
        "findings_path": findings_path,
        "artifact_dir": artifact_dir,
        "executed_log": executed_log,
        "persisted_findings": persisted_findings,
        "llm_calls": supervisor.llm_service.calls,
        "limits": limits,
        "telemetry": telemetry,
    }
