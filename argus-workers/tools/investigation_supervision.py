#!/usr/bin/env python3
"""Operator/workflow bridge for objectives, replanning, skills and tool receipts."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

_WORKERS_DIR = str(Path(__file__).resolve().parent.parent)
if _WORKERS_DIR not in sys.path:
    sys.path.insert(0, _WORKERS_DIR)

from supervision import capabilities, discoveries, freeflow_tasks, objectives, progress  # noqa: E402


def dispatch(command: str, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = str(
        payload.get("engagement_id") or os.getenv("ARGUS_ENGAGEMENT_ID") or ""
    ).strip()
    db_path = payload.get("db_path") or payload.get("db") or None
    now_ts = payload.get("now_ts") or payload.get("now")
    if command == "activity":
        return progress.record_activity(
            engagement_id,
            str(payload.get("kind") or ""),
            task_id=str(payload.get("task_id") or ""),
            tool=str(payload.get("tool") or ""),
            endpoint=str(payload.get("endpoint") or ""),
            hypothesis_id=str(payload.get("hypothesis_id") or ""),
            outcome_class=str(payload.get("outcome_class") or ""),
            response_class=str(payload.get("response_class") or ""),
            evidence_ref=str(payload.get("evidence_ref") or ""),
            signature=str(payload.get("signature") or ""),
            material=payload.get("material"),
            payload=payload.get("payload") if isinstance(payload.get("payload"), dict) else {},
            now_ts=now_ts,
            db_path=db_path,
        )
    if command == "tool-call":
        return progress.record_tool_call(
            engagement_id,
            str(payload.get("tool") or ""),
            task_id=str(payload.get("task_id") or ""),
            endpoint=str(payload.get("endpoint") or ""),
            hypothesis_id=str(payload.get("hypothesis_id") or ""),
            outcome_class=str(payload.get("outcome_class") or ""),
            response_class=str(payload.get("response_class") or ""),
            status_code=payload.get("status_code"),
            evidence_ref=str(payload.get("evidence_ref") or ""),
            error=str(payload.get("error") or ""),
            unsuccessful=payload.get("unsuccessful"),
            now_ts=now_ts,
            db_path=db_path,
        )
    if command == "evaluate":
        return progress.evaluate_investigation(
            engagement_id,
            now_ts=now_ts,
            stagnation_seconds=payload.get("stagnation_seconds"),
            window_seconds=payload.get("window_seconds"),
            task_id=str(payload.get("task_id") or ""),
            db_path=db_path,
        )
    if command == "classify":
        return progress.classify_response(
            payload.get("status_code"),
            error=str(payload.get("error") or ""),
            timed_out=bool(payload.get("timed_out")),
            tool_failure=bool(payload.get("tool_failure")),
        )
    if command == "apply-response":
        return progress.apply_response_consequence(
            engagement_id,
            payload.get("classification") if isinstance(payload.get("classification"), dict) else None,
            status_code=payload.get("status_code"),
            error=str(payload.get("error") or ""),
            timed_out=bool(payload.get("timed_out")),
            tool_failure=bool(payload.get("tool_failure")),
            target=str(payload.get("target") or ""),
            endpoint=str(payload.get("endpoint") or ""),
            host=str(payload.get("host") or ""),
            tool=str(payload.get("tool") or ""),
            task_id=str(payload.get("task_id") or ""),
            hypothesis_id=str(payload.get("hypothesis_id") or ""),
            db_path=db_path,
            now_ts=now_ts,
        )
    if command == "replan":
        return progress.replan_investigation(
            engagement_id,
            objective=str(payload.get("objective") or ""),
            target=str(payload.get("target") or ""),
            task_id=str(payload.get("task_id") or ""),
            now_ts=now_ts,
            force=bool(payload.get("force")),
            max_consecutive=payload.get("max_consecutive"),
            cooldown_seconds=payload.get("cooldown_seconds"),
            max_total=payload.get("max_total"),
            stagnation_seconds=payload.get("stagnation_seconds"),
            permitted_tools=payload.get("permitted_tools"),
            role=str(payload.get("role") or ""),
            db_path=db_path,
        )
    if command == "replan-outcome":
        return progress.record_replan_outcome(
            engagement_id,
            str(payload.get("decision_id") or ""),
            str(payload.get("outcome") or ""),
            evidence_refs=payload.get("evidence_refs"),
            db_path=db_path,
        )
    if command == "hypothesis-upsert":
        return progress.upsert_hypothesis(
            engagement_id,
            str(payload.get("description") or ""),
            hypothesis_id=str(payload.get("hypothesis_id") or ""),
            methodology=str(payload.get("methodology") or ""),
            prerequisites=payload.get("prerequisites"),
            reconsideration_conditions=str(payload.get("reconsideration_conditions") or ""),
            suggested_tools=payload.get("suggested_tools"),
            db_path=db_path,
        )
    if command == "hypothesis-attempt":
        return progress.record_hypothesis_attempt(
            engagement_id,
            str(payload.get("hypothesis_id") or ""),
            tool=str(payload.get("tool") or ""),
            endpoint=str(payload.get("endpoint") or ""),
            result=str(payload.get("result") or "attempted"),
            response_class=str(payload.get("response_class") or ""),
            evidence_ref=str(payload.get("evidence_ref") or ""),
            evidence_fingerprint=str(payload.get("evidence_fingerprint") or ""),
            notes=str(payload.get("notes") or ""),
            db_path=db_path,
        )
    if command == "hypothesis-reject":
        return progress.reject_hypothesis(
            engagement_id,
            str(payload.get("hypothesis_id") or ""),
            rationale=str(payload.get("rationale") or ""),
            evidence_fingerprint=str(payload.get("evidence_fingerprint") or ""),
            evidence_ref=str(payload.get("evidence_ref") or ""),
            test_performed=str(payload.get("test_performed") or ""),
            endpoint=str(payload.get("endpoint") or ""),
            auth_state=str(payload.get("auth_state") or ""),
            tool=str(payload.get("tool") or ""),
            methodology=str(payload.get("methodology") or ""),
            response_summary=str(payload.get("response_summary") or ""),
            reconsideration_conditions=str(payload.get("reconsideration_conditions") or ""),
            task_id=str(payload.get("task_id") or ""),
            db_path=db_path,
        )
    if command == "hypothesis-reopen":
        return progress.reopen_hypothesis(
            engagement_id,
            str(payload.get("hypothesis_id") or ""),
            new_evidence_fingerprint=str(payload.get("new_evidence_fingerprint") or ""),
            new_evidence_ref=str(payload.get("new_evidence_ref") or ""),
            reason=str(payload.get("reason") or ""),
            db_path=db_path,
        )
    if command == "hypotheses":
        return {"hypotheses": progress.list_hypotheses(engagement_id, db_path=db_path)}
    if command == "goal-set":
        return objectives.set_original_goal(
            engagement_id,
            str(payload.get("objective") or ""),
            target=str(payload.get("target") or ""),
            scope=payload.get("scope"),
            policy=payload.get("policy"),
            authorized_change=bool(payload.get("authorized_change")),
            reason=str(payload.get("reason") or ""),
            actor=str(payload.get("actor") or ""),
            db_path=db_path,
        )
    if command == "objective-create":
        return objectives.create_objective(
            engagement_id,
            str(payload.get("description") or ""),
            objective_id=str(payload.get("objective_id") or ""),
            kind=str(payload.get("kind") or "generic"),
            required_outcome=str(payload.get("required_outcome") or ""),
            evidence_requirements=payload.get("evidence_requirements"),
            dependencies=payload.get("dependencies"),
            flag_id=str(payload.get("flag_id") or ""),
            db_path=db_path,
        )
    if command == "objective-update":
        return objectives.update_objective_status(
            engagement_id,
            str(payload.get("objective_id") or ""),
            str(payload.get("status") or ""),
            evidence_refs=payload.get("evidence_refs"),
            verification_refs=payload.get("verification_refs"),
            flag_value=payload.get("flag_value"),
            reason=str(payload.get("reason") or ""),
            db_path=db_path,
        )
    if command == "objective-add-evidence":
        return objectives.add_objective_evidence(
            engagement_id,
            str(payload.get("objective_id") or ""),
            evidence_refs=payload.get("evidence_refs"),
            verification_refs=payload.get("verification_refs"),
            db_path=db_path,
        )
    if command == "objective-sync-ctf":
        return {
            "objectives": objectives.seed_ctf_objectives(engagement_id, db_path=db_path)
        }
    if command == "objective-audit":
        return objectives.objective_audit(engagement_id, db_path=db_path)
    if command == "objective-finalize":
        return objectives.finalize_engagement(engagement_id, db_path=db_path)
    if command == "objective-list":
        return {"objectives": objectives.list_objectives(engagement_id, db_path=db_path)}
    if command == "state":
        return objectives.canonical_engagement_state(engagement_id, db_path=db_path)
    if command == "strategy-status":
        return progress.get_strategy_status(engagement_id, db_path=db_path)
    if command == "capabilities":
        return capabilities.discover_capabilities(
            engagement_id,
            str(payload.get("objective") or ""),
            str(payload.get("target") or ""),
            phase=str(payload.get("phase") or "recon"),
            domain=str(payload.get("domain") or ""),
            role=str(payload.get("role") or ""),
            db_path=db_path,
        )
    if command == "skill-search":
        return capabilities.search_skills(
            str(payload.get("query") or ""),
            domain=str(payload.get("domain") or ""),
            limit=int(payload.get("limit") or 3),
            role=str(payload.get("role") or ""),
        )
    if command == "skill-activate":
        return capabilities.activate_skill(
            engagement_id,
            str(payload.get("skill_id") or ""),
            task_id=str(payload.get("task_id") or ""),
            reason=str(payload.get("reason") or ""),
            phase=str(payload.get("phase") or "recon"),
            domain=str(payload.get("domain") or ""),
            objective_id=str(payload.get("objective_id") or ""),
            hypothesis_id=str(payload.get("hypothesis_id") or ""),
            role=str(payload.get("role") or ""),
            permitted_tools=payload.get("permitted_tools"),
            dedupe=bool(payload.get("dedupe", True)),
            db_path=db_path,
        )
    if command == "skill-select":
        return capabilities.select_skill_for_investigation(
            engagement_id,
            str(payload.get("objective") or ""),
            str(payload.get("target") or ""),
            phase=str(payload.get("phase") or "recon"),
            domain=str(payload.get("domain") or ""),
            evidence=payload.get("evidence"),
            hypotheses=payload.get("hypotheses"),
            failed_methodologies=payload.get("failed_methodologies"),
            exclude_used=bool(payload.get("exclude_used")),
            task_id=str(payload.get("task_id") or ""),
            objective_id=str(payload.get("objective_id") or ""),
            hypothesis_id=str(payload.get("hypothesis_id") or ""),
            permitted_tools=payload.get("permitted_tools"),
            role=str(payload.get("role") or ""),
            db_path=db_path,
        )
    if command == "skill-executed":
        return capabilities.complete_skill_invocation(
            engagement_id,
            str(payload.get("receipt_id") or ""),
            tool=str(payload.get("tool") or ""),
            outcome=str(payload.get("outcome") or "executed"),
            evidence_ref=str(payload.get("evidence_ref") or ""),
            db_path=db_path,
        )
    if command == "skill-receipts":
        return {"skill_invocations": capabilities.list_skill_invocations(engagement_id, db_path=db_path)}
    if command == "tool-select":
        return capabilities.record_tool_selection(
            engagement_id,
            str(payload.get("tool") or ""),
            reason=str(payload.get("reason") or ""),
            task_id=str(payload.get("task_id") or ""),
            objective_id=str(payload.get("objective_id") or ""),
            hypothesis_id=str(payload.get("hypothesis_id") or ""),
            prerequisites=payload.get("prerequisites"),
            permitted=bool(payload.get("permitted", True)),
            missing_dependencies=payload.get("missing_dependencies"),
            db_path=db_path,
        )
    if command == "tool-execute":
        return capabilities.record_tool_execution(
            engagement_id,
            str(payload.get("tool") or ""),
            outcome=str(payload.get("outcome") or "completed"),
            outcome_class=str(payload.get("outcome_class") or ""),
            evidence_refs=payload.get("evidence_refs"),
            task_id=str(payload.get("task_id") or ""),
            db_path=db_path,
        )
    if command == "tool-receipts":
        return {"tool_invocations": capabilities.list_tool_invocations(engagement_id, db_path=db_path)}
    if command == "negative-results":
        return {"negative_results": objectives.list_negative_results(engagement_id, db_path=db_path)}
    if command == "freeflow-task-sync":
        return freeflow_tasks.sync_tasks(
            engagement_id,
            payload.get("items") or payload.get("todos") or [],
            session_id=str(payload.get("session_id") or ""),
            source=str(payload.get("source") or "todo"),
            db_path=db_path,
            replace=bool(payload.get("replace", False)),
            agent_id=str(payload.get("agent_id") or ""),
        )
    if command == "freeflow-task-list":
        tasks = freeflow_tasks.list_tasks(
            engagement_id,
            session_id=str(payload.get("session_id") or ""),
            db_path=db_path,
            include_cancelled=bool(payload.get("include_cancelled", False)),
        )
        return {
            "engagement_id": engagement_id,
            "counts": freeflow_tasks.counts(tasks),
            "tasks": tasks,
        }
    if command == "execution-history":
        # Read-only aggregate for Milestone 8 observability: persisted free-flow
        # tasks plus the engagement's collaboration agents, discoveries,
        # messages, verification assignments and events. Missing stores degrade
        # to an explicit error field, never a silent empty success.
        result: dict[str, Any] = {
            "engagement_id": engagement_id,
            "session_id": str(payload.get("session_id") or ""),
        }
        try:
            tasks = freeflow_tasks.list_tasks(
                engagement_id,
                session_id=str(payload.get("session_id") or ""),
                db_path=db_path,
                include_cancelled=True,
            )
            result["freeflow_tasks"] = tasks
            result["freeflow_task_counts"] = freeflow_tasks.counts(tasks)
        except Exception as exc:  # noqa: BLE001 - report the failed store explicitly
            result["freeflow_tasks_error"] = str(exc)[:500]
        try:
            result["activity"] = progress.list_activity(
                engagement_id, limit=200, db_path=db_path
            )
            result["replan_decisions"] = progress.list_replan_decisions(
                engagement_id, limit=100, db_path=db_path
            )
            result["skill_invocations"] = capabilities.list_skill_invocations(
                engagement_id, db_path=db_path
            )
            result["tool_invocations"] = capabilities.list_tool_invocations(
                engagement_id, db_path=db_path
            )
            if db_path is None or Path(db_path).exists():
                result["plan_decisions"] = discoveries.list_plan_decisions(
                    engagement_id, db_path=db_path
                )
            else:
                result["plan_decisions"] = []
        except Exception as exc:  # noqa: BLE001 - report the failed store explicitly
            result["supervision_history_error"] = str(exc)[:500]
        try:
            from agent.collaboration.store import (
                CollaborationStore,
            )
            from agent.collaboration.store import (
                default_db_path as collaboration_db_path,
            )

            collab_path = Path(
                os.environ.get("ARGUS_COLLABORATION_DB") or collaboration_db_path()
            )
            if not collab_path.exists():
                result["collaboration"] = {
                    "available": False,
                    "reason": f"collaboration store not found: {collab_path}",
                }
            else:
                store = CollaborationStore(collab_path, read_only=True)
                result["collaboration"] = {
                    "available": True,
                    "agents": store.list_agents(engagement_id=engagement_id),
                    "discoveries": store.query_discoveries(
                        engagement_id, include_superseded=True, limit=500
                    ),
                    "messages": store.all_messages(engagement_id, limit=500),
                    "verification_assignments": store.list_verification_assignments(
                        engagement_id
                    ),
                    "events": store.list_events(engagement_id, limit=500),
                }
        except Exception as exc:  # noqa: BLE001 - report the failed store explicitly
            result["collaboration"] = {
                "available": False,
                "error": str(exc)[:500],
            }
        return result
    raise ValueError(f"unknown investigation supervision command: {command}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Argus investigation supervision bridge")
    parser.add_argument("command")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--db", default="")
    args = parser.parse_args()
    raw = sys.stdin.read().strip() if not sys.stdin.isatty() else ""
    try:
        payload = json.loads(raw) if raw else {}
    except ValueError as exc:
        print(json.dumps({"error": f"invalid JSON input: {exc}"}))
        return 1
    if not isinstance(payload, dict):
        print(json.dumps({"error": "input must be a JSON object"}))
        return 1
    if args.db:
        payload["db_path"] = args.db
    try:
        result = dispatch(args.command, payload)
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"error": str(exc)[:1000], "command": args.command}, default=str))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
