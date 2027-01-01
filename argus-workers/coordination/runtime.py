"""Production wiring between Argus runs and the shared-state coordination runtime.

The coordination package is a self-contained library: previously nothing in the
live tool/engagement path constructed its store or API, so the operator view
(``argus coordination``) and the coordination adapters were only reachable from
tests. This module is the thin adapter used by ``tools/run_engagement.py`` (write
side) and ``tools/run_intel_brief.py`` (read side) to connect the runtime to a
real engagement.

Every function here is best-effort: a coordination failure must never change a
governed tool run, a brief, or an engagement outcome.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

logger = logging.getLogger(__name__)

#: Stable runtime agent id used for governed Argus tool runs. It is registered
#: as commander so it can create investigation tasks and publish notes without
#: an assignment round-trip.
RUNTIME_AGENT_ID = "argus-runtime"
RUNTIME_ROLE = "runtime"


def open_store(db_path: Any = None):
    """Open the authoritative coordination store for this engagement's DB."""
    from coordination.store import CoordinationStore

    if db_path:
        path = Path(str(db_path))
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:  # pragma: no cover - best-effort parent creation
            pass
        return CoordinationStore(sqlite_path=str(path))
    return CoordinationStore.from_env()


def resolve_org_id(store: Any, engagement_id: str, org_id: str = "") -> str:
    """Resolve the engagement's tenant id, defaulting to the local tenant."""
    explicit = str(org_id or "").strip()
    if explicit:
        return explicit
    try:
        with store._tx(False) as tx:  # noqa: SLF001 - same package helper
            if store.is_postgres:
                row = tx.one(
                    "SELECT org_id FROM engagements WHERE CAST(id AS TEXT) = ?",
                    (str(engagement_id),),
                )
            else:
                row = tx.one(
                    "SELECT org_id FROM engagements WHERE id = ?",
                    (str(engagement_id),),
                )
        if row is not None:
            value = str(row.get("org_id") or "").strip()
            if value:
                return value
    except Exception:  # noqa: BLE001 - fall back to local tenant
        pass
    return "local"


def _valid_evidence_refs(api: Any, engagement_id: str, refs: Iterable[str]) -> list[str]:
    candidates = [str(ref) for ref in (refs or []) if str(ref).strip()]
    if not candidates:
        return []
    try:
        from coordination.governance import validate_evidence_refs

        ok, valid, _problems = validate_evidence_refs(
            api.governance, engagement_id=str(engagement_id), refs=candidates
        )
        return list(valid) if ok else []
    except Exception:  # noqa: BLE001 - unverifiable refs are omitted, not fatal
        return []


def record_tool_run(
    engagement_id: str,
    *,
    tool: str,
    outcome_class: str = "",
    evidence_ref: str = "",
    finding_ids: Iterable[str] | None = None,
    finding_count: int = 0,
    target: str = "",
    db_path: Any = None,
    org_id: str = "",
    task_id: str = "",
) -> dict[str, Any]:
    """Mirror one governed tool run into the coordination store.

    Registers the runtime agent, records a deduplicated investigation task, and
    publishes an observation note carrying the run's evidence. Returns
    ``{"recorded": bool, ...}``; never raises.
    """
    result: dict[str, Any] = {
        "recorded": False,
        "task_id": "",
        "note_id": "",
        "reason": "",
    }
    engagement_id = str(engagement_id or "").strip()
    tool = str(tool or "").strip()
    if not engagement_id or not tool:
        result["reason"] = "engagement_id and tool are required"
        return result

    store = None
    try:
        from coordination.api import CoordinationAPI
        from coordination.identity import register_runtime_agent
        from coordination.models import KnowledgeType, NoteType
        from supervision.objectives import ensure_primary_objective

        store = open_store(db_path)
        canonical = ensure_primary_objective(
            engagement_id, target=str(target or ""), db_path=db_path
        )
        resolved_org = resolve_org_id(store, engagement_id, org_id)
        ctx = register_runtime_agent(
            store,
            agent_id=RUNTIME_AGENT_ID,
            role=RUNTIME_ROLE,
            org_id=resolved_org,
            engagement_id=engagement_id,
            capabilities=["investigation"],
            is_commander=True,
        )
        try:
            from supervision.discoveries import default_discovery_ingestor

            discovery_ingestor = default_discovery_ingestor(
                engagement_id, db_path=db_path
            )
        except Exception:
            discovery_ingestor = None
        api = CoordinationAPI(store, discovery_ingestor=discovery_ingestor)
        dedupe_key = (
            f"tool-run:{tool}:{evidence_ref or outcome_class or task_id}"
        )[:200]
        title = f"{tool} on {target}" if target else f"{tool} run"
        subtask, _created = api.create_subtask(
            ctx,
            title=title[:200],
            description=(
                f"outcome={outcome_class or 'unknown'} "
                f"findings={int(finding_count or 0)}"
            )[:2000],
            task_type="investigation",
            objective_id=str(canonical.get("id") or ""),
            dedupe_key=dedupe_key,
        )
        task_id_value = str(subtask.get("task_id") or "")
        result["task_id"] = task_id_value

        refs = _valid_evidence_refs(api, engagement_id, [evidence_ref] if evidence_ref else [])
        content_lines = [
            f"Tool: {tool}",
            f"Outcome: {outcome_class or 'unknown'}",
            f"Findings: {int(finding_count or 0)}",
            f"Target: {str(target or '')}",
        ]
        ids = [str(item) for item in (finding_ids or []) if str(item).strip()]
        if ids:
            content_lines.append("Finding ids: " + ", ".join(ids[:10]))
        note = api.publish_note(
            ctx,
            note_type=NoteType.OBSERVATION.value,
            title=f"{tool} outcome: {outcome_class or 'unknown'}",
            content="\n".join(content_lines),
            knowledge_type=KnowledgeType.OBSERVATION.value,
            source_task_id=task_id_value or None,
            evidence_refs=refs,
            target=str(target or "") or None,
            dedupe_key=dedupe_key,
        )
        result["note_id"] = str(note.get("note_id") or "")
        result["recorded"] = True

        # Close the task out: claim it, submit this governed run as its landed
        # deliverable, and let the acceptance gate set the terminal state.
        # Previously every recorded task stayed READY forever (F-09).
        try:
            claimed = api.claim_subtask(ctx, task_id=task_id_value)
            if claimed is not None:
                claim_token = str(claimed.get("claim_token") or "")
                summary_text = (
                    f"{tool} on {target or 'engagement'}: "
                    f"{outcome_class or 'unknown'} "
                    f"({int(finding_count or 0)} finding(s))"
                )
                outcome_upper = str(outcome_class or "").upper()
                if outcome_upper == "EXECUTION_FAILED":
                    status_value, conclusion_value = "failed", "inconclusive"
                elif outcome_upper in {"BLOCKED_BY_DEFENSE", "INCONCLUSIVE"}:
                    status_value, conclusion_value = "blocked", "inconclusive"
                elif outcome_upper in {"FINDING", "VERIFIED_FINDING"}:
                    status_value, conclusion_value = "completed", "finding"
                else:
                    status_value, conclusion_value = "completed", "no_finding"
                structured: dict[str, Any] = {
                    "status": status_value,
                    "conclusion": conclusion_value,
                    "summary": summary_text,
                    "deliverable_summary": summary_text,
                    "tool": tool,
                    "outcome_class": outcome_class or "unknown",
                    "finding_count": int(finding_count or 0),
                    "target": str(target or ""),
                }
                if refs:
                    action_outcome = (
                        "failed"
                        if status_value == "failed"
                        else "refused"
                        if status_value == "blocked"
                        else "success"
                    )
                    structured["actions"] = [
                        {
                            "tool": tool,
                            "outcome": action_outcome,
                            "evidence_refs": list(refs),
                        }
                    ]
                submitted = api.submit_landed_work(
                    ctx,
                    task_id_value,
                    claim_token,
                    deliverable_summary=summary_text,
                    structured_output=structured,
                    evidence_refs=refs,
                    finding_ids=ids,
                )
                result["task_status"] = str(
                    (submitted.get("task") or {}).get("status") or ""
                )
                result["task_accepted"] = bool(submitted.get("accepted"))
        except Exception as close_exc:  # noqa: BLE001 - the run is already recorded
            result["task_closeout_error"] = str(close_exc)[:200]
            logger.debug("coordination task close-out failed: %s", close_exc)
    except Exception as exc:  # noqa: BLE001 - coordination is best-effort
        result["reason"] = str(exc)[:200]
        logger.debug("coordination record_tool_run unavailable: %s", exc)
    finally:
        if store is not None:
            try:
                store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
    return result


def coordination_block(
    engagement_id: str,
    *,
    objective: str = "",
    target: str = "",
    db_path: Any = None,
    org_id: str = "",
) -> dict[str, Any]:
    """Build the read-only coordination section for the intelligence brief."""
    block: dict[str, Any] = {
        "available": False,
        "reason": "",
        "agents": 0,
        "tasks": 0,
        "notes": 0,
        "open_tasks": [],
        "intelligence": {
            "recall": {"enabled": False, "experiences": [], "count": 0},
            "retrieve": {"enabled": False, "records": [], "count": 0},
        },
        "authorization": {"grants_execution": False},
    }
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        block["reason"] = "engagement_id is required"
        return block

    store = None
    try:
        from coordination.integration import build_coordination_intelligence
        from coordination.observability import CoordinationObservability

        store = open_store(db_path)
        resolved_org = resolve_org_id(store, engagement_id, org_id)
        ctx = SimpleNamespace(engagement_id=engagement_id, org_id=resolved_org)
        intelligence = build_coordination_intelligence()
        recall = intelligence.recall_spec(ctx, str(objective or ""))
        retrieve = intelligence.retrieve_intelligence(
            ctx, objective=str(objective or "")
        )
        snapshot = CoordinationObservability(store).snapshot(engagement_id)
        tasks = list(snapshot.get("tasks") or [])
        open_tasks = [
            {
                "task_id": str(task.get("task_id") or ""),
                "title": str(task.get("title") or ""),
                "status": str(task.get("status") or ""),
                "priority": int(task.get("priority") or 0),
                "owner_agent_id": task.get("owner_agent_id"),
            }
            for task in tasks
            if str(task.get("status") or "")
            not in {"ACCEPTED", "CANCELLED", "FAILED"}
        ]
        block.update(
            {
                "available": True,
                "agents": len(snapshot.get("agents") or []),
                "tasks": len(tasks),
                "notes": len(snapshot.get("notes") or []),
                "open_tasks": open_tasks[:10],
                "intelligence": {"recall": recall, "retrieve": retrieve},
            }
        )
    except Exception as exc:  # noqa: BLE001 - brief must survive any failure
        block["reason"] = str(exc)[:200]
        logger.debug("coordination brief block unavailable: %s", exc)
    finally:
        if store is not None:
            try:
                store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
    return block


__all__ = [
    "RUNTIME_AGENT_ID",
    "RUNTIME_ROLE",
    "coordination_block",
    "open_store",
    "record_tool_run",
    "resolve_org_id",
]
