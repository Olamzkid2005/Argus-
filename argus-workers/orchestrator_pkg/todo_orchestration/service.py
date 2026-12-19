"""Todo-orchestration gate service (M3).

Implements the stage-gate protocol from
``docs/todo-driven-orchestration-plan.md`` §5 (fetch snapshot, reconcile,
ensure committed plan, claim, complete with evidence) and §6 (replan) on top
of the dispatcher-owned graph surface (M2).

Persistence is delegated to the graph object passed in (normally
``database.dispatcher_graph.DispatcherGraph``). The service expects the M2
graph surface to expose:

* ``fetch_todo_snapshot(engagement_id, stage, phase=None) -> dict``
* ``record_stage_gate_event(engagement_id, stage, *, kind, phase=None,
  plan_id=None, snapshot_digest=None, detail=None) -> dict``
* ``find_stage_gate_events(engagement_id, *, stage=None, kind=None,
  limit=500) -> list[dict]``
* ``begin_stage_plan(engagement_id, stage, phase=None, *, author="llm",
  model=None, prompt_digest=None, parent_plan_id=None,
  replan_reason=None, ...) -> dict`` (returns a draft row with
  ``id``/``revision``)
* ``commit_stage_plan(engagement_id, stage, items, *, plan_id=None,
  phase=None, plan_summary, plan_digest, ...) -> dict`` (atomic commit:
  supersede the previous committed revision, insert the committed plan, its
  todos and dependency rows, and record ``plan_committed``; returns the
  committed plan row with its items)
* ``claim_todo(engagement_id, todo_id, owner, *, item_key=None, stage=None,
  phase=None, plan_id=None, lease_seconds=300, snapshot_digest=None) -> dict``
  (records ``item_claimed``)
* ``heartbeat_todo(engagement_id, todo_id, *, claim_token,
  lease_seconds=300) -> dict`` (renews the lease; stale token raises)
* ``complete_todo(engagement_id, todo_id, *, claim_token, outcome,
  evidence_refs=(), reason=None, ...) -> dict`` (records ``item_completed``)

Transactional writes record their own ``plan_committed`` / ``item_claimed`` /
``item_completed`` events inside the M2 transaction, so this service does not
duplicate them. All writes pass through the dispatcher-owned wrappers, so the
C-18 write ownership scope stays intact. Snapshot rows are normalized here so
the validator and gate do not depend on row quirks.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from .contracts import (
    DEFAULT_MAX_PLAN_ITEMS,
    STAGE_KEYS,
    StagePlan,
    StagePlanValidationError,
    StagePlanValidator,
    ValidationContext,
)

logger = logging.getLogger(__name__)

DEFAULT_MAX_PLAN_RETRIES = 2
DEFAULT_MAX_REPLANS = 3
DEFAULT_LEASE_SECONDS = 300

GATE_EVENT_KINDS = frozenset(
    {
        "snapshot",
        "plan_rejected",
        "plan_committed",
        "stage_started",
        "item_claimed",
        "item_completed",
        "stage_completed",
        "replan_requested",
        "stage_blocked",
        "gate_failed",
    }
)

COMPLETION_OUTCOMES = frozenset({"done", "failed", "blocked"})

_PLAN_ITEM_FIELDS = (
    "item_key",
    "todo_type",
    "stage",
    "phase",
    "objective",
    "intent",
    "targets",
    "depends_on",
    "acceptance",
    "evidence_expected",
    "priority",
    "estimated_cost",
    "tools",
)

_PLANNER_JSON_SYSTEM_PROMPT = """\
You plan one Argus security-testing stage. Return ONE strict JSON object and
no text outside the JSON. Shape:
{"plan_summary": "...", "items": [{
  "item_key": "lowercase-kebab-key",
  "todo_type": "one of plan, expand, verify, report, reconcile, scan, analyze, verify_finding, replan",
  "stage": "the stage value from planning_input.stage",
  "phase": "the registered phase name, or null",
  "objective": "short imperative title, at most 200 chars, no trailing period",
  "intent": "plain-language purpose, at least 12 words and 40 chars, includes a purpose
    connective such as 'to test', 'to determine', 'to confirm', 'to rule out',
    'so that', 'because'; never copies the objective",
  "targets": ["in-scope URL/asset/parameter"],
  "depends_on": ["item_key of another item in this plan"],
  "acceptance": ["1-5 concrete checkable criteria"],
  "evidence_expected": ["evidence class hints"],
  "priority": 0,
  "estimated_cost": {"tool_calls": 1, "seconds": 60},
  "tools": ["allowed tool names for the phase, optional"]
}]}
Rules:
- plan_summary is required, even when items is empty; for an empty plan it
  must state the no-remaining-open-work rationale.
- objectives must be concrete (surface + technique); bare labels such as
  "auth login", "test api", "check cors" are invalid.
- depends_on must reference item_keys in this plan and form a DAG.
- targets must resolve inside the engagement's authorized scope.
- phases must come from planning_input.allowed_phases and phases must be null
  for top-level stages.
- Do not repeat completed work unless the intent explicitly marks a retest.
- Follow validation_errors exactly when provided: they are from the previous
  rejected draft of this same plan.
"""


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class StageGateError(RuntimeError):
    """Base error for stage-gate failures."""


class TodoNotReadyError(StageGateError):
    """A todo item cannot be claimed yet (wrong status or unmet dependency)."""


class EvidenceRequiredError(StageGateError):
    """A ``done`` completion lacks evidence for one or more acceptance criteria."""

    def __init__(self, message: str, *, gaps: Iterable[str] = ()) -> None:
        self.gaps = tuple(gaps)
        super().__init__(message)


class StagePlanError(StageGateError):
    """Fail-closed stage-gate error (invalid plan, blocked stage, replan limit)."""

    def __init__(
        self,
        message: str,
        *,
        stage: str = "",
        phase: str | None = None,
        errors: Iterable[Mapping[str, Any]] = (),
        reason: str = "plan_invalid",
        attempts: int = 0,
    ) -> None:
        self.stage = stage
        self.phase = phase
        self.errors = tuple(dict(error) for error in errors)
        self.reason = reason
        self.attempts = attempts
        super().__init__(message)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _jsonable(value: Any) -> Any:
    """Round-trip through JSON so events/snapshots stay serializable."""
    try:
        return json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError):
        return str(value)


def _normalize_ws(value: Any) -> str:
    return " ".join(str(value or "").split())


def _plan_id(plan: Any) -> str | None:
    if isinstance(plan, Mapping):
        value = plan.get("id") or plan.get("plan_id")
        if value:
            return str(value)
    return None


def _item_todo_id(item: Any) -> str | None:
    if isinstance(item, Mapping):
        value = item.get("id") or item.get("todo_id")
        if value:
            return str(value)
    return None


def claim_token_of(claim: Any) -> str | None:
    """Return the fencing token from a claim result mapping."""
    if isinstance(claim, Mapping):
        value = claim.get("claim_token") or claim.get("token")
        if value:
            return str(value)
    return None


def _flatten_todo_row(row: Any) -> dict[str, Any]:
    """Merge contract fields stored under ``payload`` onto a todo view."""
    if not isinstance(row, Mapping):
        return {}
    data = dict(row)
    payload = data.get("payload")
    if isinstance(payload, Mapping):
        for key in _PLAN_ITEM_FIELDS:
            current = data.get(key)
            if current in (None, "", [], {}) and key in payload:
                data[key] = payload[key]
    return data


def _item_status(item: Mapping[str, Any]) -> str:
    return str(item.get("status") or "open").strip().lower()


def _item_dependency_keys(item: Mapping[str, Any]) -> tuple[str, ...]:
    """Collect dependency identifiers (item_keys or todo ids) for one item."""
    values: list[str] = []
    seen: set[str] = set()

    def add(raw: Any) -> None:
        if raw is None:
            return
        if isinstance(raw, Mapping):
            add(
                raw.get("depends_on_item_key")
                or raw.get("item_key")
                or raw.get("depends_on_todo_id")
                or raw.get("todo_id")
                or raw.get("id")
            )
            return
        if isinstance(raw, (list, tuple, set)):
            for entry in raw:
                add(entry)
            return
        text = str(raw).strip()
        if text and text not in seen:
            seen.add(text)
            values.append(text)

    for key in ("depends_on", "dependencies", "dependency_todo_ids", "depends_on_item_keys"):
        add(item.get(key))
    payload = item.get("payload")
    if isinstance(payload, Mapping):
        add(payload.get("depends_on"))
    return tuple(values)


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        text = value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _claim_is_expired(item: Mapping[str, Any]) -> bool:
    """Whether an in-progress claim has an expired lease."""
    if _item_status(item) != "in_progress":
        return False
    if "lease_expires_at" in item:
        raw = item.get("lease_expires_at")
    elif "lease_expiry" in item:
        raw = item.get("lease_expiry")
    else:
        # Lightweight snapshot doubles omit the lease column entirely; do not
        # treat an unrepresented lease as expired.
        return False
    if raw is None or raw == "":
        return True
    parsed = _parse_timestamp(raw)
    if parsed is None:
        return False
    return parsed <= datetime.now(UTC)


def _normalize_snapshot(
    raw: Any,
    *,
    engagement_id: str,
    stage: str,
    phase: str | None,
) -> dict[str, Any]:
    """Normalize the M2 graph snapshot into the §5 snapshot contract."""
    source = dict(raw) if isinstance(raw, Mapping) else {}
    plan = source.get("plan") or source.get("committed_plan")
    plan = _jsonable(plan) if isinstance(plan, Mapping) and plan else None

    items_raw = source.get("items")
    if not isinstance(items_raw, (list, tuple)):
        items_raw = source.get("plan_items")
    if not isinstance(items_raw, (list, tuple)):
        items_raw = []
    items = [_flatten_todo_row(item) for item in items_raw if isinstance(item, Mapping)]

    open_raw = source.get("open_todos")
    if not isinstance(open_raw, (list, tuple)):
        open_raw = source.get("other_open_todos")
    if isinstance(open_raw, (list, tuple)):
        open_todos = [
            _flatten_todo_row(todo) for todo in open_raw if isinstance(todo, Mapping)
        ]
    elif isinstance(source.get("todos"), (list, tuple)):
        open_todos = [
            _flatten_todo_row(todo)
            for todo in source["todos"]
            if isinstance(todo, Mapping)
        ]
    else:
        open_todos = [
            item
            for item in items
            if _item_status(item) in ("open", "in_progress", "blocked")
        ]

    completed_raw = source.get("completed")
    if not isinstance(completed_raw, (list, tuple)):
        completed_raw = source.get("completed_history")
    if not isinstance(completed_raw, (list, tuple)):
        completed_raw = source.get("history")
    if not isinstance(completed_raw, (list, tuple)):
        completed_raw = []
    completed: list[Any] = []
    for entry in completed_raw:
        if isinstance(entry, Mapping):
            completed.append(_flatten_todo_row(entry))
        elif entry is not None:
            completed.append(entry)

    scope_authority = source.get("scope_authority")
    scope_authority = scope_authority if isinstance(scope_authority, Mapping) else {}
    authorized_scope = source.get("authorized_scope")
    if authorized_scope is None:
        authorized_scope = scope_authority.get("authorized_scope")
    allowed_targets_raw = source.get("allowed_targets")
    if allowed_targets_raw is None:
        allowed_targets_raw = scope_authority.get("allowed_targets") or []
    if not isinstance(allowed_targets_raw, (list, tuple)):
        allowed_targets_raw = [allowed_targets_raw]
    allowed_tools_raw = source.get("allowed_tools")
    allowed_tools: list[str] | None
    if allowed_tools_raw is None:
        allowed_tools = None
    elif isinstance(allowed_tools_raw, (list, tuple, set)):
        allowed_tools = [str(tool) for tool in allowed_tools_raw if str(tool).strip()]
    else:
        allowed_tools = [str(allowed_tools_raw)]

    allowed_phases_raw = source.get("allowed_phases")
    allowed_phases: list[str] | None = None
    if isinstance(allowed_phases_raw, (list, tuple, set)):
        allowed_phases = [
            str(phase_name)
            for phase_name in allowed_phases_raw
            if str(phase_name).strip()
        ]

    snapshot: dict[str, Any] = {
        "engagement_id": str(engagement_id),
        "stage": stage,
        "phase": phase,
        "plan": plan,
        "items": _jsonable(items),
        "open_todos": _jsonable(open_todos),
        "completed": _jsonable(completed),
        "authorized_scope": _jsonable(authorized_scope),
        "allowed_targets": [str(t) for t in allowed_targets_raw if str(t).strip()],
        "allowed_tools": allowed_tools,
        "allowed_phases": allowed_phases,
        "budget_remaining": _jsonable(source.get("budget_remaining")),
    }

    # Completed history drives duplicate suppression in the validator.
    completed_keys = {
        str(k) for k in source.get("completed_item_keys", ()) if str(k).strip()
    }
    completed_objectives = {
        str(o) for o in source.get("completed_objectives", ()) if str(o).strip()
    }
    dedupe_keys = {
        str(k) for k in source.get("dedupe_keys", ()) if str(k).strip()
    }
    done_rows = [item for item in items if _item_status(item) == "done"]
    done_rows.extend(entry for entry in completed if isinstance(entry, Mapping))
    for row in done_rows:
        key = row.get("item_key")
        if key:
            completed_keys.add(str(key))
        objective = row.get("objective")
        if objective:
            completed_objectives.add(str(objective))
    # Duplicate suppression covers completed work plus legacy plan-less
    # dispatcher todos (whose dedupe_key is globally unique). Plan items carry
    # per-plan rows (migration 061 partial unique index), so their own open
    # dedupe keys must not block an idempotent replay of the same plan digest
    # (AC-X-4).
    for row in done_rows + open_todos:
        if not isinstance(row, Mapping):
            continue
        if row in open_todos and row.get("plan_id"):
            continue
        dedupe_key = row.get("dedupe_key")
        if dedupe_key:
            dedupe_keys.add(str(dedupe_key))
        payload = row.get("payload")
        if isinstance(payload, Mapping) and payload.get("dedupe_key"):
            dedupe_keys.add(str(payload["dedupe_key"]))
    snapshot["completed_item_keys"] = sorted(completed_keys)
    snapshot["completed_objectives"] = sorted(completed_objectives)
    snapshot["dedupe_keys"] = sorted(dedupe_keys)

    if isinstance(source.get("replan_count"), int) and not isinstance(
        source.get("replan_count"), bool
    ):
        snapshot["replan_count"] = int(source["replan_count"])
    return snapshot


def snapshot_digest(snapshot: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical snapshot JSON (digest/event keys excluded)."""
    body = {
        key: value
        for key, value in dict(snapshot).items()
        if key not in ("snapshot_digest", "event")
    }
    canonical = json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validation_context_from_snapshot(snapshot: Any) -> ValidationContext:
    """Build the pure validator context from a normalized snapshot."""
    data = dict(snapshot) if isinstance(snapshot, Mapping) else {}
    allowed_tools = data.get("allowed_tools")
    return ValidationContext(
        authorized_scope=data.get("authorized_scope"),
        allowed_targets=tuple(str(t) for t in data.get("allowed_targets") or ()),
        completed_item_keys=tuple(str(k) for k in data.get("completed_item_keys") or ()),
        completed_objectives=tuple(
            str(o) for o in data.get("completed_objectives") or ()
        ),
        dedupe_keys=tuple(str(k) for k in data.get("dedupe_keys") or ()),
        allowed_tools=(
            tuple(str(tool) for tool in allowed_tools)
            if allowed_tools is not None
            else None
        ),
    )


def evidence_gaps(
    acceptance: Iterable[str] | None,
    evidence_refs: Iterable[Any] | None,
) -> list[str]:
    """Return the acceptance criteria not covered by ``evidence_refs``.

    Deterministic coverage rule:
    - a mapping ref may name criteria explicitly with ``criterion_index``,
      ``acceptance_index``, ``criterion_indexes`` or ``criterion`` (text);
    - a string ref matching a criterion text covers that criterion;
    - any other ref covers the next uncovered criterion in order.
    Every uncovered criterion is returned so the completion can be refused.
    """
    criteria = [
        _normalize_ws(criterion)
        for criterion in (acceptance or ())
        if _normalize_ws(criterion)
    ]
    if not criteria:
        return []
    refs = list(evidence_refs or ())
    if not refs:
        return list(criteria)
    normalized_criteria = [" ".join(c.lower().split()) for c in criteria]
    covered: set[int] = set()
    next_position = 0

    def next_uncovered() -> int | None:
        nonlocal next_position
        while next_position in covered and next_position < len(criteria):
            next_position += 1
        if next_position >= len(criteria):
            return None
        position = next_position
        next_position += 1
        return position

    distinct_keys: set[str] = set()
    for ref in refs:
        if isinstance(ref, str):
            text = ref.strip()
            if not text:
                continue
            distinct_keys.add("s:" + text)
        else:
            try:
                distinct_keys.add(
                    "j:"
                    + json.dumps(
                        ref,
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=False,
                        default=str,
                    )
                )
            except (TypeError, ValueError):
                distinct_keys.add("r:" + repr(ref))
        if isinstance(ref, Mapping):
            indexes: list[int] = []
            raw_indexes = ref.get("criterion_indexes")
            if isinstance(raw_indexes, (list, tuple)):
                indexes.extend(
                    int(i)
                    for i in raw_indexes
                    if isinstance(i, int) and not isinstance(i, bool)
                )
            for key in ("criterion_index", "acceptance_index"):
                raw = ref.get(key)
                if isinstance(raw, int) and not isinstance(raw, bool):
                    indexes.append(raw)
            criterion_text = ref.get("criterion")
            if isinstance(criterion_text, str) and criterion_text.strip():
                wanted = " ".join(criterion_text.lower().split())
                for index, existing in enumerate(normalized_criteria):
                    if existing == wanted:
                        indexes.append(index)
                        break
            if not indexes:
                position = next_uncovered()
                if position is not None:
                    indexes.append(position)
            covered.update(index for index in indexes if 0 <= index < len(criteria))
        elif isinstance(ref, str):
            text = ref.strip()
            if not text:
                continue
            wanted = " ".join(text.lower().split())
            match = next(
                (
                    index
                    for index, criterion in enumerate(normalized_criteria)
                    if criterion == wanted
                ),
                None,
            )
            if match is None:
                match = next_uncovered()
            if match is not None:
                covered.add(match)
    # The persisted M2 rule counts distinct evidence refs against acceptance
    # criteria; never accept fewer refs than criteria through criterion-index
    # hints alone.
    if len(distinct_keys) < len(criteria):
        allowed_covered = set(sorted(covered)[: len(distinct_keys)])
        covered = allowed_covered
    return [criterion for index, criterion in enumerate(criteria) if index not in covered]


def parse_plan_json(text: Any) -> dict[str, Any]:
    """Parse one strict JSON plan document from planner output."""
    if isinstance(text, Mapping):
        return dict(text)
    if not isinstance(text, str):
        raise ValueError("planner output must be a JSON string or object")
    raw = text.strip()
    if raw.startswith("```"):
        lines = raw.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip().startswith("```"):
            lines = lines[:-1]
        raw = "\n".join(lines).strip()
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end != -1 and end > start:
        raw = raw[start : end + 1]
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"planner output is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("planner output must be one JSON object with plan_summary/items")
    return parsed


def _max_plan_retries() -> int:
    raw = os.getenv("STAGE_PLAN_MAX_RETRIES")
    if raw is None or not str(raw).strip():
        return DEFAULT_MAX_PLAN_RETRIES
    try:
        value = int(str(raw).strip())
    except ValueError:
        logger.warning(
            "STAGE_PLAN_MAX_RETRIES=%r is not an integer; using %d",
            raw,
            DEFAULT_MAX_PLAN_RETRIES,
        )
        return DEFAULT_MAX_PLAN_RETRIES
    return max(0, value)


def _default_graph() -> Any | None:
    try:
        from database.dispatcher_graph import DispatcherGraph
        from database.graph_repository import ExplorationGraphRepository

        return DispatcherGraph(ExplorationGraphRepository())
    except Exception as exc:  # noqa: BLE001 - callers turn None into StageGateError
        logger.debug("Todo gate graph unavailable: %s", exc)
        return None


class _LLMPlanDrafter:
    """Minimal strict-JSON LLM planner adapter used when no planner is injected.

    M4 owns the full planner prompt/retry integration (``planner.py``); this
    adapter keeps the M3 gate operable with the orchestrator's ``LLMClient``.
    """

    def __init__(self, llm_client: Any, *, model: str | None = None) -> None:
        self.llm_client = llm_client
        self.model = model

    def __call__(
        self,
        planning_input: Mapping[str, Any],
        errors: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        if self.llm_client is None or not self.llm_client.is_available():
            raise StagePlanError(
                "LLM planner is unavailable; the todo stage gate fails closed"
            )
        payload = {
            "planning_input": planning_input,
            "validation_errors": list(errors or ()),
        }
        messages = [
            {"role": "system", "content": _PLANNER_JSON_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps(payload, sort_keys=True, default=str),
            },
        ]
        response = self.llm_client.chat_sync(
            messages,
            temperature=0.2,
            max_tokens=4096,
            response_format={"type": "json_object"},
            timeout=90,
        )
        text = getattr(response, "text", response)
        return parse_plan_json(text)


def _invoke_planner(
    planner: Any,
    planning_input: Mapping[str, Any],
    errors: list[dict[str, Any]] | None,
) -> Any:
    draft = getattr(planner, "draft_plan", None)
    if callable(draft):
        return draft(planning_input, errors)
    plan_method = getattr(planner, "plan", None)
    if callable(plan_method) and not isinstance(planner, type):
        try:
            return plan_method(planning_input, validation_errors=errors)
        except TypeError:
            return plan_method(planning_input, errors)
    if callable(planner):
        return planner(planning_input, errors)
    raise TypeError(
        "planner must be callable(planning_input, errors) or define draft_plan()"
    )


def _bounded(value: Any, *, list_limit: int = 100) -> Any:
    if isinstance(value, Mapping):
        return {key: _bounded(item, list_limit=list_limit) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [
            _bounded(item, list_limit=list_limit) for item in list(value)[:list_limit]
        ]
    return value


def _find_item_in_snapshot(
    snapshot: Mapping[str, Any] | None,
    *,
    todo_id: str | None = None,
    item_key: str | None = None,
) -> dict[str, Any] | None:
    if not isinstance(snapshot, Mapping):
        return None
    pools: list[Any] = [
        snapshot.get("items") or (),
        snapshot.get("open_todos") or (),
        snapshot.get("completed") or (),
    ]
    for pool in pools:
        for entry in pool:
            if not isinstance(entry, Mapping):
                continue
            if todo_id and _item_todo_id(entry) == str(todo_id):
                return dict(entry)
            if item_key and str(entry.get("item_key") or "") == str(item_key):
                return dict(entry)
    return None


def _snapshot_status_lookup(snapshot: Mapping[str, Any] | None) -> dict[str, str]:
    lookup: dict[str, str] = {}
    if not isinstance(snapshot, Mapping):
        return lookup
    for key in ("items", "open_todos", "completed"):
        for entry in snapshot.get(key) or ():
            if not isinstance(entry, Mapping):
                continue
            status = _item_status(entry)
            todo_id = _item_todo_id(entry)
            if todo_id:
                lookup[todo_id] = status
            item_key = entry.get("item_key")
            if item_key:
                lookup.setdefault(str(item_key), status)
    return lookup


def _dependency_done(snapshot: Mapping[str, Any] | None, dep: str) -> bool:
    if not isinstance(snapshot, Mapping):
        return False
    if dep in set(snapshot.get("completed_item_keys") or ()):
        return True
    lookup = _snapshot_status_lookup(snapshot)
    return lookup.get(dep) == "done"


def _replan_count_from_snapshot(snapshot: Mapping[str, Any] | None) -> int:
    if not isinstance(snapshot, Mapping):
        return 0
    raw = snapshot.get("replan_count")
    if isinstance(raw, int) and not isinstance(raw, bool):
        return max(0, raw)
    plan = snapshot.get("plan")
    if isinstance(plan, Mapping):
        revision = plan.get("revision")
        if isinstance(revision, int) and not isinstance(revision, bool):
            return max(0, revision - 1)
    return 0


# ---------------------------------------------------------------------------
# Service
# ---------------------------------------------------------------------------


class TodoGateService:
    """Stage-gate service for one engagement (M3 surface)."""

    def __init__(
        self,
        engagement_id: str,
        *,
        graph: Any | None = None,
        planner: Any | None = None,
        llm_client: Any | None = None,
        model: str | None = None,
        max_plan_retries: int | None = None,
        max_replans: int = DEFAULT_MAX_REPLANS,
        owner: str = "orchestrator",
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
    ) -> None:
        self.engagement_id = str(engagement_id or "").strip()
        if not self.engagement_id:
            raise ValueError("engagement_id is required")
        self._graph = graph
        self._planner = planner
        self.llm_client = llm_client
        self.model = model
        self.max_plan_retries = (
            _max_plan_retries()
            if max_plan_retries is None
            else max(0, int(max_plan_retries))
        )
        self.max_replans = max(0, int(max_replans))
        self.owner = owner
        self.lease_seconds = max(1, int(lease_seconds))
        self._pending_replans: dict[tuple[str, str | None], dict[str, Any]] = {}
        self._snapshots: dict[tuple[str, str | None], dict[str, Any]] = {}
        self._contexts: dict[tuple[str, str | None], dict[str, Any]] = {}

    # ----- infrastructure -----

    @property
    def graph(self) -> Any:
        if self._graph is None:
            self._graph = _default_graph()
        if self._graph is None:
            raise StageGateError(
                "todo graph store is unavailable; the stage gate fails closed"
            )
        return self._graph

    def _event_writer(self) -> Any:
        for name in (
            "record_stage_gate_event",
            "append_stage_gate_event",
            "create_stage_gate_event",
            "add_stage_gate_event",
        ):
            method = getattr(self.graph, name, None)
            if callable(method):
                return method
        raise StageGateError(
            "graph surface lacks record_stage_gate_event; gate audit trail unavailable"
        )

    def _record_event(
        self,
        *,
        stage: str,
        phase: str | None = None,
        kind: str,
        plan_id: str | None = None,
        snapshot_digest_value: str | None = None,
        detail: Mapping[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        if kind not in GATE_EVENT_KINDS:
            raise ValueError(f"unknown stage gate event kind {kind!r}")
        writer = self._event_writer()
        return writer(
            self.engagement_id,
            stage=stage,
            phase=phase,
            kind=kind,
            plan_id=plan_id,
            snapshot_digest=snapshot_digest_value,
            detail=_jsonable(dict(detail or {})),
        )

    def _update_cached_todo(self, todo_id: str, **changes: Any) -> None:
        """Keep cached snapshot item status in sync after claim/complete."""
        for snapshot in self._snapshots.values():
            for pool in ("items", "open_todos", "completed"):
                for entry in snapshot.get(pool) or ():
                    if isinstance(entry, dict) and _item_todo_id(entry) == todo_id:
                        for key, value in changes.items():
                            if key == "claim_token" and value is None:
                                entry.pop("claim_token", None)
                            else:
                                entry[key] = _jsonable(value)

    def _resolve_planner(self, planner: Any | None) -> Any:
        if planner is not None:
            return planner
        if self._planner is not None:
            return self._planner
        if self.llm_client is not None:
            from .planner import StagePlanPlanner

            self._planner = StagePlanPlanner(self.llm_client, model=self.model)
            return self._planner
        raise StagePlanError(
            "no stage planner is available and the LLM client is missing; "
            "the stage gate fails closed",
            reason="planner_unavailable",
        )

    # ----- snapshot -----

    def _reconcile_snapshot(self, snapshot: dict[str, Any]) -> bool:
        """Apply §5 step 2: expire stale claims, block broken deps, compute ready set."""
        changed = False
        updater = getattr(self.graph, "update_todo_status", None)
        pools = ("items", "open_todos", "completed")
        entries: list[dict[str, Any]] = []
        for pool in pools:
            for entry in snapshot.get(pool) or ():
                if isinstance(entry, dict):
                    entries.append(entry)

        # Expire stale in-progress claims (lease clock).
        for entry in entries:
            if _claim_is_expired(entry):
                entry["status"] = "open"
                entry.pop("claim_token", None)
                entry.pop("owner", None)
                entry.pop("lease_expires_at", None)
                entry.pop("last_heartbeat_at", None)
                todo_id = _item_todo_id(entry)
                if todo_id and callable(updater):
                    try:
                        updater(todo_id, "open")
                    except Exception as exc:  # noqa: BLE001 - keep snapshot usable
                        logger.debug("Could not persist expired claim %s: %s", todo_id, exc)
                changed = True

        # Index status by todo id and item_key.
        status_by_key: dict[str, str] = {}
        for entry in entries:
            status = _item_status(entry)
            for key in (_item_todo_id(entry), entry.get("item_key")):
                if key:
                    status_by_key[str(key)] = status

        # Mark open items whose dependency is blocked or superseded.
        for entry in entries:
            if _item_status(entry) != "open":
                continue
            deps = _item_dependency_keys(entry)
            if not deps:
                continue
            broken = [
                dep
                for dep in deps
                if status_by_key.get(dep) in ("blocked", "superseded")
            ]
            if not broken:
                continue
            entry["status"] = "blocked"
            entry["blocked_reason"] = (
                f"dependency blocked or superseded: {', '.join(broken)}"
            )
            todo_id = _item_todo_id(entry)
            if todo_id and callable(updater):
                try:
                    updater(todo_id, "blocked")
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Could not block dependent todo %s: %s", todo_id, exc)
            for key in (todo_id, entry.get("item_key")):
                if key:
                    status_by_key[str(key)] = "blocked"
            changed = True

        # Ready set: open committed-plan items whose dependencies are all done.
        done_keys = {str(k) for k in snapshot.get("completed_item_keys") or ()}
        for entry in entries:
            if _item_status(entry) == "done":
                for key in (_item_todo_id(entry), entry.get("item_key")):
                    if key:
                        done_keys.add(str(key))
        ready_items: list[dict[str, Any]] = []
        for entry in snapshot.get("items") or ():
            if not isinstance(entry, dict) or _item_status(entry) != "open":
                continue
            if not all(dep in done_keys for dep in _item_dependency_keys(entry)):
                continue
            ready_items.append(entry)
        ready_items.sort(
            key=lambda entry: (
                -int(entry.get("priority") or 0)
                if str(entry.get("priority") or "0").lstrip("-").isdigit()
                else 0,
                str(entry.get("item_key") or entry.get("id") or ""),
            )
        )
        ready_keys = [
            str(entry.get("item_key") or _item_todo_id(entry) or "")
            for entry in ready_items
        ]
        ready_ids = [str(_item_todo_id(entry)) for entry in ready_items if _item_todo_id(entry)]
        ready_set = {
            "item_keys": ready_keys,
            "todo_ids": ready_ids,
        }
        if snapshot.get("ready_item_keys") != ready_keys:
            changed = True
        snapshot["ready_item_keys"] = ready_keys
        snapshot["ready_todo_ids"] = ready_ids
        snapshot["ready_set"] = ready_set
        return changed

    def fetch_snapshot(
        self,
        stage: str,
        phase: str | None = None,
        *,
        context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Fetch one fresh snapshot, compute its digest and record the event."""
        if stage not in STAGE_KEYS:
            raise ValueError(
                f"unknown stage {stage!r}; expected one of {sorted(STAGE_KEYS)}"
            )
        if isinstance(context, Mapping):
            # Remember the boundary context (scope/phase overrides) so later
            # fresh snapshots for the same boundary keep the same digest
            # unless the DB state really changed (AC-X-1/AC-X-6).
            self._contexts[(stage, phase)] = dict(context)
            effective_context: Mapping[str, Any] | None = context
        else:
            effective_context = self._contexts.get((stage, phase))
        raw = self.graph.fetch_todo_snapshot(
            self.engagement_id, stage, phase
        )
        raw_digest = (
            str(raw.get("snapshot_digest") or "")
            if isinstance(raw, Mapping)
            else ""
        )
        snapshot = _normalize_snapshot(
            raw,
            engagement_id=self.engagement_id,
            stage=stage,
            phase=phase,
        )
        context_changed = False
        if isinstance(effective_context, Mapping):
            if effective_context.get("authorized_scope") is not None:
                snapshot["authorized_scope"] = _jsonable(
                    effective_context["authorized_scope"]
                )
                context_changed = True
            extra_targets = effective_context.get("allowed_targets")
            if extra_targets:
                merged = list(snapshot.get("allowed_targets") or [])
                for target in extra_targets:
                    text = str(target).strip()
                    if text and text not in merged:
                        merged.append(text)
                if merged != list(snapshot.get("allowed_targets") or []):
                    context_changed = True
                snapshot["allowed_targets"] = merged
            if effective_context.get("allowed_tools") is not None:
                snapshot["allowed_tools"] = [
                    str(tool)
                    for tool in effective_context["allowed_tools"]
                    if str(tool).strip()
                ]
                context_changed = True
            if effective_context.get("allowed_phases") is not None:
                snapshot["allowed_phases"] = [
                    str(name)
                    for name in effective_context["allowed_phases"]
                    if str(name).strip()
                ]
                context_changed = True
            if effective_context.get("budget_remaining") is not None:
                snapshot["budget_remaining"] = _jsonable(
                    effective_context["budget_remaining"]
                )
                context_changed = True
            if isinstance(effective_context.get("planning_context"), Mapping):
                snapshot["planning_context"] = _jsonable(
                    effective_context["planning_context"]
                )
                context_changed = True
                ctx_pre_gate = effective_context["planning_context"].get("pre_gate")
                if ctx_pre_gate is not None and "pre_gate" not in snapshot:
                    snapshot["pre_gate"] = _jsonable(ctx_pre_gate)
                    context_changed = True
            pre_gate = effective_context.get("pre_gate")
            if pre_gate is None:
                pre_gate = effective_context.get("pre_gate_decisions")
            if pre_gate is not None:
                snapshot["pre_gate"] = _jsonable(pre_gate)
                context_changed = True
        reconciled = self._reconcile_snapshot(snapshot)
        digest = (
            raw_digest
            if raw_digest and not context_changed and not reconciled
            else snapshot_digest(snapshot)
        )
        snapshot["snapshot_digest"] = digest
        self._snapshots[(stage, phase)] = snapshot
        self._record_event(
            stage=stage,
            phase=phase,
            kind="snapshot",
            plan_id=_plan_id(snapshot.get("plan")),
            snapshot_digest_value=digest,
            detail={
                "item_count": len(snapshot.get("items") or ()),
                "open_todos": len(snapshot.get("open_todos") or ()),
                "ready_item_keys": list(snapshot.get("ready_item_keys") or ()),
            },
        )
        return snapshot

    # ----- plan gate (Step 3) -----

    def _build_planning_input(
        self,
        stage: str,
        phase: str | None,
        snapshot: Mapping[str, Any],
        *,
        replan_reason: str | None,
        planning_context: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        from .planner import build_planning_input

        effective_context = dict(planning_context or {})
        pre_gate = snapshot.get("pre_gate")
        if pre_gate is not None and "pre_gate" not in effective_context:
            effective_context["pre_gate"] = pre_gate
        return build_planning_input(
            stage,
            phase,
            snapshot,
            engagement_id=self.engagement_id,
            planning_context=effective_context or None,
            replan_reason=replan_reason,
            max_items=DEFAULT_MAX_PLAN_ITEMS,
        )

    def _commit_blocked_todo(
        self,
        *,
        stage: str,
        phase: str | None,
        snapshot: Mapping[str, Any],
        errors: list[dict[str, Any]],
        reason: str,
    ) -> str | None:
        creator = getattr(self.graph, "create_todo", None)
        if not callable(creator):
            return None
        targets = list(snapshot.get("allowed_targets") or ())
        target = targets[0] if targets else "stage"
        payload = {
            "kind": "stage_blocked",
            "stage": stage,
            "phase": phase,
            "reason": reason,
            "errors": _jsonable(errors),
            "objective": f"Resolve stage {stage} blocked by an invalid stage plan",
            "intent": (
                "To determine why no valid stage plan could be committed for this "
                "stage because the run must fail closed until an operator reviews "
                "the planner validation errors and re-requests the stage."
            ),
            "targets": [target],
            "acceptance": ["a valid stage plan is committed after operator review"],
        }
        dedupe_key = (
            f"stage-blocked:{stage}:{phase or ''}:{snapshot.get('snapshot_digest')}"
        )
        try:
            created = creator(
                self.engagement_id,
                todo_type="reconcile",
                payload=payload,
                dedupe_key=dedupe_key,
            )
            todo_id = _item_todo_id(created)
            updater = getattr(self.graph, "update_todo_status", None)
            if todo_id and callable(updater):
                updater(todo_id, "blocked")
            return todo_id
        except Exception as exc:  # noqa: BLE001 - blocked todo is audit metadata
            logger.warning("Could not record blocked stage todo: %s", exc)
            return None

    def ensure_stage_plan(
        self,
        stage: str,
        phase: str | None = None,
        *,
        snapshot: Mapping[str, Any] | None = None,
        planner: Any | None = None,
        model: str | None = None,
        prompt_digest: str | None = None,
        replan_reason: str | None = None,
        author: str = "llm",
        force_replan: bool = False,
        planning_context: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return the committed plan for ``(stage, phase)``, planning if needed.

        Reuses an existing committed plan unless a replan was requested. New
        plans are validated with ``StagePlanValidator``; invalid output gets a
        bounded retry with validator feedback and then fails closed with
        ``StagePlanError``.
        """
        if stage not in STAGE_KEYS:
            raise ValueError(
                f"unknown stage {stage!r}; expected one of {sorted(STAGE_KEYS)}"
            )
        if snapshot is None:
            # §5/§6: ensure/replan fetches a fresh snapshot; never plan from a
            # cached in-memory todo list (AC-X-1).
            snapshot = self.fetch_snapshot(stage, phase)
        snapshot = dict(snapshot)
        current_plan = snapshot.get("plan") if isinstance(snapshot.get("plan"), Mapping) else None
        if isinstance(current_plan, Mapping):
            plan_status = str(current_plan.get("status") or "committed").lower()
            if plan_status != "committed":
                current_plan = None
        pending = self._pending_replans.pop((stage, phase), None)
        effective_replan_reason = (
            (pending or {}).get("reason")
            or replan_reason
            or (pending or {}).get("trigger_kind")
        )
        replan_base_phase: str | None = None
        replan_previous_plan: dict[str, Any] | None = None
        if phase and "_replan_" in str(phase):
            replan_base_phase = str(phase).split("_replan_", 1)[0].strip() or None
            if replan_base_phase:
                try:
                    base_snapshot = self.fetch_snapshot(stage, replan_base_phase)
                    base_plan = base_snapshot.get("plan")
                    if isinstance(base_plan, Mapping):
                        replan_previous_plan = dict(base_plan)
                except Exception as exc:  # noqa: BLE001 - base plan is best effort
                    logger.debug(
                        "Could not load base replan phase plan %s: %s",
                        replan_base_phase,
                        exc,
                    )
            if not effective_replan_reason:
                if isinstance(planning_context, Mapping):
                    effective_replan_reason = str(
                        planning_context.get("replan_reason") or ""
                    ).strip() or None
                if not effective_replan_reason and replan_base_phase:
                    effective_replan_reason = f"replan of phase {replan_base_phase}"
        replan_requested = bool(
            pending
            or replan_reason
            or force_replan
            or (replan_base_phase and current_plan is None)
        )
        if current_plan is not None and not replan_requested:
            return {
                "plan": dict(current_plan),
                "plan_id": _plan_id(current_plan),
                "plan_digest": str(current_plan.get("plan_digest") or ""),
                "items": [dict(item) for item in snapshot.get("items") or ()],
                "snapshot": snapshot,
                "reused": True,
                "attempts": 0,
            }

        digest = str(snapshot.get("snapshot_digest") or snapshot_digest(snapshot))
        previous_plan_id = _plan_id(current_plan) or _plan_id(replan_previous_plan)
        try:
            active_planner = self._resolve_planner(planner)
        except StagePlanError as exc:
            self._record_event(
                stage=stage,
                phase=phase,
                kind="gate_failed",
                plan_id=previous_plan_id,
                snapshot_digest_value=digest,
                detail={
                    "attempts": 0,
                    "errors": [
                        {
                            "field": "planner",
                            "code": "planner_unavailable",
                            "message": str(exc),
                        }
                    ],
                    "replan_reason": effective_replan_reason,
                },
            )
            if replan_requested:
                self._record_event(
                    stage=stage,
                    phase=phase,
                    kind="stage_blocked",
                    plan_id=previous_plan_id,
                    snapshot_digest_value=digest,
                    detail={
                        "reason": "replan_planner_unavailable",
                        "replan_reason": effective_replan_reason,
                    },
                )
            raise
        planning_input = self._build_planning_input(
            stage,
            phase,
            snapshot,
            replan_reason=effective_replan_reason,
            planning_context=planning_context,
        )
        context = validation_context_from_snapshot(snapshot)
        snapshot_phases = snapshot.get("allowed_phases")
        validator_kwargs: dict[str, Any] = {"stage": stage, "phase": phase}
        if (
            stage == "scan"
            and isinstance(snapshot_phases, (list, tuple))
            and snapshot_phases
        ):
            validator_kwargs["allowed_phases"] = [
                str(name) for name in snapshot_phases
            ]
        validator = StagePlanValidator(**validator_kwargs)
        errors: list[dict[str, Any]] = []
        attempts = 0
        max_attempts = self.max_plan_retries + 1

        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            try:
                raw_plan = _invoke_planner(
                    active_planner, planning_input, list(errors) if errors else None
                )
                if isinstance(raw_plan, StagePlan):
                    raw_plan = raw_plan.canonical_dict()
                if not isinstance(raw_plan, Mapping):
                    raise ValueError(
                        "planner must return a JSON object with plan_summary/items"
                    )
                validated = validator.validate(raw_plan, context)
            except StagePlanValidationError as exc:
                errors = exc.as_dicts()
                self._record_event(
                    stage=stage,
                    phase=phase,
                    kind="plan_rejected",
                    plan_id=previous_plan_id,
                    snapshot_digest_value=digest,
                    detail={"attempt": attempt, "errors": errors},
                )
                continue
            except StagePlanError as exc:
                if exc.reason == "planner_unavailable":
                    raise
                errors = [
                    {
                        "field": "planner",
                        "code": "planner_error",
                        "message": str(exc),
                    }
                ]
                self._record_event(
                    stage=stage,
                    phase=phase,
                    kind="plan_rejected",
                    plan_id=previous_plan_id,
                    snapshot_digest_value=digest,
                    detail={"attempt": attempt, "errors": errors},
                )
                continue
            except Exception as exc:  # noqa: BLE001 - planner/parse errors are data
                errors = [
                    {
                        "field": "planner",
                        "code": "planner_error",
                        "message": f"{type(exc).__name__}: {exc}",
                    }
                ]
                self._record_event(
                    stage=stage,
                    phase=phase,
                    kind="plan_rejected",
                    plan_id=previous_plan_id,
                    snapshot_digest_value=digest,
                    detail={"attempt": attempt, "errors": errors},
                )
                continue

            # Idempotent replay (AC-X-4): the same canonical plan digest
            # returns the already committed plan instead of a duplicate
            # revision (and does not create an abandoned draft).
            existing_digest = (
                str(current_plan.get("plan_digest") or "")
                if isinstance(current_plan, Mapping)
                else ""
            )
            if current_plan is not None and existing_digest == validated.digest:
                return {
                    "plan": dict(current_plan),
                    "plan_id": _plan_id(current_plan),
                    "plan_digest": validated.digest,
                    "items": [
                        dict(item) for item in snapshot.get("items") or ()
                    ],
                    "snapshot": snapshot,
                    "reused": True,
                    "attempts": attempts,
                }

            # Valid plan: begin a draft revision, commit atomically, audit.
            draft = self.graph.begin_stage_plan(
                self.engagement_id,
                stage,
                phase,
                author=author,
                model=model
                or getattr(active_planner, "model", None)
                or getattr(self.llm_client, "model", None)
                or self.model,
                prompt_digest=prompt_digest or getattr(active_planner, "last_prompt_digest", None),
                parent_plan_id=previous_plan_id,
                replan_reason=effective_replan_reason,
                plan_summary=validated.plan_summary,
            )
            if not isinstance(draft, Mapping) or not _plan_id(draft):
                raise StageGateError(
                    "begin_stage_plan did not return a plan row with an id"
                )
            draft_plan_id = str(_plan_id(draft))
            item_payloads = [item.to_dict() for item in validated.items]
            committed = self.graph.commit_stage_plan(
                self.engagement_id,
                stage,
                item_payloads,
                plan_id=draft_plan_id,
                phase=phase,
                plan_summary=validated.plan_summary,
                plan_digest=validated.digest,
                author=author,
                model=model
                or getattr(active_planner, "model", None)
                or getattr(self.llm_client, "model", None)
                or self.model,
                prompt_digest=prompt_digest or getattr(active_planner, "last_prompt_digest", None),
                parent_plan_id=previous_plan_id,
                replan_reason=effective_replan_reason,
                snapshot_digest=digest,
            )
            committed_plan_row: dict[str, Any] = dict(draft)
            committed_items: list[dict[str, Any]] = []
            if isinstance(committed, Mapping):
                nested_plan = committed.get("plan")
                if isinstance(nested_plan, Mapping):
                    committed_plan_row.update(nested_plan)
                    raw_items = nested_plan.get("items")
                    if not isinstance(raw_items, (list, tuple)):
                        raw_items = committed.get("items")
                else:
                    committed_plan_row.update(committed)
                    raw_items = committed.get("items")
                if not isinstance(raw_items, (list, tuple)):
                    raw_items = committed.get("todos")
                if isinstance(raw_items, (list, tuple)):
                    committed_items = [
                        _flatten_todo_row(item)
                        for item in raw_items
                        if isinstance(item, Mapping)
                    ]
            committed_plan_row.setdefault("id", draft_plan_id)
            new_plan_id = _plan_id(committed_plan_row) or draft_plan_id
            commit_reused = new_plan_id != draft_plan_id
            if replan_previous_plan is not None and replan_base_phase:
                old_plan_id = _plan_id(replan_previous_plan)
                if old_plan_id and old_plan_id != new_plan_id:
                    self._supersede_phase_items(
                        stage=stage,
                        phase=replan_base_phase,
                        old_plan_id=old_plan_id,
                        new_plan_id=new_plan_id,
                        reason=effective_replan_reason or "phase replanned",
                    )
            updated_snapshot = dict(snapshot)
            if committed_items:
                updated_snapshot["plan"] = _jsonable(committed_plan_row)
                updated_snapshot["items"] = _jsonable(committed_items)
                updated_snapshot["snapshot_digest"] = digest
                self._snapshots[(stage, phase)] = updated_snapshot
            else:
                # No committed items were returned; drop the cached planning
                # snapshot so the next claim/complete reads a fresh one.
                self._snapshots.pop((stage, phase), None)
            return {
                "plan": committed_plan_row,
                "plan_id": new_plan_id,
                "plan_digest": validated.digest,
                "items": committed_items,
                "snapshot": updated_snapshot,
                "reused": commit_reused,
                "attempts": attempts,
            }

        # Exhausted retries: fail closed (no stage work executes).
        self._record_event(
            stage=stage,
            phase=phase,
            kind="gate_failed",
            plan_id=previous_plan_id,
            snapshot_digest_value=digest,
            detail={
                "attempts": attempts,
                "errors": errors,
                "replan_reason": effective_replan_reason,
            },
        )
        if replan_requested:
            # AC-VERIFY-5: a replan whose new plan fails validation twice
            # fails closed as stage_blocked; the previous committed plan and
            # all recorded done evidence stay untouched.
            self._record_event(
                stage=stage,
                phase=phase,
                kind="stage_blocked",
                plan_id=previous_plan_id,
                snapshot_digest_value=digest,
                detail={
                    "reason": "replan_plan_invalid",
                    "attempts": attempts,
                    "errors": errors,
                    "replan_reason": effective_replan_reason,
                },
            )
        self._commit_blocked_todo(
            stage=stage,
            phase=phase,
            snapshot=snapshot,
            errors=errors,
            reason="invalid_stage_plan",
        )
        first_message = errors[0].get("message") if errors else "invalid plan"
        raise StagePlanError(
            f"stage {stage!r}{f' phase {phase!r}' if phase else ''} has no valid "
            f"committed plan after {attempts} attempt(s): {first_message}",
            stage=stage,
            phase=phase,
            errors=errors,
            reason="plan_invalid",
            attempts=attempts,
        )

    def _supersede_phase_items(
        self,
        *,
        stage: str,
        phase: str,
        old_plan_id: str,
        new_plan_id: str,
        reason: str,
    ) -> None:
        """Supersede unresolved items of a replanned phase's previous plan."""
        supersede = getattr(self.graph, "supersede_open_todos", None)
        if callable(supersede):
            try:
                supersede(
                    self.engagement_id,
                    stage=stage,
                    phase=phase,
                    superseded_by=new_plan_id,
                    reason=reason,
                )
                return
            except TypeError:
                try:
                    supersede(
                        self.engagement_id,
                        old_plan_id=old_plan_id,
                        new_plan_id=new_plan_id,
                    )
                    return
                except TypeError:
                    pass
            except Exception as exc:  # noqa: BLE001 - commit already superseded in DB
                logger.debug("Phase supersede through graph failed: %s", exc)
                return
        updater = getattr(self.graph, "update_todo_status", None)
        if callable(updater):
            try:
                old_snapshot = self.graph.fetch_todo_snapshot(
                    self.engagement_id, stage, phase
                )
                for item in old_snapshot.get("items") or ():
                    if not isinstance(item, Mapping):
                        continue
                    if item.get("plan_id") not in (None, old_plan_id):
                        continue
                    if _item_status(item) in ("open", "in_progress"):
                        todo_id = _item_todo_id(item)
                        if todo_id:
                            updater(todo_id, "superseded", owner=None)
            except Exception as exc:  # noqa: BLE001
                logger.debug("Phase supersede fallback failed: %s", exc)

    # ----- claim / complete (Steps 4-5) -----

    def _item_for_boundary(
        self,
        *,
        stage: str | None,
        phase: str | None,
        snapshot: Mapping[str, Any] | None,
        todo_id: str | None,
        item_key: str | None,
    ) -> tuple[
        dict[str, Any] | None,
        Mapping[str, Any] | None,
        str,
        str | None,
    ]:
        """Resolve one work item and fetch a fresh snapshot for its boundary.

        AC-X-1: a work-item boundary never decides from the cached snapshot; it
        fetches a fresh one (recorded as a ``snapshot`` event) first. Cached or
        supplied metadata is used only to select the ``(stage, phase)`` key.
        """
        pre_item = (
            _find_item_in_snapshot(snapshot, todo_id=todo_id, item_key=item_key)
            if isinstance(snapshot, Mapping)
            else None
        )
        if pre_item is None:
            for cached in reversed(list(self._snapshots.values())):
                found = _find_item_in_snapshot(
                    cached, todo_id=todo_id, item_key=item_key
                )
                if found is not None:
                    pre_item = found
                    break
        event_stage = stage or (
            str(pre_item.get("stage") or "") if pre_item is not None else ""
        )
        event_phase = (
            phase
            if phase is not None
            else (pre_item.get("phase") if pre_item is not None else None)
        )
        if not event_stage:
            return pre_item, None, event_stage, event_phase
        fresh = self.fetch_snapshot(event_stage, event_phase)
        item = _find_item_in_snapshot(fresh, todo_id=todo_id, item_key=item_key)
        if item is None:
            item = pre_item
        return item, fresh, event_stage, event_phase

    def claim_item(
        self,
        todo_id: str | None = None,
        *,
        item_key: str | None = None,
        owner: str | None = None,
        stage: str | None = None,
        phase: str | None = None,
        lease_seconds: int | None = None,
        snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Claim one ready todo item with a lease/fencing token."""
        if not todo_id and not item_key:
            raise ValueError("todo_id or item_key is required")
        item, active_snapshot, event_stage, event_phase = self._item_for_boundary(
            stage=stage,
            phase=phase,
            snapshot=snapshot,
            todo_id=todo_id,
            item_key=item_key,
        )
        if todo_id is None:
            todo_id = _item_todo_id(item) if item is not None else None
        if not todo_id:
            raise TodoNotReadyError(
                f"todo item {item_key!r} could not be resolved in the stage snapshot"
            )
        if not event_stage:
            raise StageGateError("stage is required when the todo item is unknown")
        plan_id = None
        if item is not None:
            if event_phase is None:
                event_phase = item.get("phase")
            plan_id = item.get("plan_id")
            status = _item_status(item)
            if status == "in_progress" and _claim_is_expired(item):
                # Step 2 reconcile: an expired lease is reclaimable.
                updater = getattr(self.graph, "update_todo_status", None)
                if callable(updater):
                    try:
                        updater(str(todo_id), "open")
                    except Exception:  # noqa: BLE001 - graph claim rechecks expiry
                        pass
                self._update_cached_todo(str(todo_id), status="open", claim_token=None)
                status = "open"
            if status != "open":
                raise TodoNotReadyError(
                    f"todo {todo_id} is {status!r}; only open items can be claimed"
                )
            deps = _item_dependency_keys(item)
            if deps:
                unmet = [
                    dep
                    for dep in deps
                    if not _dependency_done(active_snapshot, dep)
                ]
                if unmet:
                    raise TodoNotReadyError(
                        f"todo {todo_id} has unmet dependencies: {unmet}"
                    )
        if active_snapshot is not None and plan_id is None:
            plan_id = _plan_id(active_snapshot.get("plan"))
        claim_owner = owner or self.owner
        snapshot_digest_value = (
            active_snapshot.get("snapshot_digest")
            if isinstance(active_snapshot, Mapping)
            else None
        )
        claimed = self.graph.claim_todo(
            self.engagement_id,
            str(todo_id),
            claim_owner,
            item_key=(item or {}).get("item_key") or item_key,
            stage=event_stage,
            phase=event_phase,
            plan_id=str(plan_id) if plan_id else None,
            lease_seconds=int(lease_seconds or self.lease_seconds),
            snapshot_digest=snapshot_digest_value,
        )
        self._update_cached_todo(
            str(todo_id),
            status="in_progress",
            claim_token=claim_token_of(claimed),
            owner=claim_owner,
        )
        if isinstance(claimed, Mapping):
            return dict(claimed)
        return {"todo_id": str(todo_id), "claim": claimed}

    def complete_item(
        self,
        todo_id: str | None = None,
        *,
        item_key: str | None = None,
        claim_token: str,
        outcome: str,
        evidence_refs: Iterable[Any] = (),
        reason: str = "",
        acceptance: Iterable[str] | None = None,
        stage: str | None = None,
        phase: str | None = None,
        snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Complete a claimed todo; ``done`` requires evidence per criterion."""
        if not todo_id and not item_key:
            raise ValueError("todo_id or item_key is required")
        if not claim_token:
            raise ValueError("claim_token is required")
        normalized_outcome = str(outcome or "").strip().lower()
        if normalized_outcome not in COMPLETION_OUTCOMES:
            raise ValueError(
                f"outcome must be one of {sorted(COMPLETION_OUTCOMES)}; got {outcome!r}"
            )
        item, active_snapshot, event_stage, event_phase = self._item_for_boundary(
            stage=stage,
            phase=phase,
            snapshot=snapshot,
            todo_id=todo_id,
            item_key=item_key,
        )
        if todo_id is None:
            todo_id = _item_todo_id(item) if item is not None else None
        if not todo_id:
            raise StageGateError(
                f"todo item {item_key!r} could not be resolved for completion"
            )
        if not event_stage:
            raise StageGateError("stage is required when the todo item is unknown")
        if item is not None:
            status = _item_status(item)
            if status != "in_progress":
                raise TodoNotReadyError(
                    f"todo {todo_id} is {status!r}; only a claimed in_progress "
                    "item can complete"
                )
            stored_token = item.get("claim_token")
            if stored_token and str(stored_token) != str(claim_token):
                raise StageGateError(
                    f"CLAIM_LOST: todo {todo_id} is not leased to token {claim_token}"
                )
        plan_id = (item or {}).get("plan_id")
        if active_snapshot is not None and plan_id is None:
            plan_id = _plan_id(active_snapshot.get("plan"))
        snapshot_digest_value = (
            active_snapshot.get("snapshot_digest")
            if isinstance(active_snapshot, Mapping)
            else None
        )
        if acceptance is None:
            raw_acceptance = (item or {}).get("acceptance")
            if isinstance(raw_acceptance, str):
                acceptance = [raw_acceptance]
            elif isinstance(raw_acceptance, (list, tuple)):
                acceptance = [str(entry) for entry in raw_acceptance]
            else:
                acceptance = []
        refs = list(evidence_refs or ())
        if normalized_outcome == "done":
            gaps = evidence_gaps(acceptance, refs)
            if gaps:
                self._record_event(
                    stage=event_stage,
                    phase=event_phase,
                    kind="item_completed",
                    plan_id=str(plan_id) if plan_id else None,
                    snapshot_digest_value=snapshot_digest_value,
                    detail={
                        "todo_id": str(todo_id),
                        "item_key": (item or {}).get("item_key") or item_key,
                        "outcome": normalized_outcome,
                        "accepted": False,
                        "evidence_gaps": gaps,
                        "evidence_count": len(refs),
                    },
                )
                raise EvidenceRequiredError(
                    f"todo {todo_id} cannot complete as done: acceptance criteria "
                    f"lack evidence: {gaps}",
                    gaps=gaps,
                )
        completed = self.graph.complete_todo(
            self.engagement_id,
            str(todo_id),
            claim_token=claim_token,
            outcome=normalized_outcome,
            evidence_refs=refs,
            item_key=(item or {}).get("item_key") or item_key,
            stage=event_stage,
            phase=event_phase,
            plan_id=str(plan_id) if plan_id else None,
            snapshot_digest=snapshot_digest_value,
            reason=reason or None,
        )
        self._update_cached_todo(
            str(todo_id),
            status="done" if normalized_outcome == "done" else "blocked",
            outcome=normalized_outcome,
            outcome_reason=reason,
            evidence_refs=refs,
            claim_token=None,
        )
        if isinstance(completed, Mapping):
            return dict(completed)
        return {"todo_id": str(todo_id), "completion": completed}

    def heartbeat_item(
        self,
        todo_id: str,
        *,
        claim_token: str,
        lease_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Renew one live item claim; a stale token raises CLAIM_LOST."""
        if not todo_id:
            raise ValueError("todo_id is required")
        if not claim_token:
            raise ValueError("claim_token is required")
        heartbeat = getattr(self.graph, "heartbeat_todo", None)
        if not callable(heartbeat):
            raise StageGateError("graph surface lacks heartbeat_todo")
        result = heartbeat(
            self.engagement_id,
            str(todo_id),
            claim_token=claim_token,
            lease_seconds=int(lease_seconds or self.lease_seconds),
        )
        if isinstance(result, Mapping):
            changes = {
                key: result[key]
                for key in ("lease_expires_at", "heartbeat_at", "updated_at")
                if key in result
            }
            if changes:
                self._update_cached_todo(str(todo_id), **changes)
            return dict(result)
        return {"todo_id": str(todo_id), "heartbeat": result}

    # ----- replan (Section 6) -----

    def _block_open_items(self, snapshot: Mapping[str, Any], *, reason: str) -> int:
        blocked = 0
        updater = getattr(self.graph, "update_todo_status", None)
        if not callable(updater):
            return 0
        seen: set[str] = set()
        for entry in list(snapshot.get("items") or ()) + list(
            snapshot.get("open_todos") or ()
        ):
            if not isinstance(entry, Mapping):
                continue
            todo_id = _item_todo_id(entry)
            if not todo_id or todo_id in seen:
                continue
            if _item_status(entry) not in ("open", "in_progress"):
                continue
            seen.add(todo_id)
            try:
                updater(todo_id, "blocked")
                blocked += 1
            except Exception as exc:  # noqa: BLE001 - audit metadata is best effort
                logger.warning(
                    "Could not block todo %s after replan exhaustion (%s): %s",
                    todo_id,
                    reason,
                    exc,
                )
        return blocked

    def request_replan(
        self,
        stage: str,
        phase: str | None = None,
        *,
        trigger_kind: str,
        trigger_todo_id: str | None = None,
        evidence_refs: Iterable[Any] = (),
        reason: str = "",
        max_replans: int | None = None,
        snapshot: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a replan trigger and decide whether a new revision may run."""
        if stage not in STAGE_KEYS:
            raise ValueError(
                f"unknown stage {stage!r}; expected one of {sorted(STAGE_KEYS)}"
            )
        initial = (
            dict(snapshot)
            if isinstance(snapshot, Mapping)
            else self.fetch_snapshot(stage, phase)
        )
        initial_plan = (
            initial.get("plan")
            if isinstance(initial.get("plan"), Mapping)
            else None
        )
        plan_id = _plan_id(initial_plan)
        digest = initial.get("snapshot_digest")
        limit = self.max_replans if max_replans is None else max(0, int(max_replans))
        used_initial = _replan_count_from_snapshot(initial)
        self._record_event(
            stage=stage,
            phase=phase,
            kind="replan_requested",
            plan_id=plan_id,
            snapshot_digest_value=digest,
            detail={
                "trigger_kind": str(trigger_kind or "unknown"),
                "trigger_todo_id": str(trigger_todo_id) if trigger_todo_id else None,
                "evidence_refs": _jsonable(list(evidence_refs or ())),
                "reason": reason,
                "replans_used": used_initial,
                "max_replans": limit,
            },
        )
        # §6 step 3: fetch the snapshot again for the replan decision (the
        # gate's fresh-fetch rule applies to replans too).
        snap = self.fetch_snapshot(stage, phase)
        current_plan = snap.get("plan") if isinstance(snap.get("plan"), Mapping) else None
        plan_id = _plan_id(current_plan) or plan_id
        digest = snap.get("snapshot_digest") or digest
        used = _replan_count_from_snapshot(snap)
        event_detail = {
            "trigger_kind": str(trigger_kind or "unknown"),
            "trigger_todo_id": str(trigger_todo_id) if trigger_todo_id else None,
            "evidence_refs": _jsonable(list(evidence_refs or ())),
            "reason": reason,
            "replans_used": used,
            "max_replans": limit,
        }
        if used >= limit:
            blocked = self._block_open_items(snap, reason=reason or trigger_kind)
            self._record_event(
                stage=stage,
                phase=phase,
                kind="stage_blocked",
                plan_id=plan_id,
                snapshot_digest_value=digest,
                detail={
                    **event_detail,
                    "reason": "replan_exhausted",
                    "trigger_reason": event_detail.get("reason", ""),
                    "blocked_items": blocked,
                },
            )
            raise StagePlanError(
                f"replan limit reached for stage {stage!r}"
                f"{f' phase {phase!r}' if phase else ''}: "
                f"{used} of {limit} replan(s) already used; stage is blocked",
                stage=stage,
                phase=phase,
                reason="replan_exhausted",
            )
        request = {
            "trigger_kind": str(trigger_kind or "unknown"),
            "trigger_todo_id": str(trigger_todo_id) if trigger_todo_id else None,
            "evidence_refs": tuple(str(ref) for ref in (evidence_refs or ())),
            "reason": reason,
            "plan_id": plan_id,
            "replans_used": used,
            "max_replans": limit,
            "snapshot": snap,
        }
        self._pending_replans[(stage, phase)] = request
        return {
            "allowed": True,
            "plan_id": plan_id,
            "replans_used": used,
            "max_replans": limit,
            "replan_reason": reason or str(trigger_kind or "replan"),
            "snapshot": snap,
            "request": request,
        }

    # ----- audit trail -----

    def stage_gate_events(
        self,
        *,
        stage: str | None = None,
        phase: str | None = None,
        kinds: Iterable[str] | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Return the recorded stage-gate events for this engagement."""
        kinds_list = list(kinds) if kinds is not None else None
        limit_int = max(1, int(limit))
        finder = getattr(self.graph, "find_stage_gate_events", None)
        raw_events: list[Mapping[str, Any]] = []
        if callable(finder):
            if kinds_list and len(kinds_list) > 1:
                for kind in kinds_list:
                    raw_events.extend(
                        finder(
                            self.engagement_id,
                            stage=stage,
                            kind=kind,
                            limit=limit_int,
                        )
                        or ()
                    )
                raw_events.sort(
                    key=lambda event: (
                        str(event.get("created_at") or ""),
                        event.get("id") or 0,
                    )
                )
            else:
                kind_filter = kinds_list[0] if kinds_list else None
                raw_events = list(
                    finder(
                        self.engagement_id,
                        stage=stage,
                        kind=kind_filter,
                        limit=limit_int,
                    )
                    or ()
                )
        else:
            reader = None
            for name in (
                "list_stage_gate_events",
                "get_stage_gate_events",
                "fetch_stage_gate_events",
            ):
                candidate = getattr(self.graph, name, None)
                if callable(candidate):
                    reader = candidate
                    break
            if reader is None:
                raise StageGateError(
                    "graph surface lacks find_stage_gate_events"
                )
            raw_events = list(
                reader(
                    self.engagement_id,
                    stage=stage,
                    phase=phase,
                    kinds=kinds_list,
                    limit=limit_int,
                )
                or ()
            )
        result: list[dict[str, Any]] = []
        for event in raw_events:
            if not isinstance(event, Mapping):
                continue
            if phase is not None and event.get("phase") != phase:
                continue
            if kinds_list is not None and event.get("kind") not in kinds_list:
                continue
            result.append(dict(event))
        return result[:limit_int]


# ---------------------------------------------------------------------------
# Module-level API (Section 7 shared read/plan API)
# ---------------------------------------------------------------------------


def _service_for(
    engagement_id: str,
    *,
    graph: Any | None,
    service: TodoGateService | None,
    planner: Any | None = None,
    llm_client: Any | None = None,
    model: str | None = None,
    owner: str = "orchestrator",
    max_replans: int = DEFAULT_MAX_REPLANS,
    max_plan_retries: int | None = None,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> TodoGateService:
    if service is not None:
        if planner is not None:
            service._planner = planner
        return service
    return TodoGateService(
        engagement_id,
        graph=graph,
        planner=planner,
        llm_client=llm_client,
        model=model,
        owner=owner,
        max_replans=max_replans,
        max_plan_retries=max_plan_retries,
        lease_seconds=lease_seconds,
    )


def fetch_snapshot(
    engagement_id: str,
    stage: str,
    phase: str | None = None,
    *,
    graph: Any | None = None,
    service: TodoGateService | None = None,
    context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    svc = _service_for(engagement_id, graph=graph, service=service)
    return svc.fetch_snapshot(stage, phase, context=context)


def ensure_stage_plan(
    engagement_id: str,
    stage: str,
    phase: str | None = None,
    *,
    snapshot: Mapping[str, Any] | None = None,
    planner: Any | None = None,
    graph: Any | None = None,
    service: TodoGateService | None = None,
    llm_client: Any | None = None,
    model: str | None = None,
    prompt_digest: str | None = None,
    replan_reason: str | None = None,
    author: str = "llm",
    force_replan: bool = False,
    planning_context: Mapping[str, Any] | None = None,
    max_plan_retries: int | None = None,
) -> dict[str, Any]:
    svc = _service_for(
        engagement_id,
        graph=graph,
        service=service,
        planner=planner,
        llm_client=llm_client,
        model=model,
        max_plan_retries=max_plan_retries,
    )
    return svc.ensure_stage_plan(
        stage,
        phase,
        snapshot=snapshot,
        planner=planner,
        model=model,
        prompt_digest=prompt_digest,
        replan_reason=replan_reason,
        author=author,
        force_replan=force_replan,
        planning_context=planning_context,
    )


def claim_item(
    engagement_id: str,
    todo_id: str | None = None,
    *,
    item_key: str | None = None,
    owner: str = "orchestrator",
    stage: str | None = None,
    phase: str | None = None,
    lease_seconds: int | None = None,
    snapshot: Mapping[str, Any] | None = None,
    graph: Any | None = None,
    service: TodoGateService | None = None,
) -> dict[str, Any]:
    svc = _service_for(engagement_id, graph=graph, service=service, owner=owner)
    return svc.claim_item(
        todo_id,
        item_key=item_key,
        owner=owner,
        stage=stage,
        phase=phase,
        lease_seconds=lease_seconds,
        snapshot=snapshot,
    )


def complete_item(
    engagement_id: str,
    todo_id: str | None = None,
    *,
    item_key: str | None = None,
    claim_token: str,
    outcome: str,
    evidence_refs: Iterable[Any] = (),
    reason: str = "",
    acceptance: Iterable[str] | None = None,
    stage: str | None = None,
    phase: str | None = None,
    snapshot: Mapping[str, Any] | None = None,
    graph: Any | None = None,
    service: TodoGateService | None = None,
) -> dict[str, Any]:
    svc = _service_for(engagement_id, graph=graph, service=service)
    return svc.complete_item(
        todo_id,
        item_key=item_key,
        claim_token=claim_token,
        outcome=outcome,
        evidence_refs=evidence_refs,
        reason=reason,
        acceptance=acceptance,
        stage=stage,
        phase=phase,
        snapshot=snapshot,
    )


def heartbeat_item(
    engagement_id: str,
    todo_id: str,
    *,
    claim_token: str,
    lease_seconds: int | None = None,
    graph: Any | None = None,
    service: TodoGateService | None = None,
) -> dict[str, Any]:
    svc = _service_for(engagement_id, graph=graph, service=service)
    return svc.heartbeat_item(
        todo_id, claim_token=claim_token, lease_seconds=lease_seconds
    )


def request_replan(
    engagement_id: str,
    stage: str,
    phase: str | None = None,
    *,
    trigger_kind: str,
    trigger_todo_id: str | None = None,
    evidence_refs: Iterable[Any] = (),
    reason: str = "",
    max_replans: int | None = None,
    snapshot: Mapping[str, Any] | None = None,
    graph: Any | None = None,
    service: TodoGateService | None = None,
) -> dict[str, Any]:
    svc = _service_for(engagement_id, graph=graph, service=service)
    return svc.request_replan(
        stage,
        phase,
        trigger_kind=trigger_kind,
        trigger_todo_id=trigger_todo_id,
        evidence_refs=evidence_refs,
        reason=reason,
        max_replans=max_replans,
        snapshot=snapshot,
    )


def stage_gate_events(
    engagement_id: str,
    *,
    stage: str | None = None,
    phase: str | None = None,
    kinds: Iterable[str] | None = None,
    limit: int = 200,
    graph: Any | None = None,
    service: TodoGateService | None = None,
) -> list[dict[str, Any]]:
    svc = _service_for(engagement_id, graph=graph, service=service)
    return svc.stage_gate_events(
        stage=stage, phase=phase, kinds=kinds, limit=limit
    )


__all__ = [
    "COMPLETION_OUTCOMES",
    "DEFAULT_LEASE_SECONDS",
    "DEFAULT_MAX_PLAN_RETRIES",
    "DEFAULT_MAX_REPLANS",
    "GATE_EVENT_KINDS",
    "EvidenceRequiredError",
    "StageGateError",
    "StagePlanError",
    "TodoGateService",
    "TodoNotReadyError",
    "claim_item",
    "complete_item",
    "ensure_stage_plan",
    "evidence_gaps",
    "fetch_snapshot",
    "heartbeat_item",
    "parse_plan_json",
    "request_replan",
    "snapshot_digest",
    "stage_gate_events",
    "validation_context_from_snapshot",
]
