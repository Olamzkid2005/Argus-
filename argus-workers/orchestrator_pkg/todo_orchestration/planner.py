"""LLM planner prompt, strict JSON parsing and replan integration (M4).

This module implements the planning half of the stage gate in
``docs/todo-driven-orchestration-plan.md`` §5 step 3 and §6:

* ``build_planning_input`` builds one deterministic, bounded planning payload
  from a snapshot.  Phase names, descriptions, activation metadata and tool
  allowlists come from ``PHASE_DEFINITIONS`` (the same source the
  ``AdaptiveWorkflowPlanner`` uses).
* ``StagePlanPlanner`` calls the existing ``LLMClient`` with one strict JSON
  contract and parses the response with ``parse_plan_json``.  No prose, markdown
  fence or non-JSON value is accepted.
* ``StagePlanPlanner.plan_with_retries`` runs the bounded validation loop: every
  rejected draft is validated with ``StagePlanValidator`` and the exact
  validator errors are attached to the next attempt.
* ``ready_plan_items`` / ``workflow_plan_from_snapshot`` expose the ready set of
  a committed revision so replan controllers execute committed work instead of
  building an in-memory plan.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from orchestrator_pkg.planning.adaptive_planner import (
    TestingPhase,
    ToolTask,
    WorkflowPlan,
)
from orchestrator_pkg.planning.phases._registry import PHASE_DEFINITIONS

from .contracts import (
    BANNED_BARE_LABELS,
    DEFAULT_MAX_PLAN_ITEMS,
    ITEM_KEY_PATTERN,
    MAX_ACCEPTANCE_CRITERIA,
    MAX_INTENT_CHARS,
    MAX_OBJECTIVE_CHARS,
    PURPOSE_CONNECTIVES,
    REPLAN_PHASE_PATTERN,
    STAGE_KEYS,
    TODO_TYPES,
    StagePlan,
    StagePlanValidationError,
    StagePlanValidator,
    default_phase_tools,
    registered_phases,
)

logger = logging.getLogger(__name__)

DEFAULT_MAX_PLAN_RETRIES = 2
DEFAULT_MAX_PRIOR_ITEMS = 40
DEFAULT_MAX_CONTEXT_ITEMS = 25
DEFAULT_MAX_PLANNING_CHARS = 48_000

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
    "tool_name",
    "tool",
)

#: §8.4 required intention and acceptance evidence per adaptive phase.
PHASE_RUBRIC: dict[str, dict[str, str]] = {
    "tech_deep_scan": {
        "intent": "Why this technology/version/CMS needs a specific deep scan and which known-class weakness the deep scan should establish or rule out.",
        "acceptance": "Tool output ingested; tech/version observation linked to asset.",
    },
    "ai_surface_analysis": {
        "intent": "Which exposed AI surface was found and what exposure question the analysis answers.",
        "acceptance": "Endpoint/config observation recorded; approval surface classified.",
    },
    "auth_testing": {
        "intent": "Which concrete auth surface is tested and which auth failure the action establishes or rules out.",
        "acceptance": "Request/response evidence or token analysis captured; finding or explicit negative observation.",
    },
    "session_analysis": {
        "intent": "Which session artifact is examined and what session weakness the check establishes.",
        "acceptance": "Cookie/JWT observation recorded with flags/claims evidence.",
    },
    "access_control": {
        "intent": "Which object/action pair is tested for IDOR/privesc, between which identities, and what unauthorized-access outcome is expected.",
        "acceptance": "Paired responses for two identities captured; finding or negative result.",
    },
    "csrf_testing": {
        "intent": "Which state-changing endpoint is tested for CSRF token/SameSite/referer enforcement and what bypass the check rules out.",
        "acceptance": "Cross-origin request/response pair or token-absence evidence captured.",
    },
    "graphql_introspection": {
        "intent": "Which GraphQL endpoint/playground is queried for schema exposure and what exposure question it answers.",
        "acceptance": "Introspection response/schema dump evidence captured.",
    },
    "api_scan": {
        "intent": "Which API surface is scanned and what API-specific weakness class the scan covers.",
        "acceptance": "Tool output ingested; API observations on assets.",
    },
    "websocket_testing": {
        "intent": "Which WebSocket endpoint is tested for origin validation/auth/injection/CSWSH and what failure it establishes.",
        "acceptance": "Handshake/upgrade request-response evidence or finding.",
    },
    "cors_origin_testing": {
        "intent": "Which endpoint's CORS policy is tested and what cross-origin read the misconfiguration would allow.",
        "acceptance": "Preflight/response header evidence captured for chosen origin.",
    },
    "open_redirect": {
        "intent": "Which redirect-style parameter is tested and what redirect target proves the weakness while remaining in scope.",
        "acceptance": "Redirect response with Location evidence captured.",
    },
    "rate_limit_testing": {
        "intent": "Which auth/API/reset endpoint is tested for rate limiting/brute-force protection and what threshold or absence is established.",
        "acceptance": "Bounded request series result recorded with evidence refs.",
    },
    "input_validation": {
        "intent": "Which input on which surface is probed with which technique class and what validation failure the probe establishes.",
        "acceptance": "Payload plus differential response evidence captured; finding or negative observation.",
    },
    "xxe_testing": {
        "intent": "Which XML-accepting endpoint/parser is tested for external entity disclosure/SSRF and what result the action establishes.",
        "acceptance": "Parser response/OOB callback/file-read evidence captured.",
    },
    "template_injection": {
        "intent": "Which template-evaluated input on which rendering surface is probed for SSTI and which engine expression is expected to evaluate.",
        "acceptance": "Evaluated-arithmetic/rendered-difference evidence captured.",
    },
    "deserialization_testing": {
        "intent": "Which serialized input sink is tested for unsafe deserialization and what class of effect the probe looks to establish.",
        "acceptance": "Probe response/out-of-band evidence or explicit negative result.",
    },
    "ldap_injection": {
        "intent": "Which LDAP-filter-consuming input is tested for filter injection/bypass and what response difference proves it.",
        "acceptance": "Differential/error-based evidence captured.",
    },
    "path_traversal": {
        "intent": "Which file/directory parameter is tested for traversal/LFI and which encoded variant is used to establish disclosure.",
        "acceptance": "Response/body evidence showing file access or explicit negative result.",
    },
    "command_injection": {
        "intent": "Which input/parameter is tested for OS command injection and what effect or callback the probe seeks.",
        "acceptance": "Command output/time/OOB evidence captured or negative recorded.",
    },
    "no_sql_injection": {
        "intent": "Which NoSQL query input is tested and what operator-injection outcome is sought.",
        "acceptance": "Query-response differential/error evidence captured.",
    },
    "ssrf_testing": {
        "intent": "Which URL-accepting input is tested for server-side fetch to internal/metadata targets and what callback or response would prove it.",
        "acceptance": "OOB callback/internal response evidence captured.",
    },
    "infrastructure_scan": {
        "intent": "Which host/service surface is fingerprinted and what exposure question the scan answers.",
        "acceptance": "Port/TLS observation evidence recorded on assets.",
    },
    "cloud_metadata_probe": {
        "intent": "Which cloud metadata/storage path is probed and what credential/config exposure the probe establishes or rules out.",
        "acceptance": "Metadata/storage response evidence captured within scope.",
    },
    "file_upload_scan": {
        "intent": "Which upload endpoint is tested for unrestricted upload/traversal and what file-access effect the probe establishes.",
        "acceptance": "Upload response plus retrieval/traversal evidence captured.",
    },
    "_replan": {
        "intent": "Why the previous plan's assumption failed, linked to the verification outcome/evidence, and what alternative approach now establishes or rules out the objective.",
        "acceptance": "Evidence addressing the failed assumption, or explicit inconclusive/blocked outcome.",
    },
}

PLANNER_SYSTEM_PROMPT = """\
You are the Argus stage planner. Authored plans are untrusted drafts: a
deterministic validator checks every field, scope target, phase, tool allowlist,
dependency, duplicate and intent-quality rule before any plan can be committed.

Return ONE strict JSON object and no text outside the JSON. Do not use markdown
fences, comments, prose before or after the object, NaN or duplicate keys.
Shape:
{"plan_summary": "non-empty summary; for an empty plan state why no open work remains",
 "items": [{
   "item_key": "lowercase-kebab-key",
   "todo_type": "one of plan, expand, verify, report, reconcile, scan, analyze, verify_finding, replan",
   "stage": "the stage value from planning_input.stage",
   "phase": "the planning_input.phase value, or null",
   "objective": "short imperative title, at most 200 chars, no trailing period, concrete surface + technique",
   "intent": "plain-language purpose, at least 12 words and 40 chars, with a purpose connective; never copies the objective",
   "targets": ["in-scope URL/asset/parameter"],
   "depends_on": ["item_key of another item in this plan"],
   "acceptance": ["1-5 concrete checkable criteria"],
   "evidence_expected": ["evidence class hints"],
   "priority": 0,
   "estimated_cost": {"tool_calls": 1, "seconds": 60},
   "tools": ["optional tool names allowed for the phase"]
 }]}

Hard rules enforced by the deterministic validator:
- plan_summary is required. An empty plan must explain the no-remaining-work rationale.
- Use only planning_input.contract and planning_input.phase_catalog facts; phase
  descriptions, required intent and tool allowlists come from PHASE_DEFINITIONS.
- objective must name the concrete target surface and technique. Bare labels such
  as "auth login", "test api" or "check cors" are rejected.
- intent must satisfy the §3.1 quality rules and the selected phase's required
  intent in phase_catalog; explain why the action exists and what it proves.
- targets must resolve inside the engagement's authorized scope / allowed targets.
- depends_on may reference only item_keys in this same plan and must form a DAG.
- A top-level stage plan (phase null) must use phase null on every item. A
  sub-stage plan must use the exact planning_input.phase on every item.
- tools may use only the selected phase's allowed tools (or the snapshot tool
  allowlist for a top-level stage); omit tools when no allowlist applies.
- Do not repeat completed work unless the intent explicitly marks it as a retest
  and states why new evidence is needed.
- When planning_input has previous_plan_id/replan_reason, you are replanning:
  rebuild open work for the failed assumption and keep completed work untouched.
- validation_errors are from the previous rejected draft of this same plan. Fix
  every listed field/code exactly. Never repeat a rejected value.
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _json_safe(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError):
        return str(value)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        _json_safe(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def _truncate_text(value: Any, limit: int = 1200) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _bounded(
    value: Any,
    *,
    list_limit: int = DEFAULT_MAX_CONTEXT_ITEMS,
    string_limit: int = 1200,
    depth: int = 0,
) -> Any:
    if depth > 6:
        return _truncate_text(value, 200)
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 80:
                break
            result[str(key)] = _bounded(
                item,
                list_limit=list_limit,
                string_limit=string_limit,
                depth=depth + 1,
            )
        return result
    if isinstance(value, (list, tuple, set)):
        return [
            _bounded(item, list_limit=list_limit, string_limit=string_limit, depth=depth + 1)
            for item in list(value)[:list_limit]
        ]
    if isinstance(value, str):
        return _truncate_text(value, string_limit)
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return _truncate_text(value, string_limit)


def _flatten_item(row: Mapping[str, Any]) -> dict[str, Any]:
    data = dict(row)
    payload = data.get("payload")
    if isinstance(payload, Mapping):
        for key in _PLAN_ITEM_FIELDS:
            if data.get(key) in (None, "", [], {}) and key in payload:
                data[key] = payload[key]
    return data


def _compact_todo(row: Any) -> dict[str, Any]:
    if not isinstance(row, Mapping):
        return _bounded(row)
    data = _flatten_item(row)
    fields = (
        "id",
        "todo_id",
        "plan_id",
        "item_key",
        "todo_type",
        "stage",
        "phase",
        "status",
        "objective",
        "intent",
        "targets",
        "depends_on",
        "acceptance",
        "evidence_expected",
        "priority",
        "tools",
        "tool_name",
        "outcome",
        "outcome_reason",
        "evidence_refs",
        "evidence_gap",
        "superseded_by",
        "superseded_reason",
        "dedupe_key",
    )
    compact = {key: data[key] for key in fields if key in data and data[key] is not None}
    return _bounded(compact)


def _compact_completed(row: Any) -> dict[str, Any]:
    if not isinstance(row, Mapping):
        return {"summary": _bounded(row)}
    data = _flatten_item(row)
    fields = (
        "id",
        "todo_id",
        "item_key",
        "objective",
        "outcome",
        "status",
        "evidence_refs",
        "phase",
        "stage",
        "dedupe_key",
    )
    compact = {key: data[key] for key in fields if key in data and data[key] is not None}
    return _bounded(compact)


def _compact_plan(plan: Any) -> dict[str, Any] | None:
    if not isinstance(plan, Mapping):
        return None
    fields = (
        "id",
        "stage",
        "phase",
        "revision",
        "status",
        "plan_digest",
        "plan_summary",
        "parent_plan_id",
        "replan_reason",
        "author",
        "model",
        "prompt_digest",
    )
    return _bounded({key: plan[key] for key in fields if key in plan})


def _string_list(raw: Any, *, limit: int = 100) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        text = raw.strip()
        return [text] if text else []
    if not isinstance(raw, Iterable):
        return []
    result: list[str] = []
    for entry in raw:
        text = str(entry or "").strip()
        if text and text not in result:
            result.append(text)
        if len(result) >= limit:
            break
    return result


def _item_dependency_keys(item: Mapping[str, Any]) -> list[str]:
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
    return values


def _item_status(item: Mapping[str, Any]) -> str:
    return str(item.get("status") or "open").strip().lower()


def _completed_lookup(snapshot: Mapping[str, Any] | None = None) -> set[str]:
    done: set[str] = set()
    if not isinstance(snapshot, Mapping):
        return done
    for key in ("completed_item_keys", "completed_keys"):
        for entry in snapshot.get(key) or ():
            text = str(entry or "").strip()
            if text:
                done.add(text)
    for pool in ("completed", "completed_history", "items", "open_todos"):
        for row in snapshot.get(pool) or ():
            if not isinstance(row, Mapping):
                continue
            if _item_status(row) != "done":
                continue
            for key in ("id", "todo_id", "item_key"):
                text = str(row.get(key) or "").strip()
                if text:
                    done.add(text)
    return done


# ---------------------------------------------------------------------------
# Planning input
# ---------------------------------------------------------------------------


def build_phase_catalog(
    *,
    phase: str | None = None,
    snapshot: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build the deterministic phase/tool/activation catalog for the prompt."""
    snapshot_tools_raw = (
        snapshot.get("allowed_tools") if isinstance(snapshot, Mapping) else None
    )
    snapshot_tools: set[str] | None = None
    if snapshot_tools_raw is not None:
        snapshot_tools = set(_string_list(snapshot_tools_raw, limit=500))
    tool_map = default_phase_tools()
    entries: list[dict[str, Any]] = []
    for definition in PHASE_DEFINITIONS:
        tools = set(tool_map.get(definition.name, ()))
        if snapshot_tools is not None:
            tools &= snapshot_tools
        rubric = PHASE_RUBRIC.get(definition.name, {})
        entries.append(
            {
                "name": definition.name,
                "description": definition.description,
                "order": definition.order,
                "allowed_tools": sorted(tools),
                "tools": sorted(tools),
                "depends_on": list(definition.depends_on),
                "triggers": list(definition.triggers),
                "required_intent": rubric.get("intent", ""),
                "acceptance_hint": rubric.get("acceptance", ""),
            }
        )
    return entries


def _contract_summary(
    *,
    stage: str,
    phase: str | None,
    snapshot: Mapping[str, Any],
    max_items: int,
    allowed_phases: list[str],
) -> dict[str, Any]:
    completed_keys = _string_list(
        snapshot.get("completed_item_keys"), limit=DEFAULT_MAX_PRIOR_ITEMS
    )
    completed_objectives = _string_list(
        snapshot.get("completed_objectives"), limit=DEFAULT_MAX_PRIOR_ITEMS
    )
    allowed_targets = _string_list(snapshot.get("allowed_targets"), limit=100)
    snapshot_tools = snapshot.get("allowed_tools")
    return {
        "plan_shape": {
            "top_level_fields": ["plan_summary", "items"],
            "unknown_top_level_fields_rejected": True,
            "plan_summary_required": True,
            "empty_plan_requires_rationale": True,
        },
        "max_items": max_items,
        "required_item_fields": [
            "item_key",
            "todo_type",
            "stage",
            "objective",
            "intent",
            "targets",
            "acceptance",
        ],
        "optional_item_fields": [
            "phase",
            "depends_on",
            "evidence_expected",
            "priority",
            "estimated_cost",
            "tools",
        ],
        "unknown_item_fields_rejected": True,
        "todo_types": sorted(TODO_TYPES),
        "stage_keys": sorted(STAGE_KEYS),
        "item_key_pattern": ITEM_KEY_PATTERN.pattern,
        "phase_rules": {
            "allowed_phases": allowed_phases,
            "phase_required_for_substage": phase is not None,
            "phase_must_be_null_for_top_level": phase is None,
            "registered_phases": sorted(registered_phases()),
            "replan_phase_pattern": REPLAN_PHASE_PATTERN.pattern,
            "phase_must_match_plan_phase": phase,
        },
        "objective": {
            "max_chars": MAX_OBJECTIVE_CHARS,
            "trailing_period_allowed": False,
            "generic_labels_rejected": True,
            "banned_bare_labels": sorted(BANNED_BARE_LABELS),
        },
        "intent": {
            "required": True,
            "min_words": 12,
            "min_chars": 40,
            "max_chars": MAX_INTENT_CHARS,
            "purpose_connective_required": True,
            "purpose_connectives": list(PURPOSE_CONNECTIVES),
            "must_not_copy_objective": True,
        },
        "targets": {
            "required_non_empty_list": True,
            "must_resolve_in_authorized_scope": True,
            "allowed_targets": allowed_targets,
        },
        "acceptance": {
            "min_criteria": 1,
            "max_criteria": MAX_ACCEPTANCE_CRITERIA,
        },
        "depends_on": {
            "item_keys_within_same_plan": True,
            "must_form_dag": True,
            "no_self_dependency": True,
        },
        "duplicate_suppression": {
            "completed_item_keys": completed_keys,
            "completed_objectives": completed_objectives,
            "retest_requires_retest_marker_in_intent": True,
        },
        "tools_allowlist": {
            "stage_allowed_tools": _string_list(snapshot_tools, limit=500)
            if snapshot_tools is not None
            else None,
            "phase_tool_allowlists": "planning_input.phase_catalog[].allowed_tools",
        },
        "scope": {
            "authorized_scope": snapshot.get("authorized_scope"),
            "allowed_targets": allowed_targets,
        },
    }


def build_planning_input(
    stage: str,
    phase: str | None = None,
    snapshot: Mapping[str, Any] | None = None,
    *,
    engagement_id: str | None = None,
    planning_context: Mapping[str, Any] | None = None,
    replan_reason: str | None = None,
    max_items: int = DEFAULT_MAX_PLAN_ITEMS,
    prior_limit: int = DEFAULT_MAX_PRIOR_ITEMS,
) -> dict[str, Any]:
    """Build the bounded, deterministic planning input for one stage plan."""
    if stage not in STAGE_KEYS:
        raise ValueError(f"unknown stage {stage!r}; expected one of {sorted(STAGE_KEYS)}")
    phase_norm = str(phase).strip() if phase is not None and str(phase).strip() else None
    snap = dict(snapshot) if isinstance(snapshot, Mapping) else {}
    if engagement_id is None:
        engagement_id = snap.get("engagement_id")
    merged_context: dict[str, Any] = {}
    snap_context = snap.get("planning_context")
    if isinstance(snap_context, Mapping):
        merged_context.update(snap_context)
    if snap.get("pre_gate") is not None and "pre_gate" not in merged_context:
        merged_context["pre_gate"] = snap.get("pre_gate")
    if isinstance(planning_context, Mapping):
        merged_context.update(planning_context)

    def phase_allowed_allowed() -> list[str]:
        if stage != "scan":
            return []
        if phase_norm is None:
            return sorted(registered_phases())
        return [phase_norm]

    allowed_phases = phase_allowed_allowed()
    max_items_int = max(0, int(max_items))
    plan = snap.get("plan") if isinstance(snap.get("plan"), Mapping) else None
    items = [_compact_todo(row) for row in (snap.get("items") or ()) if isinstance(row, Mapping)]
    open_todos = [
        _compact_todo(row) for row in (snap.get("open_todos") or ()) if isinstance(row, Mapping)
    ]
    completed_raw = snap.get("completed")
    if not isinstance(completed_raw, (list, tuple)):
        completed_raw = snap.get("completed_history") or ()
    completed = [_compact_completed(row) for row in completed_raw][:prior_limit]
    catalog = build_phase_catalog(phase=phase_norm, snapshot=snap)
    allowed_targets = _string_list(snap.get("allowed_targets"), limit=100)
    budget = snap.get("budget_remaining")
    ready_keys = [
        str(item.get("item_key") or item.get("id") or "")
        for item in ready_plan_items(
            [row for row in (snap.get("items") or ()) if isinstance(row, Mapping)],
            snapshot=snap,
        )
    ]
    scope_payload = {
        "authorized_scope": snap.get("authorized_scope"),
        "allowed_targets": allowed_targets,
        "allowed_tools": snap.get("allowed_tools"),
        "completed_item_keys": _string_list(
            snap.get("completed_item_keys"), limit=prior_limit
        ),
        "completed_objectives": _string_list(
            snap.get("completed_objectives"), limit=prior_limit
        ),
        "dedupe_keys": _string_list(snap.get("dedupe_keys"), limit=prior_limit),
    }
    payload: dict[str, Any] = {
        "engagement_id": str(engagement_id) if engagement_id is not None else None,
        "stage": stage,
        "phase": phase_norm,
        "plan_summary_required": True,
        "max_items": max_items_int,
        "allowed_phases": allowed_phases,
        "phase_catalog_source": (
            "PHASE_DEFINITIONS / AdaptiveWorkflowPlanner "
            "(phase names, activation metadata and tool allowlists)"
        ),
        "phase_catalog": catalog,
        "phase_rubric": {
            **PHASE_RUBRIC,
            "selected_phase_rubric": (
                PHASE_RUBRIC.get(
                    REPLAN_PHASE_PATTERN.match(phase_norm).group("base")
                    if phase_norm and REPLAN_PHASE_PATTERN.match(phase_norm)
                    else phase_norm or ""
                )
                or (PHASE_RUBRIC["_replan"] if phase_norm and "_replan_" in phase_norm else {})
            ),
        },
        "contract": _contract_summary(
            stage=stage,
            phase=phase_norm,
            snapshot=snap,
            max_items=max_items_int,
            allowed_phases=allowed_phases,
        ),
        "scope": scope_payload,
        "previous_plan_id": (
            str(plan.get("id") or plan.get("plan_id")) if plan else None
        ),
        "previous_plan_revision": plan.get("revision") if plan else None,
        "replan_reason": replan_reason,
        "ready_item_keys": ready_keys,
        "snapshot": {
            "snapshot_digest": snap.get("snapshot_digest"),
            "plan": _compact_plan(plan),
            "items": [_compact_todo(row) for row in items][:prior_limit],
            "open_todos": open_todos[:prior_limit],
            "completed": completed,
            "ready_item_keys": ready_keys,
        },
        "scope_authority": _bounded(
            snap.get("scope_authority")
            if isinstance(snap.get("scope_authority"), Mapping)
            else scope_payload
        ),
        "budget_remaining": _bounded(budget),
        "planning_context": _bounded(merged_context, list_limit=prior_limit),
    }

    # Bound the final payload so large findings/evidence histories never blow
    # up the prompt.  Context lists and completed history shrink first.
    text = _canonical_json(payload)
    if len(text) > DEFAULT_MAX_PLANNING_CHARS:
        payload["planning_context"] = _bounded(
            merged_context, list_limit=max(5, prior_limit // 3), string_limit=500
        )
        payload["snapshot"]["completed"] = completed[: max(5, prior_limit // 3)]
        payload["snapshot"]["open_todos"] = payload["snapshot"]["open_todos"][: max(5, prior_limit // 2)]
        payload["snapshot"]["items"] = payload["snapshot"]["items"][: max(5, prior_limit // 2)]
        payload["contract"]["duplicate_suppression"] = {
            "completed_item_keys": _string_list(
                snap.get("completed_item_keys"), limit=10
            ),
            "completed_objectives": _string_list(
                snap.get("completed_objectives"), limit=10
            ),
            "retest_requires_retest_marker_in_intent": True,
        }
        payload["phase_catalog"] = [
            {
                **entry,
                "allowed_tools": entry["allowed_tools"][:20],
                "tools": entry["tools"][:20],
            }
            for entry in catalog
        ]
        text = _canonical_json(payload)
        if len(text) > DEFAULT_MAX_PLANNING_CHARS:
            # Last resort: keep the deterministic rules and scope, trim history.
            payload["snapshot"]["completed"] = payload["snapshot"]["completed"][:3]
            payload["planning_context"] = {
                "summary": _truncate_text(_canonical_json(merged_context), 2000)
            }
    return payload


def normalize_planning_input(planning_input: Mapping[str, Any] | None) -> dict[str, Any]:
    """Enrich a minimal gate planning input with the full M4 prompt context."""
    data = dict(planning_input or {})
    if (
        "phase_catalog" in data
        and isinstance(data.get("contract"), Mapping)
        and "intent" in data["contract"]
    ):
        return data
    stage = str(data.get("stage") or "scan")
    phase = data.get("phase")
    snapshot = data.get("snapshot") if isinstance(data.get("snapshot"), Mapping) else {}
    context = data.get("planning_context")
    built = build_planning_input(
        stage,
        phase,
        snapshot,
        engagement_id=data.get("engagement_id"),
        planning_context=context if isinstance(context, Mapping) else None,
        replan_reason=data.get("replan_reason"),
        max_items=int(data.get("max_items") or DEFAULT_MAX_PLAN_ITEMS),
    )
    for key, value in data.items():
        if key not in built or built.get(key) in (None, "", [], {}):
            built[key] = value
    if isinstance(context, Mapping):
        built["planning_context"] = _bounded(dict(context))
    return built


def planning_prompt_digest(
    system_prompt: str,
    planning_input: Mapping[str, Any],
    validation_errors: Iterable[Mapping[str, Any]] | None = None,
) -> str:
    """Stable SHA-256 digest of the exact prompt payload sent to the LLM."""
    body = {
        "system_prompt": system_prompt,
        "planning_input": planning_input,
        "validation_errors": [dict(error) for error in (validation_errors or ())],
    }
    return hashlib.sha256(_canonical_json(body).encode("utf-8")).hexdigest()


def build_prompt_messages(
    planning_input: Mapping[str, Any],
    validation_errors: Iterable[Mapping[str, Any]] | None = None,
    *,
    system_prompt: str = PLANNER_SYSTEM_PROMPT,
) -> list[dict[str, str]]:
    """Build the system + user messages for one planner LLM call."""
    errors = [dict(error) for error in (validation_errors or ())]
    payload = {
        "planning_input": planning_input,
        "validation_errors": errors,
    }
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": _canonical_json(payload)},
    ]


# ---------------------------------------------------------------------------
# Strict JSON parsing
# ---------------------------------------------------------------------------


def _reject_constant(value: str) -> Any:
    raise ValueError(f"invalid JSON constant {value!r}")


def _strict_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def parse_plan_json(text: Any) -> dict[str, Any]:
    """Parse one strict JSON plan object; reject prose, fences and non-JSON."""
    if hasattr(text, "text") and not isinstance(text, str):
        text = text.text
    if not isinstance(text, str):
        raise ValueError("planner output must be a JSON string")
    raw = text.strip()
    if not raw:
        raise ValueError("planner output is empty; expected one JSON object")
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_strict_object_pairs,
            parse_constant=_reject_constant,
        )
    except ValueError as exc:
        raise ValueError(
            f"planner output must be one strict JSON object with no prose: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ValueError("planner output must be one JSON object with plan_summary/items")
    return parsed


# ---------------------------------------------------------------------------
# LLM planner
# ---------------------------------------------------------------------------


def _env_max_retries() -> int:
    raw = os.getenv("STAGE_PLAN_MAX_RETRIES")
    if raw is None or not str(raw).strip():
        return DEFAULT_MAX_PLAN_RETRIES
    try:
        return max(0, int(str(raw).strip()))
    except ValueError:
        logger.warning(
            "STAGE_PLAN_MAX_RETRIES=%r is not an integer; using %d",
            raw,
            DEFAULT_MAX_PLAN_RETRIES,
        )
        return DEFAULT_MAX_PLAN_RETRIES


@dataclass
class PlannerRetryResult:
    """Outcome of one validated planning attempt sequence."""

    plan: StagePlan
    raw_output: dict[str, Any]
    attempts: int
    validation_errors: list[dict[str, Any]] = field(default_factory=list)
    prompt_digest: str = ""
    model: str = ""
    planning_input: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan": self.plan.canonical_dict(),
            "plan_digest": self.plan.digest,
            "attempts": self.attempts,
            "validation_errors": list(self.validation_errors),
            "prompt_digest": self.prompt_digest,
            "model": self.model,
        }


PlanDraft = PlannerRetryResult


class StagePlanPlanner:
    """LLM stage planner with strict JSON parsing and bounded feedback retries."""

    def __init__(
        self,
        llm_client: Any | None = None,
        *,
        model: str | None = None,
        max_retries: int | None = None,
        temperature: float = 0.2,
        max_tokens: int = 4096,
        timeout: int = 90,
        system_prompt: str | None = None,
        max_items: int = DEFAULT_MAX_PLAN_ITEMS,
    ) -> None:
        self.llm_client = llm_client
        self.model = model
        self.max_retries = (
            _env_max_retries() if max_retries is None else max(0, int(max_retries))
        )
        self.temperature = float(temperature)
        self.max_tokens = max(1, int(max_tokens))
        self.timeout = max(1, int(timeout))
        self.system_prompt = system_prompt or PLANNER_SYSTEM_PROMPT
        self.max_items = max(0, int(max_items))
        self.last_prompt_digest: str | None = None
        self.last_planning_input: dict[str, Any] | None = None
        self.last_messages: list[dict[str, str]] = []
        self.last_response: Any = None
        self.calls = 0

    @property
    def model_name(self) -> str:
        if self.model:
            return str(self.model)
        client = self.llm_client
        if client is None:
            client = self._ensure_client()
        return str(getattr(client, "model", "") or "")

    def _ensure_client(self) -> Any:
        if self.llm_client is None:
            from llm_client import LLMClient

            self.llm_client = LLMClient(model=self.model)
        return self.llm_client

    def build_planning_input(
        self,
        stage: str,
        phase: str | None = None,
        snapshot: Mapping[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        kwargs.setdefault("max_items", self.max_items)
        return build_planning_input(stage, phase, snapshot, **kwargs)

    def build_messages(
        self,
        planning_input: Mapping[str, Any],
        validation_errors: Iterable[Mapping[str, Any]] | None = None,
    ) -> list[dict[str, str]]:
        return build_prompt_messages(
            planning_input, validation_errors, system_prompt=self.system_prompt
        )

    def _call_llm(self, messages: list[dict[str, str]]) -> Any:
        from .service import StagePlanError

        client = self._ensure_client()
        available = getattr(client, "is_available", None)
        if callable(available):
            try:
                ok = bool(available())
            except Exception:  # noqa: BLE001 - unavailable client fails closed
                ok = False
            if not ok:
                raise StagePlanError(
                    "LLM planner is unavailable; the todo stage gate fails closed",
                    reason="planner_unavailable",
                )
        chat = getattr(client, "chat_sync", None)
        if not callable(chat):
            raise StagePlanError(
                "LLM client has no chat_sync method; the todo stage gate fails closed",
                reason="planner_unavailable",
            )
        try:
            return chat(
                messages,
                temperature=self.temperature,
                max_tokens=self.max_tokens,
                response_format={"type": "json_object"},
                timeout=self.timeout,
            )
        except TypeError as exc:
            # Lightweight test doubles may not accept every LLMClient option.
            try:
                return chat(
                    messages,
                    temperature=self.temperature,
                    max_tokens=self.max_tokens,
                )
            except TypeError:
                try:
                    return chat(messages)
                except TypeError:
                    raise exc

    def draft_plan(
        self,
        planning_input: Mapping[str, Any],
        validation_errors: Iterable[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Make one LLM call and parse one strict JSON plan object."""
        prepared = normalize_planning_input(planning_input)
        errors = [dict(error) for error in (validation_errors or ())]
        messages = self.build_messages(prepared, errors)
        digest = planning_prompt_digest(self.system_prompt, prepared, errors)
        self.last_planning_input = prepared
        self.last_messages = messages
        self.last_prompt_digest = digest
        response = self._call_llm(messages)
        self.calls += 1
        self.last_response = response
        return parse_plan_json(response)

    def plan_with_retries(
        self,
        stage: str,
        phase: str | None = None,
        snapshot: Mapping[str, Any] | None = None,
        *,
        planning_input: Mapping[str, Any] | None = None,
        planning_context: Mapping[str, Any] | None = None,
        replan_reason: str | None = None,
        validator: StagePlanValidator | None = None,
        validation_context: Any = None,
        max_retries: int | None = None,
        on_rejected: Any | None = None,
    ) -> PlannerRetryResult:
        """Validate LLM output and retry with exact validator feedback."""
        from .service import StagePlanError

        if planning_input is None:
            planning_input = build_planning_input(
                stage,
                phase,
                snapshot,
                planning_context=planning_context,
                replan_reason=replan_reason,
                max_items=self.max_items,
            )
        prepared_input = normalize_planning_input(planning_input)
        snap = snapshot if isinstance(snapshot, Mapping) else {}
        active_validator = validator or StagePlanValidator(
            stage=stage,
            phase=phase,
            max_items=self.max_items,
            context=validation_context if validation_context is not None else snap,
        )
        context_arg = validation_context if validation_context is not None else snap
        retries = self.max_retries if max_retries is None else max(0, int(max_retries))
        attempts_limit = retries + 1
        errors: list[dict[str, Any]] = []
        last_digest = ""
        last_attempt = 0
        for attempt in range(1, attempts_limit + 1):
            last_attempt = attempt
            try:
                raw = self.draft_plan(prepared_input, list(errors) if errors else None)
                last_digest = self.last_prompt_digest or ""
                plan = active_validator.validate(raw, context_arg)
                return PlannerRetryResult(
                    plan=plan,
                    raw_output=raw,
                    attempts=attempt,
                    validation_errors=errors,
                    prompt_digest=last_digest,
                    model=self.model_name,
                    planning_input=prepared_input,
                )
            except StagePlanValidationError as exc:
                errors = exc.as_dicts()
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
            except Exception as exc:  # noqa: BLE001 - parse/LLM errors are data
                errors = [
                    {
                        "field": "planner",
                        "code": "planner_error",
                        "message": f"{type(exc).__name__}: {exc}",
                    }
                ]
            if callable(on_rejected):
                try:
                    on_rejected(attempt, list(errors))
                except Exception:  # noqa: BLE001 - audit callback is best effort
                    logger.debug("planner rejection callback failed", exc_info=True)
        first_message = errors[0].get("message") if errors else "invalid plan"
        raise StagePlanError(
            f"stage {stage!r}{f' phase {phase!r}' if phase else ''} has no valid "
            f"committed plan after {last_attempt} attempt(s): {first_message}",
            stage=stage,
            phase=phase,
            errors=errors,
            reason="plan_invalid",
            attempts=last_attempt,
        )

    generate_plan = plan_with_retries
    plan = plan_with_retries

    def __call__(
        self,
        planning_input: Mapping[str, Any],
        validation_errors: Iterable[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        return self.draft_plan(planning_input, validation_errors)


TodoPlanPlanner = StagePlanPlanner


# ---------------------------------------------------------------------------
# Ready-set and committed revision helpers
# ---------------------------------------------------------------------------


def ready_plan_items(
    items: Iterable[Mapping[str, Any]],
    *,
    snapshot: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Return open committed items whose dependencies are all done."""
    rows = [_flatten_item(row) for row in items if isinstance(row, Mapping)]
    done = _completed_lookup(snapshot)
    for row in rows:
        if _item_status(row) == "done":
            for key in ("id", "todo_id", "item_key"):
                text = str(row.get(key) or "").strip()
                if text:
                    done.add(text)
    ready: list[dict[str, Any]] = []
    for row in rows:
        if _item_status(row) != "open":
            continue
        deps = _item_dependency_keys(row)
        if all(dep in done for dep in deps):
            ready.append(row)
    ready.sort(
        key=lambda row: (
            -_safe_int(row.get("priority"), 0),
            str(row.get("phase") or ""),
            str(row.get("item_key") or row.get("id") or ""),
        )
    )
    return ready


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _ready_workflow_plan(
    ready: list[Mapping[str, Any]],
    *,
    plan: Mapping[str, Any] | None,
    snapshot: Mapping[str, Any] | None,
    stage: str | None,
    phase: str | None,
    target: str = "",
) -> WorkflowPlan:
    plan_dict = dict(plan) if isinstance(plan, Mapping) else {}
    revision = _safe_int(plan_dict.get("revision"), 1)
    plan_phase = str(plan_dict.get("phase") or phase or "").strip() or None
    if plan_phase is None and stage == "scan":
        plan_phase = None
    replan_number = max(1, revision - 1)
    base_name = plan_phase or str(stage or "stage")
    fallback_name = (
        f"{base_name}_replan_{replan_number}" if plan_phase is None else plan_phase
    )
    groups: dict[str, list[Mapping[str, Any]]] = {}
    for row in ready:
        name = str(row.get("phase") or plan_phase or fallback_name).strip()
        groups.setdefault(name, []).append(row)
    phases: list[TestingPhase] = []
    order = 0
    for phase_name, rows in groups.items():
        tasks: list[ToolTask] = []
        for row in rows:
            tools_raw = row.get("tools")
            if isinstance(tools_raw, str):
                tools = [tools_raw]
            elif isinstance(tools_raw, (list, tuple, set)):
                tools = [str(tool) for tool in tools_raw if str(tool).strip()]
            else:
                tools = []
            if not tools:
                single = row.get("tool_name") or row.get("tool")
                if single:
                    tools = [str(single)]
            objective = str(row.get("objective") or row.get("item_key") or "")
            item_key = str(row.get("item_key") or row.get("id") or "")
            cost = row.get("estimated_cost") if isinstance(row.get("estimated_cost"), Mapping) else {}
            timeout = max(1, _safe_int(cost.get("seconds"), 180))
            for tool in tools:
                tasks.append(
                    ToolTask(
                        tool_name=tool,
                        description=objective,
                        priority=_safe_int(row.get("priority"), 100),
                        timeout=timeout,
                        args_template=["{target}"],
                        item_key=item_key,
                    )
                )
        description = str(
            (plan_dict.get("plan_summary") if plan_dict else "")
            or (snapshot or {}).get("plan_summary")
            or ""
        )
        activation_reason = str(
            plan_dict.get("replan_reason")
            or ("committed stage plan revision" if plan_dict else "committed stage revision")
        )
        phases.append(
            TestingPhase(
                name=phase_name,
                description=description,
                activation_reason=activation_reason,
                order=order,
                tools=tasks,
            )
        )
        order += 10
    summary = str(
        plan_dict.get("plan_summary")
        or (snapshot or {}).get("plan_summary")
        or "committed todo revision"
    )
    return WorkflowPlan(
        phases=phases,
        summary=summary,
        target_url=str(target or (snapshot or {}).get("target_url") or ""),
        total_phases=len(phases),
        activated_phases=len(phases),
    )


def workflow_plan_from_ready_items(
    items: Iterable[Mapping[str, Any]],
    *,
    plan: Mapping[str, Any] | None = None,
    snapshot: Mapping[str, Any] | None = None,
    stage: str | None = None,
    phase: str | None = None,
    target: str = "",
    ready_only: bool = True,
) -> WorkflowPlan:
    """Convert a committed revision's ready items into a WorkflowPlan."""
    rows = [row for row in items if isinstance(row, Mapping)]
    if ready_only:
        rows = ready_plan_items(rows, snapshot=snapshot)
    return _ready_workflow_plan(
        rows,
        plan=plan,
        snapshot=snapshot,
        stage=stage,
        phase=phase,
        target=target,
    )


def workflow_plan_from_snapshot(
    snapshot: Mapping[str, Any],
    *,
    stage: str | None = None,
    phase: str | None = None,
    target: str = "",
    ready_only: bool = True,
) -> WorkflowPlan:
    """Build a WorkflowPlan from the committed revision's ready set in a snapshot."""
    snap = dict(snapshot) if isinstance(snapshot, Mapping) else {}
    plan = snap.get("plan") if isinstance(snap.get("plan"), Mapping) else None
    return workflow_plan_from_ready_items(
        [row for row in (snap.get("items") or ()) if isinstance(row, Mapping)],
        plan=plan,
        snapshot=snap,
        stage=stage or (plan or {}).get("stage") or snap.get("stage"),
        phase=phase if phase is not None else (plan or {}).get("phase"),
        target=target,
        ready_only=ready_only,
    )


# ---------------------------------------------------------------------------
# Replan integration helpers
# ---------------------------------------------------------------------------


def triggered_phase_names(
    completed_phase: str,
    findings: Iterable[Mapping[str, Any]] | None,
    *,
    existing_phases: Iterable[str] = (),
    plan: Any | None = None,
) -> list[str]:
    """Return deterministic follow-up phase names triggered by findings."""
    if not list(findings or ()):
        return []
    definitions = {definition.name: definition for definition in PHASE_DEFINITIONS}
    existing = {str(name) for name in existing_phases if str(name).strip()}
    triggers: list[str] = []
    completed_obj = None
    if plan is not None:
        for phase in getattr(plan, "phases", []) or []:
            name = str(getattr(phase, "name", "") or "").strip()
            if name:
                existing.add(name)
            if name == completed_phase:
                completed_obj = phase
    if completed_obj is not None:
        triggers.extend(str(name) for name in (getattr(completed_obj, "triggers", []) or []))
    definition = definitions.get(str(completed_phase or "").strip())
    if definition is not None:
        triggers.extend(definition.triggers)
    result: list[str] = []
    for trigger in triggers:
        if trigger in existing or trigger not in definitions or trigger in result:
            continue
        result.append(trigger)
    return result


def _finding_evidence_refs(findings: Iterable[Mapping[str, Any]] | None, *, limit: int = 50) -> list[str]:
    refs: list[str] = []
    for finding in findings or ():
        if not isinstance(finding, Mapping):
            continue
        for key in ("finding_id", "id", "evidence_refs", "artifact_refs", "endpoint", "url"):
            value = finding.get(key)
            if isinstance(value, str) and value.strip():
                text = value.strip()
                if text not in refs:
                    refs.append(text)
            elif isinstance(value, (list, tuple)):
                for entry in value:
                    text = str(entry or "").strip()
                    if text and text not in refs:
                        refs.append(text)
        if len(refs) >= limit:
            break
    return refs[:limit]


def _extract_gate_result(result: Any) -> tuple[dict[str, Any] | None, list[dict[str, Any]], dict[str, Any] | None, str | None]:
    plan: Any = None
    items: Any = None
    snapshot: Any = None
    plan_id: Any = None
    if isinstance(result, Mapping):
        plan = result.get("plan")
        items = result.get("items")
        snapshot = result.get("snapshot")
        plan_id = result.get("plan_id")
    else:
        plan = getattr(result, "plan", None)
        items = getattr(result, "items", None)
        snapshot = getattr(result, "snapshot", None)
        plan_id = getattr(result, "plan_id", None)
    plan_dict = dict(plan) if isinstance(plan, Mapping) else None
    item_list = [dict(row) for row in (items or ()) if isinstance(row, Mapping)]
    snap_dict = dict(snapshot) if isinstance(snapshot, Mapping) else None
    if plan_dict and not plan_id:
        plan_id = plan_dict.get("id") or plan_dict.get("plan_id")
    if snapshot is None and snap_dict is None and plan_dict and item_list:
        snap_dict = {"plan": plan_dict, "items": item_list}
    return plan_dict, item_list, snap_dict, str(plan_id) if plan_id else None


def _call_request_replan(
    gate: Any,
    stage: str,
    phase: str | None,
    *,
    trigger_kind: str,
    evidence_refs: Iterable[Any],
    reason: str,
    trigger_todo_id: str | None = None,
    max_replans: int | None = None,
) -> dict[str, Any]:
    requester = getattr(gate, "request_replan", None)
    if not callable(requester):
        service = getattr(gate, "service", gate)
        requester = getattr(service, "request_replan", None)
    if not callable(requester):
        raise TypeError("todo gate has no request_replan method")
    result = requester(
        stage,
        phase,
        trigger_kind=trigger_kind,
        trigger_todo_id=trigger_todo_id,
        evidence_refs=list(evidence_refs or ()),
        reason=reason,
        max_replans=max_replans,
    )
    return dict(result) if isinstance(result, Mapping) else {"result": result}


def request_replan_and_read_ready(
    gate: Any,
    stage: str,
    phase: str | None = None,
    *,
    trigger_kind: str,
    trigger_todo_id: str | None = None,
    evidence_refs: Iterable[Any] = (),
    reason: str = "",
    max_replans: int | None = None,
    planning_context: Mapping[str, Any] | None = None,
    target: str = "",
) -> dict[str, Any]:
    """Call request_replan, commit revision n+1 and read its ready set."""
    request_result = _call_request_replan(
        gate,
        stage,
        phase,
        trigger_kind=trigger_kind,
        trigger_todo_id=trigger_todo_id,
        evidence_refs=evidence_refs,
        reason=reason,
        max_replans=max_replans,
    )
    context: dict[str, Any] = {}
    if isinstance(planning_context, Mapping) and planning_context:
        context["planning_context"] = _bounded(dict(planning_context))
    if max_replans is not None:
        context["max_replans"] = max_replans
    session: Any = None
    begin = getattr(gate, "begin_stage", None)
    if callable(begin):
        session = begin(stage, phase, context=context)
    else:
        service = getattr(gate, "service", gate)
        ensure = getattr(gate, "ensure_stage_plan", None) or getattr(
            service, "ensure_stage_plan", None
        )
        if not callable(ensure):
            raise TypeError("todo gate has neither begin_stage nor ensure_stage_plan")
        session = ensure(
            stage,
            phase,
            force_replan=True,
            planning_context=context.get("planning_context"),
        )
    plan, items, snapshot, plan_id = _extract_gate_result(session)
    snap = snapshot or {"plan": plan, "items": items}
    ready = ready_plan_items(items or list((snap or {}).get("items") or ()), snapshot=snap)
    workflow_plan = workflow_plan_from_ready_items(
        items or list((snap or {}).get("items") or ()),
        plan=plan or (snap or {}).get("plan"),
        snapshot=snap,
        stage=stage,
        phase=phase,
        target=target,
        ready_only=True,
    )
    plan_phase = (plan or snap.get("plan") or {}).get("phase") if isinstance(plan or snap.get("plan"), Mapping) else phase
    return {
        "request": request_result,
        "session": session,
        "plan": plan or (snap or {}).get("plan"),
        "plan_id": plan_id or (
            ((plan or snap.get("plan") or {}) or {}).get("id")
            if isinstance(plan or snap.get("plan"), Mapping)
            else None
        ),
        "snapshot": snapshot or snap,
        "snapshot_digest": (snapshot or snap or {}).get("snapshot_digest") if isinstance(snapshot or snap, Mapping) else None,
        "phase": plan_phase,
        "items": items or list((snap or {}).get("items") or ()),
        "ready_items": ready,
        "ready_item_keys": [
            str(row.get("item_key") or row.get("id") or "") for row in ready
        ],
        "workflow_plan": workflow_plan,
    }


def request_scan_finding_replan(
    gate: Any,
    *,
    completed_phase: str,
    triggered_phases: Iterable[str],
    findings: Iterable[Mapping[str, Any]] | None,
    stage: str = "scan",
    phase: str | None = None,
    planning_context: Mapping[str, Any] | None = None,
    max_replans: int | None = None,
    target: str = "",
) -> dict[str, Any] | None:
    """Trigger the scan replan protocol for findings-activated phases."""
    phases = [str(name) for name in (triggered_phases or ()) if str(name).strip()]
    if not phases:
        return None
    findings_list = [dict(row) for row in (findings or ()) if isinstance(row, Mapping)]
    refs = _finding_evidence_refs(findings_list)
    finding_ids = [
        str(row.get("finding_id") or row.get("id") or "")
        for row in findings_list
        if row.get("finding_id") or row.get("id")
    ]
    reason = (
        f"findings from {completed_phase or 'scan'} activated trigger phase(s): "
        + ", ".join(phases)
    )
    context: dict[str, Any] = {
        "completed_phase": completed_phase,
        "triggered_phases": phases,
        "finding_ids": finding_ids[:25],
        "findings": _bounded(findings_list, list_limit=25),
        "activation_reason": reason,
    }
    if isinstance(planning_context, Mapping):
        context.update(planning_context)
    return request_replan_and_read_ready(
        gate,
        stage,
        phase,
        trigger_kind="finding_trigger",
        trigger_todo_id=finding_ids[0] if finding_ids else None,
        evidence_refs=refs,
        reason=reason,
        max_replans=max_replans,
        planning_context=context,
        target=target,
    )


__all__ = [
    "DEFAULT_MAX_PLAN_RETRIES",
    "PHASE_RUBRIC",
    "PLANNER_SYSTEM_PROMPT",
    "PlanDraft",
    "PlannerRetryResult",
    "StagePlanPlanner",
    "TodoPlanPlanner",
    "build_phase_catalog",
    "build_planning_input",
    "build_prompt_messages",
    "normalize_planning_input",
    "parse_plan_json",
    "planning_prompt_digest",
    "ready_plan_items",
    "request_replan_and_read_ready",
    "request_scan_finding_replan",
    "triggered_phase_names",
    "workflow_plan_from_ready_items",
    "workflow_plan_from_snapshot",
]
