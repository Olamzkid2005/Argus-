"""
Argus graph repository — canonical asset graph + exploration graph + anchors + coverage + planner frontier + todos + outbox.

This is the dispatcher-owned persistence contract for the first exploration
implementation pass. Workers/agents should not commit graph state directly;
mutations are submitted through dispatcher-owned surfaces that use this
repository under the dispatcher's transaction/ownership rules.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import Iterable, Mapping
from decimal import Decimal
from typing import Any
from urllib.parse import parse_qs, urlsplit

import psycopg2
from psycopg2.extras import Json, RealDictCursor

from database.graph_goals import enrich_goals
from database.graph_identity import (
    ASSET_TYPES,
    asset_in_scope,
    parse_scope,
    undiscovered_scope_entries,
)
from database.graph_intents import IntentProposal, IntentProposalError
from database.graph_ownership import require_graph_write_owner
from database.repositories.base import BaseRepository

logger = logging.getLogger(__name__)


# Re-exported: callers import these from the repository module.
from database.graph_claims import (
    DEFAULT_INTENT_LEASE_SECONDS,
    DEFAULT_TODO_LEASE_SECONDS,
    LEASE_CLEAR_SQL,
    LEASE_GRANT_SQL,
    claim_token_matches,
    claimable_sql,
    live_claim_sql,
    validate_lease_seconds,
)
from database.graph_errors import (  # noqa: F401  (re-export)
    GraphClaimLostError,
    GraphMutationError,
    GraphTenantViolation,
    GraphTodoConflict,
)


def sanitize_untrusted_text(value: str, *, limit: int = 500) -> str:
    """
    Flatten untrusted text into bounded data (A-13/A-14).

    Trace and tool output is never an instruction. Control characters and
    newlines are collapsed so a trace summary cannot smuggle prompt structure,
    and the value is truncated to a bounded size.
    """
    cleaned = "".join(
        " " if (ch.isspace() or ord(ch) < 32) else ch for ch in str(value or "")
    )
    return " ".join(cleaned.split())[:limit]


from database.verification_provenance import (  # noqa: F401  (re-exported API)
    REPRODUCED_PROOF_STATUS as _REPRODUCED_PROOF_STATUS,
)
from database.verification_provenance import (
    verifier_provenance_error,
)

_INTENT_LEASE_SECONDS = DEFAULT_INTENT_LEASE_SECONDS


class GraphNodeKind(str):
    GOAL = "goal"
    INTENT = "intent"
    FACT = "fact"
    FINDING = "finding"
    HINT = "hint"


class GraphNodeState(str):
    OPEN = "open"
    RUNNING = "running"
    CONCLUDED = "concluded"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"


class AnchorCoverageState(str):
    PENDING = "pending"
    INCORPORATED = "incorporated"
    COVERED = "covered"
    ARCHIVED = "archived"


class TodoStatus(str):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    DONE = "done"
    BLOCKED = "blocked"
    SUPERSEDED = "superseded"
    RETIRED = "retired"


class StagePlanStatus(str):
    DRAFT = "draft"
    COMMITTED = "committed"
    SUPERSEDED = "superseded"
    ABANDONED = "abandoned"


class TodoOutcome(str):
    DONE = "done"
    FAILED = "failed"
    BLOCKED = "blocked"


class OutboxStatus(str):
    QUEUED = "queued"
    DEQUEUED = "dequeued"


# ---------------------------------------------------------------------------
# Stage plan helpers (M2)
# ---------------------------------------------------------------------------

_STAGE_PLAN_ITEM_KEYS = (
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


def _normalize_ws(value: Any) -> str:
    return " ".join(str(value or "").split())


def _json_safe(value: Any) -> Any:
    """Convert DB values (UUID, datetime, Decimal, JSONB) to JSON-safe data."""
    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, Decimal):
        return float(value)
    if hasattr(value, "isoformat"):
        return value.isoformat()
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _canonical_json(value: Any) -> str:
    return json.dumps(
        _json_safe(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def _sha256_canonical(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _normalize_plan_item(
    raw: Any,
    *,
    stage: str,
    phase: str | None,
) -> dict[str, Any]:
    """Normalize one plan item to the canonical StagePlanItem JSON shape."""
    if isinstance(raw, Mapping):
        data = dict(raw)
    elif hasattr(raw, "to_dict"):
        data = dict(raw.to_dict())
    else:
        raise GraphMutationError("plan items must be mappings or StagePlanItem objects")

    item_key = data.get("item_key")
    if not isinstance(item_key, str) or not item_key.strip():
        raise GraphMutationError("plan item_key is required")
    item_key = item_key.strip()

    item_stage = data.get("stage") or stage
    if not isinstance(item_stage, str) or not item_stage.strip():
        raise GraphMutationError(f"item {item_key} stage is required")
    item_stage = item_stage.strip()
    if stage and item_stage != stage:
        raise GraphMutationError(
            f"item {item_key} stage {item_stage!r} does not match plan stage {stage!r}"
        )

    raw_phase = data.get("phase")
    if raw_phase is None or (isinstance(raw_phase, str) and not raw_phase.strip()):
        item_phase = phase
    elif isinstance(raw_phase, str):
        item_phase = raw_phase.strip()
    else:
        raise GraphMutationError(f"item {item_key} phase must be a string or null")
    if item_phase != phase:
        raise GraphMutationError(
            f"item {item_key} phase {item_phase!r} does not match plan phase {phase!r}"
        )

    todo_type = data.get("todo_type") or "plan"
    if not isinstance(todo_type, str) or not todo_type.strip():
        raise GraphMutationError(f"item {item_key} todo_type is required")
    todo_type = todo_type.strip()

    def _string_list(name: str, *, sorted_unique: bool = False) -> list[str]:
        value = data.get(name)
        if value is None:
            return []
        if isinstance(value, str):
            values = [value]
        elif isinstance(value, (list, tuple)):
            values = list(value)
        else:
            raise GraphMutationError(f"item {item_key} {name} must be an array")
        cleaned: list[str] = []
        for entry in values:
            if not isinstance(entry, str) or not entry.strip():
                raise GraphMutationError(
                    f"item {item_key} {name} entries must be non-empty strings"
                )
            cleaned.append(entry.strip())
        if sorted_unique:
            return sorted(set(cleaned))
        return sorted(cleaned) if name == "targets" else cleaned

    priority_raw = data.get("priority", 0)
    if isinstance(priority_raw, bool) or not isinstance(priority_raw, int):
        raise GraphMutationError(f"item {item_key} priority must be an integer")
    if not 0 <= priority_raw <= 100:
        raise GraphMutationError(f"item {item_key} priority must be between 0 and 100")

    cost_raw = data.get("estimated_cost") or {}
    if not isinstance(cost_raw, Mapping):
        raise GraphMutationError(f"item {item_key} estimated_cost must be an object")
    estimated_cost: dict[str, int] = {}
    for cost_key in ("tool_calls", "seconds"):
        if cost_key in cost_raw:
            cost_value = cost_raw[cost_key]
            if isinstance(cost_value, bool) or not isinstance(cost_value, int) or cost_value < 0:
                raise GraphMutationError(
                    f"item {item_key} estimated_cost.{cost_key} must be a non-negative integer"
                )
            estimated_cost[cost_key] = cost_value

    acceptance = [_normalize_ws(entry) for entry in _string_list("acceptance")]
    evidence_expected = [
        _normalize_ws(entry) for entry in _string_list("evidence_expected")
    ]
    if any(not entry for entry in acceptance):
        raise GraphMutationError(f"item {item_key} acceptance entries must be non-empty")
    if any(not entry for entry in evidence_expected):
        raise GraphMutationError(
            f"item {item_key} evidence_expected entries must be non-empty"
        )

    return {
        "item_key": item_key,
        "todo_type": todo_type,
        "stage": item_stage,
        "phase": item_phase,
        "objective": _normalize_ws(data.get("objective")),
        "intent": _normalize_ws(data.get("intent")),
        "targets": _string_list("targets"),
        "depends_on": _string_list("depends_on", sorted_unique=True),
        "acceptance": acceptance,
        "evidence_expected": evidence_expected,
        "priority": priority_raw,
        "estimated_cost": {
            key: estimated_cost[key] for key in sorted(estimated_cost)
        },
        "tools": _string_list("tools", sorted_unique=True),
    }


def _normalize_plan_items(
    raw_items: Iterable[Any],
    *,
    stage: str,
    phase: str | None,
) -> list[dict[str, Any]]:
    """Normalize and check item keys/dependencies/cycles without a database."""
    if isinstance(raw_items, (str, bytes, Mapping)):
        raise GraphMutationError("stage plan items must be an array")
    try:
        items = [
            _normalize_plan_item(raw, stage=stage, phase=phase) for raw in raw_items
        ]
    except TypeError as exc:
        raise GraphMutationError("stage plan items must be iterable") from exc

    seen: set[str] = set()
    for item in items:
        if item["item_key"] in seen:
            raise GraphMutationError(
                f"stage plan repeats item_key {item['item_key']!r}"
            )
        seen.add(item["item_key"])

    edges: dict[str, list[str]] = {item["item_key"]: item["depends_on"] for item in items}
    for item in items:
        for dep in item["depends_on"]:
            if dep == item["item_key"]:
                raise GraphMutationError(
                    f"item {item['item_key']!r} cannot depend on itself"
                )
            if dep not in seen:
                raise GraphMutationError(
                    f"item {item['item_key']!r} depends on unknown item_key {dep!r}"
                )

    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(key: str, trail: list[str]) -> None:
        if key in visited:
            return
        if key in visiting:
            cycle = trail[trail.index(key) :] + [key]
            raise GraphMutationError(
                "stage plan dependency cycle detected: " + " -> ".join(cycle)
            )
        visiting.add(key)
        for dep in edges.get(key, []):
            visit(dep, trail + [key])
        visiting.remove(key)
        visited.add(key)

    for key in edges:
        visit(key, [])
    return items


def _stage_plan_digest(items: Iterable[Mapping[str, Any]]) -> str:
    ordered = sorted(items, key=lambda item: str(item.get("item_key") or ""))
    return _sha256_canonical(ordered)


def _stage_item_dedupe_key(item: Mapping[str, Any]) -> str:
    return _sha256_canonical(item)


def _looks_like_uuid(value: Any) -> bool:
    try:
        uuid.UUID(str(value))
        return True
    except (TypeError, ValueError, AttributeError):
        return False


def _target_aliases(value: str) -> set[str]:
    """Exact target plus URL path and query-parameter aliases."""
    text = str(value or "").strip()
    if not text:
        return set()
    aliases = {text}
    if "://" in text:
        try:
            parts = urlsplit(text)
        except ValueError:
            return aliases
        path = parts.path or ""
        if path and path != "/":
            aliases.add(path)
        if parts.query:
            for key in parse_qs(parts.query, keep_blank_values=True):
                stripped = key.strip()
                if stripped:
                    aliases.add(stripped)
    return aliases


def _scope_allowed_targets(
    row: Mapping[str, Any] | None,
    assets: Iterable[Mapping[str, Any]] = (),
) -> list[str]:
    """Summarize approved targets and in-scope asset aliases for snapshots."""
    if not row:
        return []
    authorized_scope = row.get("authorized_scope")
    scope = parse_scope(authorized_scope)
    if scope is None:
        return []
    allowed: set[str] = set(scope["domains"])
    allowed.update(scope["ipRanges"])

    target_url = str(row.get("target_url") or row.get("target") or "").strip()
    if target_url and asset_in_scope("endpoint", target_url, authorized_scope):
        allowed.update(_target_aliases(target_url))
    for asset in assets:
        asset_type = str(asset.get("asset_type") or "")
        canonical_key = str(asset.get("canonical_key") or "")
        if not canonical_key or not asset_in_scope(
            asset_type, canonical_key, authorized_scope
        ):
            continue
        asset_id = str(asset.get("id") or "").strip()
        if asset_id:
            allowed.add(asset_id)
        allowed.update(_target_aliases(canonical_key))
    return sorted(allowed)


def _fetch_todo_dependencies(
    cursor: Any, todo_ids: list[Any]
) -> dict[str, list[dict[str, Any]]]:
    """Load multi-dependency edges for a set of todo ids."""
    if not todo_ids:
        return {}
    string_ids = [str(todo_id) for todo_id in todo_ids]
    placeholders = ", ".join(["%s"] * len(string_ids))
    cursor.execute(
        f"""
        SELECT d.todo_id,
               d.depends_on_todo_id,
               dep.item_key AS depends_on_item_key,
               dep.status AS depends_on_status,
               dep.plan_id AS depends_on_plan_id
        FROM planner_todo_dependencies AS d
        JOIN planner_todos AS dep ON dep.id = d.depends_on_todo_id
        WHERE d.todo_id IN ({placeholders})
        ORDER BY d.todo_id, dep.item_key NULLS LAST, d.depends_on_todo_id
        """,
        string_ids,
    )
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in cursor.fetchall():
        item = dict(row)
        grouped.setdefault(str(item["todo_id"]), []).append(item)
    return grouped


def _snapshot_todo(
    row: Mapping[str, Any],
    dependencies: Mapping[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Shape a planner_todos row for a snapshot without leaking claim tokens."""
    todo = dict(row)
    claim_token = todo.pop("claim_token", None)
    todo["has_claim_token"] = claim_token is not None
    deps = list(dependencies.get(str(todo.get("id")), []))
    todo["dependencies"] = deps
    todo["depends_on_item_keys"] = sorted(
        {
            str(dep.get("depends_on_item_key"))
            for dep in deps
            if dep.get("depends_on_item_key") is not None
        }
    )
    return todo


def _planner_todo_contract_view(
    row: Mapping[str, Any],
    dependencies: Mapping[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Flatten a todo row with its payload fields for planner context."""
    view = _snapshot_todo(row, dependencies)
    payload = view.get("payload")
    if isinstance(payload, Mapping):
        for key in (
            "item_key",
            "todo_type",
            "stage",
            "phase",
            "objective",
            "intent",
            "targets",
            "acceptance",
            "evidence_expected",
            "priority",
            "depends_on",
        ):
            if key not in payload:
                continue
            current = view.get(key)
            if key == "priority":
                if current is None:
                    view[key] = payload[key]
            elif current in (None, "", [], {}, ()):
                view[key] = payload[key]
    return view


def _coverage_gap_targets(
    spec: Mapping[str, Any],
    report: Mapping[str, Any],
    authorized_scope: Mapping[str, Any] | str | None,
) -> list[str]:
    """Derive one or more in-scope targets for a coverage-gap todo."""
    details = spec.get("details") or {}
    if spec.get("gap_type") == "approved_but_undiscovered":
        kind = str(details.get("entry_kind") or "")
        value = str(details.get("entry_value") or "").strip()
        if not value:
            return []
        if kind == "domain" and "://" not in value:
            host = value[2:] if value.startswith("*.") else value
            return [f"https://{host}"]
        return [value]

    asset_type = str(details.get("asset_type") or "")
    targets: list[str] = []
    for asset in report.get("assets") or []:
        if not isinstance(asset, Mapping):
            continue
        if str(asset.get("asset_type") or "") != asset_type:
            continue
        if asset.get("in_scope") is False or asset.get("untested") is False:
            continue
        value = str(
            asset.get("display_value") or asset.get("canonical_key") or ""
        ).strip()
        if value and value not in targets:
            targets.append(value)
        if len(targets) >= 10:
            break
    if not targets and isinstance(authorized_scope, Mapping):
        for domain in authorized_scope.get("domains") or []:
            host = str(domain or "").strip().lstrip("*.")
            if host:
                targets.append(f"https://{host}")
                break
        if not targets:
            for ip_range in authorized_scope.get("ipRanges") or []:
                value = str(ip_range or "").strip()
                if value:
                    targets.append(value)
                    break
    return targets


def _coverage_gap_contract_item(
    spec: Mapping[str, Any],
    targets: list[str],
    *,
    priority: int = 10,
) -> dict[str, Any]:
    """Build the contract-valid todo item for a coverage gap."""
    gap_key = str(spec.get("gap_key") or "")
    digest = hashlib.sha256(gap_key.encode("utf-8")).hexdigest()[:12]
    details = spec.get("details") or {}
    if spec.get("gap_type") == "approved_but_undiscovered":
        kind = str(details.get("entry_kind") or "target")
        value = str(details.get("entry_value") or "")
        objective = f"Recon approved {kind} {value} to discover in-scope assets"
        intent = (
            f"To verify whether the approved {kind} {value} exposes discoverable "
            "in-scope assets because approved scope must be tested before coverage "
            "can be reported as complete for this engagement."
        )
    else:
        asset_type = str(details.get("asset_type") or "asset")
        objective = f"Test discovered {asset_type} assets for reachable in-scope behavior"
        intent = (
            f"To verify that discovered {asset_type} assets are exercised and mapped "
            "because untested asset classes must be scheduled before the engagement "
            "can claim full coverage for this scope."
        )
    target = targets[0] if targets else str(details.get("entry_value") or "scope")
    return {
        "item_key": f"coverage-gap-{digest}",
        "todo_type": str(spec.get("todo_type") or "expand"),
        "stage": "recon",
        "phase": None,
        "objective": objective,
        "intent": intent,
        "targets": list(targets) or [target],
        "depends_on": [],
        "acceptance": [
            f"recon output for {target} is ingested with asset or finding evidence"
        ],
        "evidence_expected": ["recon tool output linked to discovered asset"],
        "priority": int(priority),
        "estimated_cost": {"tool_calls": 1, "seconds": 60},
    }


def _insert_gate_event(
    cursor: Any,
    *,
    engagement_id: str,
    stage: str | None,
    kind: str,
    phase: str | None = None,
    plan_id: str | None = None,
    snapshot_digest: str | None = None,
    detail: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Append a stage_gate_events row when the todo belongs to a stage."""
    if not stage:
        return None
    if snapshot_digest is None and kind != "snapshot":
        cursor.execute(
            """
            SELECT snapshot_digest
            FROM stage_gate_events
            WHERE engagement_id = %s AND stage = %s
              AND COALESCE(phase, '') = COALESCE(%s, '')
              AND snapshot_digest IS NOT NULL
            ORDER BY created_at DESC, id DESC
            LIMIT 1
            """,
            (engagement_id, stage, phase),
        )
        digest_row = cursor.fetchone()
        if digest_row is not None:
            snapshot_digest = digest_row["snapshot_digest"]
    cursor.execute(
        """
        INSERT INTO stage_gate_events
            (engagement_id, stage, phase, plan_id, kind, snapshot_digest, detail)
        VALUES (%s, %s, %s, %s, %s, %s, %s)
        RETURNING *
        """,
        (
            engagement_id,
            stage,
            phase,
            plan_id,
            kind,
            snapshot_digest,
            Json(dict(detail or {})),
        ),
    )
    row = cursor.fetchone()
    return dict(row) if row else None


def _dependency_claim_error(todo: Mapping[str, Any], cursor: Any) -> str | None:
    """Return a reason when a todo's multi/legacy prerequisites are not done."""
    todo_id = todo.get("id")
    if todo_id is not None:
        cursor.execute(
            """
            SELECT dep.id, dep.item_key, dep.status
            FROM planner_todo_dependencies AS d
            JOIN planner_todos AS dep ON dep.id = d.depends_on_todo_id
            WHERE d.todo_id = %s AND dep.status <> 'done'
            ORDER BY dep.item_key NULLS LAST, dep.id
            """,
            (todo_id,),
        )
        unmet = [dict(row) for row in cursor.fetchall()]
        if unmet:
            labels = [
                str(row.get("item_key") or row.get("id")) for row in unmet
            ]
            return "unmet dependencies: " + ", ".join(labels)
    legacy_dep = todo.get("depends_on")
    if legacy_dep is not None:
        cursor.execute(
            "SELECT status, item_key FROM planner_todos WHERE id = %s",
            (legacy_dep,),
        )
        prereq = cursor.fetchone()
        if prereq is None or prereq["status"] != TodoStatus.DONE:
            label = (
                str(prereq.get("item_key") or legacy_dep) if prereq else str(legacy_dep)
            )
            return f"unmet dependency: {label}"
    return None


class ExplorationGraphRepository(BaseRepository):
    """
    Canonical exploration graph persistence.

    Responsibilities for the first implementation pass:
      - canonical asset upsert by identity
      - exploration node create/read by id/engagement
      - explicit anchors between nodes and assets
      - anchor scopes and coverage metadata
      - per-engagement exploration edges
      - planner frontier rows
      - planner todos
      - graph outbox

    This repository is dispatcher-owned. It does not implement claim/lease/cancellation
    semantics itself; those stay in the dispatcher control plane and use this repo
    under the dispatcher's transaction boundaries.
    """

    table_name = "graph_nodes"
    id_column = "id"

    def upsert_asset(
        self,
        canonical_key: str,
        asset_type: str,
        *,
        display_value: str | None = None,
        scope_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        parent_asset_id: str | None = None,
        parent_relationship: str | None = None,
        tenant_id: str | None = None,
        merge_metadata: bool = False,
    ) -> dict[str, Any]:
        """
        Insert or update a canonical asset by identity.

        Identity is (scope, canonical_key, asset_type): the same asset discovered
        under two different scopes stays two rows (A-03), while unscoped assets
        share one bucket. A write naming a different tenant than the asset's
        existing owner is rejected rather than silently re-owned. Returns the
        current asset row.

        ``merge_metadata`` merges the supplied metadata into the stored object
        (shallow JSONB ``||``) instead of replacing it, so an observation cannot
        erase intelligence a previous submission recorded on the asset.
        """
        require_graph_write_owner("upsert_asset")
        if metadata is None:
            metadata = {}
        # A canonical asset re-observed by another tool keeps the metadata the
        # submission path already attached to it (authentication posture,
        # technology fingerprints) instead of resetting it to the last source.
        metadata_expr = (
            "graph_assets.metadata || EXCLUDED.metadata"
            if merge_metadata
            else "EXCLUDED.metadata"
        )

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            if tenant_id is not None:
                cursor.execute(
                    """
                    SELECT tenant_id FROM graph_assets
                    WHERE canonical_key = %s AND asset_type = %s
                      AND scope_id IS NOT DISTINCT FROM %s
                    """,
                    (canonical_key, asset_type, scope_id),
                )
                existing = cursor.fetchone()
                if (
                    existing is not None
                    and existing["tenant_id"] is not None
                    and str(existing["tenant_id"]) != str(tenant_id)
                ):
                    raise GraphTenantViolation(
                        f"asset {asset_type}:{canonical_key} is owned by tenant "
                        f"{existing['tenant_id']}, not {tenant_id}"
                    )

            cursor.execute(
                f"""
                INSERT INTO graph_assets
                    (scope_id, canonical_key, asset_type, display_value, metadata,
                     last_seen_at, parent_asset_id, parent_relationship, tenant_id)
                VALUES (%s, %s, %s, %s, %s, NOW(), %s, %s, %s)
                ON CONFLICT (
                    COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'::uuid),
                    canonical_key,
                    asset_type
                ) DO UPDATE SET
                    display_value = COALESCE(EXCLUDED.display_value, graph_assets.display_value),
                    metadata = {metadata_expr},
                    parent_asset_id = COALESCE(EXCLUDED.parent_asset_id, graph_assets.parent_asset_id),
                    parent_relationship = COALESCE(EXCLUDED.parent_relationship, graph_assets.parent_relationship),
                    tenant_id = COALESCE(EXCLUDED.tenant_id, graph_assets.tenant_id),
                    last_seen_at = NOW(),
                    updated_at = NOW()
                RETURNING *
                """,
                (
                    scope_id,
                    canonical_key,
                    asset_type,
                    display_value,
                    Json(metadata),
                    parent_asset_id,
                    parent_relationship,
                    tenant_id,
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("graph_assets upsert did not return a row")
            return dict(row)

    def find_asset_by_identity(
        self,
        canonical_key: str,
        asset_type: str,
        *,
        scope_id: str | None = None,
    ) -> dict[str, Any] | None:
        """Return one canonical asset by its identity, if it exists."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT * FROM graph_assets
                WHERE canonical_key = %s AND asset_type = %s
                  AND scope_id IS NOT DISTINCT FROM %s
                """,
                (canonical_key, asset_type, scope_id),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def find_assets_for_scope(
        self,
        scope_id: str,
        *,
        asset_type: str | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        """
        List canonical assets owned by one scope.

        Strictly scoped: assets belonging to another scope are never returned, so
        two tenants cannot see each other's graph (A-03).
        """
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            clauses = ["scope_id = %s"]
            values: list[Any] = [scope_id]
            if asset_type is not None:
                clauses.append("asset_type = %s")
                values.append(asset_type)
            cursor.execute(
                f"SELECT * FROM graph_assets WHERE {' AND '.join(clauses)} "
                "ORDER BY asset_type, canonical_key LIMIT %s",
                values + [limit],
            )
            return [dict(row) for row in cursor.fetchall()]

    def record_asset_observation(
        self,
        *,
        asset_id: str | None,
        asset_type: str,
        observed_value: str,
        source: str,
        scope_id: str | None = None,
        parser_version: str | None = None,
        confidence: float | None = None,
        accepted: bool = True,
        rejection_reason: str | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """
        Record a raw asset observation, merging replays onto one row (A-16).

        Rejected observations keep asset_id NULL: they are retained for audit but
        never become schedulable assets. An observation naming a tenant other than
        the asset's owner is rejected.
        """
        require_graph_write_owner("record_asset_observation")
        if accepted and asset_id is None:
            raise GraphMutationError("an accepted observation requires asset_id")
        if not accepted and not rejection_reason:
            raise GraphMutationError("a rejected observation requires a reason")

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            if asset_id is not None and tenant_id is not None:
                cursor.execute(
                    "SELECT tenant_id FROM graph_assets WHERE id = %s", (asset_id,)
                )
                existing = cursor.fetchone()
                if (
                    existing is not None
                    and existing["tenant_id"] is not None
                    and str(existing["tenant_id"]) != str(tenant_id)
                ):
                    raise GraphTenantViolation(
                        f"observation for asset {asset_id} names tenant {tenant_id}, "
                        f"but the asset is owned by {existing['tenant_id']}"
                    )

            cursor.execute(
                """
                INSERT INTO graph_asset_observations
                    (asset_id, scope_id, asset_type, observed_value, source,
                     parser_version, confidence, accepted, rejection_reason, tenant_id)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (
                    COALESCE(scope_id, '00000000-0000-0000-0000-000000000000'::uuid),
                    asset_type,
                    observed_value,
                    source
                ) DO UPDATE SET
                    asset_id = COALESCE(EXCLUDED.asset_id, graph_asset_observations.asset_id),
                    accepted = EXCLUDED.accepted OR graph_asset_observations.accepted,
                    rejection_reason = CASE
                        WHEN EXCLUDED.accepted THEN NULL
                        ELSE COALESCE(EXCLUDED.rejection_reason, graph_asset_observations.rejection_reason)
                    END,
                    parser_version = COALESCE(EXCLUDED.parser_version, graph_asset_observations.parser_version),
                    confidence = COALESCE(EXCLUDED.confidence, graph_asset_observations.confidence),
                    tenant_id = COALESCE(EXCLUDED.tenant_id, graph_asset_observations.tenant_id),
                    observation_count = graph_asset_observations.observation_count + 1,
                    last_observed_at = NOW(),
                    updated_at = NOW()
                RETURNING *
                """,
                (
                    asset_id,
                    scope_id,
                    asset_type,
                    observed_value,
                    source,
                    parser_version,
                    confidence,
                    accepted,
                    rejection_reason,
                    tenant_id,
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("graph_asset_observations write did not return a row")
            return dict(row)

    def find_observations_for_asset(
        self,
        asset_id: str,
        *,
        accepted: bool | None = None,
    ) -> list[dict[str, Any]]:
        """Return the raw observations merged onto one canonical asset."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            clauses = ["asset_id = %s"]
            values: list[Any] = [asset_id]
            if accepted is not None:
                clauses.append("accepted = %s")
                values.append(accepted)
            cursor.execute(
                f"SELECT * FROM graph_asset_observations WHERE {' AND '.join(clauses)} "
                "ORDER BY last_observed_at DESC",
                values,
            )
            return [dict(row) for row in cursor.fetchall()]

    def merge_asset_metadata(
        self,
        asset_id: str,
        *,
        scope_id: str,
        tenant_id: str,
        auth_context: dict[str, Any] | None = None,
        tech: dict[str, Any] | None = None,
        identities: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Merge structured intelligence into one asset's metadata, atomically.

        Authentication posture, technology fingerprints and identity references
        are metadata *about* an already-canonical asset, so they live on the
        asset row rather than in a second knowledge store. The merge is done in
        SQL (``jsonb ||``) so two concurrent submissions cannot lose each
        other's fields, and the row is only touched when it belongs to the
        named scope **and** tenant: an ownership mismatch writes nothing.
        """
        require_graph_write_owner("merge_asset_metadata")
        if not asset_id or not scope_id or not tenant_id:
            raise GraphMutationError(
                "asset_id, scope_id and tenant_id are required"
            )
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                UPDATE graph_assets
                SET metadata = jsonb_set(
                        jsonb_set(
                            jsonb_set(
                                metadata,
                                '{auth_context}',
                                COALESCE(metadata->'auth_context', '{}'::jsonb)
                                    || %s::jsonb,
                                true
                            ),
                            '{tech}',
                            COALESCE(metadata->'tech', '{}'::jsonb) || %s::jsonb,
                            true
                        ),
                        '{identities}',
                        COALESCE(metadata->'identities', '{}'::jsonb) || %s::jsonb,
                        true
                    ),
                    last_seen_at = NOW(),
                    updated_at = NOW()
                WHERE id = %s AND scope_id = %s AND tenant_id = %s
                RETURNING *
                """,
                (
                    Json(auth_context or {}),
                    Json(tech or {}),
                    Json(identities or {}),
                    asset_id,
                    scope_id,
                    tenant_id,
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise GraphTenantViolation(
                    f"asset {asset_id} is not owned by scope {scope_id} and "
                    f"tenant {tenant_id}; intelligence metadata was not written"
                )
            return dict(row)

    def find_fact_for_intent(
        self, engagement_id: str, intent_node_id: str
    ) -> dict[str, Any] | None:
        """Return the fact a concluded intent produced, if it was written.

        This is the recovery read for the conclusion path: after a crash between
        the fact write and the task result, the fact already exists on the
        intent's ``yields`` edge and must be reused instead of re-claimed.
        """
        if not engagement_id or not intent_node_id:
            raise GraphMutationError("engagement_id and intent_node_id are required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT f.* FROM graph_node_edges e
                JOIN graph_nodes f ON f.id = e.target_node_id
                WHERE e.engagement_id = %s AND e.source_node_id = %s
                  AND e.edge_type = 'yields' AND f.kind = 'fact'
                ORDER BY f.created_at ASC
                LIMIT 1
                """,
                (engagement_id, intent_node_id),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def create_node(
        self,
        engagement_id: str,
        kind: str,
        *,
        payload: dict[str, Any] | None = None,
        state: str | None = None,
        priority: int = 0,
        owner: str | None = None,
        origin: str | None = None,
    ) -> dict[str, Any]:
        """
        Create an exploration node for an engagement.

        payload is used together with engagement_id and kind to form the unique
        node identity for the first pass.
        """
        require_graph_write_owner("create_node")
        if payload is None:
            payload = {}
        if state is None:
            state = GraphNodeState.OPEN

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO graph_nodes
                    (engagement_id, kind, payload, state, priority, origin, owner)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    engagement_id,
                    kind,
                    Json(payload),
                    state,
                    priority,
                    origin,
                    owner,
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("graph_nodes create did not return a row")
            return dict(row)

    def find_node_by_id(self, node_id: str) -> dict[str, Any] | None:
        return self.find_by_id(node_id)

    def find_nodes_by_engagement(
        self,
        engagement_id: str,
        *,
        kind: str | None = None,
        state: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """
        List exploration nodes for an engagement, optionally filtered by kind/state.
        """
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            clauses: list[str] = ["engagement_id = %s"]
            values: list[Any] = [engagement_id]

            if kind is not None:
                clauses.append("kind = %s")
                values.append(kind)
            if state is not None:
                clauses.append("state = %s")
                values.append(state)

            query = (
                """
                SELECT * FROM graph_nodes
                WHERE """
                + " AND ".join(clauses)
                + """
                ORDER BY created_at DESC
                LIMIT %s OFFSET %s
                """
            )
            values.append(limit)
            values.append(offset)
            cursor.execute(query, values)
            rows = cursor.fetchall()
            return [dict(row) for row in rows]

    def attach_anchor(
        self,
        node_id: str,
        asset_id: str,
        *,
        role: str = "related",
    ) -> dict[str, Any]:
        """
        Attach an explicit anchor from a node to an asset.

        Returns the anchor row.
        """
        require_graph_write_owner("attach_anchor")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO graph_anchors (node_id, asset_id, role)
                VALUES (%s, %s, %s)
                ON CONFLICT (node_id, asset_id, role) DO UPDATE SET created_at = NOW()
                RETURNING *
                """,
                (node_id, asset_id, role),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("graph_anchors attach did not return a row")
            return dict(row)

    def anchor_coverage_for_scope(
        self, scope_id: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        """Anchored assets and their engagement coverage states (read-only)."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT a.id, a.canonical_key, a.asset_type, a.display_value,
                       s.coverage_state
                FROM graph_anchor_scopes AS s
                JOIN graph_anchors AS ga ON ga.id = s.anchor_id
                JOIN graph_assets AS a ON a.id = ga.asset_id
                WHERE s.scope_id = %s
                ORDER BY a.asset_type, a.canonical_key
                LIMIT %s
                """,
                (scope_id, limit),
            )
            return [dict(row) for row in cursor.fetchall()]

    def find_anchors_for_node(self, node_id: str) -> list[dict[str, Any]]:
        """
        Return the assets a node is anchored to.
        """
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT a.* FROM graph_anchors AS ga
                JOIN graph_assets AS a ON a.id = ga.asset_id
                WHERE ga.node_id = %s
                ORDER BY ga.created_at DESC
                """,
                (node_id,),
            )
            rows = cursor.fetchall()
            return [dict(row) for row in rows]

    def find_nodes_for_asset(self, asset_id: str) -> list[dict[str, Any]]:
        """
        Return the exploration nodes anchored to an asset.
        """
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT n.* FROM graph_anchors AS ga
                JOIN graph_nodes AS n ON n.id = ga.node_id
                WHERE ga.asset_id = %s
                ORDER BY n.created_at DESC
                """,
                (asset_id,),
            )
            rows = cursor.fetchall()
            return [dict(row) for row in rows]

    def update_node_state(self, node_id: str, state: str) -> dict[str, Any] | None:
        require_graph_write_owner("update_node_state")
        return self.update_by_id(node_id, {"state": state})

    def merge_node_payload(
        self,
        engagement_id: str,
        node_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Merge fields into one exploration node's payload within its engagement.

        ``graph_nodes`` is unique on ``(engagement_id, kind, payload)``. If
        merging makes this node's payload identical to another node that
        already holds the merged state, return that row explicitly instead of
        raising a unique violation and leaving the caller with the stale
        pre-merge node.
        """
        require_graph_write_owner("merge_node_payload")
        if not engagement_id or not node_id or not isinstance(payload, dict):
            raise GraphMutationError(
                "engagement_id, node_id and payload are required"
            )
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                "SELECT * FROM graph_nodes WHERE id = %s AND engagement_id = %s",
                (node_id, engagement_id),
            )
            existing_row = cursor.fetchone()
            if existing_row is None:
                return None
            existing = dict(existing_row)
            merged_payload = dict(existing.get("payload") or {})
            merged_payload.update(payload)
            cursor.execute(
                """
                SELECT * FROM graph_nodes
                WHERE engagement_id = %s AND kind = %s AND payload = %s
                  AND id <> %s
                LIMIT 1
                """,
                (
                    engagement_id,
                    existing.get("kind"),
                    Json(merged_payload),
                    node_id,
                ),
            )
            collision = cursor.fetchone()
            if collision is not None:
                return dict(collision)

            cursor.execute("SAVEPOINT merge_node_payload_unique")
            try:
                cursor.execute(
                    """
                    UPDATE graph_nodes
                    SET payload = payload || %s::jsonb, updated_at = NOW()
                    WHERE id = %s AND engagement_id = %s
                    RETURNING *
                    """,
                    (Json(payload), node_id, engagement_id),
                )
                row = cursor.fetchone()
            except psycopg2.errors.UniqueViolation:
                cursor.execute(
                    "ROLLBACK TO SAVEPOINT merge_node_payload_unique"
                )
                cursor.execute(
                    """
                    SELECT * FROM graph_nodes
                    WHERE engagement_id = %s AND kind = %s AND payload = %s
                    LIMIT 1
                    """,
                    (
                        engagement_id,
                        existing.get("kind"),
                        Json(merged_payload),
                    ),
                )
                row = cursor.fetchone()
            else:
                cursor.execute("RELEASE SAVEPOINT merge_node_payload_unique")
            return dict(row) if row else None

    # --- anchors + coverage ---

    def attach_anchor_scope(
        self,
        anchor_id: str,
        scope_id: str,
        *,
        incorporated_by: str | None = None,
        coverage_state: str | None = None,
    ) -> dict[str, Any]:
        """
        Attach an engagement-scoped anchor handle + coverage metadata on top of a canonical anchor.

        Returns the anchor scope row.
        """
        require_graph_write_owner("attach_anchor_scope")
        if coverage_state is None:
            coverage_state = AnchorCoverageState.PENDING

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO graph_anchor_scopes
                    (anchor_id, scope_id, incorporated_by, coverage_state, incorporated_at)
                VALUES (
                    %s, %s, %s, %s,
                    CASE WHEN %s = 'pending' THEN NULL ELSE NOW() END
                )
                ON CONFLICT (anchor_id, scope_id) DO UPDATE SET
                    incorporated_by = COALESCE(EXCLUDED.incorporated_by, graph_anchor_scopes.incorporated_by),
                    -- Re-attaching with the default 'pending' must not regress
                    -- coverage an engagement already established.
                    coverage_state = CASE
                        WHEN EXCLUDED.coverage_state = 'pending'
                        THEN graph_anchor_scopes.coverage_state
                        ELSE EXCLUDED.coverage_state
                    END,
                    incorporated_at = COALESCE(
                        graph_anchor_scopes.incorporated_at,
                        EXCLUDED.incorporated_at
                    ),
                    updated_at = NOW()
                RETURNING *
                """,
                (
                    anchor_id,
                    scope_id,
                    incorporated_by,
                    coverage_state,
                    coverage_state,
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("graph_anchor_scopes upsert did not return a row")
            return dict(row)

    def update_anchor_coverage(
        self,
        anchor_id: str,
        scope_id: str,
        *,
        coverage_state: str,
        incorporated_by: str | None = None,
    ) -> dict[str, Any] | None:
        """Update an anchor scope's coverage state."""
        require_graph_write_owner("update_anchor_coverage")
        set_clause = ["coverage_state = %s", "updated_at = NOW()"]
        values: list[Any] = [coverage_state]
        if coverage_state != AnchorCoverageState.PENDING:
            # First time an engagement actually incorporates/records coverage,
            # stamp it; never overwrite the original incorporation time.
            set_clause.append(
                "incorporated_at = COALESCE(graph_anchor_scopes.incorporated_at, NOW())"
            )
        if incorporated_by is not None:
            set_clause.append("incorporated_by = %s")
            values.append(incorporated_by)
        values.append(scope_id)
        values.append(anchor_id)

        with self.db_operation(commit=True, cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                f"UPDATE graph_anchor_scopes SET {', '.join(set_clause)} WHERE anchor_id = %s AND scope_id = %s RETURNING *",
                values,
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def find_anchor_scopes_for_anchor(
        self, anchor_id: str, *, scope_id: str | None = None
    ) -> list[dict[str, Any]]:
        """Return anchor scopes for a canonical anchor, optionally filtered by scope."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            clauses = ["anchor_id = %s"]
            values: list[Any] = [anchor_id]
            if scope_id is not None:
                clauses.append("scope_id = %s")
                values.append(scope_id)
            cursor.execute(
                f"SELECT * FROM graph_anchor_scopes WHERE {' AND '.join(clauses)} ORDER BY created_at DESC",
                values,
            )
            return [dict(row) for row in cursor.fetchall()]

    def asset_coverage_for_scope(
        self,
        asset_id: str,
        scope_id: str,
        *,
        authorized_scope: dict | str | None = None,
    ) -> list[dict[str, Any]]:
        """
        Return canonical asset coverage from the perspective of one engagement scope.

        Each row reports the scope's anchor coverage and, when ``authorized_scope``
        is supplied, whether the asset itself is inside the approved scope
        (``in_scope``) and still uncovered (``untested``).
        """
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT a.id, a.canonical_key, a.asset_type, a.display_value,
                       a.scope_id, a.parent_asset_id,
                       s.coverage_state, s.incorporated_by, s.incorporated_at,
                       BOOL_OR(s.coverage_state IN ('incorporated', 'covered'))
                           OVER (PARTITION BY a.id) AS covered
                FROM graph_assets AS a
                JOIN graph_anchors AS ga ON ga.asset_id = a.id
                LEFT JOIN graph_anchor_scopes AS s
                    ON s.anchor_id = ga.id AND s.scope_id = %s
                WHERE a.id = %s
                -- Anchors from other scopes left-join to NULL coverage. Put the
                -- requested scope's rows first so callers reading row 0 see the
                -- scope's real coverage state rather than an unrelated NULL.
                ORDER BY s.created_at DESC NULLS LAST
                """,
                (scope_id, asset_id),
            )
            rows = [dict(row) for row in cursor.fetchall()]

        for row in rows:
            covered = bool(row.get("covered"))
            in_scope = (
                asset_in_scope(row["asset_type"], row["canonical_key"], authorized_scope)
                if authorized_scope is not None
                else True
            )
            row["covered"] = covered
            row["in_scope"] = in_scope
            row["untested"] = in_scope and not covered
        return rows

    def compute_scope_coverage(
        self,
        scope_id: str,
        *,
        authorized_scope: dict | str | None = None,
    ) -> dict[str, Any]:
        """
        Compute discovered-asset coverage for one scope (A2).

        Unlike :meth:`asset_coverage_for_scope` this does not start from anchors:
        every asset discovered for the scope is counted, then classified as
        covered (an anchor in this scope reached incorporated/covered) or untested.
        With ``authorized_scope`` supplied, assets outside the approved scope are
        reported separately instead of being counted as work.
        """
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT a.id, a.canonical_key, a.asset_type, a.display_value,
                       a.scope_id, a.parent_asset_id,
                       COALESCE(
                           BOOL_OR(s.coverage_state IN ('incorporated', 'covered')),
                           FALSE
                       ) AS covered,
                       COUNT(DISTINCT ga.id) AS anchor_count,
                       COUNT(DISTINCT s.id) AS scoped_anchor_count
                FROM graph_assets AS a
                LEFT JOIN graph_anchors AS ga ON ga.asset_id = a.id
                LEFT JOIN graph_anchor_scopes AS s
                    ON s.anchor_id = ga.id AND s.scope_id = %s
                WHERE a.scope_id = %s
                GROUP BY a.id
                ORDER BY a.asset_type, a.canonical_key
                """,
                (scope_id, scope_id),
            )
            rows = cursor.fetchall()

        assets: list[dict[str, Any]] = []
        by_asset_type: dict[str, dict[str, int]] = {}
        for row in rows:
            covered = bool(row["covered"])
            in_scope = (
                asset_in_scope(row["asset_type"], row["canonical_key"], authorized_scope)
                if authorized_scope is not None
                else True
            )
            untested = in_scope and not covered
            entry = {
                "id": row["id"],
                "canonical_key": row["canonical_key"],
                "asset_type": row["asset_type"],
                "display_value": row["display_value"],
                "scope_id": row["scope_id"],
                "parent_asset_id": row["parent_asset_id"],
                "covered": covered,
                "in_scope": in_scope,
                "untested": untested,
                "anchor_count": int(row["anchor_count"]),
                "scoped_anchor_count": int(row["scoped_anchor_count"]),
            }
            assets.append(entry)
            bucket = by_asset_type.setdefault(
                entry["asset_type"],
                {"total": 0, "in_scope": 0, "covered": 0, "untested": 0},
            )
            bucket["total"] += 1
            bucket["in_scope"] += int(in_scope)
            bucket["covered"] += int(covered)
            bucket["untested"] += int(untested)

        approved_but_undiscovered = (
            undiscovered_scope_entries(assets, authorized_scope)
            if authorized_scope is not None
            else []
        )
        discovered_but_unapproved = [
            {
                "id": asset["id"],
                "asset_type": asset["asset_type"],
                "canonical_key": asset["canonical_key"],
            }
            for asset in assets
            if not asset["in_scope"]
        ]

        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT id, asset_type, observed_value, source, rejection_reason,
                       last_observed_at
                FROM graph_asset_observations
                WHERE scope_id = %s AND accepted = FALSE
                ORDER BY last_observed_at DESC
                LIMIT 100
                """,
                (scope_id,),
            )
            rejected_observations = [dict(row) for row in cursor.fetchall()]
            cursor.execute(
                """
                SELECT COUNT(*) AS rejected_count
                FROM graph_asset_observations
                WHERE scope_id = %s AND accepted = FALSE
                """,
                (scope_id,),
            )
            rejected_count = int(cursor.fetchone()["rejected_count"])

        return {
            "scope_id": scope_id,
            "assets_total": len(assets),
            "assets_in_scope": sum(1 for asset in assets if asset["in_scope"]),
            "assets_out_of_scope": sum(1 for asset in assets if not asset["in_scope"]),
            "assets_covered": sum(1 for asset in assets if asset["covered"]),
            "assets_untested": sum(1 for asset in assets if asset["untested"]),
            "by_asset_type": by_asset_type,
            "untested_asset_types": sorted(
                asset_type
                for asset_type, counts in by_asset_type.items()
                if counts["untested"]
            ),
            "undiscovered_asset_types": sorted(ASSET_TYPES - set(by_asset_type)),
            "approved_but_undiscovered": approved_but_undiscovered,
            "discovered_but_unapproved": discovered_but_unapproved,
            "rejected_observations": rejected_observations,
            "rejected_observation_count": rejected_count,
            "assets": assets,
        }

    # --- coverage-driven planning (A2) ---

    def schedule_coverage_gaps(
        self,
        engagement_id: str,
        scope_id: str,
        *,
        authorized_scope: dict | str | None = None,
        priority: int = 10,
        owner: str | None = None,
    ) -> dict[str, Any]:
        """
        Convert computed coverage gaps into durable planner work (A2).

        An approved target nobody discovered cannot be tested, and an asset class
        with discovered-but-untested assets still needs recon. Both gaps become an
        exploration node on the planner frontier plus an open planner todo, so the
        next planning pass schedules them as recon instead of leaving them in a
        report.

        Idempotent: a gap that already carries a planner todo is left alone, so
        re-running against the same graph creates no duplicate node, frontier row
        or todo.
        """
        require_graph_write_owner("schedule_coverage_gaps")
        if not engagement_id or not scope_id:
            raise GraphMutationError("engagement_id and scope_id are required")

        report = self.compute_scope_coverage(
            scope_id, authorized_scope=authorized_scope
        )

        try:
            from orchestrator_pkg.planning.flags import todo_orchestration_enabled

            enforce_contract = todo_orchestration_enabled()
        except Exception:
            enforce_contract = False

        specs: list[dict[str, Any]] = []
        for gap in report["approved_but_undiscovered"]:
            gap_key = f"undiscovered_scope_entry:{gap['kind']}:{gap['value']}"
            specs.append(
                {
                    "gap_key": gap_key,
                    "gap_type": "approved_but_undiscovered",
                    "todo_type": "expand",
                    "node_kind": GraphNodeKind.INTENT,
                    "objective": f"recon approved {gap['kind']} {gap['value']}",
                    "details": {
                        "entry_kind": gap["kind"],
                        "entry_value": gap["value"],
                    },
                }
            )
        for asset_type in report["untested_asset_types"]:
            gap_key = f"untested_asset_class:{asset_type}"
            specs.append(
                {
                    "gap_key": gap_key,
                    "gap_type": "untested_asset_class",
                    "todo_type": "verify",
                    "node_kind": GraphNodeKind.HINT,
                    "objective": f"test discovered {asset_type} assets",
                    "details": {"asset_type": asset_type},
                }
            )

        existing_keys = {
            (todo.get("payload") or {}).get("coverage_gap_key")
            for todo in self.find_todos_for_engagement(engagement_id)
        }

        scheduled: list[dict[str, Any]] = []
        already_scheduled = 0
        for spec in specs:
            if spec["gap_key"] in existing_keys:
                already_scheduled += 1
                continue

            node_payload = {
                "objective": spec["objective"],
                "gap_type": spec["gap_type"],
                "coverage_gap_key": spec["gap_key"],
                **spec["details"],
            }
            legacy_payload = {
                "coverage_gap_key": spec["gap_key"],
                "gap_type": spec["gap_type"],
                "objective": spec["objective"],
                "scope_id": scope_id,
                **spec["details"],
            }
            todo_payload: dict[str, Any] = legacy_payload
            if enforce_contract:
                from orchestrator_pkg.todo_orchestration.contracts import (
                    StagePlanValidationError,
                    StagePlanValidator,
                )

                targets = _coverage_gap_targets(spec, report, authorized_scope)
                contract_item = _coverage_gap_contract_item(
                    spec, targets, priority=priority
                )
                try:
                    StagePlanValidator(stage="recon").validate_item(
                        contract_item,
                        snapshot={
                            "authorized_scope": authorized_scope,
                            "allowed_targets": contract_item["targets"],
                        },
                    )
                except StagePlanValidationError as exc:
                    raise GraphMutationError(
                        f"coverage gap {spec['gap_key']} violates the todo contract: "
                        f"{exc}"
                    ) from exc
                todo_payload = {
                    **contract_item,
                    "coverage_gap_key": spec["gap_key"],
                    "gap_type": spec["gap_type"],
                    "scope_id": scope_id,
                    **spec["details"],
                }
            with self.db_operation(
                commit=True, cursor_factory=RealDictCursor
            ) as (conn, cursor):
                cursor.execute(
                    """
                    INSERT INTO graph_nodes
                        (engagement_id, kind, payload, state, priority, origin)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (engagement_id, kind, payload) DO UPDATE SET
                        state = CASE
                            WHEN graph_nodes.state = 'cancelled' THEN EXCLUDED.state
                            ELSE graph_nodes.state
                        END,
                        priority = EXCLUDED.priority,
                        updated_at = NOW()
                    RETURNING *
                    """,
                    (
                        engagement_id,
                        spec["node_kind"],
                        Json(node_payload),
                        GraphNodeState.OPEN,
                        priority,
                        "coverage_gap",
                    ),
                )
                node = dict(cursor.fetchone())

            self.set_frontier_node(
                engagement_id,
                node["id"],
                kind=spec["node_kind"],
                priority=priority,
                frontier_reason=f"coverage gap: {spec['gap_key']}",
            )
            todo = self.create_todo(
                engagement_id,
                todo_type=spec["todo_type"],
                canonical_node_id=node["id"],
                exploration_node_id=node["id"],
                frontier_position={
                    "coverage_gap_key": spec["gap_key"],
                    "gap_type": spec["gap_type"],
                    **spec["details"],
                },
                payload=todo_payload,
                owner=owner,
                dedupe_key=f"coverage_gap:{spec['gap_key']}",
            )
            existing_keys.add(spec["gap_key"])
            scheduled.append(
                {
                    "gap_key": spec["gap_key"],
                    "gap_type": spec["gap_type"],
                    "node_id": node["id"],
                    "todo_id": todo["id"],
                }
            )

        logger.info(
            "Scheduled %d coverage gap(s) for engagement %s (%d already scheduled)",
            len(scheduled),
            engagement_id,
            already_scheduled,
        )
        return {
            "scope_id": scope_id,
            "gaps": len(specs),
            "scheduled": scheduled,
            "scheduled_count": len(scheduled),
            "already_scheduled": already_scheduled,
        }

    # --- exploration edges ---

    def attach_edge(
        self,
        engagement_id: str,
        source_node_id: str,
        target_node_id: str,
        *,
        edge_type: str = "related",
    ) -> dict[str, Any]:
        """
        Attach a per-engagement exploration edge between two nodes.

        Exploration edges are separate from canonical anchors: they describe how
        an engagement links exploration nodes to each other, traceable back to the
        canonical node(s) they derive from.

        Both endpoints must be exploration nodes of the same engagement; an edge
        that crossed engagements would leak one engagement's graph into another.
        """
        require_graph_write_owner("attach_edge")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT id FROM graph_nodes
                WHERE engagement_id = %s AND id IN (%s, %s)
                """,
                (engagement_id, source_node_id, target_node_id),
            )
            owned = {row["id"] for row in cursor.fetchall()}
            if source_node_id not in owned or target_node_id not in owned:
                raise GraphMutationError(
                    "source_node_id and target_node_id must be nodes of engagement "
                    f"{engagement_id}"
                )
            cursor.execute(
                """
                INSERT INTO graph_node_edges
                    (engagement_id, source_node_id, target_node_id, edge_type)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (source_node_id, target_node_id, edge_type) DO UPDATE SET created_at = NOW()
                RETURNING *
                """,
                (engagement_id, source_node_id, target_node_id, edge_type),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("graph_node_edges attach did not return a row")
            return dict(row)

    def find_edges_for_engagement(
        self,
        engagement_id: str,
        *,
        source_node_id: str | None = None,
        target_node_id: str | None = None,
        edge_type: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """List exploration edges for an engagement with optional filters."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            clauses = ["engagement_id = %s"]
            values: list[Any] = [engagement_id]
            if source_node_id is not None:
                clauses.append("source_node_id = %s")
                values.append(source_node_id)
            if target_node_id is not None:
                clauses.append("target_node_id = %s")
                values.append(target_node_id)
            if edge_type is not None:
                clauses.append("edge_type = %s")
                values.append(edge_type)
            cursor.execute(
                f"SELECT * FROM graph_node_edges WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT %s",
                values + [limit],
            )
            return [dict(row) for row in cursor.fetchall()]

    def find_edges_for_node(self, node_id: str) -> list[dict[str, Any]]:
        """Return exploration edges touching a node (as source or target)."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT * FROM graph_node_edges
                WHERE source_node_id = %s OR target_node_id = %s
                ORDER BY created_at DESC
                """,
                (node_id, node_id),
            )
            return [dict(row) for row in cursor.fetchall()]

    # --- planner frontier ---

    def set_frontier_node(
        self,
        engagement_id: str,
        node_id: str,
        *,
        kind: str,
        state: str | None = None,
        priority: int = 0,
        frontier_reason: str | None = None,
    ) -> dict[str, Any]:
        """
        Insert or refresh a node in the recoverable per-engagement frontier.
        """
        require_graph_write_owner("set_frontier_node")
        if state is None:
            state = GraphNodeState.OPEN

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO planner_frontier
                    (engagement_id, node_id, kind, state, priority, frontier_reason)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (engagement_id, node_id) DO UPDATE SET
                    kind = EXCLUDED.kind,
                    state = EXCLUDED.state,
                    priority = EXCLUDED.priority,
                    frontier_reason = EXCLUDED.frontier_reason,
                    incorporated_at = NOW()
                RETURNING *
                """,
                (engagement_id, node_id, kind, state, priority, frontier_reason),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("planner_frontier upsert did not return a row")
            return dict(row)

    def remove_frontier_node(self, engagement_id: str, node_id: str) -> bool:
        """Remove a node from the frontier. Returns True if a row was removed."""
        require_graph_write_owner("remove_frontier_node")
        with self.db_operation(commit=True) as (conn, cursor):
            cursor.execute(
                "DELETE FROM planner_frontier WHERE engagement_id = %s AND node_id = %s",
                (engagement_id, node_id),
            )
            return cursor.rowcount > 0

    def find_frontier_for_engagement(
        self,
        engagement_id: str,
        *,
        state: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Return the current planner frontier for an engagement."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            # Both planner_frontier and graph_nodes carry engagement_id/state, so
            # these predicates must be qualified or Postgres rejects the query as
            # ambiguous.
            clauses = ["pf.engagement_id = %s"]
            values: list[Any] = [engagement_id]
            if state is not None:
                clauses.append("pf.state = %s")
                values.append(state)
            cursor.execute(
                f"SELECT pf.*, n.kind AS node_kind, n.state AS node_state FROM planner_frontier pf JOIN graph_nodes n ON n.id = pf.node_id WHERE {' AND '.join(clauses)} ORDER BY pf.priority DESC, pf.incorporated_at ASC LIMIT %s",
                values + [limit],
            )
            return [dict(row) for row in cursor.fetchall()]

    def clear_frontier_for_engagement(self, engagement_id: str) -> int:
        """Clear the frontier for an engagement and return the number of removed rows."""
        require_graph_write_owner("clear_frontier_for_engagement")
        with self.db_operation(commit=True) as (conn, cursor):
            cursor.execute("DELETE FROM planner_frontier WHERE engagement_id = %s", (engagement_id,))
            return cursor.rowcount

    # --- planner todos ---

    def create_todo(
        self,
        engagement_id: str,
        *,
        todo_type: str = "plan",
        canonical_node_id: str | None = None,
        exploration_node_id: str | None = None,
        frontier_position: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
        depends_on: str | None = None,
        owner: str | None = None,
        dedupe_key: str | None = None,
        plan_id: str | None = None,
        item_key: str | None = None,
        stage: str | None = None,
        phase: str | None = None,
        intent: str | None = None,
        acceptance: Iterable[str] | None = None,
        targets: Iterable[str] | None = None,
        priority: int = 0,
    ) -> dict[str, Any]:
        """Create a planner todo, optionally with a stable idempotency identity.

        With ``dedupe_key`` the write is idempotent per engagement: a replay with
        the same key and the same content returns the stored row instead of
        inserting a second logical todo, and a replay with *different* content
        raises :class:`GraphTodoConflict` rather than overwriting it. Ordinary
        planner work passes no key and keeps the previous insert-only behaviour.
        """
        require_graph_write_owner("create_todo")
        if payload is None:
            payload = {}
        if frontier_position is None:
            frontier_position = {}
        if isinstance(acceptance, str):
            acceptance = [acceptance]
        if isinstance(targets, str):
            targets = [targets]
        phase_value = str(phase).strip() if phase is not None else None
        if phase_value == "":
            phase_value = None
        contract_values = (
            plan_id,
            item_key,
            stage,
            phase_value,
            intent,
            Json(list(acceptance or ())),
            Json(list(targets or ())),
            int(priority or 0),
        )

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            if dedupe_key is None:
                cursor.execute(
                    """
                    INSERT INTO planner_todos
                        (engagement_id, todo_type, canonical_node_id,
                         exploration_node_id, frontier_position, payload,
                         depends_on, owner, status, plan_id, item_key, stage,
                         phase, intent, acceptance, targets, priority)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s,
                            %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING *
                    """,
                    (
                        engagement_id,
                        todo_type,
                        canonical_node_id,
                        exploration_node_id,
                        Json(frontier_position),
                        Json(payload),
                        depends_on,
                        owner,
                        TodoStatus.OPEN,
                        *contract_values,
                    ),
                )
                row = cursor.fetchone()
                if row is None:
                    raise RuntimeError("planner_todos create did not return a row")
                return dict(row)

            cursor.execute(
                """
                INSERT INTO planner_todos
                    (engagement_id, todo_type, canonical_node_id, exploration_node_id,
                     frontier_position, payload, depends_on, owner, status,
                     dedupe_key, plan_id, item_key, stage, phase, intent,
                     acceptance, targets, priority)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s, %s, %s)
                                 ON CONFLICT (engagement_id, dedupe_key)
                    WHERE dedupe_key IS NOT NULL AND plan_id IS NULL
                    DO NOTHING
                RETURNING *
                """,
                (
                    engagement_id,
                    todo_type,
                    canonical_node_id,
                    exploration_node_id,
                    Json(frontier_position),
                    Json(payload),
                    depends_on,
                    owner,
                    TodoStatus.OPEN,
                    dedupe_key,
                    *contract_values,
                ),
            )
            inserted = cursor.fetchone()
            if inserted is not None:
                return dict(inserted)

            cursor.execute(
                "SELECT * FROM planner_todos "
                "WHERE engagement_id = %s AND dedupe_key = %s",
                (engagement_id, dedupe_key),
            )
            existing = cursor.fetchone()
            if existing is None:
                raise RuntimeError(
                    f"planner_todos dedupe key {dedupe_key} vanished between "
                    "insert and read"
                )
            existing = dict(existing)
            if existing["todo_type"] != todo_type or existing["payload"] != payload:
                raise GraphTodoConflict(
                    f"todo {dedupe_key} already exists with different content; "
                    "the replay was refused instead of overwriting it"
                )
            return existing

    def update_todo_status(
        self,
        todo_id: str,
        status: str,
        *,
        owner: str | None = None,
    ) -> dict[str, Any] | None:
        """Transition a todo status; sets started_at/completed_at as appropriate."""
        require_graph_write_owner("update_todo_status")
        set_parts: list[str] = ["status = %s", "updated_at = NOW()"]
        values: list[Any] = [status]

        if status == TodoStatus.IN_PROGRESS:
            set_parts.append("started_at = NOW()")
        elif status == TodoStatus.DONE:
            set_parts.append("completed_at = NOW()")

        if owner is not None:
            set_parts.append("owner = %s")
            values.append(owner)

        values.append(todo_id)

        with self.db_operation(commit=True, cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                f"UPDATE planner_todos SET {', '.join(set_parts)} WHERE id = %s RETURNING *",
                values,
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def find_todos_for_engagement(
        self,
        engagement_id: str,
        *,
        status: str | None = None,
        todo_type: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Return todos for an engagement with optional filters."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            clauses = ["engagement_id = %s"]
            values: list[Any] = [engagement_id]
            if status is not None:
                clauses.append("status = %s")
                values.append(status)
            if todo_type is not None:
                clauses.append("todo_type = %s")
                values.append(todo_type)
            cursor.execute(
                f"SELECT * FROM planner_todos WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT %s",
                values + [limit],
            )
            return [dict(row) for row in cursor.fetchall()]

    def find_open_todos_for_engagement(self, engagement_id: str) -> list[dict[str, Any]]:
        return self.find_todos_for_engagement(
            engagement_id, status=TodoStatus.OPEN
        )

    def get_todo(
        self, engagement_id: str, todo_id: str
    ) -> dict[str, Any] | None:
        """Read one planner todo belonging to an engagement."""
        if not engagement_id or not todo_id:
            raise GraphMutationError("engagement_id and todo_id are required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                "SELECT * FROM planner_todos WHERE id = %s AND engagement_id = %s",
                (todo_id, engagement_id),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def add_todo_dependency(
        self, engagement_id: str, todo_id: str, depends_on_todo_id: str
    ) -> dict[str, Any]:
        """Persist a multi-dependency edge between two todos of one engagement."""
        require_graph_write_owner("add_todo_dependency")
        if not engagement_id or not todo_id or not depends_on_todo_id:
            raise GraphMutationError(
                "engagement_id, todo_id and depends_on_todo_id are required"
            )
        if str(todo_id) == str(depends_on_todo_id):
            raise GraphMutationError("a todo cannot depend on itself")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT id FROM planner_todos
                WHERE engagement_id = %s AND id IN (%s, %s)
                """,
                (engagement_id, todo_id, depends_on_todo_id),
            )
            found = {str(row["id"]) for row in cursor.fetchall()}
            if str(todo_id) not in found or str(depends_on_todo_id) not in found:
                raise GraphMutationError(
                    "todo dependency endpoints must belong to engagement "
                    f"{engagement_id}"
                )
            cursor.execute(
                """
                WITH RECURSIVE ancestors(id) AS (
                    SELECT %s::uuid
                    UNION
                    SELECT d.depends_on_todo_id
                    FROM planner_todo_dependencies AS d
                    JOIN ancestors AS a ON d.todo_id = a.id
                )
                SELECT 1 FROM ancestors WHERE id = %s::uuid LIMIT 1
                """,
                (depends_on_todo_id, todo_id),
            )
            if cursor.fetchone() is not None:
                raise GraphMutationError(
                    "todo dependency would create a cycle"
                )
            cursor.execute(
                """
                INSERT INTO planner_todo_dependencies (todo_id, depends_on_todo_id)
                VALUES (%s, %s)
                ON CONFLICT DO NOTHING
                """,
                (todo_id, depends_on_todo_id),
            )
            cursor.execute(
                """
                SELECT * FROM planner_todo_dependencies
                WHERE todo_id = %s AND depends_on_todo_id = %s
                """,
                (todo_id, depends_on_todo_id),
            )
            row = cursor.fetchone()
            return dict(row) if row else {
                "todo_id": todo_id,
                "depends_on_todo_id": depends_on_todo_id,
            }

    # --- coverage-gap recon execution (A2) ---

    def claim_recon_todo(
        self,
        engagement_id: str,
        *,
        owner: str,
        lease_seconds: int = DEFAULT_TODO_LEASE_SECONDS,
        gap_key: str | None = None,
    ) -> dict[str, Any] | None:
        """
        Claim the next scheduled planner todo for an engagement.

        Selection is the planner's normal frontier/todo order: highest frontier
        priority first, then oldest todo. A claim mints a random fencing token and
        a database-clock lease; an expired lease is reclaimable, so a crashed
        worker does not strand the work. A todo whose ``depends_on`` prerequisite
        has not reached ``done`` is never selected (A-10).

        The engagement filter is part of the claim, so work scheduled for one
        engagement can never be claimed for another.
        """
        require_graph_write_owner("claim_recon_todo")
        if not engagement_id or not owner:
            raise GraphMutationError("engagement_id and owner are required")
        lease_seconds = validate_lease_seconds(lease_seconds)

        gap_clause = ""
        values: list[Any] = [owner, lease_seconds, engagement_id]
        if gap_key is not None:
            gap_clause = "AND candidate.payload->>'coverage_gap_key' = %s"
            values.append(gap_key)

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"""
                UPDATE planner_todos AS t
                SET status = 'in_progress',
                    owner = %s,
                    started_at = NOW(),
                    claim_token = gen_random_uuid(),
                    {LEASE_GRANT_SQL},
                    attempts = t.attempts + 1,
                    updated_at = NOW()
                WHERE t.id = (
                    SELECT candidate.id
                    FROM planner_todos AS candidate
                    LEFT JOIN planner_frontier AS pf
                        ON pf.engagement_id = candidate.engagement_id
                       AND pf.node_id = candidate.exploration_node_id
                    WHERE candidate.engagement_id = %s
                      AND candidate.todo_type IN ('expand', 'verify')
                      AND candidate.payload ? 'coverage_gap_key'
                      {gap_clause}
                      AND {claimable_sql(
                          state_column="status",
                          open_states=("open",),
                          running_state="in_progress",
                          prefix="candidate.",
                      )}
                      AND (
                          candidate.depends_on IS NULL
                          OR EXISTS (
                              SELECT 1 FROM planner_todos AS prereq
                              WHERE prereq.id = candidate.depends_on
                                AND prereq.status = 'done'
                          )
                      )
                      AND NOT EXISTS (
                          SELECT 1
                          FROM planner_todo_dependencies AS dep_edge
                          JOIN planner_todos AS multi_prereq
                            ON multi_prereq.id = dep_edge.depends_on_todo_id
                          WHERE dep_edge.todo_id = candidate.id
                            AND multi_prereq.status <> 'done'
                      )
                    ORDER BY COALESCE(pf.priority, 0) DESC,
                             candidate.created_at ASC,
                             candidate.id ASC
                    FOR UPDATE OF candidate SKIP LOCKED
                    LIMIT 1
                )
                RETURNING t.*
                """,
                values,
            )
            row = cursor.fetchone()
            if row is None:
                return None
            todo = dict(row)
            cursor.execute(
                """
                UPDATE planner_frontier
                SET state = 'running'
                WHERE engagement_id = %s AND node_id = %s
                """,
                (engagement_id, todo["exploration_node_id"]),
            )
            cursor.execute(
                "UPDATE graph_nodes SET state = 'running', updated_at = NOW() WHERE id = %s",
                (todo["exploration_node_id"],),
            )
            return todo

    def heartbeat_recon_todo(
        self,
        engagement_id: str,
        todo_id: str,
        *,
        claim_token: str,
        lease_seconds: int = DEFAULT_TODO_LEASE_SECONDS,
    ) -> dict[str, Any]:
        """Renew a live claim's lease; a stale token or expired lease is CLAIM_LOST."""
        require_graph_write_owner("heartbeat_recon_todo")
        if not engagement_id or not todo_id or not claim_token:
            raise GraphMutationError(
                "engagement_id, todo_id and claim_token are required"
            )
        lease_seconds = validate_lease_seconds(lease_seconds)

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"""
                UPDATE planner_todos
                SET {LEASE_GRANT_SQL},
                    updated_at = NOW()
                WHERE id = %s AND engagement_id = %s
                  AND {live_claim_sql(
                      state_column="status", running_state="in_progress"
                  )}
                RETURNING *
                """,
                (lease_seconds, todo_id, engagement_id, str(claim_token)),
            )
            row = cursor.fetchone()
            if row is None:
                raise GraphClaimLostError(
                    f"CLAIM_LOST: todo {todo_id} is not leased to token {claim_token}"
                )
            return dict(row)

    def complete_recon_todo(
        self,
        engagement_id: str,
        todo_id: str,
        *,
        claim_token: str | None = None,
        asset_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Close a dispatched coverage-gap todo after its recon results were ingested.

        The todo reaches ``done``, its node concludes and its frontier row is
        removed, so no orphaned frontier entry is left behind. Assets the recon
        pass produced (plus, for an untested asset class, the class's discovered
        assets) are anchored to the node and marked ``covered`` for the scope, so
        recomputed coverage no longer reports them as untested.
        """
        require_graph_write_owner("complete_recon_todo")
        if not engagement_id or not todo_id:
            raise GraphMutationError("engagement_id and todo_id are required")

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT * FROM planner_todos
                WHERE id = %s AND engagement_id = %s
                FOR UPDATE
                """,
                (todo_id, engagement_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise GraphMutationError(
                    f"todo {todo_id} is not part of engagement {engagement_id}"
                )
            todo = dict(row)
            if todo["status"] not in (TodoStatus.OPEN, TodoStatus.IN_PROGRESS):
                raise GraphMutationError(
                    f"todo {todo_id} is {todo['status']}; only open/in_progress work can complete"
                )
            stored_token = todo.get("claim_token")
            if not claim_token_matches(stored_token, claim_token):
                raise GraphClaimLostError(
                    f"CLAIM_LOST: todo {todo_id} is not leased to token {claim_token}"
                )

            payload = todo.get("payload") or {}
            scope_id = payload.get("scope_id") or engagement_id
            node_id = todo["exploration_node_id"]
            covered_ids = {str(asset_id) for asset_id in (asset_ids or [])}
            if payload.get("gap_type") == "untested_asset_class" and payload.get(
                "asset_type"
            ):
                cursor.execute(
                    "SELECT id FROM graph_assets WHERE scope_id = %s AND asset_type = %s",
                    (scope_id, payload["asset_type"]),
                )
                covered_ids.update(str(found["id"]) for found in cursor.fetchall())

            covered_count = 0
            if node_id is not None:
                for asset_id in sorted(covered_ids):
                    # Anchoring through a scope-filtered SELECT means an asset
                    # id from another scope is never pulled into this scope.
                    cursor.execute(
                        """
                        INSERT INTO graph_anchors (node_id, asset_id, role)
                        SELECT %s, id, 'tested' FROM graph_assets
                        WHERE id = %s AND scope_id = %s
                        ON CONFLICT (node_id, asset_id, role) DO UPDATE SET
                            created_at = NOW()
                        RETURNING id
                        """,
                        (node_id, asset_id, scope_id),
                    )
                    anchor = cursor.fetchone()
                    if anchor is None:
                        continue
                    cursor.execute(
                        """
                        INSERT INTO graph_anchor_scopes
                            (anchor_id, scope_id, incorporated_by, coverage_state,
                             incorporated_at)
                        VALUES (%s, %s, %s, 'covered', NOW())
                        ON CONFLICT (anchor_id, scope_id) DO UPDATE SET
                            coverage_state = 'covered',
                            incorporated_by = COALESCE(
                                EXCLUDED.incorporated_by,
                                graph_anchor_scopes.incorporated_by
                            ),
                            incorporated_at = COALESCE(
                                graph_anchor_scopes.incorporated_at, NOW()
                            ),
                            updated_at = NOW()
                        """,
                        # incorporated_by is a UUID column; the todo owner is a
                        # worker identifier, so attribution stays on the todo.
                        (anchor["id"], scope_id, None),
                    )
                    covered_count += 1

                cursor.execute(
                    "UPDATE graph_nodes SET state = 'concluded', updated_at = NOW() WHERE id = %s",
                    (node_id,),
                )
                cursor.execute(
                    "DELETE FROM planner_frontier WHERE engagement_id = %s AND node_id = %s",
                    (engagement_id, node_id),
                )

            cursor.execute(
                f"""
                UPDATE planner_todos
                SET status = 'done',
                    completed_at = NOW(),
                    {LEASE_CLEAR_SQL},
                    updated_at = NOW()
                WHERE id = %s
                RETURNING *
                """,
                (todo_id,),
            )
            completed = dict(cursor.fetchone())
            completed["covered_asset_count"] = covered_count
            return completed

    def release_recon_todo(
        self,
        engagement_id: str,
        todo_id: str,
        *,
        claim_token: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any] | None:
        """Release a claimed todo back to the frontier after a dispatch failure."""
        require_graph_write_owner("release_recon_todo")
        if not engagement_id or not todo_id:
            raise GraphMutationError("engagement_id and todo_id are required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT claim_token FROM planner_todos
                WHERE id = %s AND engagement_id = %s
                FOR UPDATE
                """,
                (todo_id, engagement_id),
            )
            current = cursor.fetchone()
            if current is None:
                return None
            if not claim_token_matches(current["claim_token"], claim_token):
                raise GraphClaimLostError(
                    f"CLAIM_LOST: todo {todo_id} is not leased to token {claim_token}"
                )
            cursor.execute(
                f"""
                UPDATE planner_todos
                SET status = 'open',
                    owner = NULL,
                    started_at = NULL,
                    {LEASE_CLEAR_SQL},
                    updated_at = NOW()
                WHERE id = %s AND engagement_id = %s AND status = 'in_progress'
                RETURNING *
                """,
                (todo_id, engagement_id),
            )
            row = cursor.fetchone()
            if row is None:
                return None
            todo = dict(row)
            cursor.execute(
                "UPDATE graph_nodes SET state = 'open', updated_at = NOW() WHERE id = %s",
                (todo["exploration_node_id"],),
            )
            cursor.execute(
                """
                UPDATE planner_frontier
                SET state = 'open'
                WHERE engagement_id = %s AND node_id = %s
                """,
                (engagement_id, todo["exploration_node_id"]),
            )
            if reason:
                logger.warning(
                    "Released recon todo %s for engagement %s: %s",
                    todo_id,
                    engagement_id,
                    reason,
                )
            return todo

    # --- stage plans and todo orchestration (M2) ---

    def _stage_plan_with_items(
        self, cursor: Any, plan_row: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Return a stage plan row plus its plan items and dependency edges."""
        plan = dict(plan_row)
        cursor.execute(
            """
            SELECT * FROM planner_todos
            WHERE plan_id = %s
            ORDER BY priority DESC, item_key ASC, id ASC
            """,
            (plan["id"],),
        )
        rows = [dict(row) for row in cursor.fetchall()]
        deps = _fetch_todo_dependencies(cursor, [row["id"] for row in rows])
        plan["items"] = [_snapshot_todo(row, deps) for row in rows]
        return plan

    def _persist_stage_plan_items(
        self,
        cursor: Any,
        *,
        engagement_id: str,
        plan_id: str,
        items: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Insert one todo per plan item and its multi-dependency rows."""
        inserted: dict[str, dict[str, Any]] = {}
        for item in sorted(items, key=lambda value: value["item_key"]):
            cursor.execute(
                """
                INSERT INTO planner_todos
                    (engagement_id, todo_type, stage, phase, intent,
                     acceptance, targets, priority, plan_id, item_key,
                     payload, frontier_position, status, dedupe_key)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'open', %s)
                RETURNING *
                """,
                (
                    engagement_id,
                    item["todo_type"],
                    item["stage"],
                    item["phase"],
                    item["intent"],
                    Json(item["acceptance"]),
                    Json(item["targets"]),
                    item["priority"],
                    plan_id,
                    item["item_key"],
                    Json(item),
                    Json({}),
                    _stage_item_dedupe_key(item),
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError(
                    f"planner_todos insert for item {item['item_key']} returned no row"
                )
            inserted[item["item_key"]] = dict(row)

        for item in sorted(items, key=lambda value: value["item_key"]):
            todo = inserted[item["item_key"]]
            first_dep_id: Any = None
            for dep_key in item["depends_on"]:
                dep_todo = inserted.get(dep_key)
                if dep_todo is None:
                    raise GraphMutationError(
                        f"item {item['item_key']!r} depends on unknown item_key {dep_key!r}"
                    )
                cursor.execute(
                    """
                    INSERT INTO planner_todo_dependencies
                        (todo_id, depends_on_todo_id)
                    VALUES (%s, %s)
                    ON CONFLICT DO NOTHING
                    """,
                    (todo["id"], dep_todo["id"]),
                )
                if first_dep_id is None:
                    first_dep_id = dep_todo["id"]
            if first_dep_id is not None:
                cursor.execute(
                    """
                    UPDATE planner_todos
                    SET depends_on = %s
                    WHERE id = %s
                    RETURNING depends_on
                    """,
                    (first_dep_id, todo["id"]),
                )
                row = cursor.fetchone()
                if row is not None:
                    todo["depends_on"] = row["depends_on"]
        return [inserted[key] for key in sorted(inserted)]

    def record_stage_gate_event(
        self,
        engagement_id: str,
        stage: str,
        *,
        kind: str,
        phase: str | None = None,
        plan_id: str | None = None,
        snapshot_digest: str | None = None,
        detail: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append one stage_gate_events audit row through the dispatcher path."""
        require_graph_write_owner("record_stage_gate_event")
        if not engagement_id or not stage or not kind:
            raise GraphMutationError("engagement_id, stage and kind are required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            row = _insert_gate_event(
                cursor,
                engagement_id=engagement_id,
                stage=stage,
                phase=phase,
                plan_id=plan_id,
                kind=kind,
                snapshot_digest=snapshot_digest,
                detail=detail,
            )
            if row is None:
                raise GraphMutationError("stage gate event was not recorded")
            return row

    def find_stage_gate_events(
        self,
        engagement_id: str,
        *,
        stage: str | None = None,
        kind: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """Return gate events in chronological order for audit/tests."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        clauses = ["engagement_id = %s"]
        values: list[Any] = [engagement_id]
        if stage is not None:
            clauses.append("stage = %s")
            values.append(stage)
        if kind is not None:
            clauses.append("kind = %s")
            values.append(kind)
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"""
                SELECT * FROM stage_gate_events
                WHERE {' AND '.join(clauses)}
                ORDER BY created_at ASC, id ASC
                LIMIT %s
                """,
                values + [limit],
            )
            return [dict(row) for row in cursor.fetchall()]

    def fetch_todo_snapshot(
        self,
        engagement_id: str,
        stage: str,
        phase: str | None = None,
        *,
        history_limit: int = 200,
        open_limit: int = 500,
    ) -> dict[str, Any]:
        """Fetch the bounded stage snapshot with a canonical digest."""
        if not engagement_id or not stage:
            raise GraphMutationError("engagement_id and stage are required")
        if phase is not None:
            phase = str(phase).strip() or None
        managed = not isinstance(
            self._external_conn, psycopg2.extensions.connection
        )
        with self.db_operation(
            commit=managed, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            if managed and getattr(conn, "info", None) is not None:
                status = conn.info.transaction_status
                if status == psycopg2.extensions.TRANSACTION_STATUS_INERROR:
                    conn.rollback()
                elif status != psycopg2.extensions.TRANSACTION_STATUS_IDLE:
                    # Finish the checkout/session-SET transaction so SET
                    # TRANSACTION is the first command of the snapshot read.
                    conn.commit()
                cursor.execute(
                    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
                )
            cursor.execute(
                """
                SELECT * FROM stage_plans
                WHERE engagement_id = %s AND stage = %s
                  AND COALESCE(phase, '') = COALESCE(%s, '')
                  AND status = 'committed'
                ORDER BY revision DESC
                LIMIT 1
                """,
                (engagement_id, stage, phase),
            )
            plan_row = cursor.fetchone()
            plan = dict(plan_row) if plan_row else None

            items: list[dict[str, Any]] = []
            if plan is not None:
                cursor.execute(
                    """
                    SELECT * FROM planner_todos
                    WHERE plan_id = %s
                    ORDER BY priority DESC, item_key ASC, id ASC
                    """,
                    (plan["id"],),
                )
                item_rows = [dict(row) for row in cursor.fetchall()]
                deps = _fetch_todo_dependencies(
                    cursor, [row["id"] for row in item_rows]
                )
                items = [_snapshot_todo(row, deps) for row in item_rows]

            current_plan_id = plan["id"] if plan is not None else None
            other_clauses = [
                "engagement_id = %s",
                "status IN ('open', 'in_progress', 'blocked')",
            ]
            other_values: list[Any] = [engagement_id]
            if current_plan_id is not None:
                other_clauses.append("plan_id IS DISTINCT FROM %s")
                other_values.append(current_plan_id)
            cursor.execute(
                f"""
                SELECT * FROM planner_todos
                WHERE {' AND '.join(other_clauses)}
                ORDER BY created_at ASC, id ASC
                LIMIT %s
                """,
                other_values + [open_limit],
            )
            other_rows = [dict(row) for row in cursor.fetchall()]
            other_deps = _fetch_todo_dependencies(
                cursor, [row["id"] for row in other_rows]
            )
            other_open_todos = [_snapshot_todo(row, other_deps) for row in other_rows]

            cursor.execute(
                """
                SELECT * FROM planner_todos
                WHERE engagement_id = %s AND stage = %s
                  AND (status = 'done' OR outcome IS NOT NULL)
                ORDER BY COALESCE(completed_at, updated_at) DESC, id DESC
                LIMIT %s
                """,
                (engagement_id, stage, history_limit),
            )
            completed_history = []
            for history_row in cursor.fetchall():
                entry = dict(history_row)
                claim_token = entry.pop("claim_token", None)
                entry["has_claim_token"] = claim_token is not None
                completed_history.append(entry)

            cursor.execute(
                """
                SELECT target, target_url, authorized_scope
                FROM engagements
                WHERE id = %s
                """,
                (engagement_id,),
            )
            scope_row = cursor.fetchone()
            scope_map = dict(scope_row) if scope_row else None
            cursor.execute(
                """
                SELECT id, asset_type, canonical_key
                FROM graph_assets
                WHERE scope_id = %s
                ORDER BY asset_type, canonical_key
                LIMIT 1000
                """,
                (engagement_id,),
            )
            scope_assets = [dict(row) for row in cursor.fetchall()]
            scope_authority = {
                "target_url": scope_map.get("target_url") if scope_map else None,
                "target": scope_map.get("target") if scope_map else None,
                "authorized_scope": (
                    scope_map.get("authorized_scope") if scope_map else None
                ),
                "allowed_targets": _scope_allowed_targets(scope_map, scope_assets),
            }

            cursor.execute(
                """
                SELECT deadline_at,
                       llm_calls,
                       llm_failures,
                       llm_fallbacks,
                       llm_malformed,
                       input_tokens,
                       output_tokens,
                       cost_usd,
                       cost_known,
                       tool_calls,
                       request_count,
                       GREATEST(
                           0,
                           COALESCE(
                               FLOOR(EXTRACT(EPOCH FROM (deadline_at - NOW()))),
                               0
                           )
                       )::bigint AS remaining_seconds
                FROM engagement_budget_usage
                WHERE engagement_id = %s
                """,
                (engagement_id,),
            )
            budget_row = cursor.fetchone()
            budget_remaining = dict(budget_row) if budget_row else {
                "deadline_at": None,
                "llm_calls": 0,
                "llm_failures": 0,
                "llm_fallbacks": 0,
                "llm_malformed": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cost_usd": 0.0,
                "cost_known": True,
                "tool_calls": 0,
                "request_count": 0,
                "remaining_seconds": None,
            }

            body = {
                "engagement_id": engagement_id,
                "stage": stage,
                "phase": phase,
                "plan": plan,
                "items": items,
                "other_open_todos": other_open_todos,
                "completed_history": completed_history,
                "scope_authority": scope_authority,
                "budget_remaining": budget_remaining,
            }
            snapshot = dict(body)
            snapshot["snapshot_digest"] = _sha256_canonical(body)
            return snapshot

    def find_stage_plan_items(self, plan_id: str) -> list[dict[str, Any]]:
        """Return plan todos with dependency edges for a plan revision."""
        if not plan_id:
            raise GraphMutationError("plan_id is required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT * FROM planner_todos
                WHERE plan_id = %s
                ORDER BY priority DESC, item_key ASC, id ASC
                """,
                (plan_id,),
            )
            rows = [dict(row) for row in cursor.fetchall()]
            deps = _fetch_todo_dependencies(cursor, [row["id"] for row in rows])
            return [_snapshot_todo(row, deps) for row in rows]

    def begin_stage_plan(
        self,
        engagement_id: str,
        stage: str,
        phase: str | None = None,
        *,
        author: str = "llm",
        model: str | None = None,
        prompt_digest: str | None = None,
        parent_plan_id: str | None = None,
        replan_reason: str | None = None,
        plan_summary: str = "",
        validation_errors: Iterable[Any] | None = None,
    ) -> dict[str, Any]:
        """Open a draft stage-plan revision for later atomic commit."""
        require_graph_write_owner("begin_stage_plan")
        if not engagement_id or not stage:
            raise GraphMutationError("engagement_id and stage are required")
        stage = str(stage).strip()
        if not stage:
            raise GraphMutationError("engagement_id and stage are required")
        if phase is not None:
            phase = str(phase).strip() or None
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            lock_key = f"{engagement_id}|{stage}|{phase or ''}"
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))",
                ("argus_stage_plan", lock_key),
            )
            cursor.execute(
                """
                SELECT COALESCE(MAX(revision), 0) + 1 AS next_revision
                FROM stage_plans
                WHERE engagement_id = %s AND stage = %s
                  AND COALESCE(phase, '') = COALESCE(%s, '')
                """,
                (engagement_id, stage, phase),
            )
            revision = int(cursor.fetchone()["next_revision"])
            cursor.execute(
                """
                INSERT INTO stage_plans
                    (engagement_id, stage, phase, revision, status, plan_summary,
                     author, model, prompt_digest, parent_plan_id, replan_reason,
                     validation_errors)
                VALUES (%s, %s, %s, %s, 'draft', %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    engagement_id,
                    stage,
                    phase,
                    revision,
                    plan_summary,
                    author or "llm",
                    model,
                    prompt_digest,
                    parent_plan_id,
                    replan_reason,
                    Json(list(validation_errors or [])),
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("stage_plans draft insert did not return a row")
            return dict(row)

    def commit_stage_plan(
        self,
        engagement_id: str | None = None,
        stage: str | None = None,
        items: Any = None,
        *,
        plan_id: str | None = None,
        phase: str | None = None,
        plan_digest: str | None = None,
        plan_summary: str = "",
        author: str = "llm",
        model: str | None = None,
        prompt_digest: str | None = None,
        parent_plan_id: str | None = None,
        replan_reason: str | None = None,
        validation_errors: Iterable[Any] | None = None,
        snapshot_digest: str | None = None,
    ) -> dict[str, Any]:
        """Atomically commit a plan revision, its todos and dependency rows."""
        require_graph_write_owner("commit_stage_plan")

        summary = plan_summary
        raw_items = items
        if raw_items is not None and hasattr(raw_items, "items") and hasattr(
            raw_items, "plan_summary"
        ) and not isinstance(raw_items, (Mapping, str, bytes, list, tuple)):
            if not summary:
                summary = _normalize_ws(getattr(raw_items, "plan_summary", ""))
            raw_items = list(raw_items.items)
        elif isinstance(raw_items, Mapping) and "items" in raw_items:
            if not summary:
                summary = _normalize_ws(raw_items.get("plan_summary"))
            raw_items = raw_items.get("items")
        if raw_items is None:
            raw_items = []
        if isinstance(raw_items, (Mapping, str, bytes)):
            raise GraphMutationError("stage plan items must be an array")
        try:
            raw_items = list(raw_items)
        except TypeError as exc:
            raise GraphMutationError("stage plan items must be iterable") from exc

        if plan_id is None and stage is not None and _looks_like_uuid(stage):
            plan_id = stage
            stage = None
        if (
            plan_id is None
            and stage is None
            and engagement_id is not None
            and _looks_like_uuid(engagement_id)
            and (items is not None or raw_items == [])
        ):
            # Support commit_stage_plan(plan_id, items=...) as a convenience.
            plan_id = str(engagement_id)
            engagement_id = None

        deferred = bool(plan_id)
        normalized_items: list[dict[str, Any]] | None = None
        effective_digest = str(plan_digest).strip() if plan_digest else ""
        phase_effective = phase
        if not deferred:
            if not engagement_id or not stage:
                raise GraphMutationError("engagement_id and stage are required")
            engagement_id = str(engagement_id).strip()
            stage = str(stage).strip()
            if not engagement_id or not stage:
                raise GraphMutationError("engagement_id and stage are required")
            if phase_effective is not None:
                phase_effective = str(phase_effective).strip() or None
            normalized_items = _normalize_plan_items(
                raw_items, stage=stage, phase=phase_effective
            )
            if not effective_digest:
                effective_digest = _stage_plan_digest(normalized_items)

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            draft_row: dict[str, Any] | None = None
            if plan_id is not None:
                cursor.execute(
                    "SELECT * FROM stage_plans WHERE id = %s FOR UPDATE",
                    (plan_id,),
                )
                draft_row_raw = cursor.fetchone()
                if draft_row_raw is None:
                    raise GraphMutationError(f"stage plan {plan_id} not found")
                draft_row = dict(draft_row_raw)
                if engagement_id is not None and str(engagement_id) != str(
                    draft_row["engagement_id"]
                ):
                    raise GraphMutationError(
                        f"stage plan {plan_id} does not belong to engagement {engagement_id}"
                    )
                if stage is not None and str(stage).strip() != str(draft_row["stage"]):
                    raise GraphMutationError(
                        f"stage plan {plan_id} does not match stage {stage}"
                    )
                if phase_effective is not None and (
                    str(phase_effective).strip() or None
                ) != draft_row["phase"]:
                    raise GraphMutationError(
                        f"stage plan {plan_id} does not match phase {phase_effective}"
                    )
                if draft_row["status"] == StagePlanStatus.COMMITTED:
                    return self._stage_plan_with_items(cursor, draft_row)
                if draft_row["status"] != StagePlanStatus.DRAFT:
                    raise GraphMutationError(
                        f"stage plan {plan_id} is {draft_row['status']}; only draft plans can commit"
                    )
                engagement_id = str(draft_row["engagement_id"])
                stage = str(draft_row["stage"])
                phase_effective = draft_row["phase"]
                if normalized_items is None:
                    normalized_items = _normalize_plan_items(
                        raw_items, stage=stage, phase=phase_effective
                    )
                    if not effective_digest:
                        effective_digest = _stage_plan_digest(normalized_items)

            if engagement_id is None or stage is None:
                raise GraphMutationError("engagement_id and stage are required")
            assert normalized_items is not None

            lock_key = f"{engagement_id}|{stage}|{phase_effective or ''}"
            cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s), hashtext(%s))",
                ("argus_stage_plan", lock_key),
            )
            cursor.execute(
                """
                SELECT * FROM stage_plans
                WHERE engagement_id = %s AND stage = %s
                  AND COALESCE(phase, '') = COALESCE(%s, '')
                  AND status = 'committed'
                ORDER BY revision DESC
                LIMIT 1
                FOR UPDATE
                """,
                (engagement_id, stage, phase_effective),
            )
            existing_raw = cursor.fetchone()
            existing = dict(existing_raw) if existing_raw else None
            if existing is not None and (
                str(existing.get("plan_digest") or "") == effective_digest
            ):
                return self._stage_plan_with_items(cursor, existing)

            replan_effective = replan_reason
            parent_effective = parent_plan_id
            author_effective = author or "llm"
            if draft_row is not None:
                if replan_effective is None:
                    replan_effective = draft_row.get("replan_reason")
                if parent_effective is None:
                    parent_effective = draft_row.get("parent_plan_id")
                if not summary:
                    summary = draft_row.get("plan_summary") or ""
                if model is None:
                    model = draft_row.get("model")
                if prompt_digest is None:
                    prompt_digest = draft_row.get("prompt_digest")
                if author == "llm" and draft_row.get("author"):
                    author_effective = draft_row["author"]
            if parent_effective is None and existing is not None:
                # A new revision always points at the committed revision it
                # replaces, even when the caller did not supply a replan
                # reason.
                parent_effective = existing["id"]

            parent_plan_row: dict[str, Any] | None = None
            if parent_effective is not None:
                if draft_row is not None and str(parent_effective) == str(
                    draft_row["id"]
                ):
                    raise GraphMutationError(
                        "stage plan cannot be its own parent"
                    )
                if existing is not None and str(parent_effective) == str(
                    existing["id"]
                ):
                    parent_plan_row = existing
                else:
                    cursor.execute(
                        """
                        SELECT * FROM stage_plans
                        WHERE id = %s AND engagement_id = %s
                        FOR UPDATE
                        """,
                        (parent_effective, engagement_id),
                    )
                    parent_raw = cursor.fetchone()
                    if parent_raw is None:
                        raise GraphMutationError(
                            f"parent plan {parent_effective} is not part of engagement {engagement_id}"
                        )
                    parent_plan_row = dict(parent_raw)
                    if parent_plan_row["status"] not in (
                        StagePlanStatus.COMMITTED,
                        StagePlanStatus.SUPERSEDED,
                    ):
                        raise GraphMutationError(
                            f"parent plan {parent_effective} is {parent_plan_row['status']}; "
                            "only committed or superseded plans can be replaced"
                        )

            if existing is not None:
                cursor.execute(
                    """
                    UPDATE stage_plans
                    SET status = 'superseded', superseded_at = NOW()
                    WHERE id = %s
                    """,
                    (existing["id"],),
                )

            if draft_row is not None:
                cursor.execute(
                    """
                    UPDATE stage_plans
                    SET engagement_id = %s, stage = %s, phase = %s,
                        status = 'committed', plan_digest = %s, plan_summary = %s,
                        author = %s, model = %s, prompt_digest = %s,
                        parent_plan_id = %s, replan_reason = %s,
                        validation_errors = %s, committed_at = NOW(),
                        superseded_at = NULL
                    WHERE id = %s
                    RETURNING *
                    """,
                    (
                        engagement_id,
                        stage,
                        phase_effective,
                        effective_digest,
                        summary,
                        author_effective,
                        model,
                        prompt_digest,
                        parent_effective,
                        replan_effective,
                        Json(list(validation_errors or [])),
                        draft_row["id"],
                    ),
                )
            else:
                cursor.execute(
                    """
                    SELECT COALESCE(MAX(revision), 0) + 1 AS next_revision
                    FROM stage_plans
                    WHERE engagement_id = %s AND stage = %s
                      AND COALESCE(phase, '') = COALESCE(%s, '')
                    """,
                    (engagement_id, stage, phase_effective),
                )
                revision = int(cursor.fetchone()["next_revision"])
                cursor.execute(
                    """
                    INSERT INTO stage_plans
                        (engagement_id, stage, phase, revision, status,
                         plan_digest, plan_summary, author, model, prompt_digest,
                         parent_plan_id, replan_reason, validation_errors,
                         committed_at)
                    VALUES (%s, %s, %s, %s, 'committed', %s, %s, %s, %s, %s,
                            %s, %s, %s, NOW())
                    RETURNING *
                    """,
                    (
                        engagement_id,
                        stage,
                        phase_effective,
                        revision,
                        effective_digest,
                        summary,
                        author_effective,
                        model,
                        prompt_digest,
                        parent_effective,
                        replan_effective,
                        Json(list(validation_errors or [])),
                    ),
                )
            new_plan_raw = cursor.fetchone()
            if new_plan_raw is None:
                raise RuntimeError("stage_plans commit did not return a row")
            new_plan = dict(new_plan_raw)
            new_plan_id = new_plan["id"]

            superseded_todo_ids: list[str] = []
            superseded_plan_ids: list[str] = []
            if existing is not None:
                cursor.execute(
                    f"""
                    UPDATE planner_todos
                    SET status = 'superseded',
                        superseded_by = %s,
                        superseded_reason = %s,
                        {LEASE_CLEAR_SQL},
                        updated_at = NOW()
                    WHERE plan_id = %s AND status IN ('open', 'in_progress')
                    RETURNING id
                    """,
                    (new_plan_id, replan_effective, existing["id"]),
                )
                superseded_todo_ids.extend(
                    str(row["id"]) for row in cursor.fetchall()
                )
                superseded_plan_ids.append(str(existing["id"]))

            if parent_plan_row is not None and (
                existing is None
                or str(parent_plan_row["id"]) != str(existing["id"])
            ):
                if parent_plan_row["status"] == StagePlanStatus.COMMITTED:
                    cursor.execute(
                        """
                        UPDATE stage_plans
                        SET status = 'superseded', superseded_at = NOW()
                        WHERE id = %s
                        """,
                        (parent_plan_row["id"],),
                    )
                cursor.execute(
                    f"""
                    UPDATE planner_todos
                    SET status = 'superseded',
                        superseded_by = %s,
                        superseded_reason = %s,
                        {LEASE_CLEAR_SQL},
                        updated_at = NOW()
                    WHERE plan_id = %s AND status IN ('open', 'in_progress')
                    RETURNING id
                    """,
                    (new_plan_id, replan_effective, parent_plan_row["id"]),
                )
                superseded_todo_ids.extend(
                    str(row["id"]) for row in cursor.fetchall()
                )
                superseded_plan_ids.append(str(parent_plan_row["id"]))

            inserted = self._persist_stage_plan_items(
                cursor,
                engagement_id=engagement_id,
                plan_id=str(new_plan_id),
                items=normalized_items,
            )
            normalized_by_key = {
                item["item_key"]: item for item in normalized_items
            }
            for inserted_item in inserted:
                inserted_item["depends_on_item_keys"] = list(
                    normalized_by_key[inserted_item["item_key"]]["depends_on"]
                )
            _insert_gate_event(
                cursor,
                engagement_id=engagement_id,
                stage=stage,
                phase=phase_effective,
                plan_id=str(new_plan_id),
                kind="plan_committed",
                snapshot_digest=snapshot_digest,
                detail={
                    "plan_id": str(new_plan_id),
                    "revision": new_plan["revision"],
                    "plan_digest": effective_digest,
                    "item_count": len(inserted),
                    "parent_plan_id": (
                        str(parent_effective) if parent_effective else None
                    ),
                    "replan_reason": replan_effective,
                    "superseded_plan_ids": superseded_plan_ids,
                    "superseded_todo_ids": superseded_todo_ids,
                },
            )
            new_plan["items"] = inserted
            return new_plan

    def claim_todo(
        self,
        engagement_id: str,
        todo_id: str | None = None,
        owner: str | None = None,
        *,
        item_key: str | None = None,
        stage: str | None = None,
        phase: str | None = None,
        plan_id: str | None = None,
        lease_seconds: int = DEFAULT_TODO_LEASE_SECONDS,
        snapshot_digest: str | None = None,
    ) -> dict[str, Any] | None:
        """Claim a ready stage todo with a fencing token and lease."""
        require_graph_write_owner("claim_todo")
        explicit = bool(todo_id or item_key)
        if not engagement_id or not owner:
            raise GraphMutationError("engagement_id and owner are required")
        if not explicit and not (stage or plan_id):
            raise GraphMutationError(
                "todo_id, item_key, stage or plan_id is required to claim work"
            )
        lease_seconds = validate_lease_seconds(lease_seconds)

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            if not explicit:
                values: list[Any] = [owner, lease_seconds, engagement_id]
                filters: list[str] = []
                if plan_id is not None:
                    filters.append("AND candidate.plan_id = %s")
                    values.append(plan_id)
                if stage is not None:
                    filters.append("AND candidate.stage = %s")
                    values.append(stage)
                if phase is not None:
                    filters.append(
                        "AND COALESCE(candidate.phase, '') = COALESCE(%s, '')"
                    )
                    values.append(phase)
                cursor.execute(
                    f"""
                    UPDATE planner_todos AS t
                    SET status = 'in_progress',
                        owner = %s,
                        started_at = COALESCE(t.started_at, NOW()),
                        claim_token = gen_random_uuid(),
                        {LEASE_GRANT_SQL},
                        attempts = t.attempts + 1,
                        updated_at = NOW()
                    WHERE t.id = (
                        SELECT candidate.id
                        FROM planner_todos AS candidate
                        LEFT JOIN planner_frontier AS pf
                            ON pf.engagement_id = candidate.engagement_id
                           AND pf.node_id = candidate.exploration_node_id
                        WHERE candidate.engagement_id = %s
                          AND (
                              candidate.plan_id IS NULL
                              OR EXISTS (
                                  SELECT 1 FROM stage_plans AS sp
                                  WHERE sp.id = candidate.plan_id
                                    AND sp.status = 'committed'
                              )
                          )
                          {' '.join(filters)}
                          AND {claimable_sql(
                              state_column="status",
                              open_states=("open",),
                              running_state="in_progress",
                              prefix="candidate.",
                          )}
                          AND NOT EXISTS (
                              SELECT 1
                              FROM planner_todo_dependencies AS d
                              JOIN planner_todos AS prereq
                                ON prereq.id = d.depends_on_todo_id
                              WHERE d.todo_id = candidate.id
                                AND prereq.status <> 'done'
                          )
                          AND (
                              candidate.depends_on IS NULL
                              OR EXISTS (
                                  SELECT 1 FROM planner_todos AS prereq
                                  WHERE prereq.id = candidate.depends_on
                                    AND prereq.status = 'done'
                              )
                          )
                        ORDER BY COALESCE(pf.priority, 0) DESC,
                                 candidate.priority DESC,
                                 candidate.created_at ASC,
                                 candidate.id ASC
                        FOR UPDATE OF candidate SKIP LOCKED
                        LIMIT 1
                    )
                    RETURNING t.*
                    """,
                    values,
                )
                row = cursor.fetchone()
                if row is None:
                    return None
                claimed = dict(row)
            else:
                if todo_id is None:
                    clauses = [
                        "t.engagement_id = %s",
                        "t.item_key = %s",
                        "(t.plan_id IS NULL OR sp.status = 'committed')",
                    ]
                    lookup_values: list[Any] = [engagement_id, item_key]
                    if plan_id is not None:
                        clauses.append("t.plan_id = %s")
                        lookup_values.append(plan_id)
                    if stage is not None:
                        clauses.append("t.stage = %s")
                        lookup_values.append(stage)
                    if phase is not None:
                        clauses.append(
                            "COALESCE(t.phase, '') = COALESCE(%s, '')"
                        )
                        lookup_values.append(phase)
                    cursor.execute(
                        f"""
                        SELECT t.id
                        FROM planner_todos AS t
                        LEFT JOIN stage_plans AS sp ON sp.id = t.plan_id
                        WHERE {' AND '.join(clauses)}
                        ORDER BY t.priority DESC, t.created_at ASC
                        LIMIT 1
                        """,
                        lookup_values,
                    )
                    found = cursor.fetchone()
                    if found is None:
                        raise GraphMutationError(
                            f"todo item_key {item_key!r} was not found for engagement {engagement_id}"
                        )
                    todo_id = str(found["id"])

                cursor.execute(
                    """
                    SELECT *, (
                        status = 'open'
                        OR (
                            status = 'in_progress'
                            AND (
                                lease_expires_at IS NULL
                                OR lease_expires_at < NOW()
                            )
                        )
                    ) AS is_claimable
                    FROM planner_todos
                    WHERE id = %s AND engagement_id = %s
                    FOR UPDATE
                    """,
                    (todo_id, engagement_id),
                )
                row = cursor.fetchone()
                if row is None:
                    raise GraphMutationError(
                        f"todo {todo_id} is not part of engagement {engagement_id}"
                    )
                todo = dict(row)
                if not todo.pop("is_claimable", False):
                    raise GraphMutationError(
                        f"todo {todo_id} is not claimable (status={todo.get('status')})"
                    )
                if todo.get("plan_id"):
                    cursor.execute(
                        "SELECT status FROM stage_plans WHERE id = %s",
                        (todo["plan_id"],),
                    )
                    plan_row = cursor.fetchone()
                    if plan_row is None or plan_row["status"] != StagePlanStatus.COMMITTED:
                        raise GraphMutationError(
                            f"todo {todo_id} belongs to a stage plan that is not committed"
                        )
                dependency_error = _dependency_claim_error(todo, cursor)
                if dependency_error is not None:
                    raise GraphMutationError(
                        f"todo {todo_id} is not ready: {dependency_error}"
                    )
                cursor.execute(
                    f"""
                    UPDATE planner_todos
                    SET status = 'in_progress',
                        owner = %s,
                        started_at = COALESCE(started_at, NOW()),
                        claim_token = gen_random_uuid(),
                        {LEASE_GRANT_SQL},
                        attempts = attempts + 1,
                        updated_at = NOW()
                    WHERE id = %s
                    RETURNING *
                    """,
                    (owner, lease_seconds, todo_id),
                )
                claimed = dict(cursor.fetchone())

            node_id = claimed.get("exploration_node_id")
            if node_id is not None:
                cursor.execute(
                    """
                    UPDATE planner_frontier
                    SET state = 'running'
                    WHERE engagement_id = %s AND node_id = %s
                    """,
                    (engagement_id, node_id),
                )
                cursor.execute(
                    """
                    UPDATE graph_nodes
                    SET state = 'running', updated_at = NOW()
                    WHERE id = %s
                    """,
                    (node_id,),
                )
            _insert_gate_event(
                cursor,
                engagement_id=engagement_id,
                stage=claimed.get("stage"),
                phase=claimed.get("phase"),
                plan_id=claimed.get("plan_id"),
                kind="item_claimed",
                snapshot_digest=snapshot_digest,
                detail={
                    "todo_id": str(claimed["id"]),
                    "item_key": claimed.get("item_key"),
                    "owner": owner,
                    "attempt": claimed.get("attempts"),
                    "plan_id": (
                        str(claimed["plan_id"])
                        if claimed.get("plan_id")
                        else None
                    ),
                },
            )
            return claimed

    def heartbeat_todo(
        self,
        engagement_id: str,
        todo_id: str,
        *,
        claim_token: str,
        lease_seconds: int = DEFAULT_TODO_LEASE_SECONDS,
    ) -> dict[str, Any]:
        """Renew a live todo claim; stale tokens or expired leases raise CLAIM_LOST."""
        require_graph_write_owner("heartbeat_todo")
        if not engagement_id or not todo_id or not claim_token:
            raise GraphMutationError(
                "engagement_id, todo_id and claim_token are required"
            )
        lease_seconds = validate_lease_seconds(lease_seconds)
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"""
                UPDATE planner_todos
                SET {LEASE_GRANT_SQL},
                    updated_at = NOW()
                WHERE id = %s AND engagement_id = %s
                  AND {live_claim_sql(
                      state_column="status", running_state="in_progress"
                  )}
                RETURNING *
                """,
                (lease_seconds, todo_id, engagement_id, str(claim_token)),
            )
            row = cursor.fetchone()
            if row is None:
                raise GraphClaimLostError(
                    f"CLAIM_LOST: todo {todo_id} is not leased to token {claim_token}"
                )
            return dict(row)

    def complete_todo(
        self,
        engagement_id: str,
        todo_id: str | None = None,
        *,
        claim_token: str | None = None,
        outcome: str = TodoOutcome.DONE,
        evidence_refs: Iterable[Any] | str | None = None,
        item_key: str | None = None,
        stage: str | None = None,
        phase: str | None = None,
        plan_id: str | None = None,
        snapshot_digest: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Complete a claimed todo with evidence (or failed/blocked outcome)."""
        require_graph_write_owner("complete_todo")
        if not engagement_id or not (todo_id or item_key):
            raise GraphMutationError(
                "engagement_id and todo_id or item_key are required"
            )
        if not isinstance(outcome, str) or outcome.strip().lower() not in {
            TodoOutcome.DONE,
            TodoOutcome.FAILED,
            TodoOutcome.BLOCKED,
        }:
            raise GraphMutationError(
                "outcome must be one of done, failed or blocked"
            )
        outcome_value = outcome.strip().lower()
        if evidence_refs is None:
            refs: list[Any] = []
        elif isinstance(evidence_refs, str):
            refs = [evidence_refs]
        elif isinstance(evidence_refs, (list, tuple)):
            refs = list(evidence_refs)
        else:
            raise GraphMutationError("evidence_refs must be an array")
        cleaned_refs: list[Any] = []
        for ref in refs:
            if isinstance(ref, str):
                cleaned = ref.strip()
                if not cleaned:
                    raise GraphMutationError(
                        "evidence_refs entries must be non-empty"
                    )
                cleaned_refs.append(cleaned)
            elif isinstance(ref, Mapping) and ref:
                cleaned_refs.append(dict(ref))
            else:
                raise GraphMutationError(
                    "evidence_refs entries must be non-empty strings or objects"
                )

        gap_message: str | None = None
        gap_payload: dict[str, Any] | None = None
        completed_row: dict[str, Any] | None = None
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            if todo_id is None:
                clauses = [
                    "t.engagement_id = %s",
                    "t.item_key = %s",
                    "(t.plan_id IS NULL OR sp.status = 'committed')",
                    "t.status IN ('open', 'in_progress', 'superseded', 'done', 'blocked')",
                ]
                lookup_values: list[Any] = [engagement_id, item_key]
                if plan_id is not None:
                    clauses.append("t.plan_id = %s")
                    lookup_values.append(plan_id)
                if stage is not None:
                    clauses.append("t.stage = %s")
                    lookup_values.append(stage)
                if phase is not None:
                    clauses.append("COALESCE(t.phase, '') = COALESCE(%s, '')")
                    lookup_values.append(phase)
                cursor.execute(
                    f"""
                    SELECT t.id
                    FROM planner_todos AS t
                    LEFT JOIN stage_plans AS sp ON sp.id = t.plan_id
                    WHERE {' AND '.join(clauses)}
                    ORDER BY t.created_at DESC
                    LIMIT 1
                    """,
                    lookup_values,
                )
                found = cursor.fetchone()
                if found is None:
                    raise GraphMutationError(
                        f"todo item_key {item_key!r} was not found for engagement {engagement_id}"
                    )
                todo_id = str(found["id"])

            cursor.execute(
                """
                SELECT * FROM planner_todos
                WHERE id = %s AND engagement_id = %s
                FOR UPDATE
                """,
                (todo_id, engagement_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise GraphMutationError(
                    f"todo {todo_id} is not part of engagement {engagement_id}"
                )
            todo = dict(row)
            if todo.get("status") not in (TodoStatus.OPEN, TodoStatus.IN_PROGRESS):
                raise GraphMutationError(
                    f"todo {todo_id} is {todo.get('status')}; only open/in_progress work can complete"
                )
            is_plan_item = todo.get("plan_id") is not None
            if is_plan_item and todo.get("status") != TodoStatus.IN_PROGRESS:
                raise GraphMutationError(
                    f"todo {todo_id} must be claimed before completion"
                )
            if is_plan_item and not todo.get("claim_token"):
                raise GraphClaimLostError(
                    f"CLAIM_LOST: todo {todo_id} has no live claim token"
                )
            if not claim_token_matches(todo.get("claim_token"), claim_token):
                raise GraphClaimLostError(
                    f"CLAIM_LOST: todo {todo_id} is not leased to token {claim_token}"
                )

            new_status = TodoStatus.BLOCKED
            if outcome_value == TodoOutcome.DONE:
                acceptance_raw = todo.get("acceptance") or []
                if not isinstance(acceptance_raw, (list, tuple)):
                    acceptance_raw = [acceptance_raw]
                acceptance = list(acceptance_raw)
                distinct_refs = {_canonical_json(ref) for ref in cleaned_refs}
                missing = 0
                message: str | None = None
                if not cleaned_refs:
                    missing = max(len(acceptance), 1)
                    message = (
                        f"todo {todo_id} cannot complete done without evidence_refs; "
                        "todo remains in_progress"
                    )
                elif acceptance and len(distinct_refs) < len(acceptance):
                    missing = len(acceptance) - len(distinct_refs)
                    message = (
                        f"todo {todo_id} done requires evidence for every "
                        f"acceptance criterion: {len(distinct_refs)} evidence "
                        f"ref(s) for {len(acceptance)} criteria ({missing} missing); "
                        "todo remains in_progress"
                    )
                if message is not None:
                    gap_message = message
                    gap_payload = {
                        "message": message,
                        "todo_id": str(todo_id),
                        "item_key": todo.get("item_key"),
                        "plan_id": (
                            str(todo["plan_id"]) if todo.get("plan_id") else None
                        ),
                        "acceptance": _json_safe(acceptance),
                        "acceptance_count": len(acceptance),
                        "evidence_refs": _json_safe(cleaned_refs),
                        "evidence_ref_count": len(distinct_refs),
                        "missing_evidence_count": missing,
                    }
                    cursor.execute(
                        """
                        UPDATE planner_todos
                        SET evidence_gap = %s, updated_at = NOW()
                        WHERE id = %s
                        """,
                        (Json(gap_payload), todo_id),
                    )
                else:
                    new_status = TodoStatus.DONE

            if gap_message is None:
                cursor.execute(
                    f"""
                    UPDATE planner_todos
                    SET status = %s,
                        outcome = %s,
                        outcome_reason = %s,
                        evidence_refs = %s,
                        evidence_gap = NULL,
                        completed_at = COALESCE(completed_at, NOW()),
                        {LEASE_CLEAR_SQL},
                        updated_at = NOW()
                    WHERE id = %s
                    RETURNING *
                    """,
                    (
                        new_status,
                        outcome_value,
                        reason,
                        Json(cleaned_refs),
                        todo_id,
                    ),
                )
                updated = dict(cursor.fetchone())
                _insert_gate_event(
                    cursor,
                    engagement_id=engagement_id,
                    stage=todo.get("stage"),
                    phase=todo.get("phase"),
                    plan_id=todo.get("plan_id"),
                    kind="item_completed",
                    snapshot_digest=snapshot_digest,
                    detail={
                        "todo_id": str(updated["id"]),
                        "item_key": updated.get("item_key"),
                        "outcome": outcome_value,
                        "evidence_refs": _json_safe(cleaned_refs),
                        "reason": reason,
                        "owner": updated.get("owner"),
                        "attempt": updated.get("attempts"),
                    },
                )
                completed_row = updated
        if gap_message is not None:
            raise GraphMutationError(gap_message)
        if completed_row is None:
            raise RuntimeError("todo completion did not produce a row")
        return completed_row

    def supersede_open_todos(
        self,
        engagement_id: str,
        stage: str | None = None,
        phase: str | None = None,
        superseded_by: str | None = None,
        *,
        plan_id: str | None = None,
        reason: str | None = None,
        snapshot_digest: str | None = None,
    ) -> list[dict[str, Any]]:
        """Archive open/in_progress todos as superseded without deleting them."""
        require_graph_write_owner("supersede_open_todos")
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        if superseded_by is None and stage is not None and _looks_like_uuid(stage):
            superseded_by = stage
            stage = None
        elif superseded_by is None and phase is not None and _looks_like_uuid(phase):
            superseded_by = phase
            phase = None
        if not superseded_by:
            raise GraphMutationError("superseded_by plan id is required")
        clauses = ["engagement_id = %s", "status IN ('open', 'in_progress')"]
        values: list[Any] = [superseded_by, reason, engagement_id]
        if plan_id is not None:
            clauses.append("plan_id = %s")
            values.append(plan_id)
        if stage is not None:
            clauses.append("stage = %s")
            values.append(stage)
        if phase is not None:
            clauses.append("COALESCE(phase, '') = %s")
            values.append(str(phase).strip())
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"""
                UPDATE planner_todos
                SET status = 'superseded',
                    superseded_by = %s,
                    superseded_reason = %s,
                    {LEASE_CLEAR_SQL},
                    updated_at = NOW()
                WHERE {' AND '.join(clauses)}
                RETURNING *
                """,
                values,
            )
            rows = [dict(row) for row in cursor.fetchall()]
        rows.sort(key=lambda row: (str(row.get("created_at")), str(row.get("id"))))
        return rows

    # --- planner turns and typed intent proposals (A3) ---

    def begin_planner_turn(
        self,
        engagement_id: str,
        *,
        trigger: str = "outbox",
        planner_mode: str | None = None,
    ) -> dict[str, Any]:
        """Record the start of one planning turn; returns the turn row."""
        require_graph_write_owner("begin_planner_turn")
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO planner_turns
                    (engagement_id, trigger, status, planner_mode)
                VALUES (%s, %s, 'running', %s)
                RETURNING *
                """,
                (engagement_id, trigger, planner_mode),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("planner_turns insert did not return a row")
            return dict(row)

    def consume_planner_events(
        self,
        engagement_id: str,
        turn_id: str,
        *,
        scope_type: str = "graph",
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        """
        Claim every queued outbox event for an engagement into one planning turn.

        The whole burst is consumed atomically (debounce/coalesce): one turn sees
        all queued rows and each row records the turn that consumed it. Events
        that arrive after this call wait for the next turn, and a later loop pass
        finds any wake that happened while no consumer was running.
        """
        require_graph_write_owner("consume_planner_events")
        if not engagement_id or not turn_id:
            raise GraphMutationError("engagement_id and turn_id are required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                UPDATE graph_outbox
                SET status = 'dequeued',
                    dequeued_at = NOW(),
                    attempts = attempts + 1,
                    planner_turn_id = %s,
                    updated_at = NOW()
                WHERE id IN (
                    SELECT id FROM graph_outbox
                    WHERE scope_type = %s AND scope_id = %s AND status = 'queued'
                    ORDER BY created_at ASC
                    LIMIT %s
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING *
                """,
                (turn_id, scope_type, engagement_id, limit),
            )
            return [dict(row) for row in cursor.fetchall()]

    def complete_planner_turn(
        self,
        turn_id: str,
        *,
        events_consumed: int,
        proposals_received: int,
        intents_created: int,
        duplicates_suppressed: int,
        planner_mode: str | None = None,
        proposals: Any | None = None,
        shadow_comparison: Any | None = None,
        planner_kind: str | None = None,
        model_provider: str | None = None,
        model_name: str | None = None,
        fallback_reason: str | None = None,
        failure_class: str | None = None,
        latency_ms: int | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        cost_usd: float | None = None,
        decision_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Mark a planning turn completed with its counts and planner telemetry."""
        require_graph_write_owner("complete_planner_turn")
        if not turn_id:
            raise GraphMutationError("turn_id is required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                UPDATE planner_turns
                SET status = 'completed',
                    events_consumed = %s,
                    proposals_received = %s,
                    intents_created = %s,
                    duplicates_suppressed = %s,
                    planner_mode = COALESCE(%s, planner_mode),
                    planner_kind = COALESCE(%s, planner_kind),
                    model_provider = COALESCE(%s, model_provider),
                    model_name = COALESCE(%s, model_name),
                    fallback_reason = COALESCE(%s, fallback_reason),
                    failure_class = COALESCE(%s, failure_class),
                    latency_ms = COALESCE(%s, latency_ms),
                    input_tokens = COALESCE(%s, input_tokens),
                    output_tokens = COALESCE(%s, output_tokens),
                    cost_usd = COALESCE(%s, cost_usd),
                    proposals = COALESCE(%s, proposals),
                    shadow_comparison = COALESCE(%s, shadow_comparison),
                    decision_summary = COALESCE(%s, decision_summary),
                    completed_at = NOW()
                WHERE id = %s
                RETURNING *
                """,
                (
                    events_consumed,
                    proposals_received,
                    intents_created,
                    duplicates_suppressed,
                    planner_mode,
                    planner_kind,
                    model_provider,
                    model_name,
                    fallback_reason,
                    failure_class,
                    latency_ms,
                    input_tokens,
                    output_tokens,
                    cost_usd,
                    Json(proposals) if proposals is not None else None,
                    Json(shadow_comparison) if shadow_comparison is not None else None,
                    Json(decision_summary) if decision_summary is not None else None,
                    turn_id,
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise GraphMutationError(f"planner turn {turn_id} does not exist")
            return dict(row)

    def fail_planner_turn(self, turn_id: str, error: str) -> dict[str, Any]:
        """Mark a planning turn failed and record why (never a silent no-op)."""
        require_graph_write_owner("fail_planner_turn")
        if not turn_id:
            raise GraphMutationError("turn_id is required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                UPDATE planner_turns
                SET status = 'failed', error = %s, completed_at = NOW()
                WHERE id = %s
                RETURNING *
                """,
                (error, turn_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise GraphMutationError(f"planner turn {turn_id} does not exist")
            return dict(row)

    def find_planner_turns(
        self, engagement_id: str, *, limit: int = 50
    ) -> list[dict[str, Any]]:
        """List recent planning turns for an engagement (newest first)."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT * FROM planner_turns
                WHERE engagement_id = %s
                ORDER BY started_at DESC, id DESC
                LIMIT %s
                """,
                (engagement_id, limit),
            )
            return [dict(row) for row in cursor.fetchall()]

    def count_queued_outbox(
        self, engagement_id: str, *, scope_type: str = "graph"
    ) -> int:
        """Count outbox events still waiting for a planning turn."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT COUNT(*) AS queued FROM graph_outbox
                WHERE scope_type = %s AND scope_id = %s AND status = 'queued'
                """,
                (scope_type, engagement_id),
            )
            return int(cursor.fetchone()["queued"])

    def planner_overview(self, engagement_id: str) -> dict[str, Any]:
        """Read the bounded planner snapshot for an engagement."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT * FROM graph_nodes
                WHERE engagement_id = %s AND kind = 'goal'
                ORDER BY created_at ASC
                """,
                (engagement_id,),
            )
            goals = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT * FROM graph_nodes
                WHERE engagement_id = %s AND kind = 'intent'
                  AND state IN ('open', 'running')
                ORDER BY created_at ASC
                """,
                (engagement_id,),
            )
            open_intents = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT * FROM graph_nodes
                WHERE engagement_id = %s AND kind = 'fact'
                  AND state != 'cancelled'
                ORDER BY created_at DESC
                LIMIT 100
                """,
                (engagement_id,),
            )
            facts = [dict(row) for row in cursor.fetchall()]

            # Operational-completion facts are few and may predate the bounded
            # evidence window above, so read them separately: a finished goal
            # must not silently look unfinished because 100 newer facts exist.
            cursor.execute(
                """
                SELECT * FROM graph_nodes
                WHERE engagement_id = %s AND kind = 'fact'
                  AND payload->>'operational_complete' = 'true'
                ORDER BY created_at ASC
                """,
                (engagement_id,),
            )
            completion_facts = [dict(row) for row in cursor.fetchall()]
            # D5: a goal carries its operational status next to its proof state,
            # so scheduling, reporting and recovery can tell "work finished"
            # from "objective proven" without inferring one from the other.
            goals = enrich_goals(goals, completion_facts)

            cursor.execute(
                """
                SELECT a.id, a.canonical_key, a.asset_type, a.display_value,
                       a.parent_asset_id
                FROM graph_assets AS a
                WHERE a.scope_id = %s
                  AND NOT EXISTS (
                      SELECT 1
                      FROM graph_anchors AS ga
                      JOIN graph_anchor_scopes AS s ON s.anchor_id = ga.id
                      WHERE ga.asset_id = a.id
                        AND s.scope_id = %s
                        AND s.coverage_state IN ('incorporated', 'covered')
                  )
                ORDER BY a.asset_type, a.canonical_key
                LIMIT 50
                """,
                (engagement_id, engagement_id),
            )
            untested_assets = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT COUNT(*) AS open_todos FROM planner_todos
                WHERE engagement_id = %s AND status IN ('open', 'in_progress')
                """,
                (engagement_id,),
            )
            open_todos = int(cursor.fetchone()["open_todos"])

            # Scheduled work is a commitment the planner must not duplicate
            # (plan 3.5.5). Gap keys are how a todo names the direction it covers.
            cursor.execute(
                """
                SELECT DISTINCT payload->>'coverage_gap_key' AS gap_key
                FROM planner_todos
                WHERE engagement_id = %s
                  AND status IN ('open', 'in_progress')
                  AND payload ? 'coverage_gap_key'
                ORDER BY 1
                """,
                (engagement_id,),
            )
            open_gap_keys = [
                row["gap_key"] for row in cursor.fetchall() if row["gap_key"]
            ]

            cursor.execute(
                """
                SELECT * FROM planner_todos
                WHERE engagement_id = %s AND status IN ('open', 'in_progress')
                ORDER BY created_at ASC, id ASC
                LIMIT 500
                """,
                (engagement_id,),
            )
            open_todo_rows = [dict(row) for row in cursor.fetchall()]
            open_dependencies = _fetch_todo_dependencies(
                cursor, [row["id"] for row in open_todo_rows]
            )
            open_todo_views = [
                _planner_todo_contract_view(row, open_dependencies)
                for row in open_todo_rows
            ]

            cursor.execute(
                """
                SELECT t.*, sp.revision AS plan_revision,
                       sp.status AS plan_status, sp.stage AS plan_stage,
                       sp.phase AS plan_phase
                FROM planner_todos AS t
                JOIN stage_plans AS sp ON sp.id = t.plan_id
                WHERE t.engagement_id = %s AND sp.status = 'committed'
                ORDER BY t.created_at ASC, t.id ASC
                LIMIT 500
                """,
                (engagement_id,),
            )
            committed_rows = [dict(row) for row in cursor.fetchall()]
            committed_dependencies = _fetch_todo_dependencies(
                cursor, [row["id"] for row in committed_rows]
            )
            committed_plan_items = [
                _planner_todo_contract_view(row, committed_dependencies)
                for row in committed_rows
            ]

            # --- Evidence-driven planning context (bounded) ---
            cursor.execute(
                """
                SELECT a.id, a.canonical_key, a.asset_type, a.display_value,
                       a.parent_asset_id, a.metadata,
                       a.first_seen_at, a.last_seen_at,
                       EXISTS (
                           SELECT 1 FROM graph_anchors AS ga
                           JOIN graph_anchor_scopes AS s ON s.anchor_id = ga.id
                           WHERE ga.asset_id = a.id AND s.scope_id = %s
                             AND s.coverage_state IN ('incorporated', 'covered')
                       ) AS covered
                FROM graph_assets AS a
                WHERE a.scope_id = %s
                ORDER BY a.asset_type, a.canonical_key
                LIMIT 200
                """,
                (engagement_id, engagement_id),
            )
            assets = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT id, asset_id, asset_type, observed_value, source,
                       parser_version, confidence, accepted, observation_count,
                       last_observed_at
                FROM graph_asset_observations
                WHERE scope_id = %s AND accepted = TRUE
                ORDER BY last_observed_at DESC, id DESC
                LIMIT 100
                """,
                (engagement_id,),
            )
            observations = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT id, title, severity, status, source_tool, endpoint,
                       confidence, evidence, created_at
                FROM findings
                WHERE engagement_id = %s
                ORDER BY created_at DESC, id DESC
                LIMIT 100
                """,
                (engagement_id,),
            )
            findings = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT id, description, root_cause_key, confidence, status,
                       finding_ids, supporting_finding_ids,
                       refuting_finding_ids, suggested_tools,
                       supporting_fact_ids, contradicting_fact_ids,
                       goal_node_id, origin, planner_meta,
                       created_at, updated_at
                FROM hypotheses
                WHERE engagement_id = %s
                ORDER BY confidence DESC, created_at DESC
                LIMIT 100
                """,
                (engagement_id,),
            )
            hypotheses = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT id, kind, state, priority, payload, origin, created_at,
                       updated_at, source_task_id
                FROM graph_nodes
                WHERE engagement_id = %s AND kind IN ('intent', 'hint')
                ORDER BY updated_at DESC, id DESC
                LIMIT 200
                """,
                (engagement_id,),
            )
            history_nodes = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT e.source_node_id, e.target_node_id, e.edge_type,
                       e.created_at,
                       src.kind AS source_kind, tgt.kind AS target_kind
                FROM graph_node_edges AS e
                LEFT JOIN graph_nodes AS src ON src.id = e.source_node_id
                LEFT JOIN graph_nodes AS tgt ON tgt.id = e.target_node_id
                WHERE e.engagement_id = %s
                ORDER BY e.created_at DESC
                LIMIT 500
                """,
                (engagement_id,),
            )
            lineage = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT id, intent_node_id, worker_id, tool, summary, created_at
                FROM graph_traces
                WHERE engagement_id = %s
                ORDER BY created_at DESC, id DESC
                LIMIT 100
                """,
                (engagement_id,),
            )
            graph_traces = [dict(row) for row in cursor.fetchall()]

        return {
            "engagement_id": engagement_id,
            "goals": goals,
            "open_intents": open_intents,
            "facts": facts,
            "untested_assets": untested_assets,
            "open_todo_count": open_todos,
            "open_gap_keys": open_gap_keys,
            "open_todos": open_todo_views,
            "committed_plan_items": committed_plan_items,
            "assets": assets,
            "observations": observations,
            "findings": findings,
            "hypotheses": hypotheses,
            "investigation_history": history_nodes,
            "lineage": lineage,
            "worker_debriefs": graph_traces,
            "committed_plan_item_count": sum(
                1
                for item in committed_plan_items
                if str(item.get("status") or "open")
                not in (
                    TodoStatus.DONE,
                    TodoStatus.SUPERSEDED,
                    TodoStatus.RETIRED,
                    TodoStatus.BLOCKED,
                )
            ),
        }

    def apply_intent_proposals(
        self, engagement_id: str, proposals: list[IntentProposal]
    ) -> dict[str, Any]:
        """
        Validate and persist typed intent proposals (A-07/A-09).

        Every proposal is validated before anything is written: unknown or
        out-of-scope target assets and unknown source facts reject the whole
        batch. Duplicates are suppressed against any node already carrying the
        intent's stable key (an open/running intent, a concluded intent or a fact
        that already records the evidence), so the same intent is never created
        twice.
        """
        require_graph_write_owner("apply_intent_proposals")
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")

        proposals = list(proposals or [])
        validated: list[IntentProposal] = []
        for proposal in proposals:
            if not isinstance(proposal, IntentProposal):
                raise IntentProposalError(
                    f"expected IntentProposal, got {type(proposal).__name__}"
                )
            validated.append(proposal.validated())
        if not validated:
            return {"created": [], "suppressed": [], "proposals_received": 0}

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            for proposal in validated:
                cursor.execute(
                    "SELECT id::text AS id FROM graph_assets "
                    "WHERE id::text = ANY(%s) AND scope_id = %s",
                    (list(proposal.target_asset_ids), engagement_id),
                )
                in_scope = {row["id"] for row in cursor.fetchall()}
                missing = set(proposal.target_asset_ids) - in_scope
                if missing:
                    raise GraphMutationError(
                        "intent target asset(s) outside engagement scope "
                        f"{engagement_id}: {sorted(missing)}"
                    )

                if proposal.from_fact_ids:
                    cursor.execute(
                        "SELECT id::text AS id FROM graph_nodes "
                        "WHERE id::text = ANY(%s) AND engagement_id = %s "
                        "AND kind = 'fact'",
                        (list(proposal.from_fact_ids), engagement_id),
                    )
                    known_facts = {row["id"] for row in cursor.fetchall()}
                    unknown_facts = set(proposal.from_fact_ids) - known_facts
                    if unknown_facts:
                        raise GraphMutationError(
                            "intent references facts that are not this "
                            f"engagement's facts: {sorted(unknown_facts)}"
                        )

                if proposal.goal_node_id:
                    cursor.execute(
                        "SELECT id FROM graph_nodes "
                        "WHERE id = %s AND engagement_id = %s AND kind = 'goal'",
                        (proposal.goal_node_id, engagement_id),
                    )
                    if cursor.fetchone() is None:
                        raise GraphMutationError(
                            "intent goal_node_id is not a goal of engagement "
                            f"{engagement_id}"
                        )

                if proposal.hypothesis_id:
                    cursor.execute(
                        "SELECT id FROM hypotheses "
                        "WHERE id = %s AND engagement_id = %s",
                        (proposal.hypothesis_id, engagement_id),
                    )
                    if cursor.fetchone() is None:
                        raise GraphMutationError(
                            "intent hypothesis_id is not a hypothesis of engagement "
                            f"{engagement_id}"
                        )

                if proposal.depends_on_intent_ids:
                    cursor.execute(
                        "SELECT id::text AS id FROM graph_nodes "
                        "WHERE id::text = ANY(%s) AND engagement_id = %s "
                        "AND kind = 'intent'",
                        (list(proposal.depends_on_intent_ids), engagement_id),
                    )
                    known_deps = {row["id"] for row in cursor.fetchall()}
                    missing_deps = set(proposal.depends_on_intent_ids) - known_deps
                    if missing_deps:
                        raise GraphMutationError(
                            "intent depends on intent(s) outside engagement "
                            f"{engagement_id}: {sorted(missing_deps)}"
                        )

                if proposal.depends_on_todo_ids:
                    cursor.execute(
                        "SELECT id::text AS id FROM planner_todos "
                        "WHERE id::text = ANY(%s) AND engagement_id = %s",
                        (list(proposal.depends_on_todo_ids), engagement_id),
                    )
                    known_todos = {row["id"] for row in cursor.fetchall()}
                    missing_todos = set(proposal.depends_on_todo_ids) - known_todos
                    if missing_todos:
                        raise GraphMutationError(
                            "intent depends on todo(s) outside engagement "
                            f"{engagement_id}: {sorted(missing_todos)}"
                        )

                _evidence_ref_checks = {
                    "fact": (
                        "SELECT id::text AS id FROM graph_nodes "
                        "WHERE id::text = %s AND engagement_id = %s "
                        "AND kind = 'fact'"
                    ),
                    "finding": (
                        "SELECT id::text AS id FROM findings "
                        "WHERE id::text = %s AND engagement_id = %s"
                    ),
                    "hypothesis": (
                        "SELECT id::text AS id FROM hypotheses "
                        "WHERE id::text = %s AND engagement_id = %s"
                    ),
                    "observation": (
                        "SELECT id::text AS id FROM graph_asset_observations "
                        "WHERE id::text = %s AND scope_id = %s"
                    ),
                    "trace": (
                        "SELECT id::text AS id FROM graph_traces "
                        "WHERE id::text = %s AND engagement_id = %s"
                    ),
                }
                for ref in proposal.evidence_refs:
                    query = _evidence_ref_checks[ref.kind]
                    cursor.execute(query, (ref.id, engagement_id))
                    if cursor.fetchone() is None:
                        raise GraphMutationError(
                            f"intent evidence_ref {ref.kind}:{ref.id} does not "
                            f"belong to engagement {engagement_id}"
                        )

            keys = [proposal.intent_key() for proposal in validated]
            cursor.execute(
                """
                SELECT id, kind, state, payload
                FROM graph_nodes
                WHERE engagement_id = %s
                  AND payload->>'intent_key' = ANY(%s)
                """,
                (engagement_id, keys),
            )
            existing = {}
            for row in cursor.fetchall():
                key = (row["payload"] or {}).get("intent_key")
                if key and key not in existing:
                    existing[key] = dict(row)

            created: list[dict[str, Any]] = []
            suppressed: list[dict[str, Any]] = []
            for proposal in validated:
                key = proposal.intent_key()
                duplicate = existing.get(key)
                if duplicate is not None:
                    reason = (
                        "open_intent"
                        if duplicate["kind"] == GraphNodeKind.INTENT
                        and duplicate["state"] in ("open", "running")
                        else "existing_evidence"
                    )
                    suppressed.append(
                        {
                            "intent_key": key,
                            "reason": reason,
                            "node_id": str(duplicate["id"]),
                        }
                    )
                    continue

                cursor.execute(
                    """
                    INSERT INTO graph_nodes
                        (engagement_id, kind, payload, state, priority, origin)
                    VALUES (%s, 'intent', %s, 'open', %s, 'planner')
                    ON CONFLICT (engagement_id, kind, payload) DO NOTHING
                    RETURNING *
                    """,
                    (engagement_id, Json(proposal.to_payload()), proposal.priority),
                )
                inserted = cursor.fetchone()
                if inserted is None:
                    # A concurrent drain committed the same intent between our
                    # duplicate check and insert. Suppress it instead of failing.
                    cursor.execute(
                        "SELECT id FROM graph_nodes WHERE engagement_id = %s "
                        "AND kind = 'intent' AND payload->>'intent_key' = %s",
                        (engagement_id, key),
                    )
                    winner = cursor.fetchone()
                    suppressed.append(
                        {
                            "intent_key": key,
                            "reason": "concurrent_duplicate",
                            "node_id": str(winner["id"]) if winner else None,
                        }
                    )
                    continue
                node = dict(inserted)

                for asset_id in proposal.target_asset_ids:
                    cursor.execute(
                        """
                        INSERT INTO graph_anchors (node_id, asset_id, role)
                        SELECT %s, id, 'targets' FROM graph_assets
                        WHERE id = %s AND scope_id = %s
                        ON CONFLICT (node_id, asset_id, role) DO UPDATE SET
                            created_at = NOW()
                        RETURNING id
                        """,
                        (node["id"], asset_id, engagement_id),
                    )
                    if cursor.fetchone() is None:
                        raise GraphMutationError(
                            f"target asset {asset_id} left the engagement scope "
                            "while the intent was being written"
                        )

                # Explicit lineage: source fact -> investigation intent.
                for fact_id in proposal.from_fact_ids:
                    cursor.execute(
                        """
                        INSERT INTO graph_node_edges
                            (engagement_id, source_node_id, target_node_id, edge_type)
                        VALUES (%s, %s, %s, 'derived_from')
                        ON CONFLICT (source_node_id, target_node_id, edge_type)
                        DO NOTHING
                        """,
                        (engagement_id, fact_id, node["id"]),
                    )

                if proposal.goal_node_id:
                    cursor.execute(
                        """
                        INSERT INTO graph_node_edges
                            (engagement_id, source_node_id, target_node_id, edge_type)
                        VALUES (%s, %s, %s, 'derives')
                        ON CONFLICT (source_node_id, target_node_id, edge_type)
                        DO NOTHING
                        """,
                        (engagement_id, proposal.goal_node_id, node["id"]),
                    )

                # Dependency ordering between investigations.
                for dep_id in proposal.depends_on_intent_ids:
                    cursor.execute(
                        """
                        INSERT INTO graph_node_edges
                            (engagement_id, source_node_id, target_node_id, edge_type)
                        VALUES (%s, %s, %s, 'depends_on')
                        ON CONFLICT (source_node_id, target_node_id, edge_type)
                        DO NOTHING
                        """,
                        (engagement_id, node["id"], dep_id),
                    )

                existing[key] = node
                created.append(node)

        return {
            "created": created,
            "suppressed": suppressed,
            "proposals_received": len(validated),
        }

    # --- evidence-driven planner: hypotheses, lineage, shadow records ---

    def find_hypotheses(self, engagement_id: str, *, limit: int = 100) -> list[dict[str, Any]]:
        """Read the canonical hypotheses for one engagement (bounded)."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT id, description, root_cause_key, confidence, status,
                       finding_ids, supporting_finding_ids, refuting_finding_ids,
                       supporting_fact_ids, contradicting_fact_ids, goal_node_id,
                       origin, planner_meta, created_at, updated_at
                FROM hypotheses
                WHERE engagement_id = %s
                ORDER BY confidence DESC, created_at DESC
                LIMIT %s
                """,
                (engagement_id, limit),
            )
            return [dict(row) for row in cursor.fetchall()]

    def apply_hypothesis_proposals(
        self, engagement_id: str, hypotheses: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Validate and persist planner hypothesis creations/reassessments.

        Hypotheses are canonical rows in the existing ``hypotheses`` table; the
        planner proposes, the dispatcher writes. Every referenced fact and goal
        must belong to this engagement.
        """
        require_graph_write_owner("apply_hypothesis_proposals")
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        entries = list(hypotheses or [])
        if not entries:
            return {"created": [], "updated": [], "hypotheses": []}

        allowed_status = {"UNVERIFIED", "CONFIRMED", "REJECTED"}
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            created: list[dict[str, Any]] = []
            updated: list[dict[str, Any]] = []
            touched: list[dict[str, Any]] = []

            for raw in entries:
                if not isinstance(raw, Mapping):
                    raise GraphMutationError("hypothesis proposal must be an object")
                description = sanitize_untrusted_text(
                    str(raw.get("description") or ""), limit=1000
                )
                if not description:
                    raise GraphMutationError("hypothesis description is required")
                requested_status = str(raw.get("status") or "UNVERIFIED").upper()
                if requested_status not in allowed_status:
                    raise GraphMutationError(
                        f"hypothesis status must be one of {sorted(allowed_status)}"
                    )
                confidence = raw.get("confidence", 0.5)
                try:
                    confidence = float(confidence)
                except (TypeError, ValueError) as exc:
                    raise GraphMutationError("hypothesis confidence must be numeric") from exc
                if not 0.0 <= confidence <= 1.0:
                    raise GraphMutationError(
                        "hypothesis confidence must be between 0 and 1"
                    )

                supporting = [
                    str(value) for value in (raw.get("supporting_fact_ids") or ())
                ]
                contradicting = [
                    str(value) for value in (raw.get("contradicting_fact_ids") or ())
                ]
                for fact_id in supporting + contradicting:
                    cursor.execute(
                        "SELECT id FROM graph_nodes WHERE id = %s "
                        "AND engagement_id = %s AND kind = 'fact'",
                        (fact_id, engagement_id),
                    )
                    if cursor.fetchone() is None:
                        raise GraphMutationError(
                            f"hypothesis references fact {fact_id} outside "
                            f"engagement {engagement_id}"
                        )

                goal_node_id = raw.get("goal_node_id")
                if goal_node_id:
                    cursor.execute(
                        "SELECT id FROM graph_nodes WHERE id = %s "
                        "AND engagement_id = %s AND kind = 'goal'",
                        (str(goal_node_id), engagement_id),
                    )
                    if cursor.fetchone() is None:
                        raise GraphMutationError(
                            f"hypothesis goal_node_id {goal_node_id} is not a goal "
                            f"of engagement {engagement_id}"
                        )

                meta = raw.get("planner_meta")
                if not isinstance(meta, Mapping):
                    meta = {}
                meta = {str(k): v for k, v in meta.items()}
                if raw.get("rationale"):
                    meta["rationale"] = sanitize_untrusted_text(
                        str(raw["rationale"]), limit=1000
                    )

                action = str(raw.get("action") or "create").lower()
                hypothesis_id = raw.get("hypothesis_id") or raw.get("id")
                if action == "update" or hypothesis_id:
                    cursor.execute(
                        "SELECT * FROM hypotheses WHERE id = %s AND engagement_id = %s",
                        (str(hypothesis_id), engagement_id),
                    )
                    existing = cursor.fetchone()
                    if existing is None:
                        raise GraphMutationError(
                            f"hypothesis {hypothesis_id} is not a hypothesis of "
                            f"engagement {engagement_id}"
                        )
                    # Verifier-backed status is authoritative: a planner/model
                    # assessment is recorded as metadata but never overwrites
                    # the persisted verification state.
                    persisted_status = str(
                        existing.get("status") or "UNVERIFIED"
                    ).upper()
                    if requested_status != persisted_status:
                        meta["model_assessed_status"] = requested_status
                    meta["model_confidence"] = confidence
                    cursor.execute(
                        """
                        UPDATE hypotheses
                        SET description = %s,
                            confidence = %s,
                            status = %s,
                            supporting_fact_ids = %s,
                            contradicting_fact_ids = %s,
                            goal_node_id = COALESCE(%s, goal_node_id),
                            planner_meta = planner_meta || %s::jsonb,
                            updated_at = NOW()
                        WHERE id = %s AND engagement_id = %s
                        RETURNING *
                        """,
                        (
                            description,
                            confidence,
                            persisted_status,
                            Json(supporting),
                            Json(contradicting),
                            str(goal_node_id) if goal_node_id else None,
                            Json(meta),
                            str(hypothesis_id),
                            engagement_id,
                        ),
                    )
                    row = dict(cursor.fetchone())
                    updated.append(row)
                    touched.append(row)
                    continue

                persisted_status = "UNVERIFIED"
                if requested_status != persisted_status:
                    meta["model_assessed_status"] = requested_status
                meta["model_confidence"] = confidence
                key = str(
                    raw.get("hypothesis_key")
                    or raw.get("root_cause_key")
                    or hashlib.sha256(
                        f"{engagement_id}:{description.lower()}".encode("utf-8")
                    ).hexdigest()[:32]
                )
                cursor.execute(
                    """
                    INSERT INTO hypotheses
                        (engagement_id, description, root_cause_key, confidence,
                         status, supporting_fact_ids, contradicting_fact_ids,
                         goal_node_id, origin, planner_meta)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'planner', %s)
                    ON CONFLICT (engagement_id, root_cause_key)
                    WHERE root_cause_key IS NOT NULL
                    DO UPDATE SET
                        description = EXCLUDED.description,
                        confidence = EXCLUDED.confidence,
                        status = EXCLUDED.status,
                        supporting_fact_ids = EXCLUDED.supporting_fact_ids,
                        contradicting_fact_ids = EXCLUDED.contradicting_fact_ids,
                        goal_node_id = COALESCE(EXCLUDED.goal_node_id, hypotheses.goal_node_id),
                        planner_meta = hypotheses.planner_meta || EXCLUDED.planner_meta,
                        updated_at = NOW()
                    RETURNING *
                    """,
                    (
                        engagement_id,
                        description,
                        key,
                        confidence,
                        persisted_status,
                        Json(supporting),
                        Json(contradicting),
                        str(goal_node_id) if goal_node_id else None,
                        Json(meta),
                    ),
                )
                row = dict(cursor.fetchone())
                created.append(row)
                touched.append(row)

        return {"created": created, "updated": updated, "hypotheses": touched}

    def lineage_summary(
        self, engagement_id: str, *, limit: int = 200
    ) -> list[dict[str, Any]]:
        """Read bounded exploration edges for one engagement (planner/reporting)."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT e.engagement_id, e.source_node_id, e.target_node_id,
                       e.edge_type, e.created_at,
                       src.kind AS source_kind, tgt.kind AS target_kind
                FROM graph_node_edges AS e
                LEFT JOIN graph_nodes AS src ON src.id = e.source_node_id
                LEFT JOIN graph_nodes AS tgt ON tgt.id = e.target_node_id
                WHERE e.engagement_id = %s
                ORDER BY e.created_at DESC
                LIMIT %s
                """,
                (engagement_id, limit),
            )
            return [dict(row) for row in cursor.fetchall()]

    def intent_lineage(
        self, engagement_id: str, intent_node_id: str
    ) -> dict[str, Any]:
        """Trace source facts, dependencies and yielded evidence for one intent."""
        if not engagement_id or not intent_node_id:
            raise GraphMutationError(
                "engagement_id and intent_node_id are required"
            )
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT e.edge_type,
                       e.source_node_id, e.target_node_id,
                       src.kind AS source_kind, tgt.kind AS target_kind,
                       src.payload AS source_payload, tgt.payload AS target_payload
                FROM graph_node_edges AS e
                JOIN graph_nodes AS src ON src.id = e.source_node_id
                JOIN graph_nodes AS tgt ON tgt.id = e.target_node_id
                WHERE e.engagement_id = %s
                  AND (e.source_node_id = %s OR e.target_node_id = %s)
                ORDER BY e.created_at ASC
                """,
                (engagement_id, intent_node_id, intent_node_id),
            )
            edges = [dict(row) for row in cursor.fetchall()]
        source_facts = [
            str(edge["source_node_id"])
            for edge in edges
            if edge["edge_type"] == "derived_from"
            and str(edge["target_node_id"]) == str(intent_node_id)
        ]
        yielded_facts = [
            str(edge["target_node_id"])
            for edge in edges
            if edge["edge_type"] == "yields"
            and str(edge["source_node_id"]) == str(intent_node_id)
        ]
        dependencies = [
            str(edge["target_node_id"])
            for edge in edges
            if edge["edge_type"] == "depends_on"
            and str(edge["source_node_id"]) == str(intent_node_id)
        ]
        return {
            "intent_node_id": str(intent_node_id),
            "source_fact_ids": source_facts,
            "yielded_fact_ids": yielded_facts,
            "depends_on_intent_ids": dependencies,
            "edges": edges,
        }

    def record_shadow_record(
        self,
        engagement_id: str,
        *,
        planner_turn_id: str | None,
        snapshot_digest: str,
        deterministic_proposals: list[dict[str, Any]],
        llm_proposals: list[dict[str, Any]],
        model_provider: str | None = None,
        model_name: str | None = None,
        validation_results: dict[str, Any] | None = None,
        evidence_references: list[dict[str, Any]] | None = None,
        duplicate_rate: float | None = None,
        novel_directions: list[Any] | None = None,
        execution_outcomes: dict[str, Any] | None = None,
        latency_ms: int | None = None,
        input_tokens: int | None = None,
        output_tokens: int | None = None,
        cost_usd: float | None = None,
    ) -> dict[str, Any]:
        """Persist one durable deterministic-vs-LLM shadow comparison record."""
        require_graph_write_owner("record_shadow_record")
        if not engagement_id or not snapshot_digest:
            raise GraphMutationError(
                "engagement_id and snapshot_digest are required"
            )
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO planner_shadow_records
                    (engagement_id, planner_turn_id, snapshot_digest,
                     deterministic_proposals, llm_proposals, model_provider,
                     model_name, validation_results, evidence_references,
                     duplicate_rate, novel_directions, execution_outcomes,
                     latency_ms, input_tokens, output_tokens, cost_usd)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    engagement_id,
                    planner_turn_id,
                    snapshot_digest,
                    Json(deterministic_proposals),
                    Json(llm_proposals),
                    model_provider,
                    model_name,
                    Json(validation_results or {}),
                    Json(evidence_references or []),
                    duplicate_rate,
                    Json(novel_directions or []),
                    Json(execution_outcomes or {}),
                    latency_ms,
                    input_tokens,
                    output_tokens,
                    cost_usd,
                ),
            )
            return dict(cursor.fetchone())

    def find_shadow_records(
        self, engagement_id: str, *, limit: int = 20
    ) -> list[dict[str, Any]]:
        """List recent shadow comparison records for an engagement."""
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT * FROM planner_shadow_records
                WHERE engagement_id = %s
                ORDER BY created_at DESC, id DESC
                LIMIT %s
                """,
                (engagement_id, limit),
            )
            return [dict(row) for row in cursor.fetchall()]

    # --- worker protocol: action ledger, traces, intent claims, proofs ---

    def record_action(
        self,
        engagement_id: str,
        action_id: str,
        *,
        intent_node_id: str | None = None,
        worker_id: str | None = None,
        tool: str | None = None,
        canonical_arguments: dict[str, Any] | None = None,
        outcome: str = "completed",
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Record one worker action/result exactly once (A-16).

        ``(engagement_id, action_id)`` is unique. Re-delivering the same action
        returns ``recorded=False`` and the originally committed result, so a
        replay never creates a second logical graph update.
        """
        require_graph_write_owner("record_action")
        if not engagement_id or not action_id:
            raise GraphMutationError("engagement_id and action_id are required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO graph_actions
                    (engagement_id, action_id, intent_node_id, worker_id, tool,
                     canonical_arguments, outcome, result)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (engagement_id, action_id) DO NOTHING
                RETURNING *
                """,
                (
                    engagement_id,
                    action_id,
                    intent_node_id,
                    worker_id,
                    tool,
                    Json(canonical_arguments or {}),
                    outcome,
                    Json(result or {}),
                ),
            )
            row = cursor.fetchone()
            recorded = row is not None
            if row is None:
                cursor.execute(
                    "SELECT * FROM graph_actions "
                    "WHERE engagement_id = %s AND action_id = %s",
                    (engagement_id, action_id),
                )
                row = cursor.fetchone()
            if row is None:
                raise RuntimeError("graph_actions upsert did not return a row")
            return {"recorded": recorded, "action": dict(row)}

    def find_action(
        self, engagement_id: str, action_id: str
    ) -> dict[str, Any] | None:
        """Read a recorded action/result, if any."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                "SELECT * FROM graph_actions "
                "WHERE engagement_id = %s AND action_id = %s",
                (engagement_id, action_id),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def record_trace(
        self,
        engagement_id: str,
        summary: str,
        *,
        intent_node_id: str | None = None,
        worker_id: str | None = None,
        tool: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Store a redacted, engagement-scoped trace summary for reuse (A-13)."""
        require_graph_write_owner("record_trace")
        cleaned = sanitize_untrusted_text(summary)
        if not engagement_id or not cleaned:
            raise GraphMutationError("engagement_id and a non-empty summary are required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO graph_traces
                    (engagement_id, intent_node_id, worker_id, tool, summary, payload)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    engagement_id,
                    intent_node_id,
                    worker_id,
                    tool,
                    cleaned,
                    Json(payload or {}),
                ),
            )
            return dict(cursor.fetchone())

    def search_traces(
        self,
        engagement_id: str,
        *,
        query: str | None = None,
        intent_node_id: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """
        Search trace summaries for one engagement only (A-13/A-14).

        Another worker's trace is reusable data, so every row is returned with
        ``trust: untrusted`` and a sanitised summary, never as an instruction.
        """
        if not engagement_id:
            raise GraphMutationError("engagement_id is required")
        clauses = ["engagement_id = %s"]
        values: list[Any] = [engagement_id]
        if intent_node_id is not None:
            clauses.append("intent_node_id = %s")
            values.append(intent_node_id)
        if query:
            clauses.append("(summary ILIKE %s OR tool ILIKE %s)")
            pattern = f"%{query}%"
            values.extend([pattern, pattern])
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"SELECT * FROM graph_traces WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at DESC LIMIT %s",
                values + [max(1, min(int(limit), 100))],
            )
            traces = []
            for row in cursor.fetchall():
                trace = dict(row)
                trace["summary"] = sanitize_untrusted_text(trace["summary"])
                trace["trust"] = "untrusted"
                traces.append(trace)
            return traces

    def record_write_rejection(
        self,
        engagement_id: str | None,
        operation: str,
        reason: str,
        *,
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record a rejected graph write for audit before re-raising (A-05)."""
        require_graph_write_owner("record_write_rejection")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO graph_write_rejections
                    (engagement_id, operation, reason, detail)
                VALUES (%s, %s, %s, %s)
                RETURNING *
                """,
                (engagement_id, operation, sanitize_untrusted_text(reason, limit=1000), Json(detail or {})),
            )
            return dict(cursor.fetchone())

    def claim_intent_node(
        self,
        engagement_id: str,
        worker_id: str,
        *,
        intent_node_id: str | None = None,
        lease_seconds: int = _INTENT_LEASE_SECONDS,
    ) -> dict[str, Any] | None:
        """
        Claim exactly one open intent for a worker (A4).

        A worker may hold at most one live intent: asking for another while its
        lease is live raises instead of double-routing. The claim carries a
        random fencing token and a database-clock lease, so an expired claim is
        reclaimable while stale writes are rejected.
        """
        require_graph_write_owner("claim_intent_node")
        if not engagement_id or not worker_id:
            raise GraphMutationError("engagement_id and worker_id are required")
        lease_seconds = validate_lease_seconds(lease_seconds)

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT id FROM graph_nodes
                WHERE engagement_id = %s AND kind = 'intent' AND state = 'running'
                  AND owner = %s AND lease_expires_at > NOW()
                """,
                (engagement_id, worker_id),
            )
            held = cursor.fetchone()
            if held is not None:
                if intent_node_id and str(held["id"]) != str(intent_node_id):
                    raise GraphMutationError(
                        f"worker {worker_id} already holds live intent {held['id']}"
                    )
                cursor.execute("SELECT * FROM graph_nodes WHERE id = %s", (held["id"],))
                return dict(cursor.fetchone())

            cursor.execute(
                f"""
                UPDATE graph_nodes
                SET state = 'running', owner = %s,
                    claim_token = gen_random_uuid(),
                    {LEASE_GRANT_SQL}, updated_at = NOW()
                WHERE id = (
                    SELECT gn.id FROM graph_nodes AS gn
                    WHERE gn.engagement_id = %s AND gn.kind = 'intent'
                      AND (%s::uuid IS NULL OR gn.id = %s::uuid)
                      AND {claimable_sql(prefix='gn.')}
                      -- Dependency-aware scheduling: an investigation is not
                      -- claimable until its prerequisite intents concluded and
                      -- its prerequisite todos are done. A cancelled prerequisite
                      -- is NOT satisfaction: dependent work stays blocked until
                      -- the planner explicitly re-plans it.
                      AND NOT EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements_text(
                              COALESCE(gn.payload->'depends_on_intent_ids', '[]'::jsonb)
                          ) AS dep_id(value)
                          JOIN graph_nodes AS dep
                            ON dep.id::text = dep_id.value
                           AND dep.engagement_id = gn.engagement_id
                           AND dep.kind = 'intent'
                          WHERE dep.state <> 'concluded'
                      )
                      AND NOT EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements_text(
                              COALESCE(gn.payload->'depends_on_todo_ids', '[]'::jsonb)
                          ) AS todo_id(value)
                          JOIN planner_todos AS todo
                            ON todo.id::text = todo_id.value
                           AND todo.engagement_id = gn.engagement_id
                          WHERE todo.status NOT IN ('done', 'superseded')
                      )
                    ORDER BY gn.priority DESC, gn.created_at ASC
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING *
                """,
                (worker_id, lease_seconds, engagement_id, intent_node_id, intent_node_id),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def release_intent_node(
        self,
        engagement_id: str,
        intent_node_id: str,
        *,
        claim_token: str | None = None,
    ) -> dict[str, Any] | None:
        """Release an intent claim back to open work.

        A stale or cancelled worker can only release the exact claim token it
        was handed; an operator release with no token is allowed for cleanup.
        """
        require_graph_write_owner("release_intent_node")
        if not engagement_id or not intent_node_id:
            raise GraphMutationError("engagement_id and intent_node_id are required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"""
                UPDATE graph_nodes
                SET state = 'open', owner = NULL, {LEASE_CLEAR_SQL}, updated_at = NOW()
                WHERE engagement_id = %s AND id = %s AND kind = 'intent'
                  AND state = 'running'
                  AND (%s::uuid IS NULL OR claim_token::text = %s)
                RETURNING *
                """,
                (engagement_id, intent_node_id, claim_token, claim_token),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def heartbeat_intent_node(
        self,
        engagement_id: str,
        intent_node_id: str,
        *,
        claim_token: str,
        lease_seconds: int = _INTENT_LEASE_SECONDS,
    ) -> dict[str, Any]:
        """Renew a worker's live intent claim; a stale token is CLAIM_LOST."""
        require_graph_write_owner("heartbeat_intent_node")
        if not engagement_id or not intent_node_id or not claim_token:
            raise GraphMutationError(
                "engagement_id, intent_node_id and claim_token are required"
            )
        lease_seconds = validate_lease_seconds(lease_seconds)
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"""
                UPDATE graph_nodes
                SET {LEASE_GRANT_SQL}, updated_at = NOW()
                WHERE engagement_id = %s AND id = %s AND kind = 'intent'
                  AND {live_claim_sql()}
                RETURNING *
                """,
                (lease_seconds, engagement_id, intent_node_id, claim_token),
            )
            row = cursor.fetchone()
            if row is None:
                raise GraphClaimLostError(
                    f"intent {intent_node_id} claim token is expired or no longer current"
                )
            return dict(row)

    def complete_intent_node(
        self,
        engagement_id: str,
        intent_node_id: str,
        *,
        claim_token: str,
        fact_description: str,
    ) -> dict[str, Any]:
        """
        Close a claimed intent with exactly one conclusion fact (fact-and-intent explore).

        The token must still match and the lease must be live. The fact and the
        ``yields`` edge are committed with the intent transition in one
        transaction, and the fact payload is stable per intent so a repeated
        conclusion cannot create a second fact.
        """
        require_graph_write_owner("complete_intent_node")
        description = sanitize_untrusted_text(fact_description, limit=1000)
        if not description:
            raise GraphMutationError("fact_description is required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                f"""
                SELECT * FROM graph_nodes
                WHERE engagement_id = %s AND id = %s AND kind = 'intent'
                  AND {live_claim_sql()}
                FOR UPDATE
                """,
                (engagement_id, intent_node_id, claim_token),
            )
            intent = cursor.fetchone()
            if intent is None:
                raise GraphClaimLostError(
                    f"intent {intent_node_id} claim token is expired or no longer current"
                )

            payload = {"intent_node_id": str(intent_node_id), "summary": description}
            cursor.execute(
                """
                INSERT INTO graph_nodes
                    (engagement_id, kind, payload, state, origin, source_task_id)
                VALUES (%s, 'fact', %s, 'open', 'worker', %s)
                ON CONFLICT (engagement_id, kind, payload) DO UPDATE SET
                    updated_at = NOW()
                RETURNING *
                """,
                (engagement_id, Json(payload), intent_node_id),
            )
            fact = dict(cursor.fetchone())

            cursor.execute(
                """
                INSERT INTO graph_node_edges
                    (engagement_id, source_node_id, target_node_id, edge_type)
                VALUES (%s, %s, %s, 'yields')
                ON CONFLICT (source_node_id, target_node_id, edge_type) DO NOTHING
                """,
                (engagement_id, intent_node_id, fact["id"]),
            )

            cursor.execute(
                f"""
                UPDATE graph_nodes
                SET state = 'concluded', {LEASE_CLEAR_SQL}, updated_at = NOW()
                WHERE id = %s
                RETURNING *
                """,
                (intent_node_id,),
            )
            concluded = dict(cursor.fetchone())

        return {"intent": concluded, "fact": fact}

    def worker_intent_package(
        self,
        engagement_id: str,
        intent_node_id: str,
        *,
        trace_limit: int = 5,
    ) -> dict[str, Any]:
        """
        Build the bounded payload a worker receives for one claimed intent (A4).

        It contains the intent, its anchored target assets, the facts its
        proposal was derived from, and a few redacted trace summaries other
        workers already produced. It contains no scope-widening authority: the
        package is read-only and the dispatcher remains the only writer.
        """
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                "SELECT * FROM graph_nodes WHERE engagement_id = %s AND id = %s "
                "AND kind = 'intent'",
                (engagement_id, intent_node_id),
            )
            intent = cursor.fetchone()
            if intent is None:
                raise GraphMutationError(
                    f"intent {intent_node_id} is not an intent of engagement {engagement_id}"
                )
            intent = dict(intent)

            cursor.execute(
                """
                SELECT a.id, a.canonical_key, a.asset_type, a.display_value
                FROM graph_anchors AS ga
                JOIN graph_assets AS a ON a.id = ga.asset_id
                WHERE ga.node_id = %s AND ga.role = 'targets'
                ORDER BY a.canonical_key
                """,
                (intent_node_id,),
            )
            assets = [dict(row) for row in cursor.fetchall()]

        fact_ids = [str(v) for v in (intent.get("payload") or {}).get("from_fact_ids", [])]
        facts: list[dict[str, Any]] = []
        if fact_ids:
            with self.db_operation(
                commit=False, cursor_factory=RealDictCursor
            ) as (conn, cursor):
                cursor.execute(
                    "SELECT id, payload, state FROM graph_nodes "
                    "WHERE engagement_id = %s AND kind = 'fact' "
                    "AND id::text = ANY(%s)",
                    (engagement_id, fact_ids),
                )
                facts = [dict(row) for row in cursor.fetchall()]

        intent_payload = intent.get("payload") or {}
        hypothesis = None
        hypothesis_id = intent_payload.get("hypothesis_id")
        if hypothesis_id:
            hypotheses = self.find_hypotheses(engagement_id, limit=100)
            hypothesis = next(
                (
                    row
                    for row in hypotheses
                    if str(row.get("id")) == str(hypothesis_id)
                ),
                None,
            )
        dependency_ids = list(
            intent_payload.get("depends_on_intent_ids") or ()
        )
        dependencies = (
            self.find_nodes_by_engagement(
                engagement_id, kind="intent", limit=200
            )
            if dependency_ids
            else []
        )
        dependencies = [
            row
            for row in dependencies
            if str(row.get("id")) in {str(value) for value in dependency_ids}
        ]
        lineage = self.intent_lineage(engagement_id, intent_node_id)

        return {
            "engagement_id": engagement_id,
            "intent": intent,
            # The goal this intent was proposed for. The worker stamps it on
            # the findings it produces, so the goal proof is deterministic even
            # when the engagement has several open goals.
            "goal_node_id": intent_payload.get("goal_node_id"),
            "assets": assets,
            "prerequisite_facts": facts,
            "expected_yield": intent_payload.get("expected_yield"),
            "hypothesis": hypothesis,
            "dependencies": [
                {
                    "id": str(row["id"]),
                    "state": row.get("state"),
                    "objective": (row.get("payload") or {}).get("objective"),
                }
                for row in dependencies
            ],
            "lineage": lineage,
            "traces": self.search_traces(
                engagement_id, intent_node_id=intent_node_id, limit=trace_limit
            ),
            "write_authority": "dispatcher-only",
            "one_intent_per_worker": True,
        }

    def prove_goal_from_findings(
        self,
        engagement_id: str,
        goal_id: str,
        finding_ids: list[str],
        *,
        proof_summary: str = "",
    ) -> dict[str, Any]:
        """
        Prove a goal only from findings a verifier actually proved (A-08).

        Each referenced ``findings`` row must belong to the engagement, be in a
        verified terminal state (CONFIRMED/VERIFIED), **and** carry verifier
        provenance in its ``evidence`` — see :func:`verifier_provenance_error`.
        A row whose status merely says CONFIRMED (hand-inserted, promoted by
        confidence, or marked by an analyst) cannot conclude a goal. Only when
        both hold does the dispatcher create/refresh the graph finding node, add
        a ``proves`` edge and conclude the goal. An unproven or foreign finding
        rejects the whole proof before any write.
        """
        require_graph_write_owner("prove_goal_from_findings")
        if not engagement_id or not goal_id or not finding_ids:
            raise GraphMutationError(
                "engagement_id, goal_id and at least one verified finding are required"
            )
        summary = sanitize_untrusted_text(proof_summary, limit=1000)
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                "SELECT * FROM graph_nodes WHERE engagement_id = %s AND id = %s "
                "AND kind = 'goal'",
                (engagement_id, goal_id),
            )
            goal = cursor.fetchone()
            if goal is None:
                raise GraphMutationError(
                    f"goal {goal_id} is not a goal of engagement {engagement_id}"
                )

            finding_nodes: list[dict[str, Any]] = []
            for finding_id in finding_ids:
                cursor.execute(
                    "SELECT id, title, severity, status, evidence, source_tool "
                    "FROM findings "
                    "WHERE engagement_id = %s AND id = %s",
                    (engagement_id, finding_id),
                )
                finding = cursor.fetchone()
                if finding is None:
                    raise GraphMutationError(
                        f"finding {finding_id} is not a finding of engagement {engagement_id}"
                    )
                if str(finding["status"]).upper() not in ("CONFIRMED", "VERIFIED"):
                    raise GraphMutationError(
                        f"finding {finding_id} is not verified "
                        f"(status={finding['status']}); it cannot prove a goal"
                    )
                provenance_error = verifier_provenance_error(
                    finding["evidence"], source_tool=finding.get("source_tool")
                )
                if provenance_error is not None:
                    raise GraphMutationError(
                        f"finding {finding_id} has no verifier proof "
                        f"(status={finding['status']} is a claim, not proof): "
                        f"{provenance_error}"
                    )

                payload = {
                    "finding_id": str(finding["id"]),
                    "title": sanitize_untrusted_text(finding["title"], limit=200),
                    "severity": finding["severity"],
                }
                cursor.execute(
                    """
                    INSERT INTO graph_nodes (engagement_id, kind, payload, state, origin)
                    VALUES (%s, 'finding', %s, 'verified', 'verifier')
                    ON CONFLICT (engagement_id, kind, payload) DO UPDATE SET
                        state = 'verified', updated_at = NOW()
                    RETURNING *
                    """,
                    (engagement_id, Json(payload)),
                )
                finding_node = dict(cursor.fetchone())
                finding_nodes.append(finding_node)

                cursor.execute(
                    """
                    INSERT INTO graph_node_edges
                        (engagement_id, source_node_id, target_node_id, edge_type)
                    VALUES (%s, %s, %s, 'proves')
                    ON CONFLICT (source_node_id, target_node_id, edge_type) DO NOTHING
                    """,
                    (engagement_id, finding_node["id"], goal_id),
                )

            cursor.execute(
                """
                UPDATE graph_nodes
                SET state = 'concluded',
                    payload = payload || %s::jsonb,
                    updated_at = NOW()
                WHERE id = %s
                RETURNING *
                """,
                (
                    Json(
                        {
                            "proof": {
                                "finding_ids": [str(v) for v in finding_ids],
                                "summary": summary,
                            }
                        }
                    ),
                    goal_id,
                ),
            )
            concluded = dict(cursor.fetchone())

        return {
            "goal": concluded,
            "finding_nodes": finding_nodes,
            "proves_edges": len(finding_nodes),
        }

    def find_engagements_with_queued_outbox(
        self, *, limit: int = 100, scope_type: str = "graph"
    ) -> list[str]:
        """List engagement ids that still have queued outbox work (production drain)."""
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                SELECT DISTINCT scope_id
                FROM graph_outbox
                WHERE scope_type = %s AND status = 'queued'
                ORDER BY scope_id
                LIMIT %s
                """,
                (scope_type, limit),
            )
            return [str(row["scope_id"]) for row in cursor.fetchall()]

    # --- graph outbox ---

    def enqueue_outbox(
        self,
        *,
        event_type: str,
        scope_id: str,
        scope_type: str = "graph",
        payload: dict[str, Any] | None = None,
        cause_node_id: str | None = None,
        cause_engagement_id: str | None = None,
    ) -> dict[str, Any]:
        require_graph_write_owner("enqueue_outbox")
        if payload is None:
            payload = {}
        if not scope_id:
            # scope_id is a UUID column; an empty string is not a valid uuid and
            # used to fail deep inside the driver.
            raise GraphMutationError("scope_id is required")

        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                INSERT INTO graph_outbox
                    (scope_type, scope_id, event_type, payload, cause_node_id, cause_engagement_id)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    scope_type,
                    scope_id,
                    event_type,
                    Json(payload),
                    cause_node_id,
                    cause_engagement_id,
                ),
            )
            row = cursor.fetchone()
            if row is None:
                raise RuntimeError("graph_outbox enqueue did not return a row")
            return dict(row)

    def dequeue_outbox(
        self,
        *,
        scope_id: str,
        scope_type: str = "graph",
        batch: int = 50,
    ) -> list[dict[str, Any]]:
        """
        Claim and return queued outbox rows for a scope.

        This is at-least-once friendly: dequeued rows are marked dequeued and
        timestamped, but they are not deleted, so downstream consumers can
        reconcile against the outbox if needed.
        """
        require_graph_write_owner("dequeue_outbox")
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        with self.db_operation(
            commit=True, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            cursor.execute(
                """
                UPDATE graph_outbox
                SET status = %s, dequeued_at = NOW(), attempts = attempts + 1, updated_at = NOW()
                WHERE id IN (
                    SELECT id FROM graph_outbox
                    WHERE scope_type = %s AND scope_id = %s AND status = %s
                    ORDER BY created_at ASC
                    LIMIT %s
                    FOR UPDATE SKIP LOCKED
                )
                RETURNING *
                """,
                (OutboxStatus.DEQUEUED, scope_type, scope_id, OutboxStatus.QUEUED, batch),
            )
            return [dict(row) for row in cursor.fetchall()]

    def find_outbox_for_scope(
        self,
        *,
        scope_id: str,
        scope_type: str = "graph",
        status: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Read outbox rows for a scope without claiming them."""
        if not scope_id:
            raise GraphMutationError("scope_id is required")
        with self.db_operation(
            commit=False, cursor_factory=RealDictCursor
        ) as (conn, cursor):
            clauses = ["scope_type = %s", "scope_id = %s"]
            values: list[Any] = [scope_type, scope_id]
            if status is not None:
                clauses.append("status = %s")
                values.append(status)
            cursor.execute(
                f"SELECT * FROM graph_outbox WHERE {' AND '.join(clauses)} ORDER BY created_at DESC LIMIT %s",
                values + [limit],
            )
            return [dict(row) for row in cursor.fetchall()]

    def record_outbox_error(self, outbox_id: str, error: str) -> dict[str, Any] | None:
        """Record a dequeue error on an outbox row."""
        require_graph_write_owner("record_outbox_error")
        with self.db_operation(commit=True, cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                "UPDATE graph_outbox SET last_error = %s, updated_at = NOW() WHERE id = %s RETURNING *",
                (error, outbox_id),
            )
            row = cursor.fetchone()
            return dict(row) if row else None

    def requeue_outbox(self, outbox_id: str) -> dict[str, Any] | None:
        """Put a dequeued/errored outbox row back into the queue."""
        require_graph_write_owner("requeue_outbox")
        with self.db_operation(commit=True, cursor_factory=RealDictCursor) as (conn, cursor):
            cursor.execute(
                "UPDATE graph_outbox SET status = %s, dequeued_at = NULL, updated_at = NOW() WHERE id = %s RETURNING *",
                (OutboxStatus.QUEUED, outbox_id),
            )
            row = cursor.fetchone()
            return dict(row) if row else None


# ---------------------------------------------------------------------------
# Read-only engagement ownership lookups
# ---------------------------------------------------------------------------


def load_authorized_scope(scope_id: str) -> dict | str | None:
    """
    Read the engagement's ``authorized_scope`` column (read-only).

    Returns None when the row or column is missing, which means there is no
    approved scope to compare against.
    """
    try:
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                "SELECT authorized_scope FROM engagements WHERE id = %s", (scope_id,)
            )
            row = cursor.fetchone()
            return row[0] if row else None
    except Exception as exc:  # noqa: BLE001 - ownership lookup must not break reads
        logger.warning(
            "Could not load authorized_scope for scope %s: %s", scope_id, exc
        )
        return None


def resolve_scope_tenant(scope_id: str) -> str | None:
    """
    Return the tenant (``engagements.org_id``) that owns a scope (read-only).

    Returns None when the engagement row or org_id is unavailable, in which case
    there is no known owner to enforce against.
    """
    try:
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                "SELECT org_id FROM engagements WHERE id = %s", (scope_id,)
            )
            row = cursor.fetchone()
            return str(row[0]) if row and row[0] is not None else None
    except Exception as exc:  # noqa: BLE001 - ownership lookup must not break reads
        logger.warning("Could not resolve tenant for scope %s: %s", scope_id, exc)
        return None
