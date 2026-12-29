"""WP3 discovery records, graph ingestion and recorded planning decisions.

Accepted work results can carry discoveries. This module normalises them,
ingests them through the existing graph write owner (never a new graph), keeps
lineage to the source work item and evidence, and records one planning decision
for every accepted discovery or graph item change.
"""

from __future__ import annotations

import hashlib
import logging
import math
from typing import Any

from supervision.store import (
    dump_json,
    load_json,
    new_id,
    now_iso,
    store_for,
)

logger = logging.getLogger(__name__)

CONTRACT_VERSION = "1.0"
DISCOVERY_TYPES = (
    "asset",
    "service",
    "endpoint",
    "technology",
    "auth_mechanism",
    "hypothesis",
    "finding_candidate",
    "negative_result",
)
PLAN_DECISIONS = (
    "create_work_item",
    "update_work_item",
    "add_dependency",
    "add_chain_edge",
    "change_priority",
    "no_change",
)
_ASSET_TYPES = {"asset", "service", "endpoint", "technology", "auth_mechanism"}
_ASSET_KIND = {
    "asset": "app",
    "service": "service",
    "endpoint": "endpoint",
    "technology": "service",
    "auth_mechanism": "endpoint",
}


class DiscoveryError(ValueError):
    """A discovery record violates the WP3 contract."""


def _text(value: Any, limit: int = 2000) -> str:
    return " ".join(str(value or "").split())[:limit]


def _bool_value(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _first_target(task: dict[str, Any]) -> str:
    targets = task.get("targets")
    if isinstance(targets, str):
        return targets.strip()
    if isinstance(targets, (list, tuple, set)):
        for item in targets:
            if isinstance(item, str):
                value = item.strip()
                if value:
                    return value
    return ""


def _refs(*groups: Any) -> list[str]:
    out: list[str] = []
    for group in groups:
        if isinstance(group, str):
            group = [group]
        if not isinstance(group, (list, tuple, set)):
            continue
        for item in group:
            value = str(item or "").strip()
            if value and value not in out:
                out.append(value[:500])
    return out


def validate_discovery(
    raw: dict[str, Any],
    *,
    engagement_id: str,
    objective_id: str,
    work_item_id: str,
    agent_id: str,
    evidence_refs: list[str] | None = None,
) -> dict[str, Any]:
    """Validate and normalise one discovery from an accepted result."""
    if not isinstance(raw, dict):
        raise DiscoveryError("discovery must be an object")
    discovery_type = _text(
        raw.get("discovery_type") or raw.get("type"), 60
    ).lower()
    if discovery_type not in DISCOVERY_TYPES:
        raise DiscoveryError(
            "discovery type must be one of " + ", ".join(DISCOVERY_TYPES)
        )
    value = _text(
        raw.get("value")
        or raw.get("observed_value")
        or raw.get("endpoint")
        or raw.get("target")
        or raw.get("asset")
        or raw.get("title")
        or raw.get("description"),
        1000,
    )
    if not value:
        raise DiscoveryError("discovery needs a value or observed result")
    refs = _refs(
        raw.get("evidence_refs") or raw.get("evidence_ref") or (),
        evidence_refs or (),
    )
    if not refs:
        raise DiscoveryError("discovery needs at least one evidence reference")
    try:
        confidence = float(raw.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    if not math.isfinite(confidence):
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))
    proof_status = _text(
        raw.get("proof_status") or raw.get("verification_status") or "unverified",
        60,
    ).lower()
    finding_id = _text(raw.get("finding_id") or raw.get("id"), 200)
    dedupe_key = _text(raw.get("dedupe_key"), 300)
    if not dedupe_key:
        material = "|".join(
            [
                str(engagement_id),
                str(objective_id),
                discovery_type,
                value.lower(),
                finding_id.lower(),
            ]
        )
        dedupe_key = hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
    discovery_id = "disc-" + hashlib.sha256(
        f"{engagement_id}|{dedupe_key}".encode()
    ).hexdigest()[:32]
    return {
        "discovery_id": discovery_id,
        "contract_version": CONTRACT_VERSION,
        "engagement_id": str(engagement_id),
        "objective_id": str(objective_id),
        "source_work_item_id": str(work_item_id),
        "agent_id": str(agent_id),
        "discovery_type": discovery_type,
        "value": value,
        "endpoint": _text(
            raw.get("endpoint") or raw.get("target") or raw.get("url"), 1000
        ),
        "finding_id": finding_id,
        "hypothesis_id": _text(raw.get("hypothesis_id"), 200),
        "dedupe_key": dedupe_key,
        "confidence": confidence,
        "proof_status": proof_status,
        "evidence_refs": refs,
        "covered": _bool_value(raw.get("covered")),
        "payload": dict(raw),
        "lineage": {
            "source_work_item_id": str(work_item_id),
            "source_objective_id": str(objective_id),
            "source_agent_id": str(agent_id),
            "evidence_refs": refs,
        },
    }


def discoveries_from_result(
    result: dict[str, Any] | None,
    *,
    task: dict[str, Any],
    submission: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Build validated discoveries from one normalised accepted result."""
    normalized = dict(result or {})
    task = dict(task or {})
    submission = dict(submission or {})
    engagement_id = str(
        normalized.get("engagement_id")
        or task.get("engagement_id")
        or submission.get("engagement_id")
        or ""
    )
    objective_id = str(
        normalized.get("objective_id") or task.get("objective_id") or ""
    )
    work_item_id = str(
        normalized.get("work_item_id")
        or task.get("task_id")
        or submission.get("task_id")
        or ""
    )
    agent_id = str(
        normalized.get("owner_agent_id")
        or submission.get("agent_id")
        or task.get("owner_agent_id")
        or ""
    )
    result_refs = _refs(
        normalized.get("evidence_refs") or (),
        submission.get("evidence_refs") or (),
    )
    raw_items: list[dict[str, Any]] = []
    raw_discoveries = normalized.get("discoveries")
    if isinstance(raw_discoveries, (list, tuple)):
        for item in raw_discoveries:
            if isinstance(item, dict):
                raw_items.append(dict(item))
    raw_findings = normalized.get("findings")
    if not isinstance(raw_findings, (list, tuple)):
        raw_findings = []
    for finding in raw_findings:
        if not isinstance(finding, dict):
            continue
        raw_items.append(
            {
                "type": "finding_candidate",
                "value": finding.get("title")
                or finding.get("type")
                or finding.get("name")
                or "finding candidate",
                "endpoint": finding.get("endpoint") or finding.get("target") or "",
                "finding_id": finding.get("id") or finding.get("finding_id") or "",
                "proof_status": finding.get("proof_status")
                or finding.get("verification_status")
                or "unverified",
                "confidence": finding.get("confidence", 0.5),
                "evidence_refs": finding.get("evidence_refs") or result_refs,
                "dedupe_key": finding.get("dedupe_key")
                or (
                    f"finding:{finding.get('id') or finding.get('finding_id')}"
                    if (finding.get("id") or finding.get("finding_id"))
                    else ""
                ),
            }
        )
    if str(normalized.get("conclusion") or "").lower() == "no_finding":
        raw_items.append(
            {
                "type": "negative_result",
                "value": normalized.get("summary")
                or f"Negative result for {work_item_id}",
                "endpoint": _first_target(task),
                "proof_status": "unverified",
                "evidence_refs": result_refs,
                "dedupe_key": f"negative:{work_item_id}",
            }
        )
    discoveries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in raw_items:
        try:
            discovery = validate_discovery(
                raw,
                engagement_id=engagement_id,
                objective_id=objective_id,
                work_item_id=work_item_id,
                agent_id=agent_id,
                evidence_refs=result_refs,
            )
        except DiscoveryError as exc:
            discoveries.append(
                {
                    "discovery_id": "",
                    "engagement_id": engagement_id,
                    "objective_id": objective_id,
                    "source_work_item_id": work_item_id,
                    "agent_id": agent_id,
                    "discovery_type": _text(
                        raw.get("discovery_type") or raw.get("type") or "unknown", 60
                    ),
                    "value": _text(raw.get("value") or raw.get("title"), 500),
                    "invalid_error": str(exc),
                }
            )
            continue
        if discovery["discovery_id"] in seen:
            continue
        seen.add(discovery["discovery_id"])
        discoveries.append(discovery)
    return discoveries


def _dedupe_decision(
    discovery: dict[str, Any],
    *,
    duplicate: bool,
    out_of_scope: bool,
) -> dict[str, Any]:
    kind = str(discovery.get("discovery_type") or "")
    value = str(discovery.get("value") or "")
    endpoint = str(discovery.get("endpoint") or value)
    proof_status = str(discovery.get("proof_status") or "").lower()
    if out_of_scope:
        return {
            "decision": "no_change",
            "reason": "outside_scope",
            "payload": {"target": endpoint or value},
        }
    if duplicate:
        return {
            "decision": "no_change",
            "reason": "duplicate",
            "payload": {"dedupe_key": discovery.get("dedupe_key")},
        }
    if discovery.get("covered"):
        return {
            "decision": "no_change",
            "reason": "already_covered",
            "payload": {"target": endpoint or value},
        }
    if kind == "endpoint":
        return {
            "decision": "create_work_item",
            "reason": "new_endpoint_requires_coverage",
            "payload": {
                "title": f"Assess discovered endpoint {endpoint or value}"[:200],
                "targets": [endpoint or value],
                "task_type": "investigation",
                "priority": 60,
            },
        }
    if kind in {"asset", "service", "technology"}:
        return {
            "decision": "update_work_item",
            "reason": f"new_{kind}_updates_coverage",
            "payload": {
                "targets": [endpoint or value],
                "priority": 50,
                "discovery_type": kind,
            },
        }
    if kind == "auth_mechanism":
        return {
            "decision": "add_dependency",
            "reason": "auth_signal_requires_dependency",
            "payload": {
                "targets": [endpoint or value],
                "dependency": "auth_mechanism",
                "objective_hint": "Verify authentication and authorization behavior",
            },
        }
    if kind == "finding_candidate":
        confirmed = proof_status in {"reproduced", "confirmed", "verified"}
        if confirmed:
            return {
                "decision": "add_chain_edge",
                "reason": "confirmed_finding_links_dependent_hypothesis",
                "payload": {
                    "finding_id": discovery.get("finding_id"),
                    "edge_type": "finding_supports_hypothesis",
                    "targets": [endpoint] if endpoint else [],
                },
            }
        return {
            "decision": "no_change",
            "reason": "unverified_candidate",
            "payload": {"finding_id": discovery.get("finding_id")},
        }
    if kind == "hypothesis":
        return {
            "decision": "create_work_item",
            "reason": "hypothesis_needs_test",
            "payload": {
                "title": f"Test hypothesis: {value}"[:200],
                "question": value,
                "priority": 40,
            },
        }
    if kind == "negative_result":
        return {
            "decision": "no_change",
            "reason": "negative_result_recorded_for_avoidance",
            "payload": {"work_item_id": discovery.get("source_work_item_id")},
        }
    return {
        "decision": "no_change",
        "reason": "no_planner_effect_mapping",
        "payload": {"discovery_type": kind},
    }


def decide_plan_effect(
    discovery: dict[str, Any],
    *,
    duplicate: bool = False,
    out_of_scope: bool = False,
) -> dict[str, Any]:
    """Return the deterministic planner decision for one discovery."""
    return _dedupe_decision(
        discovery, duplicate=duplicate, out_of_scope=out_of_scope
    )


def _decode_decision(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    out = dict(row)
    out["payload"] = load_json(out.get("payload"), {})
    return out


def _record_plan_decision(
    *,
    discovery: dict[str, Any],
    decision: dict[str, Any],
    graph_item_id: str,
    graph_item_type: str,
    db_path: Any = None,
) -> dict[str, Any]:
    store = store_for(db_path, create=True)
    discovery_id = str(discovery.get("discovery_id") or "")
    engagement_id = str(discovery.get("engagement_id") or "")
    with store.tx() as db:
        existing = db.one(
            "SELECT * FROM discovery_plan_decisions "
            "WHERE engagement_id = ? AND discovery_id = ?",
            (engagement_id, discovery_id),
        )
        if existing:
            return _decode_decision(existing) or {}
        work_item_id = f"plan:{discovery_id}" if decision["decision"] in {
            "create_work_item",
            "update_work_item",
            "add_dependency",
            "add_chain_edge",
        } else ""
        row = {
            "decision_id": new_id("pdec"),
            "engagement_id": engagement_id,
            "objective_id": str(discovery.get("objective_id") or ""),
            "discovery_id": discovery_id,
            "graph_item_id": str(graph_item_id or ""),
            "graph_item_type": str(graph_item_type or ""),
            "decision": str(decision.get("decision") or "no_change"),
            "reason": str(decision.get("reason") or "")[:500],
            "work_item_id": work_item_id,
            "priority": int((decision.get("payload") or {}).get("priority") or 0),
            "payload": dump_json(
                {
                    **(decision.get("payload") or {}),
                    "lineage": discovery.get("lineage") or {},
                    "dedupe_key": discovery.get("dedupe_key"),
                    "source_work_item_id": discovery.get("source_work_item_id"),
                }
            ),
            "contract_version": CONTRACT_VERSION,
            "created_at": now_iso(),
        }
        db.insert("discovery_plan_decisions", row)
        return _decode_decision(row) or row


def list_pending_plan_decisions(
    engagement_id: str, *, db_path: Any = None, limit: int = 100
) -> list[dict[str, Any]]:
    """Return recorded decisions the planner has not consumed yet."""
    if not engagement_id:
        return []
    store = store_for(db_path, create=True)
    with store.tx() as db:
        rows = db.execute(
            "SELECT * FROM discovery_plan_decisions "
            "WHERE engagement_id = ? AND consumed_at = '' "
            "ORDER BY created_at, decision_id LIMIT ?",
            (str(engagement_id), max(1, int(limit))),
        )
        return [item for item in (_decode_decision(row) for row in rows) if item]


def consume_plan_decision(
    decision_id: str,
    *,
    consumed_by: str,
    work_item_id: str | None = None,
    db_path: Any = None,
) -> dict[str, Any] | None:
    """Mark one planner decision consumed; record the linked work item."""
    if not decision_id:
        return None
    store = store_for(db_path, create=True)
    with store.tx() as db:
        row = db.one(
            "SELECT * FROM discovery_plan_decisions WHERE decision_id = ?",
            (str(decision_id),),
        )
        if row is None:
            return None
        if str(row.get("consumed_at") or ""):
            return _decode_decision(row)
        updates = {
            "consumed_at": now_iso(),
            "consumed_by": str(consumed_by or "planner")[:200],
        }
        if work_item_id:
            updates["work_item_id"] = str(work_item_id)[:200]
        db.update(
            "discovery_plan_decisions",
            updates,
            where="decision_id = ?",
            params=(str(decision_id),),
        )
        updated = db.one(
            "SELECT * FROM discovery_plan_decisions WHERE decision_id = ?",
            (str(decision_id),),
        )
        return _decode_decision(updated)


def get_plan_decision(discovery_id: str, *, db_path: Any = None) -> dict[str, Any] | None:
    if not discovery_id:
        return None
    store = store_for(db_path, create=True)
    with store.tx() as db:
        row = db.one(
            "SELECT * FROM discovery_plan_decisions WHERE discovery_id = ?",
            (str(discovery_id),),
        )
        return _decode_decision(row)


def list_plan_decisions(
    engagement_id: str,
    *,
    objective_id: str | None = None,
    decision: str | None = None,
    db_path: Any = None,
) -> list[dict[str, Any]]:
    if not engagement_id:
        return []
    try:
        store = store_for(db_path, create=False, read_only=True)
    except Exception:
        return []
    with store.tx() as db:
        clauses = ["engagement_id = ?"]
        params: list[Any] = [str(engagement_id)]
        if objective_id:
            clauses.append("objective_id = ?")
            params.append(str(objective_id))
        if decision:
            clauses.append("decision = ?")
            params.append(str(decision))
        rows = db.execute(
            "SELECT * FROM discovery_plan_decisions WHERE "
            + " AND ".join(clauses)
            + " ORDER BY created_at, decision_id",
            params,
        )
        return [item for item in (_decode_decision(row) for row in rows) if item]


def _graph_ref(result: Any, graph_type: str) -> str:
    if isinstance(result, str) and result:
        return result
    if isinstance(result, dict):
        for key in ("node_id", "asset_id", "anchor_id", "id"):
            if result.get(key):
                return f"graph:{graph_type}:{result[key]}"
    return f"graph:{graph_type}:unknown"


def _scope_allows(
    discovery: dict[str, Any], authorized_scope: Any
) -> bool:
    # Scope authority fails closed: an unknown/unloaded scope cannot authorize
    # a discovery to reach the graph or propose work.
    if authorized_scope in (None, ""):
        return False
    kind = str(discovery.get("discovery_type") or "")
    value = str(
        discovery.get("endpoint") or discovery.get("value") or ""
    ).strip()
    if not value:
        # A value is required by validate_discovery; if it is missing here the
        # record is malformed and must not be treated as in scope.
        return False
    try:
        from database.graph_identity import asset_in_scope

        asset_type = _ASSET_KIND.get(kind, "endpoint")
        if kind in {"finding_candidate", "hypothesis", "negative_result"}:
            asset_type = "endpoint" if "://" in value else "domain"
        return bool(asset_in_scope(asset_type, value, authorized_scope))
    except Exception:
        return False


class DiscoveryIngestor:
    """Ingest discoveries through an existing graph write port."""

    def __init__(
        self,
        graph_port: Any | None,
        *,
        db_path: Any = None,
        authorized_scope: Any = None,
    ) -> None:
        self.graph_port = graph_port
        self.db_path = db_path
        self.authorized_scope = authorized_scope

    @property
    def available(self) -> bool:
        return self.graph_port is not None

    def _confirmed_finding_proof(
        self, discovery: dict[str, Any], engagement_id: str
    ) -> bool:
        """A finding discovery is confirmed only with a current proof receipt."""
        if str(discovery.get("discovery_type") or "") != "finding_candidate":
            return False
        status = str(discovery.get("proof_status") or "").strip().lower()
        if status not in {"reproduced", "confirmed", "verified"}:
            return False
        try:
            from supervision import proof as proof_service

            payload = discovery.get("payload")
            payload = payload if isinstance(payload, dict) else {}
            result_id = str(
                payload.get("verification_result_id")
                or discovery.get("verification_result_id")
                or ""
            ).strip()
            receipt = None
            if result_id:
                receipt = proof_service.latest_verification_receipt(
                    engagement_id,
                    verification_result_id=result_id,
                    db_path=self.db_path,
                )
            if receipt is None:
                finding_id = str(discovery.get("finding_id") or "").strip()
                if finding_id:
                    receipt = proof_service.latest_verification_receipt(
                        engagement_id,
                        finding_id=finding_id,
                        db_path=self.db_path,
                    )
            if receipt is None:
                return False
            proof_service.validate_verification_receipt(receipt)
            return str(receipt.get("proof_status") or "").lower() == "reproduced"
        except Exception:
            return False

    def _scope_for(self, engagement_id: str) -> Any:
        if self.authorized_scope not in (None, ""):
            return self.authorized_scope
        if self.graph_port is None:
            return None
        try:
            from database.graph_repository import load_authorized_scope

            self.authorized_scope = load_authorized_scope(engagement_id)
        except Exception:
            self.authorized_scope = None
        return self.authorized_scope

    def _ingest_one(
        self,
        discovery: dict[str, Any],
        *,
        engagement_id: str,
        authorized_scope: Any,
    ) -> tuple[str, str, str]:
        """Return (graph_ref, graph_item_type, error)."""
        kind = str(discovery.get("discovery_type") or "")
        value = str(discovery.get("value") or "")
        endpoint = str(discovery.get("endpoint") or value)
        work_item_id = str(discovery.get("source_work_item_id") or "")
        evidence_refs = list(discovery.get("evidence_refs") or [])
        evidence_ref = evidence_refs[0] if evidence_refs else ""
        source = f"work_item:{work_item_id}"
        port = self.graph_port
        if port is None:
            return "", kind, "discovery graph port is unavailable"
        try:
            if kind in _ASSET_TYPES:
                asset_type = _ASSET_KIND[kind]
                recorder = getattr(port, "record_recon_asset", None)
                if callable(recorder):
                    result = recorder(
                        asset_type,
                        value,
                        source=source,
                        evidence_ref=evidence_ref,
                    )
                else:
                    result = port.ingest_observation(
                        asset_type,
                        value,
                        source=source,
                        scope_id=engagement_id,
                        authorized_scope=authorized_scope,
                    )
                return _graph_ref(result, "asset"), asset_type, ""
            if kind == "finding_candidate":
                recorder = getattr(port, "record_finding", None)
                if not callable(recorder):
                    return "", kind, "graph port cannot record findings"
                finding_id = str(
                    discovery.get("finding_id")
                    or discovery.get("discovery_id")
                    or ""
                )
                result = recorder(
                    finding_id,
                    value,
                    evidence_refs=evidence_refs,
                    source_tool=work_item_id,
                    verification_status=str(
                        discovery.get("proof_status") or "unverified"
                    ),
                    asset_key=endpoint or None,
                )
                return _graph_ref(result, "finding"), "finding", ""
            if kind in {"hypothesis", "negative_result"}:
                recorder = getattr(port, "record_hypothesis", None)
                if not callable(recorder):
                    return "", kind, "graph port cannot record hypotheses"
                description = value
                if kind == "negative_result":
                    description = f"Negative result: {value}"
                result = recorder(
                    str(discovery.get("hypothesis_id") or discovery["discovery_id"]),
                    description,
                    evidence_refs=evidence_refs,
                )
                return _graph_ref(result, "hypothesis"), "hypothesis", ""
        except Exception as exc:  # noqa: BLE001 - report as retryable failure
            return "", kind, str(exc)[:500]
        return "", kind, f"unsupported discovery type {kind!r}"

    def ingest_discoveries(
        self,
        discoveries: list[dict[str, Any]],
        *,
        engagement_id: str,
    ) -> dict[str, Any]:
        if not discoveries:
            return {
                "ok": True,
                "status": "no_discoveries",
                "accepted": 0,
                "rejected": 0,
                "failed": 0,
                "discoveries": [],
                "decisions": [],
            }
        if self.graph_port is None:
            return {
                "ok": False,
                "status": "unavailable",
                "reason": "discovery graph port is unavailable",
                "accepted": 0,
                "rejected": 0,
                "failed": len(discoveries),
                "discoveries": [],
                "decisions": [],
            }
        authorized_scope = self._scope_for(engagement_id)
        accepted = rejected = failed = 0
        outcomes: list[dict[str, Any]] = []
        decisions: list[dict[str, Any]] = []
        for discovery in discoveries:
            if not isinstance(discovery, dict):
                failed += 1
                outcomes.append(
                    {
                        "discovery_id": "",
                        "accepted": False,
                        "error": "discovery must be an object",
                    }
                )
                continue
            if discovery.get("invalid_error"):
                failed += 1
                outcomes.append(
                    {
                        "discovery_id": "",
                        "accepted": False,
                        "error": discovery["invalid_error"],
                    }
                )
                continue
            discovery_id = str(discovery.get("discovery_id") or "")
            existing = get_plan_decision(discovery_id, db_path=self.db_path)
            duplicate = existing is not None
            if str(discovery.get("discovery_type") or "") == "finding_candidate":
                claimed = str(discovery.get("proof_status") or "").lower()
                if claimed in {"reproduced", "confirmed", "verified"} and not self._confirmed_finding_proof(
                    discovery, engagement_id
                ):
                    # A specialist cannot self-certify a finding. Keep the
                    # candidate but downgrade it until proof exists.
                    discovery = {**discovery, "proof_status": "unverified"}
            in_scope = _scope_allows(discovery, authorized_scope)
            if not in_scope:
                rejected += 1
                effect = decide_plan_effect(
                    discovery, duplicate=duplicate, out_of_scope=True
                )
                decision_row = _record_plan_decision(
                    discovery=discovery,
                    decision=effect,
                    graph_item_id="",
                    graph_item_type=str(discovery.get("discovery_type") or ""),
                    db_path=self.db_path,
                )
                decisions.append(decision_row)
                outcomes.append(
                    {
                        "discovery_id": discovery_id,
                        "accepted": False,
                        "rejected": True,
                        "reason": "outside_scope",
                        "decision": decision_row,
                    }
                )
                continue
            graph_ref, graph_type, error = self._ingest_one(
                discovery,
                engagement_id=engagement_id,
                authorized_scope=authorized_scope,
            )
            if error:
                failed += 1
                outcomes.append(
                    {
                        "discovery_id": discovery_id,
                        "accepted": False,
                        "error": error,
                    }
                )
                continue
            accepted += 1
            effect = decide_plan_effect(discovery, duplicate=duplicate)
            decision_row = _record_plan_decision(
                discovery=discovery,
                decision=effect,
                graph_item_id=graph_ref,
                graph_item_type=graph_type,
                db_path=self.db_path,
            )
            decisions.append(decision_row)
            outcomes.append(
                {
                    "discovery_id": discovery_id,
                    "accepted": True,
                    "graph_ref": graph_ref,
                    "graph_item_type": graph_type,
                    "duplicate": duplicate,
                    "decision": decision_row,
                }
            )
        return {
            "ok": failed == 0,
            "status": "completed" if failed == 0 else "failed",
            "accepted": accepted,
            "rejected": rejected,
            "failed": failed,
            "discoveries": outcomes,
            "decisions": decisions,
        }

    def ingest_result(
        self,
        result: dict[str, Any] | None,
        *,
        task: dict[str, Any],
        submission: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        engagement_id = str(
            (result or {}).get("engagement_id")
            or task.get("engagement_id")
            or (submission or {}).get("engagement_id")
            or ""
        )
        discoveries = discoveries_from_result(
            result, task=task, submission=submission
        )
        summary = self.ingest_discoveries(
            discoveries, engagement_id=engagement_id
        )
        summary["discovery_count"] = len(discoveries)
        return summary


def default_discovery_ingestor(
    engagement_id: str, *, db_path: Any = None
) -> DiscoveryIngestor | None:
    """Best-effort real graph ingestor (Postgres graph services only)."""
    try:
        from coordination.knowledge import default_graph_port

        port = default_graph_port(engagement_id)
    except Exception as exc:  # noqa: BLE001
        logger.debug("Discovery graph port unavailable for %s: %s", engagement_id, exc)
        return None
    if port is None:
        return None
    return DiscoveryIngestor(port, db_path=db_path)


__all__ = [
    "CONTRACT_VERSION",
    "DISCOVERY_TYPES",
    "PLAN_DECISIONS",
    "DiscoveryError",
    "DiscoveryIngestor",
    "consume_plan_decision",
    "decide_plan_effect",
    "default_discovery_ingestor",
    "discoveries_from_result",
    "get_plan_decision",
    "list_pending_plan_decisions",
    "list_plan_decisions",
    "validate_discovery",
]
