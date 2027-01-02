#!/usr/bin/env python3
"""Build the free-form (chat) Argus intelligence brief for one engagement.

The conversational TUI path calls native Argus tools directly instead of going
through the orchestrator, so the model never saw SPEC coverage, the dual-graph
planner context or the planner's outstanding work. This helper builds one
bounded JSON brief from those existing services so the
``argus-intelligence`` native tool can return it to the model and seed the
session todo list. It also sweeps persisted verified findings into SPEC
through the same learner the orchestrator uses.

Planning data only: nothing here authorizes execution, widens scope or turns a
hypothesis into a verified finding.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_WORKERS_DIR = str(Path(__file__).resolve().parent.parent)
if _WORKERS_DIR not in sys.path:
    sys.path.insert(0, _WORKERS_DIR)

_UNSET = object()
_VERIFIED_STATES = frozenset({"verified", "confirmed", "reproduced"})
_MAX_TODOS = 12


def _default_db_path() -> Path:
    for name in (
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
    ):
        configured = (os.getenv(name) or "").strip()
        if configured:
            return Path(configured)
    from utils.argus_paths import argus_data_dir

    return argus_data_dir() / "assessments" / "assessments.db"


def _postgres_mode() -> bool:
    """True when the worker should read engagement data from PostgreSQL."""
    if not (os.getenv("DATABASE_URL") or "").strip():
        return False
    try:
        from database.connection import local_mode_active

        return not local_mode_active()
    except Exception:
        return (os.getenv("ARGUS_LOCAL_MODE") or "").strip().lower() not in {
            "1",
            "true",
        }


def _engagement_target(engagement_id: str, db_path: Path | None = None) -> str:
    if db_path is None and _postgres_mode():
        try:
            from database.repositories.engagement_repository import (
                EngagementRepository,
            )

            row = EngagementRepository().find_by_id(engagement_id)
        except Exception:
            return ""
        if not isinstance(row, dict):
            return ""
        return str(row.get("target_url") or row.get("target") or "").strip()

    path = db_path or _default_db_path()
    if not path.exists():
        return ""
    try:
        conn = sqlite3.connect(str(path))
        try:
            row = conn.execute(
                "SELECT target, target_url FROM engagements WHERE id = ?",
                (engagement_id,),
            ).fetchone()
        finally:
            conn.close()
    except Exception:
        return ""
    if not row:
        return ""
    return str(row[1] or row[0] or "").strip()


def _local_findings(
    engagement_id: str, db_path: Path | None = None
) -> list[dict[str, Any]]:
    if db_path is None and _postgres_mode():
        try:
            from database.repositories.finding_repository import FindingRepository

            findings, _total = FindingRepository().get_findings_by_engagement(
                engagement_id, limit=200
            )
            return [row for row in findings if isinstance(row, dict)]
        except Exception:
            return []

    path = db_path or _default_db_path()
    if not path.exists():
        return []
    repo = None
    try:
        from database.sqlite_backend import SQLiteFindingRepo

        repo = SQLiteFindingRepo(str(path))
        findings, _total = repo.get_findings_by_engagement(
            engagement_id, limit=200
        )
        return [row for row in findings if isinstance(row, dict)]
    except Exception:
        return []
    finally:
        if repo is not None:
            try:
                repo.close()
            except Exception:
                pass


def _evidence_refs(finding: dict[str, Any]) -> list[str]:
    evidence = finding.get("evidence")
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except (TypeError, ValueError):
            evidence = {}
    if not isinstance(evidence, dict):
        return []
    refs: list[str] = []
    for key in ("evidence_file", "artifact_refs", "evidence_refs", "artifacts"):
        value = evidence.get(key)
        if isinstance(value, (list, tuple)):
            items = value
        else:
            items = [value]
        for item in items:
            if item in (None, ""):
                continue
            text = str(item)
            if text not in refs:
                refs.append(text)
    return refs


def _hydrate_tracker_from_local_findings(
    runtime: Any, findings: list[dict[str, Any]]
) -> None:
    """Feed local SQLite findings into the in-memory SPEC tracker."""
    tracker = getattr(runtime, "tracker", None)
    if tracker is None:
        return
    seen_tools: set[str] = set()
    for finding in findings:
        finding_id = str(finding.get("id") or "").strip()
        if not finding_id:
            continue
        finding_type = str(finding.get("type") or finding.get("finding_type") or "")
        source_tool = str(
            finding.get("source_tool") or finding.get("tool") or ""
        ).strip()
        endpoint = str(finding.get("endpoint") or finding.get("url") or "").strip()
        refs = _evidence_refs(finding)
        evidence = finding.get("evidence")
        tracker.record_finding(
            finding_id,
            finding_type,
            source_tool=source_tool,
            endpoint=endpoint,
            evidence_present=bool(evidence),
            evidence_refs=refs,
        )
        if source_tool and source_tool.lower() not in seen_tools:
            seen_tools.add(source_tool.lower())
            tracker.record_execution(source_tool, success=True)


def _endpoint_hierarchy(endpoint: str) -> list[str]:
    """Return dependency keys from the full endpoint up to its host."""
    raw = str(endpoint or "").strip()
    if not raw:
        return []
    parsed = urlparse(raw)
    if not parsed.netloc:
        parsed = urlparse(f"//{raw}")
    host = str(parsed.netloc or "").strip()
    path = str(parsed.path or "").rstrip("/")
    if not host:
        return [raw]
    keys = [raw.rstrip("/")]
    if path:
        parts = [part for part in path.split("/") if part]
        for index in range(len(parts) - 1, 0, -1):
            key = f"{host}/" + "/".join(parts[:index])
            if key not in keys:
                keys.append(key)
    root = host if not keys or keys[-1] != host else keys[-1]
    if root not in keys:
        keys.append(root)
    return keys


def _application_dependency_model(
    findings: list[dict[str, Any]],
    hypotheses: list[dict[str, Any]],
    graph_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a bounded application dependency model from persisted state."""
    components: dict[str, dict[str, Any]] = {}
    dependencies: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_component(
        key: str, kind: str, label: str, *, finding_id: str = "", source: str = ""
    ) -> str:
        component = components.get(key)
        if component is None:
            component = {
                "id": key,
                "kind": kind,
                "label": label,
                "finding_ids": [],
                "sources": [],
            }
            components[key] = component
        if finding_id and finding_id not in component["finding_ids"]:
            component["finding_ids"].append(finding_id)
        if source and source not in component["sources"]:
            component["sources"].append(source)
        return key

    def add_dependency(from_key: str, to_key: str, kind: str, *, finding_id: str = "") -> None:
        if not from_key or not to_key or from_key == to_key:
            return
        edge = dependencies.get((from_key, to_key, kind))
        if edge is None:
            edge = {
                "from": from_key,
                "to": to_key,
                "type": kind,
                "finding_ids": [],
            }
            dependencies[(from_key, to_key, kind)] = edge
        if finding_id and finding_id not in edge["finding_ids"]:
            edge["finding_ids"].append(finding_id)

    def ensure_endpoint(
        url: str, *, finding_id: str = "", source: str = ""
    ) -> str:
        chain = _endpoint_hierarchy(url)
        if not chain:
            return ""
        endpoint_key = add_component(
            f"endpoint:{chain[0]}",
            "endpoint",
            chain[0],
            finding_id=finding_id,
            source=source,
        )
        parent = endpoint_key
        for key in chain[1:]:
            kind = "host" if "/" not in key else "path"
            label = key.split("/", 1)[0] if kind == "host" else "/" + key.split("/", 1)[1]
            component_key = add_component(
                f"{kind}:{key}", kind, label, finding_id=finding_id, source="endpoint_hierarchy"
            )
            add_dependency(parent, component_key, "depends_on", finding_id=finding_id)
            parent = component_key
        return endpoint_key

    def names(value: Any) -> list[str]:
        if isinstance(value, str):
            text = value.strip()
            return [text] if text else []
        if isinstance(value, dict):
            for key in ("name", "label", "id", "value", "object"):
                item = value.get(key)
                if isinstance(item, str) and item.strip():
                    return [item.strip()]
            return []
        if isinstance(value, (list, tuple, set)):
            out: list[str] = []
            for item in value:
                out.extend(names(item))
            return out
        return []

    def linked_components(
        anchor_key: str,
        source: dict[str, Any],
        *,
        finding_id: str = "",
        source_name: str = "metadata",
    ) -> None:
        if not anchor_key:
            return
        for field in ("business_object", "business_objects", "object", "objects", "resource", "resources"):
            for name in names(source.get(field))[:12]:
                object_key = add_component(
                    f"object:{name.lower()[:80]}",
                    "object",
                    name[:160],
                    finding_id=finding_id,
                    source=source_name,
                )
                add_dependency(anchor_key, object_key, "accesses", finding_id=finding_id)
        for field in ("identity", "identities", "auth", "auth_flow", "role", "actor", "principal"):
            for name in names(source.get(field))[:12]:
                identity_key = add_component(
                    f"identity:{name.lower()[:80]}",
                    "identity",
                    name[:160],
                    finding_id=finding_id,
                    source=source_name,
                )
                add_dependency(anchor_key, identity_key, "uses_identity", finding_id=finding_id)
        for field in ("depends_on", "dependency", "dependencies"):
            for dep in names(source.get(field))[:12]:
                if dep.startswith("http://") or dep.startswith("https://"):
                    dep_key = ensure_endpoint(dep, finding_id=finding_id, source=source_name)
                else:
                    dep_key = add_component(
                        f"component:{dep.lower()[:80]}",
                        "component",
                        dep[:160],
                        finding_id=finding_id,
                        source=source_name,
                    )
                add_dependency(anchor_key, dep_key, "depends_on", finding_id=finding_id)
        related_keys: list[str] = []
        for field in ("related_endpoints", "related_endpoint", "next_endpoint", "endpoints"):
            for related in names(source.get(field))[:12]:
                if related.startswith("http://") or related.startswith("https://"):
                    related_key = ensure_endpoint(related, finding_id=finding_id, source=source_name)
                    if related_key:
                        related_keys.append(related_key)
        for related_key in related_keys:
            add_dependency(anchor_key, related_key, "related_to", finding_id=finding_id)
        chain = names(source.get("chain"))[:12]
        chain_keys: list[str] = []
        for item in chain:
            if item.startswith("http://") or item.startswith("https://"):
                item_key = ensure_endpoint(item, finding_id=finding_id, source=source_name)
            else:
                item_key = add_component(
                    f"component:{item.lower()[:80]}",
                    "component",
                    item[:160],
                    finding_id=finding_id,
                    source=source_name,
                )
            if item_key:
                chain_keys.append(item_key)
        for previous, following in zip(chain_keys, chain_keys[1:], strict=False):
            add_dependency(previous, following, "feeds", finding_id=finding_id)

    for finding in findings:
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("id") or "").strip()
        endpoint = str(finding.get("endpoint") or finding.get("url") or "").strip()
        finding_type = str(
            finding.get("type") or finding.get("finding_type") or "unknown"
        ).strip()
        source = str(finding.get("source_tool") or finding.get("tool") or "").strip()
        type_key = add_component(
            f"finding_type:{finding_type.lower()}",
            "finding_type",
            finding_type,
            finding_id=finding_id,
            source=source,
        )
        anchor_key = ensure_endpoint(endpoint, finding_id=finding_id, source=source) if endpoint else type_key
        if anchor_key:
            if endpoint and anchor_key != type_key:
                add_dependency(type_key, anchor_key, "observed_at", finding_id=finding_id)
            linked_components(
                anchor_key,
                finding,
                finding_id=finding_id,
                source_name="finding_metadata",
            )
            evidence = finding.get("evidence")
            if isinstance(evidence, dict):
                linked_components(
                    anchor_key,
                    evidence,
                    finding_id=finding_id,
                    source_name="evidence_metadata",
                )

    url_re = re.compile(r"https?://[^\s,;)\]\"'<>]+")
    for hypothesis in hypotheses:
        if not isinstance(hypothesis, dict):
            continue
        hypothesis_id = str(
            hypothesis.get("id") or hypothesis.get("hypothesis_id") or ""
        ).strip()
        description = str(hypothesis.get("description") or "").strip()
        if not hypothesis_id and not description:
            continue
        label = description[:160] or hypothesis_id
        key = add_component(
            f"hypothesis:{hypothesis_id or label[:40]}",
            "hypothesis",
            label,
            source="hypotheses",
        )
        for objective_id in hypothesis.get("suggested_objective_ids") or []:
            objective = str(objective_id).strip()
            if not objective:
                continue
            objective_key = add_component(
                f"objective:{objective}",
                "objective",
                objective,
                source="hypotheses",
            )
            add_dependency(key, objective_key, "targets")
        linked_components(
            key,
            hypothesis,
            source_name="hypothesis_metadata",
        )
        evidence = hypothesis.get("evidence")
        if isinstance(evidence, dict):
            linked_components(key, evidence, source_name="hypothesis_evidence")
        for match in url_re.findall(description)[:6]:
            endpoint_key = ensure_endpoint(match.rstrip(".,;"), source="hypothesis_text")
            if endpoint_key:
                add_dependency(key, endpoint_key, "tests")

    graph = graph_context if isinstance(graph_context, dict) else {}
    for asset in graph.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        canonical = str(asset.get("canonical_key") or asset.get("display_value") or "").strip()
        if not canonical:
            continue
        asset_type = str(asset.get("asset_type") or "asset")
        key = add_component(
            f"asset:{asset_type}:{canonical}",
            asset_type if asset_type in {"host", "subdomain", "ip", "service", "app"} else "asset",
            canonical,
            source="graph",
        )
        computed = f"endpoint:{canonical}"
        if computed in components and computed != key:
            add_dependency(computed, key, "runs_on")
    for relation in graph.get("asset_relationships") or []:
        if not isinstance(relation, dict):
            continue
        from_value = str(relation.get("from") or "").strip()
        to_value = str(relation.get("to") or "").strip()
        if not from_value or not to_value:
            continue
        from_key = None
        to_key = None
        for component in components.values():
            if component["label"] == from_value:
                from_key = component["id"]
                break
        for component in components.values():
            if component["label"] == to_value:
                to_key = component["id"]
                break
        if from_key and to_key:
            add_dependency(
                to_key,
                from_key,
                str(relation.get("type") or "related"),
            )

    component_list = sorted(components.values(), key=lambda item: item["id"])
    edge_list = sorted(
        dependencies.values(), key=lambda item: (item["from"], item["to"], item["type"])
    )
    return {
        "available": True,
        "component_count": len(component_list),
        "dependency_count": len(edge_list),
        "components": component_list[:120],
        "dependencies": edge_list[:240],
    }


def _progress_fingerprint(
    findings: list[dict[str, Any]],
    ctf: dict[str, Any] | None,
    hypotheses: list[dict[str, Any]],
    graph_context: dict[str, Any] | None,
) -> str:
    ctf = ctf if isinstance(ctf, dict) else {}
    graph = graph_context if isinstance(graph_context, dict) else {}
    payload = {
        "findings": sorted(
            [
                (
                    str(item.get("id") or item.get("endpoint") or ""),
                    str(item.get("status") or ""),
                    bool(item.get("verified")),
                )
                for item in findings
                if isinstance(item, dict)
            ]
        ),
        "ctf": {
            "objective": ctf.get("objective") or "",
            "status": ctf.get("status") or "",
            "flags": sorted(
                [
                    (
                        str(flag.get("flag_id") or ""),
                        str(flag.get("status") or ""),
                        str(flag.get("value") or ""),
                        str(flag.get("evidence_ref") or ""),
                    )
                    for flag in ctf.get("flags") or []
                    if isinstance(flag, dict)
                ]
            ),
        },
        "hypotheses": sorted(
            [
                (
                    str(item.get("id") or item.get("hypothesis_id") or ""),
                    str(item.get("description") or ""),
                    str(item.get("status") or ""),
                )
                for item in hypotheses
                if isinstance(item, dict)
            ]
        ),
        "assets": sorted(
            [
                str(asset.get("canonical_key") or asset.get("display_value") or "")
                for asset in graph.get("assets") or []
                if isinstance(asset, dict)
            ]
        ),
        "graph_hypotheses": sorted(
            [
                str(item.get("hypothesis_id") or item.get("description") or "")
                for item in graph.get("hypotheses") or []
                if isinstance(item, dict)
            ]
        ),
    }
    material = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _stagnation_threshold() -> float:
    raw = (os.getenv("ARGUS_STAGNATION_REVIEW_SECONDS") or "").strip()
    if not raw:
        return 300.0
    try:
        return max(0.0, float(raw))
    except ValueError:
        return 300.0


def _stagnation_min_checks() -> int:
    raw = (os.getenv("ARGUS_STAGNATION_MIN_CHECKS") or "").strip()
    if not raw:
        return 3
    try:
        return max(1, int(raw))
    except ValueError:
        return 3


def _stagnation_disabled() -> bool:
    raw = (os.getenv("ARGUS_STAGNATION_DISABLED") or "").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    enabled = (os.getenv("ARGUS_STAGNATION_ENABLED") or "").strip().lower()
    return enabled in {"0", "false", "no", "off"}


def update_brief_stagnation(
    engagement_id: str,
    fingerprint: str,
    *,
    db_path: Path | str | None = None,
    now_ts: float | None = None,
    review_seconds: float | None = None,
    min_checks: int | None = None,
) -> dict[str, Any]:
    """Record one brief fingerprint and return whether progress has stalled.

    The result always carries an explicit ``status``:
    ``stagnant`` (tracking active, no progress), ``progress`` (tracking active,
    progress observed), ``no_data`` (no check has run yet), ``disabled``
    (tracking disabled by configuration) or ``unavailable`` (tracking failed).
    ``detected: false`` is never by itself proof of progress.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id or not fingerprint:
        return {
            "tracked": False,
            "detected": False,
            "checks": 0,
            "status": "no_data",
            "progress_confirmed": False,
            "reason": "engagement_id and fingerprint are required for a check",
        }
    if _stagnation_disabled():
        return {
            "tracked": False,
            "detected": False,
            "checks": 0,
            "status": "disabled",
            "progress_confirmed": False,
            "reason": "stagnation tracking disabled by configuration",
        }
    now = float(time.time() if now_ts is None else now_ts)
    threshold = _stagnation_threshold() if review_seconds is None else max(0.0, float(review_seconds))
    required_checks = _stagnation_min_checks() if min_checks is None else max(1, int(min_checks))
    if db_path is None and not _postgres_mode():
        path = _default_db_path()
    elif db_path is None:
        path = None
    else:
        path = Path(db_path)
    if db_path is not None and not path.exists():
        return {
            "tracked": False,
            "detected": False,
            "checks": 0,
            "status": "no_data",
            "progress_confirmed": False,
            "reason": f"engagement store not found: {path}",
        }
    try:
        if path is None:
            from database.connection import db_cursor

            with db_cursor(commit=True) as cursor:
                cursor.execute(
                    """SELECT fingerprint, checks, stable_since, stagnation_announced
                       FROM investigation_progress_snapshots WHERE engagement_id = %s""",
                    (engagement_id,),
                )
                row = cursor.fetchone()
                if row is None or str(row[0]) != fingerprint:
                    checks = 1
                    stable_since = now
                    detected = False
                    announced = 0
                    new_event = False
                    cursor.execute(
                        """INSERT INTO investigation_progress_snapshots
                           (engagement_id, fingerprint, checks, stable_since, last_checked, stagnation_announced)
                           VALUES (%s, %s, %s, %s, %s, %s)
                           ON CONFLICT(engagement_id) DO UPDATE SET
                               fingerprint=EXCLUDED.fingerprint,
                               checks=EXCLUDED.checks,
                               stable_since=EXCLUDED.stable_since,
                               last_checked=EXCLUDED.last_checked,
                               stagnation_announced=EXCLUDED.stagnation_announced""",
                        (engagement_id, fingerprint, checks, stable_since, now, 0),
                    )
                else:
                    checks = int(row[1] or 0) + 1
                    stable_since = float(row[2] or now)
                    already = int(row[3] or 0)
                    detected = checks >= required_checks and (now - stable_since) >= threshold
                    new_event = detected and not already
                    announced = 1 if (detected or already) else 0
                    cursor.execute(
                        """UPDATE investigation_progress_snapshots
                           SET checks=%s, last_checked=%s, stagnation_announced=%s
                           WHERE engagement_id=%s""",
                        (checks, now, announced, engagement_id),
                    )
        else:
            from database.sqlite_backend import _ensure_tables

            if not path.exists():
                return {"tracked": False, "detected": False, "checks": 0}
            conn = sqlite3.connect(str(path))
            conn.row_factory = sqlite3.Row
            try:
                _ensure_tables(conn)
                row = conn.execute(
                    """SELECT fingerprint, checks, stable_since, stagnation_announced
                       FROM investigation_progress_snapshots WHERE engagement_id = ?""",
                    (engagement_id,),
                ).fetchone()
                if row is None or str(row["fingerprint"]) != fingerprint:
                    checks = 1
                    stable_since = now
                    detected = False
                    announced = 0
                    new_event = False
                    conn.execute(
                        """INSERT INTO investigation_progress_snapshots
                           (engagement_id, fingerprint, checks, stable_since, last_checked, stagnation_announced)
                           VALUES (?, ?, ?, ?, ?, ?)
                           ON CONFLICT(engagement_id) DO UPDATE SET
                               fingerprint=excluded.fingerprint,
                               checks=excluded.checks,
                               stable_since=excluded.stable_since,
                               last_checked=excluded.last_checked,
                               stagnation_announced=excluded.stagnation_announced""",
                        (engagement_id, fingerprint, checks, stable_since, now, 0),
                    )
                else:
                    checks = int(row["checks"] or 0) + 1
                    stable_since = float(row["stable_since"] or now)
                    already = int(row["stagnation_announced"] or 0)
                    detected = checks >= required_checks and (now - stable_since) >= threshold
                    new_event = detected and not already
                    announced = 1 if (detected or already) else 0
                    conn.execute(
                        """UPDATE investigation_progress_snapshots
                           SET checks=?, last_checked=?, stagnation_announced=?
                           WHERE engagement_id=?""",
                        (checks, now, announced, engagement_id),
                    )
                conn.commit()
            finally:
                conn.close()
        stable_seconds = round(max(0.0, now - stable_since), 3)
        reason = ""
        suggestion = ""
        if detected:
            reason = (
                f"no new findings, flag states, assets or hypotheses for {int(stable_seconds)}s "
                f"across {checks} brief checks"
            )
            suggestion = (
                "Change strategy: test a different endpoint, identity or parameter, "
                "mark the blocked lead, and move to another hypothesis."
            )
        return {
            "tracked": True,
            "detected": detected,
            "new_event": new_event,
            "checks": checks,
            "stable_seconds": stable_seconds,
            "threshold_seconds": threshold,
            "min_checks": required_checks,
            "status": "stagnant" if detected else "progress",
            "progress_confirmed": bool(not detected and checks >= 1),
            "reason": reason,
            "suggestion": suggestion,
        }
    except Exception as exc:  # noqa: BLE001 - surface tracker failure, never a clean result
        return {
            "tracked": False,
            "detected": False,
            "checks": 0,
            "status": "unavailable",
            "progress_confirmed": False,
            "reason": f"stagnation tracker unavailable: {str(exc)[:160]}",
        }


def _hydrate_graph_from_local_findings(
    runtime: Any, findings: list[dict[str, Any]]
) -> None:
    """Attach local findings to the investigation graph when it is available."""
    activator = getattr(runtime, "activator", None)
    if activator is None:
        return
    for finding in findings:
        finding_id = str(finding.get("id") or "").strip()
        if not finding_id:
            continue
        finding_type = str(finding.get("type") or finding.get("finding_type") or "")
        source_tool = str(
            finding.get("source_tool") or finding.get("tool") or ""
        ).strip()
        endpoint = str(finding.get("endpoint") or finding.get("url") or "").strip()
        status = str(finding.get("status") or "").strip().lower()
        proof = "reproduced" if status in _VERIFIED_STATES else "unverified"
        refs = _evidence_refs(finding)
        if endpoint:
            try:
                # record_finding only anchors to an existing asset; without this
                # write the graph reported 0 assets on every restart even though
                # the engagement store had findings.
                activator.record_recon_asset(
                    "endpoint",
                    endpoint,
                    source=source_tool or "local_findings",
                    evidence_ref=refs[0] if refs else "",
                )
                chain = _endpoint_hierarchy(endpoint)
                if len(chain) >= 2:
                    parent = chain[1]
                    activator.record_asset_relationship(
                        parent,
                        "host" if "/" not in parent else "path",
                        endpoint,
                        "endpoint",
                        relationship="contains",
                        evidence_ref=refs[0] if refs else "",
                    )
            except Exception:
                pass
        try:
            activator.record_finding(
                finding_id,
                str(finding.get("title") or finding_type or finding_id),
                evidence_refs=refs,
                source_tool=source_tool,
                verification_status=proof,
                asset_key=endpoint or None,
            )
        except Exception:
            # Graph writes are optional planning data; never fail the brief.
            pass


def _local_hypotheses(
    engagement_id: str, db_path: Path | None = None
) -> list[dict[str, Any]]:
    """Load persisted hypotheses for the brief and graph hydration."""
    if db_path is None and _postgres_mode():
        try:
            from database.repositories.hypothesis_repository import (
                HypothesisRepository,
            )

            rows = HypothesisRepository().get_by_engagement(
                engagement_id, limit=100
            )
            return [dict(row) for row in rows if isinstance(row, dict)]
        except Exception:
            return []
    path = db_path or _default_db_path()
    if not path.exists():
        return []
    try:
        conn = sqlite3.connect(str(path))
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """SELECT id, description, root_cause_key, source_finding_id,
                          confidence, status, suggested_tools, created_at, updated_at
                   FROM hypotheses WHERE engagement_id = ?
                   ORDER BY confidence DESC LIMIT 100""",
                (engagement_id,),
            ).fetchall()
        finally:
            conn.close()
        return [dict(row) for row in rows]
    except Exception:
        return []


def _hydrate_graph_from_local_hypotheses(
    runtime: Any, hypotheses: list[dict[str, Any]]
) -> None:
    """Attach persisted hypotheses to the investigation graph."""
    activator = getattr(runtime, "activator", None)
    if activator is None:
        return
    for hypothesis in hypotheses:
        hypothesis_id = str(
            hypothesis.get("id") or hypothesis.get("hypothesis_id") or ""
        ).strip()
        description = str(hypothesis.get("description") or "").strip()
        if not hypothesis_id or not description:
            continue
        raw_tools = hypothesis.get("suggested_tools")
        if isinstance(raw_tools, str):
            try:
                raw_tools = json.loads(raw_tools)
            except (TypeError, ValueError):
                raw_tools = []
        suggested = [
            str(item).strip()
            for item in (raw_tools if isinstance(raw_tools, list) else [])
            if str(item).strip()
        ]
        try:
            activator.record_hypothesis(
                hypothesis_id,
                description,
                suggested_objective_ids=suggested,
            )
        except Exception:
            pass


def _spec_recall_block(
    engagement_id: str,
    *,
    objective: str,
    target: str,
    ctf: bool = False,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Automatically recall applicable SPEC experience for the brief."""
    query_parts = [str(objective or "").strip(), str(target or "").strip()]
    if ctf:
        query_parts.append("ctf web exploitation flags")
    query = " ".join(part for part in query_parts if part).strip()
    if not query:
        query = "security assessment"
    try:
        from spec.service import SpecService

        service = None
        tenant_id = ""
        if db_path is None and not _postgres_mode():
            db_path = _default_db_path()
        if db_path is not None and _postgres_mode() is False:
            if not db_path.exists():
                return {
                    "available": False,
                    "objective": query,
                    "reason": "local database not found",
                    "applicable_count": 0,
                    "candidates": [],
                    "packet": "",
                    "intents": [],
                }
            from spec.store import get_spec_store

            conn = sqlite3.connect(str(db_path))
            try:
                row = conn.execute(
                    "SELECT org_id FROM engagements WHERE id = ?",
                    (engagement_id,),
                ).fetchone()
            finally:
                conn.close()
            tenant_id = str(row[0] or "").strip() if row else ""
            if tenant_id:
                service = SpecService(store=get_spec_store(str(db_path)))
            else:
                return {
                    "available": False,
                    "objective": query,
                    "reason": (
                        "engagement has no owning tenant; SPEC recall is refused"
                    ),
                    "applicable_count": 0,
                    "candidates": [],
                    "packet": "",
                    "intents": [],
                }

        if service is None:
            service = SpecService()
        result = service.recall_for_objective(
            query,
            engagement_id=engagement_id,
            tenant_id=tenant_id,
            limit=3,
            max_chars=4000,
        )
        data = result.to_dict()
        candidates = []
        for match in data.get("candidates") or []:
            if not isinstance(match, dict):
                continue
            candidates.append(
                {
                    "experience_id": match.get("experience_id", ""),
                    "category": match.get("category", ""),
                    "objective": match.get("objective", ""),
                    "applicable": bool(match.get("applicable")),
                    "score": match.get("score", 0),
                    "state": match.get("state", ""),
                    "exclusion_reasons": list(match.get("exclusion_reasons") or [])[:3],
                    "evidence_refs": list(match.get("evidence_refs") or [])[:5],
                }
            )
        return {
            "available": True,
            "objective": data.get("objective", query),
            "reason": data.get("reason", ""),
            "applicable_count": int(data.get("applicable") or 0),
            "candidates": candidates[:5],
            "packet": str(data.get("packet") or "")[:4000],
            "intents": list(data.get("intents") or [])[:5],
        }
    except Exception as exc:  # noqa: BLE001 - recall must never break the brief
        return {
            "available": False,
            "objective": query,
            "reason": str(exc)[:200],
            "applicable_count": 0,
            "candidates": [],
            "packet": "",
            "intents": [],
        }


def _load_verification_row(
    engagement_id: str, finding_id: str, db_path: Path | None = None
) -> dict[str, Any] | None:
    """Read the latest verification_results row for one local finding."""
    if db_path is None and _postgres_mode():
        try:
            from spec.verification_authority import load_verification_for_finding

            return load_verification_for_finding(engagement_id, finding_id)
        except Exception:  # noqa: BLE001 - unreadable authority means no proof
            return None
    path = db_path or _default_db_path()
    if not path.exists():
        return None
    try:
        conn = sqlite3.connect(str(path))
        conn.row_factory = sqlite3.Row
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='verification_results'"
            ).fetchone()
            if exists is None:
                return None
            row = conn.execute(
                "SELECT * FROM verification_results "
                "WHERE engagement_id = ? AND finding_id = ? "
                "ORDER BY created_at DESC LIMIT 1",
                (engagement_id, finding_id),
            ).fetchone()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - unreadable store is unresolved
        return None
    if not row:
        return None
    try:
        from spec.verification_authority import _normalize_local_record

        return _normalize_local_record(dict(row))
    except Exception:
        return dict(row)


def _hydrate_learning_finding(
    finding: dict[str, Any], verification: dict[str, Any]
) -> dict[str, Any]:
    """Attach a persisted verification row to a local finding for SPEC learning.

    The finding row itself carries no canonical proof block; the learner reads
    it from the persisted verification_results row, which it re-loads and
    validates again. This mapping only points it at the row.
    """
    evidence = verification.get("evidence")
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence)
        except (TypeError, ValueError):
            evidence = {}
    if not isinstance(evidence, dict):
        evidence = {}

    refs: list[str] = []
    for key in ("evidence_refs", "control_refs", "artifacts"):
        value = verification.get(key)
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (TypeError, ValueError):
                value = []
        if isinstance(value, dict):
            value = [value]
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    item = item.get("path") or item.get("ref") or item.get("id")
                if item not in (None, "") and str(item) not in refs:
                    refs.append(str(item))

    real_http = evidence.get("real_http")
    if real_http is None:
        proof_reference = verification.get("proof_reference")
        if isinstance(proof_reference, dict):
            real_http = proof_reference.get("real_http")

    hydrated = dict(finding)
    hydrated["verification"] = {
        "status": verification.get("proof_status") or "",
        "proof_status": verification.get("proof_status") or "",
        "verification_result_id": verification.get("id")
        or verification.get("verification_result_id")
        or "",
        "contract_id": verification.get("contract_id") or "",
        "contract_version": verification.get("contract_version") or "",
        "verifier_id": verification.get("verifier_id") or "",
        "verifier_version": verification.get("verifier_version") or "",
        "timestamp": verification.get("created_at")
        or verification.get("verification_timestamp")
        or "",
        "real_http": real_http is True,
        "evidence_refs": refs,
        "proof_evidence_refs": refs,
        "reason": verification.get("error") or "",
    }
    return hydrated


def _load_replan_decisions(
    engagement_id: str, *, db_path: Path | None = None, limit: int = 50
) -> list[dict[str, Any]]:
    """Persisted supervision replan decisions not yet handed to SPEC."""
    try:
        from supervision import progress as prog_service

        rows = prog_service.list_replan_decisions(
            engagement_id, limit=limit, db_path=db_path
        )
        learned = prog_service.learned_replan_decision_ids(
            engagement_id, db_path=db_path
        )
    except Exception:
        return []
    return [
        row
        for row in rows
        if isinstance(row, dict)
        and str(row.get("id") or "").strip() not in learned
    ]


def _mark_learned_replan_decisions(
    engagement_id: str,
    rows: list[dict[str, Any]],
    report: dict[str, Any],
    db_path: Path | None,
) -> int:
    """Mark the decisions the learner accepted so a later brief skips them."""
    row_ids = {
        str(row.get("id") or row.get("decision_id") or "").strip()
        for row in rows
    } - {""}
    if not row_ids:
        return 0
    recorded: dict[str, dict[str, Any]] = {}
    for item in report.get("decisions") or []:
        if not isinstance(item, dict) or not item.get("recorded"):
            continue
        decision_id = str(item.get("finding_id") or "").strip()
        if decision_id in row_ids:
            recorded.setdefault(decision_id, item)
    if not recorded:
        return 0
    try:
        from supervision import progress as prog_service
    except Exception:
        return 0
    marked = 0
    for decision_id, item in recorded.items():
        if prog_service.mark_replan_decision_learned(
            engagement_id,
            decision_id,
            relation=str(item.get("relation") or ""),
            reason=str(item.get("reason") or ""),
            db_path=db_path,
        ):
            marked += 1
    return marked


def _merge_spec_learning(
    base: dict[str, Any], extra: dict[str, Any]
) -> dict[str, Any]:
    """Add a second learning pass (e.g. the current replan) to the brief block."""
    if not isinstance(extra, dict) or not extra.get("available"):
        return base
    if not isinstance(base, dict) or not base.get("available"):
        return extra
    merged = dict(base)
    for key in (
        "attempted",
        "accepted",
        "verified_submissions",
        "diagnostic_submissions",
        "queued",
        "skipped",
        "replan_decisions",
        "replan_decisions_learned",
    ):
        if key in base or key in extra:
            merged[key] = int(merged.get(key) or 0) + int(extra.get(key) or 0)
    decisions = list(merged.get("decisions") or [])
    decisions.extend(item for item in extra.get("decisions") or [] if isinstance(item, dict))
    merged["decisions"] = decisions[:50]
    if merged.get("attempted"):
        merged["reason"] = (
            f"{merged.get('accepted', 0)}/{merged.get('attempted', 0)} "
            "outcome(s) accepted for learning"
        )
        if merged.get("queued"):
            merged["reason"] += f"; {merged['queued']} queued"
    elif extra.get("reason"):
        merged["reason"] = extra["reason"]
    return merged


def _spec_learning_block(
    runtime: Any,
    *,
    engagement_id: str,
    findings: list[dict[str, Any]],
    objective: str = "",
    db_path: Path | None = None,
    replan_decisions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Automatically persist this engagement's findings and replan decisions.

    The free-form path never runs the orchestrator's verification-close pass,
    so ``argus-intelligence`` performs it: every local finding is paired with
    its latest persisted ``verification_results`` row and handed to the same
    ``EngagementIntelligenceRuntime.record_investigation_outcomes`` learner the
    orchestrator uses. Persisted supervision replan decisions are adapted to
    the same decision contract (failed tool, reason, hypothesis) and learned
    as diagnostics. The learner — not this function — decides whether a result
    is verified; it re-reads and validates the persisted row and refuses
    metadata-only proof. Clean/unverified findings and failed verifications
    become diagnostics, never reusable experience.
    """
    try:
        from spec.service import spec_enabled

        if not spec_enabled():
            return {"available": False, "reason": "SPEC disabled", "attempted": 0}
    except Exception as exc:  # noqa: BLE001 - learning must not break the brief
        return {"available": False, "reason": f"SPEC unavailable: {exc}", "attempted": 0}
    decision_rows = [
        row for row in (replan_decisions or []) if isinstance(row, dict)
    ]
    if not findings and not decision_rows:
        return {
            "available": True,
            "attempted": 0,
            "accepted": 0,
            "verified_submissions": 0,
            "diagnostic_submissions": 0,
            "queued": 0,
            "replan_decisions": 0,
            "replan_decisions_learned": 0,
            "reason": "no local findings or replan decisions",
        }
    hydrated: list[dict[str, Any]] = []
    for finding in findings[:200]:
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("id") or finding.get("finding_id") or "").strip()
        if not finding_id:
            continue
        row = _load_verification_row(engagement_id, finding_id, db_path)
        hydrated.append(
            _hydrate_learning_finding(finding, row) if row else dict(finding)
        )
    try:
        from orchestrator_pkg.planning.investigation_learning import (
            replan_decisions_to_events,
        )

        decision_events = (
            replan_decisions_to_events(decision_rows) if decision_rows else []
        )
    except Exception as exc:  # noqa: BLE001 - learning is off the critical path
        return {
            "available": False,
            "reason": f"SPEC decision adaptation failed: {exc}",
            "attempted": 0,
        }
    if not hydrated and not decision_events:
        return {
            "available": True,
            "attempted": 0,
            "accepted": 0,
            "verified_submissions": 0,
            "diagnostic_submissions": 0,
            "queued": 0,
            "replan_decisions": 0,
            "replan_decisions_learned": 0,
            "reason": "no evaluated findings or replan decisions with a failed tool",
        }
    try:
        report = runtime.record_investigation_outcomes(
            findings=hydrated,
            decisions=decision_events,
            objective=str(objective or "").strip(),
            synchronous=True,
        )
        data = report.to_dict() if hasattr(report, "to_dict") else {}
        data["replan_decisions"] = len(decision_events)
        data["replan_decisions_learned"] = _mark_learned_replan_decisions(
            engagement_id, decision_rows, data, db_path
        )
        return {"available": True, **data}
    except Exception as exc:  # noqa: BLE001 - learning is off the critical path
        return {"available": False, "reason": f"SPEC learning failed: {exc}", "attempted": 0}


def _planner_todos(runtime: Any, engagement_id: str) -> list[dict[str, str]]:
    activator = getattr(runtime, "activator", None)
    if activator is None:
        return []
    try:
        repo = activator._repo()
    except Exception:
        repo = None
    finder = getattr(repo, "find_todos_for_engagement", None)
    if not callable(finder):
        return []
    todos: list[dict[str, str]] = []
    try:
        rows = finder(engagement_id)
    except Exception:
        return []
    for row in list(rows or [])[:50]:
        if not isinstance(row, dict):
            continue
        raw_status = str(row.get("status") or "open").strip().lower()
        if raw_status in {"done", "cancelled"}:
            continue
        payload = row.get("payload")
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except (ValueError, TypeError):
                payload = {}
        if not isinstance(payload, dict):
            payload = {}
        objective = str(payload.get("objective") or "").strip()
        if objective:
            content = objective
        else:
            # Internal keys are readable enough after separators become spaces;
            # prefer item_key over the opaque coverage_gap_key.
            fallback = str(
                payload.get("title")
                or payload.get("item_key")
                or payload.get("coverage_gap_key")
                or row.get("todo_type")
                or "planner task"
            ).strip()
            content = " ".join(part for part in re.split(r"[_:/|]+", fallback) if part)
        if not content:
            continue
        todos.append(
            {
                "content": " ".join(content.split())[:180],
                "status": "in_progress" if raw_status == "in_progress" else "pending",
                "priority": "medium",
            }
        )
    return todos


def _verification_ref_list(verification: dict[str, Any], *keys: str) -> list[str]:
    """Normalise persisted evidence/control/artifact references."""
    refs: list[str] = []
    for key in keys:
        value = verification.get(key)
        if isinstance(value, str):
            text = value.strip()
            if not text:
                continue
            try:
                value = json.loads(text)
            except (TypeError, ValueError):
                value = [text]
        if isinstance(value, dict):
            value = [value]
        if not isinstance(value, (list, tuple)):
            continue
        for item in value:
            if isinstance(item, dict):
                item = item.get("path") or item.get("ref") or item.get("id")
            if item in (None, ""):
                continue
            text = str(item).strip()
            if text and text not in refs:
                refs.append(text)
    return refs


def _verification_proof_row(verification: dict[str, Any] | None) -> dict[str, Any]:
    """Validate a persisted verification_results row against the proof contract.

    Mirrors `agent/blitz/objectives.py::apply_verification_result` and the
    assessment-side proof predicate: a reproduced status, a persisted result
    id, a contract id and at least one captured evidence or control reference.
    A finding's own status string is never proof.
    """
    if not isinstance(verification, dict) or not verification:
        return {
            "verified": False,
            "proof_status": "",
            "result_id": "",
            "contract_id": "",
            "evidence_refs": [],
            "control_refs": [],
            "reason": "no persisted verification result",
            "real_http": False,
        }
    proof_status = str(verification.get("proof_status") or "").strip().lower()
    result_id = str(
        verification.get("id") or verification.get("verification_result_id") or ""
    ).strip()
    contract_id = str(verification.get("contract_id") or "").strip()
    evidence_block = verification.get("evidence")
    if isinstance(evidence_block, str):
        try:
            evidence_block = json.loads(evidence_block)
        except (TypeError, ValueError):
            evidence_block = {}
    if not isinstance(evidence_block, dict):
        evidence_block = {}
    evidence_refs = _verification_ref_list(
        verification, "evidence_refs", "artifacts"
    )
    if not evidence_refs:
        evidence_refs = _verification_ref_list(
            evidence_block, "evidence_refs", "artifacts"
        )
    control_refs = _verification_ref_list(verification, "control_refs")
    if not control_refs:
        control_refs = _verification_ref_list(evidence_block, "control_refs")
    verified = bool(
        proof_status == "reproduced"
        and result_id
        and contract_id
        and (evidence_refs or control_refs)
    )
    if verified:
        reason = "reproduced with persisted proof"
    elif proof_status == "reproduced":
        reason = "reproduced claim missing persisted result id, contract id, or proof references"
    elif proof_status:
        reason = f"latest attempt was {proof_status}"
    else:
        reason = "no persisted verification result"
    real_http = evidence_block.get("real_http")
    if real_http is None:
        proof_reference = verification.get("proof_reference")
        if isinstance(proof_reference, dict):
            real_http = proof_reference.get("real_http")
    return {
        "verified": verified,
        "proof_status": proof_status,
        "result_id": result_id,
        "contract_id": contract_id,
        "evidence_refs": evidence_refs,
        "control_refs": control_refs,
        "reason": reason,
        "real_http": real_http is True,
    }


def _verification_block(
    engagement_id: str, findings: list[dict[str, Any]], db_path: Path | None = None
) -> dict[str, Any]:
    """Account for persisted proof on every finding; never trust claimed status."""
    terminal_closed = {"REJECTED", "DISMISSED"}
    verified_claim_statuses = {"CONFIRMED", "VERIFIED", "FINALIZED"}
    failed_statuses = {
        "not_reproduced",
        "inconclusive",
        "unsupported",
        "blocked",
        "failed",
        "error",
    }
    rows: list[dict[str, Any]] = []
    unverified_rows: list[dict[str, Any]] = []
    verified_ids: list[str] = []
    counts = {
        "total": 0,
        "attempted": 0,
        "verified": 0,
        "confirmed": 0,
        "unverified": 0,
        "failed": 0,
        "reproduced": 0,
        "confirmed_claims": 0,
    }
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("id") or finding.get("finding_id") or "").strip()
        if not finding_id:
            continue
        counts["total"] += 1
        verification = _load_verification_row(engagement_id, finding_id, db_path)
        proof = _verification_proof_row(verification)
        raw_status = str(
            finding.get("status") or finding.get("verification_status") or ""
        ).strip().upper()
        closed = raw_status in terminal_closed
        claims_confirmed = raw_status in verified_claim_statuses or (
            finding.get("verified") is True
        )
        has_row = isinstance(verification, dict) and bool(verification)
        if has_row:
            counts["attempted"] += 1
        if proof["proof_status"] == "reproduced":
            counts["reproduced"] += 1
        if proof["verified"]:
            counts["verified"] += 1
            verified_ids.append(finding_id)
            if not closed:
                counts["confirmed"] += 1
        else:
            if not closed:
                counts["unverified"] += 1
                if proof["proof_status"] in failed_statuses:
                    counts["failed"] += 1
                if claims_confirmed:
                    counts["confirmed_claims"] += 1
        row = {
            "id": finding_id,
            "title": str(
                finding.get("title")
                or finding.get("type")
                or finding.get("finding_type")
                or ""
            ).strip()[:160],
            "type": str(
                finding.get("type") or finding.get("finding_type") or ""
            ).strip()[:80],
            "severity": str(finding.get("severity") or "").strip().upper()
            or "UNKNOWN",
            "endpoint": str(
                finding.get("endpoint") or finding.get("url") or finding.get("target") or ""
            ).strip()[:300],
            "status": raw_status or "UNKNOWN",
            "verified": bool(proof["verified"]),
            "proof_status": proof["proof_status"],
            "verification_result_id": proof["result_id"],
            "contract_id": proof["contract_id"],
            "reason": proof["reason"],
        }
        if not closed and not proof["verified"]:
            unverified_rows.append(row)
        rows.append(row)
    priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    unverified_rows.sort(
        key=lambda item: (priority.get(item["severity"], 9), item["id"])
    )
    next_actions: list[str] = []
    if unverified_rows:
        next_actions.append(
            "Verify unverified findings with verification_agent or finding_verifier "
            "(pass finding_id) and persist matching evidence/control references "
            "before claiming confirmation."
        )
    if counts["confirmed_claims"]:
        next_actions.append(
            "Replace unsupported confirmed claims with a persisted reproduced "
            "verification result or mark the finding pending/rejected."
        )
    return {
        "available": True,
        "total": counts["total"],
        "attempted": counts["attempted"],
        "verified": counts["verified"],
        "confirmed": counts["confirmed"],
        "unverified": counts["unverified"],
        "failed": counts["failed"],
        "reproduced": counts["reproduced"],
        "confirmed_claims": counts["confirmed_claims"],
        "verified_finding_ids": verified_ids[:200],
        "findings": rows[:30],
        "unverified_findings": unverified_rows[:10],
        "next_actions": next_actions,
    }


def _completion_block(
    *,
    verification: dict[str, Any],
    findings: list[dict[str, Any]],
    objectives: dict[str, Any] | None = None,
    replan: dict[str, Any] | None = None,
    strategy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Finding-level completion gate with the same proof rules as Blitz/TS.

    Completion is blocked while findings are not terminal, while any active
    finding lacks a persisted reproduced verification result, while a confirmed
    claim has no proof, or while a high-severity goal is unproven. Objective
    blockers are surfaced for visibility; unresolved CTF flag objectives also
    block completion.
    """
    gaps: list[str] = []
    terminal = {"CONFIRMED", "REJECTED", "FINALIZED", "DISMISSED"}
    closed = {"REJECTED", "DISMISSED"}
    verified_ids = {
        str(item) for item in verification.get("verified_finding_ids") or [] if str(item)
    }
    active_statuses: dict[str, int] = {}
    eligible_goals = 0
    proven_goals = 0
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        finding_id = str(finding.get("id") or finding.get("finding_id") or "").strip()
        if not finding_id:
            continue
        status = str(finding.get("status") or "PENDING").strip().upper() or "PENDING"
        if status not in terminal:
            active_statuses[status] = active_statuses.get(status, 0) + 1
        if status in closed:
            continue
        severity = str(finding.get("severity") or "").strip().upper()
        if severity in {"HIGH", "CRITICAL"}:
            eligible_goals += 1
            if finding_id in verified_ids:
                proven_goals += 1
    pending = sum(active_statuses.values())
    if pending:
        gaps.append(
            f"unverified candidates: {pending} finding(s) remain "
            + "/".join(sorted(active_statuses))
        )
    total = int(verification.get("total") or 0)
    attempted = int(verification.get("attempted") or 0)
    confirmed = int(verification.get("confirmed") or 0)
    claims = int(verification.get("confirmed_claims") or 0)
    active_findings = sum(
        1
        for finding in findings
        if isinstance(finding, dict)
        and str(finding.get("status") or "PENDING").strip().upper() not in closed
    )
    if active_findings > 0 and attempted == 0:
        gaps.append(
            f"verification not attempted: 0 of {total} finding(s) tested"
        )
    elif attempted > 0 and confirmed == 0 and claims > 0:
        gaps.append(
            f"verification inconclusive: 0 of {attempted} attempt(s) confirmed"
        )
    if claims > 0:
        gaps.append(
            f"verification inconclusive: {claims} confirmed claim(s) have no "
            "persisted reproduced verification result"
        )
    if eligible_goals > 0 and proven_goals < eligible_goals:
        gaps.append(
            f"goal unproven: {eligible_goals - proven_goals} of {eligible_goals} "
            "finding goal(s) not proven"
        )
    unresolved_objectives = [
        item
        for item in (objectives or {}).get("unresolved") or []
        if isinstance(item, dict)
    ]
    ctf_unresolved = [
        item for item in unresolved_objectives if item.get("kind") == "ctf_flag"
    ]
    if ctf_unresolved:
        gaps.append(
            f"goal unproven: {len(ctf_unresolved)} CTF flag objective(s) unresolved"
        )
    objectives_complete = bool(
        (objectives or {}).get("tracked") and (objectives or {}).get("complete")
    )
    if total == 0 and not objectives_complete:
        gaps.append(
            "no candidate outcomes: no findings recorded as confirmed or rejected"
        )
    assessment_goal_proven = (
        pending == 0
        and proven_goals == eligible_goals
        and claims == 0
        and not ctf_unresolved
        and (total > 0 or objectives_complete)
    )
    if not assessment_goal_proven:
        gaps.append("assessment goal still open")
    blockers: list[str] = []
    for source in (replan or {}, strategy or {}):
        if not isinstance(source, dict) or not source.get("blocker"):
            continue
        blocker = source.get("blocker")
        if isinstance(blocker, dict):
            blockers.append(
                str(
                    blocker.get("reason")
                    or blocker.get("detail")
                    or "operator decision required"
                )[:300]
            )
        else:
            blockers.append(str(blocker)[:300])
        break
    for blocker in blockers:
        gaps.append(f"blocker: {blocker}")
    complete = not gaps
    if complete:
        status = "COMPLETED"
    elif blockers:
        status = "BLOCKED"
    else:
        status = "COMPLETED_WITH_GAPS"
    return {
        "available": True,
        "complete": complete,
        "status": status,
        "gaps": gaps,
        "blockers": blockers,
        "reasons": [] if complete else ["explicit limitations recorded"],
        "verification": {
            "total": total,
            "attempted": attempted,
            "verified": int(verification.get("verified") or 0),
            "confirmed": confirmed,
            "unverified": int(verification.get("unverified") or 0),
        },
        "objectives": {
            "tracked": bool((objectives or {}).get("tracked")),
            "complete": bool((objectives or {}).get("complete")),
            "unresolved": [
                {
                    "id": item.get("id"),
                    "kind": item.get("kind"),
                    "description": str(item.get("description") or "")[:160],
                }
                for item in unresolved_objectives[:10]
            ],
        },
    }


def _suggested_todos(
    *,
    hypotheses: list[dict[str, Any]],
    selected_objectives: list[dict[str, Any]],
    planner_todos: list[dict[str, str]],
    ctf: dict[str, Any] | None = None,
    spec_recall: dict[str, Any] | None = None,
    stagnation: dict[str, Any] | None = None,
    supervision: dict[str, Any] | None = None,
    offensive: dict[str, Any] | None = None,
    discoveries: list[dict[str, Any]] | None = None,
    verification: dict[str, Any] | None = None,
) -> list[dict[str, str]]:
    todos: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(content: Any, priority: str, status: str = "pending") -> None:
        if len(todos) >= _MAX_TODOS:
            return
        text = " ".join(str(content or "").split())[:180]
        if not text or text.lower() in seen:
            return
        seen.add(text.lower())
        todo_status = status if status in {"pending", "in_progress", "completed", "cancelled"} else "pending"
        todos.append(
            {"content": text, "status": todo_status, "priority": priority}
        )

    if isinstance(ctf, dict) and ctf.get("tracked"):
        for flag in ctf.get("flags") or []:
            if not isinstance(flag, dict):
                continue
            if flag.get("status") == "captured":
                continue
            flag_id = str(flag.get("flag_id") or "").strip()
            label = str(flag.get("label") or "").strip()
            if not flag_id:
                continue
            name = f"{flag_id} ({label})" if label and label != flag_id else flag_id
            add(f"Find and capture CTF flag {name}", "high")
        if not ctf.get("flags") and ctf.get("objective") and not ctf.get("complete"):
            add(f"CTF objective: {ctf['objective']}", "high")
        if ctf.get("tracked") and ctf.get("flag_format_missing"):
            add(
                "Record the CTF flag format (for example prefix{...}) and each flag objective",
                "medium",
            )

    if isinstance(verification, dict) and verification.get("available"):
        unverified_items = [
            item
            for item in verification.get("unverified_findings") or []
            if isinstance(item, dict)
        ]
        for item in unverified_items[:3]:
            finding_id = str(item.get("id") or "").strip()
            if not finding_id:
                continue
            label = str(item.get("title") or item.get("type") or finding_id).strip()
            severity = str(item.get("severity") or "").upper()
            reason = str(item.get("reason") or "no persisted reproduced verification result")
            priority = "high" if severity in {"CRITICAL", "HIGH"} else "medium"
            add(
                f"Verify finding {finding_id} ({label}) via verification_agent or "
                f"finding_verifier with finding_id={finding_id}: {reason}",
                priority,
            )
        claims = int(verification.get("confirmed_claims") or 0)
        if claims > 0 and not unverified_items:
            add(
                f"Replace {claims} unsupported confirmed claim(s) with a persisted "
                "reproduced verification result or mark them pending",
                "high",
            )

    if isinstance(spec_recall, dict):
        for candidate in spec_recall.get("candidates") or []:
            if not isinstance(candidate, dict) or not candidate.get("applicable"):
                continue
            experience_id = str(candidate.get("experience_id") or "").strip()
            category = str(candidate.get("category") or "").strip()
            objective_text = str(candidate.get("objective") or "").strip()
            label = objective_text or category or experience_id
            if label:
                add(f"Apply SPEC experience {label} ({experience_id})", "high")

    if isinstance(stagnation, dict) and stagnation.get("detected"):
        add(
            "Strategy change: "
            + str(
                stagnation.get("suggestion")
                or "try a different approach and mark the blocked lead"
            ),
            "high",
        )

    if isinstance(offensive, dict) and offensive.get("available"):
        for objective in offensive.get("objectives") or []:
            if not isinstance(objective, dict):
                continue
            title = str(
                objective.get("title")
                or objective.get("statement")
                or objective.get("objective_id")
                or ""
            ).strip()
            if not title:
                continue
            question = str(objective.get("security_question") or "").strip()
            content = f"Investigate objective: {title}"
            if question and question.lower() not in title.lower():
                content += f" — {question}"
            add(content, "high")
        for hypothesis in offensive.get("hypotheses") or []:
            if not isinstance(hypothesis, dict):
                continue
            statement = str(
                hypothesis.get("statement") or hypothesis.get("description") or ""
            ).strip()
            if statement:
                add(f"Test offensive hypothesis: {statement}", "high")

    if isinstance(supervision, dict) and supervision.get("available"):
        replan = supervision.get("replan") or {}
        strategy = supervision.get("strategy") or {}
        active = strategy.get("active") or {}
        evaluation = supervision.get("evaluation") or {}
        failed_tools = [str(item) for item in evaluation.get("failed_tools") or [] if str(item).strip()]
        if failed_tools:
            add(
                "Tool failure fallback: "
                + ", ".join(failed_tools[:4])
                + " unavailable or failing — choose an available alternative instead of repeating the same call",
                "high",
            )
        for alternative in replan.get("alternatives") or []:
            if not isinstance(alternative, dict) or not alternative.get("viable"):
                continue
            name = str(alternative.get("name") or alternative.get("strategy_key") or "").strip()
            if not name:
                continue
            alt_tools = [str(tool) for tool in alternative.get("tools") or [] if str(tool).strip()]
            suffix = f" using {', '.join(alt_tools[:3])}" if alt_tools else ""
            add(f"Alternative strategy: {name}{suffix}", "high")
        for item in replan.get("todos") or []:
            if isinstance(item, dict):
                add(item.get("content"), item.get("priority") or "high", item.get("status") or "pending")
            elif isinstance(item, str):
                add(item, "high")
        selected = (
            replan.get("selected_strategy")
            or active.get("strategy")
            or {}
        )
        if selected:
            label = selected.get("name") or selected.get("strategy_key") or "active strategy"
            methodology = str(selected.get("methodology") or "").strip()
            add(f"Strategy: {label} — {methodology}".rstrip(" —"), "high")
            if selected.get("hypothesis"):
                add(f"Hypothesis: {selected.get('hypothesis')}", "high")
            tools = [str(tool) for tool in selected.get("tools") or [] if str(tool).strip()]
            if tools:
                add(
                    f"Use tool(s) {', '.join(tools[:4])} for "
                    f"{selected.get('strategy_key') or 'the selected strategy'}",
                    "high",
                )
        blocker = replan.get("blocker") or strategy.get("blocker")
        if blocker:
            add(
                "Blocker: "
                + str(blocker.get("reason") or "investigation blocked; operator decision required"),
                "high",
            )
        activation = supervision.get("activation") or {}
        if activation.get("loaded") and activation.get("skill_id"):
            add(
                f"Apply loaded skill {activation['skill_id']} after loading its full document with the skill tool: "
                f"{activation.get('selection_reason') or activation.get('reason') or 'selected for this context'}",
                "high",
            )
            missing = activation.get("missing_dependencies") or []
            if missing:
                add(
                    "Missing skill prerequisite: " + "; ".join(str(item) for item in missing[:2]),
                    "medium",
                )
        elif activation.get("skill_id"):
            add(
                f"Skill {activation.get('skill_id')} not executed: "
                f"{activation.get('reason') or 'unavailable'}",
                "medium",
            )
        objectives_block = supervision.get("objectives") or {}
        for item in objectives_block.get("unresolved") or []:
            if not isinstance(item, dict):
                continue
            if str(item.get("kind") or "") in {
                "ctf",
                "ctf_flag",
                "engagement",
                "blocker",
            }:
                continue
            add(
                f"Objective {item.get('id')}: {item.get('description')} "
                f"(status {item.get('status')})",
                "high",
            )
        if objectives_block.get("tracked") and objectives_block.get("complete"):
            add(
                f"Objectives verified ({objectives_block.get('verified')}/"
                f"{objectives_block.get('total')}); prepare the report from verified evidence",
                "medium",
            )

    for discovery in discoveries or []:
        if not isinstance(discovery, dict):
            continue
        statement = str(
            discovery.get("summary")
            or discovery.get("statement")
            or discovery.get("title")
            or discovery.get("content")
            or ""
        ).strip()
        if not statement:
            continue
        discovery_id = str(discovery.get("id") or discovery.get("discovery_id") or "").strip()
        discovery_type = str(discovery.get("discovery_type") or discovery.get("type") or "finding").strip()
        prefix = f"Review shared discovery {discovery_id} ({discovery_type}): " if discovery_id else f"Review shared discovery ({discovery_type}): "
        add(prefix + statement, "high")

    for hypothesis in hypotheses:
        if not isinstance(hypothesis, dict):
            continue
        if (
            str(hypothesis.get("verification_state") or "").strip().lower()
            in _VERIFIED_STATES
        ):
            continue
        hypothesis_id = str(hypothesis.get("hypothesis_id") or "").strip()
        description = str(hypothesis.get("description") or "").strip()
        label = f"{hypothesis_id}: {description}".strip(": ").strip()
        if not label:
            continue
        suggested_ids = hypothesis.get("suggested_objective_ids") or []
        add(
            f"Test hypothesis {label}",
            "high" if suggested_ids else "medium",
        )

    for index, record in enumerate(selected_objectives):
        objective_id = str(record.get("objective_id") or "").strip()
        name = str(record.get("name") or "").strip()
        tools = [
            str(tool)
            for tool in record.get("usable_tools") or []
            if str(tool).strip()
        ]
        if not objective_id and not name:
            continue
        # Lead with the human-readable name; keep the taxonomy id for lookup.
        if name and objective_id and name != objective_id:
            label = f"{name} ({objective_id})"
        else:
            label = name or objective_id
        tool_text = f" — run {', '.join(tools[:4])}" if tools else ""
        add(
            f"SPEC {label}{tool_text}",
            "high" if index < 2 else "medium",
        )

    for todo in planner_todos:
        add(
            todo.get("content"),
            todo.get("priority") or "medium",
            todo.get("status") or "pending",
        )

    return todos


def _incremental_intelligence_block(
    engagement_id: str,
    *,
    objective: str = "",
    limit: int = 5,
) -> dict[str, Any]:
    """Retrieve current Incremental Intelligence for the free-form brief.

    The conversational path bypasses the orchestrator planner, so without this
    the verified angles and ineffective approaches accumulated by earlier
    engagements were never surfaced (and no usage history was recorded).
    Failure isolated: the brief still returns when the service is unavailable.
    """
    try:
        from incremental_intelligence.service import (
            get_incremental_service,
            incremental_intelligence_enabled,
        )

        if not incremental_intelligence_enabled():
            return {
                "available": False,
                "reason": "Incremental Intelligence is disabled",
                "authorization": {"grants_execution": False},
            }
        service = get_incremental_service()
        result = service.retrieve(
            engagement_id,
            objective=str(objective or ""),
            limit=limit,
            purpose="planning",
        )
        data = result.to_dict() if hasattr(result, "to_dict") else {}
        data.setdefault("available", bool(getattr(result, "available", False)))
        data.setdefault("authorized", bool(getattr(result, "authorized", False)))
        data.setdefault("authorization", {"grants_execution": False})
        return data
    except Exception as exc:  # noqa: BLE001 - brief must survive
        return {
            "available": False,
            "reason": str(exc)[:200],
            "authorization": {"grants_execution": False},
        }


def _summarize_activation(skill: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(skill, dict) or not skill:
        return {}
    tool_selection = skill.get("tool_selection") or {}
    mapped_tools = list(skill.get("mapped_tools") or [])
    if not mapped_tools:
        mapped_tools = [
            str(item.get("tool") or "")
            for item in tool_selection.get("selected") or []
            if isinstance(item, dict) and item.get("tool")
        ]
    candidates = [
        {
            "id": item.get("id"),
            "reason": item.get("reason"),
            "score": item.get("score"),
        }
        for item in (skill.get("candidates_considered") or [])[:3]
        if isinstance(item, dict)
    ]
    excluded_candidates = [
        {
            "id": item.get("id"),
            "reason": str(item.get("reason") or "")[:300],
            "score": item.get("score"),
        }
        for item in (skill.get("excluded_candidates") or skill.get("excluded") or [])[:10]
        if isinstance(item, dict)
    ]
    role_eligible = skill.get("role_eligible")
    return {
        "loaded": bool(skill.get("loaded")),
        "role": str(skill.get("role") or ""),
        "role_eligible": None if role_eligible is None else bool(role_eligible),
        "skill_id": str(skill.get("skill_id") or ""),
        "skill_name": str(skill.get("skill_name") or ""),
        "reason": str(skill.get("reason") or "")[:500],
        "selection_reason": str(skill.get("selection_reason") or "")[:500],
        "receipt_id": str(skill.get("receipt_id") or skill.get("id") or ""),
        "mapped_tools": mapped_tools[:8],
        "missing_dependencies": list(skill.get("missing_dependencies") or [])[:8],
        "executed": False,
        "reused": bool(skill.get("reused")),
        "procedures": list(skill.get("procedures") or [])[:6],
        "instructions_excerpt": str(skill.get("instructions_excerpt") or "")[:1200],
        "candidates_considered": candidates,
        "excluded_candidates": excluded_candidates,
        "phase": str(skill.get("phase") or ""),
        "domain": str(skill.get("domain") or ""),
    }


def _summarize_replan(result: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(result, dict):
        return {}
    alternatives = [
        {
            "strategy_key": item.get("strategy_key"),
            "name": item.get("name"),
            "viable": bool(item.get("viable")),
            "reason": item.get("reason", ""),
            "tools": list(item.get("tools") or [])[:4],
            "used_before": bool(item.get("used_before")),
        }
        for item in (result.get("alternatives") or [])[:10]
        if isinstance(item, dict)
    ]
    negative = [
        {
            "id": item.get("id"),
            "hypothesis_id": item.get("hypothesis_id"),
            "reason": str(item.get("reason") or "")[:300],
            "reconsideration_conditions": str(item.get("reconsideration_conditions") or "")[:300],
        }
        for item in (result.get("negative_results_considered") or [])[:5]
        if isinstance(item, dict)
    ]
    spec = result.get("spec") if isinstance(result.get("spec"), dict) else {}
    return {
        "replanned": bool(result.get("replanned")),
        "reason": str(result.get("reason") or ""),
        "decision_id": str(result.get("decision_id") or ""),
        "trigger_reason": str(result.get("trigger_reason") or "")[:500],
        "domain": str(result.get("domain") or ""),
        "failed_strategy": result.get("failed_strategy") or {},
        "selected_strategy": result.get("selected_strategy") or {},
        "hypothesis_id": str(result.get("hypothesis_id") or ""),
        "hypothesis": str(result.get("hypothesis") or ""),
        "tools": list(result.get("tools") or [])[:6],
        "activation": _summarize_activation(result.get("skill")),
        "alternatives": alternatives,
        "negative_results_considered": negative,
        "spec_experience_ids": list(result.get("spec_experience_ids") or [])[:5],
        "spec_available": bool(spec.get("available")),
        "todos": list(result.get("todos") or [])[:6],
        "blocker": result.get("blocker"),
    }


def _sanitize_replan_skill_for_role(
    replan_block: dict[str, Any],
    *,
    role: str,
    skill_policy: dict[str, Any],
) -> dict[str, Any]:
    """Remove replan skill guidance for roles without library skill access.

    Defense in depth: the replan call is already role-gated, and this ensures a
    brief for an ineligible role (for example code-refactor) never retains
    selected skill data, procedures or an instructions excerpt.
    """
    if not replan_block or skill_policy.get("library"):
        return replan_block
    cleaned = dict(replan_block)
    cleaned["activation"] = _summarize_activation(
        {
            "loaded": False,
            "role": role,
            "role_eligible": False,
            "skill_id": "",
            "reason": str(skill_policy.get("reason") or ""),
        }
    )
    for key in ("selected_strategy", "failed_strategy"):
        item = cleaned.get(key)
        if not isinstance(item, dict):
            continue
        cleaned[key] = {
            field: value
            for field, value in item.items()
            if field
            not in {
                "skill_id",
                "skill_name",
                "skill_loaded",
                "skill_missing_dependencies",
            }
        }
    return cleaned


def _supervision_block(
    engagement_id: str,
    *,
    target: str,
    objective: str,
    ctf_objective: str,
    ctf_block: dict[str, Any],
    hypotheses: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    spec_recall: dict[str, Any],
    db_path: Path | None,
    role: str = "",
    stagnation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run objective, stagnation, replan and capability activation on the brief.

    Skill activation is role-aware: the coordinator (and other eligible roles)
    select skills within their policy phases; roles without security library
    access (for example code-refactor) get no library skill and an explicit
    role-policy reason. The coordinator still reuses a replan's skill; other
    roles never blindly inherit it.
    """
    block: dict[str, Any] = {
        "available": False,
        "reason": "",
        "goal": {},
        "objectives": {},
        "evaluation": {},
        "replan": {},
        "strategy": {},
        "activation": {},
        "capability_map": {},
    }
    try:
        from supervision import capabilities as cap_service
        from supervision import objectives as obj_service
        from supervision import progress as prog_service
    except Exception as exc:  # noqa: BLE001
        block["reason"] = f"supervision services unavailable: {exc}"[:200]
        return block
    try:
        # An explicit objective argument is an attempted goal claim: it is
        # passed to the goal guard so a mismatch is refused and recorded rather
        # than silently ignored or replacing the original objective.
        objective_text = " ".join(
            str(objective or ctf_objective or ctf_block.get("objective") or "").split()
        )
        goal_result: dict[str, Any] = {}
        if objective_text:
            goal_result = obj_service.set_original_goal(
                engagement_id, objective_text, target=target, db_path=db_path
            )
        goal = (
            goal_result.get("goal")
            or obj_service.get_goal(engagement_id, db_path=db_path)
            or {}
        )
        try:
            obj_service.seed_ctf_objectives(engagement_id, db_path=db_path)
        except Exception:
            pass
        audit = obj_service.objective_audit(engagement_id, db_path=db_path)
        evaluation = prog_service.evaluate_investigation(engagement_id, db_path=db_path)
        goal_objective = str(
            goal.get("original_objective") or objective_text or objective or ""
        )
        target_value = str(goal.get("target") or target or "")
        replan_block: dict[str, Any] = {}
        replan_result: dict[str, Any] = {}
        role_value = cap_service.normalize_skill_role(role) if str(role or "").strip() else "authority-coordinator"
        skill_policy = cap_service.skill_policy_for_role(role_value)
        failed_tools = [
            str(item).strip()
            for item in evaluation.get("failed_tools") or []
            if str(item).strip()
        ]
        force_failure_replan = False
        if failed_tools and not evaluation.get("detected"):
            # A single unavailable/failing tool should change the plan, but the
            # same failure must not force a new replan on every brief.
            latest = prog_service.list_replan_decisions(
                engagement_id, limit=1, db_path=db_path
            )
            latest_failed = set()
            if latest:
                failed_strategy = latest[0].get("failed_strategy") or {}
                if isinstance(failed_strategy, dict):
                    latest_failed = {
                        str(item).strip()
                        for item in failed_strategy.get("failed_tools") or []
                        if str(item).strip()
                    }
            force_failure_replan = bool(set(failed_tools) - latest_failed)
        # The brief fingerprint tracker is a second stagnation signal. When it
        # detects stagnation, trigger the same persisted replan path without a
        # user prompt; cooldown and replan budgets still bound repetition.
        brief_stagnation = bool(
            isinstance(stagnation, dict)
            and (stagnation.get("detected") or stagnation.get("status") == "stagnant")
        )
        if evaluation.get("detected") or force_failure_replan or brief_stagnation:
            replan_result = prog_service.replan_investigation(
                engagement_id,
                objective=goal_objective,
                target=target_value,
                role=role_value,
                force=force_failure_replan and not evaluation.get("detected") and not brief_stagnation,
                external_stagnation=stagnation if brief_stagnation else None,
                db_path=db_path,
            )
            replan_block = _sanitize_replan_skill_for_role(
                _summarize_replan(replan_result),
                role=role_value,
                skill_policy=skill_policy,
            )
        strategy_status = prog_service.get_strategy_status(engagement_id, db_path=db_path)
        domain = prog_service._infer_domain(
            " ".join(
                [
                    goal_objective,
                    target_value,
                    *[
                        str(item.get("description") or "")
                        for item in hypotheses[:6]
                        if isinstance(item, dict)
                    ],
                    *[
                        str(item.get("title") or item.get("type") or "")
                        for item in findings[:6]
                        if isinstance(item, dict)
                    ],
                ]
            )
        )
        permitted, policy_meta = cap_service.permitted_tools_for_engagement(engagement_id)
        preferred_phase = str(skill_policy.get("preferred_phase") or "recon")
        reuse_replan_skill = role_value == "authority-coordinator" and bool(skill_policy.get("library"))
        if reuse_replan_skill and replan_block.get("replanned"):
            skill_result = dict(replan_result.get("skill") or {})
            if skill_result:
                skill_result = {**skill_result, "role": role_value, "role_eligible": True}
        else:
            evidence_context = [
                {
                    "title": finding.get("title") or finding.get("type") or "",
                    "type": finding.get("type") or "",
                    "description": finding.get("description") or "",
                    "endpoint": finding.get("endpoint") or finding.get("url") or "",
                }
                for finding in findings[:8]
                if isinstance(finding, dict)
            ]
            skill_result = cap_service.select_skill_for_investigation(
                engagement_id,
                goal_objective or domain,
                target_value,
                phase=preferred_phase,
                domain=domain,
                evidence=evidence_context,
                hypotheses=[item for item in hypotheses[:8] if isinstance(item, dict)],
                permitted_tools=permitted,
                role=role_value,
                db_path=db_path,
            )
        activation = _summarize_activation(skill_result)
        capabilities_map = cap_service.discover_capabilities(
            engagement_id,
            goal_objective or domain,
            target_value,
            phase=preferred_phase,
            domain=domain,
            db_path=db_path,
            permitted_tools=permitted,
            spec_block=spec_recall,
            role=role_value,
        )
        policy_denied = capabilities_map.get("policy_denied_tools") or []
        block.update(
            {
                "available": True,
                "goal": {
                    "original_objective": goal.get("original_objective", ""),
                    "target": goal.get("target", ""),
                    "scope": goal.get("scope", []),
                    "updated_at": goal.get("updated_at", ""),
                    "change_reason": goal.get("change_reason", ""),
                    "goal_change_refused": bool(goal_result.get("refused")),
                },
                "objectives": audit,
                "evaluation": evaluation,
                "replan": replan_block,
                "strategy": {
                    "active": strategy_status.get("active") or {},
                    "latest_decision": strategy_status.get("latest_decision") or {},
                    "blocker": strategy_status.get("blocker"),
                },
                "activation": activation,
                "capability_map": {
                    "available": bool(capabilities_map.get("available")),
                    "domain": domain,
                    "application_model": capabilities_map.get("application_model") or {},
                    "available_tools": (capabilities_map.get("available_tools") or [])[:40],
                    "unavailable_tools": (capabilities_map.get("unavailable_tools") or [])[:10],
                    "policy_denied_tools": policy_denied[:10],
                    "capabilities": capabilities_map.get("capabilities") or {},
                    "relevant_skills": capabilities_map.get("relevant_skills") or [],
                    "skill_selection": capabilities_map.get("skill_selection") or {},
                    "role": role_value,
                    "skill_policy": skill_policy,
                    "spec_recall_summary": {
                        "available": bool((spec_recall or {}).get("available")),
                        "applicable_count": int((spec_recall or {}).get("applicable_count") or 0),
                        "experience_ids": [
                            str(item.get("experience_id") or "")
                            for item in (spec_recall or {}).get("candidates") or []
                            if isinstance(item, dict) and item.get("applicable")
                        ][:5],
                    },
                    "policy": policy_meta,
                    "authorization": {"grants_execution": False},
                },
                "authorization": {"grants_execution": False},
            }
        )
    except Exception as exc:  # noqa: BLE001 - brief must survive any supervision failure
        block["reason"] = str(exc)[:200]
    return block


def _offensive_investigation_block(
    engagement_id: str, *, db_path: Path | None = None
) -> dict[str, Any]:
    """Read the offensive investigation engine's persisted state for the brief."""
    try:
        from database.investigation_repository import InvestigationRepository
    except Exception as exc:  # noqa: BLE001 - brief must survive
        return {
            "available": False,
            "reason": f"investigation repository unavailable: {exc}"[:200],
            "objectives": [],
            "hypotheses": [],
            "strategies": [],
            "counts": {},
        }
    repo = None
    try:
        kwargs: dict[str, Any] = {}
        if db_path is not None:
            kwargs["db_path"] = str(db_path)
        repo = InvestigationRepository(**kwargs)
        objectives = [
            item
            for item in (repo.list_objectives(engagement_id) or [])
            if isinstance(item, dict)
        ]
        hypotheses = [
            item
            for item in (repo.list_hypotheses(engagement_id, limit=100) or [])
            if isinstance(item, dict)
        ]
        strategies = [
            item
            for item in (repo.list_strategies(engagement_id, limit=100) or [])
            if isinstance(item, dict)
        ]
        terminal_objective = {
            "COMPLETED",
            "REFUTED",
            "INCONCLUSIVE",
            "CANCELLED",
            "SUPERSEDED",
        }
        terminal_hypothesis = {
            "SUPPORTED",
            "REFUTED",
            "INCONCLUSIVE",
            "SUPERSEDED",
        }
        open_objectives = [
            item
            for item in objectives
            if str(item.get("status") or "").upper() not in terminal_objective
        ]
        open_hypotheses = [
            item
            for item in hypotheses
            if str(item.get("status") or "").upper() not in terminal_hypothesis
        ]
        return {
            "available": True,
            "reason": "",
            "objectives": [
                {
                    "objective_id": str(item.get("objective_id") or ""),
                    "title": str(item.get("title") or ""),
                    "statement": str(item.get("statement") or ""),
                    "status": str(item.get("status") or ""),
                    "objective_type": str(item.get("objective_type") or ""),
                    "security_question": str(item.get("security_question") or ""),
                    "priority": float(item.get("priority") or 0),
                    "confidence": float(item.get("confidence") or 0),
                    "hypothesis_refs": list(item.get("hypothesis_refs") or [])[:10],
                }
                for item in open_objectives[:20]
            ],
            "hypotheses": [
                {
                    "hypothesis_id": str(item.get("hypothesis_id") or ""),
                    "statement": str(item.get("statement") or ""),
                    "status": str(item.get("status") or ""),
                    "confidence": float(item.get("confidence") or 0),
                    "security_question": str(item.get("security_question") or ""),
                }
                for item in open_hypotheses[:20]
            ],
            "strategies": [
                {
                    "strategy_id": str(item.get("strategy_id") or ""),
                    "objective_id": str(item.get("objective_id") or ""),
                    "status": str(item.get("status") or ""),
                    "revision": int(item.get("revision") or 0),
                    "confidence": float(item.get("confidence") or 0),
                    "priority": float(item.get("priority") or 0),
                }
                for item in strategies[:20]
            ],
            "counts": {
                "objectives": len(objectives),
                "open_objectives": len(open_objectives),
                "hypotheses": len(hypotheses),
                "open_hypotheses": len(open_hypotheses),
                "strategies": len(strategies),
            },
            "authorization": {"grants_execution": False},
        }
    except Exception as exc:  # noqa: BLE001 - brief must survive
        return {
            "available": False,
            "reason": str(exc)[:200],
            "objectives": [],
            "hypotheses": [],
            "strategies": [],
            "counts": {},
        }
    finally:
        if repo is not None:
            try:
                repo.close()
            except Exception:
                pass


def _collaboration_discoveries_block(
    engagement_id: str,
    *,
    db_path: Path | None = None,
    limit: int = 20,
) -> dict[str, Any]:
    """Read engagement-scoped shared discoveries for coordinator planning."""
    try:
        from agent.collaboration.store import CollaborationStore
    except Exception as exc:  # noqa: BLE001 - brief must survive
        return {
            "available": False,
            "reason": f"collaboration store unavailable: {exc}"[:200],
            "discoveries": [],
            "count": 0,
            "authorization": {"grants_execution": False},
        }
    db = os.getenv("ARGUS_COLLABORATION_DB") or None
    try:
        # Resolve the same default store path the collaboration tool uses (env
        # override or ~/.argus/collaboration.db). The brief's assessments
        # db_path is not a collaboration store and must not fork discoveries.
        store = CollaborationStore(db)
        rows = store.query_discoveries(
            engagement_id, include_superseded=False, limit=limit
        )
        discoveries = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            discoveries.append(
                {
                    "id": str(row.get("id") or row.get("discovery_id") or ""),
                    "discovery_type": str(row.get("discovery_type") or "finding"),
                    "summary": str(
                        row.get("summary")
                        or row.get("statement")
                        or row.get("title")
                        or row.get("content")
                        or ""
                    )[:500],
                    "status": str(row.get("status") or ""),
                    "confidence": row.get("confidence"),
                    "agent_id": str(row.get("agent_id") or row.get("agent_session_id") or ""),
                    "evidence_refs": list(row.get("evidence_refs") or [])[:5],
                    "created_at": str(row.get("created_at") or ""),
                }
            )
        return {
            "available": True,
            "reason": "",
            "count": len(discoveries),
            "discoveries": discoveries,
            "authorization": {"grants_execution": False},
        }
    except Exception as exc:  # noqa: BLE001 - brief must survive
        return {
            "available": False,
            "reason": str(exc)[:200],
            "discoveries": [],
            "count": 0,
            "authorization": {"grants_execution": False},
        }


def _coordination_block(
    engagement_id: str,
    *,
    objective: str = "",
    target: str = "",
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Read shared-state coordination state and intelligence adapters for the brief."""
    try:
        from coordination.runtime import coordination_block

        return coordination_block(
            engagement_id,
            objective=str(objective or ""),
            target=str(target or ""),
            db_path=db_path,
        )
    except Exception as exc:  # noqa: BLE001 - brief must survive any coordination failure
        return {
            "available": False,
            "reason": str(exc)[:200],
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


def _plan_influence_block(
    *,
    role: str,
    spec_recall: dict[str, Any],
    spec_learning: dict[str, Any],
    incremental: dict[str, Any],
    supervision: dict[str, Any],
    suggested: list[dict[str, Any]],
    planner_todos: list[dict[str, Any]],
) -> dict[str, Any]:
    """State which SPEC, Incremental Intelligence and skill inputs shaped the plan.

    Informational only: every entry keeps ``grants_execution: False`` and never
    turns recalled knowledge or skill text into authorization.
    """
    recall_candidates = [
        item
        for item in (spec_recall.get("candidates") or [])
        if isinstance(item, dict) and item.get("applicable")
    ]
    recall_ids = [
        str(item.get("experience_id") or "")
        for item in recall_candidates
        if item.get("experience_id")
    ][:5]
    spec_used: list[str] = []
    if recall_candidates:
        spec_used.append("suggested_todos")
        if any(
            "SPEC experience" in str(todo.get("content") or "")
            for todo in suggested
            if isinstance(todo, dict)
        ):
            spec_used.append("suggested_todos.spec_experience")
    learning_decisions = [
        item for item in (spec_learning.get("decisions") or []) if isinstance(item, dict)
    ]
    learning_used = []
    if int(spec_learning.get("verified_submissions") or 0) > 0 or any(
        decision.get("recorded") is True and decision.get("relation") != "diagnostic"
        for decision in learning_decisions
    ):
        learning_used = ["spec_learning", "spec_recall"]
    elif int(spec_learning.get("diagnostic_submissions") or 0) > 0:
        learning_used = ["spec_learning.diagnostic"]

    intel_available = bool(incremental.get("available")) and incremental.get("authorized") is not False
    recommended = list(incremental.get("recommendations") or [])
    avoid = list(incremental.get("avoid") or [])
    intel_ids: list[str] = []
    for item in recommended[:5]:
        if not isinstance(item, dict):
            continue
        ident = item.get("intelligence_id") or item.get("id")
        if not ident and isinstance(item.get("record"), dict):
            ident = item["record"].get("intelligence_id") or item["record"].get("id")
        if ident:
            intel_ids.append(str(ident))
    intel_used = ["planning_context"] if intel_available and (recommended or avoid) else []

    activation = supervision.get("activation") or {}
    activation = activation if isinstance(activation, dict) else {}
    skill_id = str(activation.get("skill_id") or "")
    skill_loaded = bool(activation.get("loaded"))
    skills_used: list[str] = []
    if skill_id:
        skills_used.append("skill_activation")
        if skill_loaded:
            skills_used.append("suggested_todos")

    return {
        "role": role,
        "spec_recall": {
            "available": bool(spec_recall.get("available")),
            "reason": str(spec_recall.get("reason") or "")[:300],
            "applicable_count": int(spec_recall.get("applicable_count") or len(recall_candidates)),
            "experience_ids": recall_ids,
            "used_in": spec_used,
        },
        "spec_learning": {
            "available": bool(spec_learning.get("available")),
            "reason": str(spec_learning.get("reason") or "")[:300],
            "accepted": int(spec_learning.get("accepted") or 0),
            "verified_submissions": int(spec_learning.get("verified_submissions") or 0),
            "diagnostic_submissions": int(spec_learning.get("diagnostic_submissions") or 0),
            "queued": int(spec_learning.get("queued") or 0),
            "skipped": int(spec_learning.get("skipped") or 0),
            "used_in": learning_used,
        },
        "incremental_intelligence": {
            "available": bool(incremental.get("available")),
            "authorized": incremental.get("authorized"),
            "reason": str(incremental.get("reason") or "")[:300],
            "recommended_count": len(recommended),
            "avoid_count": len(avoid),
            "intelligence_ids": intel_ids,
            "used_in": intel_used,
        },
        "skills": {
            "role": str(activation.get("role") or role),
            "role_eligible": activation.get("role_eligible"),
            "selected": [skill_id] if skill_id else [],
            "loaded": skill_loaded,
            "excluded": list(activation.get("excluded_candidates") or []),
            "reason": str(activation.get("reason") or "")[:300],
            "used_in": skills_used,
        },
        "planner_todos_count": len(planner_todos),
        "suggested_todos_count": len(suggested),
        "authorization": {"grants_execution": False},
    }


def build_brief(
    engagement_id: str,
    *,
    target: str = "",
    objective: str = "",
    max_objectives: int = 5,
    db_path: Path | str | None = None,
    graph: Any = _UNSET,
    activation: Any = _UNSET,
    ctf_objective: str = "",
    flags_total: int | None = None,
    flag_updates: object = None,
    flag_format: str = "",
    role: str = "authority-coordinator",
    session_id: str = "",
    persist_tasks: bool = True,
) -> dict[str, Any]:
    """Build the bounded planning brief for one engagement."""
    role_value = str(role or "").strip().lower() or "authority-coordinator"
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return {
            "available": False,
            "reason": "engagement_id is required",
            "authorization": {"grants_execution": False},
        }

    from orchestrator_pkg.planning.adaptive_planner import AdaptiveWorkflowPlanner
    from orchestrator_pkg.planning.engagement_intelligence import (
        EngagementIntelligenceRuntime,
    )
    from orchestrator_pkg.planning.spec_graph_activation import (
        DualGraphActivator,
        SpecActivation,
    )

    limit = max(0, int(max_objectives or 0))
    explicit_db_path = Path(db_path) if db_path else None
    target_value = str(target or "").strip() or _engagement_target(
        engagement_id, explicit_db_path
    )

    if graph is _UNSET:
        try:
            graph_obj = EngagementIntelligenceRuntime._default_graph()
        except Exception:
            graph_obj = None
    else:
        graph_obj = graph
    activator = None
    if graph_obj is not None:
        try:
            activator = DualGraphActivator(graph_obj, engagement_id)
        except Exception:
            activator = None

    if activation is _UNSET:
        act = None
        try:
            from spec.service import spec_enabled

            if spec_enabled():
                act = SpecActivation.load()
        except Exception:
            act = None
    else:
        act = activation

    runtime = EngagementIntelligenceRuntime(
        engagement_id,
        AdaptiveWorkflowPlanner(),
        activator=activator,
        activation=act,
        max_objectives=limit,
    )

    findings = _local_findings(engagement_id, explicit_db_path)
    local_hypotheses = _local_hypotheses(engagement_id, explicit_db_path)
    _hydrate_tracker_from_local_findings(runtime, findings)

    graph_context = runtime.graph_context()
    graph_available = bool(graph_context.get("available"))
    if graph_available and (findings or local_hypotheses):
        _hydrate_graph_from_local_findings(runtime, findings)
        _hydrate_graph_from_local_hypotheses(runtime, local_hypotheses)
        graph_context = runtime.graph_context()
        graph_available = bool(graph_context.get("available"))
    hypotheses = [
        item
        for item in (graph_context.get("hypotheses") or [])
        if isinstance(item, dict)
    ]
    assets = [
        item
        for item in (graph_context.get("assets") or [])
        if isinstance(item, dict)
    ]
    findings_graph = [
        item
        for item in (graph_context.get("findings") or [])
        if isinstance(item, dict)
    ]

    spec_block: dict[str, Any] = {
        "available": False,
        "reason": "SPEC activation is unavailable",
    }
    selected_objectives: list[dict[str, Any]] = []
    if act is not None:
        try:
            evidence = runtime._coverage_evidence(target_value)
            coverage = act.coverage_report(evidence)
            selected = act.select_objectives(
                evidence,
                max_objectives=limit,
                graph_context=graph_context,
            )
            selected_objectives = [
                {
                    "objective_id": record.get("objective_id"),
                    "name": record.get("name"),
                    "availability": record.get("availability"),
                    "usable_tools": list(record.get("usable_tools") or [])[:8],
                    "required_evidence": list(record.get("required_evidence") or []),
                    "finding_ids": list(record.get("finding_ids") or [])[:10],
                    "reasons": list(record.get("reasons") or [])[:4],
                }
                for record in selected
            ]
            spec_block = {
                "available": True,
                "taxonomy_version": coverage.get("taxonomy_version", ""),
                "summary": {
                    "applicable_count": coverage.get("applicable_count", 0),
                    "completed_count": coverage.get("completed_count", 0),
                    "verified_count": coverage.get("verified_count", 0),
                    "coverage_pct": coverage.get("coverage_pct", 0.0),
                    "objective_count": len(coverage.get("objectives") or []),
                },
                "outstanding_objectives": selected_objectives,
                "covered_objective_ids": list(
                    coverage.get("covered_objective_ids") or []
                )[:20],
                "verified_objective_ids": list(
                    coverage.get("verified_objective_ids") or []
                )[:20],
                "uncovered_objective_ids": list(
                    coverage.get("uncovered_objective_ids") or []
                )[:30],
            }
        except Exception as exc:  # noqa: BLE001 - brief must survive
            spec_block = {
                "available": False,
                "reason": str(exc)[:200],
            }

    from tools.ctf_ledger import (
        apply_updates,
        ledger_summary,
        load_ledger,
        looks_like_ctf_objective,
    )

    ctf_update: dict[str, Any] = {"applied": [], "errors": []}
    try:
        objective_text = str(ctf_objective or "").strip()
        should_write_ctf = bool(
            objective_text
            or flags_total is not None
            or flag_updates is not None
            or str(flag_format or "").strip()
            or (str(objective or "").strip() and looks_like_ctf_objective(objective))
        )
        if should_write_ctf:
            ledger = apply_updates(
                engagement_id,
                objective=objective_text
                or (str(objective).strip() if looks_like_ctf_objective(objective) else None),
                flags_total=flags_total,
                flag_updates=flag_updates,
                flag_format=str(flag_format or "").strip() or None,
                db_path=explicit_db_path,
            )
            ctf_update = {
                "applied": ledger.get("applied") or [],
                "errors": ledger.get("errors") or [],
            }
        else:
            ledger = load_ledger(engagement_id, db_path=explicit_db_path)
        ctf_block = {**ledger_summary(ledger), "update": ctf_update}
    except Exception as exc:  # noqa: BLE001 - brief must survive
        ctf_block = {
            "available": False,
            "tracked": False,
            "reason": str(exc)[:200],
            "objective": "",
            "status": "active",
            "total_flags": 0,
            "captured_flags": 0,
            "remaining_flags": 0,
            "complete": False,
            "flags": [],
            "update": ctf_update,
        }

    # Learn before recalling so a finding verified since the last brief is
    # already reusable in this one. The learner re-validates the persisted row;
    # this only supplies the finding/verification pairing. Supervision replan
    # decisions persisted since the last brief are learned in the same pass.
    pending_replan_decisions = _load_replan_decisions(
        engagement_id, db_path=explicit_db_path
    )
    spec_learning_block = _spec_learning_block(
        runtime,
        engagement_id=engagement_id,
        findings=findings,
        objective=ctf_block.get("objective") or str(objective or ""),
        db_path=explicit_db_path,
        replan_decisions=pending_replan_decisions,
    )
    spec_recall_block = _spec_recall_block(
        engagement_id,
        objective=ctf_block.get("objective") or str(objective or ""),
        target=target_value,
        ctf=bool(ctf_block.get("tracked")),
        db_path=explicit_db_path,
    )
    incremental_intelligence_block = _incremental_intelligence_block(
        engagement_id,
        objective=str(objective or "") or str(ctf_block.get("objective") or ""),
    )
    offensive_block = _offensive_investigation_block(
        engagement_id, db_path=explicit_db_path
    )
    graph_objectives = [
        item
        for item in (graph_context.get("objectives") or [])
        if isinstance(item, dict)
    ]
    application_model = _application_dependency_model(
        findings, local_hypotheses, graph_context
    )
    fingerprint = _progress_fingerprint(
        findings, ctf_block, local_hypotheses, graph_context
    )
    stagnation_block = update_brief_stagnation(
        engagement_id,
        fingerprint,
        db_path=explicit_db_path,
    )
    supervision_block = _supervision_block(
        engagement_id,
        target=target_value,
        objective=str(objective or "").strip(),
        ctf_objective=str(ctf_objective or "").strip(),
        ctf_block=ctf_block,
        hypotheses=hypotheses,
        findings=findings,
        spec_recall=spec_recall_block,
        db_path=explicit_db_path,
        role=role_value,
        stagnation=stagnation_block,
    )
    verification_block = _verification_block(
        engagement_id, findings, explicit_db_path
    )
    completion_block = _completion_block(
        verification=verification_block,
        findings=findings,
        objectives=supervision_block.get("objectives") or {},
        replan=supervision_block.get("replan") or {},
        strategy=supervision_block.get("strategy") or {},
    )
    # Supervision may have created a fresh replan decision in this brief; learn
    # it immediately instead of waiting for the next one.
    fresh_replan_decisions = _load_replan_decisions(
        engagement_id, db_path=explicit_db_path
    )
    if fresh_replan_decisions:
        spec_learning_block = _merge_spec_learning(
            spec_learning_block,
            _spec_learning_block(
                runtime,
                engagement_id=engagement_id,
                findings=[],
                objective=ctf_block.get("objective") or str(objective or ""),
                db_path=explicit_db_path,
                replan_decisions=fresh_replan_decisions,
            ),
        )
    coordination_block = _coordination_block(
        engagement_id,
        objective=str(objective or "").strip(),
        target=target_value,
        db_path=explicit_db_path,
    )
    collaboration_discoveries = _collaboration_discoveries_block(
        engagement_id, db_path=explicit_db_path
    )

    planner_todos = _planner_todos(runtime, engagement_id)
    suggested = _suggested_todos(
        hypotheses=hypotheses,
        selected_objectives=selected_objectives,
        planner_todos=planner_todos,
        ctf=ctf_block,
        spec_recall=spec_recall_block,
        stagnation=stagnation_block,
        supervision=supervision_block,
        offensive=offensive_block,
        discoveries=collaboration_discoveries.get("discoveries") or [],
        verification=verification_block,
    )
    plan_influence = _plan_influence_block(
        role=role_value,
        spec_recall=spec_recall_block,
        spec_learning=spec_learning_block,
        incremental=incremental_intelligence_block,
        supervision=supervision_block,
        suggested=suggested,
        planner_todos=planner_todos,
    )
    plan_influence["collaboration_discoveries"] = {
        "available": bool(collaboration_discoveries.get("available")),
        "count": int(collaboration_discoveries.get("count") or 0),
        "used_in": (
            ["suggested_todos"]
            if collaboration_discoveries.get("discoveries")
            else []
        ),
    }
    plan_influence["verification"] = {
        "available": bool(verification_block.get("available")),
        "unverified": int(verification_block.get("unverified") or 0),
        "confirmed_claims": int(verification_block.get("confirmed_claims") or 0),
        "used_in": (
            ["suggested_todos"]
            if verification_block.get("unverified_findings")
            or verification_block.get("confirmed_claims")
            else []
        ),
    }
    plan_influence["completion"] = {
        "complete": bool(completion_block.get("complete")),
        "status": completion_block.get("status"),
        "gap_count": len(completion_block.get("gaps") or []),
        "used_in": ["guidance"],
    }
    freeflow_task_block: dict[str, Any] = {
        "persisted": False,
        "reason": "task persistence disabled",
        "tasks": [],
        "counts": {},
    }
    if persist_tasks:
        try:
            from supervision import freeflow_tasks as task_service

            synced = task_service.sync_tasks(
                engagement_id,
                suggested,
                session_id=str(session_id or ""),
                source="brief",
                db_path=explicit_db_path,
            )
            freeflow_task_block = {
                "persisted": True,
                "reason": "",
                "added": int(synced.get("added") or 0),
                "updated": int(synced.get("updated") or 0),
                "count": int(synced.get("count") or 0),
                "counts": task_service.counts(synced.get("tasks") or []),
                "tasks": synced.get("tasks") or [],
            }
        except Exception as exc:  # noqa: BLE001 - brief must survive
            freeflow_task_block = {
                "persisted": False,
                "reason": str(exc)[:200],
                "tasks": [],
                "counts": {},
            }

    graph_block: dict[str, Any] = {
        "available": graph_available,
        "reason": graph_context.get("reason", ""),
        "asset_count": len(assets),
        "assets": [
            {
                "canonical_key": asset.get("canonical_key"),
                "asset_type": asset.get("asset_type"),
                "display_value": asset.get("display_value"),
            }
            for asset in assets[:25]
        ],
        "hypothesis_count": len(hypotheses),
        "hypotheses": hypotheses[:20],
        "objective_count": len(graph_objectives),
        "objectives": graph_objectives[:20],
        "finding_count": len(findings_graph),
        "findings": [
            {
                "finding_id": (
                    (item.get("payload") or {}).get("finding_id")
                    or item.get("id")
                ),
                "title": (item.get("payload") or {}).get("title", ""),
                "source_tool": (item.get("payload") or {}).get("source_tool", ""),
                "verification_state": (item.get("payload") or {}).get(
                    "verification_state", "unverified"
                ),
                "evidence_refs": list(
                    (item.get("payload") or {}).get("evidence_refs") or []
                )[:5],
            }
            for item in findings_graph[:20]
        ],
        "suggested_objective_ids": list(
            graph_context.get("suggested_objective_ids") or []
        ),
        "contradictions": list(graph_context.get("contradictions") or [])[:10],
        "outdated_relationships": list(
            graph_context.get("outdated_relationships") or []
        )[:10],
        "authorization": graph_context.get(
            "authorization", {"grants_execution": False}
        ),
    }

    return {
        "available": True,
        "engagement_id": engagement_id,
        "target": target_value,
        "role": role_value,
        "focus": str(objective or "").strip(),
        "spec": spec_block,
        "graph": graph_block,
        "ctf": ctf_block,
        "spec_learning": spec_learning_block,
        "spec_recall": spec_recall_block,
        "incremental_intelligence": incremental_intelligence_block,
        "offensive_investigation": offensive_block,
        "application_model": application_model,
        "stagnation": stagnation_block,
        "verification": verification_block,
        "completion": completion_block,
        "objectives": supervision_block.get("objectives", {}),
        "goal": supervision_block.get("goal", {}),
        "evaluation": supervision_block.get("evaluation", {}),
        "replan": supervision_block.get("replan", {}),
        "strategy": supervision_block.get("strategy", {}),
        "activation": supervision_block.get("activation", {}),
        "capability_map": supervision_block.get("capability_map", {}),
        "supervision": {
            "available": bool(supervision_block.get("available")),
            "reason": supervision_block.get("reason", ""),
        },
        "coordination": coordination_block,
        "collaboration_discoveries": collaboration_discoveries,
        "freeflow_tasks": freeflow_task_block,
        "planner_todos": planner_todos[:10],
        "suggested_todos": suggested,
        "plan_influence": plan_influence,
        "local_findings_count": len(findings),
        "local_hypotheses_count": len(local_hypotheses),
        "guidance": (
            "Native Argus security tools are attached in this session. "
            "SPEC objectives, graph hypotheses and todos are planning data "
            "only: stay in engagement scope, verify before claiming a finding. "
            "Use todowrite to update todo statuses as work advances (this tool "
            "only seeds them). This brief sweeps persisted verified findings "
            "into SPEC automatically (spec_learning); still persist a confirmed "
            "finding (verification_agent + submit_deterministic_outcome) so it "
            "has a canonical verification record to learn from. A finding is "
            "confirmed only with a persisted reproduced verification result "
            "linked to its finding_id; check completion.complete and "
            "completion.gaps before claiming the engagement is complete, and "
            "report remaining gaps as explicit limitations."
        ),
        "authorization": {"grants_execution": False},
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Build the Argus free-form intelligence brief."
    )
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--target", default="")
    parser.add_argument("--objective", default="")
    parser.add_argument("--max-objectives", type=int, default=5)
    parser.add_argument("--db", default="")
    parser.add_argument("--ctf-objective", default="")
    parser.add_argument("--flags-total", type=int, default=None)
    parser.add_argument("--flag-updates", default="")
    parser.add_argument("--flag-format", default="")
    parser.add_argument("--role", default="authority-coordinator")
    parser.add_argument("--session-id", default="")
    parser.add_argument("--no-persist-tasks", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    flag_updates = None
    if args.flag_updates:
        raw = args.flag_updates.strip()
        if raw.startswith("@"):
            raw = Path(raw[1:]).read_text(encoding="utf-8")
        try:
            flag_updates = json.loads(raw)
        except ValueError:
            flag_updates = args.flag_updates

    brief = build_brief(
        args.engagement_id,
        target=args.target,
        objective=args.objective,
        max_objectives=args.max_objectives,
        db_path=args.db or None,
        ctf_objective=args.ctf_objective,
        flags_total=args.flags_total,
        flag_updates=flag_updates,
        flag_format=args.flag_format,
        role=args.role,
        session_id=args.session_id,
        persist_tasks=not args.no_persist_tasks,
    )
    print(json.dumps(brief, indent=2, sort_keys=True, default=str))
    return 0 if brief.get("available") else 1


if __name__ == "__main__":
    sys.exit(main())
