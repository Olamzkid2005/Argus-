#!/usr/bin/env python3
"""One engagement per Argus run, and everything the run produced under it.

A run started from the TUI had no engagement identity. Each tool ran in its own
process with no engagement id, returned its findings to the model, and nothing
was written under an engagement or its evidence directory — so a finished run
had findings in the transcript and none in the store.

This module is the single writer for that identity in the free-form path:

* ``create_engagement`` opens the run's engagement in the local SQLite store —
  the same file the CLI and SPEC's tenant resolver read — with an explicit
  ``org_id``, so the tenant is authoritative and never inferred.
* ``attach_run`` writes the tool's raw output under the engagement's evidence
  directory and upserts its findings into the same engagement.

Both calls are idempotent: an explicit ``engagement_id`` is reused, and findings
upsert on ``(engagement_id, endpoint, type, source_tool)``.

Run directly to open an engagement from the TUI::

    python3 tools/run_engagement.py --target https://example.test --json
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

# The module is also run as a script (tools/run_engagement.py), which puts
# tools/ on sys.path instead of the worker root; the store modules it imports
# live under the root.
_WORKERS_DIR = str(Path(__file__).resolve().parent.parent)
if _WORKERS_DIR not in sys.path:
    sys.path.insert(0, _WORKERS_DIR)

#: Confidence words the shims use, mapped to the store's numeric column.
_CONFIDENCE = {"high": 0.85, "medium": 0.65, "low": 0.35}

#: Finding statuses this writer recognises. A verifier verdict uses one of
#: these; a scanner result with no status stays UNVERIFIED at the store.
_FINDING_STATUSES = frozenset({"UNVERIFIED", "PENDING", "CONFIRMED", "VERIFIED", "REJECTED"})
_VERIFIER_TOOLS = frozenset({"verification_agent", "finding_verifier"})


def _finding_status(entry: dict) -> str | None:
    """Return the explicit finding status, or None when the producer gave none."""
    for key in ("status", "verification_status"):
        raw = entry.get(key)
        if isinstance(raw, str):
            text = raw.strip().upper()
            if text in _FINDING_STATUSES:
                return text
    return None


def _status_is_authoritative(entry: dict, source_tool: str, status: str | None) -> bool:
    """Whether this row carries a verifier verdict, not a scanner self-report."""
    if status is None:
        return False
    if str(source_tool or "").strip().lower() in _VERIFIER_TOOLS:
        return True
    if entry.get("verification_status") or entry.get("verification_result_id"):
        return True
    evidence = entry.get("evidence")
    return bool(
        isinstance(evidence, dict)
        and (
            evidence.get("verification_result_id")
            or evidence.get("verification_status")
            or evidence.get("proof_status")
        )
    )

#: Severity levels the parser pipeline emits numerically (0-4, INFO..CRITICAL).
_SEVERITY_LABEL_BY_LEVEL = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


def _severity_label(value: object) -> str:
    """Coerce a numeric (0-4) or string severity into an uppercase label."""
    if isinstance(value, bool):
        return "INFO"
    if isinstance(value, int):
        return _SEVERITY_LABEL_BY_LEVEL.get(value, "INFO")
    if isinstance(value, float) and value.is_integer():
        return _SEVERITY_LABEL_BY_LEVEL.get(int(value), "INFO")
    text = str(value).strip() if value is not None else ""
    if text.isdigit():
        return _SEVERITY_LABEL_BY_LEVEL.get(int(text), "INFO")
    return text.upper() or "INFO"


def data_dir() -> Path:
    """The engagement data root (``ARGUS_DATA_DIR`` or ``~/.argus``)."""
    configured = (os.getenv("ARGUS_DATA_DIR") or "").strip()
    return Path(configured) if configured else Path.home() / ".argus"


def default_db_path() -> Path:
    """The local store SPEC's tenant resolver reads, then the run overrides.

    The order mirrors ``spec.tenancy._local_tenant``: an engagement must land in
    the same file the tenant lookup opens, or the run owns an engagement the
    catalogue cannot see.
    """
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


def _open(db_path: Path) -> sqlite3.Connection:
    from database.sqlite_backend import _ensure_tables

    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    _ensure_tables(conn)
    return conn


def ensure_engagement(
    engagement_id: str,
    target: str,
    *,
    org_id: str = "local",
    db_path: Path | None = None,
) -> str:
    """Record *engagement_id* for *target*, or return its existing id.

    The id is never regenerated: a caller that already named an engagement gets
    that same engagement back, so a run cannot fork into several.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return create_engagement(target, org_id=org_id, db_path=db_path)

    path = db_path or default_db_path()
    conn = _open(path)
    try:
        row = conn.execute(
            "SELECT id, org_id FROM engagements WHERE id = ?", (engagement_id,)
        ).fetchone()
        if row is not None:
            # An engagement without a tenant cannot be read by SPEC; filling it
            # in repairs a record created before this path existed.
            if not (row["org_id"] or "").strip():
                conn.execute(
                    "UPDATE engagements SET org_id = ? WHERE id = ?",
                    (org_id, engagement_id),
                )
                conn.commit()
            return engagement_id
        now = datetime.now(UTC).isoformat()
        conn.execute(
            """INSERT INTO engagements
               (id, org_id, target, target_url, status, scan_type,
                created_at, updated_at)
               VALUES (?, ?, ?, ?, 'created', 'url', ?, ?)""",
            (engagement_id, org_id, target, target, now, now),
        )
        conn.commit()
        return engagement_id
    finally:
        conn.close()


def create_engagement(
    target: str,
    *,
    org_id: str = "local",
    engagement_id: str | None = None,
    db_path: Path | None = None,
) -> str:
    """Open one engagement for *target* and return its id."""
    new_id = engagement_id or str(uuid.uuid4())
    return ensure_engagement(new_id, target, org_id=org_id, db_path=db_path)


def lookup_engagement(
    engagement_id: str,
    *,
    db_path: Path | None = None,
) -> dict | None:
    """Return the stored engagement row for *engagement_id*, or ``None``.

    Read-only: used to validate a session's engagement binding on resume
    without creating or mutating a record. The id is matched exactly as stored.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return None
    path = db_path or default_db_path()
    if not path.exists():
        return None
    conn = _open(path)
    try:
        row = conn.execute(
            "SELECT id, target, target_url, org_id, status FROM engagements WHERE id = ?",
            (engagement_id,),
        ).fetchone()
        return dict(row) if row is not None else None
    finally:
        conn.close()


def resolve_engagement_scope(
    engagement_id: str,
    *,
    db_path: Path | None = None,
) -> dict:
    """Resolve the engagement's effective authorization scope for native tools.

    Uses the same authority the Python worker's ``scope_validator_for_engagement``
    reads, so the TypeScript native runner and the MCP worker cannot disagree
    about which targets an engagement may touch. A missing engagement, an empty
    id and an unreadable authority all deny; none of them falls back to a wider
    environment allowlist.
    """
    engagement_id = str(engagement_id or "").strip()
    row = lookup_engagement(engagement_id, db_path=db_path) if engagement_id else None
    base = {"found": row is not None, "engagement_id": engagement_id}
    if not engagement_id:
        return {
            **base,
            "policy": "deny_all",
            "source": "authorization_unavailable",
            "authorized": False,
            "scope": {"domains": [], "ipRanges": []},
            "unscoped_allowed": False,
            "fingerprint": "",
            "error": "engagement id is required",
        }
    if row is None:
        # A named engagement that does not exist is unresolved authorization,
        # not permission to use the ambient operator allowlist.
        return {
            **base,
            "policy": "deny_all",
            "source": "authorization_unavailable",
            "authorized": False,
            "scope": {"domains": [], "ipRanges": []},
            "unscoped_allowed": False,
            "fingerprint": "",
            "error": "engagement not found",
        }
    try:
        from tools.effective_scope import resolve_effective_scope

        effective = resolve_effective_scope(engagement_id)
        scope = effective.scope if isinstance(effective.scope, dict) else {}
        return {
            **base,
            "policy": effective.policy,
            "source": effective.source,
            "authorized": bool(effective.authorized),
            "scope": {
                "domains": list(scope.get("domains") or []),
                "ipRanges": list(scope.get("ipRanges") or []),
            },
            "unscoped_allowed": bool(effective.unscoped_allowed),
            "fingerprint": effective.fingerprint,
            "error": effective.error or "",
        }
    except Exception as exc:  # defensive: a resolver failure denies every target
        return {
            **base,
            "policy": "deny_all",
            "source": "authorization_unavailable",
            "authorized": False,
            "scope": {"domains": [], "ipRanges": []},
            "unscoped_allowed": False,
            "fingerprint": "",
            "error": str(exc),
        }


def evidence_path(engagement_id: str, tool: str) -> Path:
    """Path of one tool's evidence artifact inside its new package directory.

    New writes live in ``engagements/<engagement>/artifacts/<package>/`` and
    are written only through :class:`evidence.artifact_store.ArtifactStore`.
    """
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    safe_tool = "".join(c if c.isalnum() or c in "-_" else "_" for c in tool)
    package_id = f"{safe_tool}-{stamp}"
    return (
        data_dir()
        / "engagements"
        / engagement_id
        / "artifacts"
        / package_id
        / f"{safe_tool}-{stamp}.json"
    )


OUTCOME_CLASSES = frozenset(
    {
        "TESTED_NO_FINDINGS",
        "TESTED_AND_NEGATIVE",
        "FINDING",
        "VERIFIED_FINDING",
        "EXECUTION_FAILED",
        "BLOCKED_BY_DEFENSE",
        "VERIFIER_UNSUPPORTED",
        "INCONCLUSIVE",
    }
)


def _tool_outcome_class(
    rows: list[dict],
    *,
    outcome_class: str | None = None,
    error: str | None = None,
) -> str:
    """Classify one tool run so no run is mistaken for a clean negative."""
    if outcome_class:
        normalized = str(outcome_class).strip().upper()
        if normalized in OUTCOME_CLASSES:
            return normalized
    if error:
        return "EXECUTION_FAILED"
    if not rows:
        return "TESTED_NO_FINDINGS"
    statuses = {
        str(row.get("status") or "").strip().upper() for row in rows
    }
    if statuses & {"CONFIRMED", "VERIFIED"}:
        return "VERIFIED_FINDING"
    proof_statuses: set[str] = set()
    blocked_marker = False
    for row in rows:
        evidence = row.get("evidence")
        if not isinstance(evidence, dict):
            continue
        proof = str(evidence.get("proof_status") or "").strip().lower()
        if proof:
            proof_statuses.add(proof)
        provenance = evidence.get("response_provenance")
        if isinstance(provenance, dict) and provenance.get("challenge"):
            blocked_marker = True
        if isinstance(provenance, dict) and provenance.get("layer") == "challenge":
            blocked_marker = True
        text = " ".join(
            str(evidence.get(key) or "")
            for key in ("blocked_reason", "error", "challenge_marker")
        ).lower()
        if "challenge" in text or "waf" in text:
            blocked_marker = True
    types = {str(row.get("type") or "").strip().upper() for row in rows}
    if (
        "blocked" in proof_statuses
        or blocked_marker
        or statuses & {"BLOCKED", "BLOCKED_BY_DEFENSE"}
        or any("WAF_BLOCK" in item or "CHALLENGE" in item for item in types)
    ):
        return "BLOCKED_BY_DEFENSE"
    if "unsupported" in proof_statuses:
        return "VERIFIER_UNSUPPORTED"
    if "inconclusive" in proof_statuses or statuses & {"INCONCLUSIVE"}:
        return "INCONCLUSIVE"
    if statuses <= {"REJECTED"}:
        return "TESTED_AND_NEGATIVE"
    return "FINDING"


def _persist_tool_outcome(
    db_path: Path,
    *,
    engagement_id: str,
    tool: str,
    target: str,
    outcome_class: str,
    error: str,
    evidence_file: str,
    finding_count: int,
    hypotheses_count: int,
) -> str:
    """Store one run outcome row in the engagement store."""
    from database.sqlite_backend import _ensure_tables

    outcome_id = str(uuid.uuid4())
    now = datetime.now(UTC).isoformat()
    conn = sqlite3.connect(str(db_path))
    try:
        _ensure_tables(conn)
        conn.execute(
            """INSERT INTO tool_run_outcomes
               (id, engagement_id, tool, target, outcome_class, error,
                evidence_file, finding_count, hypotheses_count,
                created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                outcome_id,
                engagement_id,
                str(tool or ""),
                str(target or ""),
                outcome_class,
                str(error or ""),
                evidence_file,
                int(finding_count),
                int(hypotheses_count),
                now,
                now,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return outcome_id


def persist_hypotheses(
    engagement_id: str,
    hypotheses: list[dict],
    *,
    db_path: Path | None = None,
) -> int:
    """Durably insert or update hypotheses for *engagement_id*.

    A hypothesis is investigation state, not a finding. Re-sending the same id
    updates it in place so repeated steps do not duplicate rows.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id or not hypotheses:
        return 0
    path = db_path or default_db_path()
    ensure_engagement(engagement_id, "", db_path=path)
    now = datetime.now(UTC).isoformat()
    conn = _open(path)
    try:
        saved = 0
        for raw in hypotheses:
            if not isinstance(raw, dict):
                continue
            description = str(
                raw.get("description") or raw.get("hypothesis") or ""
            ).strip()
            if not description:
                continue
            hypothesis_id = str(
                raw.get("id") or raw.get("hypothesis_id") or uuid.uuid4()
            ).strip()
            suggested = raw.get("suggested_objective_ids")
            if suggested is None:
                suggested = raw.get("suggested_tools")
            if isinstance(suggested, (list, tuple)):
                suggested_json = json.dumps([str(item) for item in suggested])
            elif isinstance(suggested, str):
                try:
                    parsed = json.loads(suggested)
                    suggested_json = json.dumps(parsed) if isinstance(parsed, list) else "[]"
                except ValueError:
                    suggested_json = "[]"
            else:
                suggested_json = "[]"
            confidence = raw.get("confidence", 0.5)
            try:
                confidence = float(confidence)
            except (TypeError, ValueError):
                confidence = 0.5
            status = str(raw.get("status") or "UNVERIFIED").strip().upper()
            root_cause_key = raw.get("root_cause_key")
            source_finding_id = raw.get("source_finding_id")
            conn.execute(
                """INSERT INTO hypotheses
                   (id, engagement_id, description, root_cause_key,
                    source_finding_id, confidence, status, suggested_tools,
                    created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET
                       description=excluded.description,
                       confidence=excluded.confidence,
                       status=excluded.status,
                       suggested_tools=excluded.suggested_tools,
                       updated_at=excluded.updated_at""",
                (
                    hypothesis_id,
                    engagement_id,
                    description,
                    str(root_cause_key) if root_cause_key else None,
                    str(source_finding_id) if source_finding_id else None,
                    confidence,
                    status,
                    suggested_json,
                    now,
                    now,
                ),
            )
            saved += 1
        conn.commit()
        return saved
    finally:
        conn.close()


_SUBAGENT_TEXT_LIMIT = 500_000


def record_subagent_result(
    engagement_id: str,
    task_id: str,
    *,
    parent_session_id: str = "",
    agent: str = "",
    objective: str = "",
    status: str = "",
    output: str = "",
    error: str = "",
    db_path: Path | None = None,
) -> dict:
    """Durably store one subagent status and final answer."""
    engagement_id = str(engagement_id or "").strip()
    task_id = str(task_id or "").strip()
    if not engagement_id or not task_id:
        raise ValueError("engagement_id and task_id are required")
    path = db_path or default_db_path()
    ensure_engagement(engagement_id, "", db_path=path)
    now = datetime.now(UTC).isoformat()
    output_text = str(output or "")[:_SUBAGENT_TEXT_LIMIT]
    error_text = str(error or "")[:_SUBAGENT_TEXT_LIMIT]
    status_text = str(status or "").strip().lower() or "unknown"
    conn = _open(path)
    try:
        existing = conn.execute(
            "SELECT created_at FROM subagent_results WHERE engagement_id = ? AND task_id = ?",
            (engagement_id, task_id),
        ).fetchone()
        created_at = str(existing["created_at"] or now) if existing else now
        conn.execute(
            """INSERT INTO subagent_results
               (engagement_id, task_id, parent_session_id, agent, objective,
                status, output, error, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(engagement_id, task_id) DO UPDATE SET
                   parent_session_id=excluded.parent_session_id,
                   agent=excluded.agent,
                   objective=excluded.objective,
                   status=excluded.status,
                   output=excluded.output,
                   error=excluded.error,
                   updated_at=excluded.updated_at""",
            (
                engagement_id,
                task_id,
                str(parent_session_id or ""),
                str(agent or ""),
                str(objective or "")[:2000],
                status_text,
                output_text,
                error_text,
                created_at,
                now,
            ),
        )
        conn.commit()
    finally:
        conn.close()
    # Keep the live supervision lifecycle in sync with the durable final result
    # without changing the existing subagent_results contract.
    try:
        from supervision.subagents import finish_from_result

        finish_from_result(
            engagement_id,
            task_id,
            status=status_text,
            parent_session_id=str(parent_session_id or ""),
            agent=str(agent or ""),
            objective=str(objective or ""),
            output=output_text,
            error=error_text,
            db_path=path,
        )
    except Exception:
        pass
    return {
        "engagement_id": engagement_id,
        "task_id": task_id,
        "status": status_text,
        "stored": True,
        "db": str(path),
    }


def attach_run(
    engagement_id: str,
    tool: str,
    target: str,
    findings: list[dict],
    *,
    hypotheses: list[dict] | None = None,
    db_path: Path | None = None,
    outcome_class: str | None = None,
    error: str | None = None,
) -> dict:
    """Write *findings* and their raw output under *engagement_id*.

    Each finding receives an ``evidence_file`` entry pointing at the JSON file
    that holds this run's complete output, so a reader can go from a row in the
    store to the bytes the tool produced. The findings are persisted with
    ``UNVERIFIED`` status: this path records what a tool reported, nothing more.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        raise ValueError("an engagement id is required to attach a run")

    path = db_path or default_db_path()
    ensure_engagement(engagement_id, target, db_path=path)

    evidence_file = evidence_path(engagement_id, tool)
    from tool_core.finding_records import split_findings

    findings, non_finding_records = split_findings(findings)
    rows = []
    response_provenance: list[dict] = []
    for entry in findings:
        if not isinstance(entry, dict):
            continue
        evidence = entry.get("evidence")
        evidence = dict(evidence) if isinstance(evidence, dict) else {}
        http_response = None
        for key in (
            "http_response",
            "httpResponse",
            "response",
            "response_evidence",
            "responseEvidence",
        ):
            candidate = evidence.get(key)
            if isinstance(candidate, dict):
                http_response = candidate
                break
        provenance = None
        if isinstance(http_response, dict):
            try:
                from runtime.response_provenance import (
                    classify_response_provenance,
                )

                provenance = classify_response_provenance(http_response)
            except Exception:
                provenance = None
        if provenance is None and (
            evidence.get("status_code") is not None
            or evidence.get("headers") is not None
        ):
            try:
                from runtime.response_provenance import (
                    classify_response_provenance,
                )

                provenance = classify_response_provenance(evidence)
            except Exception:
                provenance = None
        if provenance is not None:
            evidence["response_provenance"] = provenance
            response_provenance.append(provenance)
        evidence["evidence_file"] = str(evidence_file)
        entry["evidence"] = evidence
        confidence = entry.get("confidence", 0.5)
        if isinstance(confidence, str):
            confidence = _CONFIDENCE.get(confidence.strip().lower(), 0.5)
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = 0.5
        source_tool = entry.get("source_tool") or entry.get("tool") or tool
        status = _finding_status(entry)
        rows.append(
            {
                "type": entry.get("type") or "UNKNOWN",
                "title": entry.get("title") or "",
                "severity": _severity_label(entry.get("severity")),
                "endpoint": entry.get("endpoint") or target,
                "evidence": evidence,
                "confidence": confidence,
                "source_tool": source_tool,
                "status": status,
                "status_authoritative": _status_is_authoritative(
                    entry, str(source_tool), status
                ),
            }
        )

    resolved_outcome = _tool_outcome_class(
        rows, outcome_class=outcome_class, error=error
    )
    payload = json.dumps(
        {
            "engagement_id": engagement_id,
            "tool": tool,
            "target": target,
            "outcome_class": resolved_outcome,
            "error": str(error or ""),
            "response_provenance": response_provenance,
            "finding_count": len(rows),
            "non_finding_records": non_finding_records,
            "hypotheses": list(hypotheses or []),
            "recorded_at": datetime.now(UTC).isoformat(),
            "findings": findings,
        },
        indent=2,
        sort_keys=True,
        default=str,
    ).encode("utf-8")
    from evidence.artifact_store import ArtifactStore

    package_dir = evidence_file.parent
    package_id = package_dir.name
    artifact_name = evidence_file.name
    store = ArtifactStore(data_dir() / "engagements")
    manifest = store.create_package(
        engagement_id=engagement_id,
        package_id=package_id,
        artifacts=[
            {
                "path": artifact_name,
                "content": payload,
                "type": "log",
            }
        ],
        custody={
            "source_tool": tool,
            "phase": "run_engagement",
            "target_url": target,
            "parent_finding_id": (
                str(rows[0].get("id") or "") if len(rows) == 1 else ""
            ),
        },
    )
    manifest_file = str(package_dir / "manifest.json")
    package_hash = str(manifest.get("package_hash") or "")
    hypotheses_saved = 0
    if hypotheses:
        try:
            hypotheses_saved = persist_hypotheses(
                engagement_id, hypotheses, db_path=path
            )
        except Exception as exc:  # noqa: BLE001 - findings still persist
            print(
                f"run_engagement: could not persist hypotheses: {exc}",
                file=sys.stderr,
            )

    from database.sqlite_backend import SQLiteFindingRepo

    repo = SQLiteFindingRepo(str(path))
    finding_ids: list[str] = []
    try:
        repo.batch_create_or_update_findings(engagement_id, rows)
        keys = [
            (str(r["endpoint"]), str(r["type"]), str(r["source_tool"]))
            for r in rows
        ]
        stored, _ = repo.get_findings_by_engagement(engagement_id, limit=5000)
        by_key = {
            (
                str(item.get("endpoint") or ""),
                str(item.get("type") or ""),
                str(item.get("source_tool") or ""),
            ): str(item.get("id") or "")
            for item in stored
        }
        for key in keys:
            finding_id = by_key.get(key, "")
            if finding_id and finding_id not in finding_ids:
                finding_ids.append(finding_id)
    finally:
        repo.close()

    outcome_id = ""
    try:
        outcome_id = _persist_tool_outcome(
            path,
            engagement_id=engagement_id,
            tool=tool,
            target=target,
            outcome_class=resolved_outcome,
            error=str(error or ""),
            evidence_file=str(evidence_file),
            finding_count=len(rows),
            hypotheses_count=hypotheses_saved,
        )
    except Exception as exc:  # noqa: BLE001 - evidence file still records it
        print(
            f"run_engagement: could not persist run outcome: {exc}",
            file=sys.stderr,
        )

    # Supervision receipts and material progress events. All best-effort: a
    # supervision write must never fail a governed tool run or change its
    # outcome. Only new endpoints/findings count as material progress.
    try:
        from supervision.capabilities import record_tool_execution
        from supervision.progress import record_activity, record_tool_call

        record_tool_execution(
            engagement_id,
            tool,
            outcome=resolved_outcome,
            outcome_class=resolved_outcome,
            evidence_refs=[str(evidence_file)],
            task_id=str(os.getenv("ARGUS_TASK_ID") or ""),
            db_path=path,
        )
        first_endpoint = str(rows[0]["endpoint"]) if rows else str(target or "")
        record_tool_call(
            engagement_id,
            tool,
            task_id=str(os.getenv("ARGUS_TASK_ID") or ""),
            target=str(target or ""),
            endpoint=first_endpoint,
            outcome_class=resolved_outcome,
            evidence_ref=str(evidence_file),
            error=str(error or ""),
            payload={
                "finding_count": len(rows),
                "finding_ids": finding_ids[:10],
                "target": str(target or ""),
            },
            db_path=path,
        )
        seen_endpoints: set[str] = set()
        for index, row in enumerate(rows):
            endpoint = str(row.get("endpoint") or target or "")
            if endpoint and endpoint not in seen_endpoints:
                seen_endpoints.add(endpoint)
                record_activity(
                    engagement_id,
                    "endpoint",
                    tool=tool,
                    endpoint=endpoint,
                    signature=f"endpoint:{endpoint}",
                    material=True,
                    payload={"source": "tool_run", "target": str(target or "")},
                    db_path=path,
                )
            if resolved_outcome in {"FINDING", "VERIFIED_FINDING"}:
                finding_id = finding_ids[index] if index < len(finding_ids) else ""
                record_activity(
                    engagement_id,
                    "finding",
                    tool=tool,
                    endpoint=endpoint,
                    evidence_ref=str(evidence_file),
                    signature=(
                        f"finding:{finding_id or row.get('type', '')}:{endpoint}:"
                        f"{row.get('status') or ''}"
                    ),
                    material=True,
                    payload={
                        "type": row.get("type", ""),
                        "title": row.get("title", ""),
                        "status": row.get("status") or "",
                        "finding_id": finding_id,
                        "source_tool": row.get("source_tool", tool),
                    },
                    db_path=path,
                )
    except Exception:
        pass

    # Shared-state coordination: mirror the governed run into the coordination
    # store so the runtime is populated by live execution and the operator view
    # (`argus coordination`) reflects real activity. Best-effort.
    try:
        from coordination.runtime import record_tool_run

        record_tool_run(
            engagement_id,
            tool=tool,
            outcome_class=resolved_outcome,
            evidence_ref=str(evidence_file),
            finding_ids=finding_ids,
            finding_count=len(rows),
            target=str(target or ""),
            db_path=path,
            org_id=str(os.getenv("ARGUS_ORG_ID") or ""),
        )
    except Exception:
        pass

    return {
        "engagement_id": engagement_id,
        "evidence_file": str(evidence_file),
        "manifest_file": manifest_file,
        "package_hash": package_hash,
        "outcome_class": resolved_outcome,
        "outcome_id": outcome_id,
        "findings": len(rows),
        "finding_ids": finding_ids,
        "hypotheses": hypotheses_saved,
        "db": str(path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Open one engagement for a TUI run and print its id."
    )
    parser.add_argument("--target", default="")
    parser.add_argument("--engagement-id", default="")
    parser.add_argument(
        "--lookup",
        default="",
        help="Print the stored engagement row for this id as JSON (read-only)",
    )
    parser.add_argument(
        "--scope",
        default="",
        help="Print the engagement's resolved effective scope as JSON (read-only)",
    )
    parser.add_argument(
        "--metrics",
        default="",
        help="Print the engagement's assessment metrics as JSON (read-only)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON")
    args = parser.parse_args()

    if args.metrics:
        engagement_id = str(args.metrics or "").strip()
        from dataclasses import asdict

        from metrics.assessment_metrics import compute_assessment_metrics

        try:
            payload = asdict(compute_assessment_metrics(engagement_id))
        except Exception as exc:  # noqa: BLE001 - a report must not crash the CLI
            payload = {
                "engagement_id": engagement_id,
                "available": False,
                "reason": f"metrics_unavailable: {exc}",
            }
        print(json.dumps(payload))
        return 0

    if args.scope:
        print(json.dumps(resolve_engagement_scope(args.scope)))
        return 0

    if args.lookup:
        row = lookup_engagement(args.lookup)
        payload = {
            "found": row is not None,
            "engagement": row,
            "scope": resolve_engagement_scope(args.lookup),
            "db": str(default_db_path()),
        }
        print(json.dumps(payload))
        return 0

    if not args.target:
        parser.error("--target is required unless --lookup, --scope or --metrics is used")

    engagement_id = create_engagement(args.target, engagement_id=args.engagement_id or None)
    payload = {
        "engagement_id": engagement_id,
        "target": args.target,
        "db": str(default_db_path()),
    }
    if args.json:
        print(json.dumps(payload))
    else:
        print(engagement_id)
    return 0


if __name__ == "__main__":
    sys.exit(main())
