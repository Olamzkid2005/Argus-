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
    if isinstance(evidence, dict) and (
        evidence.get("verification_result_id")
        or evidence.get("verification_status")
        or evidence.get("proof_status")
    ):
        return True
    return False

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
    return Path.home() / ".argus" / "assessments" / "assessments.db"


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


def evidence_path(engagement_id: str, tool: str) -> Path:
    """Where one tool's raw output for *engagement_id* is kept."""
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    safe_tool = "".join(c if c.isalnum() or c in "-_." else "_" for c in tool)
    return data_dir() / "evidence" / engagement_id / f"{safe_tool}-{stamp}.json"


def _tool_outcome_class(rows: list[dict]) -> str:
    """Classify one tool run so a clean test is distinguishable from no run."""
    if not rows:
        return "TESTED_NO_FINDINGS"
    statuses = {
        str(row.get("status") or "").strip().upper() for row in rows
    }
    if statuses & {"CONFIRMED", "VERIFIED"}:
        return "VERIFIED_FINDING"
    if statuses <= {"REJECTED"}:
        return "TESTED_AND_NEGATIVE"
    return "FINDING"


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


def attach_run(
    engagement_id: str,
    tool: str,
    target: str,
    findings: list[dict],
    *,
    hypotheses: list[dict] | None = None,
    db_path: Path | None = None,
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
    rows = []
    response_provenance: list[dict] = []
    for entry in findings:
        if not isinstance(entry, dict):
            continue
        evidence = entry.get("evidence")
        evidence = dict(evidence) if isinstance(evidence, dict) else {}
        http_response = evidence.get("http_response")
        if not isinstance(http_response, dict):
            http_response = evidence.get("httpResponse")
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

    outcome_class = _tool_outcome_class(rows)
    evidence_file.parent.mkdir(parents=True, exist_ok=True)
    evidence_file.write_text(
        json.dumps(
            {
                "engagement_id": engagement_id,
                "tool": tool,
                "target": target,
                "outcome_class": outcome_class,
                "response_provenance": response_provenance,
                "finding_count": len(rows),
                "hypotheses": list(hypotheses or []),
                "recorded_at": datetime.now(UTC).isoformat(),
                "findings": findings,
            },
            indent=2,
            sort_keys=True,
            default=str,
        ),
        encoding="utf-8",
    )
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

    return {
        "engagement_id": engagement_id,
        "evidence_file": str(evidence_file),
        "outcome_class": outcome_class,
        "findings": len(rows),
        "finding_ids": finding_ids,
        "hypotheses": hypotheses_saved,
        "db": str(path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Open one engagement for a TUI run and print its id."
    )
    parser.add_argument("--target", required=True)
    parser.add_argument("--engagement-id", default="")
    parser.add_argument("--json", action="store_true", help="Print JSON")
    args = parser.parse_args()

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
