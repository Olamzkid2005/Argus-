"""Durable CTF objective and per-flag ledger.

A CTF with four challenges is not one boolean. Each challenge can be
not started, in progress, blocked, or captured, and a captured flag must carry
evidence (the flag value or an evidence reference). Without a durable ledger a
restart forgot what had been tried, and the model could report "0/4" or claim a
flag was found with no recorded value.

The ledger has one objective row per engagement and one row per flag. It is
planning/recording state only: it never grants execution permission or widens
engagement scope.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_WORKERS_DIR = str(Path(__file__).resolve().parent.parent)
if _WORKERS_DIR not in sys.path:
    sys.path.insert(0, _WORKERS_DIR)

FLAG_STATUSES = frozenset({"not_started", "in_progress", "captured", "blocked"})
_CAPTURED = "captured"
_FLAG_STATUS_ALIASES = {
    "not_started": "not_started",
    "not-started": "not_started",
    "pending": "not_started",
    "todo": "not_started",
    "open": "not_started",
    "unsolved": "not_started",
    "unknown": "not_started",
    "in_progress": "in_progress",
    "in-progress": "in_progress",
    "working": "in_progress",
    "attempted": "in_progress",
    "captured": "captured",
    "found": "captured",
    "solved": "captured",
    "complete": "captured",
    "completed": "captured",
    "blocked": "blocked",
    "unavailable": "blocked",
}
_CTF_OBJECTIVE_RE = re.compile(
    r"\bctf\b"
    r"|\bcapture\b.*\bflags?\b|\bflags?\b.*\bcapture\b"
    r"|\b(?:find|get|locate|discover|solve|obtain|retrieve|collect)\b.*\bflags?\b"
    r"|\b\d{1,2}\s+(?:ctf\s+)?flags?\b"
    r"|\bctf\s+challenge\b",
    re.I,
)
_FLAG_FORMAT_RE = re.compile(r"^([A-Za-z][A-Za-z0-9_-]{0,31})\{[^{}\n]{1,512}\}$")
_FLAG_COUNT_PATTERNS = (
    re.compile(r"\b(\d{1,2})\s+(?:ctf\s+)?flags?\b", re.I),
    re.compile(r"\bflags?\s*(?:count|total)?\s*[:=]\s*(\d{1,2})\b", re.I),
    re.compile(r"\b(\d{1,2})\s+challenges?\b", re.I),
)


def _now() -> str:
    return datetime.now(UTC).isoformat()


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


def normalize_flag_status(value: object) -> str | None:
    """Return a canonical flag state, or None when *value* is not recognized."""
    text = str(value or "").strip().lower().replace(" ", "_")
    if not text:
        return None
    return _FLAG_STATUS_ALIASES.get(text)


def infer_flag_total(objective: object) -> int:
    """Extract an explicit flag count from a CTF objective, or 0."""
    text = str(objective or "").strip()
    if not text:
        return 0
    for pattern in _FLAG_COUNT_PATTERNS:
        match = pattern.search(text)
        if match:
            try:
                count = int(match.group(1))
            except (TypeError, ValueError):
                continue
            if 1 <= count <= 50:
                return count
    return 0


def looks_like_ctf_objective(objective: object) -> bool:
    return bool(_CTF_OBJECTIVE_RE.search(str(objective or "").strip()))


def infer_flag_format(value: object) -> str:
    """Infer a simple ``prefix{...}`` flag format from a captured value."""
    text = str(value or "").strip()
    match = _FLAG_FORMAT_RE.match(text)
    if not match:
        return ""
    return f"{match.group(1)}{{...}}"


def _empty_ledger(engagement_id: str) -> dict[str, Any]:
    return {
        "engagement_id": engagement_id,
        "objective": "",
        "flag_format": "",
        "status": "active",
        "declared_flags": 0,
        "flags": [],
        "updated_at": "",
    }


def _flag_row(row: Any) -> dict[str, Any]:
    if isinstance(row, sqlite3.Row):
        data = dict(row)
    elif isinstance(row, dict):
        data = dict(row)
    else:
        data = {
            "engagement_id": row[0],
            "flag_id": row[1],
            "label": row[2],
            "status": row[3],
            "value": row[4],
            "evidence_ref": row[5],
            "note": row[6],
            "created_at": row[7],
            "updated_at": row[8],
            "captured_at": row[9],
        }
    return {
        "flag_id": str(data.get("flag_id") or ""),
        "label": str(data.get("label") or ""),
        "status": str(data.get("status") or "not_started"),
        "value": str(data.get("value") or ""),
        "evidence_ref": str(data.get("evidence_ref") or ""),
        "note": str(data.get("note") or ""),
        "captured_at": str(data.get("captured_at") or ""),
        "updated_at": str(data.get("updated_at") or ""),
    }


def _objective_status(objective: str, flags: list[dict[str, Any]], declared: int) -> str:
    if not objective and not flags and not declared:
        return "active"
    total = max(declared, len(flags))
    if total <= 0:
        return "active"
    if len(flags) >= total and all(flag.get("status") == _CAPTURED for flag in flags):
        return "completed"
    return "active"


def _load_sqlite(engagement_id: str, db_path: Path) -> dict[str, Any]:
    from database.sqlite_backend import _ensure_tables

    ledger = _empty_ledger(engagement_id)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        _ensure_tables(conn)
        obj = conn.execute(
            "SELECT objective, flag_format, status, declared_flags, updated_at FROM ctf_objectives WHERE engagement_id = ?",
            (engagement_id,),
        ).fetchone()
        if obj is not None:
            ledger.update(
                {
                    "objective": str(obj["objective"] or ""),
                    "flag_format": str(obj["flag_format"] or ""),
                    "status": str(obj["status"] or "active"),
                    "declared_flags": int(obj["declared_flags"] or 0),
                    "updated_at": str(obj["updated_at"] or ""),
                }
            )
        rows = conn.execute(
            """SELECT engagement_id, flag_id, label, status, value, evidence_ref,
                      note, created_at, updated_at, captured_at
               FROM ctf_flags WHERE engagement_id = ? ORDER BY flag_id""",
            (engagement_id,),
        ).fetchall()
        ledger["flags"] = [_flag_row(row) for row in rows]
        return ledger
    finally:
        conn.close()


def _load_postgres(engagement_id: str) -> dict[str, Any]:
    from database.connection import db_cursor

    ledger = _empty_ledger(engagement_id)
    with db_cursor(commit=False) as (_conn, cursor):
        cursor.execute(
            "SELECT objective, flag_format, status, declared_flags, updated_at FROM ctf_objectives WHERE engagement_id = %s",
            (engagement_id,),
        )
        obj = cursor.fetchone()
        if obj:
            ledger.update(
                {
                    "objective": str(obj[0] or ""),
                    "flag_format": str(obj[1] or ""),
                    "status": str(obj[2] or "active"),
                    "declared_flags": int(obj[3] or 0),
                    "updated_at": str(obj[4] or ""),
                }
            )
        cursor.execute(
            """SELECT engagement_id, flag_id, label, status, value, evidence_ref,
                      note, created_at, updated_at, captured_at
               FROM ctf_flags WHERE engagement_id = %s ORDER BY flag_id""",
            (engagement_id,),
        )
        ledger["flags"] = [_flag_row(row) for row in cursor.fetchall()]
    return ledger


def load_ledger(
    engagement_id: str,
    *,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Load the durable ledger for *engagement_id*."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return _empty_ledger("")
    if db_path is None and _postgres_mode():
        try:
            return _load_postgres(engagement_id)
        except Exception:
            # A configured DATABASE_URL may point at a server that does not
            # host the assessment tables (e.g. a local free-form session whose
            # ledger lives in the sqlite assessment store). Fall back to the
            # local ledger instead of losing the durable state.
            path = _default_db_path()
            if path.exists():
                return _load_sqlite(engagement_id, path)
            return _empty_ledger(engagement_id)
    path = Path(db_path) if db_path else _default_db_path()
    if not path.exists():
        return _empty_ledger(engagement_id)
    return _load_sqlite(engagement_id, path)


def _prepare_updates(updates: object) -> list[dict[str, Any]]:
    if updates is None:
        return []
    if isinstance(updates, str):
        try:
            updates = json.loads(updates)
        except (TypeError, ValueError):
            return [{"__error__": "flag_updates must be valid JSON"}]
    if isinstance(updates, dict):
        updates = [updates]
    if not isinstance(updates, (list, tuple)):
        return [{"__error__": "flag_updates must be a list of flag updates"}]
    return [dict(item) for item in updates if isinstance(item, dict)]


def _seed_flags(flags: dict[str, dict[str, Any]], total: int, now: str) -> None:
    for index in range(1, total + 1):
        flag_id = f"flag-{index}"
        if flag_id not in flags:
            flags[flag_id] = {
                "flag_id": flag_id,
                "label": f"Flag {index}",
                "status": "not_started",
                "value": "",
                "evidence_ref": "",
                "note": "",
                "captured_at": "",
                "updated_at": now,
            }


def _apply_updates_in_memory(
    ledger: dict[str, Any],
    *,
    objective: str | None,
    flags_total: int | None,
    updates: object,
    flag_format: str | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    now = _now()
    applied: list[dict[str, Any]] = []
    errors: list[str] = []
    objective_text = ledger.get("objective") or ""
    if objective is not None:
        new_objective = str(objective).strip()
        if new_objective:
            objective_text = new_objective
    format_text = str(ledger.get("flag_format") or "").strip()
    if flag_format is not None:
        new_format = str(flag_format).strip()
        if new_format:
            format_text = new_format[:80]
    declared = int(ledger.get("declared_flags") or 0)
    if flags_total is not None:
        try:
            requested = int(flags_total)
        except (TypeError, ValueError):
            errors.append("flags_total must be an integer")
            requested = 0
        if requested > 0:
            declared = max(declared, min(requested, 50))
    elif objective is not None:
        inferred = infer_flag_total(objective_text)
        if inferred:
            declared = max(declared, inferred)

    flags = {flag["flag_id"]: dict(flag) for flag in ledger.get("flags") or []}
    _seed_flags(flags, declared, now)

    prepared = _prepare_updates(updates)
    for raw in prepared:
        if "__error__" in raw:
            errors.append(str(raw["__error__"]))
            continue
        flag_id = str(
            raw.get("flag_id")
            or raw.get("id")
            or raw.get("key")
            or raw.get("name")
            or raw.get("label")
            or ""
        ).strip()
        if not flag_id:
            errors.append("each flag update needs a flag_id")
            continue
        existing = flags.get(flag_id, {
            "flag_id": flag_id,
            "label": flag_id,
            "status": "not_started",
            "value": "",
            "evidence_ref": "",
            "note": "",
            "captured_at": "",
            "updated_at": now,
        })
        update = dict(existing)
        if raw.get("label") not in (None, ""):
            update["label"] = str(raw.get("label")).strip()
        elif not update.get("label"):
            update["label"] = flag_id
        if raw.get("value") not in (None, ""):
            update["value"] = str(raw.get("value"))
        if raw.get("evidence_ref") not in (None, ""):
            update["evidence_ref"] = str(raw.get("evidence_ref"))
        elif raw.get("artifact") not in (None, ""):
            update["evidence_ref"] = str(raw.get("artifact"))
        if raw.get("note") not in (None, ""):
            update["note"] = str(raw.get("note"))

        raw_status = raw.get("status")
        if raw_status in (None, "") and raw.get("value") not in (None, ""):
            status = _CAPTURED
        else:
            status = normalize_flag_status(raw_status)
        if status is None:
            errors.append(f"{flag_id}: unknown flag status {raw_status!r}")
            continue
        if status == _CAPTURED and not (update.get("value") or update.get("evidence_ref")):
            errors.append(
                f"{flag_id}: a captured flag needs a value or evidence_ref"
            )
            continue
        update["status"] = status
        update["updated_at"] = now
        if status == _CAPTURED:
            update["captured_at"] = (
                existing.get("captured_at") or now
                if existing.get("status") == _CAPTURED
                else now
            )
            if not format_text:
                format_text = infer_flag_format(update.get("value"))
        else:
            update["captured_at"] = ""
        flags[flag_id] = update
        applied.append(
            {
                "flag_id": flag_id,
                "status": status,
                "captured": status == _CAPTURED,
            }
        )

    if not objective_text and not flags and declared <= 0 and not format_text:
        return applied, errors

    flag_list = sorted(flags.values(), key=lambda item: item["flag_id"])
    ledger["objective"] = objective_text
    ledger["flag_format"] = format_text
    ledger["declared_flags"] = max(declared, len(flag_list))
    ledger["status"] = _objective_status(
        objective_text, flag_list, ledger["declared_flags"]
    )
    ledger["flags"] = flag_list
    ledger["updated_at"] = now
    return applied, errors


def _save_sqlite(ledger: dict[str, Any], db_path: Path) -> None:
    from database.sqlite_backend import _ensure_tables

    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        _ensure_tables(conn)
        now = ledger.get("updated_at") or _now()
        conn.execute(
            """INSERT INTO ctf_objectives
               (engagement_id, objective, flag_format, status, declared_flags, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(engagement_id) DO UPDATE SET
                   objective=excluded.objective,
                   flag_format=excluded.flag_format,
                   status=excluded.status,
                   declared_flags=excluded.declared_flags,
                   updated_at=excluded.updated_at""",
            (
                ledger["engagement_id"],
                ledger.get("objective") or "",
                ledger.get("flag_format") or "",
                ledger.get("status") or "active",
                int(ledger.get("declared_flags") or 0),
                now,
                now,
            ),
        )
        for flag in ledger.get("flags") or []:
            conn.execute(
                """INSERT INTO ctf_flags
                   (engagement_id, flag_id, label, status, value, evidence_ref,
                    note, created_at, updated_at, captured_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(engagement_id, flag_id) DO UPDATE SET
                       label=excluded.label,
                       status=excluded.status,
                       value=excluded.value,
                       evidence_ref=excluded.evidence_ref,
                       note=excluded.note,
                       updated_at=excluded.updated_at,
                       captured_at=excluded.captured_at""",
                (
                    ledger["engagement_id"],
                    flag.get("flag_id") or "",
                    flag.get("label") or "",
                    flag.get("status") or "not_started",
                    flag.get("value") or "",
                    flag.get("evidence_ref") or "",
                    flag.get("note") or "",
                    flag.get("updated_at") or now,
                    flag.get("updated_at") or now,
                    flag.get("captured_at") or "",
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _save_postgres(ledger: dict[str, Any]) -> None:
    from database.connection import db_cursor

    now = ledger.get("updated_at") or _now()
    with db_cursor(commit=True) as (_conn, cursor):
        cursor.execute(
            """INSERT INTO ctf_objectives
               (engagement_id, objective, flag_format, status, declared_flags, created_at, updated_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (engagement_id) DO UPDATE SET
                   objective=EXCLUDED.objective,
                   flag_format=EXCLUDED.flag_format,
                   status=EXCLUDED.status,
                   declared_flags=EXCLUDED.declared_flags,
                   updated_at=EXCLUDED.updated_at""",
            (
                ledger["engagement_id"],
                ledger.get("objective") or "",
                ledger.get("flag_format") or "",
                ledger.get("status") or "active",
                int(ledger.get("declared_flags") or 0),
                now,
                now,
            ),
        )
        for flag in ledger.get("flags") or []:
            cursor.execute(
                """INSERT INTO ctf_flags
                   (engagement_id, flag_id, label, status, value, evidence_ref,
                    note, created_at, updated_at, captured_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (engagement_id, flag_id) DO UPDATE SET
                       label=EXCLUDED.label,
                       status=EXCLUDED.status,
                       value=EXCLUDED.value,
                       evidence_ref=EXCLUDED.evidence_ref,
                       note=EXCLUDED.note,
                       updated_at=EXCLUDED.updated_at,
                       captured_at=EXCLUDED.captured_at""",
                (
                    ledger["engagement_id"],
                    flag.get("flag_id") or "",
                    flag.get("label") or "",
                    flag.get("status") or "not_started",
                    flag.get("value") or "",
                    flag.get("evidence_ref") or "",
                    flag.get("note") or "",
                    flag.get("updated_at") or now,
                    flag.get("updated_at") or now,
                    flag.get("captured_at") or "",
                ),
            )


def apply_updates(
    engagement_id: str,
    *,
    objective: str | None = None,
    flags_total: int | None = None,
    flag_updates: object = None,
    flag_format: str | None = None,
    db_path: Path | str | None = None,
) -> dict[str, Any]:
    """Apply objective/flag updates and return the saved ledger plus errors."""
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return {**_empty_ledger(""), "applied": [], "errors": ["engagement_id is required"]}
    try:
        ledger = load_ledger(engagement_id, db_path=db_path)
        applied, errors = _apply_updates_in_memory(
            ledger,
            objective=objective,
            flags_total=flags_total,
            updates=flag_updates,
            flag_format=flag_format,
        )
        if (
            applied
            or objective is not None
            or flags_total is not None
            or flag_format is not None
            or ledger.get("flags")
            or ledger.get("objective")
            or ledger.get("flag_format")
        ):
            if db_path is None and _postgres_mode():
                try:
                    _save_postgres(ledger)
                except Exception:
                    _save_sqlite(ledger, _default_db_path())
            else:
                path = Path(db_path) if db_path else _default_db_path()
                _save_sqlite(ledger, path)
            # Keep the generic objective ledger in step with every flag update.
            try:
                from supervision.objectives import seed_ctf_objectives

                seed_ctf_objectives(
                    engagement_id,
                    db_path=None if (db_path is None and _postgres_mode()) else Path(db_path) if db_path else _default_db_path(),
                )
            except Exception:
                pass
        return {**ledger, "applied": applied, "errors": errors}
    except Exception as exc:  # noqa: BLE001 - keep the brief alive with an error
        return {
            **_empty_ledger(engagement_id),
            "applied": [],
            "errors": [f"CTF ledger unavailable: {str(exc)[:200]}"],
        }


def ledger_summary(ledger: dict[str, Any]) -> dict[str, Any]:
    """Build the bounded CTF block shown in the intelligence brief."""
    flags = [dict(flag) for flag in (ledger.get("flags") or []) if isinstance(flag, dict)]
    captured = sum(1 for flag in flags if flag.get("status") == _CAPTURED)
    declared = int(ledger.get("declared_flags") or 0)
    total = max(declared, len(flags))
    objective = str(ledger.get("objective") or "")
    tracked = bool(objective or flags or declared)
    complete = bool(tracked and total > 0 and captured >= total)
    return {
        "available": True,
        "tracked": tracked,
        "objective": objective,
        "flag_format": str(ledger.get("flag_format") or ""),
        "flag_format_missing": bool(tracked and not str(ledger.get("flag_format") or "").strip()),
        "status": "completed" if complete else str(ledger.get("status") or "active"),
        "total_flags": total,
        "captured_flags": captured,
        "remaining_flags": max(0, total - captured),
        "complete": complete,
        "flags": flags,
    }
