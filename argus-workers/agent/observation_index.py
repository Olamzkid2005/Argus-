"""Cross-tool/pass observation identity with provenance (Phase 10).

The existing dedup layers answer different questions and none of them can say
"the same observation was seen by tool A in pass 1 and tool B in pass 2":

* ``orchestrator_pkg.scan._durable_emission`` used to be a per-process set
  whose key included the source tool; G2 moved its decision into the
  ``agent_finding_emission_claims`` table below, keeping this index's identity;
* ``EngagementObservationStore`` is in-memory and keeps the first source only;
* ``continuity_memory._reduce_observation_recorded`` keeps the first
  ``(kind, value)`` entry.

This module is the narrow cross-process index those layers were missing. It
stores one row per ``(engagement_id, identity)`` and appends provenance; it
never replaces an earlier source. The identity deliberately excludes the source
tool and includes the fields that distinguish one vulnerability from another
(endpoint, method, parameter, payload digest, finding type and verification
contract). Two observations therefore merge only when they describe the same
work, not merely the same endpoint.

The index is *not* a second canonical observation history: the continuity
journal remains the record. A row here is a lookup projection that can always
be rebuilt from journal events, and it is written only after the journal append
succeeds.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

__all__ = [
    "EMISSION_CLAIMS_TABLE",
    "EMISSION_CLAIM_LEASE_SECONDS",
    "EmissionClaim",
    "ObservationIndex",
    "ObservationIdentity",
    "default_local_observation_path",
    "get_observation_index",
    "normalize_emission_target",
    "observation_identity",
    "reset_observation_index",
]

TABLE = "agent_observation_index"
EMISSION_CLAIMS_TABLE = "agent_finding_emission_claims"
PROVENANCE_LIMIT = 100

#: How long a pending claim is trusted before another worker may recover it.
#: A process that crashes after claiming but before emitting must not suppress
#: the finding forever; it must also not be raced immediately by a duplicate
#: worker. The lease is the bounded recovery window.
EMISSION_CLAIM_LEASE_SECONDS = 900


def default_local_observation_path() -> str:
    """Use the continuity database so an index cannot point somewhere else."""
    from agent.continuity_repository import default_local_journal_path

    return default_local_journal_path()


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _text(value: object) -> str:
    return str(value or "").strip()


def _canonical(value: Any) -> Any:
    if isinstance(value, Mapping):
        return tuple(sorted((str(k), _canonical(v)) for k, v in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_canonical(v) for v in value)
    if value is None:
        return ""
    return value


def _payload_digest(payload: Any) -> str:
    if payload in (None, ""):
        return ""
    encoded = json.dumps(_canonical(payload), sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:24]


def normalize_emission_target(value: str) -> str:
    """Canonical asset scope for an emission claim.

    The asset is the origin: scheme, host and explicit non-default port. Paths,
    queries, fragments and userinfo are deliberately dropped — the finding
    fingerprint already carries the endpoint/path, and a credential in a target
    string must never become part of a durable key.

    A bare host is lowercased and stripped of a trailing slash; a relative or
    empty target yields ``""``, which scopes the claim to the engagement only.
    """
    raw = _text(value)
    if not raw:
        return ""
    if "://" not in raw:
        return raw.lower().rstrip("/")
    parsed = urlsplit(raw)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return raw.lower().rstrip("/")
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    default_port = (scheme == "http" and port == 80) or (
        scheme == "https" and port == 443
    )
    if port and not default_port:
        host = f"{host}:{port}"
    return f"{scheme}://{host}"


@dataclass(frozen=True)
class EmissionClaim:
    """The result of one attempt to claim a scoped finding emission.

    ``granted`` is the decision the scan acts on. ``durable`` is false only when
    the store could not be consulted: the caller emits anyway and reports the
    degradation, because suppressing a potentially unique finding is worse than
    a possible duplicate.
    """

    engagement_id: str
    target: str
    fingerprint: str
    token: str = ""
    granted: bool = False
    durable: bool = True
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "target": self.target,
            "fingerprint": self.fingerprint,
            "granted": self.granted,
            "durable": self.durable,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class ObservationIdentity:
    """The discriminating fields of one observation.

    ``source_tool`` and ``action_id`` are deliberately absent: including either
    would make every tool produce a different identity for the same work.
    """

    kind: str
    value: str
    endpoint: str = ""
    method: str = ""
    parameter: str = ""
    payload_digest: str = ""
    finding_type: str = ""
    contract_id: str = ""
    target: str = ""

    def canonical(self) -> dict[str, str]:
        return {
            "kind": self.kind,
            "value": self.value,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "payload_digest": self.payload_digest,
            "finding_type": self.finding_type,
            "contract_id": self.contract_id,
            "target": self.target,
        }

    @property
    def identity(self) -> str:
        encoded = json.dumps(
            self.canonical(), sort_keys=True, separators=(",", ":")
        )
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, str]:
        return {**self.canonical(), "identity": self.identity}


def observation_identity(
    kind: str,
    value: str,
    *,
    endpoint: str = "",
    method: str = "",
    parameter: str = "",
    payload: Any = None,
    finding_type: str = "",
    contract_id: str = "",
    target: str = "",
) -> ObservationIdentity:
    """Build the stable identity for one observation."""
    return ObservationIdentity(
        kind=_text(kind).lower(),
        value=_text(value),
        endpoint=_text(endpoint),
        method=_text(method).upper(),
        parameter=_text(parameter),
        payload_digest=_payload_digest(payload),
        finding_type=_text(finding_type).lower(),
        contract_id=_text(contract_id),
        target=_text(target).lower(),
    )


def _provenance_key(item: Mapping[str, Any]) -> tuple[str, str, str, str]:
    return (
        _text(item.get("source_tool")),
        _text(item.get("action_id")),
        _text(item.get("pass_id")),
        _text(item.get("sequence")),
    )


@dataclass
class RecordResult:
    identity: str
    created: bool
    provenance_count: int = 0
    merged: bool = False


@dataclass
class ObservationEntry:
    engagement_id: str
    identity: str
    kind: str
    value: str
    endpoint: str = ""
    method: str = ""
    parameter: str = ""
    finding_type: str = ""
    contract_id: str = ""
    target: str = ""
    provenance: list[dict] = field(default_factory=list)
    first_seen_at: str = ""
    last_seen_at: str = ""

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "identity": self.identity,
            "kind": self.kind,
            "value": self.value,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "finding_type": self.finding_type,
            "contract_id": self.contract_id,
            "target": self.target,
            "provenance": list(self.provenance),
            "source_count": len(self.provenance),
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
        }


def _provenance_entry(
    *,
    source_tool: str,
    action_id: str,
    pass_id: str,
    sequence: int | str,
    observed_at: str,
    detail: str = "",
    evidence_refs: Iterable[str] = (),
) -> dict:
    return {
        "source_tool": _text(source_tool).lower(),
        "action_id": _text(action_id),
        "pass_id": _text(pass_id),
        "sequence": str(sequence or ""),
        "observed_at": _text(observed_at) or _now(),
        "detail": _text(detail)[:500],
        "evidence_refs": [str(ref) for ref in evidence_refs if str(ref).strip()],
    }


def _provenance_list(raw: Any) -> tuple[list[dict], bool]:
    """Parse a stored provenance value without ever raising.

    Returns the usable source list and whether the stored value was readable at
    all. A row whose provenance cannot be parsed is kept, with an empty source
    list flagged ``unreadable``, instead of aborting the read: one corrupt row
    must not hide every other durable observation from a consumer.
    """
    if isinstance(raw, (list, tuple)):
        return [item for item in raw if isinstance(item, Mapping)], True
    if raw in (None, ""):
        return [], True
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return [], False
    if not isinstance(parsed, list):
        return [], False
    return [item for item in parsed if isinstance(item, Mapping)], True


def _merge_provenance(existing: Iterable[Mapping], new: Mapping) -> list[dict]:
    merged = [dict(item) for item in existing if isinstance(item, Mapping)]
    seen = {_provenance_key(item) for item in merged}
    if _provenance_key(new) not in seen:
        merged.append(dict(new))
    # Keep the newest provenance and bound the row; truncation is by age, not
    # by dropping the evidence a caller just supplied.
    return merged[-PROVENANCE_LIMIT:]


class _SQLiteIndex:
    backend = "sqlite"

    def __init__(self, db_path: str | None = None, *, read_only: bool = False) -> None:
        self._path = db_path or default_local_observation_path()
        self._read_only = bool(read_only)
        self._lock = threading.Lock()
        if self._read_only:
            # A reader must not create the schema: opening the index from a
            # planning pass has to stay side-effect free, and a database that
            # has no index table is "unreadable", not "empty".
            self._conn = sqlite3.connect(
                f"file:{self._path}?mode=ro", uri=True, check_same_thread=False
            )
        else:
            # Concurrent workers claim the same identity from separate
            # processes; wait for the writer lock instead of failing the scan.
            self._conn = sqlite3.connect(
                self._path, timeout=30, check_same_thread=False
            )
        self._conn.row_factory = sqlite3.Row
        if not self._read_only:
            self._ensure_schema()

    def _ensure_schema(self) -> None:
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {TABLE} (
                engagement_id TEXT NOT NULL,
                identity TEXT NOT NULL,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                endpoint TEXT NOT NULL DEFAULT '',
                method TEXT NOT NULL DEFAULT '',
                parameter TEXT NOT NULL DEFAULT '',
                finding_type TEXT NOT NULL DEFAULT '',
                contract_id TEXT NOT NULL DEFAULT '',
                target TEXT NOT NULL DEFAULT '',
                provenance TEXT NOT NULL DEFAULT '[]',
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                PRIMARY KEY (engagement_id, identity)
            )
            """
        )
        self._conn.execute(
            f"""
            CREATE TABLE IF NOT EXISTS {EMISSION_CLAIMS_TABLE} (
                engagement_id TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                fingerprint TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'emitted')),
                claim_token TEXT NOT NULL,
                source_tool TEXT NOT NULL DEFAULT '',
                first_claimed_at TEXT NOT NULL,
                claimed_at TEXT NOT NULL,
                emitted_at TEXT,
                last_seen_at TEXT NOT NULL,
                PRIMARY KEY (engagement_id, target, fingerprint)
            )
            """
        )
        self._conn.execute(
            f"""
            CREATE INDEX IF NOT EXISTS idx_agent_finding_emission_pending
            ON {EMISSION_CLAIMS_TABLE}(engagement_id, status, claimed_at)
            """
        )
        self._conn.commit()

    def record(
        self,
        engagement_id: str,
        identity: ObservationIdentity,
        provenance: Mapping[str, Any],
    ) -> RecordResult:
        if self._read_only:
            raise RuntimeError("this observation index was opened read-only")
        key = identity.identity
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT provenance FROM {TABLE} "
                    "WHERE engagement_id = ? AND identity = ?",
                    (engagement_id, key),
                ).fetchone()
                now = _now()
                if row is None:
                    merged = [dict(provenance)]
                    self._conn.execute(
                        f"INSERT INTO {TABLE} "
                        "(engagement_id, identity, kind, value, endpoint, method, "
                        " parameter, finding_type, contract_id, target, provenance, "
                        " first_seen_at, last_seen_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            engagement_id,
                            key,
                            identity.kind,
                            identity.value,
                            identity.endpoint,
                            identity.method,
                            identity.parameter,
                            identity.finding_type,
                            identity.contract_id,
                            identity.target,
                            json.dumps(merged),
                            now,
                            now,
                        ),
                    )
                    created = True
                else:
                    current = json.loads(row["provenance"] or "[]")
                    merged = _merge_provenance(current, provenance)
                    self._conn.execute(
                        f"UPDATE {TABLE} SET provenance = ?, last_seen_at = ? "
                        "WHERE engagement_id = ? AND identity = ?",
                        (json.dumps(merged), now, engagement_id, key),
                    )
                    created = False
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise
        return RecordResult(
            identity=key,
            created=created,
            provenance_count=len(merged),
            merged=not created,
        )

    def claim_emission(
        self,
        engagement_id: str,
        *,
        target: str,
        fingerprint: str,
        source_tool: str,
        token: str,
        lease_seconds: int,
    ) -> EmissionClaim:
        """Atomically claim one scoped finding for emission.

        The single UPSERT both inserts a new claim and recovers a stale pending
        one. A row in ``emitted`` state can never be updated: the WHERE clause
        refuses it, so the returned row exists only for the one winner.
        """
        if self._read_only:
            raise RuntimeError("this observation index was opened read-only")
        now = _now()
        cutoff = (datetime.now(UTC) - timedelta(seconds=lease_seconds)).isoformat()
        with self._lock:
            row = self._conn.execute(
                f"""
                INSERT INTO {EMISSION_CLAIMS_TABLE}
                    (engagement_id, target, fingerprint, status, claim_token,
                     source_tool, first_claimed_at, claimed_at, emitted_at,
                     last_seen_at)
                VALUES (?, ?, ?, 'pending', ?, ?, ?, ?, NULL, ?)
                ON CONFLICT(engagement_id, target, fingerprint) DO UPDATE SET
                    status = 'pending',
                    claim_token = excluded.claim_token,
                    source_tool = excluded.source_tool,
                    claimed_at = excluded.claimed_at,
                    emitted_at = NULL,
                    last_seen_at = excluded.last_seen_at
                WHERE {EMISSION_CLAIMS_TABLE}.status = 'pending'
                  AND {EMISSION_CLAIMS_TABLE}.claimed_at <= ?
                RETURNING claim_token
                """,
                (
                    engagement_id,
                    target,
                    fingerprint,
                    token,
                    source_tool,
                    now,
                    now,
                    now,
                    cutoff,
                ),
            ).fetchone()
            self._conn.commit()
            if row is not None:
                return EmissionClaim(
                    engagement_id=engagement_id,
                    target=target,
                    fingerprint=fingerprint,
                    token=token,
                    granted=True,
                )
            existing = self._conn.execute(
                f"SELECT status FROM {EMISSION_CLAIMS_TABLE} "
                "WHERE engagement_id = ? AND target = ? AND fingerprint = ?",
                (engagement_id, target, fingerprint),
            ).fetchone()
            if existing is None:
                # No row won and no row exists: the outcome is uncertain (for
                # example a concurrent delete). Never suppress on uncertainty.
                return EmissionClaim(
                    engagement_id=engagement_id,
                    target=target,
                    fingerprint=fingerprint,
                    granted=True,
                    durable=False,
                    reason="claim outcome uncertain",
                )
            reason = (
                "already emitted"
                if existing["status"] == "emitted"
                else "claim in flight"
            )
            return EmissionClaim(
                engagement_id=engagement_id,
                target=target,
                fingerprint=fingerprint,
                granted=False,
                reason=reason,
            )

    def mark_emission_emitted(self, claim: EmissionClaim) -> bool:
        if self._read_only:
            raise RuntimeError("this observation index was opened read-only")
        with self._lock:
            cursor = self._conn.execute(
                f"UPDATE {EMISSION_CLAIMS_TABLE} "
                "SET status = 'emitted', emitted_at = ?, last_seen_at = ? "
                "WHERE engagement_id = ? AND target = ? AND fingerprint = ? "
                "AND claim_token = ? AND status = 'pending'",
                (
                    _now(),
                    _now(),
                    claim.engagement_id,
                    claim.target,
                    claim.fingerprint,
                    claim.token,
                ),
            )
            self._conn.commit()
        return cursor.rowcount == 1

    def release_emission(self, claim: EmissionClaim) -> bool:
        if self._read_only:
            raise RuntimeError("this observation index was opened read-only")
        with self._lock:
            cursor = self._conn.execute(
                f"DELETE FROM {EMISSION_CLAIMS_TABLE} "
                "WHERE engagement_id = ? AND target = ? AND fingerprint = ? "
                "AND claim_token = ? AND status = 'pending'",
                (
                    claim.engagement_id,
                    claim.target,
                    claim.fingerprint,
                    claim.token,
                ),
            )
            self._conn.commit()
        return cursor.rowcount == 1

    def entries(self, engagement_id: str, limit: int = 500) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM {TABLE} WHERE engagement_id = ? "
                "ORDER BY last_seen_at DESC LIMIT ?",
                (engagement_id, int(limit)),
            ).fetchall()
        result = []
        for row in rows:
            provenance, readable = _provenance_list(row["provenance"])
            entry = ObservationEntry(
                engagement_id=row["engagement_id"],
                identity=row["identity"],
                kind=row["kind"],
                value=row["value"],
                endpoint=row["endpoint"],
                method=row["method"],
                parameter=row["parameter"],
                finding_type=row["finding_type"],
                contract_id=row["contract_id"],
                target=row["target"],
                provenance=provenance,
                first_seen_at=row["first_seen_at"],
                last_seen_at=row["last_seen_at"],
            ).to_dict()
            if not readable:
                entry["provenance_unreadable"] = True
            result.append(entry)
        return result

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class _PostgresIndex:
    backend = "postgres"

    def record(
        self,
        engagement_id: str,
        identity: ObservationIdentity,
        provenance: Mapping[str, Any],
    ) -> RecordResult:
        from database.connection import db_cursor

        key = identity.identity
        now = _now()
        with db_cursor() as cursor:
            # The row lock serialises two workers recording the same identity.
            cursor.execute(
                f"SELECT provenance FROM {TABLE} "
                "WHERE engagement_id = %s AND identity = %s FOR UPDATE",
                (engagement_id, key),
            )
            row = cursor.fetchone()
            if row is None:
                merged = [dict(provenance)]
                cursor.execute(
                    f"INSERT INTO {TABLE} "
                    "(engagement_id, identity, kind, value, endpoint, method, "
                    " parameter, finding_type, contract_id, target, provenance, "
                    " first_seen_at, last_seen_at) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)",
                    (
                        engagement_id,
                        key,
                        identity.kind,
                        identity.value,
                        identity.endpoint,
                        identity.method,
                        identity.parameter,
                        identity.finding_type,
                        identity.contract_id,
                        identity.target,
                        json.dumps(merged),
                        now,
                        now,
                    ),
                )
                created = True
            else:
                current = row[0]
                if isinstance(current, str):
                    current = json.loads(current or "[]")
                merged = _merge_provenance(current or [], provenance)
                cursor.execute(
                    f"UPDATE {TABLE} SET provenance = %s::jsonb, last_seen_at = %s "
                    "WHERE engagement_id = %s AND identity = %s",
                    (json.dumps(merged), now, engagement_id, key),
                )
                created = False
        return RecordResult(
            identity=key,
            created=created,
            provenance_count=len(merged),
            merged=not created,
        )

    def claim_emission(
        self,
        engagement_id: str,
        *,
        target: str,
        fingerprint: str,
        source_tool: str,
        token: str,
        lease_seconds: int,
    ) -> EmissionClaim:
        from database.connection import db_cursor

        now = _now()
        cutoff = (datetime.now(UTC) - timedelta(seconds=lease_seconds)).isoformat()
        with db_cursor() as cursor:
            cursor.execute(
                f"""
                INSERT INTO {EMISSION_CLAIMS_TABLE}
                    (engagement_id, target, fingerprint, status, claim_token,
                     source_tool, first_claimed_at, claimed_at, emitted_at,
                     last_seen_at)
                VALUES (%s, %s, %s, 'pending', %s, %s, %s, %s, NULL, %s)
                ON CONFLICT (engagement_id, target, fingerprint) DO UPDATE SET
                    status = 'pending',
                    claim_token = EXCLUDED.claim_token,
                    source_tool = EXCLUDED.source_tool,
                    claimed_at = EXCLUDED.claimed_at,
                    emitted_at = NULL,
                    last_seen_at = EXCLUDED.last_seen_at
                WHERE {EMISSION_CLAIMS_TABLE}.status = 'pending'
                  AND {EMISSION_CLAIMS_TABLE}.claimed_at <= %s
                RETURNING claim_token
                """,
                (
                    engagement_id,
                    target,
                    fingerprint,
                    token,
                    source_tool,
                    now,
                    now,
                    now,
                    cutoff,
                ),
            )
            row = cursor.fetchone()
            if row is not None:
                return EmissionClaim(
                    engagement_id=engagement_id,
                    target=target,
                    fingerprint=fingerprint,
                    token=token,
                    granted=True,
                )
            cursor.execute(
                f"SELECT status FROM {EMISSION_CLAIMS_TABLE} "
                "WHERE engagement_id = %s AND target = %s AND fingerprint = %s",
                (engagement_id, target, fingerprint),
            )
            existing = cursor.fetchone()
            if existing is None:
                # No row won and no row exists: the outcome is uncertain (for
                # example a concurrent delete). Never suppress on uncertainty.
                return EmissionClaim(
                    engagement_id=engagement_id,
                    target=target,
                    fingerprint=fingerprint,
                    granted=True,
                    durable=False,
                    reason="claim outcome uncertain",
                )
            reason = (
                "already emitted"
                if existing[0] == "emitted"
                else "claim in flight"
            )
            return EmissionClaim(
                engagement_id=engagement_id,
                target=target,
                fingerprint=fingerprint,
                granted=False,
                reason=reason,
            )

    def mark_emission_emitted(self, claim: EmissionClaim) -> bool:
        from database.connection import db_cursor

        now = _now()
        with db_cursor() as cursor:
            cursor.execute(
                f"UPDATE {EMISSION_CLAIMS_TABLE} "
                "SET status = 'emitted', emitted_at = %s, last_seen_at = %s "
                "WHERE engagement_id = %s AND target = %s AND fingerprint = %s "
                "AND claim_token = %s AND status = 'pending'",
                (
                    now,
                    now,
                    claim.engagement_id,
                    claim.target,
                    claim.fingerprint,
                    claim.token,
                ),
            )
            return cursor.rowcount == 1

    def release_emission(self, claim: EmissionClaim) -> bool:
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                f"DELETE FROM {EMISSION_CLAIMS_TABLE} "
                "WHERE engagement_id = %s AND target = %s AND fingerprint = %s "
                "AND claim_token = %s AND status = 'pending'",
                (
                    claim.engagement_id,
                    claim.target,
                    claim.fingerprint,
                    claim.token,
                ),
            )
            return cursor.rowcount == 1

    def entries(self, engagement_id: str, limit: int = 500) -> list[dict]:
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                f"SELECT * FROM {TABLE} WHERE engagement_id = %s "
                "ORDER BY last_seen_at DESC LIMIT %s",
                (engagement_id, int(limit)),
            )
            columns = [description[0] for description in cursor.description]
            rows = cursor.fetchall()
        result = []
        for row in rows:
            data = dict(zip(columns, row, strict=False))
            provenance, readable = _provenance_list(data.get("provenance"))
            data["provenance"] = provenance
            data["source_count"] = len(provenance)
            if not readable:
                data["provenance_unreadable"] = True
            result.append(data)
        return result

    def close(self) -> None:
        return None


class ObservationIndex:
    """The cross-process observation index, with a SQLite and Postgres backend."""

    def __init__(self, backend: Any) -> None:
        self._backend = backend

    @property
    def backend(self) -> str:
        return self._backend.backend

    def record(
        self,
        engagement_id: str,
        *,
        kind: str,
        value: str,
        source_tool: str = "",
        action_id: str = "",
        pass_id: str = "",
        sequence: int | str = 0,
        observed_at: str = "",
        detail: str = "",
        evidence_refs: Iterable[str] = (),
        endpoint: str = "",
        method: str = "",
        parameter: str = "",
        payload: Any = None,
        finding_type: str = "",
        contract_id: str = "",
        target: str = "",
    ) -> RecordResult:
        engagement_id = _text(engagement_id)
        if not engagement_id:
            raise ValueError("an observation index needs an engagement id")
        identity = observation_identity(
            kind,
            value,
            endpoint=endpoint,
            method=method,
            parameter=parameter,
            payload=payload,
            finding_type=finding_type,
            contract_id=contract_id,
            target=target,
        )
        provenance = _provenance_entry(
            source_tool=source_tool,
            action_id=action_id,
            pass_id=pass_id,
            sequence=sequence,
            observed_at=observed_at,
            detail=detail,
            evidence_refs=evidence_refs,
        )
        return self._backend.record(engagement_id, identity, provenance)

    def entries(self, engagement_id: str, limit: int = 500) -> list[dict]:
        return self._backend.entries(_text(engagement_id), limit=limit)

    def claim_emission(
        self,
        engagement_id: str,
        *,
        fingerprint: str,
        target: str = "",
        source_tool: str = "",
        lease_seconds: int | None = None,
    ) -> EmissionClaim:
        """Atomically claim a scoped finding emission, or report a duplicate.

        The durable identity is ``(engagement_id, normalized target,
        fingerprint)``. The fingerprint retains the existing canonical
        ``type|endpoint|method|parameter|payload`` semantics, so engagement,
        asset and material evidence all scope the claim without widening it to
        tool, phase or description.
        """
        engagement_id = _text(engagement_id)
        fingerprint = _text(fingerprint)
        if not engagement_id:
            raise ValueError("an emission claim needs an engagement id")
        if not fingerprint:
            raise ValueError("an emission claim needs a finding fingerprint")
        normalized_target = normalize_emission_target(target)
        lease = (
            EMISSION_CLAIM_LEASE_SECONDS
            if lease_seconds is None
            else int(lease_seconds)
        )
        return self._backend.claim_emission(
            engagement_id,
            target=normalized_target,
            fingerprint=fingerprint,
            source_tool=_text(source_tool),
            token=uuid.uuid4().hex,
            lease_seconds=lease,
        )

    def mark_emission_emitted(self, claim: EmissionClaim) -> bool:
        """Finish the claim after the finding was actually emitted."""
        return self._backend.mark_emission_emitted(claim)

    def release_emission(self, claim: EmissionClaim) -> bool:
        """Give a pending claim back after emission failed."""
        return self._backend.release_emission(claim)

    def close(self) -> None:
        self._backend.close()


_index: ObservationIndex | None = None
_index_lock = threading.Lock()


def get_observation_index(
    db_path: str | None = None,
    *,
    force_backend: str | None = None,
    read_only: bool = False,
) -> ObservationIndex:
    """Return the process-wide index, or a fresh one for an explicit path.

    ``read_only`` gives a caller that must not write (the pre-gate) a view of
    the durable index through the same :meth:`ObservationIndex.entries`
    interface: a SQLite connection opened in ``mode=ro`` that never creates the
    schema. A read-only index is never cached, so a reader cannot hand its
    connection to a writer later in the process.
    """
    global _index
    backend = force_backend or (
        "postgres"
        if (not db_path and os.getenv("ARGUS_LOCAL_MODE", "").lower() not in {"1", "true"})
        and _postgres_available()
        else "sqlite"
    )
    if db_path is not None or force_backend is not None or read_only:
        return ObservationIndex(
            _SQLiteIndex(db_path, read_only=read_only)
            if backend == "sqlite"
            else _PostgresIndex()
        )
    with _index_lock:
        if _index is None:
            _index = ObservationIndex(
                _SQLiteIndex() if backend == "sqlite" else _PostgresIndex()
            )
        return _index


def _postgres_available() -> bool:
    try:
        from agent.continuity_repository import postgres_available

        return bool(postgres_available())
    except Exception:  # noqa: BLE001 - a missing driver means SQLite
        return False


def reset_observation_index() -> None:
    """Drop the process-wide index (tests, or switching backends)."""
    global _index
    with _index_lock:
        if _index is not None:
            try:
                _index.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _index = None
