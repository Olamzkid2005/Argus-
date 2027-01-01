"""Durable, append-only record of remediation claims and their observations.

Phase 10 needs a fix to be evidenced by a *record*, not a status column, and
:mod:`runtime.fix_gate` needs to be able to tell a fresh attempt from a replayed
one. ``verification_results`` cannot do that job on its own: two identical
``not_reproduced`` runs normalise to the same payload digest, so the second
reuses the first row and its ``created_at`` never moves. A re-check after a fix
would therefore look exactly like a replay of the original result.

So this store keeps the chain itself:

* one ``remediation_claims`` row per assertion (engagement, finding, instant),
  carrying the reproduced baseline the claim has to overturn;
* one ``remediation_observations`` row per re-execution attempt, inserted and
  never updated.

Both tables refuse ``UPDATE`` and ``DELETE`` at the database level, so a caller
cannot turn a failed attempt into a pass after the fact — the "new evidence
record per attempt, not a status edit" rule is enforced by the schema rather than
by convention. ``INSERT OR REPLACE`` is refused as well: the SQLite connection
enables recursive triggers, because REPLACE deletes the conflicting row first
and SQLite fires delete triggers for that only when they are on. The stored
decision is derived and advisory; the authoritative verdict is always
recomputed from the observations.

Two backends exist for the same reason the closeout record has two: a local run
has no PostgreSQL engagement, and connecting would fail with a schema error
instead of saying what is wrong. Selection follows
``runtime.closeout_store`` exactly.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from runtime.fix_gate import (
    FixBaseline,
    FixDecision,
    FixGateError,
    FixObservation,
    RemediationClaim,
    evaluate,
)

logger = logging.getLogger(__name__)


class FixGateUnavailable(RuntimeError):
    """The remediation record could not be read or written."""


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _iso(value: Any, *, field_name: str) -> str:
    """Serialise an aware datetime as a UTC ISO-8601 instant, refusing a naive one.

    The backend stores instants as text and orders them as text (``ORDER BY
    claimed_at``), so the stored value must sort the way the instant orders.
    ``10:00+02:00`` is ``08:00 UTC`` and must not sort after ``08:30 UTC``;
    normalising here keeps text order and time order the same.
    """
    if value is None:
        return ""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError as exc:
            raise FixGateError(
                f"{field_name} is not an ISO-8601 instant: {value!r}"
            ) from exc
    if (
        not isinstance(value, datetime)
        or value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise FixGateError(f"{field_name} must be a timezone-aware datetime")
    return value.astimezone(UTC).isoformat()


def _parse_iso(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise FixGateUnavailable(
            f"stored timestamp {text!r} is not an ISO-8601 instant"
        ) from exc
    if parsed.tzinfo is None:
        raise FixGateUnavailable(
            f"stored timestamp {text!r} has no timezone; refusing to guess"
        )
    return parsed


@dataclass(frozen=True)
class StoredClaim:
    """A claim row with the baseline it has to overturn."""

    claim: RemediationClaim
    baseline: FixBaseline | None
    claim_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim": self.claim.to_dict(),
            "baseline": self.baseline.to_dict() if self.baseline else None,
        }


# --- store interface --------------------------------------------------------


class FixGateStore:
    """Read/write remediation claims and observations. Backends match."""

    backend = "unknown"

    def record_claim(
        self, claim: RemediationClaim, *, baseline: FixBaseline | None = None
    ) -> StoredClaim:
        """Persist a claim (idempotent for the same engagement/finding/instant)."""
        raise NotImplementedError

    def record_observation(
        self,
        claim_id: str,
        observation: FixObservation,
        *,
        decision: FixDecision | None = None,
    ) -> str:
        raise NotImplementedError

    def get_claim(self, claim_id: str) -> StoredClaim | None:
        raise NotImplementedError

    def latest_claim(
        self, engagement_id: str, finding_id: str
    ) -> StoredClaim | None:
        raise NotImplementedError

    def observations(self, claim_id: str) -> list[FixObservation]:
        raise NotImplementedError

    def history(
        self, engagement_id: str, finding_id: str, limit: int = 10
    ) -> list[StoredClaim]:
        raise NotImplementedError

    def evaluate(self, claim_id: str, *, scope_reference: str = "") -> FixDecision | None:
        """Recompute the verdict for a stored claim from its observations."""
        stored = self.get_claim(claim_id)
        if stored is None:
            return None
        return evaluate(
            stored.claim,
            baseline=stored.baseline,
            observations=self.observations(claim_id),
            scope_reference=scope_reference,
        )

    def close(self) -> None:  # pragma: no cover - only SQLite holds a handle
        return None


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return []
        return parsed if isinstance(parsed, list) else []
    return list(value)


_CLAIM_COLUMNS = (
    "id, engagement_id, finding_id, issue, corrective_action, claimed_at, "
    "claimed_by, baseline_attempt_id, baseline_contract_id, "
    "baseline_contract_version, baseline_reproduced_at, baseline_evidence_refs"
)

_OBSERVATION_COLUMNS = (
    "id, observed_at, proof_status, reproduced, completed, contract_id, "
    "contract_version, verifier_id, verifier_version, evidence_refs, "
    "control_refs, artifacts, error, blocked_reason"
)


def _claim_from_row(row: Any) -> StoredClaim:
    (
        claim_id,
        engagement_id,
        finding_id,
        issue,
        corrective_action,
        claimed_at,
        claimed_by,
        baseline_attempt_id,
        baseline_contract_id,
        baseline_contract_version,
        baseline_reproduced_at,
        baseline_evidence_refs,
    ) = row
    claim = RemediationClaim(
        engagement_id=str(engagement_id),
        finding_id=str(finding_id),
        issue=str(issue or ""),
        corrective_action=str(corrective_action or ""),
        claimed_at=_parse_iso(claimed_at),
        claimed_by=str(claimed_by or ""),
    )
    baseline: FixBaseline | None = None
    if str(baseline_attempt_id or "").strip():
        baseline = FixBaseline(
            attempt_id=str(baseline_attempt_id),
            contract_id=str(baseline_contract_id or ""),
            contract_version=str(baseline_contract_version or ""),
            reproduced_at=_parse_iso(baseline_reproduced_at),
            evidence_refs=tuple(str(item) for item in _as_list(baseline_evidence_refs)),
        )
    return StoredClaim(claim=claim, baseline=baseline, claim_id=str(claim_id))


def _observation_from_row(row: Any) -> FixObservation:
    (
        observation_id,
        observed_at,
        proof_status,
        reproduced,
        completed,
        contract_id,
        contract_version,
        verifier_id,
        verifier_version,
        evidence_refs,
        control_refs,
        artifacts,
        error,
        blocked_reason,
    ) = row
    return FixObservation(
        observation_id=str(observation_id),
        observed_at=_parse_iso(observed_at),
        proof_status=str(proof_status),
        reproduced=None if reproduced is None else bool(reproduced),
        completed=bool(completed),
        contract_id=str(contract_id or ""),
        contract_version=str(contract_version or ""),
        verifier_id=str(verifier_id or ""),
        verifier_version=str(verifier_version or ""),
        evidence_refs=tuple(str(item) for item in _as_list(evidence_refs)),
        control_refs=tuple(str(item) for item in _as_list(control_refs)),
        artifacts=tuple(str(item) for item in _as_list(artifacts)),
        error=None if error is None else str(error),
        blocked_reason=str(blocked_reason or ""),
    )


def _claim_values(claim: RemediationClaim, baseline: FixBaseline | None) -> tuple:
    if not str(claim.engagement_id or "").strip():
        raise FixGateError("a remediation claim requires an engagement id")
    if not str(claim.finding_id or "").strip():
        raise FixGateError("a remediation claim requires a finding id")
    if claim.claimed_at is None:
        raise FixGateError("a remediation claim requires the instant it was made")
    return (
        claim.claim_id,
        claim.engagement_id,
        claim.finding_id,
        claim.issue,
        claim.corrective_action,
        _iso(claim.claimed_at, field_name="claimed_at"),
        claim.claimed_by,
        baseline.attempt_id if baseline else "",
        baseline.contract_id if baseline else "",
        baseline.contract_version if baseline else "",
        _iso(baseline.reproduced_at, field_name="reproduced_at") if baseline else "",
        json.dumps(list(baseline.evidence_refs) if baseline else []),
    )


def _observation_values(
    claim_id: str, observation: FixObservation, decision: FixDecision | None
) -> tuple:
    if not str(observation.observation_id or "").strip():
        raise FixGateError("an observation requires an id")
    return (
        observation.observation_id,
        claim_id,
        _iso(observation.observed_at, field_name="observed_at"),
        str(observation.proof_status or "").lower(),
        observation.reproduced,
        observation.completed,
        observation.contract_id,
        observation.contract_version,
        observation.verifier_id,
        observation.verifier_version,
        json.dumps(list(observation.evidence_refs)),
        json.dumps(list(observation.control_refs)),
        json.dumps(list(observation.artifacts)),
        observation.error,
        observation.blocked_reason,
        str(decision.outcome) if decision else "",
        decision.reason if decision else "",
        decision.obstacle if decision else "",
        _now_iso(),
    )


# --- PostgreSQL -------------------------------------------------------------


class PostgresFixGateStore(FixGateStore):
    backend = "postgres"

    def record_claim(
        self, claim: RemediationClaim, *, baseline: FixBaseline | None = None
    ) -> StoredClaim:
        from database.connection import db_cursor

        values = _claim_values(claim, baseline)
        try:
            with db_cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO remediation_claims (
                        id, engagement_id, finding_id, issue, corrective_action,
                        claimed_at, claimed_by, baseline_attempt_id,
                        baseline_contract_id, baseline_contract_version,
                        baseline_reproduced_at, baseline_evidence_refs
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb
                    )
                    ON CONFLICT (engagement_id, finding_id, claimed_at) DO NOTHING
                    """,
                    values,
                )
        except Exception as exc:  # noqa: BLE001 - surfaced as unavailable
            raise FixGateUnavailable(
                f"could not record remediation claim: {exc}"
            ) from exc
        stored = self.get_claim(claim.claim_id)
        if stored is None:  # pragma: no cover - insert+select race
            raise FixGateUnavailable("remediation claim was not persisted")
        return stored

    def record_observation(
        self,
        claim_id: str,
        observation: FixObservation,
        *,
        decision: FixDecision | None = None,
    ) -> str:
        from database.connection import db_cursor

        values = _observation_values(claim_id, observation, decision)
        try:
            with db_cursor() as cursor:
                cursor.execute(
                    """
                    INSERT INTO remediation_observations (
                        id, claim_id, observed_at, proof_status, reproduced,
                        completed, contract_id, contract_version, verifier_id,
                        verifier_version, evidence_refs, control_refs, artifacts,
                        error, blocked_reason, decision_outcome, decision_reason,
                        decision_obstacle, created_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    values,
                )
        except Exception as exc:  # noqa: BLE001
            raise FixGateUnavailable(
                f"could not record remediation observation: {exc}"
            ) from exc
        return observation.observation_id

    def get_claim(self, claim_id: str) -> StoredClaim | None:
        from database.connection import db_cursor

        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(
                    f"SELECT {_CLAIM_COLUMNS} FROM remediation_claims WHERE id = %s",
                    (claim_id,),
                )
                row = cursor.fetchone()
        except Exception as exc:  # noqa: BLE001
            raise FixGateUnavailable(f"could not read remediation claim: {exc}") from exc
        return _claim_from_row(row) if row else None

    def latest_claim(
        self, engagement_id: str, finding_id: str
    ) -> StoredClaim | None:
        records = self.history(engagement_id, finding_id, limit=1)
        return records[0] if records else None

    def observations(self, claim_id: str) -> list[FixObservation]:
        from database.connection import db_cursor

        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(
                    f"SELECT {_OBSERVATION_COLUMNS} FROM remediation_observations "
                    "WHERE claim_id = %s ORDER BY observed_at ASC, id ASC",
                    (claim_id,),
                )
                rows = cursor.fetchall()
        except Exception as exc:  # noqa: BLE001
            raise FixGateUnavailable(
                f"could not read remediation observations: {exc}"
            ) from exc
        return [_observation_from_row(row) for row in rows]

    def history(
        self, engagement_id: str, finding_id: str, limit: int = 10
    ) -> list[StoredClaim]:
        from database.connection import db_cursor

        try:
            with db_cursor(commit=False) as cursor:
                cursor.execute(
                    f"SELECT {_CLAIM_COLUMNS} FROM remediation_claims "
                    "WHERE engagement_id = %s AND finding_id = %s "
                    "ORDER BY claimed_at DESC LIMIT %s",
                    (engagement_id, finding_id, max(1, min(int(limit), 100))),
                )
                rows = cursor.fetchall()
        except Exception as exc:  # noqa: BLE001
            raise FixGateUnavailable(
                f"could not read remediation history: {exc}"
            ) from exc
        return [_claim_from_row(row) for row in rows]


# --- SQLite ----------------------------------------------------------------

_SQLITE_TABLE_CLAIMS = "remediation_claims"
_SQLITE_TABLE_OBSERVATIONS = "remediation_observations"

_SQLITE_SCHEMA = f"""
CREATE TABLE IF NOT EXISTS {_SQLITE_TABLE_CLAIMS} (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    issue TEXT NOT NULL DEFAULT '',
    corrective_action TEXT NOT NULL DEFAULT '',
    claimed_at TEXT NOT NULL,
    claimed_by TEXT NOT NULL DEFAULT '',
    baseline_attempt_id TEXT NOT NULL DEFAULT '',
    baseline_contract_id TEXT NOT NULL DEFAULT '',
    baseline_contract_version TEXT NOT NULL DEFAULT '',
    baseline_reproduced_at TEXT NOT NULL DEFAULT '',
    baseline_evidence_refs TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    UNIQUE (engagement_id, finding_id, claimed_at)
);

CREATE TABLE IF NOT EXISTS {_SQLITE_TABLE_OBSERVATIONS} (
    id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL REFERENCES {_SQLITE_TABLE_CLAIMS}(id),
    observed_at TEXT NOT NULL,
    proof_status TEXT NOT NULL,
    reproduced INTEGER,
    completed INTEGER NOT NULL,
    contract_id TEXT NOT NULL DEFAULT '',
    contract_version TEXT NOT NULL DEFAULT '',
    verifier_id TEXT NOT NULL DEFAULT '',
    verifier_version TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    control_refs TEXT NOT NULL DEFAULT '[]',
    artifacts TEXT NOT NULL DEFAULT '[]',
    error TEXT,
    blocked_reason TEXT NOT NULL DEFAULT '',
    decision_outcome TEXT NOT NULL DEFAULT '',
    decision_reason TEXT NOT NULL DEFAULT '',
    decision_obstacle TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_remediation_claims_finding
    ON {_SQLITE_TABLE_CLAIMS}(engagement_id, finding_id, claimed_at DESC);

CREATE TRIGGER IF NOT EXISTS remediation_claims_no_update
BEFORE UPDATE ON {_SQLITE_TABLE_CLAIMS}
BEGIN
    SELECT RAISE(ABORT, 'remediation claims are append-only');
END;

CREATE TRIGGER IF NOT EXISTS remediation_claims_no_delete
BEFORE DELETE ON {_SQLITE_TABLE_CLAIMS}
BEGIN
    SELECT RAISE(ABORT, 'remediation claims are append-only');
END;

CREATE TRIGGER IF NOT EXISTS remediation_observations_no_update
BEFORE UPDATE ON {_SQLITE_TABLE_OBSERVATIONS}
BEGIN
    SELECT RAISE(ABORT, 'remediation observations are append-only');
END;

CREATE TRIGGER IF NOT EXISTS remediation_observations_no_delete
BEFORE DELETE ON {_SQLITE_TABLE_OBSERVATIONS}
BEGIN
    SELECT RAISE(ABORT, 'remediation observations are append-only');
END;
"""


class SQLiteFixGateStore(FixGateStore):
    backend = "sqlite"

    def __init__(self, db_path: str | None = None) -> None:
        self._path = db_path or default_local_fix_gate_path()
        self._lock = threading.Lock()
        try:
            self._conn = sqlite3.connect(
                self._path, check_same_thread=False, timeout=10.0
            )
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            # ``INSERT OR REPLACE`` resolves a uniqueness conflict by deleting
            # the existing row and inserting a new one. SQLite fires delete
            # triggers for that replacement only when recursive triggers are
            # enabled, so without this pragma the append-only triggers would
            # not see a REPLACE that rewrites a claim or an observation.
            self._conn.execute("PRAGMA recursive_triggers = ON")
            self._conn.executescript(_SQLITE_SCHEMA)
            self._conn.commit()
        except sqlite3.Error as exc:
            raise FixGateUnavailable(
                f"could not open remediation store at {self._path}: {exc}"
            ) from exc

    def record_claim(
        self, claim: RemediationClaim, *, baseline: FixBaseline | None = None
    ) -> StoredClaim:
        values = _claim_values(claim, baseline) + (_now_iso(),)
        with self._lock:
            try:
                self._conn.execute(
                    f"""
                    INSERT INTO {_SQLITE_TABLE_CLAIMS} (
                        id, engagement_id, finding_id, issue, corrective_action,
                        claimed_at, claimed_by, baseline_attempt_id,
                        baseline_contract_id, baseline_contract_version,
                        baseline_reproduced_at, baseline_evidence_refs, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (engagement_id, finding_id, claimed_at) DO NOTHING
                    """,
                    values,
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                raise FixGateUnavailable(
                    f"could not record remediation claim: {exc}"
                ) from exc
        stored = self.get_claim(claim.claim_id)
        if stored is None:  # pragma: no cover
            raise FixGateUnavailable("remediation claim was not persisted")
        return stored

    def record_observation(
        self,
        claim_id: str,
        observation: FixObservation,
        *,
        decision: FixDecision | None = None,
    ) -> str:
        values = _observation_values(claim_id, observation, decision)
        with self._lock:
            try:
                self._conn.execute(
                    f"""
                    INSERT INTO {_SQLITE_TABLE_OBSERVATIONS} (
                        id, claim_id, observed_at, proof_status, reproduced,
                        completed, contract_id, contract_version, verifier_id,
                        verifier_version, evidence_refs, control_refs, artifacts,
                        error, blocked_reason, decision_outcome, decision_reason,
                        decision_obstacle, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    values,
                )
                self._conn.commit()
            except sqlite3.Error as exc:
                raise FixGateUnavailable(
                    f"could not record remediation observation: {exc}"
                ) from exc
        return observation.observation_id

    def get_claim(self, claim_id: str) -> StoredClaim | None:
        with self._lock:
            try:
                row = self._conn.execute(
                    f"SELECT {_CLAIM_COLUMNS} FROM {_SQLITE_TABLE_CLAIMS} WHERE id = ?",
                    (claim_id,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise FixGateUnavailable(
                    f"could not read remediation claim: {exc}"
                ) from exc
        return _claim_from_row(row) if row else None

    def latest_claim(
        self, engagement_id: str, finding_id: str
    ) -> StoredClaim | None:
        records = self.history(engagement_id, finding_id, limit=1)
        return records[0] if records else None

    def observations(self, claim_id: str) -> list[FixObservation]:
        with self._lock:
            try:
                rows = self._conn.execute(
                    f"SELECT {_OBSERVATION_COLUMNS} FROM {_SQLITE_TABLE_OBSERVATIONS} "
                    "WHERE claim_id = ? ORDER BY observed_at ASC, id ASC",
                    (claim_id,),
                ).fetchall()
            except sqlite3.Error as exc:
                raise FixGateUnavailable(
                    f"could not read remediation observations: {exc}"
                ) from exc
        return [_observation_from_row(row) for row in rows]

    def history(
        self, engagement_id: str, finding_id: str, limit: int = 10
    ) -> list[StoredClaim]:
        with self._lock:
            try:
                rows = self._conn.execute(
                    f"SELECT {_CLAIM_COLUMNS} FROM {_SQLITE_TABLE_CLAIMS} "
                    "WHERE engagement_id = ? AND finding_id = ? "
                    "ORDER BY claimed_at DESC LIMIT ?",
                    (engagement_id, finding_id, max(1, min(int(limit), 100))),
                ).fetchall()
            except sqlite3.Error as exc:
                raise FixGateUnavailable(
                    f"could not read remediation history: {exc}"
                ) from exc
        return [_claim_from_row(row) for row in rows]

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:  # pragma: no cover - best effort
                pass


# --- selection --------------------------------------------------------------


def default_local_fix_gate_path() -> str:
    """Where a local-mode remediation record lives when none is configured."""
    explicit = (
        os.getenv("ARGUS_REMEDIATION_DB")
        or os.getenv("ARGUS_CLOSEOUT_DB")
        or os.getenv("ARGUS_LOCAL_DB")
    )
    if explicit:
        return explicit
    try:
        from utils.argus_paths import argus_data_dir

        directory = argus_data_dir() / "assessments"
        directory.mkdir(parents=True, exist_ok=True)
        return str(directory / "assessments.db")
    except OSError:
        return ":memory:"


def postgres_available() -> bool:
    from database.connection import local_mode_active

    if local_mode_active():
        return False
    return bool(os.getenv("DATABASE_URL"))


_store: FixGateStore | None = None
_store_lock = threading.Lock()


def get_fix_gate_store(
    db_path: str | None = None, *, force_backend: str | None = None
) -> FixGateStore:
    """Return the process-wide remediation store.

    ``db_path``/``force_backend`` bypass the cache so tests never inherit a store
    pointed at another database.
    """
    backend = force_backend or ("postgres" if postgres_available() else "sqlite")
    if db_path is not None or force_backend is not None:
        if backend == "postgres":
            return PostgresFixGateStore()
        return SQLiteFixGateStore(db_path)
    global _store
    with _store_lock:
        if _store is None:
            _store = (
                SQLiteFixGateStore() if backend == "sqlite" else PostgresFixGateStore()
            )
            logger.debug("Remediation gate store backend: %s", _store.backend)
        return _store


def reset_fix_gate_store() -> None:
    """Drop the process-wide store (tests, or switching backend)."""
    global _store
    with _store_lock:
        if _store is not None:
            try:
                _store.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
        _store = None


def new_observation_id() -> str:
    """A fresh per-attempt id, so a later re-check cannot reuse an earlier row."""
    return str(uuid.uuid4())


def _claim_sort_key(stored: Any) -> tuple[datetime, str] | None:
    """When a stored claim was made, plus a stable tie-breaker.

    ``None`` means the record cannot be ordered (no instant, or a naive one),
    which the resolver treats as unreadable rather than guessing.
    """
    claim = getattr(stored, "claim", None)
    instant = getattr(claim, "claimed_at", None) if claim is not None else None
    if not isinstance(instant, datetime) or instant.tzinfo is None:
        return None
    return (instant, str(getattr(stored, "claim_id", "") or ""))


def gate_verdict_resolver(
    engagement_ids: Iterable[str], *, store: FixGateStore | None = None
) -> Callable[[str], str]:
    """Resolve a finding's most recent failure-to-pass outcome.

    The latest claim is read from *every* supplied engagement and the globally
    newest ``claimed_at`` wins. Selecting the first engagement that has a claim
    would let an older verdict outrank a newer one, so an old ``fixed`` could
    close a finding that a later ``still_present`` claim reopened. Identical
    instants are broken by claim id, which is deterministic and independent of
    the engagement order.

    Returns the gate's outcome (``fixed``, ``still_present`` or ``unproven``)
    for that claim, or ``""`` when no claim exists or a record cannot be read.

    An unreadable record resolves to ``""`` rather than raising, and the caller
    treats that as "not fixed": a broken remediation store must never close a
    finding. That is the same fail-closed direction the gate itself takes.
    """
    ids = tuple(
        str(value) for value in engagement_ids if str(value or "").strip()
    )
    if store is None:
        try:
            store = get_fix_gate_store()
        except Exception as exc:  # noqa: BLE001 - must not close findings
            logger.warning("Remediation store unavailable: %s", exc)
            return lambda _finding_id: ""

    def resolve(finding_id: str) -> str:
        newest: Any = None
        newest_key: tuple[datetime, str] | None = None
        for engagement_id in ids:
            try:
                claim = store.latest_claim(engagement_id, finding_id)
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Remediation claim unavailable for %s/%s: %s",
                    engagement_id,
                    finding_id,
                    exc,
                )
                return ""
            if claim is None:
                continue
            key = _claim_sort_key(claim)
            if key is None:
                logger.warning(
                    "Remediation claim for %s/%s cannot be ordered; refusing to "
                    "choose a verdict",
                    engagement_id,
                    finding_id,
                )
                return ""
            if newest_key is None or key > newest_key:
                newest, newest_key = claim, key
        if newest is None:
            return ""
        try:
            decision = store.evaluate(newest.claim_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "Remediation verdict unavailable for %s: %s", finding_id, exc
            )
            return ""
        return str(decision.outcome) if decision is not None else ""

    return resolve
