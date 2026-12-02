"""Dispatcher-owned submission of specialist intelligence (P4).

Specialists return structured output and nothing else. This module is the one
place where that output becomes shared engagement knowledge, and it is called
only from the dispatcher (``control_plane/store.py``). It:

1. validates and normalises the proposed items against the per-kind field
   allowlists, rejecting credential material instead of persisting it;
2. claims a *leased, fenced* ledger row keyed by
   ``(engagement_id, submission_key)`` with a ``payload_digest``;
3. writes canonical assets/observations through ``DispatcherGraph``, findings
   through the existing finding repository as ``PENDING`` (never CONFIRMED), and
   attempt records into ``engagement_intelligence_directions``;
4. commits the receipt only while it still holds the lease.

Semantics of the ledger (architecture review point 5):

* same key + same digest → the original receipt, no writes (a replay);
* same key + different digest → ``SubmissionConflict``, no writes;
* pending + live lease → ``SubmissionInProgress`` (the caller must not conclude);
* pending + expired lease (database time) → reclaimable; the fence token changes
  so a stale owner cannot commit the receipt afterwards.

Recovery is convergent rather than cross-table atomic: every write below is
idempotent by an existing database constraint (asset identity, observation
identity, finding dedupe, direction uniqueness), so re-driving an interrupted
submission with the same key and digest reaches the same logical state.

Verifier provenance is never granted here: submitted findings are stripped of
any proof-shaped evidence and written ``PENDING``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from agent.delegation.intelligence_context import (
    EXECUTION_OUTCOMES,
    REDACTED,
    ExecutionOutcome,
    IntelligenceContextError,
    KnowledgeKind,
    SecretMaterialRejected,
    is_reference_key,
    is_secret_key,
    looks_secret,
    redact_text,
    sanitize_evidence_ref,
    sanitize_evidence_refs,
    sanitize_text_field,
    sanitize_value,
)
from database.graph_identity import ASSET_TYPES

logger = logging.getLogger(__name__)

DEFAULT_LEASE_SECONDS = 60

#: Explicit blockers that turn a WAITING subtask into a BLOCKED attempt. A
#: WAITING subtask without one of these codes is *not* an attempted direction.
BLOCKED_REASON_CODES = frozenset(
    {"credentials", "authorization", "test_fixture", "scope", "approval"}
)

#: Evidence keys whose *values* are credentials or OAuth/OIDC artefacts by
#: definition. The key is kept (so the evidence still says what was observed)
#: but the value is replaced, because no scanner output should ever persist an
#: assertion, authorization code or client secret.
CREDENTIAL_EVIDENCE_KEYS = frozenset(
    {
        "assertion",
        "jwt",
        "id_token",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization",
        "samlresponse",
        "ticket",
        "credential",
        "credentials",
        "signature",
        "sig",
        "code",
    }
)

#: Keys a specialist may never contribute to finding evidence. Each of them is
#: read by the verifier-provenance rule as proof, so accepting them from a
#: specialist would let a scanner self-certify.
PROOF_SHAPED_EVIDENCE_KEYS = frozenset(
    {
        "verification",
        "verification_status",
        "verified",
        "proof_status",
        "proof_evidence_refs",
        "proof_control_refs",
        "proof_error",
        "artifacts",
    }
)

_MAX_OBSERVATIONS = 50
_MAX_FINDINGS = 50
_MAX_DIRECTIONS = 50
_MAX_EVIDENCE_CHARS = 4000


class SubmissionError(RuntimeError):
    """Base class for submission outcomes the dispatcher must handle."""


class SubmissionConflict(SubmissionError):
    """The same submission key was reused with a different payload."""


class SubmissionInProgress(SubmissionError):
    """Another live owner holds the submission lease."""


class SubmissionLeaseLost(SubmissionError):
    """This owner's lease expired before it could commit the receipt."""


@dataclass(frozen=True)
class SubmissionReceipt:
    """What one submission did (or what the replay of it did)."""

    submission_key: str
    payload_digest: str
    status: str  # committed | replayed
    outcome: str | None = None
    finding_ids: tuple[str, ...] = ()
    direction_ids: tuple[str, ...] = ()
    accepted_assets: tuple[str, ...] = ()
    rejected_items: tuple[dict[str, Any], ...] = ()
    replayed: bool = False

    def as_dict(self) -> dict[str, Any]:
        return {
            "submission_key": self.submission_key,
            "payload_digest": self.payload_digest,
            "status": self.status,
            "outcome": self.outcome,
            "finding_ids": list(self.finding_ids),
            "direction_ids": list(self.direction_ids),
            "accepted_assets": list(self.accepted_assets),
            "rejected_items": [dict(item) for item in self.rejected_items],
            "replayed": self.replayed,
        }

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> SubmissionReceipt:
        receipt = (row.get("receipt") or {}) if isinstance(row, Mapping) else {}
        return cls(
            submission_key=str(receipt.get("submission_key") or row.get("submission_key")),
            payload_digest=str(row.get("payload_digest") or ""),
            status="replayed",
            outcome=row.get("outcome"),
            finding_ids=tuple(receipt.get("finding_ids") or ()),
            direction_ids=tuple(receipt.get("direction_ids") or ()),
            accepted_assets=tuple(receipt.get("accepted_assets") or ()),
            rejected_items=tuple(receipt.get("rejected_items") or ()),
            replayed=True,
        )


# --- Execution outcomes -----------------------------------------------------


def outcome_for_subtask(
    status: Any, result: Any, last_error: Any = None
) -> str | None:
    """Map a persisted subtask row onto an execution outcome.

    Only a subtask that actually ran can produce a direction. ``created``,
    ``running`` and ``skipped`` are *not* attempts, and a ``waiting`` row is a
    BLOCKED attempt only when it carries one of the explicit blocker codes —
    "waiting for an operator" on its own says nothing about the target.

    The values come from ``agent/delegation/models.SubtaskStatus``; a
    control-plane task timeout is a different thing entirely and is never
    passed through here.
    """
    state = str(status or "").strip().lower()
    payload = result if isinstance(result, Mapping) else {}
    if state == "finished":
        findings = payload.get("findings") or []
        if isinstance(findings, (list, tuple)) and len(findings) > 0:
            return ExecutionOutcome.COMPLETED_WITH_RESULTS
        if payload.get("result_ref"):
            return ExecutionOutcome.COMPLETED_WITH_RESULTS
        return ExecutionOutcome.COMPLETED_NO_RESULTS
    if state == "failed":
        return ExecutionOutcome.FAILED
    if state == "cancelled":
        return ExecutionOutcome.CANCELLED
    if state == "waiting":
        blocker = str(payload.get("blocker") or "").strip().lower()
        if blocker in BLOCKED_REASON_CODES:
            return ExecutionOutcome.BLOCKED
        return None
    # created / running / skipped / unknown: not an attempted direction.
    return None


def directions_from_subtasks(
    engagement_id: str, intent_id: str
) -> list[dict[str, Any]]:
    """Read the delegation subtasks for one intent and derive attempt records.

    The dispatcher derives attempts from *persisted execution state*, never from
    an agent's claim about what it tried. A subtask that has not run produces no
    row at all.
    """
    if not engagement_id or not intent_id:
        return []
    from psycopg2.extras import RealDictCursor

    from database.connection import get_db

    with get_db().connection(commit=False) as conn:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        try:
            cursor.execute(
                """
                SELECT s.id, s.ordinal, s.title, s.tool, s.status, s.result,
                       s.last_error
                FROM delegation_subtasks s
                JOIN delegation_tasks t ON t.id = s.task_id
                WHERE t.engagement_id = %s AND t.intent_id = %s
                ORDER BY s.ordinal
                """,
                (engagement_id, intent_id),
            )
            rows = [dict(row) for row in cursor.fetchall()]
        finally:
            cursor.close()

    directions: list[dict[str, Any]] = []
    for row in rows:
        outcome = outcome_for_subtask(row["status"], row["result"], row["last_error"])
        if outcome is None:
            continue
        result = row.get("result") or {}
        findings = result.get("findings") or []
        evidence_refs = [f"delegation_subtask:{row['id']}"]
        for item in findings[:5]:
            if isinstance(item, dict):
                evidence_refs.extend(
                    str(ref) for ref in (item.get("evidence_refs") or [])
                )
        directions.append(
            {
                "direction_key": f"subtask:{row['id']}",
                "objective": str(row.get("title") or "subtask"),
                "tool": row.get("tool"),
                "outcome": outcome,
                "reason": str(
                    result.get("blocker")
                    or row.get("last_error")
                    or f"subtask status={row['status']}"
                )[:400],
                "source_specialist": "delegation",
                "subtask_id": str(row["id"]),
                "evidence_refs": evidence_refs[:10],
            }
        )
    return directions


# --- Normalisation ----------------------------------------------------------


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _digest(payload: Mapping[str, Any], specialist: str, action_id: str) -> str:
    """Digest the *facts* a submission proposes, not its attempt records.

    Findings and observations are the knowledge this submission asserts, so a
    replay with different facts must conflict. Directions are execution history
    derived from persisted subtask rows: after a crash they can legitimately
    change (a subtask reconciled to another terminal state), and that must not
    turn a retry into a permanent conflict. They are written idempotently by
    ``(engagement, direction_key)`` instead.
    """
    material = {
        "payload": {
            "findings": payload.get("findings") or [],
            "observations": payload.get("observations") or [],
            "outcome": payload.get("outcome"),
        },
        "specialist": specialist,
        "action_id": action_id,
    }
    return hashlib.sha256(_canonical_json(material).encode("utf-8")).hexdigest()


def _credential_key_value(name: str, item: Any) -> bool:
    """True when a credential-named key holds an actual credential.

    ``code`` is ambiguous in scanner output (HTTP status codes, rule codes), so
    it is only treated as a credential when the value is a non-trivial string.
    """
    if name.lower() != "code":
        return True
    if not isinstance(item, str):
        return False
    return len(item.strip()) >= 8 and not item.strip().isdigit()


def _sanitize_evidence(value: Any, *, depth: int = 0, key: str = "") -> Any:
    """Recursively redact and bound finding evidence.

    Three rules apply at every depth, so a nested structure cannot smuggle
    material past them:

    * proof-shaped keys are dropped outright — a specialist's output must never
      satisfy ``database.verification_provenance.verifier_provenance_error`` by
      declaring its own verification;
    * reference-like keys keep only references that match a supported evidence
      format (a valid ``artifact:`` reference survives; a credential-bearing URL
      or free-form string is dropped);
    * every other string is redacted for bearer values, cookies, private keys,
      URL query credentials, API keys and session identifiers, then bounded.
    """
    if depth > 4:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for item_key, item in value.items():
            name = str(item_key)
            if name.lower() in PROOF_SHAPED_EVIDENCE_KEYS or is_secret_key(name):
                continue
            if name.lower() in CREDENTIAL_EVIDENCE_KEYS and _credential_key_value(
                name, item
            ):
                clean[name] = REDACTED
                continue
            clean[name] = _sanitize_evidence(
                item, depth=depth + 1, key=name
            )
        return clean
    if isinstance(value, (list, tuple)):
        items = [
            _sanitize_evidence(item, depth=depth + 1, key=key)
            for item in value[:20]
        ]
        if is_reference_key(key):
            return [item for item in items if item is not None]
        return items
    if isinstance(value, str):
        if is_reference_key(key):
            return sanitize_evidence_ref(value)
        text = redact_text(value)
        return text[:_MAX_EVIDENCE_CHARS]
    return value


def normalize_submission(
    payload: Mapping[str, Any]
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate a proposed submission before anything is written.

    Returns ``(normalised, rejected)``. Rejected items carry the reason and are
    never persisted; they are echoed in the receipt so a caller can see what was
    refused instead of silently losing it.
    """
    if not isinstance(payload, Mapping):
        raise IntelligenceContextError("a submission payload must be a mapping")
    unknown = sorted(
        set(payload) - {"observations", "findings", "directions", "outcome"}
    )
    if unknown:
        raise IntelligenceContextError(f"unknown submission field(s): {unknown}")

    rejected: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    for index, raw in enumerate(list(payload.get("observations") or [])[:_MAX_OBSERVATIONS]):
        if not isinstance(raw, Mapping):
            rejected.append({"index": index, "kind": "observation", "reason": "not an object"})
            continue
        asset_type = str(raw.get("asset_type") or "").strip()
        value = raw.get("value")
        source = str(raw.get("source") or "").strip()
        if asset_type not in ASSET_TYPES:
            rejected.append(
                {
                    "index": index,
                    "kind": "observation",
                    "reason": f"unsupported asset_type {asset_type!r}",
                }
            )
            continue
        if not isinstance(value, str) or not value.strip():
            rejected.append(
                {"index": index, "kind": "observation", "reason": "empty value"}
            )
            continue
        if not source:
            rejected.append(
                {"index": index, "kind": "observation", "reason": "source is required"}
            )
            continue
        if looks_secret(value) or looks_secret(source):
            rejected.append(
                {
                    "index": index,
                    "kind": "observation",
                    "reason": "value or source carries secret material "
                    "(including URL query credentials)",
                }
            )
            continue
        entry: dict[str, Any] = {
            "asset_type": asset_type,
            "value": value.strip(),
            "source": sanitize_text_field(source, max_chars=120),
            "confidence": raw.get("confidence"),
            "parser_version": sanitize_text_field(
                raw.get("parser_version"), max_chars=80
            )
            or None,
        }
        try:
            if isinstance(raw.get("auth"), Mapping):
                entry["auth"], _ = sanitize_value(
                    KnowledgeKind.AUTH_POSTURE, raw["auth"], strict=True
                )
            if isinstance(raw.get("identities"), (list, tuple)):
                identities: dict[str, dict[str, Any]] = {}
                for identity in raw["identities"][:10]:
                    if not isinstance(identity, Mapping):
                        continue
                    clean, _ = sanitize_value(
                        KnowledgeKind.IDENTITY_REF, identity, strict=True
                    )
                    reference = str(clean.pop("reference_id", ""))[:120]
                    if reference:
                        identities[reference] = clean
                if identities:
                    entry["identities"] = identities
            if isinstance(raw.get("tech"), Mapping):
                tech: dict[str, Any] = {}
                for category, tech_value in list(raw["tech"].items())[:20]:
                    if is_secret_key(category) or looks_secret(tech_value):
                        continue
                    clean_category = sanitize_text_field(category, max_chars=60)
                    clean_value = sanitize_text_field(tech_value, max_chars=120)
                    if clean_category and clean_value:
                        tech[clean_category] = clean_value
                if tech:
                    entry["tech"] = tech
        except SecretMaterialRejected as exc:
            rejected.append(
                {"index": index, "kind": "observation", "reason": str(exc)}
            )
            continue
        observations.append(entry)

    findings: list[dict[str, Any]] = []
    for index, raw in enumerate(list(payload.get("findings") or [])[:_MAX_FINDINGS]):
        if not isinstance(raw, Mapping):
            rejected.append({"index": index, "kind": "finding", "reason": "not an object"})
            continue
        title = str(raw.get("title") or raw.get("type") or "").strip()
        endpoint = str(raw.get("endpoint") or "").strip()
        if not title:
            rejected.append(
                {"index": index, "kind": "finding", "reason": "title is required"}
            )
            continue
        clean_title = sanitize_text_field(title, max_chars=200)
        if not clean_title or clean_title == REDACTED:
            rejected.append(
                {
                    "index": index,
                    "kind": "finding",
                    "reason": "title is empty or entirely secret material",
                }
            )
            continue
        # A scanner legitimately reports URLs, so a credential in the endpoint
        # is removed rather than the whole finding being discarded: the query
        # parser keeps the URL usable while the value never reaches the row.
        clean_endpoint = redact_text(endpoint, opaque=False)[:500]
        findings.append(
            {
                "title": clean_title,
                "severity": str(raw.get("severity") or "INFO")[:20].upper(),
                "endpoint": clean_endpoint,
                "type": sanitize_text_field(raw.get("type"), max_chars=80),
                "confidence": raw.get("confidence"),
                "source_tool": sanitize_text_field(
                    raw.get("source_tool"), max_chars=80
                ),
                "source_agent": sanitize_text_field(
                    raw.get("source_agent"), max_chars=120
                ),
                "evidence": _sanitize_evidence(raw.get("evidence") or {}),
            }
        )

    directions: list[dict[str, Any]] = []
    for index, raw in enumerate(list(payload.get("directions") or [])[:_MAX_DIRECTIONS]):
        if not isinstance(raw, Mapping):
            rejected.append(
                {"index": index, "kind": "direction", "reason": "not an object"}
            )
            continue
        outcome = str(raw.get("outcome") or "").strip().lower()
        if outcome not in EXECUTION_OUTCOMES:
            rejected.append(
                {
                    "index": index,
                    "kind": "direction",
                    "reason": f"unknown execution outcome {outcome!r}",
                }
            )
            continue
        objective = str(raw.get("objective") or "").strip()
        if not objective:
            rejected.append(
                {"index": index, "kind": "direction", "reason": "objective is required"}
            )
            continue
        directions.append(
            {
                "direction_key": sanitize_text_field(
                    raw.get("direction_key") or f"direction:{uuid.uuid4()}",
                    max_chars=160,
                )
                or f"direction:{uuid.uuid4()}",
                "objective": sanitize_text_field(objective, max_chars=200),
                "tool": sanitize_text_field(raw.get("tool"), max_chars=80) or None,
                "outcome": outcome,
                "reason": sanitize_text_field(raw.get("reason"), max_chars=400)
                or None,
                "source_specialist": sanitize_text_field(
                    raw.get("source_specialist"), max_chars=120
                )
                or None,
                "subtask_id": sanitize_text_field(
                    raw.get("subtask_id"), max_chars=80
                )
                or None,
                # A subtask's own result is untrusted tool output: only typed
                # evidence references survive, never free text or URLs.
                "evidence_refs": list(
                    sanitize_evidence_refs(raw.get("evidence_refs") or [])[:10]
                ),
            }
        )

    outcome = str(payload.get("outcome") or "").strip().lower() or None
    if outcome is not None and outcome not in EXECUTION_OUTCOMES:
        outcome = None
    return (
        {
            "observations": observations,
            "findings": findings,
            "directions": directions,
            "outcome": outcome,
        },
        rejected,
    )


# --- Submitter --------------------------------------------------------------


class SharedIntelligenceSubmitter:
    """Dispatcher-owned persistence for one specialist submission."""

    def __init__(
        self,
        graph: Any | None = None,
        *,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        finding_repository: Any | None = None,
    ) -> None:
        self._graph = graph
        self._lease_seconds = max(1, int(lease_seconds))
        self._finding_repository = finding_repository

    # ----- public API -----------------------------------------------------

    def submit(
        self,
        *,
        engagement_id: str,
        submission_key: str,
        specialist: str = "",
        action_id: str = "",
        payload: Mapping[str, Any],
        authority: Any | None = None,
        evidence_defaults: Mapping[str, Any] | None = None,
    ) -> SubmissionReceipt:
        """Validate, claim, write and commit one submission.

        ``evidence_defaults`` are provenance fields the dispatcher attaches to
        submitted findings (for example ``provenance``/``delegation_task_id``).
        They never mark a finding verified.
        """
        from control_plane.intelligence import resolve_authority

        if not engagement_id or not submission_key:
            raise SubmissionError("engagement_id and submission_key are required")
        resolved = authority or resolve_authority(
            engagement_id, require_tenant=False
        )
        tenant_id = str(resolved.tenant_id or "") or None
        authorized_scope = resolved.authorized_scope

        normalised, rejected = normalize_submission(payload)
        digest = _digest(normalised, specialist, action_id)
        outcome = normalised.get("outcome")

        lease_token, row = self._claim(
            engagement_id=engagement_id,
            submission_key=submission_key,
            payload_digest=digest,
            specialist=specialist,
            action_id=action_id,
            outcome=outcome,
        )
        if lease_token is None:
            status = str(row.get("status") or "")
            if status == "committed":
                return SubmissionReceipt.from_row(row)
            raise SubmissionInProgress(
                f"submission {submission_key} is {status or 'pending'} under a live lease"
            )

        try:
            receipt = self._write(
                engagement_id=engagement_id,
                tenant_id=tenant_id,
                authorized_scope=authorized_scope,
                normalised=normalised,
                rejected=rejected,
                outcome=outcome,
                submission_key=submission_key,
                payload_digest=digest,
                evidence_defaults=evidence_defaults,
            )
        except Exception as exc:  # leave the row pending so a retry can finish
            self._record_error(engagement_id, submission_key, str(exc))
            raise

        return self._commit(
            engagement_id=engagement_id,
            submission_key=submission_key,
            lease_token=lease_token,
            receipt=receipt,
            outcome=outcome,
        )

    # ----- ledger ---------------------------------------------------------

    def _claim(
        self,
        *,
        engagement_id: str,
        submission_key: str,
        payload_digest: str,
        specialist: str,
        action_id: str,
        outcome: str | None,
    ) -> tuple[str | None, dict[str, Any]]:
        """Claim the leased ledger row, or return the existing one."""
        from psycopg2.extras import RealDictCursor

        from database.connection import get_db

        token = uuid.uuid4().hex
        with get_db().connection(commit=True) as conn:
            cursor = conn.cursor(cursor_factory=RealDictCursor)
            try:
                cursor.execute(
                    """
                    INSERT INTO engagement_intelligence_submissions
                        (engagement_id, submission_key, payload_digest, specialist,
                         action_id, status, attempts, lease_token, lease_expires_at,
                         outcome)
                    VALUES (%s, %s, %s, %s, %s, 'pending', 1, %s,
                            NOW() + (%s * INTERVAL '1 second'), %s)
                    ON CONFLICT (engagement_id, submission_key) DO NOTHING
                    RETURNING *
                    """,
                    (
                        engagement_id,
                        submission_key,
                        payload_digest,
                        specialist or None,
                        action_id or None,
                        token,
                        self._lease_seconds,
                        outcome,
                    ),
                )
                row = cursor.fetchone()
                if row is not None:
                    return token, dict(row)

                cursor.execute(
                    "SELECT * FROM engagement_intelligence_submissions "
                    "WHERE engagement_id = %s AND submission_key = %s",
                    (engagement_id, submission_key),
                )
                existing = cursor.fetchone()
                if existing is None:
                    raise SubmissionError(
                        f"submission ledger row for {submission_key} disappeared"
                    )
                existing = dict(existing)
                if str(existing.get("payload_digest")) != payload_digest:
                    raise SubmissionConflict(
                        f"submission {submission_key} was already used with a "
                        "different payload"
                    )
                if str(existing.get("status")) == "committed":
                    return None, existing

                # Reclaim only after the database says the lease has expired.
                cursor.execute(
                    """
                    UPDATE engagement_intelligence_submissions
                    SET lease_token = %s,
                        lease_expires_at = NOW() + (%s * INTERVAL '1 second'),
                        attempts = attempts + 1,
                        updated_at = NOW()
                    WHERE engagement_id = %s AND submission_key = %s
                      AND status = 'pending' AND payload_digest = %s
                      AND (lease_expires_at IS NULL OR lease_expires_at <= NOW())
                    RETURNING *
                    """,
                    (
                        token,
                        self._lease_seconds,
                        engagement_id,
                        submission_key,
                        payload_digest,
                    ),
                )
                reclaimed = cursor.fetchone()
                if reclaimed is not None:
                    return token, dict(reclaimed)

                cursor.execute(
                    "SELECT * FROM engagement_intelligence_submissions "
                    "WHERE engagement_id = %s AND submission_key = %s",
                    (engagement_id, submission_key),
                )
                return None, dict(cursor.fetchone())
            finally:
                cursor.close()

    def _commit(
        self,
        *,
        engagement_id: str,
        submission_key: str,
        lease_token: str,
        receipt: SubmissionReceipt,
        outcome: str | None,
    ) -> SubmissionReceipt:
        """Commit the receipt only while this owner still holds the lease."""
        from psycopg2.extras import Json, RealDictCursor

        from database.connection import get_db

        with get_db().connection(commit=True) as conn:
            cursor = conn.cursor(cursor_factory=RealDictCursor)
            try:
                cursor.execute(
                    """
                    UPDATE engagement_intelligence_submissions
                    SET status = 'committed', receipt = %s, outcome = %s,
                        lease_token = NULL, lease_expires_at = NULL,
                        error = NULL, updated_at = NOW()
                    WHERE engagement_id = %s AND submission_key = %s
                      AND status = 'pending' AND lease_token = %s
                    RETURNING *
                    """,
                    (
                        Json(receipt.as_dict()),
                        outcome,
                        engagement_id,
                        submission_key,
                        lease_token,
                    ),
                )
                row = cursor.fetchone()
            finally:
                cursor.close()
        if row is None:
            # Fencing worked: this owner's lease expired (or was reclaimed) and
            # it must not claim the receipt. The writes are already idempotent.
            raise SubmissionLeaseLost(
                f"lease for submission {submission_key} was lost before the "
                "receipt could be committed; the retry will converge"
            )
        return SubmissionReceipt(
            submission_key=submission_key,
            payload_digest=receipt.payload_digest,
            status="committed",
            outcome=outcome,
            finding_ids=receipt.finding_ids,
            direction_ids=receipt.direction_ids,
            accepted_assets=receipt.accepted_assets,
            rejected_items=receipt.rejected_items,
        )

    def _record_error(self, engagement_id: str, submission_key: str, error: str) -> None:
        from database.connection import get_db

        try:
            with get_db().connection(commit=True) as conn:
                cursor = conn.cursor()
                try:
                    cursor.execute(
                        "UPDATE engagement_intelligence_submissions "
                        "SET error = %s, updated_at = NOW() WHERE engagement_id = %s "
                        "AND submission_key = %s",
                        (error[:1000], engagement_id, submission_key),
                    )
                finally:
                    cursor.close()
        except Exception as exc:  # never mask the original failure
            logger.warning("could not record submission error: %s", exc)

    # ----- writes ---------------------------------------------------------

    def _write(
        self,
        *,
        engagement_id: str,
        tenant_id: str | None,
        authorized_scope: Any,
        normalised: Mapping[str, Any],
        rejected: list[dict[str, Any]],
        outcome: str | None,
        submission_key: str,
        payload_digest: str,
        evidence_defaults: Mapping[str, Any] | None = None,
    ) -> SubmissionReceipt:
        graph = self._graph or self._default_graph()
        accepted_assets: list[str] = []
        rejected_items = list(rejected)

        if tenant_id is None and normalised["observations"]:
            # No verified owner: canonical assets are shared state, so nothing
            # may be created for this engagement's scope. Findings and attempt
            # records below are engagement-scoped rows and stay valid.
            for index, _observation in enumerate(normalised["observations"]):
                rejected_items.append(
                    {
                        "index": index,
                        "kind": "observation",
                        "reason": "engagement has no owning tenant; canonical "
                        "asset writes are refused",
                    }
                )
            normalised = {**normalised, "observations": []}

        for index, observation in enumerate(normalised["observations"]):
            try:
                ingested = graph.ingest_observation(
                    observation["asset_type"],
                    observation["value"],
                    source=observation["source"],
                    scope_id=engagement_id,
                    parser_version=observation.get("parser_version"),
                    confidence=observation.get("confidence"),
                    authorized_scope=authorized_scope,
                    tenant_id=tenant_id,
                )
            except Exception as exc:
                rejected_items.append(
                    {
                        "index": index,
                        "kind": "observation",
                        "reason": f"{type(exc).__name__}: {exc}"[:300],
                    }
                )
                continue
            if not ingested.get("accepted"):
                rejected_items.append(
                    {
                        "index": index,
                        "kind": "observation",
                        "reason": str(
                            ingested.get("rejection_reason") or "rejected by scope"
                        ),
                    }
                )
                continue
            asset = ingested.get("asset") or {}
            if asset.get("id"):
                accepted_assets.append(str(asset["id"]))
                self._merge_asset_intelligence(
                    graph,
                    asset_id=str(asset["id"]),
                    engagement_id=engagement_id,
                    tenant_id=tenant_id,
                    observation=observation,
                    rejected_items=rejected_items,
                    index=index,
                )

        finding_ids = self._write_findings(
            engagement_id,
            normalised["findings"],
            submission_key,
            payload_digest,
            evidence_defaults,
        )
        direction_ids = self._write_directions(
            engagement_id, normalised["directions"]
        )
        return SubmissionReceipt(
            submission_key=submission_key,
            payload_digest=payload_digest,
            status="committed",
            outcome=outcome,
            finding_ids=tuple(finding_ids),
            direction_ids=tuple(direction_ids),
            accepted_assets=tuple(dict.fromkeys(accepted_assets)),
            rejected_items=tuple(rejected_items),
        )

    def _merge_asset_intelligence(
        self,
        graph: Any,
        *,
        asset_id: str,
        engagement_id: str,
        tenant_id: str,
        observation: Mapping[str, Any],
        rejected_items: list[dict[str, Any]],
        index: int,
    ) -> None:
        auth = observation.get("auth") or {}
        tech = observation.get("tech") or {}
        identities = observation.get("identities") or {}
        if not (auth or tech or identities):
            return
        try:
            graph.merge_asset_metadata(
                asset_id,
                scope_id=engagement_id,
                tenant_id=tenant_id,
                auth_context=dict(auth),
                tech=dict(tech),
                identities=dict(identities),
            )
        except Exception as exc:
            rejected_items.append(
                {
                    "index": index,
                    "kind": "observation_metadata",
                    "reason": f"{type(exc).__name__}: {exc}"[:300],
                }
            )

    def _write_findings(
        self,
        engagement_id: str,
        findings: list[Mapping[str, Any]],
        submission_key: str,
        payload_digest: str,
        evidence_defaults: Mapping[str, Any] | None = None,
    ) -> list[str]:
        if not findings:
            return []
        repository = self._finding_repository or self._default_findings()
        persisted: list[str] = []
        for finding in findings:
            evidence = dict(finding.get("evidence") or {})
            for key, value in (evidence_defaults or {}).items():
                evidence.setdefault(key, value)
            evidence.setdefault("provenance", "specialist_submission")
            evidence.setdefault("submission_key", submission_key)
            evidence["submission_digest"] = payload_digest
            if finding.get("source_agent"):
                evidence.setdefault("source_agent", finding["source_agent"])
            persisted.append(
                repository.create_finding(
                    engagement_id,
                    finding["title"],
                    finding["severity"],
                    finding["endpoint"],
                    evidence,
                    float(finding.get("confidence") or 0.0),
                    finding.get("source_tool") or "",
                )
            )
        return persisted

    def _write_directions(
        self, engagement_id: str, directions: list[Mapping[str, Any]]
    ) -> list[str]:
        if not directions:
            return []
        from psycopg2.extras import Json, RealDictCursor

        from database.connection import get_db

        ids: list[str] = []
        with get_db().connection(commit=True) as conn:
            cursor = conn.cursor(cursor_factory=RealDictCursor)
            try:
                for direction in directions:
                    cursor.execute(
                        """
                        INSERT INTO engagement_intelligence_directions
                            (engagement_id, direction_key, objective, tool, outcome,
                             reason, source_specialist, subtask_id, evidence_refs)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (engagement_id, direction_key) DO UPDATE SET
                            outcome = EXCLUDED.outcome,
                            reason = EXCLUDED.reason,
                            evidence_refs = EXCLUDED.evidence_refs,
                            updated_at = NOW()
                        RETURNING id
                        """,
                        (
                            engagement_id,
                            direction["direction_key"],
                            direction["objective"],
                            direction.get("tool"),
                            direction["outcome"],
                            direction.get("reason"),
                            direction.get("source_specialist"),
                            direction.get("subtask_id"),
                            Json(direction.get("evidence_refs") or []),
                        ),
                    )
                    row = cursor.fetchone()
                    if row is not None:
                        ids.append(str(row["id"]))
            finally:
                cursor.close()
        return ids

    # ----- defaults -------------------------------------------------------

    @staticmethod
    def _default_graph() -> Any:
        from database.dispatcher_graph import DispatcherGraph
        from database.graph_repository import ExplorationGraphRepository

        return DispatcherGraph(ExplorationGraphRepository())

    @staticmethod
    def _default_findings() -> Any:
        from database.repositories.finding_repository import FindingRepository

        return FindingRepository()


__all__ = [
    "BLOCKED_REASON_CODES",
    "DEFAULT_LEASE_SECONDS",
    "PROOF_SHAPED_EVIDENCE_KEYS",
    "SharedIntelligenceSubmitter",
    "SubmissionConflict",
    "SubmissionError",
    "SubmissionInProgress",
    "SubmissionLeaseLost",
    "SubmissionReceipt",
    "directions_from_subtasks",
    "normalize_submission",
    "outcome_for_subtask",
]
