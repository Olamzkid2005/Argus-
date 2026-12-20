"""Shared hypothesis state for independent specialist investigations.

Specialists run in parallel across waves and must not repeat work another
specialist already settled. This module keeps one engagement-owned hypothesis
store (persisted as ``hypotheses.json`` beside the engagement's other records)
and deduplicates claims canonically rather than by exact wording:

* wording, case, punctuation, word order and filler verbs are normalised;
* the key is derived from the canonical claim text only;
* actor / resource / endpoint are stored as context, not as part of the key:
  a rejected hypothesis is not repeated merely because a later agent rewrote
  the same claim, changed its tool arguments or changed context;
* the hypothesis becomes eligible for reconsideration only when *materially
  new* evidence or context is recorded (new evidence refs, a different actor,
  resource or application state).

The store is advisory to the planner and authoritative for audit: every
deduplication, rejection and reconsideration is recorded with its reason.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

HYPOTHESIS_SCHEMA_VERSION = 1
HYPOTHESIS_FILENAME = "hypotheses.json"

STATUSES = (
    "introduced",
    "testing",
    "supported",
    "rejected",
    "ruled_out",
    "reconsidered",
)
#: A status that blocks an equivalent hypothesis until material change.
BLOCKING_STATUSES = frozenset({"rejected", "ruled_out"})

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "the",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "being",
        "of",
        "for",
        "to",
        "in",
        "on",
        "at",
        "by",
        "with",
        "and",
        "or",
        "that",
        "this",
        "it",
        "its",
        "as",
        "from",
        "can",
        "could",
        "may",
        "might",
        "will",
        "would",
        "should",
        "do",
        "does",
        "did",
        "not",
        "no",
        "test",
        "tested",
        "testing",
        "check",
        "checked",
        "verify",
        "verified",
        "investigate",
        "investigated",
        "probe",
        "probed",
        "attempt",
        "try",
        "endpoint",
        "possible",
        "potential",
        "whether",
        "which",
        "what",
        "when",
        "where",
        "how",
        "why",
        "if",
        "than",
        "then",
        "there",
        "have",
        "has",
        "had",
        "using",
        "used",
        "via",
    }
)
_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_ID_PATH_RE = re.compile(r"(?<=/)(?:\d+|[0-9a-f]{8,}|[A-Z]{1,4}-[A-Za-z0-9]{4,})(?=/|$)")


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _normalise_endpoint(endpoint: str) -> str:
    text = str(endpoint or "").strip()
    if not text:
        return ""
    parsed = urlsplit(text) if "://" in text else urlsplit(f"//{text}")
    path = parsed.path or text
    path = _ID_PATH_RE.sub("{id}", path)
    host = (parsed.hostname or "").lower()
    return f"{host}{path}".rstrip("/").lower()


def _canonical_tokens(claim: str) -> list[str]:
    tokens = [
        token
        for token in _TOKEN_RE.findall(str(claim or "").lower())
        if token not in _STOPWORDS and len(token) > 1
    ]
    # Collapse simple morphological variants so "transfers"/"transfer" and
    # "accepted"/"accepting" match without a stemming dependency.
    normalised = []
    for token in tokens:
        for suffix in ("ingly", "edly", "ing", "ed", "es", "s"):
            if len(token) > len(suffix) + 2 and token.endswith(suffix):
                if suffix == "s" and token.endswith("ss"):
                    break
                token = token[: -len(suffix)]
                break
        normalised.append(token)
    return sorted(set(normalised))


def canonical_claim_key(
    claim: str,
    *,
    actor: str = "",
    resource: str = "",
    endpoint: str = "",
) -> str:
    """Stable key for a hypothesis independent of wording or tool arguments.

    The key is derived from the canonical claim text only. Actor, resource and
    endpoint are *context*: recording the same claim in a new context does not
    create a second hypothesis, it is evaluated as a possible reconsideration.
    """
    payload = {"claim": " ".join(_canonical_tokens(claim))}
    blob = json.dumps(payload, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:24]


def _context_values(
    *,
    evidence_refs: list[str] | tuple[str, ...] = (),
    actor: str = "",
    resource: str = "",
    endpoint: str = "",
    state: str = "",
    assumptions: str = "",
) -> dict[str, Any]:
    return {
        "evidence_refs": sorted({str(ref) for ref in evidence_refs if str(ref).strip()}),
        "actor": str(actor or "").strip().lower(),
        "resource": str(resource or "").strip().lower(),
        "endpoint": _normalise_endpoint(endpoint),
        "state": str(state or "").strip().lower(),
        "assumptions": str(assumptions or "").strip().lower(),
    }


def _material_change(record: dict[str, Any], incoming: dict[str, Any]) -> bool:
    """True when the incoming context is genuinely new for a rejected claim.

    Any context value already tried (in any earlier context for this claim) is
    not new, so repeating the same objective with the same actor, resource,
    endpoint, state, assumptions or evidence cannot reopen it.
    """
    seen = [dict(item) for item in (record.get("seen_contexts") or ()) if isinstance(item, dict)]
    if not seen:
        seen = [
            {
                "evidence_refs": list(record.get("evidence_refs") or ()),
                "actor": record.get("actor", ""),
                "resource": record.get("resource", ""),
                "endpoint": record.get("endpoint", ""),
                "state": record.get("state", ""),
                "assumptions": record.get("assumptions", ""),
            }
        ]
    known_refs = {str(ref) for item in seen for ref in (item.get("evidence_refs") or ())}
    new_refs = [ref for ref in incoming.get("evidence_refs") or () if ref not in known_refs]
    if new_refs:
        return True
    for key in ("actor", "resource", "endpoint", "state", "assumptions"):
        value = str(incoming.get(key) or "")
        if not value:
            continue
        known_values = {str(item.get(key) or "") for item in seen}
        if value not in known_values:
            return True
    return False


def material_context_hash(
    *,
    evidence_refs: list[str] | tuple[str, ...] = (),
    actor: str = "",
    resource: str = "",
    endpoint: str = "",
    state: str = "",
    assumptions: str = "",
) -> str:
    """Fingerprint of the context a hypothesis was evaluated in."""
    payload = {
        "evidence_refs": sorted({str(ref) for ref in evidence_refs if str(ref).strip()}),
        "actor": str(actor or "").strip().lower(),
        "resource": str(resource or "").strip().lower(),
        "endpoint": _normalise_endpoint(endpoint),
        "state": str(state or "").strip().lower(),
        "assumptions": str(assumptions or "").strip().lower(),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True).encode("utf-8")
    ).hexdigest()[:20]


class HypothesisStore:
    """Engagement-owned shared hypothesis state."""

    def __init__(
        self,
        engagement_id: str = "",
        *,
        path: Path | None = None,
        persist: bool = False,
    ) -> None:
        self.engagement_id = str(engagement_id or "")
        self._lock = threading.RLock()
        self._records: dict[str, dict[str, Any]] = {}
        self.persist = bool(persist and self.engagement_id)
        self.path = Path(path) if path is not None else (
            self._default_path() if self.persist else None
        )
        if self.persist and self.path is not None and self.path.exists():
            self._load()
        self.deduplicated_count = 0
        self.reconsidered_count = 0
        self.refused_dispatch_count = 0

    def _default_path(self) -> Path:
        try:
            from security_verification.application_model import engagement_dir

            return engagement_dir(self.engagement_id) / HYPOTHESIS_FILENAME
        except Exception:  # pragma: no cover - fallback only outside the app
            return Path.home() / ".argus" / "engagements" / self.engagement_id / HYPOTHESIS_FILENAME

    # ── persistence ───────────────────────────────────────────────────────

    def _load(self) -> None:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(data, dict):
            return
        records = data.get("records")
        if isinstance(records, dict):
            for key, value in records.items():
                if isinstance(value, dict):
                    self._records[str(key)] = dict(value)

    def _save(self) -> None:
        if not self.persist or self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "schema_version": HYPOTHESIS_SCHEMA_VERSION,
                "engagement_id": self.engagement_id,
                "updated_at": _now_iso(),
                "records": self._records,
            }
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, default=str), encoding="utf-8")
            tmp.replace(self.path)
        except Exception:  # noqa: BLE001 - persistence is best effort
            pass

    # ── registration / dedup ──────────────────────────────────────────────

    def _context_hash(
        self,
        *,
        evidence_refs: list[str] | tuple[str, ...] | None = None,
        actor: str = "",
        resource: str = "",
        endpoint: str = "",
        state: str = "",
        assumptions: str = "",
    ) -> str:
        return material_context_hash(
            evidence_refs=list(evidence_refs or ()),
            actor=actor,
            resource=resource,
            endpoint=endpoint,
            state=state,
            assumptions=assumptions,
        )

    def register(
        self,
        claim: str,
        *,
        status: str = "introduced",
        evidence_refs: list[str] | tuple[str, ...] = (),
        actor: str = "",
        resource: str = "",
        endpoint: str = "",
        state: str = "",
        assumptions: str = "",
        reason: str = "",
        agent_id: str = "",
    ) -> dict[str, Any]:
        """Record a hypothesis and report whether it is a duplicate.

        Returns ``{"key", "duplicate", "reconsidered", "record"}``. A duplicate
        of a rejected hypothesis with the same material context is reported as
        ``duplicate=True`` and does not reset its status.
        """
        claim_text = str(claim or "").strip()
        key = canonical_claim_key(claim_text)
        context_values = _context_values(
            evidence_refs=evidence_refs,
            actor=actor,
            resource=resource,
            endpoint=endpoint,
            state=state,
            assumptions=assumptions,
        )
        context = material_context_hash(
            evidence_refs=evidence_refs,
            actor=actor,
            resource=resource,
            endpoint=endpoint,
            state=state,
            assumptions=assumptions,
        )
        status = status if status in STATUSES else "introduced"
        with self._lock:
            existing = self._records.get(key)
            now = _now_iso()
            if existing is None:
                record = {
                    "key": key,
                    "claim": claim_text[:400],
                    "status": status,
                    "reason": str(reason or "")[:400],
                    "evidence_refs": [str(ref) for ref in evidence_refs][:20],
                    "actor": str(actor or ""),
                    "resource": str(resource or ""),
                    "endpoint": _normalise_endpoint(endpoint),
                    "state": str(state or ""),
                    "assumptions": str(assumptions or ""),
                    "contexts": [context],
                    "seen_contexts": [context_values],
                    "reconsiderations": [],
                    "agents": [str(agent_id)] if agent_id else [],
                    "created_at": now,
                    "updated_at": now,
                }
                self._records[key] = record
                self._save()
                return {
                    "key": key,
                    "duplicate": False,
                    "reconsidered": False,
                    "record": dict(record),
                }
            previous_status = str(existing.get("status") or "")
            contexts = list(existing.get("contexts") or [])
            if previous_status in BLOCKING_STATUSES:
                if not _material_change(existing, context_values):
                    self.deduplicated_count += 1
                    existing["deduplicated_at"] = now
                    existing["last_duplicate_claim"] = claim_text[:300]
                    if agent_id and agent_id not in (existing.get("agents") or []):
                        existing.setdefault("agents", []).append(agent_id)
                    self._save()
                    return {
                        "key": key,
                        "duplicate": True,
                        "reconsidered": False,
                        "record": dict(existing),
                    }
                # Materially new context: the hypothesis may be reconsidered.
                self.reconsidered_count += 1
                existing["status"] = "reconsidered"
                existing["previous_status"] = previous_status
                existing["contexts"] = (contexts + [context])[-12:]
                existing.setdefault("seen_contexts", []).append(context_values)
                existing["seen_contexts"] = (existing.get("seen_contexts") or [])[-20:]
                for field_name in ("actor", "resource", "endpoint", "state", "assumptions"):
                    value = str(context_values.get(field_name) or "")
                    if value and not existing.get(field_name):
                        existing[field_name] = value
                existing.setdefault("reconsiderations", []).append(
                    {
                        "at": now,
                        "from_status": previous_status,
                        "new_context": context,
                        "evidence_refs": [str(ref) for ref in evidence_refs][:20],
                        "reason": str(reason or "materially new evidence or context")[:300],
                        "agent_id": str(agent_id or ""),
                    }
                )
                existing["updated_at"] = now
                if status != "introduced":
                    existing["status"] = status
                self._save()
                return {
                    "key": key,
                    "duplicate": False,
                    "reconsidered": True,
                    "record": dict(existing),
                }
            # Not rejected: update in place, keep the non-blocking status.
            for field_name in ("actor", "resource", "endpoint", "state", "assumptions"):
                value = str(context_values.get(field_name) or "")
                if value and not existing.get(field_name):
                    existing[field_name] = value
            existing.setdefault("seen_contexts", []).append(context_values)
            existing["seen_contexts"] = (existing.get("seen_contexts") or [])[-20:]
            if status in ("supported", "testing", "introduced"):
                existing["status"] = status if existing.get("status") != "supported" else "supported"
            if reason:
                existing["reason"] = str(reason)[:400]
            merged_refs = list(existing.get("evidence_refs") or [])
            for ref in evidence_refs:
                text = str(ref or "").strip()
                if text and text not in merged_refs:
                    merged_refs.append(text)
            existing["evidence_refs"] = merged_refs[:30]
            if context not in contexts:
                existing["contexts"] = (contexts + [context])[-12:]
            if agent_id and agent_id not in (existing.get("agents") or []):
                existing.setdefault("agents", []).append(agent_id)
            existing["updated_at"] = now
            self._save()
            return {
                "key": key,
                "duplicate": False,
                "reconsidered": False,
                "record": dict(existing),
            }

    def record_rejection(
        self,
        claim: str,
        *,
        reason: str = "",
        evidence_refs: list[str] | tuple[str, ...] = (),
        actor: str = "",
        resource: str = "",
        endpoint: str = "",
        state: str = "",
        assumptions: str = "",
        status: str = "rejected",
        agent_id: str = "",
    ) -> dict[str, Any]:
        status = status if status in BLOCKING_STATUSES else "rejected"
        result = self.register(
            claim,
            status=status,
            evidence_refs=evidence_refs,
            actor=actor,
            resource=resource,
            endpoint=endpoint,
            state=state,
            assumptions=assumptions,
            reason=reason,
            agent_id=agent_id,
        )
        record = result["record"]
        with self._lock:
            stored = self._records.get(result["key"])
            if stored is not None:
                stored["status"] = status
                stored["reason"] = str(reason or stored.get("reason") or "")[:400]
                stored["updated_at"] = _now_iso()
                self._save()
                record = dict(stored)
        return {**result, "record": record}

    def record_verification_rejection(
        self,
        finding: dict[str, Any],
        verification: dict[str, Any] | None = None,
        *,
        agent_id: str = "",
    ) -> dict[str, Any]:
        """Record that verification rejected a finding's claim."""
        claim = str(
            finding.get("title")
            or finding.get("type")
            or finding.get("claim")
            or ""
        ).strip()
        if not claim:
            claim = "unverified finding"
        verification = verification or {}
        reason = str(
            verification.get("reason")
            or finding.get("verification_status")
            or "verification did not reproduce the claim"
        )
        return self.record_rejection(
            claim,
            reason=reason,
            evidence_refs=[
                str(ref) for ref in (finding.get("evidence_refs") or ()) if str(ref).strip()
            ],
            actor=str(finding.get("identity") or finding.get("actor") or ""),
            resource=str(finding.get("resource") or finding.get("type") or ""),
            endpoint=str(finding.get("endpoint") or finding.get("url") or ""),
            status="rejected",
            agent_id=agent_id or str(finding.get("source_agent") or ""),
        )

    # ── queries ───────────────────────────────────────────────────────────

    def should_skip(
        self,
        claim: str,
        *,
        evidence_refs: list[str] | tuple[str, ...] = (),
        actor: str = "",
        resource: str = "",
        endpoint: str = "",
        state: str = "",
        assumptions: str = "",
    ) -> tuple[bool, dict[str, Any] | None]:
        """True when an equivalent hypothesis was rejected without material change."""
        key = canonical_claim_key(claim)
        incoming = _context_values(
            evidence_refs=evidence_refs,
            actor=actor,
            resource=resource,
            endpoint=endpoint,
            state=state,
            assumptions=assumptions,
        )
        with self._lock:
            record = self._records.get(key)
            if record is None:
                return False, None
            if str(record.get("status") or "") not in BLOCKING_STATUSES:
                return False, dict(record)
            if not _material_change(record, incoming):
                self.refused_dispatch_count += 1
                return True, dict(record)
            return False, dict(record)

    def record(self, claim: str, **kwargs: Any) -> dict[str, Any] | None:
        key = canonical_claim_key(claim)
        with self._lock:
            found = self._records.get(key)
            return dict(found) if found else None

    def rejected(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                dict(record)
                for record in self._records.values()
                if str(record.get("status") or "") in BLOCKING_STATUSES
            ]

    def rejected_summary(self, *, limit: int = 8) -> list[dict[str, Any]]:
        return [
            {
                "claim": record.get("claim", ""),
                "reason": record.get("reason", ""),
                "endpoint": record.get("endpoint", ""),
            }
            for record in self.rejected()[:limit]
        ]

    def all(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(record) for record in self._records.values()]

    def counts(self) -> dict[str, int]:
        with self._lock:
            counts: dict[str, int] = {}
            for record in self._records.values():
                status = str(record.get("status") or "introduced")
                counts[status] = counts.get(status, 0) + 1
            return counts

    def snapshot(self) -> dict[str, Any]:
        return {
            "engagement_id": self.engagement_id,
            "schema_version": HYPOTHESIS_SCHEMA_VERSION,
            "record_count": len(self._records),
            "status_counts": self.counts(),
            "deduplicated": self.deduplicated_count,
            "reconsidered": self.reconsidered_count,
            "refused_dispatch": self.refused_dispatch_count,
            "rejected": self.rejected_summary(limit=20),
        }
