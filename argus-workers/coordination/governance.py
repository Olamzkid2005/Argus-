"""Governance bridge for the coordination runtime.

The coordination layer never becomes a route around Argus's existing controls.
Every mutation that could authorize execution consults the same authorities the
rest of Argus uses:

* **Engagement Policy** — :func:`runtime.engagement_policy.evaluate_execution_gate`
  (the single pre-execution decision every dispatch path shares).
* **Target scope** — :func:`tools.scope_validator.authorize_target` (the single
  target parser/matcher), fed the engagement's recorded ``authorized_scope``.
* **Evidence** — references are resolved against the engagement's real
  ``findings`` / ``verification_results`` / evidence artifacts. There is no
  coordination-local evidence table; the coordination store only references the
  authoritative records by id.

``GovernanceGate`` is an interface so tests can inject a denying gate and prove
the coordination APIs fail closed; ``ArgusGovernanceGate`` is the production
implementation and ``PermissiveGovernanceGate`` exists only for focused unit
tests that are not exercising governance.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class GovernanceDecision:
    allowed: bool
    reason: str = ""
    code: str = ""

    def require(self, message: str = "operation refused by engagement governance") -> None:
        if not self.allowed:
            from coordination.errors import GovernanceViolation

            detail = f"{message}: {self.reason}" if self.reason else message
            raise GovernanceViolation(detail)


class GovernanceGate:
    """Interface used by the coordination API and acceptance evaluator."""

    def check_policy(self, engagement_id: str, *, tool: str | None = None) -> GovernanceDecision:
        return GovernanceDecision(True)

    def check_targets(self, engagement_id: str, targets: Iterable[str]) -> GovernanceDecision:
        return GovernanceDecision(True)

    def check_announcement(
        self, *, is_commander: bool, announcement_type: str, content: str
    ) -> GovernanceDecision:
        return GovernanceDecision(True)

    def evidence_resolver(self) -> EvidenceValidator | None:
        return None


class PermissiveGovernanceGate(GovernanceGate):
    """Explicitly permissive gate for tests that are not about governance."""


class EvidenceValidator:
    """Resolve evidence references against the authoritative Argus records.

    Recognised references:

    1. a ``findings.id`` belonging to the same engagement;
    2. a ``verification_results.id`` belonging to the same engagement;
    3. a reference listed inside an engagement finding's ``evidence`` JSON
       (``evidence_refs`` / ``proof_evidence_refs`` / ``control_refs``);
    4. an existing artifact file inside the engagement's evidence directory.

    A reference that exists only in another engagement is rejected explicitly so
    cross-engagement evidence cannot be attached (AC-NOTE-03 / security
    invariant 10).
    """

    _MAX_REF_LENGTH = 500

    def __init__(self, store: Any, *, evidence_dir: str | None = None) -> None:
        self.store = store
        self._evidence_dir = evidence_dir

    # -- table helpers -----------------------------------------------------

    def _table_exists(self, tx: Any, name: str) -> bool:
        if self.store.is_postgres:
            row = tx.one("SELECT to_regclass(?) AS present", (f"public.{name}",))
            return bool(row and row.get("present"))
        row = tx.one(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
        )
        return bool(row)

    def _evidence_dir_for(self, engagement_id: str) -> Path | None:
        base = self._evidence_dir or os.environ.get("ARGUS_EVIDENCE_DIR")
        if base:
            return Path(base) / str(engagement_id)
        data_dir = os.environ.get("ARGUS_DATA_DIR") or os.path.join(
            os.path.expanduser("~"), ".argus"
        )
        return Path(data_dir) / "evidence" / str(engagement_id)

    # -- resolution --------------------------------------------------------

    def resolve(self, *, engagement_id: str, ref: Any) -> tuple[bool, str]:
        text = str(ref or "").strip()
        if not text:
            return False, "empty evidence reference"
        if len(text) > self._MAX_REF_LENGTH or any(ord(ch) < 32 for ch in text):
            return False, "malformed evidence reference"
        # Findings/verification ids are UUID columns on PostgreSQL while a
        # reference may be any text (artifact path, finding-embedded evidence).
        # Compare as text on PostgreSQL so a non-UUID reference cannot raise a
        # cast error that would mask the real resolution outcome.
        id_expr = "CAST(id AS TEXT)" if self.store.is_postgres else "id"
        eng_expr = "CAST(engagement_id AS TEXT)" if self.store.is_postgres else "engagement_id"
        try:
            with self.store._tx(False) as tx:  # noqa: SLF001 - same package
                if self._table_exists(tx, "findings"):
                    row = tx.one(
                        f"SELECT engagement_id FROM findings WHERE {id_expr} = ?", (text,)
                    )
                    if row is not None:
                        if str(row.get("engagement_id")) != str(engagement_id):
                            return False, "evidence reference belongs to another engagement"
                        return True, "finding"
                    rows = tx.all(
                        f"SELECT evidence FROM findings WHERE {eng_expr} = ? LIMIT 500",
                        (engagement_id,),
                    )
                    for row in rows:
                        if self._evidence_json_contains(row.get("evidence"), text):
                            return True, "finding_evidence"
                if self._table_exists(tx, "verification_results"):
                    row = tx.one(
                        f"SELECT engagement_id FROM verification_results WHERE {id_expr} = ?",
                        (text,),
                    )
                    if row is not None:
                        if str(row.get("engagement_id")) != str(engagement_id):
                            return False, "verification reference belongs to another engagement"
                        return True, "verification_result"
                    rows = tx.all(
                        "SELECT evidence_refs, control_refs FROM verification_results "
                        f"WHERE {eng_expr} = ? LIMIT 500",
                        (engagement_id,),
                    )
                    for row in rows:
                        for column in ("evidence_refs", "control_refs"):
                            values = _json_items(row.get(column))
                            if text in values:
                                return True, "verification_evidence"
        except Exception as exc:  # noqa: BLE001 - fail closed, never crash the refusal
            logger.debug("evidence resolution query failed: %s", exc)
            return False, "evidence store unavailable"
        # A concrete artifact file inside the engagement's evidence directory.
        directory = self._evidence_dir_for(engagement_id)
        if directory is not None:
            candidate = Path(text)
            if candidate.is_absolute():
                try:
                    resolved = candidate.resolve()
                    resolved.relative_to(directory.resolve())
                    if resolved.is_file():
                        return True, "artifact"
                except (ValueError, OSError):
                    pass
            else:
                simple = directory / candidate.name
                if simple.is_file():
                    return True, "artifact"
        return False, "unknown evidence reference"

    @staticmethod
    def _evidence_json_contains(raw: Any, ref: str) -> bool:
        if raw is None:
            return False
        data = raw
        if isinstance(raw, (str, bytes)):
            try:
                data = json.loads(raw)
            except (TypeError, ValueError):
                return ref in str(raw)
        if not isinstance(data, dict):
            return False
        for key in (
            "evidence_refs",
            "proof_evidence_refs",
            "control_refs",
            "proof_control_refs",
            "artifacts",
            "refs",
        ):
            values = data.get(key)
            if isinstance(values, list):
                for item in values:
                    if isinstance(item, str) and item == ref:
                        return True
                    if isinstance(item, dict) and str(item.get("path") or "") == ref:
                        return True
            elif isinstance(values, str) and values == ref:
                return True
        return False

    def validate_many(
        self, *, engagement_id: str, refs: Iterable[Any]
    ) -> tuple[bool, list[str], list[str]]:
        """Return (all_valid, valid_refs, problems)."""
        valid: list[str] = []
        problems: list[str] = []
        seen: set[str] = set()
        for ref in refs or []:
            text = str(ref or "").strip()
            if text in seen:
                continue
            seen.add(text)
            ok, reason = self.resolve(engagement_id=engagement_id, ref=text)
            if ok:
                valid.append(text)
            else:
                problems.append(f"{text}: {reason}")
        return (not problems), valid, problems


class ArgusGovernanceGate(GovernanceGate):
    """Production gate: delegates to the existing Argus authorities."""

    def __init__(self, store: Any | None = None, *, evidence: EvidenceValidator | None = None) -> None:
        self.store = store
        self._evidence = evidence or (EvidenceValidator(store) if store is not None else None)

    def evidence_resolver(self) -> EvidenceValidator | None:
        return self._evidence

    # -- policy ------------------------------------------------------------

    def check_policy(self, engagement_id: str, *, tool: str | None = None) -> GovernanceDecision:
        try:
            from runtime.engagement_policy import evaluate_execution_gate

            _resolved, decision = evaluate_execution_gate(
                str(engagement_id or ""), tool=tool, scope="coordination"
            )
        except Exception as exc:  # noqa: BLE001 - unevaluable policy denies
            return GovernanceDecision(False, f"policy gate error: {exc}", "policy.unavailable")
        allowed = bool(getattr(decision, "allowed", False))
        reason = str(getattr(decision, "reason", "") or "")
        code = str(getattr(decision, "code", "") or "")
        return GovernanceDecision(allowed, reason, code)

    # -- target scope ------------------------------------------------------

    def _engagement_record(self, engagement_id: str) -> dict[str, Any] | None:
        if self.store is None:
            return None
        try:
            with self.store._tx(False) as tx:  # noqa: SLF001 - same package
                if self.store.is_postgres:
                    present = tx.one(
                        "SELECT to_regclass('public.engagements') AS present"
                    )
                    if not present or not present.get("present"):
                        return None
                else:
                    present = tx.one(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name = 'engagements'"
                    )
                    if not present:
                        return None
                eng_id_expr = "CAST(id AS TEXT)" if self.store.is_postgres else "id"
                return tx.one(
                    "SELECT id, org_id, authorized_scope, metadata FROM engagements "
                    f"WHERE {eng_id_expr} = ?",
                    (str(engagement_id),),
                )
        except Exception:  # noqa: BLE001
            return None

    def _scope_entries(self, engagement_id: str) -> dict[str, list[str]] | None:
        """Resolve the engagement's authorized target entries from the real record."""
        record = self._engagement_record(engagement_id)
        if record is not None:
            scope_raw = record.get("authorized_scope")
            if not scope_raw:
                metadata = _json_dict(record.get("metadata"))
                scope_raw = metadata.get("authorized_scope") or metadata.get("_authorized_scope")
            scope = _json_dict(scope_raw)
            if scope:
                return _normalise_scope(scope)
        # Fall back to the one effective-scope resolver (Postgres / env scope).
        try:
            from tools.effective_scope import resolve_effective_scope

            effective = resolve_effective_scope(str(engagement_id))
            if getattr(effective, "authorized", False):
                return _normalise_scope(dict(getattr(effective, "scope", {}) or {}))
        except Exception:  # noqa: BLE001
            pass
        return None

    def check_targets(self, engagement_id: str, targets: Iterable[str]) -> GovernanceDecision:
        target_list = [str(t) for t in (targets or []) if str(t).strip()]
        if not target_list:
            return GovernanceDecision(True)
        entries = self._scope_entries(engagement_id)
        if entries is None:
            return GovernanceDecision(
                False,
                "engagement has no recorded authorization scope",
                "scope.missing",
            )
        allowed = list(entries.get("domains", [])) + list(entries.get("ipranges", []))
        if not allowed:
            return GovernanceDecision(
                False, "engagement scope authorizes no targets", "scope.empty"
            )
        blocked = list(entries.get("excluded_domains", [])) + list(
            entries.get("excluded_ipranges", [])
        )
        try:
            from tools.scope_validator import authorize_target
        except Exception as exc:  # noqa: BLE001
            return GovernanceDecision(False, f"scope validator unavailable: {exc}", "scope.unavailable")
        for target in target_list:
            decision = authorize_target(
                target, None, mode="allowlist", allowed_targets=allowed, blocked_targets=blocked
            )
            if not getattr(decision, "authorized", False):
                return GovernanceDecision(
                    False,
                    f"target {target!r} is outside the engagement scope: "
                    f"{getattr(decision, 'reason', '')}",
                    "scope.denied",
                )
        return GovernanceDecision(True)

    # -- announcements -----------------------------------------------------

    def check_announcement(
        self, *, is_commander: bool, announcement_type: str, content: str
    ) -> GovernanceDecision:
        kind = str(announcement_type or "").upper()
        if kind == "POLICY_UPDATE" and not is_commander:
            return GovernanceDecision(
                False,
                "only the commander may publish a POLICY_UPDATE announcement",
                "announcement.authority",
            )
        return GovernanceDecision(True)


def _json_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, (str, bytes)) and value:
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _json_items(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    if isinstance(value, (str, bytes)) and value:
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return []
        if isinstance(parsed, list):
            return [str(v) for v in parsed]
    return []


def _normalise_scope(scope: dict[str, Any]) -> dict[str, list[str]]:
    def _list(*keys: str) -> list[str]:
        for key in keys:
            raw = scope.get(key)
            if isinstance(raw, list) and raw:
                return [str(item) for item in raw if str(item).strip()]
        return []

    return {
        "domains": _list("domains", "authorized_domains", "authorizedDomains"),
        "ipranges": _list("ipRanges", "ip_ranges", "authorized_ip_ranges"),
        "excluded_domains": _list("excludedDomains", "excluded_domains", "blocked_domains"),
        "excluded_ipranges": _list("excludedIpRanges", "excluded_ip_ranges"),
    }


def validate_evidence_refs(
    gate: GovernanceGate | None, *, engagement_id: str, refs: Iterable[Any]
) -> tuple[bool, list[str], list[str]]:
    """Shared helper used by notes, submissions and acceptance checks."""
    ref_list = [str(r) for r in (refs or []) if str(r).strip()]
    if not ref_list:
        return True, [], []
    resolver = gate.evidence_resolver() if gate is not None else None
    if resolver is None:
        # No validator wired: refuse to accept unverifiable references.
        return False, [], ["evidence validator is not configured"]
    return resolver.validate_many(engagement_id=engagement_id, refs=ref_list)


__all__ = [
    "ArgusGovernanceGate",
    "EvidenceValidator",
    "GovernanceDecision",
    "GovernanceGate",
    "PermissiveGovernanceGate",
    "validate_evidence_refs",
]
