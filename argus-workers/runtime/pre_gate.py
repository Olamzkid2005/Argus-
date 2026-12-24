"""Read-only pre-gate: inspect, de-duplicate and propose — never execute.

Phase 7 (S9), the "pre-gate pass". Before an assessment starts doing new work,
Argus needs one pass that answers four questions without touching the target:

1. **Is this engagement authorized right now?** Answered by the existing
   deterministic scope resolver. The pre-gate reports the answer; it never
   computes or widens one.
2. **What has already been done?** Findings, verification attempts and
   completed journal actions, read from the stores that already hold them.
3. **Is any proposed step equivalent to completed work?** Compared on target,
   endpoint, method, tool and finding identity — the dimensions the programme
   roadmap names.
4. **What should the run plan instead?** The proposed steps, each admitted or
   skipped with a reason.

What this module deliberately does not do:

* it holds no tool runner, dispatcher or ``ExecutionEngine``, so there is no
  code path from here to a target. The absence of the dependency is the
  guarantee; ``test_pre_gate.py`` asserts it;
* it writes nothing. Not a finding, not an observation, not a journal event.
  Every store is read through a ``commit=False`` cursor;
* it never turns "I could not read" into "nothing was done". An unreadable
  source is reported as ``unavailable`` with its reason, and the gate's
  ``problems`` list carries it, because a silent empty index would let a run
  redo completed work and call it new;
* it never authorizes. ``PreGateReport.authorized`` is copied from
  :class:`tools.effective_scope.EffectiveScope`, which is the same authority the
  execution path uses. Prior work, memory and model-generated context have no
  influence on it.

The read-only property also means this gate is safe to run before approval: it
is exactly the "review evidence and identify duplicate work" step that has to
happen *before* the operator is asked to approve an active phase.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

#: Proof statuses that count as completed, trustworthy prior work. `suspected`
#: is a claim and `inconclusive`/`blocked` never confirm anything, so neither can
#: make a step a duplicate of verified work.
COMPLETED_PROOF_STATUSES: frozenset[str] = frozenset({"reproduced"})

#: Finding statuses that mean "this is already established". Anything else
#: (PENDING, SUSPECTED, REJECTED, ...) is not completed work.
COMPLETED_FINDING_STATUSES: frozenset[str] = frozenset(
    {"CONFIRMED", "VERIFIED", "RESOLVED"}
)


# ── source reading ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class SourceStatus:
    """What one read-only source returned, including why it could not be read.

    ``required`` distinguishes the sources a duplicate-work verdict depends on
    from optional enrichment. An unreadable required source makes the
    inspection incomplete ("not found" must never read as "never done"); an
    unreadable optional source is reported without claiming the history was
    searched or that the data was retrieved.
    """

    name: str
    ok: bool
    rows: int = 0
    reason: str = ""
    required: bool = True

    def to_dict(self) -> dict:
        payload = {
            "name": self.name,
            "ok": self.ok,
            "rows": self.rows,
            "required": self.required,
        }
        if self.reason:
            payload["reason"] = self.reason
        return payload


@dataclass(frozen=True)
class PriorWorkItem:
    """One piece of work that already happened, in comparable form."""

    key: str
    kind: str  # "finding" | "verification" | "action"
    target: str = ""
    endpoint: str = ""
    method: str = ""
    parameter: str = ""
    tool: str = ""
    finding_id: str = ""
    proof_status: str = ""
    completed: bool = False
    evidence_refs: tuple[str, ...] = ()
    verified: bool = False
    source: str = ""
    recorded_at: str = ""
    #: The durable ``ObservationIndex`` identity, when the item came from index
    #: entries. Empty for every other source; it is the identifier a reader can
    #: cite back to the stored row.
    observation_id: str = ""
    #: How many independent sources observed this entry (the index's
    #: ``source_count``). Only provided by the index; 0 means "not reported".
    corroboration: int = 0
    #: When the durable index first saw this observation. Empty elsewhere.
    first_seen_at: str = ""

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "kind": self.kind,
            "target": self.target,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "tool": self.tool,
            "finding_id": self.finding_id,
            "proof_status": self.proof_status,
            "completed": self.completed,
            "evidence_refs": list(self.evidence_refs),
            "verified": self.verified,
            "source": self.source,
            "recorded_at": self.recorded_at,
            "observation_id": self.observation_id,
            "corroboration": self.corroboration,
            "first_seen_at": self.first_seen_at,
        }


# ── identity ────────────────────────────────────────────────────────────


def normalize_target(value: Any) -> str:
    """Lower-case the host and keep it comparable across schemes/ports."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw.lower()
    host = (parts.hostname or "").lower()
    if not host:
        return raw.lower()
    port = parts.port
    if port and port not in (80, 443):
        host = f"{host}:{port}"
    return host


def normalize_endpoint(value: Any) -> str:
    """Path-only endpoint identity: no scheme, host, query or fragment."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            raw = urlsplit(raw).path or "/"
        except ValueError:
            return raw.lower()
    raw = raw.split("#", 1)[0].split("?", 1)[0]
    if not raw.startswith("/"):
        raw = "/" + raw
    return raw.lower().rstrip("/") or "/"


def work_key(
    *,
    tool: str = "",
    target: Any = "",
    endpoint: Any = "",
    method: str = "",
    parameter: str = "",
) -> str:
    """Canonical duplicate-work identity.

    One tool run against one endpoint with one method is the unit of repeated
    work. The parameter is part of the key when it is known, because two SQL
    injections on the same endpoint in different parameters are different work.
    Targets are normalised so ``https://Example.com/x`` and ``example.com``
    cannot be mistaken for different assets.
    """
    parts = (
        str(tool or "").strip().lower(),
        normalize_target(target),
        normalize_endpoint(endpoint),
        str(method or "").strip().upper(),
        str(parameter or "").strip(),
    )
    return "|".join(parts)


def endpoint_key(
    *, target: Any = "", endpoint: Any = "", method: str = "", parameter: str = ""
) -> str:
    """Identity of *the same vulnerability slot* on one endpoint.

    Used as a secondary duplicate signal: the same parameter of the same method
    on the same endpoint is the same place to test, whichever tool named it
    first. Only completed, evidence-backed items are indexed under this key, so
    an unverified attempt can never block a retest.
    """
    return "|".join(
        (
            normalize_target(target),
            normalize_endpoint(endpoint),
            str(method or "").strip().upper(),
            str(parameter or "").strip(),
        )
    )


# ── proposed steps ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class ProposedStep:
    """One step a caller is considering, in the terms duplicate work compares."""

    tool: str
    target: str = ""
    endpoint: str = ""
    method: str = ""
    parameter: str = ""
    phase: str = ""
    index: int = 0

    @property
    def key(self) -> str:
        return work_key(
            tool=self.tool,
            target=self.target,
            endpoint=self.endpoint,
            method=self.method,
            parameter=self.parameter,
        )

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "tool": self.tool,
            "target": self.target,
            "endpoint": self.endpoint,
            "method": self.method,
            "parameter": self.parameter,
            "phase": self.phase,
            "key": self.key,
        }


def _nested(obj: Any, key: str, depth: int) -> str:
    """First non-empty string for exactly *key*, at *depth* levels of nesting."""
    if not isinstance(obj, Mapping):
        return ""
    value = obj.get(key)
    if isinstance(value, (str, int)) and str(value).strip():
        return str(value)
    if depth <= 0:
        return ""
    for nested in obj.values():
        if isinstance(nested, Mapping):
            found = _nested(nested, key, depth - 1)
            if found:
                return found
    return ""


def _step_field(step: Mapping[str, Any], *names: str) -> str:
    """Read one named field from a step, top level first, then its arguments.

    Only the requested names are considered. A duck-typed "first value found in
    arguments" would put a URL in the ``method`` slot, which is how duplicate
    keys silently stop matching.
    """
    for name in names:
        value = step.get(name)
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value)
        if isinstance(value, Sequence) and value and isinstance(value[0], str):
            return value[0]
    arguments = step.get("arguments") or step.get("args") or {}
    if isinstance(arguments, Mapping):
        for name in names:
            found = _nested(arguments, name, 2)
            if found:
                return found
    return ""


def to_proposed_steps(
    steps: Iterable[Mapping[str, Any]], *, default_target: str = ""
) -> list[ProposedStep]:
    """Normalise caller-supplied step dicts without assuming their shape.

    ``default_target`` is the engagement target. A step that names only an
    endpoint inherits it, otherwise its duplicate key would be built from a bare
    path and never match the recorded work for that engagement.
    """
    proposed: list[ProposedStep] = []
    for index, step in enumerate(steps):
        if not isinstance(step, Mapping):
            continue
        tool = str(step.get("tool") or step.get("tool_name") or "").strip()
        if not tool:
            continue
        target = _step_field(step, "target", "host")
        endpoint = _step_field(step, "endpoint", "url", "path")
        if not target:
            target = default_target or endpoint
        proposed.append(
            ProposedStep(
                tool=tool,
                target=target,
                endpoint=endpoint,
                method=_step_field(step, "method"),
                parameter=_step_field(step, "parameter", "param"),
                phase=str(step.get("phase") or ""),
                index=index,
            )
        )
    return proposed


# ── duplicate gate ──────────────────────────────────────────────────────


@dataclass(frozen=True)
class DuplicateDecision:
    """Whether one proposed step repeats completed work, and how sure we can be.

    ``history_complete`` is the honesty field. When a historical source could
    not be read, "not a duplicate" means only "not found in what Argus could
    read" — it is never evidence that the work was never done. Consumers must
    not treat an incomplete decision as a clean bill of health.
    """

    step: ProposedStep
    duplicate: bool
    reason: str
    existing: PriorWorkItem | None = None
    history_complete: bool = True

    def to_dict(self) -> dict:
        payload = {
            "step": self.step.to_dict(),
            "duplicate": self.duplicate,
            "history_complete": self.history_complete,
            "reason": self.reason,
        }
        if self.existing is not None:
            payload["existing"] = self.existing.to_dict()
        return payload


class DuplicateWorkGate:
    """Decides whether a step repeats completed work.

    The gate is advisory about *work*, never about *rights*: ``admits`` means
    "this is not a repeat", not "this is authorized". The two are checked
    separately and independently, which is what stops prior work from becoming
    a permission.
    """

    def __init__(
        self,
        items: Iterable[PriorWorkItem],
        *,
        history_complete: bool = True,
        unavailable_reason: str = "",
    ) -> None:
        self._history_complete = bool(history_complete)
        self._unavailable_reason = unavailable_reason
        self._by_key: dict[str, list[PriorWorkItem]] = {}
        self._by_slot: dict[str, list[PriorWorkItem]] = {}
        for item in items:
            self._by_key.setdefault(item.key, []).append(item)
            if item.completed and item.parameter:
                self._by_slot.setdefault(
                    endpoint_key(
                        target=item.target,
                        endpoint=item.endpoint,
                        method=item.method,
                        parameter=item.parameter,
                    ),
                    [],
                ).append(item)
    def items(self) -> list[PriorWorkItem]:
        return [item for bucket in self._by_key.values() for item in bucket]

    def check(self, step: ProposedStep) -> DuplicateDecision:
        candidates = self._by_key.get(step.key) or []
        completed = [item for item in candidates if item.completed]
        if completed:
            best = completed[0]
            return DuplicateDecision(
                step=step,
                duplicate=True,
                reason=(
                    f"equivalent work already completed by {best.source or best.kind}"
                    + (f" (proof: {best.proof_status})" if best.proof_status else "")
                ),
                existing=best,
                history_complete=self._history_complete,
            )
        if candidates:
            best = candidates[0]
            return DuplicateDecision(
                step=step,
                duplicate=False,
                reason=(
                    "equivalent attempt exists but is not completed or verified; "
                    "re-testing is legitimate"
                ),
                existing=best,
                history_complete=self._history_complete,
            )
        if step.parameter:
            slot = endpoint_key(
                target=step.target,
                endpoint=step.endpoint,
                method=step.method,
                parameter=step.parameter,
            )
            slot_matches = self._by_slot.get(slot) or []
            if not slot_matches:
                # A finding row has no method column, so its recorded method is
                # unknown. Unknown is not a mismatch: the same parameter of the
                # same endpoint is still the same place to test.
                anonymous = endpoint_key(
                    target=step.target,
                    endpoint=step.endpoint,
                    method="",
                    parameter=step.parameter,
                )
                slot_matches = self._by_slot.get(anonymous) or []
            if slot_matches:
                best = slot_matches[0]
                return DuplicateDecision(
                    step=step,
                    duplicate=True,
                    reason=(
                        "the same endpoint, method and parameter is already "
                        f"covered by completed {best.kind} work"
                    ),
                    existing=best,
                    history_complete=self._history_complete,
                )
        if self._history_complete:
            return DuplicateDecision(
                step=step,
                duplicate=False,
                reason="no equivalent completed work in the recorded history",
                history_complete=True,
            )
        detail = self._unavailable_reason or "one or more historical sources"
        return DuplicateDecision(
            step=step,
            duplicate=False,
            reason=(
                "not found in the available history, but the inspection is "
                f"incomplete ({detail}); this is not proof the work was never done"
            ),
            history_complete=False,
        )

    def check_all(self, steps: Sequence[ProposedStep]) -> list[DuplicateDecision]:
        return [self.check(step) for step in steps]


# ── readers ─────────────────────────────────────────────────────────────


class StoreUnavailable(RuntimeError):
    """A read-only source could not be read; never treated as empty."""


def _looks_like_host(value: Any) -> bool:
    """Whether a recorded value can be a target host rather than a path."""
    raw = str(value or "").strip()
    if not raw or raw.startswith("/"):
        return False
    if "://" in raw:
        try:
            return bool(urlsplit(raw).hostname)
        except ValueError:
            return False
    host = raw.split("/", 1)[0]
    return host == "localhost" or "." in host or ":" in host


def _record_target(
    explicit: Any, endpoint: Any, *, default_target: str = ""
) -> str:
    """Pick the target a historical record belongs to.

    Findings and journal actions frequently store only an endpoint. Treating a
    path as a target builds a duplicate key that can never match a proposed step
    for the same engagement, which is how a duplicate silently reads as new
    work. The engagement target is the correct fallback; a path is used only
    when it is the only value and it is host-like.
    """
    for candidate in (explicit, endpoint):
        if _looks_like_host(candidate):
            return str(candidate)
    if default_target:
        return str(default_target)
    return str(explicit or endpoint or "")


def _finding_items(
    rows: Iterable[Mapping[str, Any]], *, default_target: str = ""
) -> list[PriorWorkItem]:
    items: list[PriorWorkItem] = []
    for row in rows:
        endpoint = str(row.get("endpoint") or "")
        target = _record_target(
            row.get("target") or row.get("target_url"),
            endpoint,
            default_target=default_target,
        )
        status = str(row.get("status") or "").upper()
        evidence = row.get("evidence")
        refs: tuple[str, ...] = ()
        parameter = str(row.get("parameter") or "")
        if isinstance(evidence, Mapping):
            raw = evidence.get("artifact_refs") or evidence.get("evidence_refs")
            if isinstance(raw, Sequence) and not isinstance(raw, str):
                refs = tuple(str(entry) for entry in raw if str(entry).strip())
            if not refs:
                refs = tuple(
                    key
                    for key in ("screenshot", "request", "response", "poc", "har")
                    if evidence.get(key)
                )
            if not parameter:
                parameter = str(
                    evidence.get("parameter") or evidence.get("param") or ""
                )
        finding_id = str(row.get("id") or row.get("finding_id") or "")
        completed = status in COMPLETED_FINDING_STATUSES and bool(refs)
        items.append(
            PriorWorkItem(
                key=work_key(
                    tool=str(row.get("source_tool") or ""),
                    target=target,
                    endpoint=endpoint,
                    method=str(row.get("method") or ""),
                    parameter=parameter,
                ),
                kind="finding",
                target=target,
                endpoint=endpoint,
                method=str(row.get("method") or ""),
                parameter=parameter,
                tool=str(row.get("source_tool") or ""),
                finding_id=finding_id,
                proof_status=status,
                completed=completed,
                evidence_refs=refs,
                verified=status in COMPLETED_FINDING_STATUSES,
                source="findings",
                recorded_at=str(row.get("created_at") or ""),
            )
        )
    return items


def _verification_items(
    rows: Iterable[Mapping[str, Any]], *, default_target: str = ""
) -> list[PriorWorkItem]:
    items: list[PriorWorkItem] = []
    for row in rows:
        status = str(row.get("proof_status") or "")
        evidence = row.get("evidence_refs")
        refs: tuple[str, ...] = ()
        if isinstance(evidence, Sequence) and not isinstance(evidence, str):
            refs = tuple(str(entry) for entry in evidence if str(entry).strip())
        detail = row.get("evidence")
        endpoint = str(row.get("endpoint") or "")
        parameter = str(row.get("parameter") or "")
        method = str(row.get("method") or "")
        if isinstance(detail, Mapping):
            endpoint = endpoint or str(detail.get("endpoint") or detail.get("url") or "")
            parameter = parameter or str(
                detail.get("parameter") or detail.get("param") or ""
            )
            method = method or str(detail.get("method") or "")
        target = _record_target(
            str(row.get("target") or ""), endpoint, default_target=default_target
        )
        items.append(
            PriorWorkItem(
                key=work_key(
                    tool=str(row.get("verifier_id") or ""),
                    target=target,
                    endpoint=endpoint,
                    method=method,
                    parameter=parameter,
                ),
                kind="verification",
                target=target,
                endpoint=endpoint,
                method=method,
                parameter=parameter,
                finding_id=str(row.get("finding_id") or ""),
                proof_status=status,
                completed=status in COMPLETED_PROOF_STATUSES,
                evidence_refs=refs,
                verified=status in COMPLETED_PROOF_STATUSES,
                source="verification_results",
                recorded_at=str(row.get("created_at") or ""),
            )
        )
    return items


def _observation_items(
    rows: Iterable[Mapping[str, Any]], *, default_target: str = ""
) -> list[PriorWorkItem]:
    """Prior observations are context, never proof that work is complete.

    An observation can name an endpoint or parameter without a test having run.
    Marking it ``completed=False`` keeps it visible to the planning path while
    ensuring it can never suppress a legitimate retest.

    Rows carry their own ``source`` so a durable-index entry stays attributable
    to the index rather than being relabelled as a journal event, and the
    index's identity and corroboration count are preserved on the item.
    """
    items: list[PriorWorkItem] = []
    for row in rows:
        payload = row.get("payload") or {}
        if not isinstance(payload, Mapping):
            payload = {}
        kind = str(payload.get("kind") or "")
        value = str(payload.get("value") or "")
        target = _record_target(
            payload.get("target"), value, default_target=default_target
        )
        endpoint = value if kind == "endpoint" else str(payload.get("endpoint") or "")
        parameter = value if kind == "parameter" else ""
        items.append(
            PriorWorkItem(
                key=work_key(
                    tool=str(payload.get("source_tool") or row.get("tool") or ""),
                    target=target or endpoint,
                    endpoint=endpoint,
                    method=str(payload.get("method") or ""),
                    parameter=parameter,
                ),
                kind="observation",
                target=target,
                endpoint=endpoint,
                method=str(payload.get("method") or ""),
                parameter=parameter,
                tool=str(payload.get("source_tool") or row.get("tool") or ""),
                completed=False,
                verified=False,
                source=str(row.get("source") or "continuity_journal"),
                recorded_at=str(row.get("recorded_at") or ""),
                observation_id=str(row.get("observation_id") or ""),
                corroboration=int(row.get("source_count") or 0),
                first_seen_at=str(row.get("first_seen_at") or ""),
            )
        )
    return items


def _action_items(
    rows: Iterable[Mapping[str, Any]], *, default_target: str = ""
) -> list[PriorWorkItem]:
    items: list[PriorWorkItem] = []
    for row in rows:
        payload = row.get("payload") or {}
        arguments = payload.get("arguments") if isinstance(payload, Mapping) else {}
        target = _step_field({"arguments": arguments or {}}, "target", "host")
        endpoint = _step_field({"arguments": arguments or {}}, "endpoint", "url")
        target = _record_target(target, endpoint, default_target=default_target)
        items.append(
            PriorWorkItem(
                key=work_key(
                    tool=str(row.get("tool") or ""),
                    target=target or endpoint,
                    endpoint=endpoint,
                    method=_step_field({"arguments": arguments or {}}, "method"),
                ),
                kind="action",
                target=target,
                endpoint=endpoint,
                tool=str(row.get("tool") or ""),
                completed=True,
                source="continuity_journal",
                recorded_at=str(row.get("recorded_at") or ""),
            )
        )
    return items


def _matches_engagement_target(row: Mapping[str, Any], target: str) -> bool:
    """Whether a durable observation belongs to the target being planned.

    The index is engagement-scoped already, but an engagement can hold
    observations from more than one host (a subdomain, an unrelated pivot). The
    plan for *this* target must not inherit them. A row whose target is not
    host-like carries no host to compare and is attributed to the engagement
    target, exactly as the journal path does.
    """
    if not target:
        return True
    payload = row.get("payload") or {}
    explicit = payload.get("target") if isinstance(payload, Mapping) else ""
    if not _looks_like_host(explicit):
        return True
    return normalize_target(explicit) == normalize_target(target)


def _read_with(
    name: str,
    reader: Callable[[str], Sequence[Mapping[str, Any]]] | None,
    engagement_id: str,
    *,
    required: bool = True,
) -> tuple[list[Mapping[str, Any]], SourceStatus]:
    if reader is None:
        return [], SourceStatus(
            name=name, ok=False, reason="no reader configured", required=required
        )
    try:
        rows = list(reader(engagement_id) or [])
    except StoreUnavailable as exc:
        return [], SourceStatus(
            name=name, ok=False, reason=str(exc), required=required
        )
    except Exception as exc:  # noqa: BLE001 — reported, never swallowed silently
        logger.warning("Pre-gate source %s unavailable: %s", name, exc)
        return [], SourceStatus(
            name=name, ok=False, reason=f"read failed: {exc}", required=required
        )
    return rows, SourceStatus(name=name, ok=True, rows=len(rows), required=required)


# ── default readers ────────────────────────────────────────────────────


def local_findings_db_path() -> str:
    """Where local-mode findings live (same convention as the other stores)."""
    explicit = os.getenv("ARGUS_LOCAL_DB") or os.getenv("ARGUS_PRE_GATE_DB")
    if explicit:
        return explicit
    return str(Path.home() / ".argus" / "assessments" / "assessments.db")


def read_sqlite_findings(engagement_id: str, db_path: str | None = None) -> list[dict]:
    """Read local-mode findings from the existing SQLite schema, read-only.

    Local assessments persist findings in ``SQLiteFindingRepo``'s ``findings``
    table. That table already exists, so the pre-gate can read it instead of
    reporting the findings source as unavailable — no new table, no migration,
    and the connection is opened in SQLite's read-only URI mode so the gate
    still cannot write. A missing database, a missing table or an unreadable
    row set is raised as :class:`StoreUnavailable`, never returned as ``[]``.
    """
    path = db_path or local_findings_db_path()
    if not Path(path).is_file():
        raise StoreUnavailable(
            f"local findings database not found at {path}; historical findings "
            "are unavailable, not empty"
        )
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5.0)
    except sqlite3.Error as exc:
        raise StoreUnavailable(f"could not open local findings database: {exc}") from exc
    try:
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT id, type, title, status, endpoint, source_tool, evidence,
                       created_at
                FROM findings
                WHERE engagement_id = ?
                ORDER BY created_at DESC
                LIMIT 500
                """,
                (engagement_id,),
            ).fetchall()
        except sqlite3.Error as exc:
            raise StoreUnavailable(
                f"local findings table unavailable in {path}: {exc}"
            ) from exc
    finally:
        conn.close()
    findings: list[dict] = []
    for row in rows:
        record = dict(row)
        evidence = record.get("evidence")
        if isinstance(evidence, str):
            try:
                record["evidence"] = json.loads(evidence)
            except json.JSONDecodeError:
                # An unparseable evidence blob is not "no evidence": the finding
                # is kept and treated as having no parseable references, which
                # means it cannot be counted as completed work.
                record["evidence"] = {}
        findings.append(record)
    return findings


def default_findings_reader(engagement_id: str) -> list[dict]:
    """Read findings for one engagement through a read-only cursor."""
    from database.connection import db_cursor, local_mode_active

    if local_mode_active():
        return read_sqlite_findings(engagement_id)
    with db_cursor(commit=False) as cursor:
        cursor.execute(
            """
            SELECT id::text AS id, type, title, status, endpoint, source_tool,
                   evidence, created_at
            FROM findings
            WHERE engagement_id = %s
            ORDER BY created_at DESC
            LIMIT 500
            """,
            (engagement_id,),
        )
        columns = [description[0] for description in cursor.description]
        return [dict(zip(columns, row, strict=False)) for row in cursor.fetchall()]


def read_sqlite_verifications(
    engagement_id: str, db_path: str | None = None
) -> list[dict]:
    """Read verification history from SQLite without writing to the store.

    A missing database or table is an explicit ``StoreUnavailable``: "I could
    not read the history" is not "no verification happened". JSON columns are
    decoded to the PostgreSQL shape so the pre-gate compares equal values.
    """
    path = db_path or _local_verification_db_path()
    if not path or not Path(path).is_file():
        raise StoreUnavailable(
            "local mode has no verification_results table; verification history "
            "is unavailable, not empty"
        )
    try:
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        try:
            exists = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' "
                "AND name='verification_results'"
            ).fetchone()
            if exists is None:
                raise StoreUnavailable(
                    "local mode has no verification_results table; verification "
                    "history is unavailable, not empty"
                )
            rows = conn.execute(
                """SELECT finding_id, target, contract_id, verifier_id, proof_status,
                          evidence_refs, completed, created_at
                   FROM verification_results
                   WHERE engagement_id = ?
                   ORDER BY created_at DESC
                   LIMIT 500""",
                (engagement_id,),
            ).fetchall()
        finally:
            conn.close()
    except StoreUnavailable:
        raise
    except Exception as exc:  # noqa: BLE001 - unreadable is not empty
        raise StoreUnavailable(f"verification history unreadable: {exc}") from exc
    result: list[dict] = []
    for row in rows:
        record = dict(row)
        refs = record.get("evidence_refs")
        if isinstance(refs, str) and refs.strip():
            try:
                record["evidence_refs"] = json.loads(refs)
            except (TypeError, ValueError):
                record["evidence_refs"] = []
        result.append(record)
    return result


def _local_verification_db_path() -> str:
    """Configured local store path, or an empty string when none is set."""
    for name in (
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
    ):
        configured = (os.getenv(name) or "").strip()
        if configured:
            return configured
    return ""


def default_verifications_reader(engagement_id: str) -> list[dict]:
    from database.connection import db_cursor, local_mode_active

    if local_mode_active():
        # Read the production-shaped local table when the run configured one.
        # A missing table remains an explicit unavailable source, never an
        # empty history.
        return read_sqlite_verifications(engagement_id)
    with db_cursor(commit=False) as cursor:
        cursor.execute(
            """
            SELECT finding_id, target, contract_id, verifier_id, proof_status,
                   evidence_refs, completed, created_at
            FROM verification_results
            WHERE engagement_id = %s
            ORDER BY created_at DESC
            LIMIT 500
            """,
            (engagement_id,),
        )
        columns = [description[0] for description in cursor.description]
        return [dict(zip(columns, row, strict=False)) for row in cursor.fetchall()]


def default_observations_reader(engagement_id: str) -> list[dict]:
    """Observation events from the durable continuity journal (read-only)."""
    from agent.continuity_repository import (
        OBSERVATION_RECORDED,
        open_continuity_journal,
    )

    journal = open_continuity_journal()
    try:
        events = journal.events(engagement_id, event_types=[OBSERVATION_RECORDED])
    finally:
        try:
            journal.close()
        except Exception:  # pragma: no cover - best-effort cleanup
            pass
    return [
        {
            "tool": event.tool,
            "payload": dict(event.payload),
            "recorded_at": str(getattr(event, "recorded_at", "") or ""),
        }
        for event in events
    ]


#: Name of the optional durable-observation source on a pre-gate report.
OBSERVATION_INDEX_SOURCE = "observation_index"

#: How many durable index rows one pass inspects. The index bounds the
#: provenance of a row already; this bounds the number of rows.
OBSERVATION_INDEX_LIMIT = 500


def _index_entry_row(entry: Mapping[str, Any]) -> dict:
    """Turn one durable index entry into a pre-gate observation row.

    A stored row that cannot be interpreted (unparseable provenance, no source
    attribution, no identity, no kind and no value) is returned with
    ``unreadable=True`` rather than silently dropped: the consumer counts it, so
    a partly corrupted index is not reported as a clean one. It is never turned
    into an observation.

    Values are scrubbed at this boundary. An observation value can be a URL with
    credentials in the userinfo or a token in the query string, and the row ends
    up in a plan, a report and possibly an audit record.
    """
    identity = str(entry.get("identity") or "").strip()
    provenance = entry.get("provenance")
    if isinstance(provenance, str):
        try:
            provenance = json.loads(provenance or "[]")
        except (json.JSONDecodeError, TypeError):
            provenance = None
    sources = [
        item for item in (provenance or []) if isinstance(item, Mapping)
    ] if isinstance(provenance, (list, tuple)) else []
    if entry.get("provenance_unreadable"):
        sources = []
    kind = str(entry.get("kind") or "").strip()
    value = str(entry.get("value") or "").strip()
    if not identity or not sources or (not kind and not value):
        logger.warning(
            "Pre-gate ignored an unreadable durable observation (%s): it has no "
            "usable identity or provenance",
            identity or "no identity",
        )
        return {"unreadable": True, "observation_id": identity}
    first_tool = str(sources[0].get("source_tool") or "").strip()
    return {
        "tool": first_tool,
        "payload": {
            "kind": kind,
            "value": _scrub_target(value),
            "endpoint": _scrub_target(entry.get("endpoint") or ""),
            "method": str(entry.get("method") or ""),
            "parameter": str(entry.get("parameter") or ""),
            "finding_type": str(entry.get("finding_type") or ""),
            "contract_id": str(entry.get("contract_id") or ""),
            "target": _scrub_target(entry.get("target") or ""),
            "source_tool": first_tool,
        },
        "recorded_at": str(entry.get("last_seen_at") or ""),
        "source": OBSERVATION_INDEX_SOURCE,
        "observation_id": identity,
        "source_count": len(sources),
        "sources": sorted(
            {
                str(item.get("source_tool") or "").strip()
                for item in sources
                if str(item.get("source_tool") or "").strip()
            }
        ),
        "passes": sorted(
            {
                str(item.get("pass_id") or "").strip()
                for item in sources
                if str(item.get("pass_id") or "").strip()
            }
        ),
        "first_seen_at": str(entry.get("first_seen_at") or ""),
    }


def default_observation_index_reader(engagement_id: str) -> list[dict]:
    """Durable observations from the shared :class:`ObservationIndex`.

    This is the durable counterpart of :func:`default_observations_reader` and
    the missing production consumer of ``ObservationIndex.entries``. The
    continuity journal remains the canonical observation record; this reader
    adds the projection only the index can answer:

    * observations written by a **different process** — notably every finding
      emitted by ``orchestrator_pkg.scan``, which records an index row and
      appends no journal event, so the journal-only path never saw it;
    * cross-tool / cross-pass **corroboration** for one observation identity,
      with ``first_seen_at``/``last_seen_at`` and the contributing tools.

    The connection is opened read-only, so a planning pass cannot create the
    index schema or mutate a row. A missing, unreadable or corrupt index raises
    :class:`StoreUnavailable` — durability context that could not be read is
    reported as unavailable, never as "no observations exist".
    """
    from agent.observation_index import (
        default_local_observation_path,
        get_observation_index,
    )

    try:
        location = default_local_observation_path()
    except Exception:  # noqa: BLE001 - the path hint is diagnostic only
        location = "the configured index"
    index = None
    try:
        index = get_observation_index(read_only=True)
        entries = index.entries(engagement_id, limit=OBSERVATION_INDEX_LIMIT)
    except Exception as exc:  # noqa: BLE001 — reported as unavailable, not empty
        raise StoreUnavailable(
            f"durable observation index at {location} could not be read ({exc}); "
            "observation context is unavailable, not empty"
        ) from exc
    finally:
        if index is not None:
            try:
                index.close()
            except Exception:  # pragma: no cover - best-effort cleanup
                pass
    return [_index_entry_row(entry) for entry in entries or []]


def default_actions_reader(engagement_id: str) -> list[dict]:
    """Completed actions from the durable continuity journal (read-only).

    The journal instance is uncached and closed here: reading prior work must
    not change which journal a running worker resolves.
    """
    from agent.continuity_repository import TOOL_COMPLETED, open_continuity_journal

    journal = open_continuity_journal()
    try:
        events = journal.events(engagement_id, event_types=[TOOL_COMPLETED])
    finally:
        try:
            journal.close()
        except Exception:  # pragma: no cover - best-effort cleanup
            pass
    return [
        {
            "tool": event.tool,
            "payload": dict(event.payload),
            "recorded_at": str(getattr(event, "recorded_at", "") or ""),
        }
        for event in events
    ]


# ── report ──────────────────────────────────────────────────────────────


@dataclass
class PreGateReport:
    """The result of one read-only pre-gate pass."""

    engagement_id: str
    target: str
    objective: str
    authorized: bool
    authorization_reason: str
    scope_source: str
    scope_reference: dict = field(default_factory=dict)
    sources: list[SourceStatus] = field(default_factory=list)
    prior_work: list[PriorWorkItem] = field(default_factory=list)
    decisions: list[DuplicateDecision] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    #: What the durable observation index contributed: corroboration counts and
    #: the tools/passes that observed this engagement's target. Counts and
    #: identifiers only — never an observation value. Empty when the reader is
    #: disabled; ``available: False`` when it exists but could not be read.
    observation_context: dict = field(default_factory=dict)

    @property
    def read_only(self) -> bool:
        return True

    @property
    def duplicates(self) -> list[DuplicateDecision]:
        return [decision for decision in self.decisions if decision.duplicate]

    @property
    def unavailable_sources(self) -> list[SourceStatus]:
        """Required sources that could not be read.

        These are the ones whose absence weakens the duplicate-work verdict.
        An unreadable *optional* source is reported by
        :attr:`degraded_sources` and by ``observation_context`` instead: it
        costs corroboration context, not history.
        """
        return [source for source in self.sources if not source.ok and source.required]

    @property
    def degraded_sources(self) -> list[SourceStatus]:
        """Optional sources that could not be read (declared, not pretended)."""
        return [
            source for source in self.sources if not source.ok and not source.required
        ]

    @property
    def inspection_complete(self) -> bool:
        """Whether every *required* historical source could actually be read.

        ``False`` means the report is a partial view. It is never evidence that
        no findings, verifications or completed work exist. Optional sources
        (the durable observation index) are excluded: they add corroboration
        context, they are not where completed work is recorded, and an optional
        failure must not relabel a clean duplicate-work verdict as uncertain.
        """
        return all(source.ok for source in self.sources if source.required)

    @property
    def proposed_plan(self) -> list[dict]:
        """The proposed steps with duplicate ones marked, never dropped silently."""
        plan = []
        for decision in self.decisions:
            entry = decision.step.to_dict()
            entry["admitted"] = not decision.duplicate
            entry["duplicate_of"] = (
                decision.existing.finding_id if decision.existing else ""
            )
            entry["history_complete"] = decision.history_complete
            entry["reason"] = decision.reason
            plan.append(entry)
        return plan

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "target": self.target,
            "objective": self.objective,
            "read_only": True,
            "active_testing_performed": False,
            "authorized": self.authorized,
            "authorization_reason": self.authorization_reason,
            "scope_source": self.scope_source,
            "scope_reference": dict(self.scope_reference),
            "sources": [source.to_dict() for source in self.sources],
            "inspection_complete": self.inspection_complete,
            "unavailable_sources": [
                source.to_dict() for source in self.unavailable_sources
            ],
            "degraded_sources": [
                source.to_dict() for source in self.degraded_sources
            ],
            "prior_work_count": len(self.prior_work),
            "duplicate_count": len(self.duplicates),
            "observation_context": dict(self.observation_context),
            "duplicates": [decision.to_dict() for decision in self.duplicates],
            "proposed_plan": self.proposed_plan,
            "problems": list(self.problems),
        }


# ── evaluation outcome (P-I: a failed evaluation is not an empty one) ───

#: What one pre-gate evaluation did. These describe whether the *evaluation*
#: happened, not whether the engagement may execute: the permission answer is
#: :attr:`PreGateReport.authorized`, which the gate copies from the scope
#: authority. Keeping the two apart is what lets an operator tell "the policy
#: says no" from "we could not find out".
PRE_GATE_EVALUATED = "evaluated"
PRE_GATE_DENIED = "denied"
PRE_GATE_INCOMPLETE = "incomplete"
PRE_GATE_FAILED = "failed"

#: Every status a record may carry.
PRE_GATE_STATUSES: frozenset[str] = frozenset(
    {PRE_GATE_EVALUATED, PRE_GATE_DENIED, PRE_GATE_INCOMPLETE, PRE_GATE_FAILED}
)

#: Statuses that mean "the gate could not establish a clean picture".
PRE_GATE_DEGRADED_STATUSES: frozenset[str] = frozenset(
    {PRE_GATE_INCOMPLETE, PRE_GATE_FAILED}
)

#: Exception categories an operator can act on. A category names *why* the
#: evaluation failed; it never implies permission.
PRE_GATE_CATEGORY_STORE = "store_unavailable"
PRE_GATE_CATEGORY_TIMEOUT = "timeout"
PRE_GATE_CATEGORY_UNEXPECTED = "unexpected_error"
PRE_GATE_CATEGORY_UNUSABLE = "unusable_result"
PRE_GATE_CATEGORY_UNAVAILABLE_SOURCE = "unavailable_source"

#: Longest diagnostic kept on a record. The same cap the policy audit rows use.
PRE_GATE_DETAIL_LIMIT = 400


def _scrub_detail(text: Any, limit: int = PRE_GATE_DETAIL_LIMIT) -> str:
    """Safe diagnostic text: no credential, no query string, bounded length.

    Delegates to the two existing scrubbers rather than adding a third:
    :func:`utils.logging_utils.redact_string` for credentials and
    :func:`source_map.urls.redact_text_urls` for URLs embedded in free text
    (query strings frequently carry tokens).

    The one thing added here is the *separated* CLI flag form (``--password X``),
    which a free-text scan cannot see because it only recognises ``password=X``.
    The flag vocabulary comes from the existing argument redactor rather than a
    second list, and that redactor itself is unchanged: this is the record's own
    scrubber, applied before anything is stored.
    """
    from source_map.urls import redact_text_urls
    from utils.logging_utils import redact_string

    cleaned = _redact_flag_pairs(redact_string(redact_text_urls(str(text or ""))))
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 1] + "\u2026"
    return cleaned


def _redact_flag_pairs(text: str) -> str:
    """Redact the value of ``--flag value`` for the known sensitive flags."""
    from utils.logging_utils import REDACTED, SENSITIVE_ARGUMENT_FLAGS

    if not text:
        return text
    alternation = "|".join(
        re.escape(flag)
        for flag in sorted(
            SENSITIVE_ARGUMENT_FLAGS, key=len, reverse=True
        )
    )
    pattern = re.compile(
        rf"(?i)({alternation})(\s+)(?!--)([^\s\"']+)"
    )
    return pattern.sub(lambda match: f"{match.group(1)}{match.group(2)}{REDACTED}", text)


def _scrub_target(target: Any) -> str:
    """The target as an audit record may carry it: no credentials, no query."""
    from source_map.urls import url_without_query
    from utils.logging_utils import redact_string

    return redact_string(url_without_query(str(target or "")))


def _category_for(exc: BaseException) -> str:
    """Classify an exception into a category an operator can act on."""
    if isinstance(exc, (StoreUnavailable, sqlite3.Error)):
        return PRE_GATE_CATEGORY_STORE
    if isinstance(exc, TimeoutError):
        return PRE_GATE_CATEGORY_TIMEOUT
    return PRE_GATE_CATEGORY_UNEXPECTED


@dataclass(frozen=True)
class PreGateEvaluation:
    """What one pre-gate evaluation did, in a form a plan and an audit row carry.

    A successful evaluation is recorded the same way as a failed one so the plan
    can say "the history was checked" instead of leaving an absent or empty
    annotation to be read as "nothing was found". Whatever the status, the
    record never carries permission: :attr:`authorized` is copied from the
    report the scope authority produced, and is ``False`` for anything that did
    not produce a report at all.
    """

    engagement_id: str
    operation: str = "run_pre_gate"
    status: str = PRE_GATE_FAILED
    category: str = ""
    detail: str = ""
    target: str = ""
    authorized: bool = False
    reason: str = ""
    inspection_complete: bool = False
    duplicate_count: int = 0
    report_produced: bool = False
    scope_source: str = ""
    recorded_at: str = ""
    #: What the durable observation index contributed (counts and identifiers
    #: only). Carried on the plan and the audit row so "searched the durable
    #: history" is visible instead of being indistinguishable from "the index was
    #: never read". Never permission, and never a finding.
    observation_context: dict = field(default_factory=dict)

    @property
    def status_known(self) -> bool:
        return self.status in PRE_GATE_STATUSES

    @property
    def degraded(self) -> bool:
        """Whether this evaluation is a failure or an uncertainty, not a result."""
        return self.status in PRE_GATE_DEGRADED_STATUSES

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "operation": self.operation,
            "status": self.status,
            "degraded": self.degraded,
            "category": self.category,
            "detail": self.detail,
            "target": self.target,
            "authorized": self.authorized,
            "reason": self.reason,
            "inspection_complete": self.inspection_complete,
            "duplicate_count": self.duplicate_count,
            "report_produced": self.report_produced,
            "scope_source": self.scope_source,
            "recorded_at": self.recorded_at,
            "observation_context": dict(self.observation_context),
        }

    # -- constructors --

    @classmethod
    def failed(
        cls,
        engagement_id: str,
        *,
        operation: str = "run_pre_gate",
        exc: BaseException | None = None,
        detail: str = "",
        category: str = "",
        target: Any = "",
    ) -> PreGateEvaluation:
        """A record for an evaluation that raised or produced nothing usable.

        ``authorized`` stays ``False``: an exception proves nothing about
        permission, so it must never be read as one.
        """
        if exc is not None:
            text = detail or f"{type(exc).__name__}: {exc}"
            resolved_category = category or _category_for(exc)
        else:
            text = detail
            resolved_category = category or PRE_GATE_CATEGORY_UNEXPECTED
        return cls(
            engagement_id=str(engagement_id or ""),
            operation=operation,
            status=PRE_GATE_FAILED,
            category=resolved_category,
            detail=_scrub_detail(text),
            target=_scrub_target(target),
            authorized=False,
            recorded_at=_now(),
        )

    @classmethod
    def from_result(
        cls,
        engagement_id: str,
        result: Any,
        *,
        operation: str = "run_pre_gate",
        target: Any = "",
    ) -> PreGateEvaluation:
        """A record for whatever :func:`run_pre_gate` returned.

        Anything that is not a :class:`PreGateReport` is unusable, which is a
        failure — not a clean pass over an empty history. A report whose sources
        could not all be read is ``incomplete``: the gate ran, but its picture of
        prior work is partial, so its "no duplicates" answer is not trustworthy.
        """
        if not isinstance(result, PreGateReport):
            return cls.failed(
                engagement_id,
                operation=operation,
                category=PRE_GATE_CATEGORY_UNUSABLE,
                detail=(
                    "the pre-gate returned "
                    f"{type(result).__name__}, not a report"
                ),
                target=target,
            )

        complete = result.inspection_complete
        if complete:
            status = PRE_GATE_EVALUATED if result.authorized else PRE_GATE_DENIED
            category = ""
            detail = ""
        else:
            status = PRE_GATE_INCOMPLETE
            category = PRE_GATE_CATEGORY_UNAVAILABLE_SOURCE
            detail = "; ".join(result.problems) or "one or more sources were unavailable"
        return cls(
            engagement_id=str(engagement_id or ""),
            operation=operation,
            status=status,
            category=category,
            detail=_scrub_detail(detail),
            target=_scrub_target(result.target or target),
            authorized=bool(result.authorized),
            reason=_scrub_detail(result.authorization_reason, limit=200),
            inspection_complete=complete,
            duplicate_count=len(result.duplicates),
            report_produced=True,
            scope_source=str(result.scope_source or ""),
            recorded_at=_now(),
            observation_context=dict(result.observation_context or {}),
        )


#: Audit event types for a degraded evaluation. A *denial* is not here: it is a
#: verdict the scope authority already records, and calling it an evaluation
#: failure would erase the distinction this record exists to preserve.
AUDIT_EVENT_PRE_GATE_FAILED = "pre_gate.evaluation_failed"
AUDIT_EVENT_PRE_GATE_INCOMPLETE = "pre_gate.evaluation_incomplete"


def record_pre_gate_evaluation(
    engagement_id: str,
    evaluation: PreGateEvaluation,
    *,
    enforcement_point: str = "runtime.pre_gate.run_pre_gate",
) -> bool:
    """Write a failed or uncertain pre-gate evaluation to the ``audit_log`` table.

    Reuses the audit trail the engagement-policy and retention paths already
    write to, so a degradation appears next to the denials an operator reads.
    Only degraded outcomes are written: a successful evaluation and a policy
    denial are visible on the report, and duplicating every clean pass into the
    audit table would bury the rows that matter.

    Best-effort by contract — a failed audit write is logged and returns
    ``False``; it never changes the planning outcome and never re-raises. In
    local mode the engagement exists only in the local SQLite database, so there
    is no ``audit_log`` row to write and the plan entry plus the warning log are
    the record.
    """
    if not engagement_id or not isinstance(evaluation, PreGateEvaluation):
        return False
    message = (
        f"pre-gate {evaluation.status} ({evaluation.category or 'unknown'}): "
        f"{evaluation.detail or evaluation.reason or 'no detail'}"
    )[:500]
    if not evaluation.degraded:
        return False
    try:
        import uuid

        from database.connection import db_cursor, local_mode_active

        if local_mode_active() or not os.getenv("DATABASE_URL"):
            logger.warning(
                "pre-gate %s for %s: %s",
                evaluation.status,
                engagement_id[:8],
                evaluation.detail or evaluation.reason,
            )
            return False
        try:
            uuid.UUID(str(engagement_id))
        except (ValueError, AttributeError, TypeError):
            logger.warning(
                "pre-gate %s for %s: %s",
                evaluation.status,
                str(engagement_id)[:8],
                evaluation.detail or evaluation.reason,
            )
            return False
        payload = evaluation.to_dict()
        payload["enforcement_point"] = enforcement_point
        event_type = (
            AUDIT_EVENT_PRE_GATE_FAILED
            if evaluation.status == PRE_GATE_FAILED
            else AUDIT_EVENT_PRE_GATE_INCOMPLETE
        )
        with db_cursor() as cursor:
            cursor.execute(
                "INSERT INTO audit_log (engagement_id, event_type, message, metadata) "
                "VALUES (%s, %s, %s, %s::jsonb)",
                (engagement_id, event_type, message, json.dumps(payload)),
            )
        return True
    except Exception as exc:  # noqa: BLE001 - auditing must not change the outcome
        logger.warning(
            "could not record the pre-gate %s for %s: %s",
            evaluation.status,
            str(engagement_id)[:8],
            exc,
        )
        return False


def _now() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).isoformat()


class ReadOnlyPreGate:
    """One deterministic, side-effect-free pass before new active work."""

    def __init__(
        self,
        *,
        findings_reader: Callable[[str], Sequence[Mapping[str, Any]]] | None = None,
        verifications_reader: Callable[[str], Sequence[Mapping[str, Any]]] | None = None,
        actions_reader: Callable[[str], Sequence[Mapping[str, Any]]] | None = None,
        observations_reader: Callable[[str], Sequence[Mapping[str, Any]]] | None = None,
        observation_index_reader: (
            Callable[[str], Sequence[Mapping[str, Any]]] | None
        ) = None,
        scope_resolver: Callable[[str], Any] | None = None,
    ) -> None:
        self._findings_reader = findings_reader or default_findings_reader
        self._verifications_reader = (
            verifications_reader or default_verifications_reader
        )
        self._actions_reader = actions_reader or default_actions_reader
        self._observations_reader = observations_reader or default_observations_reader
        self._observation_index_reader = (
            observation_index_reader or default_observation_index_reader
        )
        self._scope_resolver = scope_resolver

    # -- scope --

    def _resolve_scope(self, engagement_id: str) -> tuple[Any, str]:
        resolver = self._scope_resolver
        if resolver is None:
            from tools.effective_scope import resolve_effective_scope

            resolver = resolve_effective_scope
        try:
            return resolver(engagement_id), ""
        except Exception as exc:  # noqa: BLE001 — reported, and it denies
            logger.warning("Pre-gate scope resolution failed: %s", exc)
            return None, f"scope resolution failed: {exc}"

    # -- pass --

    def run(
        self,
        engagement_id: str,
        *,
        target: str = "",
        objective: str = "",
        proposed_steps: Iterable[Mapping[str, Any]] = (),
    ) -> PreGateReport:
        engagement_id = str(engagement_id or "").strip()
        if not engagement_id:
            raise ValueError("pre-gate requires an engagement id")

        scope, scope_error = self._resolve_scope(engagement_id)
        authorized = bool(getattr(scope, "authorized", False)) and not scope_error
        reason = scope_error or getattr(scope, "error", "") or ""
        if not reason:
            reason = "authorized" if authorized else "not authorized"
        scope_reference = (
            dict(scope.reference()) if hasattr(scope, "reference") else {}
        )

        sources: list[SourceStatus] = []
        problems: list[str] = []
        prior: list[PriorWorkItem] = []

        finding_rows, status = _read_with(
            "findings", self._findings_reader, engagement_id
        )
        sources.append(status)
        prior.extend(_finding_items(finding_rows, default_target=target))

        verification_rows, status = _read_with(
            "verification_results", self._verifications_reader, engagement_id
        )
        sources.append(status)
        prior.extend(
            _verification_items(verification_rows, default_target=target)
        )

        action_rows, status = _read_with(
            "continuity_journal", self._actions_reader, engagement_id
        )
        sources.append(status)
        prior.extend(_action_items(action_rows, default_target=target))

        observation_rows, status = _read_with(
            "continuity_observations", self._observations_reader, engagement_id
        )
        sources.append(status)
        prior.extend(_observation_items(observation_rows, default_target=target))

        # Phase 11 / P-C: the durable index is read as *optional enrichment*.
        # It is the only view of observations written by a previous process that
        # never entered this engagement's journal (every scan-emitted finding),
        # and the only view that carries cross-tool corroboration. It never
        # contributes completed work, so it cannot make a step a duplicate, and
        # an unreadable index degrades observation context without turning a
        # clean duplicate-work verdict into an uncertain one.
        index_rows, index_status = _read_with(
            OBSERVATION_INDEX_SOURCE,
            self._observation_index_reader,
            engagement_id,
            required=False,
        )
        sources.append(index_status)
        readable_index_rows = [row for row in index_rows if not row.get("unreadable")]
        dropped = len(index_rows) - len(readable_index_rows)
        scoped_index_rows = [
            row for row in readable_index_rows if _matches_engagement_target(row, target)
        ]
        out_of_scope = len(readable_index_rows) - len(scoped_index_rows)
        index_items = _observation_items(scoped_index_rows, default_target=target)
        # The journal is the canonical observation record, so an identity it
        # already supplied is not repeated: the index adds corroboration, it does
        # not add a second row for the same observation.
        known_keys = {item.key for item in prior if item.kind == "observation"}
        index_items = [item for item in index_items if item.key not in known_keys]
        prior.extend(index_items)

        observation_context = {
            "available": index_status.ok,
            "durable_observations": len(index_items),
            "corroborated": sum(1 for item in index_items if item.corroboration >= 2),
            "sources": sorted(
                {tool for row in scoped_index_rows for tool in row.get("sources") or []}
            ),
            "passes": len(
                {name for row in scoped_index_rows for name in row.get("passes") or []}
            ),
            "out_of_scope": out_of_scope,
            "dropped": dropped,
            "reason": "" if index_status.ok else index_status.reason,
        }

        # Only required sources make the duplicate-work inspection incomplete.
        # The durable index is reported on ``sources`` and
        # ``observation_context``; it is not a store where completed work lives.
        for source in sources:
            if not source.ok and source.required:
                problems.append(f"{source.name} unavailable: {source.reason}")

        steps = to_proposed_steps(proposed_steps, default_target=target)
        unavailable = [source for source in sources if not source.ok and source.required]
        decisions = DuplicateWorkGate(
            prior,
            history_complete=not unavailable,
            unavailable_reason="; ".join(
                f"{source.name}: {source.reason}" for source in unavailable
            ),
        ).check_all(steps)

        return PreGateReport(
            engagement_id=engagement_id,
            target=target,
            objective=objective,
            authorized=authorized,
            authorization_reason=reason,
            scope_source=str(getattr(scope, "source", "") or ""),
            scope_reference=scope_reference,
            sources=sources,
            prior_work=prior,
            decisions=decisions,
            problems=problems,
            observation_context=observation_context,
        )


def run_pre_gate(
    engagement_id: str,
    *,
    target: str = "",
    objective: str = "",
    proposed_steps: Iterable[Mapping[str, Any]] = (),
    gate: ReadOnlyPreGate | None = None,
) -> PreGateReport:
    """Module-level convenience wrapper used by the MCP and CLI surfaces."""
    return (gate or ReadOnlyPreGate()).run(
        engagement_id,
        target=target,
        objective=objective,
        proposed_steps=proposed_steps,
    )


def digest_report(report: PreGateReport) -> str:
    """Stable digest of the report, so a caller can cite what the gate saw."""
    payload = repr(
        (
            report.engagement_id,
            report.authorized,
            [tuple(sorted(source.to_dict().items())) for source in report.sources],
            [decision.step.key for decision in report.decisions],
        )
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
