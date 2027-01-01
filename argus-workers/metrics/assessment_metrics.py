"""Read-only assessment metrics for one engagement (Phase 5 v1).

The contract is ``docs/architecture/phase-5-metrics.md``. Every value here comes
from rows Argus already persists:

* ``verification_results`` — the only record of a verification attempt;
* ``findings`` — one row per finding;
* ``tool_metrics`` — one row per recorded tool execution;
* ``engagement_budget_usage`` — one cumulative row per engagement.

What this module deliberately does not do:

* it writes nothing, caches nothing and starts no thread, job or event stream;
* it never turns a missing row into ``0``: an unavailable metric carries a
  reason, and a report that cannot be computed is itself unavailable;
* it counts ``verified`` only for a ``reproduced`` attempt that names its
  contract and verifier, even though migration 048 enforces that with a CHECK;
* it counts ``verified`` only for persisted ``reproduced`` attempts:
  ``VerificationAgent``, the HTTP probe pass, ``argus verify``, local
  auto-verification, the MCP ``finding_verifier`` wrapper and the TypeScript
  browser verifier submission path all write ``verification_results`` through
  the canonical persistence contract. A verification whose persistence failed
  carries no row id, so it stays a claim and is never folded into verified.

``findings.status`` is reported separately (``status_counts``,
``claims_without_attempt``, ``unverified_rejected_claims``). This module never
rewrites a finding: a row's recorded status and its evidence-based category are
two different facts, and a report must not make them agree by editing one.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from database.connection import db_cursor, local_mode_active
from database.graph_identity import AssetIdentityError, normalize_hostname

logger = logging.getLogger(__name__)

#: Scope label of the verified count. The report must carry it next to the
#: number, or a reader assumes the count covers every verification Argus ran.
AGENT_PATH_SCOPE = "agent_path"
AGENT_PATH_NOTE = (
    "Counts verification_results written by VerificationAgent._persist_result, "
    "the TypeScript browser verifier submission path (verification_record) and "
    "the canonical HTTP verifier persistence path shared by `argus verify`, local "
    "auto-verification and the MCP finding_verifier wrapper."
)

REASON_LOCAL_MODE = "local_mode_has_no_verification_results"  # kept for API compatibility
REASON_ENGAGEMENT_MISSING = "engagement_id_missing"
REASON_ENGAGEMENT_NOT_UUID = "engagement_id_not_uuid"
REASON_ENGAGEMENT_NOT_FOUND = "engagement_not_found"
REASON_NOT_COMPUTED = "not_computed"

REPRODUCED = "reproduced"
NOT_REPRODUCED = "not_reproduced"
INCONCLUSIVE = "inconclusive"
BLOCKED = "blocked"
UNSUPPORTED = "unsupported"
SUSPECTED = "suspected"

#: Statuses that assert proof, and therefore require provenance to be counted.
PROVEN_STATUSES = frozenset({"CONFIRMED", "VERIFIED"})

#: Work that v1 cannot measure, with the reason, surfaced in the report so a
#: consumer does not read a missing field as a zero or as an oversight.
DEFERRED_METRICS = (
    "duplicate_finding_rate: the unique key merges duplicates at write; only "
    "the surviving row is stored, so the merged attempts cannot be counted",
    "per_pass_metrics: no assessment-pass identity exists; `phase` is reused "
    "on resume and timestamps cannot separate two workers",
    "per_finding_tokens: no row links a token to a finding; the ledger is "
    "engagement-scoped",
)

_DECISIONS_SQL = """
    SELECT phase,
           COALESCE(llm_provider, 'unknown') AS provider,
           COALESCE(llm_model, 'unknown') AS model,
           COUNT(*) AS decisions,
           COALESCE(SUM(input_tokens), 0) AS input_tokens,
           COALESCE(SUM(output_tokens), 0) AS output_tokens,
           COALESCE(SUM(cost_usd), 0) AS cost_usd
    FROM agent_decisions
    WHERE engagement_id = %s
    GROUP BY phase, provider, model
    ORDER BY phase, provider, model
"""

_ENGAGEMENT_SQL = """
    SELECT started_at, completed_at
    FROM engagements
    WHERE id = %s::uuid
"""

_FINDINGS_SQL = """
    SELECT id::text, endpoint, status
    FROM findings
    WHERE engagement_id = %s::uuid
"""

_ATTEMPTS_SQL = """
    SELECT finding_id, proof_status, contract_id, contract_version,
           verifier_id, verifier_version, created_at
    FROM verification_results
    WHERE engagement_id = %s
"""

_TOOLS_SQL = """
    SELECT tool_name, COUNT(*) AS executions,
           COUNT(*) FILTER (WHERE success) AS successes
    FROM tool_metrics
    WHERE engagement_id = %s::uuid
    GROUP BY tool_name
    ORDER BY executions DESC, tool_name ASC
"""

_UNSCOPED_TOOLS_SQL = """
    SELECT COUNT(*)
    FROM tool_metrics
    WHERE engagement_id IS NULL
      AND created_at >= %s
      AND (%s::timestamptz IS NULL OR created_at <= %s::timestamptz)
"""

_BUDGET_SQL = """
    SELECT llm_calls, llm_fallbacks, llm_failures, llm_malformed,
           input_tokens, output_tokens, cost_usd, cost_known
    FROM engagement_budget_usage
    WHERE engagement_id = %s::uuid
"""


@dataclass(frozen=True)
class MetricValue:
    """One metric, with the reason it is missing when it is missing.

    A value of ``None`` always means unavailable: no caller may read it as zero,
    and ``available``/``reason`` make that explicit for a report renderer.
    """

    value: float | int | None
    unit: str = "count"
    available: bool = True
    complete: bool = True
    reason: str = ""
    label: str = ""
    numerator: int | None = None
    denominator: int | None = None

    @classmethod
    def unavailable(cls, reason: str, *, label: str = "") -> MetricValue:
        """Return an unavailable metric that says why."""
        return cls(
            value=None,
            available=False,
            complete=False,
            reason=reason,
            label=label,
        )


@dataclass(frozen=True)
class FindingPartition:
    """The four mutually exclusive categories, plus visibility counters.

    ``verified + rejected + not_measured + suspected == total`` whenever the
    partition is available. The counters never move a finding between categories:
    they report what the categories cannot show.
    """

    available: bool = True
    reason: str = ""
    verified: int | None = None
    rejected: int | None = None
    not_measured: int | None = None
    suspected: int | None = None
    total: int | None = None
    claims_without_attempt: int | None = None
    unverified_rejected_claims: int | None = None
    rejected_with_other_attempts: int | None = None
    orphan_attempts: int | None = None
    invalid_reproduced_attempts: int | None = None
    status_counts: dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class AttemptMix:
    """Recorded attempts by proof status, with shares of the attempt total."""

    available: bool = True
    reason: str = ""
    counts: dict[str, int] = field(default_factory=dict)
    total: int = 0

    def share(self, status: str) -> float | None:
        """Return the share of attempts with *status*, or None if unmeasured."""
        if not self.available or self.total <= 0:
            return None
        return self.counts.get(status, 0) / self.total


@dataclass(frozen=True)
class SurfaceCounts:
    """Findings on one normalized host, and how many of them are verified."""

    host: str
    total: int
    verified: int


@dataclass(frozen=True)
class Surfaces:
    """Per-surface counts, or why they are unavailable."""

    rows: tuple[SurfaceCounts, ...] = ()
    available: bool = True
    reason: str = ""


@dataclass(frozen=True)
class ToolSuccess:
    """Recorded executions of one tool, and how many succeeded."""

    tool_name: str
    executions: int
    successes: int

    @property
    def success_rate(self) -> float | None:
        """Successes over executions; None when nothing was recorded."""
        if self.executions <= 0:
            return None
        return self.successes / self.executions


@dataclass(frozen=True)
class ToolHealth:
    """Per-tool success, or why it is unavailable.

    ``unscoped`` counts rows with a NULL ``engagement_id`` inside this
    engagement's execution window. They cannot be attributed to the engagement,
    so they are a pipeline-visibility counter — never part of a rate.
    """

    rows: tuple[ToolSuccess, ...] = ()
    available: bool = True
    reason: str = ""
    unscoped: MetricValue = field(
        default_factory=lambda: MetricValue.unavailable(
            REASON_NOT_COMPUTED, label="unscoped_tool_metric_rows"
        )
    )


@dataclass(frozen=True)
class ProviderModelBreakdown:
    """Provider/model/phase attribution from agent decisions.

    Legacy rows have NULL provider/model and are grouped as ``unknown``; that
    is an honest label, not a claim about the model that ran.
    """

    available: bool = False
    reason: str = ""
    rows: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class AssessmentMetrics:
    """The v1 report: persisted, engagement-scoped and honest about scope."""

    engagement_id: str
    available: bool
    reason: str = ""
    findings: FindingPartition = field(
        default_factory=lambda: FindingPartition(
            available=False, reason=REASON_NOT_COMPUTED
        )
    )
    verification_scope: str = AGENT_PATH_SCOPE
    verification_scope_note: str = AGENT_PATH_NOTE
    validation_success_rate: MetricValue = field(
        default_factory=lambda: MetricValue.unavailable(
            REASON_NOT_COMPUTED, label="attempt_level_validation_success_rate"
        )
    )
    attempt_mix: AttemptMix = field(
        default_factory=lambda: AttemptMix(available=False, reason=REASON_NOT_COMPUTED)
    )
    surfaces: Surfaces = field(
        default_factory=lambda: Surfaces(available=False, reason=REASON_NOT_COMPUTED)
    )
    tools: ToolHealth = field(
        default_factory=lambda: ToolHealth(available=False, reason=REASON_NOT_COMPUTED)
    )
    tokens: MetricValue = field(
        default_factory=lambda: MetricValue.unavailable(
            REASON_NOT_COMPUTED, label="engagement_tokens"
        )
    )
    cost_usd: MetricValue = field(
        default_factory=lambda: MetricValue.unavailable(
            REASON_NOT_COMPUTED, label="engagement_cost_usd"
        )
    )
    fallback_rate: MetricValue = field(
        default_factory=lambda: MetricValue.unavailable(
            REASON_NOT_COMPUTED, label="llm_fallback_rate"
        )
    )
    tokens_per_verified_finding: MetricValue = field(
        default_factory=lambda: MetricValue.unavailable(
            REASON_NOT_COMPUTED,
            label="aggregate_engagement_tokens_per_verified_finding",
        )
    )
    time_to_first_verified_seconds: MetricValue = field(
        default_factory=lambda: MetricValue.unavailable(
            REASON_NOT_COMPUTED, label="engagement_time_to_first_verified"
        )
    )
    unscoped_tool_metric_rows: MetricValue = field(
        default_factory=lambda: MetricValue.unavailable(
            REASON_NOT_COMPUTED, label="unscoped_tool_metric_rows"
        )
    )
    provider_model: ProviderModelBreakdown = field(
        default_factory=lambda: ProviderModelBreakdown(
            available=False, reason=REASON_NOT_COMPUTED
        )
    )
    unsupported_metrics: tuple[str, ...] = DEFERRED_METRICS


def _as_utc(value: Any) -> datetime | None:
    """Return *value* as an aware UTC datetime, or None when unparseable."""
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _has_provenance(
    contract_id: Any, contract_version: Any, verifier_id: Any, verifier_version: Any
) -> bool:
    """Whether a reproduced attempt names the contract and verifier that ran."""
    return all(
        str(value or "").strip()
        for value in (contract_id, contract_version, verifier_id, verifier_version)
    )


def _surface(endpoint: Any) -> str:
    """Return the normalized host of *endpoint*, or ``unparsed``.

    The hostname is the surface, not the asset identity: ``endpoint`` is free
    text written by scanners, so this is a grouping by name, not a join to
    ``assets``.
    """
    text = str(endpoint or "").strip()
    if not text:
        return "unparsed"
    if "://" not in text and not text.startswith("//"):
        text = f"//{text}"
    parsed = urlparse(text)
    host = parsed.hostname or ""
    if not host:
        return "unparsed"
    try:
        return normalize_hostname(host)
    except AssetIdentityError:
        return "unparsed"


def _unavailable(engagement_id: str, reason: str) -> AssessmentMetrics:
    """Return a report in which every field is explicitly unavailable."""
    return AssessmentMetrics(
        engagement_id=engagement_id,
        available=False,
        reason=reason,
        findings=FindingPartition(available=False, reason=reason),
        validation_success_rate=MetricValue.unavailable(
            reason, label="attempt_level_validation_success_rate"
        ),
        attempt_mix=AttemptMix(available=False, reason=reason),
        surfaces=Surfaces(available=False, reason=reason),
        tools=ToolHealth(available=False, reason=reason),
        tokens=MetricValue.unavailable(reason, label="engagement_tokens"),
        cost_usd=MetricValue.unavailable(reason, label="engagement_cost_usd"),
        fallback_rate=MetricValue.unavailable(reason, label="llm_fallback_rate"),
        tokens_per_verified_finding=MetricValue.unavailable(
            reason, label="aggregate_engagement_tokens_per_verified_finding"
        ),
        time_to_first_verified_seconds=MetricValue.unavailable(
            reason, label="engagement_time_to_first_verified"
        ),
        unscoped_tool_metric_rows=MetricValue.unavailable(
            reason, label="unscoped_tool_metric_rows"
        ),
        provider_model=ProviderModelBreakdown(available=False, reason=reason),
    )


def compute_assessment_metrics(
    engagement_id: str,
    *,
    local_mode: bool | None = None,
    cursor_factory: Callable[..., AbstractContextManager[Any]] = db_cursor,
) -> AssessmentMetrics:
    """Compute the v1 metrics for one engagement from persisted rows.

    Args:
        engagement_id: The engagement to report on. A local (non-UUID) id has no
            PostgreSQL rows, so it returns an unavailable report.
        local_mode: Override for ``local_mode_active()``. These aggregates are
            computed from the PostgreSQL schema (UUID engagement ids), so a
            local SQLite run returns unavailable rather than a zero.
        cursor_factory: Cursor context manager, for tests. Production uses the
            shared pool; nothing here writes.

    Returns:
        An :class:`AssessmentMetrics`. When the report is available, each field
        is either measured or unavailable with its own reason.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return _unavailable("", REASON_ENGAGEMENT_MISSING)
    if local_mode is None:
        local_mode = local_mode_active()
    if local_mode:
        return _unavailable(engagement_id, REASON_LOCAL_MODE)

    from utils.validation import is_uuid

    if not is_uuid(engagement_id):
        return _unavailable(engagement_id, REASON_ENGAGEMENT_NOT_UUID)

    try:
        with cursor_factory(commit=False) as cursor:
            cursor.execute(_ENGAGEMENT_SQL, (engagement_id,))
            engagement = cursor.fetchone()
            if not engagement:
                return _unavailable(engagement_id, REASON_ENGAGEMENT_NOT_FOUND)
            started_at = _as_utc(engagement[0])
            completed_at = _as_utc(engagement[1])

            cursor.execute(_FINDINGS_SQL, (engagement_id,))
            findings = [
                (str(row[0]), str(row[1] or ""), str(row[2] or "").strip().upper())
                for row in cursor.fetchall()
            ]

            cursor.execute(_ATTEMPTS_SQL, (engagement_id,))
            attempts = cursor.fetchall()

            cursor.execute(_TOOLS_SQL, (engagement_id,))
            tool_rows = cursor.fetchall()

            unscoped: MetricValue
            if started_at is None:
                unscoped = MetricValue.unavailable("started_at_missing")
            else:
                cursor.execute(
                    _UNSCOPED_TOOLS_SQL,
                    (started_at, completed_at, completed_at),
                )
                unscoped_count = cursor.fetchone()
                unscoped = MetricValue(
                    value=int(unscoped_count[0]) if unscoped_count else 0,
                    label="unscoped_tool_metric_rows",
                )

            cursor.execute(_BUDGET_SQL, (engagement_id,))
            budget = cursor.fetchone()

            cursor.execute(_DECISIONS_SQL, (engagement_id,))
            decision_rows = cursor.fetchall()
    except Exception as exc:  # noqa: BLE001 - a report must not fail a caller
        logger.warning(
            "Assessment metrics unavailable for engagement %s: %s",
            engagement_id,
            exc,
        )
        return _unavailable(engagement_id, f"database_unavailable: {exc}")

    return _build(
        engagement_id=engagement_id,
        started_at=started_at,
        findings=findings,
        attempts=attempts,
        tool_rows=tool_rows,
        unscoped=unscoped,
        budget=budget,
        decision_rows=decision_rows,
    )


def _build(
    *,
    engagement_id: str,
    started_at: datetime | None,
    findings: list[tuple[str, str, str]],
    attempts: list[tuple[Any, ...]],
    tool_rows: list[tuple[Any, ...]],
    unscoped: MetricValue,
    budget: tuple[Any, ...] | None,
    decision_rows: list[tuple[Any, ...]] | None = None,
) -> AssessmentMetrics:
    """Assemble the report from the engagement-scoped rows already fetched."""
    attempts_by_finding: dict[str, list[dict[str, Any]]] = {}
    mix: dict[str, int] = {}
    invalid_reproduced_attempts = 0
    valid_reproduced_findings: set[str] = set()
    first_verified: datetime | None = None
    validation_counts: dict[str, int] = {}

    for (
        finding_id,
        proof_status,
        contract_id,
        contract_version,
        verifier_id,
        verifier_version,
        created_at,
    ) in attempts:
        status = str(proof_status or "").strip().lower()
        key = str(finding_id or "")
        created = _as_utc(created_at)
        mix[status] = mix.get(status, 0) + 1
        valid = status != REPRODUCED or _has_provenance(
            contract_id, contract_version, verifier_id, verifier_version
        )
        if status == REPRODUCED and not valid:
            # The CHECK forbids this; if a schema change ever lets one in, the
            # reader refuses it instead of counting it as verified.
            invalid_reproduced_attempts += 1
        else:
            validation_counts[status] = validation_counts.get(status, 0) + 1
        attempts_by_finding.setdefault(key, []).append(
            {"status": status, "valid": valid, "created_at": created}
        )
        if status == REPRODUCED and valid and key:
            valid_reproduced_findings.add(key)
            if created is not None and (
                first_verified is None or created < first_verified
            ):
                first_verified = created

    verified = rejected = not_measured = suspected = 0
    claims_without_attempt = 0
    unverified_rejected_claims = 0
    rejected_with_other_attempts = 0
    status_counts: dict[str, int] = {}

    for finding_id, _endpoint, status in findings:
        status_counts[status or "UNKNOWN"] = (
            status_counts.get(status or "UNKNOWN", 0) + 1
        )
        recorded = attempts_by_finding.get(finding_id, [])
        statuses = [attempt["status"] for attempt in recorded]
        valid_reproduction = any(
            attempt["status"] == REPRODUCED and attempt["valid"] for attempt in recorded
        )

        if valid_reproduction:
            verified += 1
        elif statuses and all(item == NOT_REPRODUCED for item in statuses):
            rejected += 1
        elif statuses:
            not_measured += 1
            if NOT_REPRODUCED in statuses:
                rejected_with_other_attempts += 1
        else:
            suspected += 1
            if status in PROVEN_STATUSES:
                claims_without_attempt += 1
            elif status == "REJECTED":
                unverified_rejected_claims += 1

    known_finding_ids = {finding_id for finding_id, _endpoint, _status in findings}
    orphan_attempts = sum(
        len(recorded)
        for finding_id, recorded in attempts_by_finding.items()
        if finding_id not in known_finding_ids
    )

    partition = FindingPartition(
        verified=verified,
        rejected=rejected,
        not_measured=not_measured,
        suspected=suspected,
        total=len(findings),
        claims_without_attempt=claims_without_attempt,
        unverified_rejected_claims=unverified_rejected_claims,
        rejected_with_other_attempts=rejected_with_other_attempts,
        orphan_attempts=orphan_attempts,
        invalid_reproduced_attempts=invalid_reproduced_attempts,
        status_counts=status_counts,
    )

    total_attempts = len(attempts)
    attempt_mix = AttemptMix(
        available=total_attempts > 0,
        reason="" if total_attempts > 0 else "no_attempts",
        counts=mix,
        total=total_attempts,
    )

    reproduced_attempts = validation_counts.get(REPRODUCED, 0)
    negative_attempts = validation_counts.get(NOT_REPRODUCED, 0)
    denominator = reproduced_attempts + negative_attempts
    if denominator == 0:
        validation = MetricValue.unavailable(
            "no_conclusive_attempts",
            label="attempt_level_validation_success_rate",
        )
    else:
        validation = MetricValue(
            value=reproduced_attempts / denominator,
            unit="ratio",
            label="attempt_level_validation_success_rate",
            numerator=reproduced_attempts,
            denominator=denominator,
        )

    surfaces = _surface_counts(findings, valid_reproduced_findings)
    tools = _tool_health(tool_rows, unscoped)
    budget_metrics = _budget_metrics(budget, verified)
    time_metric = _time_to_first_verified(started_at, first_verified)
    provider_model = _provider_model_breakdown(decision_rows or [])

    return AssessmentMetrics(
        engagement_id=engagement_id,
        available=True,
        findings=partition,
        validation_success_rate=validation,
        attempt_mix=attempt_mix,
        surfaces=surfaces,
        tools=tools,
        tokens=budget_metrics["tokens"],
        cost_usd=budget_metrics["cost_usd"],
        fallback_rate=budget_metrics["fallback_rate"],
        tokens_per_verified_finding=budget_metrics["tokens_per_verified_finding"],
        time_to_first_verified_seconds=time_metric,
        unscoped_tool_metric_rows=unscoped,
        provider_model=provider_model,
    )


def _provider_model_breakdown(
    rows: list[tuple[Any, ...]],
) -> ProviderModelBreakdown:
    """Group persisted decisions by phase/provider/model."""
    if not rows:
        return ProviderModelBreakdown(
            available=False, reason="no_agent_decisions"
        )
    entries = []
    for phase, provider, model, decisions, input_tokens, output_tokens, cost in rows:
        entries.append(
            {
                "phase": str(phase or ""),
                "provider": str(provider or "unknown"),
                "model": str(model or "unknown"),
                "decisions": int(decisions or 0),
                "input_tokens": int(input_tokens or 0),
                "output_tokens": int(output_tokens or 0),
                "cost_usd": float(cost or 0),
            }
        )
    return ProviderModelBreakdown(available=True, rows=tuple(entries))


def _surface_counts(
    findings: list[tuple[str, str, str]], verified_ids: set[str]
) -> Surfaces:
    """Group findings by normalized host; never drop an endpoint."""
    totals: dict[str, list[int]] = {}
    for finding_id, endpoint, _status in findings:
        host = _surface(endpoint)
        entry = totals.setdefault(host, [0, 0])
        entry[0] += 1
        if finding_id in verified_ids:
            entry[1] += 1
    rows = tuple(
        SurfaceCounts(host=host, total=entry[0], verified=entry[1])
        for host, entry in sorted(
            totals.items(), key=lambda item: (-item[1][0], item[0])
        )
    )
    return Surfaces(rows=rows)


def _tool_health(tool_rows: list[tuple[Any, ...]], unscoped: MetricValue) -> ToolHealth:
    """Build per-tool success from the recorded executions."""
    rows = tuple(
        ToolSuccess(
            tool_name=str(row[0] or ""),
            executions=int(row[1] or 0),
            successes=int(row[2] or 0),
        )
        for row in tool_rows
    )
    if not rows:
        return ToolHealth(
            available=False,
            reason="no_tool_metric_rows",
            unscoped=unscoped,
        )
    return ToolHealth(rows=rows, unscoped=unscoped)


def _budget_metrics(
    budget: tuple[Any, ...] | None, verified: int
) -> dict[str, MetricValue]:
    """Turn the engagement's cumulative budget row into metrics.

    ``llm_calls`` counts every recorded call, including failed and fallback
    calls, so it is the fallback-rate denominator. ``llm_failures`` includes
    every fallback and ``llm_malformed`` is a subset of ``llm_fallbacks``;
    neither is exposed as its own metric, so a reader cannot add either one to
    a fallback count.

    ``cost_known = False`` means at least one call had no known price: the cost
    is then a lower bound (``complete=False``), never exact.
    """
    if budget is None:
        return {
            "tokens": MetricValue.unavailable(
                "no_budget_row", label="engagement_tokens"
            ),
            "cost_usd": MetricValue.unavailable(
                "no_budget_row", label="engagement_cost_usd"
            ),
            "fallback_rate": MetricValue.unavailable(
                "no_budget_row", label="llm_fallback_rate"
            ),
            "tokens_per_verified_finding": MetricValue.unavailable(
                "no_budget_row",
                label="aggregate_engagement_tokens_per_verified_finding",
            ),
        }

    llm_calls = int(budget[0] or 0)
    llm_fallbacks = int(budget[1] or 0)
    input_tokens = int(budget[4] or 0)
    output_tokens = int(budget[5] or 0)
    cost = float(budget[6] or 0)
    cost_known = bool(budget[7])

    total_tokens = input_tokens + output_tokens
    tokens = MetricValue(
        value=total_tokens,
        unit="tokens",
        label="engagement_tokens",
    )
    cost_metric = MetricValue(
        value=cost,
        unit="usd",
        complete=cost_known,
        reason="" if cost_known else "cost_unknown_lower_bound",
        label="engagement_cost_usd",
    )
    if llm_calls <= 0:
        fallback_rate = MetricValue.unavailable(
            "no_llm_calls", label="llm_fallback_rate"
        )
    else:
        fallback_rate = MetricValue(
            value=llm_fallbacks / llm_calls,
            unit="ratio",
            numerator=llm_fallbacks,
            denominator=llm_calls,
            label="llm_fallback_rate",
        )
    if verified <= 0:
        per_finding = MetricValue.unavailable(
            "no_verified_findings",
            label="aggregate_engagement_tokens_per_verified_finding",
        )
    else:
        per_finding = MetricValue(
            value=total_tokens / verified,
            unit="tokens_per_finding",
            numerator=total_tokens,
            denominator=verified,
            label="aggregate_engagement_tokens_per_verified_finding",
        )
    return {
        "tokens": tokens,
        "cost_usd": cost_metric,
        "fallback_rate": fallback_rate,
        "tokens_per_verified_finding": per_finding,
    }


def _time_to_first_verified(
    started_at: datetime | None, first_verified: datetime | None
) -> MetricValue:
    """Engagement-level time from execution start to the first verified attempt."""
    label = "engagement_time_to_first_verified"
    if started_at is None:
        return MetricValue.unavailable("started_at_missing", label=label)
    if first_verified is None:
        return MetricValue.unavailable("no_verified_finding", label=label)
    seconds = (first_verified - started_at).total_seconds()
    if seconds < 0:
        # `created_at` is the row insert time; a clock ahead of the engagement
        # start would otherwise report a negative duration as a measurement.
        return MetricValue.unavailable(
            "inconsistent_clock: "
            f"started_at={started_at.isoformat()} "
            f"verified_at={first_verified.isoformat()}",
            label=label,
        )
    return MetricValue(value=round(seconds, 3), unit="seconds", label=label)
