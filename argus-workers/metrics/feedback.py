"""P3.1 — persist runtime metrics and feed them back into orchestration.

The feedback loop uses the existing atomic counters in ``metrics.counters``
(PostgreSQL in server mode, SQLite in local mode). It does not introduce a
second telemetry store. Metrics are advice only:

* a plan can have its task priorities adjusted, but phases, tools, arguments,
  dependencies and policy/scope checks are unchanged;
* retry, replanning, tool selection, concurrency and stopping advice never
  grant authorization, waive evidence requirements or override a budget;
* if the counter backend is unavailable, the feedback object records the error
  and returns neutral advice instead of breaking engagement execution.

Recording is best-effort by default so a metrics outage cannot fail a scan;
callers that need to observe storage errors can pass ``strict=True``.
"""

from __future__ import annotations

import copy
import logging
from dataclasses import dataclass, field
from typing import Any

from metrics.counters import (
    CounterIdentifierError,
    MetricPersistenceError,
    get_counter,
    increment_counter,
)

logger = logging.getLogger(__name__)

# Counter names. Kept public so dashboards and tests do not duplicate strings.
TASK_TOTAL = "argus.task.total"
TASK_SUCCESS = "argus.task.success"
TASK_FAILURE = "argus.task.failure"
TASK_SKIPPED = "argus.task.skipped"
TASK_UNAUTHORIZED = "argus.task.unauthorized"
TASK_DURATION_MS = "argus.task.duration_ms"
FINDING_RECORDED = "argus.finding.recorded"
EVIDENCE_RECORDED = "argus.evidence.recorded"
VERIFICATION_TOTAL = "argus.verification.total"
VERIFICATION_VERIFIED = "argus.verification.verified"
VERIFICATION_REJECTED = "argus.verification.rejected"
VERIFICATION_INCONCLUSIVE = "argus.verification.inconclusive"
REPLAN_TOTAL = "argus.replan.total"
RETRY_TOTAL = "argus.retry.total"
WORKER_FAILURE = "argus.worker.failure"
CHECKPOINT_FAILURE = "argus.checkpoint.failure"
CONTEXT_COMPACTION = "argus.context.compaction"
CONTEXT_TOKENS_BEFORE = "argus.context.tokens_before"
CONTEXT_TOKENS_AFTER = "argus.context.tokens_after"
PROVIDER_CALLS = "argus.provider.calls"
PROVIDER_FAILURES = "argus.provider.failures"
PROVIDER_INPUT_TOKENS = "argus.provider.input_tokens"
PROVIDER_OUTPUT_TOKENS = "argus.provider.output_tokens"
PROVIDER_COST_MICROS = "argus.provider.cost_micros"
PROVIDER_LATENCY_MS = "argus.provider.latency_ms"
RECOVERY_SUCCESS = "argus.recovery.success"
RECOVERY_FAILURE = "argus.recovery.failure"
ENGAGEMENT_COMPLETED = "argus.engagement.completed"

_SUCCESS = frozenset({"completed", "success", "success_empty", "ok", "done"})
_SKIPPED = frozenset({"skipped", "not_installed", "unavailable", "tool_unavailable"})
_UNAUTHORIZED = frozenset({"unauthorized", "denied", "forbidden", "scope_error"})


def _normalise(value: Any) -> str:
    raw = getattr(value, "value", value)
    return str(raw or "").strip().lower()


def _non_negative_int(value: Any) -> int:
    try:
        amount = int(value or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, amount)


@dataclass(frozen=True)
class ToolMetrics:
    """Persisted execution counters for one tool, optionally per engagement."""

    tool_name: str
    executions: int = 0
    successes: int = 0
    failures: int = 0
    skipped: int = 0
    unauthorized: int = 0
    duration_ms: int = 0
    findings: int = 0
    evidence: int = 0
    available: bool = True
    reason: str = ""

    @property
    def success_rate(self) -> float | None:
        if not self.available or self.executions <= 0:
            return None
        return self.successes / self.executions

    @property
    def failure_rate(self) -> float | None:
        if not self.available or self.executions <= 0:
            return None
        return (self.executions - self.successes) / self.executions

    @property
    def avg_duration_ms(self) -> float | None:
        if not self.available or self.executions <= 0:
            return None
        return self.duration_ms / self.executions


@dataclass(frozen=True)
class ReplanAdvice:
    """Whether metrics suggest a bounded verification-driven replan."""

    recommended: bool
    reason: str
    hard_limit_reached: bool = False
    failure_rate: float | None = None
    unverified_attempts: int = 0


@dataclass(frozen=True)
class StoppingAdvice:
    """Advice for an execution loop; never an authorization or evidence waiver."""

    recommend_stop: bool
    reason: str
    hard_stop: bool = False
    recommend_replan: bool = False


@dataclass
class MetricsFeedback:
    """Record runtime outcomes and turn counters into bounded planning advice."""

    backend: str = "auto"
    db_path: str | None = None
    strict: bool = False
    last_error: str = ""
    error_count: int = 0
    _unavailable: bool = field(default=False, init=False, repr=False)

    # ── Persistence helpers ─────────────────────────────────────────

    def _tags(self, engagement_id: str = "", **extra: Any) -> dict[str, Any]:
        tags: dict[str, Any] = {}
        if engagement_id:
            tags["engagement_id"] = str(engagement_id)
        for key, value in extra.items():
            if value is not None and value != "":
                tags[key] = value
        return tags

    def _inc(
        self,
        name: str,
        amount: int = 1,
        *,
        engagement_id: str = "",
        **extra: Any,
    ) -> int | None:
        delta = _non_negative_int(amount)
        if delta <= 0:
            return 0
        try:
            return increment_counter(
                name,
                delta,
                tags=self._tags(engagement_id, **extra),
                backend=self.backend,  # type: ignore[arg-type]
                db_path=self.db_path,
            )
        except (CounterIdentifierError, MetricPersistenceError) as exc:
            self.last_error = str(exc)
            self.error_count += 1
            self._unavailable = True
            logger.warning("metrics feedback could not record %s: %s", name, exc)
            if self.strict:
                raise
            return None

    def _read(self, name: str, *, engagement_id: str = "", **extra: Any) -> int | None:
        try:
            return get_counter(
                name,
                tags=self._tags(engagement_id, **extra),
                backend=self.backend,  # type: ignore[arg-type]
                db_path=self.db_path,
            )
        except (CounterIdentifierError, MetricPersistenceError) as exc:
            self.last_error = str(exc)
            self.error_count += 1
            self._unavailable = True
            logger.warning("metrics feedback could not read %s: %s", name, exc)
            return None

    # ── Recording ───────────────────────────────────────────────────

    def record_task_outcome(
        self,
        engagement_id: str,
        tool_name: str,
        status: Any,
        *,
        duration_s: float = 0.0,
        findings: int = 0,
        evidence: int = 0,
    ) -> None:
        """Record one attempted task using atomic per-tool and overall counters."""
        if not tool_name:
            return
        normalized = _normalise(status)
        tool_tags = {"tool": str(tool_name)}
        self._inc(TASK_TOTAL, 1, engagement_id=engagement_id)
        self._inc(TASK_TOTAL, 1, engagement_id=engagement_id, **tool_tags)
        bucket = TASK_FAILURE
        if normalized in _SUCCESS:
            bucket = TASK_SUCCESS
        elif normalized in _SKIPPED:
            bucket = TASK_SKIPPED
        elif normalized in _UNAUTHORIZED:
            bucket = TASK_UNAUTHORIZED
        self._inc(bucket, 1, engagement_id=engagement_id)
        self._inc(bucket, 1, engagement_id=engagement_id, **tool_tags)
        try:
            duration_ms = max(0, int(round(float(duration_s or 0.0) * 1000)))
        except (TypeError, ValueError):
            duration_ms = 0
        if duration_ms:
            self._inc(TASK_DURATION_MS, duration_ms, engagement_id=engagement_id)
            self._inc(
                TASK_DURATION_MS,
                duration_ms,
                engagement_id=engagement_id,
                **tool_tags,
            )
        if findings:
            self._inc(FINDING_RECORDED, findings, engagement_id=engagement_id)
            self._inc(
                FINDING_RECORDED,
                findings,
                engagement_id=engagement_id,
                **tool_tags,
            )
        if evidence:
            self._inc(EVIDENCE_RECORDED, evidence, engagement_id=engagement_id)
            self._inc(
                EVIDENCE_RECORDED,
                evidence,
                engagement_id=engagement_id,
                **tool_tags,
            )

    def record_verification(self, engagement_id: str, outcome: Any) -> None:
        """Record a verification verdict without changing its status."""
        normalized = _normalise(outcome)
        self._inc(VERIFICATION_TOTAL, 1, engagement_id=engagement_id)
        if normalized in {"verified", "reproduced", "confirmed", "success"}:
            bucket = VERIFICATION_VERIFIED
        elif normalized in {"rejected", "not_reproduced", "not reproduced", "failed"}:
            bucket = VERIFICATION_REJECTED
        else:
            bucket = VERIFICATION_INCONCLUSIVE
        self._inc(bucket, 1, engagement_id=engagement_id)

    def record_replan(self, engagement_id: str, count: int = 1) -> None:
        self._inc(REPLAN_TOTAL, count, engagement_id=engagement_id)

    def record_retry(self, engagement_id: str, count: int = 1) -> None:
        self._inc(RETRY_TOTAL, count, engagement_id=engagement_id)

    def record_worker_failure(self, engagement_id: str, count: int = 1) -> None:
        self._inc(WORKER_FAILURE, count, engagement_id=engagement_id)

    def record_checkpoint_failure(self, engagement_id: str, count: int = 1) -> None:
        self._inc(CHECKPOINT_FAILURE, count, engagement_id=engagement_id)

    def record_context_compaction(
        self,
        engagement_id: str,
        *,
        tokens_before: int = 0,
        tokens_after: int = 0,
    ) -> None:
        self._inc(CONTEXT_COMPACTION, 1, engagement_id=engagement_id)
        self._inc(
            CONTEXT_TOKENS_BEFORE,
            tokens_before,
            engagement_id=engagement_id,
        )
        self._inc(
            CONTEXT_TOKENS_AFTER,
            tokens_after,
            engagement_id=engagement_id,
        )

    def record_provider_call(
        self,
        engagement_id: str,
        provider: str,
        model: str,
        *,
        success: bool = True,
        input_tokens: int = 0,
        output_tokens: int = 0,
        cost_usd: float = 0.0,
        latency_ms: float = 0.0,
    ) -> None:
        tags = {
            "provider": str(provider or "unknown"),
            "model": str(model or "unknown"),
        }
        micros = _non_negative_int(round(float(cost_usd or 0.0) * 1_000_000))
        latency = _non_negative_int(round(float(latency_ms or 0.0)))
        totals = (
            (PROVIDER_CALLS, 1),
            (PROVIDER_INPUT_TOKENS, _non_negative_int(input_tokens)),
            (PROVIDER_OUTPUT_TOKENS, _non_negative_int(output_tokens)),
            (PROVIDER_COST_MICROS, micros),
            (PROVIDER_LATENCY_MS, latency),
        )
        for name, amount in totals:
            self._inc(name, amount, engagement_id=engagement_id)
            self._inc(name, amount, engagement_id=engagement_id, **tags)
        if not success:
            self._inc(PROVIDER_FAILURES, 1, engagement_id=engagement_id)
            self._inc(PROVIDER_FAILURES, 1, engagement_id=engagement_id, **tags)

    def record_recovery(self, engagement_id: str, *, success: bool) -> None:
        bucket = RECOVERY_SUCCESS if success else RECOVERY_FAILURE
        self._inc(bucket, 1, engagement_id=engagement_id)

    def record_engagement_completed(self, engagement_id: str, count: int = 1) -> None:
        self._inc(ENGAGEMENT_COMPLETED, count, engagement_id=engagement_id)

    # ── Reads ───────────────────────────────────────────────────────

    def tool_metrics(self, engagement_id: str, tool_name: str) -> ToolMetrics:
        """Read persisted per-tool counters, marking unavailable reads explicitly."""
        tags = {"tool": str(tool_name)}
        values = {
            "executions": self._read(TASK_TOTAL, engagement_id=engagement_id, **tags),
            "successes": self._read(TASK_SUCCESS, engagement_id=engagement_id, **tags),
            "failures": self._read(TASK_FAILURE, engagement_id=engagement_id, **tags),
            "skipped": self._read(TASK_SKIPPED, engagement_id=engagement_id, **tags),
            "unauthorized": self._read(
                TASK_UNAUTHORIZED, engagement_id=engagement_id, **tags
            ),
            "duration_ms": self._read(
                TASK_DURATION_MS, engagement_id=engagement_id, **tags
            ),
            "findings": self._read(FINDING_RECORDED, engagement_id=engagement_id, **tags),
            "evidence": self._read(EVIDENCE_RECORDED, engagement_id=engagement_id, **tags),
        }
        missing = [name for name, value in values.items() if value is None]
        if missing:
            return ToolMetrics(
                tool_name=str(tool_name),
                available=False,
                reason=f"metrics_unavailable:{','.join(sorted(missing))}",
            )
        return ToolMetrics(tool_name=str(tool_name), **values)

    def overall_failure_rate(self, engagement_id: str) -> tuple[float | None, int]:
        total = self._read(TASK_TOTAL, engagement_id=engagement_id)
        successes = self._read(TASK_SUCCESS, engagement_id=engagement_id)
        if total is None or successes is None or total <= 0:
            return None, total or 0
        return (total - successes) / total, total

    # ── Planning advice ─────────────────────────────────────────────

    def _tool_score(self, stats: ToolMetrics) -> float:
        """Higher is better; unknown metrics stay neutral (0.5).

        Success is Laplacian-smoothed (add one success and one failure) so a
        single lucky call cannot outrank a tool with a longer success record.
        """
        if not stats.available or stats.executions <= 0:
            return 0.5
        smoothed = (stats.successes + 1) / (stats.executions + 2)
        latency_penalty = min((stats.avg_duration_ms or 0.0) / 30_000.0, 0.5)
        score = smoothed - latency_penalty
        if smoothed < 0.5:
            score -= 1.0
        return score

    def prioritize_plan(self, plan: Any, engagement_id: str) -> Any:
        """Reprioritize tasks inside each phase without changing their meaning.

        Only ``ToolTask.priority`` changes. Phases, tools, arguments,
        dependencies, required flags and objective ids stay identical, and no
        tool is removed. If metrics cannot be read, the plan is returned
        unchanged.
        """
        if plan is None or not hasattr(plan, "phases"):
            return plan
        any_available = False
        for phase in plan.phases:
            tasks = list(getattr(phase, "tools", []) or [])
            if len(tasks) < 2:
                continue
            stats_by_tool: dict[str, ToolMetrics] = {}
            for task in tasks:
                name = str(getattr(task, "tool_name", ""))
                if name and name not in stats_by_tool:
                    stats_by_tool[name] = self.tool_metrics(engagement_id, name)
            if any(s.available for s in stats_by_tool.values()):
                any_available = True
            else:
                continue
            indexed = list(enumerate(tasks))
            indexed.sort(
                key=lambda item: (float(getattr(item[1], "priority", 0) or 0), item[0])
            )
            indexed.sort(
                key=lambda item: -self._tool_score(
                    stats_by_tool.get(str(getattr(item[1], "tool_name", "")))
                    or ToolMetrics(tool_name="", available=False)
                )
            )
            for position, (_, task) in enumerate(indexed):
                task.priority = position + 1
        if not any_available and self._unavailable:
            return plan
        return plan

    def choose_tool(
        self,
        candidates: list[str] | tuple[str, ...],
        engagement_id: str,
        *,
        min_samples: int = 2,
        min_success_rate: float = 0.5,
        avoid_unauthorized: bool = True,
    ) -> str | None:
        """Pick the best candidate tool from persisted success and latency."""
        if not candidates:
            return None
        best_name: str | None = None
        best_score = float("-inf")
        for candidate in candidates:
            stats = self.tool_metrics(engagement_id, candidate)
            if (
                avoid_unauthorized
                and stats.available
                and stats.unauthorized > 0
                and stats.successes == 0
            ):
                continue
            if (
                stats.available
                and stats.executions >= min_samples
                and (stats.success_rate or 0.0) < min_success_rate
            ):
                continue
            score = self._tool_score(stats)
            if score > best_score:
                best_name, best_score = candidate, score
        return best_name

    def should_retry(
        self,
        engagement_id: str,
        tool_name: str,
        *,
        attempt: int,
        max_retries: int = 2,
        min_samples: int = 2,
        min_success_rate: float = 0.5,
    ) -> bool:
        """Bound retries using max attempts and observed tool success.

        ``attempt`` is the number of retries already performed. Policy/scope
        denial is never retried here; callers must check authorization first.
        """
        if max_retries < 0 or attempt >= max_retries:
            return False
        stats = self.tool_metrics(engagement_id, tool_name)
        low_success = (
            stats.available
            and stats.executions >= min_samples
            and (stats.success_rate or 0.0) < min_success_rate
        )
        return not low_success

    def replan_advice(
        self,
        engagement_id: str,
        *,
        verification_failures: int | None = None,
        replans_used: int = 0,
        max_replans: int = 3,
        min_failures: int = 2,
        failure_rate_threshold: float = 0.5,
    ) -> ReplanAdvice:
        """Suggest a bounded replan after repeat unverified outcomes.

        The caller (for example P2.3's controller) still owns verification
        classification, plan revision and policy checks.
        """
        if replans_used >= max(0, int(max_replans)):
            return ReplanAdvice(
                recommended=False,
                reason="replan_limit_reached",
                hard_limit_reached=True,
            )
        total = self._read(VERIFICATION_TOTAL, engagement_id=engagement_id)
        verified = self._read(VERIFICATION_VERIFIED, engagement_id=engagement_id)
        if total is None or verified is None:
            return ReplanAdvice(recommended=False, reason="metrics_unavailable")
        unverified = max(0, total - verified)
        failures = unverified if verification_failures is None else max(
            0, _non_negative_int(verification_failures)
        )
        rate = (unverified / total) if total > 0 else None
        if failures < min_failures:
            return ReplanAdvice(
                recommended=False,
                reason="insufficient_verification_failures",
                failure_rate=rate,
                unverified_attempts=unverified,
            )
        if rate is None or rate < failure_rate_threshold:
            return ReplanAdvice(
                recommended=False,
                reason="failure_rate_below_threshold",
                failure_rate=rate,
                unverified_attempts=unverified,
            )
        return ReplanAdvice(
            recommended=True,
            reason="repeat_unverified_outcomes",
            failure_rate=rate,
            unverified_attempts=unverified,
        )

    def concurrency_limit(
        self,
        engagement_id: str,
        tool_name: str,
        *,
        baseline: int = 4,
        min_limit: int = 1,
        min_samples: int = 2,
        slow_avg_ms: float = 10_000.0,
    ) -> int:
        """Return a bounded concurrency hint for one tool."""
        baseline = max(1, int(baseline))
        min_limit = max(1, min(baseline, int(min_limit)))
        stats = self.tool_metrics(engagement_id, tool_name)
        if not stats.available or stats.executions < min_samples:
            return baseline
        if (stats.success_rate or 0.0) < 0.5:
            return max(min_limit, baseline // 2)
        if (stats.avg_duration_ms or 0.0) > slow_avg_ms:
            return max(min_limit, baseline // 2)
        return baseline

    def stopping_advice(
        self,
        engagement_id: str,
        *,
        completed_objectives: int,
        total_objectives: int,
        budget_remaining: float | int | None = None,
        executed_tasks: int | None = None,
        min_failure_samples: int = 5,
        failure_rate_stop_threshold: float = 0.9,
    ) -> StoppingAdvice:
        """Advise whether the loop should stop; never waive objectives."""
        if budget_remaining is not None and budget_remaining <= 0:
            return StoppingAdvice(
                recommend_stop=True,
                reason="budget_exhausted",
                hard_stop=True,
            )
        total_obj = max(0, _non_negative_int(total_objectives))
        done_obj = max(0, _non_negative_int(completed_objectives))
        if total_obj == 0:
            return StoppingAdvice(
                recommend_stop=False,
                reason="objectives_unknown",
            )
        if done_obj >= total_obj:
            return StoppingAdvice(
                recommend_stop=True,
                reason="objectives_complete",
            )
        rate, overall_total = self.overall_failure_rate(engagement_id)
        sample = overall_total if executed_tasks is None else max(
            0, _non_negative_int(executed_tasks)
        )
        if (
            rate is not None
            and sample >= min_failure_samples
            and rate >= failure_rate_stop_threshold
        ):
            return StoppingAdvice(
                recommend_stop=False,
                reason="high_failure_rate_requires_replan",
                recommend_replan=True,
            )
        return StoppingAdvice(
            recommend_stop=False,
            reason="objectives_outstanding",
        )

    def snapshot(self, engagement_id: str, tools: list[str] | tuple[str, ...] = ()) -> dict[str, Any]:
        """Read counters and tool stats, marking unavailable data explicitly."""
        names = (
            TASK_TOTAL,
            TASK_SUCCESS,
            TASK_FAILURE,
            TASK_SKIPPED,
            TASK_UNAUTHORIZED,
            FINDING_RECORDED,
            EVIDENCE_RECORDED,
            VERIFICATION_TOTAL,
            VERIFICATION_VERIFIED,
            VERIFICATION_REJECTED,
            VERIFICATION_INCONCLUSIVE,
            REPLAN_TOTAL,
            RETRY_TOTAL,
            WORKER_FAILURE,
            CHECKPOINT_FAILURE,
            CONTEXT_COMPACTION,
            CONTEXT_TOKENS_BEFORE,
            CONTEXT_TOKENS_AFTER,
            PROVIDER_CALLS,
            PROVIDER_FAILURES,
            PROVIDER_INPUT_TOKENS,
            PROVIDER_OUTPUT_TOKENS,
            PROVIDER_COST_MICROS,
            PROVIDER_LATENCY_MS,
            RECOVERY_SUCCESS,
            RECOVERY_FAILURE,
            ENGAGEMENT_COMPLETED,
        )
        counters: dict[str, int | None] = {}
        for name in names:
            counters[name] = self._read(name, engagement_id=engagement_id)
        available = all(value is not None for value in counters.values())
        tool_rows = {
            name: self.tool_metrics(engagement_id, name) for name in tools
        }
        return {
            "available": available and all(row.available for row in tool_rows.values()),
            "reason": "" if available else "metrics_unavailable",
            "counters": counters,
            "tools": tool_rows,
            "error_count": self.error_count,
        }

    def clone_plan(self, plan: Any) -> Any:
        """Copy a plan when a caller wants feedback decisions without mutation."""
        return copy.deepcopy(plan)


__all__ = [
    "MetricsFeedback",
    "ReplanAdvice",
    "StoppingAdvice",
    "ToolMetrics",
]
