"""The SPEC facade the agent and the CLI use.

Responsibilities:

* **Recall** for an objective, with the current environment and the current
  engagement's policy constraints as read-only inputs. Recall never authorizes:
  it returns procedure knowledge plus a compatibility verdict, and the packet
  it renders says so.
* **Learning** off the primary path. Outcomes are submitted to a bounded queue
  drained by one background worker, so a slow database can never stall an
  assessment. The queue drops (and counts) instead of blocking, the worker
  stops on request, and a submission replayed after a restart is idempotent.
* **Visibility** for the operator: list, show, stats and an explicit recall.

Failure isolation: a SPEC failure (unreadable store, malformed row) is logged
and yields an empty recall or a refused submission. It never raises into the
agent loop, which is why every entry point catches its own errors.
"""

from __future__ import annotations

import logging
import queue
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from spec.learner import LearningDecision, OutcomeSubmission, SpecLearner
from spec.matcher import RecallMatch, RecallQuery, rank_experiences
from spec.models import (
    RECORD_KIND_DIAGNOSTIC,
    RECORD_KIND_EXPERIENCE,
    RECORD_KIND_INTENT,
    EnvironmentProfile,
)
from spec.recall import render_intents, render_recall

logger = logging.getLogger(__name__)

#: Bounded queue size. An assessment that outruns the learner loses some
#: experience, never time.
DEFAULT_QUEUE_SIZE = 32

#: Page size for the full-catalogue provenance audit.
_AUDIT_PAGE_SIZE = 1000


@dataclass
class LearningJob:
    """One queued learning submission with the boundary it belongs to."""

    submission: OutcomeSubmission
    tenant_id: str
    recalled_experience_id: str = ""


@dataclass
class RecallResult:
    """The outcome of one recall, for the agent and for the operator."""

    query: RecallQuery
    matches: list[RecallMatch] = field(default_factory=list)
    packet: str = ""
    reason: str = ""
    #: Operator-stated meanings whose phrase appears in the objective. They are
    #: knowledge, not verification, and never change the applicability verdict.
    intents: list[Any] = field(default_factory=list)

    @property
    def applicable(self) -> list[RecallMatch]:
        return [match for match in self.matches if match.applicable]

    def to_dict(self) -> dict:
        return {
            "objective": self.query.objective,
            "category": self.query.category,
            "reason": self.reason,
            "applicable": len(self.applicable),
            "candidates": [match.to_dict() for match in self.matches],
            "intents": [
                {
                    "phrase": record.intent_phrase or record.objective,
                    "meaning": record.intent_meaning or record.actual_result,
                    "experience_id": record.experience_id,
                }
                for record in self.intents
            ],
            "packet": self.packet,
        }


class SpecService:
    """The one entry point for recall, learning and reporting."""

    def __init__(self, store: Any = None, *, queue_size: int = DEFAULT_QUEUE_SIZE) -> None:
        if store is None:
            from spec.store import get_spec_store

            store = get_spec_store()
        self.store = store
        self.learner = SpecLearner(store)
        self._queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._worker: threading.Thread | None = None
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        # Work-completion signal for drain(): the number of outcomes taken off
        # the queue and not yet learned. Waiting on this (not on the worker
        # thread, which is an endless loop) is what makes drain return as soon
        # as the work is done.
        self._in_flight = 0
        self._queued_by_engagement: dict[str, int] = {}
        self._in_flight_by_engagement: dict[str, int] = {}
        self._activity = threading.Condition()
        self.dropped = 0
        self.failed = 0
        self.learned = 0
        self.last_decisions: list[dict] = []

    # ── recall ─────────────────────────────────────────────────────────

    def recall_for_objective(
        self,
        objective: str,
        *,
        category: str = "",
        environment: EnvironmentProfile | None = None,
        available_tools: list[str] | None = None,
        engagement_id: str = "",
        tenant_id: str = "",
        limit: int = 3,
        max_chars: int | None = None,
    ) -> RecallResult:
        """Recall and rank verified experience for one objective.

        ``engagement_id`` is the boundary: recall reads only experiences
        learned in that engagement (and operator intents recorded there), not
        the tenant's whole catalogue. Cross-engagement reuse belongs to
        Incremental Intelligence. The engagement also supplies its
        already-resolved policy (prohibited method categories). It is never
        used to authorize anything: the execution gate stays authoritative.

        An engagement whose tenant cannot be resolved gets no recall at all
        (fail closed) rather than a global read.
        """
        result = RecallResult(
            query=RecallQuery(
                objective=str(objective or ""),
                category=str(category or ""),
                environment=environment,
                available_tools=list(available_tools or ()),
                limit=limit,
            )
        )
        if not engagement_id:
            result.reason = "no engagement context; cross-engagement recall is refused"
            return result
        if not tenant_id:
            try:
                from spec.tenancy import resolve_engagement_tenant

                tenant_id = resolve_engagement_tenant(engagement_id)
            except Exception as exc:  # noqa: BLE001 - unresolved tenant fails closed
                result.reason = f"the engagement's tenant could not be resolved: {exc}"
                return result

        prohibited = _prohibited_methods(engagement_id)
        query = RecallQuery(
            objective=str(objective or ""),
            category=str(category or ""),
            environment=environment,
            available_tools=list(available_tools or ()),
            prohibited_methods=prohibited,
            limit=limit,
        )
        result.query = query
        try:
            candidates = self.store.query(
                tenant_id,
                category=query.category,
                record_kind=RECORD_KIND_EXPERIENCE,
                states=("verified", "revalidated", "stale"),
                source_engagement_id=engagement_id,
                limit=100,
            )
        except Exception as exc:  # noqa: BLE001 - recall must never break a run
            result.reason = f"SPEC is unavailable: {exc}"
            logger.warning("SPEC recall unavailable: %s", exc)
            return result
        # Defensive read guard: a legacy or manually altered row whose evidence
        # engagement differs from its source engagement is never recalled.
        candidates = [
            record
            for record in candidates
            if record.has_consistent_provenance()
        ]

        matches = rank_experiences(candidates, query)
        result.matches = matches
        result.packet = render_recall(
            matches,
            limit=limit,
            max_chars=max_chars or 6000,
        )
        # The operator's own meaning for the words in the objective. Rendered
        # in its own block and never merged into the experience packet: a stated
        # meaning is not evidence and must not read as one.
        try:
            from spec.intent import match_intents

            result.intents = match_intents(
                tenant_id,
                query.objective,
                engagement_id=engagement_id,
                store=self.store,
            )
        except Exception as exc:  # noqa: BLE001 - recall must never break a run
            logger.debug("SPEC intent recall unavailable: %s", exc)
            result.intents = []
        intent_packet = render_intents(result.intents)
        if intent_packet:
            result.packet = (
                f"{intent_packet}\n\n{result.packet}" if result.packet else intent_packet
            )
        if not matches:
            result.reason = "no stored experience matches this objective"
        elif not result.applicable:
            result.reason = "matching experience exists but none is applicable here"
        else:
            result.reason = f"{len(result.applicable)} applicable experience(s)"
        return result

    # ── learning (background, bounded, cancellable) ────────────────────

    def submit_outcome(
        self,
        submission: OutcomeSubmission,
        *,
        tenant_id: str,
        recalled_experience_id: str = "",
    ) -> bool:
        """Queue one outcome for learning. Returns whether it was accepted.

        ``tenant_id`` is required: a submission without an authoritative tenant
        is refused, exactly like a synchronous one.
        """
        if not tenant_id:
            logger.debug("SPEC refused a submission with no tenant context")
            return False
        if self._stopping.is_set():
            return False
        self._ensure_worker()
        job = LearningJob(
            submission=submission,
            tenant_id=tenant_id,
            recalled_experience_id=recalled_experience_id,
        )
        engagement = str(submission.engagement_id or "")
        with self._activity:
            self._queued_by_engagement[engagement] = (
                self._queued_by_engagement.get(engagement, 0) + 1
            )
        try:
            self._queue.put_nowait(job)
        except queue.Full:
            with self._activity:
                remaining = self._queued_by_engagement.get(engagement, 0) - 1
                if remaining > 0:
                    self._queued_by_engagement[engagement] = remaining
                else:
                    self._queued_by_engagement.pop(engagement, None)
                self._activity.notify_all()
            self.dropped += 1
            logger.info(
                "SPEC learning queue is full; dropped one outcome (%d dropped so far)",
                self.dropped,
            )
            return False
        return True

    def learn_intent(
        self, engagement_id: str, phrase: str, meaning: str
    ) -> dict:
        """Record an operator-stated meaning. Never a procedure and never proof."""
        try:
            from spec.intent import record_intent

            record, created, tenant_id = record_intent(
                engagement_id, phrase, meaning, store=self.store
            )
        except Exception as exc:  # noqa: BLE001 - reported, not raised
            logger.warning("SPEC intent could not be recorded: %s", exc)
            return {"recorded": False, "reason": str(exc)}
        return {
            "recorded": True,
            "relation": "new" if created else "duplicate",
            "experience_id": record.experience_id,
            "tenant_id": tenant_id,
            "record_kind": record.record_kind,
            "phrase": record.intent_phrase or record.objective,
            "meaning": record.intent_meaning or record.actual_result,
            "reason": (
                "recorded" if created else "this intent was already recorded"
            ),
        }

    def learn_now(
        self,
        submission: OutcomeSubmission,
        *,
        tenant_id: str,
        recalled_experience_id: str = "",
    ) -> LearningDecision:
        """Learn synchronously (CLI and tests). Never raises."""
        try:
            decision = self.learner.submit(
                submission,
                tenant_id=tenant_id,
                recalled_experience_id=recalled_experience_id,
            )
        except Exception as exc:  # noqa: BLE001 - failure isolation
            self.failed += 1
            logger.warning("SPEC learning failed: %s", exc)
            decision = LearningDecision(False, f"SPEC learning failed: {exc}")
            self.last_decisions.append(decision.to_dict())
            del self.last_decisions[:-20]
            return decision
        self.learned += 1
        self.last_decisions.append(decision.to_dict())
        del self.last_decisions[:-20]
        return decision

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._worker is not None and self._worker.is_alive():
                return
            self._worker = threading.Thread(
                target=self._drain,
                name="spec-learner",
                daemon=True,
            )
            self._worker.start()

    def _drain(self) -> None:
        while True:
            stopping = self._stopping.is_set()
            try:
                job = self._queue.get(timeout=0.5)
            except queue.Empty:
                if stopping:
                    return
                continue
            engagement = str(job.submission.engagement_id or "")
            with self._activity:
                self._in_flight += 1
                remaining = self._queued_by_engagement.get(engagement, 0) - 1
                if remaining > 0:
                    self._queued_by_engagement[engagement] = remaining
                else:
                    self._queued_by_engagement.pop(engagement, None)
                self._in_flight_by_engagement[engagement] = (
                    self._in_flight_by_engagement.get(engagement, 0) + 1
                )
                self._activity.notify_all()
            try:
                self.learn_now(
                    job.submission,
                    tenant_id=job.tenant_id,
                    recalled_experience_id=job.recalled_experience_id,
                )
            finally:
                self._queue.task_done()
                with self._activity:
                    self._in_flight -= 1
                    remaining = self._in_flight_by_engagement.get(engagement, 0) - 1
                    if remaining > 0:
                        self._in_flight_by_engagement[engagement] = remaining
                    else:
                        self._in_flight_by_engagement.pop(engagement, None)
                    self._activity.notify_all()

    def drain_engagement(self, engagement_id: str, timeout: float = 10.0) -> bool:
        """Wait until this engagement's queued/learning work is finished.

        Draining one engagement's report must not wait for unrelated tenants'
        queued outcomes, which share the same process-wide worker queue.
        """
        engagement = str(engagement_id or "")
        if not engagement:
            return self.drain(timeout=timeout)
        deadline = datetime.now(UTC).timestamp() + timeout
        with self._activity:
            while (
                self._queued_by_engagement.get(engagement, 0)
                or self._in_flight_by_engagement.get(engagement, 0)
            ):
                remaining = deadline - datetime.now(UTC).timestamp()
                if remaining <= 0:
                    return False
                self._activity.wait(timeout=min(remaining, 0.1))
        return True

    def pending_for(self, engagement_id: str) -> int:
        """Queued plus in-flight learning jobs for one engagement."""
        engagement = str(engagement_id or "")
        with self._activity:
            return int(
                self._queued_by_engagement.get(engagement, 0)
                + self._in_flight_by_engagement.get(engagement, 0)
            )

    def drain(self, timeout: float = 10.0) -> bool:
        """Wait until every queued outcome has been learned.

        Returns whether the queue and the in-flight work are empty. It does not
        stop the worker: the worker is a long-lived loop, so waiting for it to
        exit would always burn the full timeout.
        """
        deadline = datetime.now(UTC).timestamp() + timeout
        with self._activity:
            while self._in_flight or not self._queue.empty():
                remaining = deadline - datetime.now(UTC).timestamp()
                if remaining <= 0:
                    return False
                self._activity.wait(timeout=min(remaining, 0.1))
        return self._queue.empty()

    def stop(self, timeout: float = 5.0) -> None:
        """Orderly shutdown: drain what was accepted, then stop the worker.

        Accepted work is not discarded. The worker keeps consuming until the
        queue is empty (bounded by ``timeout``); only work that could not be
        learned within that bound is left, and it is counted as dropped rather
        than silently lost.
        """
        self._ensure_worker()
        drained = self.drain(timeout=timeout)
        if not drained:
            self.dropped += self._queue.qsize()
            logger.warning(
                "SPEC shutdown could not drain %d queued outcome(s) within %.0fs",
                self._queue.qsize(),
                timeout,
            )
        self._stopping.set()
        worker = self._worker
        if worker is not None:
            worker.join(timeout=timeout)
        self._worker = None

    def pending(self) -> int:
        return self._queue.qsize()

    # ── operator visibility ───────────────────────────────────────────

    def list_experiences(
        self,
        tenant_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        kind: str = "",
        state: str = "",
    ) -> list[Any]:
        records = self.store.list_all(tenant_id, limit=limit, offset=offset)
        if kind:
            records = [r for r in records if r.record_kind == kind]
        if state:
            records = [r for r in records if r.state == state]
        return records

    def get_experience(self, tenant_id: str, experience_id: str) -> Any:
        return self.store.get(tenant_id, experience_id)

    def audit_provenance(self, tenant_id: str) -> list[Any]:
        """Return stored rows whose source and evidence engagements disagree.

        Reads ignore such rows at recall and lineage boundaries. This audit
        lets an operator find them in an existing database and quarantine or
        remove them manually. It pages through the whole catalogue so no
        mismatch is hidden behind a row limit.
        """
        if not tenant_id:
            return []
        mismatched: list[Any] = []
        offset = 0
        while True:
            page = self.store.list_all(
                tenant_id, limit=_AUDIT_PAGE_SIZE, offset=offset
            )
            if not page:
                break
            mismatched.extend(
                record
                for record in page
                if not record.has_consistent_provenance()
            )
            if len(page) < _AUDIT_PAGE_SIZE:
                break
            offset += len(page)
        return mismatched

    def audit_dangling_proofs(self, tenant_id: str) -> list[dict[str, Any]]:
        """Return records citing a verification result that cannot back them (F-04).

        A record may name a ``verification_result_id`` that was deleted, belongs
        to another engagement, or contradicts its own contract/proof fields.
        Reads already fail closed at recall, but operators need a complete
        audit and a safe dry-run reconciliation path. Every record that cites a
        proof is checked against the authoritative verification store; records
        without a cited result are not dangling (they are metadata-only and
        already non-reusable).
        """
        if not tenant_id:
            return []
        from spec.verification_authority import (
            load_verification_record,
            validate_record,
        )

        dangling: list[dict[str, Any]] = []
        offset = 0
        while True:
            page = self.store.list_all(
                tenant_id, limit=_AUDIT_PAGE_SIZE, offset=offset
            )
            if not page:
                break
            for record in page:
                result_id = str(record.verification_result_id or "").strip()
                if not result_id:
                    continue
                try:
                    authoritative = load_verification_record(result_id)
                except Exception as exc:  # noqa: BLE001 - unresolved is an audit finding
                    dangling.append(
                        {
                            "experience_id": record.experience_id,
                            "verification_result_id": result_id,
                            "issue": f"verification result unavailable: {exc}",
                        }
                    )
                    continue
                engagement_id = str(
                    record.evidence_engagement_id
                    or record.source_engagement_id
                    or ""
                ).strip()
                error = validate_record(
                    authoritative,
                    engagement_id=engagement_id,
                    finding_id=None,
                    proof_status=record.proof_status,
                    contract_id=record.verification_contract_id,
                    contract_version=record.verification_contract_version,
                    verifier_id=record.verifier_id,
                    verifier_version=record.verifier_version,
                    evidence_refs=list(record.evidence_refs or []),
                    verification_timestamp=record.verified_at,
                )
                if error:
                    dangling.append(
                        {
                            "experience_id": record.experience_id,
                            "verification_result_id": result_id,
                            "issue": error,
                        }
                    )
            if len(page) < _AUDIT_PAGE_SIZE:
                break
            offset += len(page)
        return dangling

    def reconcile_dangling_proofs(
        self, tenant_id: str, *, apply: bool = False
    ) -> list[dict[str, Any]]:
        """Audit dangling proofs, and with ``apply=True`` quarantine them (F-04).

        Dry-run is the default. Applying never deletes a row: it moves the
        record to the non-reusable ``quarantined`` state, clears its
        independent-verification flag and stores the reason, preserving the
        record for operator review. Returns the issues with ``quarantined`` set
        to whether this call changed the row.
        """
        issues = self.audit_dangling_proofs(tenant_id)
        if not apply:
            for issue in issues:
                issue["quarantined"] = False
                issue["dry_run"] = True
            return issues
        for issue in issues:
            record = self.store.get(tenant_id, issue["experience_id"])
            if record is None:
                issue["quarantined"] = False
                issue["dry_run"] = False
                continue
            record.state = "quarantined"
            record.independently_verified = False
            record.error = f"dangling verification proof: {issue['issue']}"
            self.store.update(record)
            issue["quarantined"] = True
            issue["dry_run"] = False
        return issues

    def stats(self, tenant_id: str) -> dict:
        """Aggregate view of one tenant's catalogue."""
        backend_for = getattr(self.store, "backend_for", None)
        stats: dict[str, Any] = {
            "backend": (
                backend_for(tenant_id)
                if callable(backend_for)
                else getattr(self.store, "backend", "unknown")
            ),
            "total": 0,
            "experiences": 0,
            "diagnostics": 0,
            "intents": 0,
            "reusable": 0,
            "by_state": {},
            "by_category": {},
            "verified_environments": 0,
            "queue_pending": self.pending(),
            "queue_dropped": self.dropped,
            "queue_failed": self.failed,
            "learned_this_process": self.learned,
        }
        try:
            records = self.store.list_all(tenant_id, limit=10000)
        except Exception as exc:  # noqa: BLE001 - reported, not raised
            stats["error"] = str(exc)
            return stats
        stats["total"] = len(records)
        for record in records:
            if record.record_kind == RECORD_KIND_DIAGNOSTIC:
                stats["diagnostics"] += 1
            elif record.record_kind == RECORD_KIND_INTENT:
                stats["intents"] += 1
            else:
                stats["experiences"] += 1
            if record.is_reusable:
                stats["reusable"] += 1
            stats["by_state"][record.state] = stats["by_state"].get(record.state, 0) + 1
            if record.category:
                stats["by_category"][record.category] = (
                    stats["by_category"].get(record.category, 0) + 1
                )
            stats["verified_environments"] = max(
                stats["verified_environments"], int(record.verified_environment_count)
            )
        return stats


def _prohibited_methods(engagement_id: str) -> tuple[str, ...]:
    """The current engagement's prohibited method categories, read-only.

    An unreadable policy yields an empty tuple here on purpose: recall is not an
    enforcement point, so it must not become one by denying everything when the
    authority is unavailable. Execution is still gated by the real policy check.
    """
    try:
        from runtime.engagement_policy import resolve_engagement_policy

        resolved = resolve_engagement_policy(engagement_id)
        if resolved.invalid or resolved.unavailable:
            return ()
        return tuple(resolved.policy.prohibited_methods)
    except Exception:  # noqa: BLE001 - best-effort constraint
        return ()


#: The feature flag that turns SPEC on. On by default in code; a deployment
#: can disable it with ``ARGUS_FF_SPEC_SELF_LEARNING=0``. It is read in exactly
#: one place (``attach_spec``) so every production construction path honours
#: the same switch.
SPEC_FEATURE_FLAG = "SPEC_SELF_LEARNING"


def spec_enabled() -> bool:
    """Whether SPEC is enabled in this process (never raises)."""
    try:
        from feature_flags import is_enabled

        return bool(is_enabled(SPEC_FEATURE_FLAG, default=True))
    except Exception:  # noqa: BLE001 - a broken flag read is "off", not "on"
        logger.debug("SPEC feature flag could not be read; treating SPEC as off")
        return False


def attach_spec(agent: Any) -> Any:
    """Attach the configured SPEC service to *agent*, once.

    This is the one construction path every production ``ReActAgent`` site uses
    (the MCP planning agents, the replan fallback and the phase-complete
    analyser, plus ``AgentRuntime``), so the feature flag cannot activate SPEC
    on one path and not another.

    Returns the agent unchanged. When the flag is off nothing is constructed
    and no service is attached, so there is no recall or learning side effect.
    A failure to initialise SPEC is logged and leaves the agent without it:
    experience is an optimisation and must never weaken tool authorization or
    the engagement policy.
    """
    if agent is None:
        return agent
    if getattr(agent, "spec_service", None) is None and spec_enabled():
        try:
            agent.spec_service = get_spec_service()
        except Exception as exc:  # noqa: BLE001 - experience is an optimisation
            logger.debug("SPEC could not be attached: %s", exc)
    # Incremental Intelligence has its own feature flag and is attached
    # independently so turning SPEC off still allows recall of existing
    # intelligence (new accumulation is collected from SPEC learning, so it
    # needs SPEC on). It only contributes historical hypotheses; SPEC remains
    # the within-engagement learner.
    try:
        from incremental_intelligence.service import attach_incremental_intelligence

        attach_incremental_intelligence(agent)
    except Exception as exc:  # noqa: BLE001 - intelligence is an optimisation
        logger.debug("Incremental Intelligence could not be attached: %s", exc)
    return agent


_service: SpecService | None = None
_service_lock = threading.Lock()


def get_spec_service() -> SpecService:
    """The process-wide service."""
    global _service
    with _service_lock:
        if _service is None:
            _service = SpecService()
        return _service


def reset_spec_service() -> None:
    """Drop the process-wide service and store (tests, shutdown)."""
    global _service
    with _service_lock:
        if _service is not None:
            _service.stop()
        _service = None
    from spec.store import reset_spec_store

    reset_spec_store()
