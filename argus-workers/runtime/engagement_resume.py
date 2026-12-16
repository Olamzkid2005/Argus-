"""PostgreSQL engagement resumption (P1.1).

Local mode already resumed from its SQLite checkpoint manager. PostgreSQL had
the repositories and the ``checkpoints`` table (migration 044), but no resume
workflow: an interrupted PostgreSQL engagement could not restore its execution
state, and nothing revalidated its authorization before continuing.

This service restores the persisted information from the existing tables only
(engagements, findings, verification_results, checkpoints), revalidates the
engagement's scope and execution policy immediately before resuming, and marks
the engagement running inside one transaction so an interrupted write cannot
leave half-resumed state behind.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)

PHASE_ORDER = ("recon", "scan", "analyze", "report")
TERMINAL_STATUSES = frozenset(
    {"complete", "completed", "failed", "cancelled", "canceled"}
)
DEFAULT_RESUME_LEASE_SECONDS = 900


class ResumeRefused(RuntimeError):
    """Raised when a PostgreSQL engagement cannot be safely resumed."""

    def __init__(self, reason: str, *, code: str = "resume_refused"):
        super().__init__(reason)
        self.reason = reason
        self.code = code


class ResumeLeaseLost(RuntimeError):
    """Raised when a resumed worker no longer owns its execution generation.

    A claimed resume owns exactly one ``(resume_lease_owner,
    execution_generation)`` pair. When the lease expires or another worker
    claims the next generation, the older worker must stop without writing
    checkpoints, outcomes or status on top of the new owner's execution.
    """

    def __init__(
        self,
        reason: str,
        *,
        owner: str = "",
        generation: int = 0,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.owner = owner
        self.generation = int(generation or 0)
        self.code = "resume_lease_lost"


@dataclass
class PostgresResumeState:
    """Everything restored for a PostgreSQL engagement resume."""

    engagement_id: str
    status: str
    previous_status: str
    target: str
    configuration: dict[str, Any] = field(default_factory=dict)
    authorized_scope: dict[str, Any] = field(default_factory=dict)
    authorization: dict[str, Any] = field(default_factory=dict)
    objectives: list[Any] = field(default_factory=list)
    progress: dict[str, Any] = field(default_factory=dict)
    task_states: list[Any] = field(default_factory=list)
    planner_state: Any = None
    checkpoint: dict[str, Any] | None = None
    checkpoint_references: list[dict[str, Any]] = field(default_factory=list)
    evidence_references: list[dict[str, Any]] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    verification_result_ids: list[str] = field(default_factory=list)
    recovery_metadata: dict[str, Any] = field(default_factory=dict)
    completed_phases: list[str] = field(default_factory=list)
    remaining_phases: list[str] = field(default_factory=list)
    execution_generation: int = 0
    resume_lease_owner: str = ""
    resume_lease_expires_at: str = ""
    can_resume: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _json_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return dict(value)
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _iso(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _as_utc(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif value:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except (TypeError, ValueError):
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _evidence_refs_for_finding(finding: dict[str, Any]) -> list[str]:
    evidence = _json_dict(finding.get("evidence"))
    refs: list[str] = []
    for source in (evidence, finding):
        for key in ("proof_evidence_refs", "proof_control_refs", "evidence_refs"):
            value = source.get(key)
            if isinstance(value, (list, tuple, set)):
                for item in value:
                    if item not in (None, ""):
                        refs.append(str(item))
            elif value not in (None, ""):
                refs.append(str(value))
        artifacts = source.get("artifacts")
        if isinstance(artifacts, list):
            for item in artifacts:
                if isinstance(item, dict):
                    path = item.get("path") or item.get("ref")
                    if path and str(item.get("type") or "") not in (
                        "error_log",
                        "blocked_log",
                    ):
                        refs.append(str(path))
                elif item:
                    refs.append(str(item))
    return list(dict.fromkeys(refs))


class PostgresEngagementResumeService:
    """Restore and revalidate one PostgreSQL-backed engagement."""

    def __init__(
        self,
        *,
        engagement_repo: Any | None = None,
        finding_repo: Any | None = None,
        checkpoint_manager: Any | None = None,
        verification_repo: Any | None = None,
        clock: Any | None = None,
        evidence_checker: Any | None = None,
        lease_seconds: int | None = None,
        lease_owner: str | None = None,
        allow_unleased_running_reclaim: bool | None = None,
    ) -> None:
        self._engagement_repo = engagement_repo
        self._finding_repo = finding_repo
        self._checkpoint_manager = checkpoint_manager
        self._verification_repo = verification_repo
        self._clock = clock or (lambda: datetime.now(UTC))
        self._evidence_checker = evidence_checker
        self._lease_seconds = lease_seconds
        self._lease_owner = str(lease_owner or uuid.uuid4().hex)
        self._allow_unleased_running_reclaim = allow_unleased_running_reclaim

    def _unleased_reclaim_allowed(self) -> bool:
        """Whether a running engagement with no lease may be reclaimed.

        Pre-migration rows (``execution_generation = 0`` and no lease) may still
        be executed by a legacy worker that is unaware of leases. Refusing by
        default keeps two workers from running the same engagement during a
        rolling upgrade; an operator can opt in with the service flag or
        ``ARGUS_RESUME_ALLOW_UNLEASED_RECLAIM=1``.
        """
        if self._allow_unleased_running_reclaim is not None:
            return bool(self._allow_unleased_running_reclaim)
        return os.getenv("ARGUS_RESUME_ALLOW_UNLEASED_RECLAIM", "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }

    def _lease_duration_seconds(self) -> int:
        raw = (
            self._lease_seconds
            if self._lease_seconds is not None
            else os.getenv(
                "ARGUS_RESUME_LEASE_SECONDS", str(DEFAULT_RESUME_LEASE_SECONDS)
            )
        )
        try:
            value = int(raw)
        except (TypeError, ValueError):
            value = DEFAULT_RESUME_LEASE_SECONDS
        return max(1, value)

    def lease_duration_seconds(self) -> int:
        """Public accessor for the lease duration used by this service."""
        return self._lease_duration_seconds()

    # ── lease lifecycle (renewal, fencing, release) ──────────────────

    def check_ownership(
        self,
        *,
        engagement_id: str,
        owner: str,
        generation: int,
    ) -> bool:
        """Whether ``(owner, generation)`` still holds a live resume lease.

        The fencing predicate is the same one renewal uses: the engagement is
        still ``running``, the generation and owner match exactly, and the
        database-clock lease has not expired. A worker that lost ownership —
        because its lease expired or another worker claimed a newer
        generation — gets ``False`` here.
        """
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                """
                SELECT 1
                  FROM engagements
                 WHERE id = %s
                   AND status = 'running'
                   AND execution_generation = %s
                   AND resume_lease_owner = %s
                   AND resume_lease_expires_at IS NOT NULL
                   AND resume_lease_expires_at > NOW()
                """,
                (engagement_id, int(generation), owner),
            )
            return cursor.fetchone() is not None

    def renew_lease(
        self,
        *,
        engagement_id: str,
        owner: str,
        generation: int,
        lease_seconds: int | None = None,
    ) -> bool:
        """Extend the lease only while this owner still holds this generation.

        Returns ``True`` when the lease was extended and ``False`` when the
        generation no longer belongs to this owner or the lease already
        expired. The ``UPDATE`` is a single atomic statement, so a concurrent
        reclaim either sees the renewed active lease and refuses, or commits
        first and this update matches no row.
        """
        from database.connection import db_cursor

        seconds = max(
            1,
            int(
                lease_seconds
                if lease_seconds is not None
                else self._lease_duration_seconds()
            ),
        )
        with db_cursor() as cursor:
            cursor.execute(
                """
                UPDATE engagements
                   SET resume_lease_expires_at =
                           NOW() + (%s * INTERVAL '1 second'),
                       updated_at = NOW()
                 WHERE id = %s
                   AND status = 'running'
                   AND execution_generation = %s
                   AND resume_lease_owner = %s
                   AND resume_lease_expires_at IS NOT NULL
                   AND resume_lease_expires_at > NOW()
                RETURNING resume_lease_expires_at
                """,
                (seconds, engagement_id, int(generation), owner),
            )
            return cursor.fetchone() is not None

    def release_lease(
        self,
        *,
        engagement_id: str,
        owner: str,
        generation: int,
    ) -> bool:
        """Cleanly clear the lease during finalization when this owner holds it.

        Conditioned on the same generation and owner, so a superseded worker
        can never clear the lease of the generation that replaced it. The
        generation itself is left monotonic.
        """
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                """
                UPDATE engagements
                   SET resume_lease_owner = NULL,
                       resume_lease_expires_at = NULL,
                       updated_at = NOW()
                 WHERE id = %s
                   AND execution_generation = %s
                   AND resume_lease_owner = %s
                RETURNING id
                """,
                (engagement_id, int(generation), owner),
            )
            return cursor.fetchone() is not None

    # ── repository access ────────────────────────────────────────────

    def _eng_repo(self) -> Any:
        if self._engagement_repo is None:
            from database.repositories.engagement_repository import (
                EngagementRepository,
            )

            self._engagement_repo = EngagementRepository()
        return self._engagement_repo

    def _find_repo(self) -> Any:
        if self._finding_repo is None:
            from database.repositories.finding_repository import FindingRepository

            self._finding_repo = FindingRepository()
        return self._finding_repo

    def _cp_mgr(self) -> Any:
        if self._checkpoint_manager is None:
            from checkpoint_manager import CheckpointManager

            self._checkpoint_manager = CheckpointManager()
        return self._checkpoint_manager

    def _ver_repo(self) -> Any:
        if self._verification_repo is None:
            from database.repositories.verification_repository import (
                VerificationRepository,
            )

            self._verification_repo = VerificationRepository()
        return self._verification_repo

    # ── validation ───────────────────────────────────────────────────

    @staticmethod
    def _validate_identity(engagement_id: str) -> str:
        text = str(engagement_id or "").strip()
        if not text:
            raise ResumeRefused(
                "engagement identity is required", code="invalid_identity"
            )
        try:
            uuid.UUID(text)
        except (ValueError, AttributeError, TypeError) as exc:
            raise ResumeRefused(
                f"engagement identity {text!r} is not a PostgreSQL UUID",
                code="invalid_identity",
            ) from exc
        return text

    def _revalidate_authorization(
        self,
        *,
        engagement_id: str,
        target: str,
        metadata: dict[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Re-resolve scope and policy right now; never trust saved data."""
        from tools.effective_scope import (
            compare_scope_reference,
            resolve_effective_scope,
        )
        from tools.scope_validator import authorize_target

        try:
            effective = resolve_effective_scope(engagement_id)
        except Exception as exc:  # noqa: BLE001 - authority failure denies
            raise ResumeRefused(
                f"authorization could not be resolved: {exc}",
                code="authorization_unavailable",
            ) from exc
        if effective.denied:
            detail = effective.error or f"policy={effective.policy} source={effective.source}"
            raise ResumeRefused(
                f"authorization denies this engagement: {detail}",
                code="authorization_denied",
            )

        saved_reference = metadata.get("authorization_reference")
        if saved_reference:
            same, reason = compare_scope_reference(saved_reference, effective)
            if not same:
                raise ResumeRefused(
                    f"authorization changed since the engagement started: {reason}",
                    code="authorization_changed",
                )

        if not target:
            raise ResumeRefused(
                "engagement has no target to authorize", code="invalid_target"
            )
        allowed = list(effective.scope.get("domains") or []) + list(
            effective.scope.get("ipRanges") or []
        )
        try:
            # Pass the just-resolved effective scope explicitly: authorize_target
            # without rules reads process-published scope, which does not exist
            # in a fresh resumed process before the orchestrator starts.
            decision = authorize_target(
                target, engagement_id, allowed_targets=allowed
            )
        except Exception as exc:  # noqa: BLE001 - unreadable decision denies
            raise ResumeRefused(
                f"target authorization failed: {exc}",
                code="target_not_authorized",
            ) from exc
        if not decision.authorized:
            raise ResumeRefused(
                f"target {target!r} is no longer authorized: {decision.reason}",
                code="target_not_authorized",
            )

        try:
            from runtime.engagement_policy import evaluate_execution_gate

            _resolved, gate = evaluate_execution_gate(
                engagement_id,
                scope="postgres_resume.resume",
                use_cache=False,
            )
        except Exception as exc:  # noqa: BLE001 - policy failure denies
            raise ResumeRefused(
                f"engagement policy could not be evaluated: {exc}",
                code="policy_unavailable",
            ) from exc
        if not gate.allowed:
            raise ResumeRefused(
                f"engagement policy refuses resumption: {gate.reason}",
                code="policy_denied",
            )

        authorization = {
            **effective.reference(),
            "reference": effective.reference(),
            "revalidated": True,
            "target_authorized": True,
            "policy_allowed": True,
        }
        return dict(effective.scope), authorization

    # ── state preparation ────────────────────────────────────────────

    def _prepare(
        self, engagement_id: str
    ) -> tuple[PostgresResumeState, dict[str, Any]]:
        engagement_id = self._validate_identity(engagement_id)
        try:
            engagement = self._eng_repo().find_by_id(engagement_id)
        except Exception as exc:  # noqa: BLE001 - fail closed
            raise ResumeRefused(
                f"engagement {engagement_id} could not be loaded: {exc}",
                code="load_failed",
            ) from exc
        if not engagement:
            raise ResumeRefused(
                f"engagement {engagement_id} was not found", code="not_found"
            )

        metadata = _json_dict(engagement.get("metadata"))
        status = str(engagement.get("status") or "created").strip().lower()
        current_generation = int(engagement.get("execution_generation") or 0)
        lease_expires = _as_utc(engagement.get("resume_lease_expires_at"))
        if status == "running":
            if lease_expires is not None:
                now_check = _as_utc(self._clock())
                if now_check is not None and lease_expires > now_check:
                    raise ResumeRefused(
                        "engagement is already running under an active resume lease",
                        code="resume_lease_active",
                    )
            elif (
                current_generation <= 0
                and not self._unleased_reclaim_allowed()
            ):
                # A running row with no lease and no generation predates the
                # lease protocol: a legacy worker may still be executing it.
                raise ResumeRefused(
                    "engagement is running without a resume lease; refusing to "
                    "reclaim a possibly live pre-lease execution "
                    "(set ARGUS_RESUME_ALLOW_UNLEASED_RECLAIM=1 to allow it)",
                    code="resume_lease_unknown",
                )
        target = str(
            engagement.get("target_url")
            or engagement.get("target")
            or metadata.get("_target_url")
            or metadata.get("target_url")
            or ""
        ).strip()

        authorized_scope, authorization = self._revalidate_authorization(
            engagement_id=engagement_id, target=target, metadata=metadata
        )

        cp_mgr = self._cp_mgr()
        evidence_checker = self._evidence_checker
        if evidence_checker is None:
            from runtime.checkpoint_integrity import default_evidence_checker

            evidence_checker = default_evidence_checker()
        try:
            resume_view = cp_mgr.resume_from_checkpoint(
                engagement_id,
                evidence_checker=evidence_checker,
                allow_terminal=True,
            )
            checkpoint_rows = cp_mgr.list_checkpoints(engagement_id)
        except Exception as exc:  # noqa: BLE001 - checkpoint authority failure
            raise ResumeRefused(
                f"checkpoints for {engagement_id} could not be loaded: {exc}",
                code="checkpoint_load_failed",
            ) from exc
        if not resume_view:
            raise ResumeRefused(
                f"no phase checkpoint recorded for engagement {engagement_id}",
                code="no_checkpoint",
            )
        checkpoint = resume_view["checkpoint"]

        checkpoint_data = _json_dict(checkpoint.get("data"))
        checkpoint_phase = str(checkpoint.get("phase") or "")
        checkpoint_refs = [
            {
                "id": str(row.get("id") or ""),
                "phase": str(row.get("phase") or ""),
                "created_at": _iso(row.get("created_at")),
            }
            for row in checkpoint_rows
        ]
        checkpoint_summary = {
            "id": str(checkpoint.get("id") or ""),
            "phase": checkpoint_phase,
            "created_at": _iso(checkpoint.get("created_at")),
            "data_keys": sorted(checkpoint_data.keys()),
        }

        phase_results = checkpoint_data.get("phase_results")
        if not isinstance(phase_results, list):
            phase_results = []
        completed_phases: list[str] = []
        for row in phase_results:
            if not isinstance(row, dict):
                continue
            name = str(row.get("phase") or "")
            if (
                name
                and name not in completed_phases
                and str(row.get("status") or "").lower() in ("completed", "complete")
            ):
                completed_phases.append(name)
        if checkpoint_phase in PHASE_ORDER and checkpoint_phase not in completed_phases:
            completed_phases.append(checkpoint_phase)

        can_resume = True
        reason = ""
        if status in TERMINAL_STATUSES:
            can_resume = False
            reason = f"engagement is already terminal ({status})"
        if checkpoint_phase == "report":
            can_resume = False
            reason = "engagement already completed its report checkpoint"

        if checkpoint_phase in PHASE_ORDER:
            index = PHASE_ORDER.index(checkpoint_phase)
            remaining_phases = list(PHASE_ORDER[index + 1 :])
        else:
            remaining_phases = [p for p in PHASE_ORDER if p not in completed_phases]
        if not remaining_phases and can_resume and checkpoint_phase == "report":
            can_resume = False
            reason = "nothing remains to execute"
        next_phase = remaining_phases[0] if remaining_phases else None

        # Evidence and verification references.
        try:
            findings, total_findings = self._find_repo().get_findings_by_engagement(
                engagement_id, limit=10000
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on unreadable evidence
            raise ResumeRefused(
                f"evidence references could not be loaded: {exc}",
                code="evidence_load_failed",
            ) from exc
        finding_ids = [str(f.get("id")) for f in findings if f.get("id")]
        evidence_references = [
            {
                "finding_id": str(f.get("id") or ""),
                "status": str(f.get("status") or ""),
                "evidence_refs": _evidence_refs_for_finding(f),
            }
            for f in findings
        ]
        verification_result_ids: list[str] = []
        try:
            verification_rows = self._ver_repo().load_for_engagement(
                engagement_id, limit=1000
            )
            verification_result_ids = [
                str(row.get("id")) for row in verification_rows if row.get("id")
            ]
        except Exception as exc:  # noqa: BLE001 - audit history is not authorization
            logger.debug(
                "verification results could not be loaded for %s: %s",
                engagement_id,
                exc,
            )

        configuration = {
            "target_url": target,
            "scan_type": str(engagement.get("scan_type") or metadata.get("scan_type") or ""),
            "org_id": str(engagement.get("org_id") or ""),
            "created_by": str(engagement.get("created_by") or ""),
            "aggressiveness": metadata.get("aggressiveness", "moderate"),
            "output_format": metadata.get("format")
            or metadata.get("output_format")
            or "json",
            "llm_refine": bool(metadata.get("llm_refine", False)),
        }
        objectives = (
            metadata.get("objectives")
            or metadata.get("assessment_objectives")
            or metadata.get("goals")
            or checkpoint_data.get("objectives")
            or []
        )
        if not isinstance(objectives, list):
            objectives = [objectives]
        task_states = (
            checkpoint_data.get("task_states")
            or metadata.get("task_states")
            or []
        )
        if not isinstance(task_states, list):
            task_states = [task_states]
        planner_state = (
            checkpoint_data.get("planner_state")
            or checkpoint_data.get("adaptive_plan")
            or metadata.get("planner_state")
            or metadata.get("adaptive_plan")
        )

        now = self._clock()
        now_iso = now.isoformat() if isinstance(now, datetime) else str(now)
        existing_recovery = _json_dict(metadata.get("recovery"))
        try:
            resume_count = int(existing_recovery.get("resume_count") or 0)
        except (TypeError, ValueError):
            resume_count = 0
        recovery = {
            **existing_recovery,
            "resume_count": resume_count + 1,
            "previous_status": status,
            "execution_generation": current_generation,
            "resumed_from_phase": checkpoint_phase,
            "next_phase": next_phase,
            "checkpoint_id": str(checkpoint.get("id") or ""),
            "checkpoint_phase": checkpoint_phase,
            "checkpoint_created_at": _iso(checkpoint.get("created_at")),
            "authorization_fingerprint": effective_fingerprint(authorization),
            "authorization_source": authorization.get("source", ""),
            "last_resumed_at": now_iso,
        }

        progress = {
            "phase_results": phase_results,
            "completed_phase": checkpoint_phase,
            "next_phase": next_phase,
            "completed_phases": completed_phases,
            "remaining_phases": remaining_phases,
            "findings_count": int(
                checkpoint_data.get("findings_count") or total_findings or 0
            ),
            "trace_id": checkpoint_data.get("trace_id"),
            "target": checkpoint_data.get("target") or target,
            "aggressiveness": checkpoint_data.get("aggressiveness"),
            "format": checkpoint_data.get("format"),
            "degradation_ledger": checkpoint_data.get("degradation_ledger"),
        }

        state = PostgresResumeState(
            engagement_id=engagement_id,
            status=status,
            previous_status=status,
            target=target,
            configuration=configuration,
            authorized_scope=authorized_scope,
            authorization=authorization,
            objectives=list(objectives),
            progress=progress,
            task_states=list(task_states),
            planner_state=planner_state,
            checkpoint=checkpoint_summary,
            checkpoint_references=checkpoint_refs,
            evidence_references=evidence_references,
            finding_ids=finding_ids,
            verification_result_ids=verification_result_ids,
            recovery_metadata=recovery,
            completed_phases=completed_phases,
            remaining_phases=remaining_phases,
            execution_generation=current_generation,
            resume_lease_owner=str(engagement.get("resume_lease_owner") or ""),
            resume_lease_expires_at=_iso(engagement.get("resume_lease_expires_at")),
            can_resume=can_resume,
            reason=reason,
        )
        return state, metadata

    # ── public API ───────────────────────────────────────────────────

    def build_state(self, engagement_id: str) -> PostgresResumeState:
        """Read-only: validate and assemble the resumable state."""
        state, _metadata = self._prepare(engagement_id)
        return state

    def _persist_resume(
        self,
        *,
        engagement_id: str,
        metadata: dict[str, Any],
        state: PostgresResumeState,
    ) -> None:
        """Mark the engagement running in one transaction.

        ``SELECT ... FOR UPDATE`` serializes concurrent resumes. While the row
        lock is held the authorization state is re-read and revalidated; a
        scope, policy or target change between preparation and persistence is
        refused instead of resuming on a stale authorization snapshot. Any
        failure rolls back the whole update, leaving the pre-resume row
        untouched.
        """
        from psycopg2.extras import Json

        from database.connection import db_cursor

        del metadata  # authoritative metadata is re-read under the lock
        lease_seconds = self._lease_duration_seconds()
        with db_cursor() as cursor:
            cursor.execute(
                """
                SELECT status, target, target_url, metadata,
                       execution_generation, resume_lease_owner,
                       resume_lease_expires_at,
                       (resume_lease_expires_at IS NOT NULL
                        AND resume_lease_expires_at > NOW()) AS lease_active
                  FROM engagements
                 WHERE id = %s
                   FOR UPDATE
                """,
                (engagement_id,),
            )
            row = cursor.fetchone()
            if not row:
                raise ResumeRefused(
                    f"engagement {engagement_id} disappeared before resume",
                    code="not_found",
                )
            current_status = str(row[0] or "").strip().lower()
            if current_status in TERMINAL_STATUSES:
                raise ResumeRefused(
                    f"engagement became terminal ({current_status}) before resume",
                    code="already_terminal",
                )
            current_generation = int(row[4] or 0)
            if current_status == "running":
                if bool(row[7]):
                    raise ResumeRefused(
                        "engagement is already running under an active resume lease",
                        code="resume_lease_active",
                    )
                if (
                    row[6] is None
                    and current_generation <= 0
                    and not self._unleased_reclaim_allowed()
                ):
                    raise ResumeRefused(
                        "engagement is running without a resume lease; refusing "
                        "to reclaim a possibly live pre-lease execution",
                        code="resume_lease_unknown",
                    )
            next_generation = current_generation + 1

            locked_metadata = _json_dict(row[3])
            locked_target = str(
                row[2]
                or row[1]
                or locked_metadata.get("_target_url")
                or locked_metadata.get("target_url")
                or ""
            ).strip()
            fresh_scope, fresh_authorization = self._revalidate_authorization(
                engagement_id=engagement_id,
                target=locked_target,
                metadata=locked_metadata,
            )
            if effective_fingerprint(fresh_authorization) != effective_fingerprint(
                state.authorization
            ):
                raise ResumeRefused(
                    "authorization changed while the engagement resume was being prepared",
                    code="authorization_changed",
                )
            if locked_target != state.target:
                raise ResumeRefused(
                    "engagement target changed while the resume was being prepared",
                    code="authorization_changed",
                )

            locked_recovery = _json_dict(locked_metadata.get("recovery"))
            try:
                locked_resume_count = int(
                    locked_recovery.get("resume_count") or 0
                )
            except (TypeError, ValueError):
                locked_resume_count = 0
            recovery = dict(state.recovery_metadata)
            recovery["resume_count"] = locked_resume_count + 1
            recovery["execution_generation"] = next_generation
            recovery["resume_lease_owner"] = self._lease_owner
            recovery["previous_status"] = current_status

            merged = dict(locked_metadata)
            merged["authorization_reference"] = fresh_authorization.get("reference")
            merged["authorized_scope"] = fresh_scope
            merged["recovery"] = recovery
            cursor.execute(
                """
                UPDATE engagements
                   SET status = 'running',
                       metadata = %s::jsonb,
                       execution_generation = execution_generation + 1,
                       resume_lease_owner = %s,
                       resume_lease_expires_at =
                           NOW() + (%s * INTERVAL '1 second'),
                       started_at = COALESCE(started_at, NOW()),
                       resumed_at = NOW(),
                       updated_at = NOW()
                 WHERE id = %s
                RETURNING status, started_at, resumed_at,
                          execution_generation, resume_lease_owner,
                          resume_lease_expires_at
                """,
                (Json(merged), self._lease_owner, lease_seconds, engagement_id),
            )
            updated = cursor.fetchone()
            if not updated:
                raise ResumeRefused(
                    f"engagement {engagement_id} could not be marked running",
                    code="persistence_failed",
                )
            state.authorized_scope = fresh_scope
            state.authorization = fresh_authorization
            state.execution_generation = int(updated[3] or next_generation)
            state.resume_lease_owner = str(updated[4] or self._lease_owner)
            state.resume_lease_expires_at = _iso(updated[5])
            recovery["execution_generation"] = state.execution_generation
            state.recovery_metadata = recovery

    def resume(self, engagement_id: str) -> PostgresResumeState:
        """Validate, restore and atomically mark one engagement running."""
        state, metadata = self._prepare(engagement_id)
        if not state.can_resume:
            return state
        try:
            self._persist_resume(
                engagement_id=state.engagement_id,
                metadata=metadata,
                state=state,
            )
        except ResumeRefused:
            raise
        except Exception as exc:  # noqa: BLE001 - never report a failed write as resumed
            logger.error(
                "PostgreSQL resume persistence failed for %s: %s",
                state.engagement_id,
                exc,
            )
            raise ResumeRefused(
                f"resume state could not be persisted: {exc}",
                code="persistence_failed",
            ) from exc
        state.previous_status = state.status
        state.status = "running"
        state.reason = "resumed"
        return state


class ResumeLeaseGuard:
    """Heartbeat renewal and generation fencing for one claimed resume.

    A resumed execution carries its ``(owner, generation)`` pair into
    :class:`ResumeLeaseGuard`. While the execution runs:

    * a background heartbeat renews the lease on the database clock only while
      the same owner still holds the same execution generation;
    * :meth:`check` is the fencing point — it verifies live ownership before a
      phase runs or its result is persisted and raises :class:`ResumeLeaseLost`
      when the lease expired or a newer generation took ownership;
    * :meth:`release` clears the lease on clean finalization, conditioned on
      still holding that generation.
    """

    def __init__(
        self,
        service: PostgresEngagementResumeService,
        *,
        engagement_id: str,
        owner: str,
        generation: int,
        lease_seconds: int | None = None,
        renew_interval: float | None = None,
    ) -> None:
        text_owner = str(owner or "").strip()
        if not text_owner:
            raise ValueError("resume lease guard requires a lease owner token")
        if not str(engagement_id or "").strip():
            raise ValueError("resume lease guard requires an engagement id")
        self._service = service
        self.engagement_id = str(engagement_id)
        self.owner = text_owner
        self.generation = int(generation)
        self._lease_seconds = max(
            1,
            int(
                lease_seconds
                if lease_seconds is not None
                else service.lease_duration_seconds()
            ),
        )
        self._renew_interval = renew_interval
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._lost_reason = ""
        self._released = False

    @classmethod
    def from_state(
        cls,
        service: PostgresEngagementResumeService,
        state: PostgresResumeState,
        **kwargs: Any,
    ) -> ResumeLeaseGuard:
        return cls(
            service,
            engagement_id=state.engagement_id,
            owner=state.resume_lease_owner,
            generation=state.execution_generation,
            **kwargs,
        )

    @property
    def lost(self) -> bool:
        return bool(self._lost_reason)

    @property
    def lost_reason(self) -> str:
        return self._lost_reason

    @property
    def renew_interval(self) -> float:
        if self._renew_interval is not None:
            return max(0.05, float(self._renew_interval))
        raw = os.getenv("ARGUS_RESUME_LEASE_RENEW_SECONDS", "").strip()
        if raw:
            try:
                return max(0.05, float(raw))
            except (TypeError, ValueError):
                pass
        # Renew at a third of the lease so two missed heartbeats still leave
        # time to notice the loss before the lease can be reclaimed.
        return max(0.05, self._lease_seconds / 3.0)

    def _mark_lost(self, reason: str) -> None:
        with self._lock:
            if not self._lost_reason:
                self._lost_reason = reason

    def _raise_lost(self, reason: str) -> None:
        self._mark_lost(reason)
        raise ResumeLeaseLost(
            self._lost_reason, owner=self.owner, generation=self.generation
        )

    def start(self) -> None:
        """Verify ownership now and start the renewal heartbeat."""
        self.check()
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            self._thread = threading.Thread(
                target=self._heartbeat,
                name=f"resume-lease-{self.generation}",
                daemon=True,
            )
            self._thread.start()

    def stop(self) -> None:
        """Stop the renewal heartbeat (does not release the lease)."""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=min(5.0, self.renew_interval + 1.0))

    def _heartbeat(self) -> None:
        interval = self.renew_interval
        while not self._stop.wait(interval):
            try:
                renewed = self._service.renew_lease(
                    engagement_id=self.engagement_id,
                    owner=self.owner,
                    generation=self.generation,
                    lease_seconds=self._lease_seconds,
                )
            except Exception as exc:  # noqa: BLE001 - unverifiable ownership stops
                self._mark_lost(
                    f"resume lease ownership could not be renewed: {exc}"
                )
                return
            if not renewed:
                self._mark_lost(
                    "resume lease lost: another worker owns a newer "
                    "execution generation or the lease expired"
                )
                return

    def check(self) -> None:
        """Fencing point: raise if this worker no longer owns its generation."""
        if self._lost_reason:
            raise ResumeLeaseLost(
                self._lost_reason, owner=self.owner, generation=self.generation
            )
        try:
            owned = self._service.check_ownership(
                engagement_id=self.engagement_id,
                owner=self.owner,
                generation=self.generation,
            )
        except Exception as exc:  # noqa: BLE001 - unverifiable ownership stops
            self._raise_lost(
                f"resume lease ownership could not be verified: {exc}"
            )
        if not owned:
            self._raise_lost(
                "resume lease lost: another worker owns a newer execution "
                "generation or the lease expired"
            )

    def release(self) -> bool:
        """Stop the heartbeat and clear the lease when this generation owns it."""
        self.stop()
        if self._released or self._lost_reason:
            return False
        try:
            released = bool(
                self._service.release_lease(
                    engagement_id=self.engagement_id,
                    owner=self.owner,
                    generation=self.generation,
                )
            )
        except Exception as exc:  # noqa: BLE001 - expiry reclaims a stuck lease
            logger.warning(
                "resume lease release failed for %s generation %s: %s",
                self.engagement_id,
                self.generation,
                exc,
            )
            return False
        self._released = released
        return released


def effective_fingerprint(authorization: dict[str, Any]) -> str:
    reference = authorization.get("reference")
    if isinstance(reference, dict):
        return str(reference.get("fingerprint") or "")
    return str(authorization.get("fingerprint") or "")
