"""Resume command for the Argus CLI."""

from __future__ import annotations

import argparse
import logging
import os
import uuid

import cli._local_mode as local_mode

logger = logging.getLogger("cli.cmd")


def cmd_resume(args: argparse.Namespace) -> int:
    """Resume a crashed assessment from its last checkpoint.

    Loads the latest checkpoint for an engagement, determines which
    phase to resume from, and runs the remaining phases using the
    shared :func:`_run_phases` helper.

    Usage:
        argus resume <engagement_id> --local
        argus resume <engagement_id> --db assessments.db
    """
    engagement_id = args.engagement_id
    local_requested = bool(getattr(args, "local", False) or getattr(args, "db", None))
    if getattr(args, "postgres", False) or (
        not local_requested and bool(os.getenv("DATABASE_URL"))
    ):
        if getattr(args, "postgres", False) and local_requested:
            logger.error("--postgres cannot be combined with --local or --db")
            return 1
        return _cmd_resume_postgres(args)

    db_path = local_mode._apply_local_mode(getattr(args, "local", False), getattr(args, "db", None))

    # Load checkpoint
    try:
        from database.sqlite_checkpoint import SQLiteCheckpointManager
        cp_mgr = SQLiteCheckpointManager(db_path)
    except ImportError as e:
        logger.error("Checkpoint manager not available: %s", e)
        return 1

    plan = cp_mgr.get_resume_plan(engagement_id)
    if plan is None:
        logger.error(
            "No checkpoint found for engagement %s. "
            "Pass --local or --db <path> to locate the database.",
            engagement_id[:8],
        )
        cp_mgr.close()
        return 1

    if not plan.can_resume:
        logger.info("Engagement %s is already complete — nothing to resume", engagement_id[:8])
        cp_mgr.close()
        return 0

    # Load repositories and engagement details
    from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

    eng_repo = SQLiteEngagementRepo(db_path)
    finding_repo = SQLiteFindingRepo(db_path)

    eng = eng_repo.find_by_id(engagement_id)
    if eng is None:
        logger.error("Engagement %s not found", engagement_id[:8])
        cp_mgr.close()
        return 1

    target = eng.get("target_url") or plan.partial_results.get("target", "")
    trace_id = plan.partial_results.get("trace_id", str(uuid.uuid4()))
    aggressiveness = plan.partial_results.get("aggressiveness", "moderate")
    output_format = plan.partial_results.get("format", "json")
    phase_results: list[dict] = plan.partial_results.get("phase_results", [])

    # The full phase contract of the original run: phases completed before the
    # interruption plus the remaining plan. A resumed run must account for both
    # (Phase 12.1 / DEF-019), not only the phases it happened to execute now.
    expected_phases: list[str] = []
    for row in phase_results:
        name = str(row.get("phase") or "")
        if name and name != "authorization" and name not in expected_phases:
            expected_phases.append(name)
    for name in plan.remaining_phases:
        if name not in expected_phases:
            expected_phases.append(name)
    if "report" not in expected_phases:
        expected_phases.append("report")

    logger.info("Resuming engagement %s from phase '%s'", engagement_id[:8], plan.next_phase)
    logger.info("Remaining phases: %s", ", ".join(plan.remaining_phases))
    logger.info("Last checkpoint: %s", plan.checkpoint_timestamp)

    # Restore ARGUS_LOCAL_MODE
    os.environ["ARGUS_LOCAL_MODE"] = "1"
    old_db_url = os.environ.pop("DATABASE_URL", None)

    # Create orchestrator
    orch = local_mode._get_orchestrator(engagement_id, db_path=db_path, trace_id=trace_id)
    orch.engagement_repo = eng_repo
    orch.finding_repo = finding_repo

    try:
        from assessment_outcome import (
            MISSING_DEGRADATION_LEDGER,
            decide_outcome,
            degradation_ledger,
            llm_degradation,
            record_tool_unavailability,
            restore_degradation_ledger,
        )

        # Phase 12.3: restore the durable degradation history from the
        # checkpoint before running anything. A missing or corrupt ledger is
        # preserved as a non-critical evidence limitation, never assumed clean.
        raw_ledger = plan.partial_results["degradation_ledger"] if (
            isinstance(plan.partial_results, dict)
            and "degradation_ledger" in plan.partial_results
        ) else MISSING_DEGRADATION_LEDGER
        restore_degradation_ledger(engagement_id, raw_ledger)
        missing_tools = local_mode._run_startup_health_check() or []
        record_tool_unavailability(missing_tools, engagement_id=engagement_id)

        # Run remaining phases using shared helper. The authorization gate
        # revalidates the saved scope reference before any phase runs
        # (Phase 12 / DEF-005: resume cannot silently widen the scope).
        persistence_failures: list[str] = []
        exit_code, phase_results = local_mode._run_phases(
            orch, target,
            engagement_id=engagement_id,
            finding_repo=finding_repo,
            aggressiveness=aggressiveness,
            output_format=output_format,
            phases=plan.remaining_phases,
            phase_results=phase_results,
            cp_mgr=cp_mgr,
            llm_refine=getattr(args, "llm_refine", False),
            trace_id=trace_id,
            eng_repo=eng_repo,
            verify_scope_reference=True,
            expected_phases=expected_phases,
            persistence_failures=persistence_failures,
        )

        # Phase 12.1 / DEF-016: a refused or failed resume is finalised like a
        # successful one — its outcome and status are persisted (when possible)
        # and the exit code comes from that outcome. Returning early left the
        # engagement showing its pre-interruption status forever.
        if exit_code != 0:
            refused = exit_code == 2
            outcome = decide_outcome(
                authorized=not refused,
                execution_failed=not refused,
                phase_results=phase_results,
                expected_phases=expected_phases,
                llm=llm_degradation(),
                missing_tools=missing_tools,
                degradation_ledger=degradation_ledger(engagement_id),
                persistence_ok=not persistence_failures,
            )
            outcome = local_mode._mark_persistence_failure(outcome, persistence_failures)
            outcome = local_mode._finalize_outcome(eng_repo, engagement_id, outcome)
            details = "; ".join(item.get("detail", "") for item in outcome.limitations)
            logger.error("Resume outcome: %s — %s", outcome.status.value, details)
            return outcome.exit_code

        findings, _total = finding_repo.get_findings_by_engagement(
            engagement_id, limit=1000
        )
        outcome = decide_outcome(
            phase_results=phase_results,
            expected_phases=expected_phases,
            findings=findings,
            llm=llm_degradation(),
            missing_tools=missing_tools,
            degradation_ledger=degradation_ledger(engagement_id),
            persistence_ok=not persistence_failures,
        )
        outcome = local_mode._mark_persistence_failure(outcome, persistence_failures)

        coverage_ok = local_mode._store_coverage_report(orch, eng_repo, engagement_id)
        outcome = local_mode._finalize_outcome(
            eng_repo, engagement_id, outcome, coverage_ok=coverage_ok
        )

        # Output results with the final outcome and verification split
        local_mode._output_results(
            engagement_id, target, finding_repo, args.output, outcome=outcome
        )

        # Clean up checkpoints
        try:
            cp_mgr.delete_checkpoints(engagement_id)
        except Exception:
            logger.debug("Checkpoint cleanup failed", exc_info=True)

        logger.info("Resume complete (outcome=%s)", outcome.status.value)
        return outcome.exit_code

    finally:
        cp_mgr.close()
        if old_db_url is not None:
            os.environ["DATABASE_URL"] = old_db_url
        if "ARGUS_LOCAL_MODE" in os.environ:
            del os.environ["ARGUS_LOCAL_MODE"]


def _cmd_resume_postgres(args: argparse.Namespace) -> int:
    """Resume a PostgreSQL-backed engagement through the shared resume service."""
    if not os.getenv("DATABASE_URL"):
        logger.error("DATABASE_URL is required for PostgreSQL resume")
        return 1

    from checkpoint_manager import CheckpointManager
    from database.repositories.engagement_repository import EngagementRepository
    from database.repositories.finding_repository import FindingRepository
    from runtime.engagement_resume import (
        PostgresEngagementResumeService,
        ResumeLeaseGuard,
        ResumeLeaseLost,
        ResumeRefused,
    )

    engagement_id = args.engagement_id
    cp_mgr = CheckpointManager()
    service = PostgresEngagementResumeService(
        engagement_repo=EngagementRepository(),
        finding_repo=FindingRepository(),
        checkpoint_manager=cp_mgr,
    )
    try:
        state = service.resume(engagement_id)
    except ResumeRefused as exc:
        logger.error("PostgreSQL resume refused (%s): %s", exc.code, exc.reason)
        return 1

    if not state.can_resume:
        logger.info(
            "Engagement %s cannot resume: %s",
            engagement_id[:8],
            state.reason or "nothing to resume",
        )
        return 0

    from orchestrator_pkg.orchestrator import Orchestrator

    eng_repo = EngagementRepository()
    finding_repo = FindingRepository()
    target = state.target
    trace_id = state.progress.get("trace_id") or str(uuid.uuid4())
    aggressiveness = (
        state.progress.get("aggressiveness")
        or state.configuration.get("aggressiveness")
        or "moderate"
    )
    output_format = (
        state.progress.get("format")
        or state.configuration.get("output_format")
        or "json"
    )
    phase_results = list(state.progress.get("phase_results") or [])
    remaining_phases = list(state.remaining_phases)

    expected_phases: list[str] = []
    for row in phase_results:
        name = str(row.get("phase") or "")
        if name and name != "authorization" and name not in expected_phases:
            expected_phases.append(name)
    for name in remaining_phases:
        if name not in expected_phases:
            expected_phases.append(name)
    if "report" not in expected_phases:
        expected_phases.append("report")

    logger.info(
        "Resuming PostgreSQL engagement %s from phase '%s'",
        engagement_id[:8],
        (state.checkpoint or {}).get("phase", ""),
    )

    orch = Orchestrator(engagement_id=engagement_id, trace_id=trace_id)
    orch.engagement_repo = eng_repo
    orch.finding_repo = finding_repo
    # Carry the claimed lease owner and execution generation into the resumed
    # execution. Every phase of this run is fenced to this generation.
    orch.resume_lease_owner = state.resume_lease_owner
    orch.execution_generation = state.execution_generation
    lease_guard = ResumeLeaseGuard.from_state(service, state)
    attach_guard = getattr(orch, "attach_resume_lease_guard", None)
    if callable(attach_guard):
        attach_guard(lease_guard)
    else:
        orch.resume_lease_guard = lease_guard

    # Exit code for a worker superseded while executing: no outcome is written
    # because this worker no longer owns the engagement's execution generation.
    lease_lost_exit_code = 130

    try:
        from assessment_outcome import (
            MISSING_DEGRADATION_LEDGER,
            decide_outcome,
            degradation_ledger,
            llm_degradation,
            record_tool_unavailability,
            restore_degradation_ledger,
        )

        # Verify ownership before doing any work and start the lease heartbeat.
        lease_guard.start()

        raw_ledger = state.progress.get("degradation_ledger")
        if raw_ledger is None:
            raw_ledger = MISSING_DEGRADATION_LEDGER
        restore_degradation_ledger(engagement_id, raw_ledger)
        missing_tools = local_mode._run_startup_health_check() or []
        record_tool_unavailability(missing_tools, engagement_id=engagement_id)

        persistence_failures: list[str] = []
        exit_code, phase_results = local_mode._run_phases(
            orch,
            target,
            engagement_id=engagement_id,
            finding_repo=finding_repo,
            aggressiveness=aggressiveness,
            output_format=output_format,
            phases=remaining_phases,
            phase_results=phase_results,
            cp_mgr=cp_mgr,
            llm_refine=getattr(args, "llm_refine", False),
            trace_id=trace_id,
            eng_repo=eng_repo,
            verify_scope_reference=True,
            expected_phases=expected_phases,
            persistence_failures=persistence_failures,
            resume_lease_guard=lease_guard,
        )

        if exit_code != 0:
            refused = exit_code == 2
            # Fence finalization: do not write an outcome or status if another
            # worker took ownership of this engagement while this run executed.
            lease_guard.check()
            outcome = decide_outcome(
                authorized=not refused,
                execution_failed=not refused,
                phase_results=phase_results,
                expected_phases=expected_phases,
                llm=llm_degradation(),
                missing_tools=missing_tools,
                degradation_ledger=degradation_ledger(engagement_id),
                persistence_ok=not persistence_failures,
            )
            outcome = local_mode._mark_persistence_failure(outcome, persistence_failures)
            outcome = local_mode._finalize_outcome(eng_repo, engagement_id, outcome)
            # Clean lease release during finalization, only if still owned.
            lease_guard.release()
            details = "; ".join(item.get("detail", "") for item in outcome.limitations)
            logger.error("Resume outcome: %s — %s", outcome.status.value, details)
            return outcome.exit_code

        findings, _total = finding_repo.get_findings_by_engagement(
            engagement_id, limit=1000
        )
        outcome = decide_outcome(
            phase_results=phase_results,
            expected_phases=expected_phases,
            findings=findings,
            llm=llm_degradation(),
            missing_tools=missing_tools,
            degradation_ledger=degradation_ledger(engagement_id),
            persistence_ok=not persistence_failures,
        )
        outcome = local_mode._mark_persistence_failure(outcome, persistence_failures)

        # Fence finalization: another worker may have claimed the next
        # generation while outcome inputs were being computed.
        lease_guard.check()
        coverage_ok = local_mode._store_coverage_report(orch, eng_repo, engagement_id)
        outcome = local_mode._finalize_outcome(
            eng_repo, engagement_id, outcome, coverage_ok=coverage_ok
        )
        # Clean lease release during finalization, only if still owned.
        lease_guard.release()

        local_mode._output_results(
            engagement_id, target, finding_repo, args.output, outcome=outcome
        )

        try:
            cp_mgr.delete_checkpoints(engagement_id)
        except Exception:
            logger.debug("Checkpoint cleanup failed", exc_info=True)

        logger.info("Resume complete (outcome=%s)", outcome.status.value)
        return outcome.exit_code

    except ResumeLeaseLost as exc:
        logger.error(
            "PostgreSQL resume stopped: %s (owner=%s generation=%s)",
            exc.reason,
            exc.owner,
            exc.generation,
        )
        return lease_lost_exit_code

    finally:
        # Safety net: stop the heartbeat and clear the lease only when this
        # execution generation still owns it.
        try:
            lease_guard.release()
        except Exception:
            logger.debug("Resume lease release failed", exc_info=True)
        cp_mgr.close() if hasattr(cp_mgr, "close") else None
