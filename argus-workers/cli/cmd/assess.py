"""Assess command for the Argus CLI."""

from __future__ import annotations

import argparse
import logging
import os
import uuid

import cli._local_mode as local_mode

logger = logging.getLogger("cli.cmd")


def _set_status(eng_repo, engagement_id: str, status: str) -> bool:
    """Compatibility alias for the shared status writer.

    Phase 12.1 moved the write into :func:`cli._local_mode._set_status` so the
    assess and resume paths share one persistence contract.
    """
    return local_mode._set_status(eng_repo, engagement_id, status)


def cmd_assess(args: argparse.Namespace) -> int:
    """Run a full assessment: recon -> scan -> analyze -> report."""
    target = args.target
    engagement_id = str(uuid.uuid4())
    trace_id = str(uuid.uuid4())
    db_path = local_mode._apply_local_mode(getattr(args, "local", False), getattr(args, "db", None))

    logger.info("Starting assessment %s against %s", engagement_id[:8], target)
    logger.info("Storage: %s", "in-memory (ephemeral)" if db_path == ":memory:" else db_path)

    missing_tools = local_mode._run_startup_health_check() or []
    from assessment_outcome import (
        CLI_ASSESSMENT_PHASES,
        decide_outcome,
        degradation_ledger,
        llm_degradation,
        record_tool_unavailability,
        start_degradation_ledger,
    )

    # Step 1: Create engagement record
    eng_repo, finding_repo = local_mode._setup_local_mode(db_path)
    engagement = eng_repo.create({
        "target_url": target,
        "org_id": "local",
        "status": "created",
        "scan_type": "url",
        "created_by": "cli",
    })
    logger.info("Created engagement %s", engagement.get("id", engagement_id)[:8])

    # Override DATABASE_URL for local execution
    if os.environ.get("ARGUS_LOCAL_MODE", "") != "1":
        os.environ["ARGUS_LOCAL_MODE"] = "1"
    old_db_url = os.environ.pop("DATABASE_URL", None)

    # Create orchestrator
    eng_id = engagement.get("id", engagement_id)
    # Phase 12.3: every run starts with a fresh durable degradation ledger
    # scoped to this engagement; unavailable tools are recorded, never hidden.
    start_degradation_ledger(eng_id)
    record_tool_unavailability(missing_tools, engagement_id=eng_id)
    orch = local_mode._get_orchestrator(eng_id, db_path=db_path, trace_id=trace_id)
    orch.engagement_repo = eng_repo
    orch.finding_repo = finding_repo

    # Checkpoint manager for crash recovery
    cp_mgr = None
    if db_path != ":memory:":
        try:
            from database.sqlite_checkpoint import SQLiteCheckpointManager
            cp_mgr = SQLiteCheckpointManager(db_path)
            logger.info("Checkpoints enabled for crash recovery")
        except Exception:
            logger.debug("Checkpoint manager not available", exc_info=True)

    try:
        # Run assessment phases using shared helper. The expected phase contract
        # travels with the run so a coverage-gate stop or a missing phase cannot
        # produce a clean completion (Phase 12.1 / DEF-019).
        persistence_failures: list[str] = []
        exit_code, phase_results = local_mode._run_phases(
            orch, target,
            engagement_id=eng_id,
            finding_repo=finding_repo,
            aggressiveness=args.aggressiveness or "moderate",
            output_format=args.format or "json",
            phases=CLI_ASSESSMENT_PHASES,
            cp_mgr=cp_mgr,
            llm_refine=getattr(args, "llm_refine", False),
            trace_id=trace_id,
            eng_repo=eng_repo,
            expected_phases=CLI_ASSESSMENT_PHASES,
            persistence_failures=persistence_failures,
        )

        # Every path is finalised through the same persistence contract. A run
        # that could not write its outcome or status exits non-zero (Phase 12.1
        # / DEF-016) instead of claiming success over a store that refused it.
        if exit_code != 0:
            refused = exit_code == 2
            outcome = decide_outcome(
                authorized=not refused,
                execution_failed=not refused,
                phase_results=phase_results,
                expected_phases=CLI_ASSESSMENT_PHASES,
                llm=llm_degradation(),
                missing_tools=missing_tools,
                degradation_ledger=degradation_ledger(eng_id),
                persistence_ok=not persistence_failures,
            )
            outcome = local_mode._mark_persistence_failure(outcome, persistence_failures)
            outcome = local_mode._finalize_outcome(eng_repo, eng_id, outcome)
            details = "; ".join(item.get("detail", "") for item in outcome.limitations)
            logger.error("Assessment outcome: %s — %s", outcome.status.value, details)
            return outcome.exit_code

        findings, _total = finding_repo.get_findings_by_engagement(eng_id, limit=1000)
        outcome = decide_outcome(
            phase_results=phase_results,
            expected_phases=CLI_ASSESSMENT_PHASES,
            findings=findings,
            llm=llm_degradation(),
            missing_tools=missing_tools,
            degradation_ledger=degradation_ledger(eng_id),
            persistence_ok=not persistence_failures,
        )
        outcome = local_mode._mark_persistence_failure(outcome, persistence_failures)

        # Store coverage report first: a failed coverage write is a persistence
        # failure, and the final outcome must reflect it.
        coverage_ok = local_mode._store_coverage_report(orch, eng_repo, eng_id)
        outcome = local_mode._finalize_outcome(
            eng_repo, eng_id, outcome, coverage_ok=coverage_ok
        )

        # Output results with the final outcome and verification split
        local_mode._output_results(
            eng_id, target, finding_repo, args.output, outcome=outcome
        )

        # Clean up checkpoints
        if cp_mgr is not None:
            try:
                cp_mgr.delete_checkpoints(eng_id)
            except Exception:
                logger.debug("Checkpoint cleanup failed", exc_info=True)

        details = "; ".join(item.get("detail", "") for item in outcome.limitations)
        if outcome.status.value in ("DEGRADED", "FAILED", "INTERRUPTED"):
            logger.error("Assessment outcome: %s — %s", outcome.status.value, details)
            return outcome.exit_code
        if outcome.status.value == "COMPLETED_WITH_GAPS":
            logger.warning(
                "Assessment outcome: COMPLETED_WITH_GAPS — %s", details
            )
        else:
            logger.info("Assessment outcome: COMPLETED")
        logger.info("Assessment complete (outcome=%s)", outcome.status.value)
        return outcome.exit_code

    finally:
        if old_db_url is not None:
            os.environ["DATABASE_URL"] = old_db_url
        if "ARGUS_LOCAL_MODE" in os.environ:
            del os.environ["ARGUS_LOCAL_MODE"]
