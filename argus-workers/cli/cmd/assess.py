"""Assess command for the Argus CLI."""

from __future__ import annotations

import argparse
import logging
import os
import uuid

import cli._local_mode as local_mode

logger = logging.getLogger("cli.cmd")


def _set_status(eng_repo, engagement_id: str, status: str) -> None:
    """Record the assessment outcome, without failing the run over it."""
    try:
        eng_repo.update_by_id(engagement_id, {"status": status})
    except Exception:
        logger.debug(
            "Could not mark engagement %s as %s", engagement_id, status, exc_info=True
        )


def cmd_assess(args: argparse.Namespace) -> int:
    """Run a full assessment: recon -> scan -> analyze -> report."""
    target = args.target
    engagement_id = str(uuid.uuid4())
    trace_id = str(uuid.uuid4())
    db_path = local_mode._apply_local_mode(getattr(args, "local", False), getattr(args, "db", None))

    logger.info("Starting assessment %s against %s", engagement_id[:8], target)
    logger.info("Storage: %s", "in-memory (ephemeral)" if db_path == ":memory:" else db_path)

    missing_tools = local_mode._run_startup_health_check() or []
    from assessment_outcome import decide_outcome, llm_degradation, reset_llm_degradation

    reset_llm_degradation()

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
        # Run assessment phases using shared helper
        exit_code, phase_results = local_mode._run_phases(
            orch, target,
            engagement_id=eng_id,
            finding_repo=finding_repo,
            aggressiveness=args.aggressiveness or "moderate",
            output_format=args.format or "json",
            phases=("recon", "scan", "analyze", "report"),
            cp_mgr=cp_mgr,
            llm_refine=getattr(args, "llm_refine", False),
            trace_id=trace_id,
            eng_repo=eng_repo,
        )

        # Reflect the outcome in the engagement row: `argus list` shows the
        # status, and a run that never wrote it stayed "created" forever.
        if exit_code != 0:
            refused = exit_code == 2
            outcome = decide_outcome(
                authorized=not refused,
                phase_results=phase_results,
                llm=llm_degradation(),
                missing_tools=missing_tools,
            )
            local_mode._record_outcome(eng_repo, eng_id, outcome)
            _set_status(eng_repo, eng_id, outcome.status.value.lower())
            return exit_code

        # Phase 12 / DEF-001, DEF-019: the outcome is computed from what
        # actually happened, not from the process reaching the end.
        findings, _total = finding_repo.get_findings_by_engagement(eng_id, limit=1000)
        outcome = decide_outcome(
            phase_results=phase_results,
            findings=findings,
            llm=llm_degradation(),
            missing_tools=missing_tools,
        )

        # Output results with the computed outcome and verification split
        local_mode._output_results(
            eng_id, target, finding_repo, args.output, outcome=outcome
        )
        local_mode._record_outcome(eng_repo, eng_id, outcome)
        _set_status(eng_repo, eng_id, outcome.status.value.lower())

        # Clean up checkpoints
        if cp_mgr is not None:
            try:
                cp_mgr.delete_checkpoints(eng_id)
            except Exception:
                logger.debug("Checkpoint cleanup failed", exc_info=True)

        # Store coverage report
        local_mode._store_coverage_report(orch, eng_repo, eng_id)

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
        return 0

    finally:
        if old_db_url is not None:
            os.environ["DATABASE_URL"] = old_db_url
        if "ARGUS_LOCAL_MODE" in os.environ:
            del os.environ["ARGUS_LOCAL_MODE"]


