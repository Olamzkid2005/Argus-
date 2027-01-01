"""Local mode helpers for the Argus CLI — SQLite backend, orchestrator setup, phase runner."""

from __future__ import annotations

import json
import logging
import os
from typing import Any

logger = logging.getLogger("cli.local_mode")

_VERIFIABLE_FINDING_TYPES = frozenset({
    "sqli", "sql_injection", "sql-injection",
    "xss", "cross-site-scripting", "cross_site_scripting",
    "open-redirect", "open_redirect", "openredirect",
})

_VERIFIER_CONFIDENCE_MAP = {
    "high": 0.85,
    "medium": 0.65,
    "low": 0.35,
}

def _setup_local_mode(db_path: str) -> tuple[Any, Any]:
    """Create SQLite-backed repositories for standalone mode.

    Args:
        db_path: Path to SQLite database file (":memory:" for in-memory).

    Returns:
        Tuple of (EngagementRepository, FindingRepository) that use SQLite.
    """
    from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

    eng_repo = SQLiteEngagementRepo(db_path)
    finding_repo = SQLiteFindingRepo(db_path)
    return eng_repo, finding_repo


def _apply_local_mode(local: bool, db_path: str) -> str:
    """Apply local/standalone mode environment configuration.

    When --local is active:
      1. ARGUS_LOCAL_MODE=1 is set so all components know Redis is unavailable
      2. A persistent db_path is ensured (defaults to ~/.argus/assessments.db)

    Args:
        local: Whether --local flag was passed.
        db_path: The current db_path (may be None).

    Returns:
        The resolved db_path to use.
    """
    if local:
        os.environ["ARGUS_LOCAL_MODE"] = "1"
        if not db_path:
            from utils.argus_paths import argus_data_dir

            db_dir = argus_data_dir() / "assessments"
            db_dir.mkdir(parents=True, exist_ok=True)
            db_path = str(db_dir / "assessments.db")
        logger.info("Local mode: assessments use SQLite at %s", db_path)
    if db_path and db_path != ":memory:":
        os.environ["ARGUS_LOCAL_DB"] = str(db_path)
    return db_path or ":memory:"


def _get_orchestrator(
    engagement_id: str,
    db_path: str | None = None,
    trace_id: str | None = None,
) -> Any:
    """Get an Orchestrator instance for standalone mode.

    Overrides DATABASE_URL to None so the orchestrator skips Postgres
    initialization and uses our injected repos instead.

    Args:
        engagement_id: Engagement UUID.
        db_path: Path to SQLite database (None = use :memory:).
        trace_id: Optional trace ID for observability.

    Returns:
        Configured Orchestrator instance.
    """
    from orchestrator_pkg.orchestrator import Orchestrator

    # Ensure no DATABASE_URL is set (orchestrator will use None repos)
    old_db_url = os.environ.pop("DATABASE_URL", None)

    orch = Orchestrator(engagement_id=engagement_id, trace_id=trace_id)

    # Restore DATABASE_URL if it existed (for other components)
    if old_db_url is not None:
        os.environ["DATABASE_URL"] = old_db_url

    # Override repos with SQLite backends
    if db_path:
        if db_path != ":memory:":
            os.environ["ARGUS_LOCAL_DB"] = str(db_path)
        eng_repo, finding_repo = _setup_local_mode(db_path)
        orch.engagement_repo = eng_repo
        orch.finding_repo = finding_repo

    return orch


def _engagement_metadata(eng_repo: Any, engagement_id: str) -> dict:
    """Read engagement metadata as a dict; ``{}`` when unavailable."""
    try:
        row = eng_repo.find_by_id(engagement_id)
    except Exception:
        return {}
    if not row:
        return {}
    metadata = row.get("metadata")
    if isinstance(metadata, dict):
        return dict(metadata)
    if isinstance(metadata, str) and metadata.strip():
        try:
            parsed = json.loads(metadata)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _authorization_gate(
    target: str,
    engagement_id: str,
    eng_repo: Any | None,
    *,
    verify_reference: bool = False,
) -> int | None:
    """Resolve the run authorization with the same authority as ``argus scope``.

    Phase 12 / DEF-005: the scope command and the assessment path must reach
    one decision. This gate resolves the effective scope, checks the target
    with ``authorize_target`` (the boundary ``scope --check`` uses), stores the
    resolved fingerprint, and on resume compares it with the saved reference.

    Returns ``None`` when execution may proceed, otherwise the refusal exit
    code (2). Fail-closed: an unavailable authority, a corrupt record or a
    deny-all policy refuses the run.
    """
    from tools.effective_scope import compare_scope_reference, resolve_effective_scope
    from tools.scope_validator import authorize_target

    try:
        effective = resolve_effective_scope(engagement_id)
    except Exception as exc:  # noqa: BLE001 — an unreadable authority is a denial
        logger.error("Assessment refused: could not resolve authorization: %s", exc)
        return 2

    if effective.denied:
        logger.error(
            "Assessment refused: authorization denies every target "
            "(policy=%s source=%s%s). Run 'argus scope --local' to see the decision.",
            effective.policy,
            effective.source,
            f", error={effective.error}" if effective.error else "",
        )
        return 2

    if verify_reference and eng_repo is not None:
        saved = _engagement_metadata(eng_repo, engagement_id).get("authorization_reference")
        same, reason = compare_scope_reference(saved, effective)
        if not same:
            logger.error("Resume refused: %s", reason)
            return 2

    try:
        decision = authorize_target(target, engagement_id)
    except Exception as exc:  # noqa: BLE001 — a thrown decision is a refusal
        logger.error("Assessment refused: target authorization raised: %s", exc)
        return 2
    if not decision.authorized:
        logger.error(
            "Assessment refused: target %s is not authorized (%s).",
            target,
            decision.reason,
        )
        return 2

    if eng_repo is not None:
        try:
            metadata = _engagement_metadata(eng_repo, engagement_id)
            metadata["authorization_reference"] = effective.reference()
            metadata["authorized_scope"] = effective.scope
            eng_repo.update_by_id(engagement_id, {"metadata": metadata})
        except Exception:
            logger.debug("Could not persist authorization reference", exc_info=True)
    return None


def _record_outcome(eng_repo: Any, engagement_id: str, outcome: Any) -> bool:
    """Persist the run outcome and its limitations on the engagement.

    Returns ``False`` when the write failed. Phase 12.1 / DEF-016: a caller may
    no longer return a successful exit code while this metadata was never
    durably recorded.
    """
    try:
        metadata = _engagement_metadata(eng_repo, engagement_id)
        metadata["outcome"] = outcome.to_dict()
        eng_repo.update_by_id(engagement_id, {"metadata": metadata})
    except Exception:
        logger.exception("Could not persist outcome metadata")
        return False
    return True


def _set_status(eng_repo: Any, engagement_id: str, status: str) -> bool:
    """Persist the final engagement status; ``False`` when the write failed."""
    try:
        eng_repo.update_by_id(engagement_id, {"status": status})
    except Exception:
        logger.exception("Could not mark engagement %s as %s", engagement_id, status)
        return False
    return True


def _finalize_outcome(
    eng_repo: Any,
    engagement_id: str,
    outcome: Any,
    *,
    coverage_ok: bool = True,
) -> Any:
    """Persist the outcome and status, and report a failure as a failure.

    Phase 12.1 / DEF-016: the returned outcome is what the process must exit
    with. If any required write failed, the original status is kept only as a
    limitation for diagnosis and the returned outcome is ``FAILED`` (exit 4).
    """
    from assessment_outcome import decide_outcome

    recorded_ok = _record_outcome(eng_repo, engagement_id, outcome)
    status_ok = _set_status(eng_repo, engagement_id, outcome.status.value.lower())
    if recorded_ok and status_ok and coverage_ok:
        return outcome

    failed = decide_outcome(persistence_ok=False)
    # Keep the original run result for diagnosis. The process result is still
    # the persistence failure, never the clean status that was not written.
    failed.limitations.append({
        "kind": "original_outcome",
        "detail": f"The run computed {outcome.status.value} before persistence failed",
    })
    # Best effort: a store that just failed may recover enough to record why.
    _record_outcome(eng_repo, engagement_id, failed)
    _set_status(eng_repo, engagement_id, failed.status.value.lower())
    logger.error(
        "Required persistence failed (outcome write=%s, status write=%s, coverage write=%s); "
        "reporting FAILED",
        recorded_ok,
        status_ok,
        coverage_ok,
    )
    return failed


def _mark_persistence_failure(outcome: Any, details: list[str]) -> Any:
    """Fail the run when a required durable write did not happen.

    Phase 12.4 / P2: a degradation-ledger checkpoint that could not be written
    is not a durable write. The original run result is kept as a limitation for
    diagnosis and the returned outcome is ``FAILED`` (persistence exit code),
    matching the same contract as a failed outcome/status write.
    """
    if not details:
        return outcome
    from assessment_outcome import decide_outcome

    failed = decide_outcome(persistence_ok=False)
    failed.limitations.append({
        "kind": "degradation_ledger_persistence_failed",
        "detail": "; ".join(details),
    })
    failed.limitations.append({
        "kind": "original_outcome",
        "detail": f"The run computed {outcome.status.value} before ledger persistence failed",
    })
    return failed


def _record_capability_omissions(orch: Any, engagement_id: str) -> None:
    """Persist adaptive-plan capability gaps in the durable degradation ledger."""
    try:
        plan = getattr(orch, "_adaptive_plan", None)
        if plan is None or not hasattr(plan, "get_coverage_report"):
            return
        report = plan.get_coverage_report() or {}
        gaps = report.get("coverage_gaps") if isinstance(report, dict) else None
        if not isinstance(gaps, list):
            return
        from assessment_outcome import record_degradation

        for gap in gaps:
            if not isinstance(gap, dict):
                continue
            name = str(gap.get("name") or "").strip()
            reason = str(gap.get("reason") or "").strip() or (
                f"no installed tool provides capability {name}"
                if name
                else "capability omitted from adaptive plan"
            )
            record_degradation(
                "capability-missing",
                reason,
                engagement_id=engagement_id,
                phase=str(gap.get("phase") or "") or None,
                source="planner",
                details={"capability": name} if name else None,
            )
    except Exception:
        logger.debug("Could not record adaptive-plan capability omissions", exc_info=True)


def _checkpoint_payload(
    *,
    target: str,
    engagement_id: str,
    trace_id: str | None,
    aggressiveness: str,
    phase_results: list[dict],
    findings_count: int,
    output_format: str,
) -> dict:
    """The durable checkpoint body, including the structured degradation ledger.

    The ledger is read at write time so a checkpoint always carries what had
    already been recorded when the write began.
    """
    from assessment_outcome import degradation_ledger

    return {
        "target": target,
        "engagement_id": engagement_id,
        "trace_id": trace_id,
        "aggressiveness": aggressiveness,
        "phase_results": list(phase_results),
        "findings_count": findings_count,
        "format": output_format,
        "degradation_ledger": degradation_ledger(engagement_id),
    }


def _persist_phase_checkpoint(
    cp_mgr: Any | None,
    engagement_id: str,
    phase_name: str,
    *,
    label: str,
    required: bool,
    failures: list[str] | None,
    target: str,
    trace_id: str | None,
    aggressiveness: str,
    phase_results: list[dict],
    findings_count: int,
    output_format: str,
) -> bool:
    """Persist the current phase state and degradation ledger.

    ``required=True`` is used on failure/early-return boundaries: the ledger
    entry recorded there must be durable before the run moves on (or returns),
    so a write failure is surfaced through the caller's persistence contract
    instead of reading as a successful durable write. The original execution
    error is never replaced — the failure is reported alongside it.
    """
    if cp_mgr is None:
        return False
    try:
        cp_mgr.save_checkpoint(
            engagement_id,
            phase_name,
            _checkpoint_payload(
                target=target,
                engagement_id=engagement_id,
                trace_id=trace_id,
                aggressiveness=aggressiveness,
                phase_results=phase_results,
                findings_count=findings_count,
                output_format=output_format,
            ),
        )
        return True
    except Exception as exc:  # noqa: BLE001 - surfaced through the outcome contract
        logger.warning("Could not persist %s checkpoint: %s", label, exc)
        if required and failures is not None:
            failures.append(f"{label} checkpoint: {exc}")
        return False


def _run_phases(
    orch: Any,
    target: str,
    *,
    engagement_id: str,
    **kwargs: Any,
) -> tuple[int, list[dict]]:
    """Run assessment phases with automatic traffic recording bounds.

    Recording starts before the first phase and stops in ``finally`` for every
    outcome (completed, refused, failed or raised), so recorded HTTP traffic
    is available to the agent and to replay for the whole run.
    """
    from aee.traffic import begin_traffic_recording, end_traffic_recording

    recording_started = False
    if str(engagement_id or "").strip():
        try:
            begin_traffic_recording(engagement_id)
            recording_started = True
        except Exception as exc:  # noqa: BLE001 - surfaced, never silent
            logger.warning("Traffic recording could not start for %s: %s", engagement_id, exc)
    try:
        return _run_phases_impl(orch, target, engagement_id=engagement_id, **kwargs)
    finally:
        if recording_started:
            try:
                summary = end_traffic_recording(engagement_id)
                logger.info(
                    "Traffic recording stopped for %s: %d request(s) recorded",
                    engagement_id,
                    int(summary.get("recorded", 0)),
                )
            except Exception as exc:  # noqa: BLE001 - surfaced, never silent
                logger.warning(
                    "Traffic recording could not stop cleanly for %s: %s",
                    engagement_id,
                    exc,
                )


def _run_phases_impl(
    orch: Any,
    target: str,
    *,
    engagement_id: str,
    finding_repo: Any,
    aggressiveness: str,
    output_format: str,
    phases: tuple[str, ...] | list[str],
    phase_results: list[dict] | None = None,
    cp_mgr: Any | None = None,
    llm_refine: bool = False,
    trace_id: str | None = None,
    eng_repo: Any | None = None,
    verify_scope_reference: bool = False,
    expected_phases: list[str] | tuple[str, ...] | None = None,
    persistence_failures: list[str] | None = None,
    resume_lease_guard: Any | None = None,
) -> tuple[int, list[dict]]:
    """Run assessment phases with coverage gating, checkpointing, and LLM refiner.

    Shared helper extracted from :func:`cmd_assess` and :func:`cmd_resume`.
    Handles the core phase execution loop including:
    - Coverage gate checks (skip phases with no findings)
    - Job construction per phase
    - Orchestrator dispatch
    - Checkpoint save after each completed phase
    - LLM-driven replanning between phases
    - Graceful handling of phase failures

    Args:
        orch: Orchestrator instance (persists across all phases).
        target: Target URL being assessed.
        engagement_id: Engagement UUID.
        finding_repo: Finding repository for saving/loading findings.
        aggressiveness: Scan aggressiveness level.
        output_format: Output format for the report phase.
        phases: Ordered phases to run (e.g. ``("recon", "scan", "analyze", "report")``).
        phase_results: Accumulated phase results from previous runs (for resume).
        cp_mgr: Optional checkpoint manager for crash recovery.
        llm_refine: Whether to run LLM-driven replanning after recon and scan.
        trace_id: Optional trace ID for observability.
        expected_phases: The full phase contract this workflow must account for
            (including phases completed before a resume). Every phase ends as
            completed, partial, failed or an explicit skipped row with a reason.
        persistence_failures: Optional sink. A required degradation-ledger
            checkpoint write that fails appends its detail here, so the caller
            can fail the run through the existing persistence contract instead
            of treating the write as durable.
        resume_lease_guard: Optional :class:`ResumeLeaseGuard` for a
            PostgreSQL resume. When supplied, ownership of the claimed
            execution generation is verified before each phase runs and before
            its result is persisted. Losing ownership raises
            :class:`ResumeLeaseLost` so a superseded worker stops without
            writing checkpoints on top of the new owner's execution.

    Returns:
        Tuple of ``(exit_code, phase_results)`` where ``exit_code`` is 0 on
        success, 1 if the recon phase failed (critical blocker), and 2 when
        authorization refused the run.
    """
    from assessment_outcome import record_phase_degradation
    from runtime.engagement_resume import ResumeLeaseLost

    phase_results = phase_results or []

    def _check_resume_lease() -> None:
        if resume_lease_guard is not None:
            resume_lease_guard.check()
    _llm_next_caps: list[str] | None = None
    _llm_refiner_available = False

    expected_order: list[str] = []
    for name in list(expected_phases or []):
        if name not in expected_order:
            expected_order.append(name)
    for row in phase_results:
        name = str(row.get("phase") or "")
        if name and name not in expected_order:
            expected_order.append(name)
    for name in phases:
        if name not in expected_order:
            expected_order.append(name)

    _check_resume_lease()
    refusal = _authorization_gate(
        target,
        engagement_id,
        eng_repo,
        verify_reference=verify_scope_reference,
    )
    if refusal is not None:
        phase_results.append({
            "phase": "authorization",
            "findings_count": 0,
            "status": "denied",
            "reason": "authorization gate refused the run",
        })
        record_phase_degradation(
            "authorization",
            "denied",
            "authorization gate refused the run",
            engagement_id=engagement_id,
        )
        _check_resume_lease()
        _persist_phase_checkpoint(
            cp_mgr,
            engagement_id,
            "authorization",
            label="authorization refusal",
            required=False,
            failures=persistence_failures,
            target=target,
            trace_id=trace_id,
            aggressiveness=aggressiveness,
            phase_results=phase_results,
            findings_count=0,
            output_format=output_format,
        )
        return refusal, phase_results

    _record_capability_omissions(orch, engagement_id)

    try:
        from reporting.llm_refiner import llm_replan_from_findings as _llm_refiner
        _llm_refiner_available = True
    except ImportError:
        pass

    # A deliberate coverage-gate stop is not a silent omission: every phase it
    # prevents is recorded as skipped with the reason. The report phase still
    # runs, because the operator needs the results that were collected.
    coverage_stop_reason: str | None = None

    for phase_name in phases:
        # Fencing point: a worker that lost its generation stops before the
        # next phase starts or any checkpoint is written.
        _check_resume_lease()
        if coverage_stop_reason is not None and phase_name != "report":
            phase_results.append({
                "phase": phase_name,
                "findings_count": 0,
                "status": "skipped",
                "reason": coverage_stop_reason,
            })
            record_phase_degradation(
                phase_name,
                "skipped",
                coverage_stop_reason,
                engagement_id=engagement_id,
            )
            # Durable before the loop moves on: a crash right after this entry
            # used to lose it until the next phase boundary, which may be the
            # process's last.
            _persist_phase_checkpoint(
                cp_mgr,
                engagement_id,
                phase_name,
                label=f"skipped phase {phase_name}",
                required=True,
                failures=persistence_failures,
                target=target,
                trace_id=trace_id,
                aggressiveness=aggressiveness,
                phase_results=phase_results,
                findings_count=0,
                output_format=output_format,
            )
            logger.info("Phase %s: skipped (%s)", phase_name, coverage_stop_reason)
            continue

        # ── Coverage gate: check if we should continue ──────────
        # Always run report phase regardless of previous results
        if phase_results and phase_name != "report" and coverage_stop_reason is None:
            try:
                planner = getattr(orch, "_adaptive_planner", None)
                adaptive_plan = getattr(orch, "_adaptive_plan", None)
                if planner and adaptive_plan and hasattr(planner, "should_continue"):
                    # phase_results counts CLI phases (recon/scan/analyze), not
                    # plan phases: measure completion against the CLI's own
                    # phase list, not the plan's queue length.
                    should_continue = planner.should_continue(
                        plan=adaptive_plan,
                        phase_results=phase_results,
                        total_expected=len(phases),
                    )
                    if not should_continue:
                        coverage_stop_reason = (
                            "coverage gate: no findings from previous phase(s)"
                        )
                        logger.info(
                            "Coverage gate: stopping before %s "
                            "(no findings from previous phase(s))",
                            phase_name,
                        )
                        phase_results.append({
                            "phase": phase_name,
                            "findings_count": 0,
                            "status": "skipped",
                            "reason": coverage_stop_reason,
                        })
                        record_phase_degradation(
                            phase_name,
                            "skipped",
                            coverage_stop_reason,
                            engagement_id=engagement_id,
                        )
                        _persist_phase_checkpoint(
                            cp_mgr,
                            engagement_id,
                            phase_name,
                            label=f"skipped phase {phase_name}",
                            required=True,
                            failures=persistence_failures,
                            target=target,
                            trace_id=trace_id,
                            aggressiveness=aggressiveness,
                            phase_results=phase_results,
                            findings_count=0,
                            output_format=output_format,
                        )
                        continue
            except Exception:
                logger.debug("Coverage gate check failed", exc_info=True)

        logger.info("=== Phase: %s ===", phase_name)

        # Build job dict for the phase, injecting any LLM-suggested capabilities
        job: dict[str, Any] = {
            "type": phase_name,
            "targets": [target],
            "target": target,
            "engagement_id": engagement_id,
            "scope": {"mode": "allowlist", "allowed_targets": [target]},
            "aggressiveness": aggressiveness,
            "agent_mode": False,
        }
        if _llm_next_caps:
            job["required_capabilities"] = _llm_next_caps
            _llm_next_caps = None

        if phase_name == "scan":
            job["recon_context"] = getattr(orch, "_recon_context", None)
            job["auth_config"] = {}
            job["budget"] = {}

        if phase_name == "analyze":
            job["phase"] = "scan"

        if phase_name == "report":
            job["format"] = output_format

        try:
            _check_resume_lease()
            result = orch.run(job)
            # Re-check after the phase: ownership may have been reclaimed while
            # the phase was running, and its result must not be persisted by a
            # worker that no longer owns the execution generation.
            _check_resume_lease()
            status = result.get("status", "unknown")
            findings_count = result.get("findings_count", 0)
            row: dict[str, Any] = {
                "phase": phase_name,
                "findings_count": findings_count,
                "status": status,
            }
            refusal_reason = (
                result.get("reason")
                or result.get("error")
                or result.get("detail")
            )
            if refusal_reason:
                row["reason"] = str(refusal_reason)
            phase_results.append(row)
            logger.info(
                "Phase %s: %s (%d findings)",
                phase_name, status, findings_count,
            )
            degraded_status = str(status).strip().lower() in (
                "failed", "denied", "skipped", "partial",
            )
            if degraded_status:
                record_phase_degradation(
                    phase_name,
                    str(status).strip().lower(),
                    str(refusal_reason or f"Phase {phase_name} status: {status}"),
                    engagement_id=engagement_id,
                )
                # A terminal non-success phase is a failure boundary: the entry
                # and the phase row must be durable before the loop continues.
                _persist_phase_checkpoint(
                    cp_mgr,
                    engagement_id,
                    phase_name,
                    label=f"phase {phase_name} {str(status).strip().lower()}",
                    required=True,
                    failures=persistence_failures,
                    target=target,
                    trace_id=trace_id,
                    aggressiveness=aggressiveness,
                    phase_results=phase_results,
                    findings_count=findings_count,
                    output_format=output_format,
                )

            # ── LLM refiner: suggest next capabilities ──────────────
            if (
                _llm_refiner_available
                and llm_refine
                and status == "completed"
                and phase_name in ("recon", "scan")
            ):
                try:
                    all_findings, _ = finding_repo.get_findings_by_engagement(
                        engagement_id, limit=100
                    )
                    refiner_result = _llm_refiner(
                        engagement_id=engagement_id,
                        phase=phase_name,
                        target=target,
                        findings=all_findings,
                    )
                    if refiner_result.get("stop", False):
                        logger.info(
                            "LLM refiner suggests stopping: %s",
                            refiner_result.get("reasoning", ""),
                        )
                        _llm_next_caps = []
                    else:
                        _llm_next_caps = refiner_result.get("next_capabilities", [])
                        if _llm_next_caps:
                            logger.info("LLM refiner suggests: %s", _llm_next_caps)
                except Exception:
                    logger.debug("LLM refiner failed", exc_info=True)

            # ── Auto-verify low-confidence findings after scan ─────────
            if status == "completed" and phase_name == "scan":
                _auto_verify_findings(finding_repo, engagement_id)

            # ── Hypothesis-driven phase activation after scan ───────────
            if status == "completed" and phase_name == "scan":
                try:
                    from orchestrator_pkg.planning.hypothesis_planning_bridge import (
                        apply_hypothesis_engine,
                    )
                    all_findings, _ = finding_repo.get_findings_by_engagement(
                        engagement_id, limit=500
                    )
                    adaptive_plan = getattr(orch, "_adaptive_plan", None)
                    if adaptive_plan is not None and all_findings:
                        hypotheses = apply_hypothesis_engine(
                            adaptive_plan, all_findings, engagement_id
                        )
                        if hypotheses:
                            logger.info(
                                "Hypothesis engine: %d hypothesis(es) generated "
                                "from %d finding(s)",
                                len(hypotheses),
                                len(all_findings),
                            )
                except Exception:
                    logger.debug("Hypothesis integration failed", exc_info=True)

            # ── Save checkpoint after phase post-processing ───────────
            # Auto-verify and adaptive-plan omissions are part of the durable
            # degradation history, so the checkpoint must be written after they
            # have been recorded (Phase 12.3).
            _record_capability_omissions(orch, engagement_id)
            if status == "completed":
                _persist_phase_checkpoint(
                    cp_mgr,
                    engagement_id,
                    phase_name,
                    label=f"completed phase {phase_name}",
                    required=False,
                    failures=persistence_failures,
                    target=target,
                    trace_id=trace_id,
                    aggressiveness=aggressiveness,
                    phase_results=phase_results,
                    findings_count=findings_count,
                    output_format=output_format,
                )

        except ResumeLeaseLost:
            raise
        except Exception as e:
            logger.error("Phase %s failed: %s", phase_name, e)
            phase_results.append({
                "phase": phase_name,
                "findings_count": 0,
                "status": "failed",
                "reason": str(e),
            })
            record_phase_degradation(
                phase_name,
                "failed",
                f"Phase {phase_name} failed: {e}",
                engagement_id=engagement_id,
            )
            # The failed phase row and its ledger entry are a failure boundary.
            # Persist both before an early return or the next phase, and report
            # a failed write through the persistence contract instead of
            # swallowing it. The original exception stays the recorded reason.
            _persist_phase_checkpoint(
                cp_mgr,
                engagement_id,
                phase_name,
                label=f"failed phase {phase_name}",
                required=True,
                failures=persistence_failures,
                target=target,
                trace_id=trace_id,
                aggressiveness=aggressiveness,
                phase_results=phase_results,
                findings_count=0,
                output_format=output_format,
            )
            if phase_name == "recon":
                logger.error("Cannot continue — recon phase failed")
                return 1, phase_results
            continue

    # An expected phase that never appeared in ``phases`` (for example a resumed
    # run whose checkpoint lists fewer phases than the approved plan) is still
    # accounted for, with an explicit reason.
    recorded = {str(row.get("phase") or "") for row in phase_results}
    for name in expected_order:
        if name in recorded:
            continue
        skip_reason = "not executed: not present in this run's phase schedule"
        phase_results.append({
            "phase": name,
            "findings_count": 0,
            "status": "skipped",
            "reason": skip_reason,
        })
        record_phase_degradation(
            name,
            "skipped",
            skip_reason,
            engagement_id=engagement_id,
        )

    # The accounting rows above are the last thing this run records; persist
    # them before returning so an unrecorded phase is not forgotten on restart.
    checkpoint_phase = ""
    for row in reversed(phase_results):
        name = str(row.get("phase") or "").strip()
        if name and name != "authorization":
            checkpoint_phase = name
            break
    if checkpoint_phase:
        _check_resume_lease()
        _persist_phase_checkpoint(
            cp_mgr,
            engagement_id,
            checkpoint_phase,
            label="phase accounting",
            required=True,
            failures=persistence_failures,
            target=target,
            trace_id=trace_id,
            aggressiveness=aggressiveness,
            phase_results=phase_results,
            findings_count=0,
            output_format=output_format,
        )

    return 0, phase_results


def _auto_verify_findings(
    finding_repo: Any,
    engagement_id: str,
    confidence_threshold: float = 0.7,
    max_to_verify: int = 10,
) -> None:
    """Auto-verify low-confidence findings after scan phase.

    Finds findings below the confidence threshold with known verifiable
    finding types (SQLi, XSS, open redirect), re-tests them via the
    finding verifier, and promotes/rejects them based on results.

    This is the CLI/local mode equivalent of the orchestration layer's
    ``run_verification()`` method, but uses the existing SQLite repos and
    finding verifier directly.

    Args:
        finding_repo: SQLite finding repository.
        engagement_id: Engagement UUID.
        confidence_threshold: Only verify findings below this confidence.
        max_to_verify: Max findings to verify per engagement.
    """
    # Verifiable finding types (ones with registered verifiers)
    verifiable_types = _VERIFIABLE_FINDING_TYPES

    # Priority mapping: verifier confidence → new confidence score
    _VERIFIER_CONFIDENCE_MAP = {
        "high": 0.85,
        "medium": 0.65,
        "low": 0.35,
    }

    try:
        # Load all findings for this engagement
        findings, total = finding_repo.get_findings_by_engagement(
            engagement_id, limit=1000
        )

        # Filter to low-confidence, verifiable findings
        to_verify = [
            f for f in findings
            if (f.get("confidence") or 0) < confidence_threshold
            and (f.get("type") or "").lower().replace("-", "_").replace(" ", "_") in verifiable_types
        ]

        if not to_verify:
            logger.info(
                "Auto-verify: no low-confidence verifiable findings (%d total)",
                total,
            )
            return

        # Limit to max_to_verify
        to_verify = to_verify[:max_to_verify]

        logger.info(
            "Auto-verify: verifying %d low-confidence finding(s) "
            "(confidence < %.2f)...",
            len(to_verify),
            confidence_threshold,
        )

        import asyncio

        async def _run_verifications() -> list[dict]:
            """Run all verifications concurrently."""
            from tools.finding_verifier import verify_finding as _vf

            results = await asyncio.gather(
                *(_vf(dict(f), engagement_id=engagement_id) for f in to_verify),
                return_exceptions=True,
            )
            return results

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop is not None:
            import threading

            results_container: list = []
            done_event = threading.Event()

            def _run_in_thread():
                inner = asyncio.new_event_loop()
                try:
                    res = inner.run_until_complete(_run_verifications())
                    results_container.extend(res if isinstance(res, list) else [res])
                finally:
                    inner.close()
                    done_event.set()

            thread = threading.Thread(target=_run_in_thread, daemon=True)
            thread.start()
            thread.join(timeout=60)
            results = results_container
        else:
            results = asyncio.run(_run_verifications())

        # Process verification results
        verified_count = 0
        confirmed_count = 0
        rejected_count = 0

        for i, result in enumerate(results):
            if isinstance(result, Exception):
                finding_id = to_verify[i].get("id", "?") if i < len(to_verify) else "?"
                logger.debug(
                    "Auto-verify failed for finding %s: %s",
                    finding_id[:8],
                    result,
                )
                from assessment_outcome import record_verification_degradation

                record_verification_degradation(
                    f"Auto-verify failed for finding {finding_id[:8]}: {result}",
                    engagement_id=engagement_id,
                    phase="scan",
                )
                continue

            if i >= len(to_verify):
                break

            original = to_verify[i]
            verification = result.get("verification", {})
            verified = verification.get("verified", False)
            verifier_confidence = verification.get("confidence", "low")

            # Determine new confidence based on verifier result
            new_confidence = _VERIFIER_CONFIDENCE_MAP.get(
                verifier_confidence,
                0.35,
            )

            try:
                from tools.verification.contracts import resolve_contract
                from tools.verification.finding_promoter import promote_finding
                from tools.verification.proof_status import evidence_with_proof

                # Same rule as the verification agent: a verifier's answer
                # confirms only with captured evidence and no verifier error
                # (Stage 4.1). Otherwise the finding stays PENDING rather than
                # being promoted by its score.
                proof_refs = [
                    ref
                    for ref in (
                        verification.get("evidence_refs")
                        or verification.get("evidence")
                        or []
                    )
                    if isinstance(ref, str)
                ]
                control_refs = [
                    ref
                    for ref in (verification.get("control_refs") or [])
                    if isinstance(ref, str)
                ]
                verifier_error = verification.get("error")
                proof_status = str(verification.get("proof_status") or "").lower()
                contract = resolve_contract(
                    original.get("type") or original.get("subtype"),
                    implementation="python",
                )
                # F-03: verify_finding() persists the authoritative row before
                # returning; require that row for any CONFIRMED promotion.
                # A mocked/unpersisted payload has no id and stays PENDING.
                verification_result_id = str(
                    verification.get("verification_result_id") or ""
                ).strip()
                # The verifier's own status decides what was established. A
                # blocked or unsupported check is not a negative, and an
                # inconclusive one is not either: passing only `reproduced`
                # would persist "we could not ask" as "it is not there".
                promoted = promote_finding(
                    original,
                    confidence=min(new_confidence, 1.0),
                    reproduced=verified,
                    completed=bool(verification.get("completed", not verifier_error)),
                    supported=proof_status != "unsupported",
                    blocked=bool(verification.get("blocked", False)),
                    inconclusive=bool(verification.get("inconclusive", False)),
                    evidence_refs=proof_refs,
                    control_refs=control_refs,
                    error=verifier_error,
                    blocked_reason=str(verification.get("blocked_reason") or ""),
                    contract=contract,
                    verifier_version=str(verification.get("verifier_version") or ""),
                    real_http=verification.get("real_http") is True,
                    verification_result_id=verification_result_id,
                    engagement_id=engagement_id,
                )

                if promoted.get("status") == "CONFIRMED":
                    confirmed_count += 1
                elif promoted.get("status") == "REJECTED":
                    rejected_count += 1

                # Update finding in SQLite (use original source_tool so
                # the upsert matches the existing finding's UNIQUE constraint
                # on (engagement_id, endpoint, type, source_tool))
                finding_repo.create_finding(
                    engagement_id=engagement_id,
                    finding_type=original.get("type", ""),
                    severity=original.get("severity", "INFO"),
                    endpoint=original.get("endpoint", ""),
                    evidence=evidence_with_proof(
                        promoted,
                        base={
                            **(original.get("evidence") or {}),
                            "verification": verification,
                            "verification_status": promoted.get("status", "UNKNOWN"),
                        },
                    ),
                    confidence=min(new_confidence, 1.0),
                    source_tool=original.get("source_tool", "verification"),
                    status=promoted.get("status"),
                    status_authoritative=True,
                )

                verified_count += 1
            except Exception as e:
                logger.debug(
                    "Failed to promote finding %s: %s",
                    original.get("id", "?")[:8],
                    e,
                )

        if verified_count > 0:
            logger.info(
                "Auto-verify complete: %d verified, "
                "%d confirmed, %d rejected",
                verified_count,
                confirmed_count,
                rejected_count,
            )
        else:
            logger.info(
                "Auto-verify: no findings could be verified "
                "(verifiers may require network access to target)"
            )

    except ImportError as e:
        logger.debug("Auto-verify unavailable: %s", e)
        try:
            from assessment_outcome import record_verification_degradation

            record_verification_degradation(
                f"Auto-verify unavailable: {e}",
                engagement_id=engagement_id,
                phase="scan",
            )
        except Exception:
            logger.debug("Could not record verification degradation", exc_info=True)
    except Exception as e:
        logger.debug("Auto-verify failed: %s", e)
        try:
            from assessment_outcome import record_verification_degradation

            record_verification_degradation(
                f"Auto-verify failed: {e}",
                engagement_id=engagement_id,
                phase="scan",
            )
        except Exception:
            logger.debug("Could not record verification degradation", exc_info=True)


def _output_results(
    engagement_id: str,
    target: str,
    finding_repo: Any,
    output_path: str | None,
    *,
    outcome: Any | None = None,
) -> None:
    """Fetch findings and print/save results with an honest verification split.

    Phase 12 / DEF-001, DEF-003: the output carries the computed outcome and
    separates verified findings from candidate observations. ``findings`` stays
    for existing readers, but every row now carries ``verification_state`` and
    the candidates are also listed separately.
    """
    from assessment_outcome import classify_findings, decide_outcome

    findings, total = finding_repo.get_findings_by_engagement(engagement_id, limit=1000)
    summary = finding_repo.get_summary_by_engagement(engagement_id)
    classification = classify_findings(findings)
    if outcome is None:
        outcome = decide_outcome(findings=findings)

    annotated = classification["verified"] + classification["rejected"] + classification["candidates"]
    engagement_outcome = None
    try:
        from assessment_outcome import (
            collect_engagement_outcome_facts,
            store_engagement_outcome,
        )

        facts = collect_engagement_outcome_facts(engagement_id)
        engagement_outcome = store_engagement_outcome(engagement_id, facts)
    except Exception:
        engagement_outcome = None
    output = {
        "engagement_id": engagement_id,
        "target": target,
        "status": outcome.status.value,
        "outcome": outcome.to_dict(),
        "engagement_outcome": engagement_outcome,
        "total_findings": total,
        "summary": summary,
        "verified_findings": classification["verified"],
        "candidates": classification["candidates"],
        "rejected_findings": classification["rejected"],
        "verification_counts": classification["counts"],
        "limitations": outcome.limitations,
        "coverage": {
            "unsupported_finding_types": classification["unsupported_types"],
            "unverified_candidates": classification["counts"]["candidates"],
        },
        "findings": annotated,
    }

    if output_path:
        with open(output_path, "w") as f:
            json.dump(output, f, indent=2, default=str)
        logger.info("Results written to %s", output_path)
    else:
        print(json.dumps(output, indent=2, default=str))


def _store_coverage_report(orch: Any, eng_repo: Any, engagement_id: str) -> bool:
    """Capture and store adaptive plan coverage report in engagement metadata.

    Returns ``False`` when a coverage report existed but could not be written.
    """
    try:
        if (
            hasattr(orch, "_adaptive_plan")
            and orch._adaptive_plan is not None
            and hasattr(orch._adaptive_plan, "get_coverage_report")
        ):
            coverage = orch._adaptive_plan.get_coverage_report()
            existing_metadata: dict = {}
            try:
                existing = eng_repo.find_by_id(engagement_id)
                if existing and existing.get("metadata"):
                    raw = existing["metadata"]
                    if isinstance(raw, str):
                        existing_metadata = json.loads(raw)
                    elif isinstance(raw, dict):
                        existing_metadata = raw
            except Exception:
                pass
            existing_metadata["coverage_report"] = coverage
            eng_repo.update_by_id(engagement_id, {"metadata": existing_metadata})
            pct = coverage.get("coverage_pct", 0) * 100
            logger.info(
                "Phase coverage: %d/%d activated (%.0f%%)",
                coverage.get("activated_count", 0),
                coverage.get("total_phases", 0),
                pct,
            )
            # Execution coverage is only meaningful when phase outcomes were
            # actually recorded; the advisory plan does not observe the
            # authoritative executor, so say "unavailable" rather than 0%.
            exec_pct = coverage.get("execution_coverage_pct")
            if exec_pct is None:
                logger.info(
                    "Phase execution coverage: unavailable (advisory plan, %s)",
                    coverage.get("execution_coverage_status", "unavailable"),
                )
            else:
                logger.info(
                    "Phase execution coverage: %d completed, %d failed (%.0f%%)",
                    coverage.get("completed_count", 0),
                    coverage.get("failed_count", 0),
                    exec_pct * 100,
                )
            return True
        return True
    except Exception:
        logger.exception("Could not capture coverage report")
        return False



def _run_startup_health_check() -> None:
    """Run a lightweight startup health check for local mode.

    Probes critical tools in parallel to warn if they're missing.
    This is a best-effort warning only — it does not block execution.
    Uses a shorter timeout (5s) than the full health command (10s).
    """
    missing: list[str] = []
    try:
        from tool_core.health_checker import ToolHealthChecker

        checker = ToolHealthChecker(probe_timeout=5)

        # Check critical tools in parallel (fast probe, max 5s)
        critical_tools = ["nuclei", "httpx", "nmap", "subfinder", "katana", "whatweb"]
        report = checker.check_all(tool_names=critical_tools, max_workers=6)
        missing = [r.name for r in report.unavailable]

        if missing:
            logger.warning(
                "Startup: %d critical tool(s) missing from PATH: %s. "
                "Assessment will gracefully degrade. "
                "Run 'argus health' for full tool status.",
                len(missing),
                ", ".join(missing),
            )
    except ImportError:
        pass  # Health checker module not available
    except Exception:
        logger.debug("Startup health check failed", exc_info=True)
    return missing
