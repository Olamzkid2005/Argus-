"""Verify command for the Argus CLI.

Phase 10 replaces the old heuristic — "the verifier did not reproduce it, so it
must be fixed" — with the failure-to-pass gate in :mod:`runtime.fix_gate`.

A finding is reported **fixed** only when a new observation, recorded after the
claim under the same procedure that established the issue, completed
``not_reproduced`` with something captured to compare. Everything else is
reported as **unproven** with the reason:

* no reproduced baseline — the issue was never demonstrated, so "fixed" is not
  a meaningful word for it;
* the re-check was blocked, inconclusive, unsupported or produced no signal;
* the observation could not be recorded, so there is no evidence record to
  stand behind the claim.

The re-execution itself goes through the reproduction engine, which enforces the
deterministic scope check before it sends a request. The gate consumes the
observation that check produced; it never authorizes anything itself.
"""

from __future__ import annotations

import argparse
import logging
from datetime import UTC, datetime

import cli._local_mode as local_mode
from runtime.fix_gate import (
    OBSTACLE_NOT_RECORDED,
    FixBaseline,
    FixDecision,
    FixObservation,
    FixOutcome,
    RemediationClaim,
    evaluate,
)
from runtime.fix_gate_store import (
    FixGateStore,
    FixGateUnavailable,
    get_fix_gate_store,
    new_observation_id,
)

logger = logging.getLogger("cli.cmd")


def _parse_instant(value) -> datetime | None:
    """Best-effort read of a stored instant, refusing to guess a timezone."""
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), UTC)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip())
        except ValueError:
            return None
        return parsed if parsed.tzinfo is not None else None
    return None


def _baseline_from_finding(finding: dict) -> FixBaseline | None:
    """The reproduced observation that established *finding*, when it has one.

    Uses ``database.verification_provenance.verifier_provenance_error`` — the
    same rule the graph and finding persistence apply — so a scanner's
    self-reported ``verified`` flag, a bare status column or a reproduction with
    no captured artefact is not a baseline here either.
    """
    from database.verification_provenance import verifier_provenance_error

    evidence = finding.get("evidence")
    if not isinstance(evidence, dict) or not evidence:
        return None
    try:
        error = verifier_provenance_error(
            evidence, source_tool=finding.get("source_tool")
        )
    except Exception as exc:  # noqa: BLE001 - a broken catalogue must not confirm
        logger.warning("Finding baseline could not be established: %s", exc)
        return None
    if error is not None:
        return None

    verification = evidence.get("verification")
    verification = verification if isinstance(verification, dict) else {}
    contract_id = str(
        evidence.get("verification_contract_id")
        or evidence.get("contract_id")
        or verification.get("contract_id")
        or ""
    )
    contract_version = str(
        evidence.get("verification_contract_version")
        or verification.get("contract_version")
        or ""
    )
    reproduced_at = _parse_instant(
        evidence.get("verification_timestamp") or verification.get("timestamp")
    )
    identity = (
        finding.get("id")
        or f"{finding.get('endpoint', '')}|{finding.get('type', '')}"
    )
    refs = evidence.get("proof_evidence_refs") or evidence.get("proof_control_refs")
    if not isinstance(refs, list):
        refs = []
    return FixBaseline(
        attempt_id=f"finding:{identity}",
        contract_id=contract_id,
        contract_version=contract_version,
        reproduced_at=reproduced_at,
        evidence_refs=tuple(str(ref) for ref in refs if ref),
    )


def _observation_from_result(
    result: dict, *, observed_at: datetime
) -> FixObservation:
    """Turn a verifier payload into one append-only observation."""
    verification = result.get("verification")
    verification = verification if isinstance(verification, dict) else {}
    verified = verification.get("verified")
    status = str(verification.get("proof_status") or "").strip().lower()
    if not status:
        # A payload without the canonical vocabulary is read conservatively: a
        # real reproduction is the only thing it can establish, and "the
        # verifier said false" is a completed negative only when it said so.
        if verified is True:
            status = "reproduced"
        elif verified is False:
            status = "not_reproduced"
        else:
            status = "inconclusive"
    controls = verification.get("controls") or []
    if not isinstance(controls, list):
        controls = []
    error = verification.get("error")
    return FixObservation(
        observation_id=new_observation_id(),
        observed_at=observed_at,
        proof_status=status,
        reproduced=verified if isinstance(verified, bool) else None,
        completed=not error,
        contract_id=str(verification.get("contract_id") or ""),
        contract_version=str(verification.get("contract_version") or ""),
        verifier_id=str(verification.get("verifier_id") or ""),
        verifier_version=str(verification.get("verifier_version") or ""),
        control_refs=tuple(str(control) for control in controls if control),
        error=None if error is None else str(error),
        blocked_reason=str(verification.get("blocked_reason") or ""),
    )


def _decide(
    store: FixGateStore | None,
    *,
    claim: RemediationClaim,
    baseline: FixBaseline | None,
    observation: FixObservation,
) -> FixDecision:
    """Record the attempt, then let the gate read its verdict back.

    Every attempt is persisted, with or without a reproduced baseline: the
    record is the evidence that the attempt happened, and a finding without a
    baseline still has to show one next time. The verdict is never taken from
    an in-memory reading; it is recomputed from the stored observation. A claim
    that cannot be recorded therefore cannot be reported fixed, which is what
    "a new evidence record per attempt" means.
    """
    if store is None:
        return FixDecision(
            outcome=FixOutcome.UNPROVEN,
            reason="no remediation store is available to record the attempt",
            obstacle=OBSTACLE_NOT_RECORDED,
            requires_re_execution=True,
        )
    try:
        # The note written beside the attempt is derived from this observation
        # alone (the claim is new, so no other post-claim attempt exists). The
        # authoritative verdict is still read back from the store afterwards.
        provisional = evaluate(
            claim, baseline=baseline, observations=[observation]
        )
        stored = store.record_claim(claim, baseline=baseline)
        store.record_observation(
            stored.claim_id, observation, decision=provisional
        )
        decision = store.evaluate(stored.claim_id)
    except FixGateUnavailable as exc:
        logger.warning("Remediation attempt was not recorded: %s", exc)
        return FixDecision(
            outcome=FixOutcome.UNPROVEN,
            reason=f"the observation could not be recorded: {exc}",
            obstacle=OBSTACLE_NOT_RECORDED,
            requires_re_execution=True,
        )
    if decision is None:  # pragma: no cover - the claim was just written
        return FixDecision(
            outcome=FixOutcome.UNPROVEN,
            reason="the recorded claim could not be read back",
            obstacle=OBSTACLE_NOT_RECORDED,
            requires_re_execution=True,
        )
    return decision


def _remediation_evidence(entry: dict) -> dict:
    """The evidence block persisted on the finding for this re-check."""
    decision = entry.get("gate") or {}
    return {
        "verified": entry.get("status") == "STILL_PRESENT",
        "status": entry.get("status", ""),
        "obstacle": decision.get("obstacle", ""),
        "reason": decision.get("reason", ""),
        "observation_id": decision.get("observation_id", ""),
        "contract_id": decision.get("contract_id", ""),
        "scope_reference": decision.get("scope_reference", ""),
        "timestamp": __import__("time").time(),
    }


def cmd_verify(args: argparse.Namespace) -> int:
    """Re-verify engagement findings and produce a remediation diff.

    Usage:
        argus verify <engagement_id>
        argus verify <engagement_id> --output verify-report.json
        argus verify <engagement_id> --local
        argus verify <engagement_id> --db assessments.db
    """
    import copy

    from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

    db_path = local_mode._apply_local_mode(getattr(args, "local", False), getattr(args, "db", None))
    engagement_id = args.engagement_id
    output_path = getattr(args, "output", None)

    try:
        # Load engagement and findings
        eng_repo = SQLiteEngagementRepo(db_path)
        finding_repo = SQLiteFindingRepo(db_path)

        eng = eng_repo.find_by_id(engagement_id)
        if eng is None:
            logger.error("Engagement %s not found", engagement_id[:8])
            print(f"Error: Engagement {engagement_id[:8]} not found.")
            eng_repo.close()
            finding_repo.close()
            return 1

        findings, total = finding_repo.get_findings_by_engagement(
            engagement_id, limit=1000
        )

        if not findings:
            logger.info("No findings found for engagement %s", engagement_id[:8])
            print(f"Engagement {engagement_id[:8]} has no findings to verify.")
            eng_repo.close()
            finding_repo.close()
            return 0

        # Verifiable finding types (ones with registered verifiers)
        verifiable_types = local_mode._VERIFIABLE_FINDING_TYPES

        # Snapshot original state
        original_map: dict[str, dict] = {}
        for f in findings:
            ftype = (f.get("type") or "").lower().replace("-", "_").replace(" ", "_")
            if ftype in verifiable_types:
                key = (f.get("endpoint", ""), ftype)
                original_map[key] = copy.deepcopy(f)

        if not original_map:
            logger.info(
                "No verifiable findings (SQLi/XSS/OpenRedirect) for engagement %s",
                engagement_id[:8],
            )
            print(f"No verifiable findings found for engagement {engagement_id[:8]}.")
            eng_repo.close()
            finding_repo.close()
            return 0

        logger.info(
            "Re-verifying %d finding(s) for engagement %s...",
            len(original_map),
            engagement_id[:8],
        )

        # The claim instant is captured before anything is re-executed, so an
        # observation recorded by this run is strictly after the claim and a
        # stored observation from an earlier run can never be mistaken for it.
        claimed_at = datetime.now(UTC)

        # ── Re-run verification ──
        import asyncio

        findings_list = list(original_map.values())

        async def _run_verifications() -> list[dict]:
            from tools.finding_verifier import verify_finding as _vf

            results = await asyncio.gather(
                *(_vf(dict(f), engagement_id=engagement_id) for f in findings_list),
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
            thread.join(timeout=120)
            results = results_container
        else:
            results = asyncio.run(_run_verifications())

        # ── Compute diff through the failure-to-pass gate ──
        # The finding store this command reads is SQLite, so the remediation
        # chain is kept beside it rather than in a PostgreSQL engagement that a
        # local run does not have.
        try:
            store = get_fix_gate_store(db_path, force_backend="sqlite")
        except FixGateUnavailable as exc:
            logger.warning("Remediation store unavailable: %s", exc)
            store = None

        still_present: list[dict] = []
        fixed: list[dict] = []
        unproven: list[dict] = []
        verification_errors: list[dict] = []

        for i, result in enumerate(results):
            if i >= len(findings_list):
                break
            original = findings_list[i]

            if isinstance(result, Exception):
                verification_errors.append({
                    "finding": original,
                    "error": str(result),
                })
                continue

            observed_at = datetime.now(UTC)
            verification = result.get("verification", {}) or {}
            observation = _observation_from_result(result, observed_at=observed_at)
            baseline = _baseline_from_finding(original)
            identity = (
                original.get("id")
                or f"{original.get('endpoint', '')}|{original.get('type', '')}"
            )
            claim = RemediationClaim(
                engagement_id=engagement_id,
                finding_id=str(identity),
                issue=str(original.get("type", "")),
                corrective_action="re-check after reported remediation",
                claimed_at=claimed_at,
                claimed_by="argus verify",
            )
            decision = _decide(
                store, claim=claim, baseline=baseline, observation=observation
            )

            entry = {
                "endpoint": original.get("endpoint", ""),
                "type": original.get("type", ""),
                "original_severity": original.get("severity", "INFO"),
                "original_confidence": original.get("confidence", 0),
                "verifier_confidence": verification.get("confidence", ""),
                "verified": verification.get("verified", False),
                "reason": verification.get("reason", ""),
                "original_status": original.get("status", "UNKNOWN"),
                "gate": decision.to_dict(),
            }

            if decision.outcome is FixOutcome.STILL_PRESENT:
                entry["status"] = "STILL_PRESENT"
                still_present.append(entry)
            elif decision.outcome is FixOutcome.FIXED:
                entry["status"] = "FIXED"
                fixed.append(entry)
            else:
                entry["status"] = "UNPROVEN"
                unproven.append(entry)

        # ── Update findings in SQLite with verification evidence ──
        def _persist(entries: list[dict], *, confidence: float) -> None:
            for entry in entries:
                original = original_map.get(
                    (
                        entry["endpoint"],
                        entry["type"].lower().replace("-", "_").replace(" ", "_"),
                    ),
                    {},
                )
                if not original:
                    continue
                try:
                    evidence = {
                        **(original.get("evidence") or {}),
                        "remediation_verification": _remediation_evidence(entry),
                    }
                    original_id = str(original.get("id") or "").strip()
                    update = getattr(finding_repo, "update_finding", None)
                    if original_id and callable(update):
                        # Attach the re-check to the original finding row; a
                        # new insert would duplicate it.
                        updated = update(
                            original_id,
                            engagement_id=engagement_id,
                            evidence=evidence,
                            confidence=confidence,
                        )
                        if not updated:
                            logger.debug(
                                "Finding %s was not updated", original_id[:8]
                            )
                        continue
                    finding_repo.create_finding(
                        engagement_id=engagement_id,
                        finding_type=original.get("type", ""),
                        severity=original.get("severity", "INFO"),
                        endpoint=original.get("endpoint", ""),
                        evidence=evidence,
                        confidence=confidence,
                        source_tool=original.get("source_tool", "verification"),
                    )
                except Exception as e:
                    logger.debug("Failed to update finding: %s", e)

        _persist(still_present, confidence=0.85)
        _persist(fixed, confidence=0.15)

        # ── Build and output diff report ──
        diff_report = {
            "engagement_id": engagement_id,
            "target": eng.get("target_url", ""),
            "timestamp": __import__("time").time(),
            "summary": {
                "total_original": len(original_map),
                "still_present": len(still_present),
                "fixed": len(fixed),
                "unproven": len(unproven),
                "verification_errors": len(verification_errors),
            },
            "still_present": still_present,
            "fixed": fixed,
            "unproven": unproven,
            "verification_errors": verification_errors,
        }

        # Print summary
        print("\n  Remediation Verification Report")
        print(f"  {'=' * 54}")
        print(f"  Engagement:  {engagement_id[:8]}")
        print(f"  Target:      {eng.get('target_url', '')}")
        print(f"  Findings:    {len(original_map)} verifiable, "
              f"{diff_report['summary']['still_present']} still present, "
              f"{diff_report['summary']['fixed']} fixed, "
              f"{diff_report['summary']['unproven']} unproven")
        print()

        if still_present:
            print(f"  {'Still Present':^54}")
            print(f"  {'-' * 54}")
            for f in still_present:
                print(f"    [{f['original_severity']}] {f['type']} @ {f['endpoint'][:50]}")
            print()

        if fixed:
            print(f"  {'Fixed (re-checked)':^54}")
            print(f"  {'-' * 54}")
            for f in fixed:
                print(f"    [{f['original_severity']}] {f['type']} @ {f['endpoint'][:50]}")
            print()

        if unproven:
            print(f"  {'Not Reproduced / Unproven':^54}")
            print(f"  {'-' * 54}")
            for f in unproven:
                print(
                    f"    [{f['original_severity']}] {f['type']} @ "
                    f"{f['endpoint'][:30]} — {f['gate'].get('reason', '')[:40]}"
                )
            print()

        if verification_errors:
            print(f"  {'Verification Errors':^54}")
            print(f"  {'-' * 54}")
            for f in verification_errors:
                print(f"    {f['finding'].get('type', '?')} @ {f['finding'].get('endpoint', '?')[:40]}: {f['error'][:40]}")
            print()

        # Save to file if requested
        if output_path:
            import json as _json
            with open(output_path, "w") as f:
                _json.dump(diff_report, f, indent=2, default=str)
            logger.info("Verification report written to %s", output_path)
        else:
            import json as _json
            print(_json.dumps(diff_report, indent=2, default=str))

        eng_repo.close()
        finding_repo.close()
        logger.info(
            "Verification complete: %d still present, %d fixed, %d unproven",
            len(still_present),
            len(fixed),
            len(unproven),
        )
        return 0

    except Exception as e:
        logger.error("Verification failed: %s", e)
        print(f"Error: Verification failed: {e}")
        return 1
