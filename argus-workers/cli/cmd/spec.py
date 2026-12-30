"""``argus spec`` — inspect and query the SPEC experience catalogue.

Subcommands:

* ``list``   — the catalogue, newest first (``--kind``, ``--state``, ``--limit``)
* ``show``   — one experience with its evidence, lineage and applicability
* ``stats``  — aggregate state of the catalogue and the learning queue
* ``recall`` — run an explicit recall for an objective and print the packet

Everything is read-only except recall, which only reads too. Learning happens
in the assessment loop; the operator does not manage the knowledge base by hand.
"""

from __future__ import annotations

import argparse
import json


def _service(args: argparse.Namespace):
    """Build the service for this invocation's backend."""
    if getattr(args, "local", False):
        import cli._local_mode as local_mode

        local_mode._apply_local_mode(True, getattr(args, "db", None))
    from spec.service import SpecService
    from spec.store import get_spec_store

    db_path = getattr(args, "db", None)
    store = get_spec_store(db_path) if db_path else get_spec_store()
    return SpecService(store)


def _print_experience(record) -> None:
    print(f"Experience  : {record.experience_id}")
    print(f"Kind       : {record.record_kind}   State: {record.state}   Outcome: {record.outcome}")
    print(f"Category   : {record.category or '(none)'}")
    print(f"Objective  : {record.objective or '(none)'}")
    if getattr(record, "intent_meaning", ""):
        print(f"Means      : {record.intent_meaning}")
    if record.tool_sequence:
        print(f"Tools      : {', '.join(record.tool_sequence)}")
    print(f"Source     : engagement {record.source_engagement_id or '(unknown)'}")
    if record.environment.platform or record.environment.operating_system:
        print(
            "Environment: "
            + " / ".join(
                part
                for part in (
                    record.environment.platform,
                    record.environment.operating_system,
                    record.environment.service,
                    record.environment.service_version,
                )
                if part
            )
        )
    if record.verification_contract_id:
        print(
            f"Verification: {record.verification_contract_id} "
            f"v{record.verification_contract_version} "
            f"({record.verifier_id} {record.verifier_version}, "
            f"proof {record.proof_status or 'unknown'})"
        )
    print(f"Independently verified: {'yes' if record.independently_verified else 'no'}")
    if record.evidence_refs:
        print(f"Evidence   : {', '.join(record.evidence_refs[:6])}")
    print(
        f"Reuse      : {record.verified_environment_count} verified environment(s), "
        f"applicability {record.reusability.applicability_confidence:.2f}, "
        f"last verified {record.reusability.last_verified_at or 'never'}"
    )
    if record.variant_of:
        print(f"Variant of : {record.variant_of}")
    if record.superseded_by:
        print(f"Superseded : {record.superseded_by}")
    if record.differences_from_parent:
        print("Differences: " + "; ".join(record.differences_from_parent))
    if record.error:
        print(f"Error      : {record.error}")


def _resolve_cli_tenant(args: argparse.Namespace) -> str:
    """The tenant this command reads, or "" (which every read treats as none).

    It comes from an explicit ``--engagement-id`` (resolved through the
    engagement record, never trusted as given) or, when the local catalogue
    holds exactly one tenant, from that stored owner. Anything ambiguous fails
    closed: the operator must name the engagement.
    """
    engagement_id = str(getattr(args, "engagement_id", "") or "")
    if engagement_id:
        from spec.tenancy import resolve_engagement_tenant

        return resolve_engagement_tenant(engagement_id, require=False)

    try:
        tenants = _service(args).store.known_tenants()
    except Exception:  # noqa: BLE001 - an unreadable catalogue has no tenant
        return ""
    # Unambiguous only when exactly one tenant owns records here.
    return next(iter(tenants)) if len(tenants) == 1 else ""


def _require_tenant(args: argparse.Namespace) -> str:
    tenant = _resolve_cli_tenant(args)
    if not tenant:
        raise SystemExit(
            "error: a tenant context is required; pass --engagement-id <id> "
            "(the catalogue is never read globally)"
        )
    return tenant


def cmd_spec(args: argparse.Namespace) -> int:
    action = str(getattr(args, "spec_command", "") or "")
    try:
        service = _service(args)
    except Exception as exc:  # noqa: BLE001 - reported, not hidden
        print(f"error: could not open the SPEC store: {exc}")
        return 2

    try:
        if action == "remember":
            outcome = service.learn_intent(
                str(getattr(args, "engagement_id", "") or ""),
                str(getattr(args, "phrase", "") or ""),
                str(getattr(args, "meaning", "") or ""),
            )
            if getattr(args, "json", False):
                print(json.dumps(outcome, indent=2, default=str))
            elif not outcome.get("recorded"):
                print(f"error: {outcome.get('reason', 'the intent was not recorded')}")
            else:
                print(
                    f'SPEC updated: "{outcome["phrase"]}" means '
                    f'"{outcome["meaning"]}"'
                )
                print(
                    f"Tenant     : {outcome['tenant_id']} "
                    f"(intent {outcome['experience_id']}, {outcome['relation']})"
                )
                from spec.intent import NOT_AUTHORIZATION

                print(f"Limit      : {NOT_AUTHORIZATION}")
            return 0 if outcome.get("recorded") else 1

        if action == "list":
            records = service.list_experiences(
                _require_tenant(args),
                limit=int(getattr(args, "limit", 50) or 50),
                kind=str(getattr(args, "kind", "") or ""),
                state=str(getattr(args, "state", "") or ""),
            )
            if getattr(args, "json", False):
                print(json.dumps([r.to_dict() for r in records], indent=2, default=str))
                return 0
            if not records:
                print("No experiences recorded yet.")
                return 0
            for record in records:
                verified = "verified" if record.is_reusable else record.state
                # An intent is a stated meaning: print the meaning, not only the
                # phrase, so the line cannot read like a procedure.
                body = record.objective
                if record.record_kind == "intent" and getattr(
                    record, "intent_meaning", ""
                ):
                    body = f"{record.intent_phrase} means {record.intent_meaning}"
                print(
                    f"{record.experience_id}  {record.record_kind:10} {verified:12} "
                    f"{record.category or '-':24} {body[:72]}"
                )
            return 0

        if action == "show":
            record = service.get_experience(
                _require_tenant(args), getattr(args, "experience_id", "")
            )
            if record is None:
                print(f"error: no experience {getattr(args, 'experience_id', '')!r}")
                return 1
            if getattr(args, "json", False):
                print(json.dumps(record.to_dict(), indent=2, default=str))
            else:
                _print_experience(record)
            return 0

        if action == "stats":
            stats = service.stats(_require_tenant(args))
            if getattr(args, "json", False):
                print(json.dumps(stats, indent=2, default=str))
                return 0
            print(f"Backend     : {stats.get('backend')}")
            print(f"Total       : {stats.get('total', 0)}")
            print(f"Experiences : {stats.get('experiences', 0)}  (reusable: {stats.get('reusable', 0)})")
            print(f"Diagnostics : {stats.get('diagnostics', 0)}")
            if stats.get("by_state"):
                print(
                    "States      : "
                    + ", ".join(f"{k}={v}" for k, v in sorted(stats["by_state"].items()))
                )
            if stats.get("by_category"):
                print(
                    "Categories  : "
                    + ", ".join(
                        f"{k}={v}" for k, v in sorted(stats["by_category"].items())
                    )
                )
            print(
                f"Queue       : {stats.get('queue_pending', 0)} pending, "
                f"{stats.get('queue_dropped', 0)} dropped"
            )
            if stats.get("error"):
                print(f"Error       : {stats['error']}")
            return 0

        if action == "audit":
            tenant = _require_tenant(args)
            if getattr(args, "reconcile", False):
                issues = service.reconcile_dangling_proofs(
                    tenant, apply=bool(getattr(args, "apply", False))
                )
                if getattr(args, "json", False):
                    print(json.dumps(issues, indent=2, default=str))
                    return 0
                if not issues:
                    print("No dangling verification proofs.")
                    return 0
                mode = "quarantined" if getattr(args, "apply", False) else "dry-run"
                print(f"{len(issues)} dangling verification proof(s) ({mode}):")
                for issue in issues:
                    print(
                        f"{issue['experience_id']}  result={issue['verification_result_id']}  "
                        f"{issue['issue']}"
                    )
                return 0
            records = service.audit_provenance(tenant)
            if getattr(args, "json", False):
                print(json.dumps([r.to_dict() for r in records], indent=2, default=str))
                return 0
            if not records:
                print("No mismatched provenance records.")
                return 0
            print(
                f"{len(records)} record(s) with mismatched source/evidence engagement:"
            )
            for record in records:
                print(
                    f"{record.experience_id}  source={record.source_engagement_id}  "
                    f"evidence={record.evidence_engagement_id}"
                )
            return 0

        if action == "recall":
            result = service.recall_for_objective(
                getattr(args, "objective", ""),
                category=str(getattr(args, "category", "") or ""),
                engagement_id=str(getattr(args, "engagement_id", "") or ""),
                limit=int(getattr(args, "limit", 3) or 3),
            )
            if getattr(args, "json", False):
                print(json.dumps(result.to_dict(), indent=2, default=str))
                return 0
            print(f"Reason: {result.reason}")
            print(result.packet or "(no applicable experience)")
            return 0
    finally:
        service.stop()

    print("error: unknown spec action")
    return 2
