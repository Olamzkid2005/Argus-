"""``argus scope`` — read-only view of an engagement's effective authorization.

Phase 4. The scope primitives already existed; they had no command, so an
operator had to read the source to answer "what is this engagement authorized
to touch, and where did that decision come from?".

Two modes:

``argus scope [ENGAGEMENT]``
    Print the resolved effective scope: the policy (allowlist / unscoped /
    deny-all), the source it was resolved from, whether execution is authorized
    at all, and the allowlisted domains and IP ranges.

``argus scope [ENGAGEMENT] --check TARGET [TARGET ...]``
    Ask the execution boundary itself — ``tools.scope_validator.authorize_target``
    — whether a target is within the authorized scope. This is the same
    authority every dispatch path uses for the *target* decision, so the answer
    includes the Phase 6 policy narrowing of targets. No request is made to the
    target; a policy denial is audited exactly as it would be at dispatch.

**What a check does and does not answer.** It answers *target-scope
authorization*. It does not answer *dispatch eligibility*: the full gate
(`runtime.engagement_policy.evaluate_execution_gate`) additionally evaluates the
policy's expiry, testing windows, authentication requirements and permitted or
prohibited methods, and it needs a tool identity this command does not have.
The output says so rather than implying a target check is a run permit.

**Three different statements, kept apart.** A run scope is a real authority
where it is *published*: `tools.scope_validator.ExecutionScopeValidator` accepts
a supplied `run_scope` as one of its two authorities, and `validate_target_scope`
falls back to the process-published scope (`set_process_scope`) before the
environment. So the distinction this command reports is:

* **Current authorization** — what `resolve_effective_scope` plus
  `authorize_target` decide *in this process*, reported in the main block and
  by `--check`. `authorize_target` falls back to the process-published run
  scope, so that scope is part of the current authority too: when one is
  published for this engagement the report says so and the top-level status
  reflects it, instead of reporting deny-all beside an IN SCOPE check.
* **Historical run scope** — the scope a previous local run persisted under
  ``engagements.metadata.scope_config``. It is printed in its own block and is
  not re-published to authorize a new check: turning a historical record into a
  current authorization is a policy decision, not a report.
* **Dispatch eligibility** — the full policy gate, which this command does not
  evaluate.

A fresh CLI process has no published run scope, which is why an engagement whose
last run carried one can still resolve to deny-all here. The output says so
instead of implying the check ignored the authority.

This command never makes a scope decision of its own and never widens one: it
reports what the existing resolver and authorizer decide.
"""

from __future__ import annotations

import argparse
import json

#: Exit codes, kept stable for scripts.
EXIT_AUTHORIZED = 0
EXIT_DENIED = 1
EXIT_ERROR = 2

#: Stated beside the historical run scope, so it is not read as the current one.
RUN_SCOPE_NOTE = (
    "historical record from the last local run. It is not re-published by this "
    "process, so --check does not authorize by it; where a run scope IS "
    "published (set_process_scope / ExecutionScopeValidator(run_scope=...)) it "
    "is an authority for that execution"
)

#: Stated beside every check, so a target decision is not read as a run permit.
DISPATCH_NOTE = (
    "target-scope authorization only — dispatch eligibility also requires the "
    "engagement policy gate (expiry, testing windows, authentication, permitted "
    "methods) via runtime.engagement_policy.evaluate_execution_gate, which this "
    "read-only command does not evaluate"
)


def _read_local_run_scope(args: argparse.Namespace, engagement_id: str) -> dict:
    """The scope a local run persisted, or ``{}`` when there is none.

    Read straight from the local engagement record. This is informational: a
    run scope is not an authorization, so it never feeds the decision above.
    """
    if not engagement_id:
        return {}
    try:
        from cli.cmd._findings import resolve_db_path
        from database.sqlite_backend import SQLiteEngagementRepo

        repo = SQLiteEngagementRepo(resolve_db_path(args))
        try:
            engagement = repo.find_by_id(engagement_id)
        finally:
            repo.close()
    except Exception:  # noqa: BLE001 — an unreadable record is reported as absent
        return {}
    if not engagement:
        return {}
    metadata = engagement.get("metadata")
    if isinstance(metadata, str) and metadata:
        try:
            metadata = json.loads(metadata)
        except (TypeError, ValueError):
            return {}
    if not isinstance(metadata, dict):
        return {}
    scope_config = metadata.get("scope_config")
    return scope_config if isinstance(scope_config, dict) else {}


def _print_scope(payload: dict) -> None:
    print(f"Engagement : {payload['engagement_id'] or '(none — environment scope)'}")
    print(f"Policy     : {payload['policy']}")
    print(f"Source     : {payload['source']}")
    published = payload["published_run_scope"]
    if payload["error"]:
        # An unreadable authority is an outage, not "no scope configured".
        print(f"Authority  : UNAVAILABLE — {payload['error']}")
    elif published:
        print("Authority  : available (published run scope in this process)")
    elif payload["scope_authority_available"]:
        print("Authority  : available (an authorization source permits execution)")
    else:
        print("Authority  : deny-all (no source permits any target)")
    if published:
        allowed = len(published.get("allowed_targets") or [])
        blocked = len(published.get("blocked_targets") or [])
        print(
            f"Published  : mode={published.get('mode', 'unknown')} "
            f"allowed={allowed} blocked={blocked}  "
            "(this process; --check uses it)"
        )
    if payload["unscoped_allowed"]:
        print("Unscoped   : permitted by ARGUS_ALLOW_UNSCOPED")
    print(f"Fingerprint: {payload['fingerprint'] or '—'}")
    domains = payload["domains"]
    ranges = payload["ip_ranges"]
    print(f"Domains    : {len(domains)}")
    for domain in domains:
        print(f"  · {domain}")
    print(f"IP ranges  : {len(ranges)}")
    for entry in ranges:
        print(f"  · {entry}")
    checks = payload["targets"]
    if checks:
        print("Target checks (no request is made):")
        for check in checks:
            verdict = "IN SCOPE" if check["authorized"] else "OUT OF SCOPE"
            print(f"  · [{verdict}] {check['target']} — {check['reason']}")
            if check.get("inherited_port"):
                print(f"      inherits port {check['inherited_port']} from its scope entry")
    else:
        print("Target auth: not evaluated — add --check <target> to ask about one")
    print(f"Dispatch   : {payload['dispatch_note']}")
    run_scope = payload["run_scope"]
    if run_scope:
        print(f"Run scope  : {payload['run_scope_note']}")
        print(f"  mode    : {run_scope.get('mode', 'unknown')}")
        for key in ("allowed_targets", "blocked_targets"):
            values = run_scope.get(key) or []
            print(f"  {key.replace('_', ' '):<8}: {len(values)}")
            for value in values:
                print(f"    · {value}")


def cmd_scope(args: argparse.Namespace) -> int:
    """Report the effective scope, and optionally decide about targets."""
    from tools.effective_scope import resolve_effective_scope

    if getattr(args, "local", False):
        # Without this the flag would claim local resolution while the resolver
        # still read PostgreSQL. In local mode there is no PostgreSQL authority,
        # so the resolver falls back to the environment allowlist or deny-all.
        import cli._local_mode as local_mode

        local_mode._apply_local_mode(True, getattr(args, "db", None))

    engagement_id = str(getattr(args, "engagement_id", "") or "")
    try:
        effective = resolve_effective_scope(engagement_id)
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not resolve scope: {exc}")
        return EXIT_ERROR

    # A scope published for this process is an authority `authorize_target`
    # consults before the environment, so a report that ignored it could say
    # deny-all beside an IN SCOPE check. There is no unkeyed lookup: without an
    # engagement there is no published authorization to report.
    from tools.scope_validator import process_scope

    published = process_scope(engagement_id) if engagement_id else None

    checks = []
    for target in getattr(args, "check", None) or []:
        from tools.scope_validator import authorize_target

        try:
            decision = authorize_target(target, engagement_id or None)
        except Exception as exc:  # noqa: BLE001 — reported, not hidden
            checks.append(
                {
                    "target": target,
                    "authorized": False,
                    "reason": f"authorization raised: {exc}",
                    "host": "",
                    "scheme": "",
                    "port": None,
                    "inherited_port": None,
                }
            )
            continue
        parsed = decision.target
        checks.append(
            {
                "target": target,
                "authorized": bool(decision.authorized),
                "reason": decision.reason,
                "host": getattr(parsed, "hostname", "") if parsed else "",
                "scheme": getattr(parsed, "scheme", "") if parsed else "",
                "port": getattr(parsed, "port", None) if parsed else None,
                "inherited_port": decision.inherited_port,
            }
        )

    payload = {
        "engagement_id": effective.engagement_id,
        "policy": effective.policy,
        "source": effective.source,
        # "authorized" is reserved for target decisions (per --check entry); this
        # says only that some authority exists that permits execution in
        # principle — including a run scope published in this process, which the
        # target authorizer consults.
        "scope_authority_available": bool(effective.authorized) or published is not None,
        "published_run_scope": published or {},
        "unscoped_allowed": bool(effective.unscoped_allowed),
        "fingerprint": effective.fingerprint,
        "domains": list(effective.scope.get("domains", [])),
        "ip_ranges": list(effective.scope.get("ipRanges", [])),
        "error": effective.error or "",
        "targets": checks,
        # What this report answers, and what it deliberately does not.
        "authorization_scope": "target_scope",
        "dispatch_eligible": None,
        "dispatch_note": DISPATCH_NOTE,
        "run_scope": _read_local_run_scope(args, engagement_id),
        "run_scope_note": RUN_SCOPE_NOTE,
        "read_only": True,
    }

    if getattr(args, "json", False):
        print(json.dumps(payload, indent=2, default=str))
    else:
        _print_scope(payload)

    if effective.unavailable:
        return EXIT_ERROR
    if any(not check["authorized"] for check in checks):
        return EXIT_DENIED
    # The exit code follows the same combined authority the report describes: a
    # published run scope authorizes this process just as a recorded one does.
    return EXIT_AUTHORIZED if payload["scope_authority_available"] else EXIT_DENIED
