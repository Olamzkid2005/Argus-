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
    — whether a target would be dispatched. This is the same authority every
    dispatch path uses, so the answer matches what a run would do, including the
    Phase 6 engagement policy narrowing. No request is made to the target; a
    policy denial is audited exactly as it would be at dispatch.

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


def _print_scope(payload: dict) -> None:
    print(f"Engagement : {payload['engagement_id'] or '(none — environment scope)'}")
    print(f"Policy     : {payload['policy']}")
    print(f"Source     : {payload['source']}")
    if payload["error"]:
        # An unreadable authority is an outage, not "no scope configured".
        print(f"Authority  : UNAVAILABLE — {payload['error']}")
    print(f"Authorized : {'yes' if payload['authorized'] else 'no'}")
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
            verdict = "AUTHORIZED" if check["authorized"] else "DENIED"
            print(f"  · [{verdict}] {check['target']} — {check['reason']}")
            if check.get("inherited_port"):
                print(f"      inherits port {check['inherited_port']} from its scope entry")
    elif payload["authorized"]:
        print("No --check targets given; add --check <target> to ask about one.")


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
        "authorized": bool(effective.authorized),
        "unscoped_allowed": bool(effective.unscoped_allowed),
        "fingerprint": effective.fingerprint,
        "domains": list(effective.scope.get("domains", [])),
        "ip_ranges": list(effective.scope.get("ipRanges", [])),
        "error": effective.error or "",
        "targets": checks,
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
    return EXIT_AUTHORIZED if effective.authorized else EXIT_DENIED
