"""VulnBank gap-closure operator surface: flows, provisioning, approvals, gates.

These commands make the W2/W3/W4/W6 runtime capabilities reachable from the
product instead of only from Python tests.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _flows_dir() -> Path:
    return _repo_root() / "flows" / "vulnbank"


def _load_flow(flow_id: str) -> dict:
    candidate = Path(flow_id)
    if candidate.suffix == ".json" and candidate.exists():
        return json.loads(candidate.read_text(encoding="utf-8"))
    directory = _flows_dir()
    direct = directory / f"{flow_id}.json"
    if direct.exists():
        return json.loads(direct.read_text(encoding="utf-8"))
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if str(data.get("id") or "") == flow_id or path.stem == flow_id:
            return data
    raise FileNotFoundError(
        f"unknown flow template: {flow_id!r} (looked in {directory})"
    )


def cmd_vulnbank(args: argparse.Namespace) -> int:
    action = getattr(args, "vulnbank_command", "")
    try:
        if action == "flows":
            flows = []
            for path in sorted(_flows_dir().glob("*.json")):
                try:
                    data = json.loads(path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError) as exc:
                    flows.append({"id": path.stem, "error": str(exc)})
                    continue
                flows.append(
                    {
                        "id": data.get("id") or path.stem,
                        "file": str(path),
                        "name": data.get("name", ""),
                        "lab_only": bool(data.get("lab_only")),
                        "steps": len(data.get("steps") or []),
                    }
                )
            if args.json:
                print(json.dumps(flows, indent=2, sort_keys=True))
            else:
                for item in flows:
                    print(
                        f"{item.get('id')}\tlab_only={item.get('lab_only')}\t"
                        f"steps={item.get('steps')}\t{item.get('name', '')}"
                    )
            return 0

        if action == "flow-approve":
            from security_verification.flows import approve_flow

            flow = _load_flow(args.flow_id)
            approval = approve_flow(
                args.engagement_id,
                flow["id"],
                approved_by=args.approved_by,
                target=args.target,
                reason=args.reason,
                flow=flow,
            )
            print(json.dumps(approval, indent=2, sort_keys=True))
            return 0

        if action == "flow-run":
            from security_verification.common import build_guard
            from security_verification.flows import run_flow

            flow = _load_flow(args.flow_id)
            identities = json.loads(args.identities) if args.identities else {}
            guard = build_guard(
                engagement_id=args.engagement_id, allowed_targets=[args.target]
            )
            result = run_flow(
                flow,
                target=args.target,
                identities=identities,
                guard=guard,
                engagement_id=args.engagement_id,
                dry_run=args.dry_run,
            )
            print(json.dumps(result, indent=2, sort_keys=True, default=str))
            return 0 if result.get("executed", True) or args.dry_run else 1

        if action == "lab-approve":
            from security_verification.flows import approve_lab_target

            record = approve_lab_target(
                args.engagement_id,
                args.target,
                approved_by=args.approved_by,
                reason=args.reason,
            )
            print(json.dumps(record, indent=2, sort_keys=True))
            return 0

        if action == "provision-enable":
            from security_verification.provisioning import enable_provisioning

            record = enable_provisioning(
                args.engagement_id,
                enabled=not args.disable,
                retention_days=args.retention_days,
                max_accounts=args.max_accounts,
            )
            print(json.dumps(record, indent=2, sort_keys=True))
            return 0

        if action == "provision-approve":
            from security_verification.provisioning import approve_privileged_creation

            record = approve_privileged_creation(
                args.engagement_id, approved_by=args.approved_by, reason=args.reason
            )
            print(json.dumps(record, indent=2, sort_keys=True))
            return 0

        if action == "rate-limit-approve":
            from security_verification.rate_limit import approve_rate_limit

            record = approve_rate_limit(
                args.engagement_id,
                args.endpoint_class,
                approved_by=args.approved_by,
                target=args.target,
                reason=args.reason,
            )
            print(json.dumps(record, indent=2, sort_keys=True))
            return 0

        if action == "promotion-gate":
            from security_coverage.promotion_gate import validate_promotion_gate

            issues = validate_promotion_gate()
            if args.json:
                print(json.dumps({"ok": not issues, "issues": issues}, indent=2))
            elif issues:
                for issue in issues:
                    print(f"- {issue}")
            else:
                print("coverage promotion gate: OK")
            return 1 if issues else 0

        if action == "health":
            from tools import tool_health_check

            argv: list[str] = []
            if args.results:
                argv += ["--results", args.results]
            if args.json:
                argv.append("--json")
            return tool_health_check.main(argv)

        if action == "regression":
            from tools import vulnbank_regression

            argv = ["--target", args.target]
            if args.checklist:
                argv += ["--checklist", args.checklist]
            for flag, value in (
                ("--records", args.records),
                ("--engagement-id", args.engagement_id),
                ("--matrix", args.matrix),
                ("--health-records", args.health_records),
            ):
                if value:
                    argv += [flag, value]
            if args.dry_run:
                argv.append("--dry-run")
            if args.json:
                argv.append("--json")
            return vulnbank_regression.main(argv)
    except Exception as exc:  # noqa: BLE001 - surface operator errors cleanly
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print("usage: argus vulnbank {flows,flow-approve,flow-run,lab-approve,"
          "provision-enable,provision-approve,rate-limit-approve,promotion-gate,"
          "health,regression}")
    return 2
