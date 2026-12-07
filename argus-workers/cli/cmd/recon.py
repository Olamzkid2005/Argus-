"""``argus recon`` — run only the reconnaissance phase.

Phase 4. Recon already runs inside ``argus assess`` and ``argus scan``;
`Orchestrator.run_recon` is a separate entry point, but nothing exposed it, so
an operator could not iterate on discovery without also scanning.

This command is a wrapper, not a second execution path: it creates the same
local engagement ``scan`` does and calls the orchestrator's existing
``run_recon``, so scope resolution, the tool-level guards and persisted
authorized scope all behave exactly as they do in an assessment.

``--dry-run`` lists the recon-capable tools the registry declares and makes no
engagement and no request.
"""

from __future__ import annotations

import argparse
import json
import logging
import uuid
from typing import Any

import cli._local_mode as local_mode

logger = logging.getLogger("cli.cmd")


def recon_tool_names() -> list[str]:
    """Registry tools that declare the recon phase, sorted for stable output."""
    from tool_definitions import TOOLS

    names = [
        name
        for name, definition in TOOLS.items()
        if "recon" in (getattr(definition, "phases", None) or [])
    ]
    return sorted(names)


def _print_dry_run(target: str, aggressiveness: str) -> int:
    try:
        names = recon_tool_names()
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not read the tool registry: {exc}")
        return 2
    print("Recon dry run — no engagement created, no request made")
    print(f"Target       : {target}")
    print(f"Aggressiveness: {aggressiveness}")
    print(f"Registry tools declaring 'recon': {len(names)}")
    for name in names:
        print(f"  · {name}")
    print(
        "Which of these actually run, and in what order, is decided by the "
        "orchestrator at run time (availability, adaptive plan and scope)."
    )
    return 0


def cmd_recon(args: argparse.Namespace) -> int:
    """Run the recon phase only, through the existing orchestrator."""
    from orchestrator_pkg.orchestrator import Orchestrator

    target = str(getattr(args, "target", "") or "")
    if not target:
        print("error: a target is required")
        return 2
    aggressiveness = getattr(args, "aggressiveness", None) or "moderate"

    if getattr(args, "dry_run", False):
        return _print_dry_run(target, aggressiveness)

    engagement_id = str(uuid.uuid4())
    db_path = local_mode._apply_local_mode(
        bool(getattr(args, "local", False)), getattr(args, "db", None)
    )
    eng_repo, finding_repo = local_mode._setup_local_mode(db_path)
    engagement = eng_repo.create(
        {
            "target_url": target,
            "org_id": "local",
            "status": "recon",
            "scan_type": "url",
        }
    )
    resolved_id = str(engagement.get("id") or engagement_id)

    orch = Orchestrator(engagement_id=resolved_id)
    orch.engagement_repo = eng_repo
    orch.finding_repo = finding_repo

    job: dict[str, Any] = {
        "type": "recon",
        "targets": [target],
        "target": target,
        "engagement_id": resolved_id,
        "scope": {"mode": "allowlist", "allowed_targets": [target]},
        "aggressiveness": aggressiveness,
        "agent_mode": False,
    }

    try:
        result = orch.run_recon(job)
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        logger.error("Recon failed: %s", exc)
        print(f"error: recon failed: {exc}")
        print(f"engagement: {resolved_id}")
        return 1

    status = str((result or {}).get("status") or "")
    if getattr(args, "format", "text") == "json":
        print(json.dumps(result, indent=2, default=str))
    else:
        print(f"Engagement : {resolved_id}")
        print(f"Target     : {target}")
        print(f"Status     : {status or 'unknown'}")
        print(f"Findings   : {(result or {}).get('findings_count', 0)}")
        if (result or {}).get("error"):
            print(f"Error      : {result['error']}")
        print(f"Next       : 'argus surface {resolved_id}' lists the discovered surface")
    return 0 if status in ("", "completed", "success") else 1
