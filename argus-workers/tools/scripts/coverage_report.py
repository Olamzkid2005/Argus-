#!/usr/bin/env python3
"""Read-only coverage report shim backing the `coverage_report` tool.

The agent can ask what Argus actually covered without leaving the assessment
loop. The shim only reads: it does not run a tool, write a finding, widen scope
or mutate an annotation. When the ledger is unavailable it returns an explicit
`available: false` object so the caller can report the reason instead of
treating an empty result as zero coverage.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engagement", required=True)
    parser.add_argument("--run", default="")
    parser.add_argument("--target", default="")
    parser.add_argument("--format", choices=["json", "markdown"], default="json")
    # The MCP layer may pass the scan target to every tool; accept and ignore
    # it so a harmless argument cannot make the report fail.
    parser.add_argument("--extra", default=None)
    args = parser.parse_args()

    try:
        from security_coverage.reporting import render_markdown
        from security_coverage.repository import CoverageUnavailable
        from security_coverage.service import CoverageService
        from security_coverage.taxonomy import TaxonomyError
    except Exception as exc:  # noqa: BLE001 - report an import failure as JSON
        print(json.dumps({"available": False, "reason": f"import_failed: {exc}"}))
        return 1

    try:
        service = CoverageService.load()
    except TaxonomyError as exc:
        print(json.dumps({"available": False, "reason": f"taxonomy_invalid: {exc}"}))
        return 1

    try:
        summary = service.engagement_summary(
            args.engagement,
            target=args.target,
            run_id=args.run,
        )
    except CoverageUnavailable as exc:
        print(
            json.dumps(
                {
                    "available": False,
                    "reason": exc.reason,
                    "note": (
                        "Capability coverage is still available through "
                        "CoverageService.capability_snapshot(); execution and "
                        "evidence coverage require the PostgreSQL ledger."
                    ),
                }
            )
        )
        return 0

    if args.format == "markdown":
        print(render_markdown(summary, service.taxonomy))
    else:
        print(json.dumps({"available": True, "coverage": summary.as_dict()}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
