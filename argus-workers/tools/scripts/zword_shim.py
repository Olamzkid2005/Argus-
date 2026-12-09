#!/usr/bin/env python3
"""CLI shim exposing Zword's static-analysis operations to the Argus worker.

The MCP worker runs every declarative tool as a subprocess
(``tools/definitions/zword_*.yaml`` -> ``python3 .../zword_shim.py --op ...``),
so this file is the only place an operation's arguments are turned into a
Zword command. It prints exactly one JSON document — the same normalised shape
``tools/zword_backend.py`` returns — so the MCP result, the findings parser and
any operator reading the log all see one contract.

Exit status is 0 when the operation succeeded and 1 otherwise. A failure still
prints the JSON document (with ``error``), because the caller is a tool
pipeline that reads stdout before it looks at the exit code.

Usage:
    zword_shim.py --op availability
    zword_shim.py --op import_artifact --artifact ./sample --engagement-id ENG-1
    zword_shim.py --op decompile --artifact ./sample --function main
    zword_shim.py --op diff_binaries --artifact ./v1 --artifact-b ./v2 --view changed
"""

from __future__ import annotations

import argparse
import json
import os
import sys

# The worker imports its modules from ``argus-workers/``; do the same here so
# this script works both from the MCP server and from a plain shell.
_WORKER_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _WORKER_ROOT not in sys.path:
    sys.path.insert(0, _WORKER_ROOT)

from tools import zword_backend  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zword_shim",
        description="Run one Zword static-analysis operation for Argus REA.",
    )
    parser.add_argument(
        "--op",
        required=True,
        help=(
            "operation: " + ", ".join(zword_backend.OPERATIONS) + ", or 'availability'"
        ),
    )
    parser.add_argument("--artifact", help="approved sample (inside the import directory)")
    parser.add_argument("--artifact-b", help="second sample, for diff_binaries")
    parser.add_argument("--function", help="function name, or an address written with 0x")
    parser.add_argument("--address", help="function start address, hexadecimal")
    parser.add_argument("--text", help="string text to locate, for find_string")
    parser.add_argument(
        "--view",
        default=None,
        help="diff view: summary, changed, identical, added, removed, unmatched or pair",
    )
    parser.add_argument("--engagement-id", help="engagement this analysis belongs to")
    parser.add_argument("--timeout", type=int, default=None, help="per-call timeout in seconds")
    parser.add_argument(
        "--no-evidence",
        action="store_true",
        help="skip writing the analysis record (tests and dry runs)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.op == "availability":
        install = zword_backend.detect_install()
        document = {
            "tool": "zword",
            "operation": "availability",
            "success": install.available,
            "status": "ok" if install.available else "unavailable",
            "disabled": zword_backend.disabled_by_operator(),
            "zword": install.to_dict(),
            "import_root": str(zword_backend.import_root()),
            "source_roots": [str(root) for root in zword_backend.source_roots()],
            "evidence_dir": str(zword_backend.evidence_dir()),
            "max_bytes": zword_backend.max_bytes(),
            "timeout_seconds": zword_backend.timeout_seconds(),
            "operations": list(zword_backend.OPERATIONS),
        }
        print(json.dumps(document, default=str))
        return 0 if install.available else 1

    result = zword_backend.run(
        args.op,
        artifact=args.artifact,
        artifact_b=args.artifact_b,
        function=args.function,
        address=args.address,
        text=args.text,
        view=args.view,
        engagement_id=args.engagement_id,
        timeout=args.timeout,
        write_evidence=not args.no_evidence,
    )
    print(json.dumps(result.to_dict(), default=str))
    return 0 if result.success else 1


if __name__ == "__main__":
    sys.exit(main())
