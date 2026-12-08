#!/usr/bin/env python3
"""CLI shim for Argus's bounded source-map extraction capability.

ToolRunner authorizes the target, enforces egress and engagement policy, and
runs this script under the worker interpreter. The shim then:

* retrieves only the authorized origin (and re-checks engagement scope when an
  engagement id is provided),
* discovers concrete JS assets and each bundle's ``sourceMappingURL``,
* validates and parses every map independently,
* persists recovered sources through the existing AEE artifact store, and
* prints one JSON document with explicit statuses and hypotheses.

It never executes recovered JavaScript and never prints a suspected credential
value. Exit status is 0 for a completed assessment (including "no maps"), 1
for an operational failure, 2 for invalid arguments.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import uuid
from pathlib import Path

WORKER_ROOT = Path(__file__).resolve().parents[2]
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))

from source_map.extractor import SourceMapExtractor  # noqa: E402
from source_map.fetch import ScopedFetcher  # noqa: E402
from source_map.urls import normalize_target  # noqa: E402


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Authorized target URL")
    parser.add_argument(
        "--engagement-id", default="", help="Engagement id for artifacts/scope"
    )
    parser.add_argument(
        "--task-id", default="", help="Optional task id for the artifact tree"
    )
    parser.add_argument(
        "--js-url",
        action="append",
        default=[],
        help="Additional JS URL from existing recon (repeatable)",
    )
    parser.add_argument("--max-bundles", type=int, default=8)
    parser.add_argument("--max-maps", type=int, default=12)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--max-response-bytes", type=int, default=5 * 1024 * 1024)
    parser.add_argument(
        "--artifact-root",
        default=os.environ.get("ARGUS_ARTIFACT_ROOT", "~/.argus/artifacts"),
        help="Existing engagement artifact root",
    )
    return parser


def _emit(document: dict, exit_code: int = 0) -> int:
    json.dump(document, sys.stdout, sort_keys=True)
    sys.stdout.write("\n")
    return exit_code


def _scope_check(engagement_id: str):
    if not engagement_id:
        return None

    def check(url: str) -> bool:
        from tools.scope_validator import validate_target_scope

        return bool(validate_target_scope(url, engagement_id))

    return check


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        target = normalize_target(args.target)
    except ValueError as exc:
        return _emit({"status": "error", "errors": [str(exc)]}, 2)

    engagement_id = (args.engagement_id or "").strip() or "unassigned"
    task_id = (args.task_id or "").strip() or f"sourcemap-{uuid.uuid4().hex[:12]}"

    try:
        fetcher = ScopedFetcher(
            target,
            timeout=args.timeout,
            max_bytes=args.max_response_bytes,
            scope_check=_scope_check((args.engagement_id or "").strip()),
        )
        extractor = SourceMapExtractor(
            fetcher,
            max_bundles=args.max_bundles,
            max_maps=args.max_maps,
        )
        result = extractor.run(target, extra_js_urls=args.js_url)
    except Exception as exc:  # noqa: BLE001 - the response carries the reason
        return _emit(
            {
                "status": "error",
                "target": target,
                "errors": [f"{type(exc).__name__}: {exc}"],
            },
            1,
        )

    artifact_runs: list[dict] = []
    try:
        from aee.persistence import TaskArtifactStore

        store = TaskArtifactStore(base_dir=os.path.expanduser(args.artifact_root))
        for index, item in enumerate(result.maps):
            run_id = (
                f"run-{index:02d}-"
                f"{hashlib.sha256(item.map_url.encode('utf-8')).hexdigest()[:10]}"
            )
            payload = {
                "run_id": run_id,
                "target": result.target,
                "bundle_url": item.bundle_url,
                "map_url": item.map_url,
                "status": item.status.value,
                "reason": item.reason,
                "retrieval": item.retrieval,
                "bundle_bytes": item.bundle_body,
                "map_bytes": item.map_body,
                "sources": [
                    {
                        "path": source.path,
                        "content": source.content,
                        "sha256": source.sha256,
                        "bytes": source.bytes,
                        "declared_path": source.declared_path,
                        "map_url": source.map_url,
                        "bundle_url": source.bundle_url,
                        "duplicate_of": source.duplicate_of,
                    }
                    for source in item.sources
                ],
                "observations": result.observations,
            }
            stored = store.store_source_map_bundle(engagement_id, task_id, payload)
            problems = store.verify_source_map_bundle(engagement_id, task_id, run_id)
            stored["verification_problems"] = problems
            artifact_runs.append(stored)
            if problems:
                result.errors.append(
                    f"artifact verification failed for {run_id}: {'; '.join(problems)}"
                )
    except Exception as exc:  # noqa: BLE001 - persistence failure is reported, not hidden
        result.errors.append(
            f"artifact persistence failed: {type(exc).__name__}: {exc}"
        )

    document = {
        **result.to_dict(),
        "engagement_id": engagement_id,
        "task_id": task_id,
        "artifact_runs": artifact_runs,
    }
    return _emit(document)


if __name__ == "__main__":
    raise SystemExit(main())
