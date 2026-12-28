#!/usr/bin/env python3
"""Reproducible end-to-end lifecycle benchmark.

Runs the real local assessment pipeline against the controlled loopback SQL
injection fixture and reports four stages independently:

1. detection   — a finding is persisted with a stable id;
2. reproduction — the real verifier confirms it against the live fixture;
3. evidence    — verification artifacts are captured and referenced;
4. persistence — a fresh repository instance reloads the verified claim and
                 the report gate accepts it.

The run is deterministic and needs no external services or model calls.

Usage: python scripts/benchmark_assessment_lifecycle.py [--output path.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def run_benchmark(output_dir: str | None = None) -> dict[str, Any]:
    work = Path(output_dir or tempfile.mkdtemp(prefix="argus-lifecycle-bench-"))
    work.mkdir(parents=True, exist_ok=True)
    db = work / "assessments.db"
    env_names = (
        "ARGUS_LOCAL_MODE",
        "ARGUS_LOCAL_DB",
        "ARGUS_SPEC_DB",
        "ARGUS_RUN_DB",
        "ARGUS_DATA_DIR",
        "ARGUS_VERIFICATION_TEST_ENV",
        "DATABASE_URL",
    )
    saved_env = {name: os.environ.get(name) for name in env_names}
    os.environ.update(
        {
            "ARGUS_LOCAL_MODE": "1",
            "ARGUS_LOCAL_DB": str(db),
            "ARGUS_SPEC_DB": str(db),
            "ARGUS_RUN_DB": str(db),
            "ARGUS_DATA_DIR": str(work / "data"),
            "ARGUS_VERIFICATION_TEST_ENV": "1",
        }
    )
    os.environ.pop("DATABASE_URL", None)

    import post_finding_hooks
    from database.repositories.verification_repository import VerificationRepository
    from database.sqlite_backend import SQLiteFindingRepo
    from orchestrator_pkg.orchestrator import Orchestrator
    from orchestrator_pkg.persistence.finding_persistence_service import (
        FindingPersistenceService,
    )
    from reporting.verification_gate import evaluate_finding_verification
    from tests.verification_support import serve, vulnerable_sqli_handler
    from tool_core.base import ToolContext
    from tools.verification import evidence_collector, reproduction_engine
    from tools.verification.http_guard import VerificationTargetGuard
    from tools.verification_agent import VerificationAgent

    def _noop_webhook(*_args, **_kwargs):
        return None

    original_webhook = post_finding_hooks.fire_finding_webhooks
    real_engine = reproduction_engine.ReproductionEngine
    original_collector_init = evidence_collector.VerificationEvidenceCollector.__init__

    post_finding_hooks.fire_finding_webhooks = _noop_webhook
    engagement_id = f"bench-{uuid.uuid4().hex[:10]}"
    stages: dict[str, Any] = {}
    started = time.perf_counter()

    finding_repo = SQLiteFindingRepo(str(db))
    verification_repo = VerificationRepository()
    try:
        service = FindingPersistenceService(
            engagement_id=engagement_id,
            finding_repo=finding_repo,
            classify_finding_type_fn=lambda _: {
                "owasp_category": "A03",
                "cwe_id": "CWE-89",
            },
        )

        def guard_factory(**kwargs):
            return VerificationTargetGuard(
                engagement_id=kwargs.get("engagement_id"),
                mode=kwargs.get("mode", "allowlist"),
                allowed_targets=["127.0.0.1"],
                blocked_targets=kwargs.get("blocked_targets"),
                allow_internal=True,
            )

        reproduction_engine.ReproductionEngine = lambda **_kwargs: real_engine(
            allow_internal=True, guard_factory=guard_factory
        )

        def collector_init(self, output_dir=None):
            original_collector_init(
                self, output_dir or str(work / "verification-evidence")
            )

        evidence_collector.VerificationEvidenceCollector.__init__ = collector_init

        with serve(vulnerable_sqli_handler()) as base:
            endpoint = f"{base}/search?q=1"

            # 1. Detection: persist the finding that a scanner reported.
            finding = {
                "type": "SQL_INJECTION",
                "severity": "HIGH",
                "endpoint": endpoint,
                "parameter": "q",
                "confidence": 0.4,
                "source_tool": "benchmark-fixture",
                "status": "PENDING",
                "evidence": {"payload": "' OR '1'='1"},
            }
            saved_error = service.save([finding])
            saved_id = str(finding.get("id") or "")
            stages["detection"] = {
                "passed": saved_error == 0 and bool(saved_id),
                "finding_id": saved_id,
            }

            # 2. Reproduction: run the real verification agent.
            ctx = ToolContext(target=base, engagement_id=engagement_id)
            ctx._verification_input = [
                Orchestrator._verification_payload_finding(finding)
            ]
            ctx._verification_repo = verification_repo
            result = VerificationAgent().execute(ctx)
            confirmed = next(
                (f for f in result.findings if f.get("record_kind") == "finding"),
                {},
            )
            verification_id = str(
                (confirmed.get("evidence") or {}).get("verification_result_id") or ""
            )
            stages["reproduction"] = {
                "passed": confirmed.get("status") == "CONFIRMED"
                and bool(verification_id),
                "status": confirmed.get("status"),
                "verification_result_id": verification_id,
            }

            # 3. Evidence: persisted artifacts and references exist on disk.
            stored_result = verification_repo.load_by_id(verification_id) or {}
            evidence_refs = list(stored_result.get("evidence_refs") or [])
            artifact_paths = [
                ref.split("file:", 1)[-1]
                for ref in evidence_refs
                if isinstance(ref, str)
            ]
            artifact_paths = [p for p in artifact_paths if Path(p).is_file()]
            stages["evidence"] = {
                "passed": bool(evidence_refs) and bool(artifact_paths),
                "reference_count": len(evidence_refs),
                "captured_files": len(artifact_paths),
            }
            service.save(result.findings)

        # 4. Persistence: reopen new repository instances and re-evaluate the
        # report gate without any in-memory verification state.
        finding_repo.close()
        verification_repo.close()
        finding_repo = SQLiteFindingRepo(str(db))
        verification_repo = VerificationRepository()
        rows, total = finding_repo.get_findings_by_engagement(engagement_id)
        stored = rows[0] if rows else {}
        persisted = verification_repo.latest_for_finding(engagement_id, saved_id)
        gated = evaluate_finding_verification(stored, engagement_id=engagement_id)
        stages["persistence"] = {
            "passed": total == 1
            and stored.get("verified") is True
            and bool(persisted)
            and gated.get("verification_gate", {}).get("passed") is True,
            "verified": bool(stored.get("verified")),
            "report_state": gated.get("verification_state"),
            "persisted_verification_id": (persisted or {}).get("id"),
        }
    finally:
        reproduction_engine.ReproductionEngine = real_engine
        evidence_collector.VerificationEvidenceCollector.__init__ = (
            original_collector_init
        )
        post_finding_hooks.fire_finding_webhooks = original_webhook
        for name, value in saved_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        finding_repo.close()
        verification_repo.close()

    elapsed = round(time.perf_counter() - started, 4)
    return {
        "benchmark": "assessment-lifecycle",
        "engagement_id": engagement_id,
        "elapsed_seconds": elapsed,
        "stages": stages,
        "all_passed": all(stage["passed"] for stage in stages.values()),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output",
        default=str(
            ROOT.parent / "docs" / "benchmarks" / "assessment-lifecycle-benchmark.json"
        ),
    )
    args = parser.parse_args()
    report = run_benchmark()
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {out}")
    for name, stage in report["stages"].items():
        print(f"{name}: {'PASS' if stage['passed'] else 'FAIL'}")
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
