"""Repeatable lifecycle benchmark: detection, reproduction, evidence, persistence."""

from __future__ import annotations

from scripts.benchmark_assessment_lifecycle import run_benchmark


def test_lifecycle_benchmark_reports_each_stage(tmp_path):
    report = run_benchmark(str(tmp_path / "run"))
    stages = report["stages"]
    assert report["all_passed"] is True
    assert stages["detection"]["passed"] is True
    assert stages["reproduction"]["passed"] is True
    assert stages["reproduction"]["status"] == "CONFIRMED"
    assert stages["evidence"]["passed"] is True
    assert stages["evidence"]["captured_files"] > 0
    assert stages["persistence"]["passed"] is True
    assert stages["persistence"]["verified"] is True
    assert stages["persistence"]["report_state"] == "verified"
