"""Focused tests for the VulnBank 51-item coverage expansion.

Covers registry integrity against the immutable checklist, the OpenAPI-derived
application model, governed execution boundaries (scope, approval, budget),
negative controls, evidence/finding persistence and redaction, planner
selection/rejection/dedupe behaviour, benchmark mode distinctions, loopback
safety, and the real outer ``argus assess`` end-to-end path.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from orchestrator_pkg.planning.coverage_planning import (  # noqa: E402
    investigate_coverage_strategies,
)
from runtime.rate_limiter import PER_HOST_LIMITER  # noqa: E402
from scripts import run_vulnbank_benchmark as benchmark  # noqa: E402
from security_verification.application_model import ApplicationModel  # noqa: E402
from security_verification.common import (  # noqa: E402
    build_guard,
    redact_evidence,
    redact_json_payload,
)
from security_verification.investigation_executor import (  # noqa: E402
    InvestigationContext,
    InvestigationExecutor,
    RequestBudgetExceeded,
)
from security_verification.investigation_registry import (  # noqa: E402
    all_strategies,
    get_strategy,
    validate_registry,
)
from tests.tool_verification_support import fixture_url  # noqa: E402
from tools import regression_matrix  # noqa: E402

CHECKLIST = WORKERS.parent / "live-testing" / "vulnbank-gap-checklist.json"
OPENAPI = WORKERS / "test_fixtures" / "banking-lab" / "openapi.json"
IDENTITIES = WORKERS / "test_fixtures" / "banking-lab" / "identities.json"
SOURCE_REPO = WORKERS / "test_fixtures" / "source-lab" / "repo"
SOURCE_ROOT = WORKERS / "test_fixtures" / "source-lab"


@pytest.fixture(autouse=True)
def _isolated_coverage_env(monkeypatch, tmp_path):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_SPEC_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_DB", str(tmp_path / "assessments.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_VERIFICATION_TEST_ENV", "1")
    PER_HOST_LIMITER.reset_state(clear_persisted=False)
    yield
    PER_HOST_LIMITER.reset_state(clear_persisted=False)


def _identities() -> dict:
    return json.loads(IDENTITIES.read_text(encoding="utf-8"))["identities"]


def _ctx(target: str, *, operator: str | None = "test-operator", data_dir: Path | None = None):
    return InvestigationContext(
        target=target,
        engagement_id="ENG-COV-TEST",
        operator=operator,
        guard=build_guard(engagement_id="ENG-COV-TEST", allowed_targets=[target]),
        identities=_identities(),
        source_repo=str(SOURCE_REPO),
        source_allowed_roots=[str(SOURCE_ROOT)],
        data_dir=data_dir,
    )


def _reset(target: str) -> None:
    import requests

    requests.post(f"{target}/api/reset", timeout=5)


# ── Registry and application model ───────────────────────────────────────


def test_registry_covers_all_51_checklist_items_without_changing_checklist():
    checklist = json.loads(CHECKLIST.read_text(encoding="utf-8"))
    strategies = all_strategies()
    assert len(checklist["items"]) == 51
    assert len(checklist["classes"]) == 14
    assert len(strategies) == 51
    assert {item["id"] for item in checklist["items"]} == {
        strategy.item_id for strategy in strategies
    }
    assert validate_registry(checklist) == []
    assert Counter(strategy.kind for strategy in strategies) == {
        "flow": 19,
        "verifier": 32,
    }
    # Checklist ids, classes, evidence vocabulary and objectives are immutable.
    for item in checklist["items"]:
        strategy = get_strategy(item["id"])
        assert strategy is not None
        assert strategy.vulnerability_class == item["class"]
        assert tuple(item["required_evidence"]) == strategy.evidence_requirements
        assert strategy.coverage_objective == (item.get("coverage_objective") or "")
        assert strategy.required_capabilities
        assert strategy.preconditions


def test_application_model_derives_endpoints_from_observed_openapi():
    spec = json.loads(OPENAPI.read_text(encoding="utf-8"))
    model = ApplicationModel(engagement_id="ENG-COV-MODEL", target="http://127.0.0.1:5011")
    returned = model.derive_from_openapi(
        spec, source_url="http://127.0.0.1:5011/openapi.json"
    )
    assert returned is model
    assert len(model.operations) > 30
    paths = {operation.path for operation in model.operations.values()}
    for expected in ("/api/transfer", "/api/virtual-cards/{id}", "/graphql", "/api/ai/chat"):
        assert expected in paths
    assert model.planner_summary()["counts"]["operations"] == len(model.operations)


# ── Governed execution boundaries ────────────────────────────────────────


def test_governed_execution_blocks_out_of_scope_and_unapproved_actions(tmp_path):
    target = fixture_url("banking-lab")
    _reset(target)
    ctx = _ctx(target, operator=None, data_dir=tmp_path / "data")
    from tools.verification.http_guard import VerificationBlocked

    with pytest.raises(VerificationBlocked):
        ctx.session("alice").get("http://example.test/out-of-scope")

    blocked_flow = InvestigationExecutor(ctx).execute("VB-TXN-001")
    assert blocked_flow["executed"] is False
    assert blocked_flow["blocked"] is True
    assert blocked_flow["requests_made"] == 0
    assert "approval" in blocked_flow["reason"].lower()
    blocked_approval = InvestigationExecutor(ctx).execute("VB-SESS-001")
    assert blocked_approval["executed"] is False
    assert blocked_approval["blocked"] is True
    assert "approval" in blocked_approval["reason"].lower()


def test_request_budget_is_bounded_per_strategy(tmp_path):
    target = fixture_url("banking-lab")
    ctx = _ctx(target, data_dir=tmp_path / "data")
    ctx.begin_strategy(1)
    first = ctx.request("anonymous", "GET", "/openapi.json")
    assert first.status_code == 200
    with pytest.raises(RequestBudgetExceeded):
        ctx.request("anonymous", "GET", "/openapi.json")


# ── Positive verification, negative control and evidence persistence ─────


def test_verifier_strategy_persists_verified_evidence_and_passes_negative_control(tmp_path):
    target = fixture_url("banking-lab")
    _reset(target)
    ctx = _ctx(target, data_dir=tmp_path / "data")
    result = InvestigationExecutor(ctx).execute("VB-BOLA-001")
    assert result["coverage_status"] == "verified"
    assert result["verifier_result"] == "reproduced"
    assert result["negative_control_status"] == "passed"
    assert result["finding_ids"]
    assert result["evidence_hashes"]
    evidence_path = Path(result["evidence_hashes"][0]["path"])
    assert evidence_path.is_file()
    assert evidence_path.resolve().is_relative_to((tmp_path / "data").resolve())
    assert (
        hashlib.sha256(evidence_path.read_bytes()).hexdigest()
        == result["evidence_hashes"][0]["sha256"]
    )
    evidence_payload = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence_payload["negative_control"]["status"] == "passed"
    assert evidence_payload["verification_contract"] == "bola-object-access"
    # Finding was persisted through the existing SQLite attachment path.
    db = tmp_path / "assessments.db"
    with sqlite3.connect(db) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE id = ?",
            (result["finding_ids"][0],),
        ).fetchone()
    assert row and row[0] == 1
    # The stored record computes to Verified in the existing matrix.
    summary = regression_matrix.run_regression(
        target,
        checklist_path=CHECKLIST,
        records=[{**result["record"], "engagement_id": "ENG-COV-TEST"}],
        engagement_id="ENG-COV-TEST",
        data_dir=tmp_path / "data",
        dry_run=False,
    )
    item = next(row for row in summary["items"] if row["item_id"] == "VB-BOLA-001")
    assert item["coverage_status"] == "verified"


def test_evidence_redacts_credentials_and_contains_no_lab_tokens(tmp_path):
    redacted = redact_evidence(
        '{"password":"alice-lab-password","api_key":"lab-merchant-a-key"}'
    )
    assert "alice-lab-password" not in redacted
    assert "lab-merchant-a-key" not in redacted
    assert "[redacted]" in redacted
    structured = redact_json_payload(
        {
            "invalid_token": {
                "request": {"token": "secret-csrf-token"},
                "response": {"status_code": 200},
            },
            "password": "alice-lab-password",
            "api_key": "lab-merchant-a-key",
            "headers": {"set-cookie": "session=secret"},
        }
    )
    encoded = json.dumps(structured)
    parsed = json.loads(encoded)
    assert parsed["invalid_token"]["response"]["status_code"] == 200
    assert parsed["invalid_token"]["request"]["token"] == "[redacted]"
    assert parsed["password"] == "[redacted]"
    assert parsed["api_key"] == "[redacted]"
    assert parsed["headers"]["set-cookie"] == "[redacted]"
    assert "secret-csrf-token" not in encoded

    target = fixture_url("banking-lab")
    _reset(target)
    data_dir = tmp_path / "data"
    ctx = _ctx(target, data_dir=data_dir)
    result = InvestigationExecutor(ctx).execute("VB-BOLA-001")
    evidence_text = Path(result["evidence_hashes"][0]["path"]).read_text(encoding="utf-8")
    for secret in ("tok-alice", "tok-bob", "alice-lab-password", "lab-merchant-a-key"):
        assert secret not in evidence_text


def test_flow_strategy_evidence_contains_state_snapshots_and_caps(tmp_path):
    target = fixture_url("banking-lab")
    _reset(target)
    ctx = _ctx(target, data_dir=tmp_path / "data")
    result = InvestigationExecutor(ctx).execute("VB-MASS-002")
    assert result["coverage_status"] == "verified"
    assert result["negative_control_status"] == "passed"
    payload = json.loads(Path(result["evidence_hashes"][0]["path"]).read_text())
    assert payload["state_before_after"]
    first = payload["state_before_after"][0]
    assert first["state_before"]["readable"] is True
    assert first["state_after"]["readable"] is True
    assert first["state_changed"] is True
    assert payload["caps"]["max_requests"] >= 1
    assert payload["caps"]["max_parallel"] >= 1


# ── Planner selection, skips, approval, budget and dedupe ────────────────


def test_planner_selects_observed_strategies_and_records_skip_reasons(tmp_path, monkeypatch):
    target = fixture_url("banking-lab")
    _reset(target)
    data_dir = tmp_path / "data"
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data_dir))
    guard = build_guard(engagement_id="ENG-PLAN-TEST", allowed_targets=[target])
    identities = _identities()
    outcome = investigate_coverage_strategies(
        engagement_id="ENG-PLAN-TEST",
        target=target,
        guard=guard,
        operator=None,
        identity_headers={
            role: identities[role] for role in ("alice", "bob", "anonymous")
        },
        max_strategies=2,
        max_requests=30,
        reset_lab_between_items=True,
    )
    decision = outcome["decision"]
    assert decision["lab_reset"]["enabled"] is True
    assert decision["lab_reset"]["resets"] == 2
    assert decision["lab_reset"]["failures"] == 0
    assert len(decision["selected"]) == 2
    assert decision["selected"] == ["VB-BOLA-001", "VB-BOPLA-003"]
    assert decision["openapi"]["status"] == "observed"
    skipped = {entry["item_id"]: entry for entry in decision["skipped"]}
    assert skipped["VB-TXN-001"]["reason_code"] == "approval_unavailable"
    assert skipped["VB-BOLA-006"]["reason_code"] == "missing_identity"
    assert any(
        entry["reason_code"] == "run_budget" for entry in decision["skipped"]
    )
    assert len(decision["skipped"]) == 49
    plan_file = data_dir / "engagements" / "ENG-PLAN-TEST" / "coverage-plan.json"
    assert plan_file.is_file()
    assert json.loads(plan_file.read_text(encoding="utf-8"))["decision"]["selected"] == [
        "VB-BOLA-001",
        "VB-BOPLA-003",
    ]
    for result in outcome["strategies"]:
        assert result["coverage_status"] == "verified"
        assert result["negative_control_status"] == "passed"


def test_planner_dedupes_completed_objective_with_same_evidence_signature(tmp_path, monkeypatch):
    target = fixture_url("banking-lab")
    _reset(target)
    data_dir = tmp_path / "data"
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data_dir))
    guard = build_guard(engagement_id="ENG-DEDUPE", allowed_targets=[target])
    kwargs = {
        "engagement_id": "ENG-DEDUPE",
        "target": target,
        "guard": guard,
        "operator": "test-operator",
        "identity_headers": _identities(),
        "source_repo": str(SOURCE_REPO),
        "max_strategies": 1,
        "max_requests": 30,
    }
    first = investigate_coverage_strategies(**kwargs)
    assert first["decision"]["selected"] == ["VB-BOLA-001"]
    assert first["strategies"][0]["coverage_status"] == "verified"

    second = investigate_coverage_strategies(**kwargs)
    assert "VB-BOLA-001" not in second["decision"]["selected"]
    skipped = {entry["item_id"]: entry for entry in second["decision"]["skipped"]}
    assert skipped["VB-BOLA-001"]["reason_code"] == "already_investigated_same_evidence"
    assert second["decision"]["selected"] == ["VB-BOLA-006"]
    history = json.loads(
        (data_dir / "engagements" / "ENG-DEDUPE" / "business-flow-history.json").read_text(
            encoding="utf-8"
        )
    )
    assert any(entry.get("objective_key") == "strategy:VB-BOLA-001" for entry in history)


# ── Benchmark safety and mode distinctions ───────────────────────────────


def test_benchmark_requires_explicit_loopback_target(tmp_path):
    benchmark.require_loopback_target("http://127.0.0.1:5011")
    benchmark.require_loopback_target("http://localhost:5011")
    benchmark.require_loopback_target("http://[::1]:5011")
    for target in (
        "https://www.vulnbank.org",
        "http://example.test:5011",
        "http://10.0.0.5:5011",
        "http://192.168.1.10:5011",
        "ftp://127.0.0.1:5011",
    ):
        with pytest.raises(ValueError, match="loopback"):
            benchmark.require_loopback_target(target)
    with pytest.raises(ValueError, match="fresh"):
        busy = tmp_path / "busy"
        busy.mkdir()
        (busy / "marker").write_text("x", encoding="utf-8")
        benchmark._require_fresh_data_dir(busy)


def test_benchmark_modes_are_distinct_and_have_required_per_item_fields(tmp_path):
    document = json.loads(
        (WORKERS.parent / "docs" / "benchmarks" / "coverage-expansion" / "mode-a-deterministic.json").read_text(
            encoding="utf-8"
        )
    )
    autonomous = json.loads(
        (WORKERS.parent / "docs" / "benchmarks" / "coverage-expansion" / "mode-b-autonomous.json").read_text(
            encoding="utf-8"
        )
    )
    required_fields = {
        "item_id",
        "vulnerability_class",
        "mapping_status",
        "required_capabilities",
        "preconditions",
        "identities_used",
        "strategy_id",
        "tool_or_flow_ids",
        "selected_for_investigation",
        "execution_status",
        "evidence_status",
        "verification_status",
        "negative_control_status",
        "requests_made",
        "duration_seconds",
        "reason",
        "finding_ids",
        "evidence_hashes",
    }
    assert document["mode"] == "deterministic"
    assert autonomous["mode"] == "autonomous"
    assert document["lab"]["loopback_enforced"] is True
    assert autonomous["lab"]["loopback_enforced"] is True
    assert len(document["items"]) == 51
    assert len(autonomous["items"]) == 51
    for item in document["items"] + autonomous["items"]:
        assert required_fields <= set(item)
        assert item["required_evidence"]
        assert item["evidence_hashes"]
        for evidence in item["evidence_hashes"]:
            sha256 = evidence["sha256"]
            assert isinstance(sha256, str) and len(sha256) == 64
            assert all(ch in "0123456789abcdef" for ch in sha256)
            raw_path = str(evidence["path"])
            assert raw_path.endswith(".json")
            evidence_path = Path(raw_path)
            if not evidence_path.is_absolute():
                evidence_path = WORKERS.parent / evidence_path
            # The report records paths from the run that produced it. Its
            # evidence files live under ignored .tmp directories and are not
            # committed, so check their bytes only where they are present.
            if evidence_path.is_file():
                assert (
                    hashlib.sha256(evidence_path.read_bytes()).hexdigest() == sha256
                )
                assert isinstance(
                    json.loads(evidence_path.read_text(encoding="utf-8")), dict
                )
    assert document["metrics"]["verified_count"] == 51
    assert document["metrics"]["negative_controls_passed"] == 51
    assert document["lab"]["resets"]
    assert autonomous["autonomous"]["coverage_plan_path"].endswith("coverage-plan.json")
    assert autonomous["autonomous"]["history"]["present"] is True
    assert autonomous["metrics"]["planner_selected_count"] == len(
        autonomous["autonomous"]["selected"]
    )
    assert autonomous["metrics"]["lab_reset_failures"] == 0
    assert autonomous["metrics"]["lab_resets"] == 51
    assert document["baseline_comparison"]["available"] is True
    assert autonomous["baseline_comparison"]["available"] is True


# ── Real outer argus assess E2E ──────────────────────────────────────────


@pytest.mark.e2e
def test_outer_argus_assess_e2e_persists_plan_evidence_findings_and_timeline(tmp_path):
    target = fixture_url("banking-lab")
    _reset(target)
    data_dir = tmp_path / "e2e"
    data_dir.mkdir()
    db = data_dir / "assessments.db"
    out_path = data_dir / "out.json"
    env = os.environ.copy()
    env.update(
        {
            "ARGUS_DATA_DIR": str(data_dir),
            "ARGUS_LOCAL_MODE": "1",
            "ARGUS_VERIFICATION_TEST_ENV": "1",
            "ARGUS_SCOPE_MODE": "allowlist",
            "ARGUS_ALLOWED_TARGETS": "127.0.0.1",
            "ARGUS_ALLOW_INTERNAL_TARGETS": "1",
            "ARGUS_SPEC_DB": str(db),
            "ARGUS_LOCAL_DB": str(db),
            "ARGUS_RUN_DB": str(db),
            "ARGUS_BLITZ_ARTIFACT_DIR": str(data_dir / "artifacts"),
        }
    )
    command = [
        sys.executable,
        "-m",
        "cli.main",
        "assess",
        target,
        "--local",
        "--db",
        str(db),
        "--operator",
        "lab-operator",
        "--identities-json",
        str(IDENTITIES),
        "--source-repo",
        str(SOURCE_REPO),
        "--source-allowed-root",
        str(SOURCE_ROOT),
        "--coverage-max-strategies",
        "1",
        "--coverage-request-budget",
        "20",
        "--coverage-reset-lab",
        "--output",
        str(out_path),
        "--aggressiveness",
        "light",
    ]
    completed = subprocess.run(
        command,
        cwd=str(WORKERS),
        env=env,
        capture_output=True,
        text=True,
        timeout=420,
        check=False,
    )
    # Local mode has no PostgreSQL snapshot, so the analyze phase can report
    # DEGRADED (exit 2); the coverage path must still complete and persist.
    assert completed.returncode in (0, 2), completed.stderr[-2000:]
    plans = sorted((data_dir / "engagements").glob("*/coverage-plan.json"))
    assert plans, completed.stderr[-2000:]
    plan = json.loads(plans[0].read_text(encoding="utf-8"))
    assert plan["engagement_id"] == plans[0].parent.name
    assert plan["decision"]["selected"] == ["VB-BOLA-001"]
    assert plan["decision"]["lab_reset"]["resets"] == 1
    assert len(plan["results"]) == 1
    result = plan["results"][0]
    assert result["coverage_status"] == "verified"
    assert result["negative_control_status"] == "passed"
    assert result["finding_ids"]
    evidence_file = Path(result["evidence_hashes"][0]["path"])
    assert evidence_file.is_file()
    assert evidence_file.resolve().is_relative_to(data_dir.resolve())
    history = json.loads(
        (plans[0].parent / "business-flow-history.json").read_text(encoding="utf-8")
    )
    assert any(entry.get("objective_key") == "strategy:VB-BOLA-001" for entry in history)
    timeline = (
        data_dir
        / "artifacts"
        / "engagements"
        / plans[0].parent.name
        / "blitz"
        / "scanning"
        / "execution-timeline.json"
    )
    assert timeline.is_file()
    timeline_text = timeline.read_text(encoding="utf-8")
    assert "strategy_executed" in timeline_text
    assert "VB-BOLA-001" in timeline_text
    with sqlite3.connect(db) as conn:
        stored = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE id = ?",
            (result["finding_ids"][0],),
        ).fetchone()
    assert stored and stored[0] == 1
