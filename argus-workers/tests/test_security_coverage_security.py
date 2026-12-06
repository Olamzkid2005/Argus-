"""Security regressions: coverage is measurement, never authority."""

from __future__ import annotations

import inspect
from pathlib import Path

import pytest

from cli.main import build_parser
from security_coverage import (
    aggregation,
    capabilities,
    engine,
    findings,
    planner,
    scope,
    taxonomy,
)
from security_coverage.capabilities import load_tool_registry
from security_coverage.planner import build_planner_context
from security_coverage.repository import record_annotation
from tests.security_coverage_support import (
    evidence,
    execution,
    finding,
    service,
    verification,
)

pytestmark = pytest.mark.unit

MODULES = (taxonomy, capabilities, engine, aggregation, planner, scope, findings)


def _walk_keys(value, keys: set[str]) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            keys.add(str(key).lower())
            _walk_keys(item, keys)
    elif isinstance(value, list):
        for item in value:
            _walk_keys(item, keys)


def test_planner_context_explicitly_grants_no_execution_authority() -> None:
    svc = service()
    result = svc.evaluate(
        evidence(
            executions=(execution("sqlmap"),),
            findings=(finding("f1", "SQL_INJECTION"),),
            verifications=(verification("f1"),),
        )
    )
    context = build_planner_context(
        taxonomy=svc.taxonomy,
        mappings=svc.mappings,
        registry=svc.registry,
        target_kinds=("web",),
        result=result,
    )
    assert context["authorization"]["grants_execution"] is False
    assert "descriptive" in context["authorization"]["note"]
    assert "WEB.INJECTION.SQL_INJECTION" in context["covered_objective_ids"]
    assert "WEB.INJECTION.HTTP_REQUEST_SMUGGLING" in context["unsupported_objective_ids"]
    assert context["outstanding_objective_ids"]
    assert all(
        objective_id.startswith(("RECON.", "WEB.", "API.", "AUTHN.", "SESS.", "AUTHZ.", "DATA.", "CRYPTO.", "CODE.", "NET.", "CLOUD.", "BIZ.", "MONITOR.", "AI."))
        for objective_id in context["outstanding_objective_ids"]
    )


def test_planner_context_carries_no_commands_or_scope_grants() -> None:
    svc = service()
    context = build_planner_context(
        taxonomy=svc.taxonomy,
        mappings=svc.mappings,
        registry=svc.registry,
        target_kinds=("web",),
    )
    keys: set[str] = set()
    _walk_keys(context, keys)
    for forbidden in ("command", "args", "argv", "shell", "authorized_scope", "scope_allow"):
        assert forbidden not in keys
    assert "endpoint" not in keys
    assert "target" not in keys


def test_annotation_cannot_assert_executed_or_verified_coverage() -> None:
    for state in ("executed", "verified", "completed"):
        with pytest.raises(ValueError):
            record_annotation(
                engagement_id="ENG-x",
                objective_id="WEB.INJECTION.SQL_INJECTION",
                state=state,
                reason="trust me",
                taxonomy_version="1.0.0",
            )


def test_annotation_requires_a_reason_before_touching_the_database() -> None:
    with pytest.raises(ValueError):
        record_annotation(
            engagement_id="ENG-x",
            objective_id="WEB.INJECTION.SQL_INJECTION",
            state="not_applicable",
            reason=" ",
            taxonomy_version="1.0.0",
        )


def test_annotation_requires_a_taxonomy_version() -> None:
    with pytest.raises(ValueError):
        record_annotation(
            engagement_id="ENG-x",
            objective_id="WEB.INJECTION.SQL_INJECTION",
            state="blocked",
            reason="WAF",
            taxonomy_version="",
        )


def test_repository_module_has_no_destructive_or_duplicate_evidence_writes() -> None:
    source = inspect.getsource(
        __import__("security_coverage.repository", fromlist=["x"])
    ).upper()
    assert "DELETE FROM" not in source
    assert "DROP TABLE" not in source
    assert "UPDATE FINDINGS" not in source
    assert "UPDATE TOOL_METRICS" not in source
    assert "INSERT INTO TOOL_METRICS" not in source
    assert "INSERT INTO FINDINGS" not in source
    assert "INSERT INTO VERIFICATION_RESULTS" not in source
    assert "ON CONFLICT" in source  # the annotation upsert is idempotent
    assert "COVERAGE_OBJECTIVE_STATES" in source


def test_evaluation_modules_do_not_import_authorization_or_orchestration() -> None:
    for module in MODULES:
        source = inspect.getsource(module).lower()
        assert "scope_validator" not in source, module.__name__
        assert "orchestrator" not in source, module.__name__
        assert "from aee" not in source, module.__name__


def test_target_kind_inference_never_invents_cloud_scope() -> None:
    assert "cloud" not in scope.infer_target_kinds("https://example.com")
    assert "cloud" not in scope.infer_target_kinds("example.com")
    assert "cloud" not in scope.infer_target_kinds("10.0.0.0/24")
    with pytest.raises(ValueError):
        scope.ensure_target_kinds(("mobile",), allowed=("web", "cloud"))
    assert scope.ensure_target_kinds(("cloud",), allowed=("web", "cloud")) == ("cloud",)


def test_tool_discovery_registry_is_unchanged_by_coverage() -> None:
    registry = load_tool_registry()
    httpx = registry.tools["httpx"]
    assert set(httpx.capabilities) == {"http_probe", "web_recon"}
    assert registry.tools["sqlmap"].capabilities == (
        "sqli_detection",
        "database_exfiltration",
    )
    # A mapping is metadata: it must not register or clone a tool.
    before = set(registry.tools)
    service()
    assert set(registry.tools) == before


def test_findings_keep_their_provenance_and_map_to_objectives() -> None:
    from models.finding import Severity, VulnerabilityFinding

    model = VulnerabilityFinding(
        type="SQL_INJECTION",
        severity=Severity.HIGH,
        confidence=0.9,
        endpoint="https://example.com/a?id=1",
        evidence={"request": "GET /a?id=1'"},
        source_tool="sqlmap",
        owasp_category="A03:2021",
        cwe_id="CWE-89",
    )
    before = model.model_dump()
    ids = findings.objectives_for_finding(
        service().taxonomy, finding_type=model.type, source_tool=model.source_tool
    )
    assert "WEB.INJECTION.SQL_INJECTION" in ids
    assert model.model_dump() == before
    assert model.owasp_category == "A03:2021"
    assert model.cwe_id == "CWE-89"


def test_unknown_finding_type_is_not_attributed_to_everything() -> None:
    ids = findings.objectives_for_finding(
        service().taxonomy, finding_type="UNKNOWN_TOOL_OUTPUT", source_tool="not-mapped"
    )
    assert ids == ()


def test_existing_assessment_metrics_contract_is_untouched() -> None:
    from metrics import assessment_metrics

    assert assessment_metrics.AGENT_PATH_SCOPE == "agent_path"
    assert "compute_assessment_metrics" in dir(assessment_metrics)
    for module in MODULES:
        assert "metrics.assessment_metrics" not in inspect.getsource(module)


def test_cli_keeps_existing_commands_and_adds_coverage() -> None:
    parser = build_parser()
    subparsers = [
        action for action in parser._actions if getattr(action, "choices", None)
    ]
    assert subparsers
    choices = set(subparsers[0].choices)
    assert {
        "assess",
        "scan",
        "report",
        "list",
        "health",
        "resume",
        "trends",
        "verify",
        "init",
        "graph-coverage",
        "coverage",
    } <= choices


def test_migration_enforces_explanation_only_states() -> None:
    migration = (
        Path(__file__).resolve().parents[1]
        / "database"
        / "migrations"
        / "049_coverage_objective_states.sql"
    ).read_text(encoding="utf-8")
    assert "'planned'" in migration
    assert "'blocked'" in migration
    assert "'not_applicable'" in migration
    assert "'inconclusive'" in migration
    assert "'verified'" not in migration.split("CREATE TABLE", 1)[1].split("COMMENT", 1)[0]
    assert "coverage_objective_states_unique" in migration
    assert "length(btrim(reason)) > 0" in migration
    assert "taxonomy_version" in migration
