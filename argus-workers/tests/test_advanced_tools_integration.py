"""
Integration tests for advanced security tools.

Tests verify that tools work together correctly and integrate with
the existing tool infrastructure (ToolRunner, MCP, orchestrator).

Each composite chain asserts the *conclusion* it hands to the next stage —
the asset graph, the deduplicated ranking, the attack path, the proof claim —
not merely ``status == SUCCESS``. A tool that returns SUCCESS and drops its
input must fail here.
"""

import json
from types import SimpleNamespace

from tool_core.base import ToolContext
from tool_core.result import ToolStatus


class _StubRun:
    """Minimal stand-in for the ToolRunner result object."""

    def __init__(self, stdout: str, ok: bool = True) -> None:
        self.stdout = stdout
        self.status = SimpleNamespace(is_ok=ok)


class _StubToolRunner:
    """Deterministic binary-output source so mapper conclusions are assertable."""

    def __init__(self, outputs: dict[str, str]) -> None:
        self.outputs = dict(outputs)
        self.calls: list[str] = []

    def run(self, name: str, args: list[str], timeout: int | None = None) -> _StubRun:
        self.calls.append(name)
        return _StubRun(self.outputs.get(name, ""))


def _surface_outputs() -> dict[str, str]:
    """Canned subfinder/amass/naabu/nmap/katana output for https://example.com."""

    def host_lines(*hosts: str) -> str:
        return "\n".join(json.dumps({"host": host}) for host in hosts)

    return {
        "subfinder": host_lines("api.example.com", "www.example.com"),
        "amass": '{"name": "dev.example.com"}',
        "naabu": '\n'.join(
            ['{"port": 8443}', '{"port": 443, "service": "https"}']
        ),
        "nmap": (
            "<nmaprun><host><ports>"
            '<port portid="443" protocol="tcp">'
            '<service name="https" version="1.1" />'
            "</port></ports></host></nmaprun>"
        ),
        "katana": "\n".join(
            [
                '{"url": "https://api.example.com/api/v1/users"}',
                '{"url": "https://example.com/admin"}',
            ]
        ),
    }


class TestToolRegistration:
    """Verify all 14 tools are properly registered in tool_definitions.py."""

    def test_all_tools_registered(self):
        from tool_definitions import TOOLS

        expected = [
            "finding_correlation_engine",
            "attack_path_generator",
            "verification_agent",
            "browser_security_operator",
            "attack_surface_mapper",
            "evidence_intelligence_engine",
            "executive_report_generator",
            "threat_intelligence_aggregator",
            "vulnerability_knowledge_engine",
            "secure_code_intelligence_engine",
            "infrastructure_security_analyzer",
            "assessment_orchestrator",
            "workflow_intelligence_engine",
            "engagement_analytics_engine",
        ]
        for tool_name in expected:
            assert tool_name in TOOLS, f"{tool_name} not registered in TOOLS"

    def test_tools_have_phases(self):
        from tool_definitions import TOOLS

        no_phase = []
        for name in [
            "finding_correlation_engine",
            "attack_path_generator",
            "verification_agent",
            "browser_security_operator",
            "attack_surface_mapper",
            "evidence_intelligence_engine",
            "executive_report_generator",
            "threat_intelligence_aggregator",
            "vulnerability_knowledge_engine",
            "secure_code_intelligence_engine",
            "infrastructure_security_analyzer",
            "assessment_orchestrator",
            "workflow_intelligence_engine",
            "engagement_analytics_engine",
        ]:
            tool = TOOLS.get(name)
            if tool and not tool.phases:
                no_phase.append(name)
        assert len(no_phase) == 0, f"Tools without phases: {no_phase}"

    def test_agent_internal_tools_include_new(self):
        from tool_definitions import _AGENT_INTERNAL_TOOLS

        expected = [
            "finding_correlation_engine",
            "attack_path_generator",
            "verification_agent",
            "browser_security_operator",
            "attack_surface_mapper",
            "evidence_intelligence_engine",
            "executive_report_generator",
            "threat_intelligence_aggregator",
            "vulnerability_knowledge_engine",
            "secure_code_intelligence_engine",
            "infrastructure_security_analyzer",
            "assessment_orchestrator",
            "workflow_intelligence_engine",
            "engagement_analytics_engine",
        ]
        for name in expected:
            assert name in _AGENT_INTERNAL_TOOLS, f"{name} not in _AGENT_INTERNAL_TOOLS"


class TestToolPipeline:
    """Chain the composite engines and assert each stage's conclusion."""

    def test_surface_map_then_correlation(self):
        """Attack Surface Mapper → Finding Correlation, with the graph checked."""
        from tools.attack_surface_mapper import AttackSurfaceMapper
        from tools.finding_correlation_engine import FindingCorrelationEngine

        mapper = AttackSurfaceMapper()
        ctx = ToolContext(target="https://example.com", engagement_id="test-pipeline")
        ctx._tool_runner = _StubToolRunner(_surface_outputs())
        surface_result = mapper.execute(ctx)
        assert surface_result.status == ToolStatus.SUCCESS

        surface = next(
            f for f in surface_result.findings if f["type"] == "ATTACK_SURFACE"
        )
        assets = surface["evidence"]
        assert assets["subdomains"] == [
            "api.example.com",
            "dev.example.com",
            "example.com",
            "www.example.com",
        ]
        assert assets["urls"] == [
            "https://api.example.com/api/v1/users",
            "https://example.com/admin",
        ]
        assert assets["api_endpoints"] == [
            "https://api.example.com/api/v1/users"
        ]
        assert assets["stats"] == {
            "subdomain_count": 4,
            "url_count": 2,
            "port_count": 2,
            "technology_count": 0,
            "api_endpoint_count": 1,
        }
        # The per-asset findings agree with the graph they were derived from.
        assert {f["endpoint"] for f in surface_result.findings if f["type"] == "SUBDOMAIN"} == set(
            assets["subdomains"]
        )
        ports = {
            f["evidence"]["port"]: f["evidence"]
            for f in surface_result.findings
            if f["type"] == "OPEN_PORT"
        }
        assert set(ports) == {443, 8443}
        # nmap's service banner is merged onto naabu's port, not appended beside it.
        assert ports[443]["service"] == "https"

        corr_ctx = ToolContext(
            target="https://example.com", engagement_id="test-pipeline"
        )
        corr_ctx._correlation_input = surface_result.findings
        corr_result = FindingCorrelationEngine().execute(corr_ctx)
        assert corr_result.status == ToolStatus.SUCCESS

        summary = next(
            f for f in corr_result.findings if f["type"] == "CORRELATION_SUMMARY"
        )["evidence"]
        assert summary["original_count"] == len(surface_result.findings)
        # Recon assets carry no vulnerability relationships, so correlation must
        # not invent an attack chain out of them.
        assert summary["attack_chains"] == 0
        # The asset graph survives correlation unchanged: a later stage still
        # sees every discovered host, URL and port.
        carried = next(
            f for f in corr_result.findings if f["type"] == "ATTACK_SURFACE"
        )
        assert carried["evidence"] == assets

    def test_correlation_then_attack_path(self):
        """Correlation's ranked, de-duplicated output drives the path graph."""
        from tools.attack_path_generator import AttackPathGenerator
        from tools.finding_correlation_engine import FindingCorrelationEngine

        duplicated_xss = {
            "id": "3",
            "type": "XSS",
            "severity": "HIGH",
            "endpoint": "https://example.com/page",
            "confidence": 0.8,
        }
        findings = [
            {
                "id": "1",
                "type": "MISCONFIGURATION",
                "severity": "MEDIUM",
                "endpoint": "https://example.com",
                "confidence": 0.7,
            },
            {
                "id": "2",
                "type": "SQL_INJECTION",
                "severity": "CRITICAL",
                "endpoint": "https://example.com/admin",
                "confidence": 0.9,
            },
            duplicated_xss,
            {**duplicated_xss, "id": "4"},
        ]

        ctx1 = ToolContext(target="https://example.com", engagement_id="test-pipeline")
        ctx1._correlation_input = findings
        corr_result = FindingCorrelationEngine().execute(ctx1)
        assert corr_result.status == ToolStatus.SUCCESS

        summary = next(
            f for f in corr_result.findings if f["type"] == "CORRELATION_SUMMARY"
        )["evidence"]
        assert summary["original_count"] == 4
        assert summary["duplicates_removed"] == 1
        assert summary["unique_count"] == 3
        ranked = [f for f in corr_result.findings if f["type"] != "CORRELATION_SUMMARY"]
        assert [f["severity"] for f in ranked] == ["CRITICAL", "HIGH", "MEDIUM"]
        assert len([f for f in ranked if f["type"] == "XSS"]) == 1
        assert ranked[0]["_priority_score"] >= ranked[-1]["_priority_score"]

        ctx2 = ToolContext(target="https://example.com", engagement_id="test-pipeline")
        ctx2._attack_path_input = corr_result.findings
        ap_result = AttackPathGenerator().execute(ctx2)
        assert ap_result.status == ToolStatus.SUCCESS

        paths = next(f for f in ap_result.findings if f["type"] == "ATTACK_PATHS")[
            "evidence"
        ]
        # MISCONFIGURATION is an entry type and SQL_INJECTION a crown jewel on
        # the same host, so the chain must produce exactly that path.
        assert paths["path_count"] == 1
        assert "example.com" in paths["text"]
        assert "example.com" in paths["mermaid"]

    def test_verification_then_evidence(self):
        """Verification's proof claim is carried into the evidence package."""
        from tools.evidence_intelligence_engine import EvidenceIntelligenceEngine
        from tools.verification_agent import VerificationAgent

        findings = [
            {
                "id": "1",
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": "https://example.com/a",
                "confidence": 0.8,
            },
        ]

        ctx1 = ToolContext(target="https://example.com", engagement_id="test-pipeline")
        ctx1._verification_input = findings
        v_result = VerificationAgent().execute(ctx1)
        assert v_result.status == ToolStatus.SUCCESS

        verified = v_result.findings[0]
        assert verified["status"] == "PENDING"
        assert verified["evidence"]["proof_status"] == "unsupported"
        summary = next(
            f for f in v_result.findings if f["type"] == "VERIFICATION_SUMMARY"
        )["evidence"]
        assert summary["total"] == 1
        assert summary["confirmed"] == 0
        assert summary["pending"] == 1

        ctx2 = ToolContext(target="https://example.com", engagement_id="test-pipeline")
        ctx2._evidence_input = v_result.findings
        e_result = EvidenceIntelligenceEngine().execute(ctx2)
        assert e_result.status == ToolStatus.SUCCESS

        enriched = e_result.findings[0]
        package = enriched["evidence_package"]
        assert package["finding_id"] == "1"
        assert len(package["hash"]) == 16
        int(package["hash"], 16)
        assert package["artifacts"][0]["type"] == "evidence_data"
        assert package["chain_of_custody"]["collector"] == "evidence_intelligence_engine"
        assert 30 <= package["evidence_score"] <= 100
        # Enrichment preserves the proof claim; it must not launder PENDING.
        assert enriched["evidence"]["proof_status"] == "unsupported"
        assert enriched["status"] == "PENDING"

    def test_knowledge_then_report(self):
        """CWE/OWASP knowledge reaches the report's counts and text."""
        from tools.executive_report_generator import ExecutiveReportGenerator
        from tools.vulnerability_knowledge_engine import VulnerabilityKnowledgeEngine

        findings = [
            {
                "id": "1",
                "type": "SQL_INJECTION",
                "severity": "CRITICAL",
                "endpoint": "https://example.com/a",
                "cwe": "89",
                "confidence": 0.9,
            },
        ]

        ctx1 = ToolContext(target="https://example.com", engagement_id="test-pipeline")
        ctx1._knowledge_input = findings
        k_result = VulnerabilityKnowledgeEngine().execute(ctx1)
        assert k_result.status == ToolStatus.SUCCESS

        cwe = next(f for f in k_result.findings if f["type"] == "CWE_KNOWLEDGE")[
            "evidence"
        ]
        assert cwe == {"cwe_id": "CWE-89", "name": "SQL Injection"}
        owasp = next(
            f for f in k_result.findings if f["type"] == "OWASP_MAPPING"
        )["evidence"]
        assert owasp["owasp_category"] == "A03:2021 - Injection"

        all_findings = findings + k_result.findings
        ctx2 = ToolContext(target="https://example.com", engagement_id="test-pipeline")
        ctx2._report_input = all_findings
        r_result = ExecutiveReportGenerator().execute(ctx2)
        assert r_result.status == ToolStatus.SUCCESS

        report = r_result.findings[0]
        assert report["finding_count"] == len(all_findings)
        assert report["severity_breakdown"]["CRITICAL"] == 1
        assert report["severity_breakdown"]["INFO"] == 2
        assert report["top_findings"][0]["type"] == "SQL_INJECTION"
        assert "example.com" in report["markdown"]
        assert "SQL_INJECTION" in report["markdown"]

    def test_full_chain_surface_to_verification(self):
        """Surface map → correlation → attack path → verification, end to end."""
        from tools.attack_path_generator import AttackPathGenerator
        from tools.attack_surface_mapper import AttackSurfaceMapper
        from tools.finding_correlation_engine import FindingCorrelationEngine
        from tools.verification_agent import VerificationAgent

        ctx = ToolContext(target="https://example.com", engagement_id="test-pipeline")
        ctx._tool_runner = _StubToolRunner(_surface_outputs())
        surface = AttackSurfaceMapper().execute(ctx)
        assets = next(
            f for f in surface.findings if f["type"] == "ATTACK_SURFACE"
        )["evidence"]
        assert assets["stats"]["subdomain_count"] == 4

        scanner_findings = [
            {
                "id": "misconfig-1",
                "type": "MISCONFIGURATION",
                "severity": "MEDIUM",
                "endpoint": "https://example.com",
                "confidence": 0.7,
            },
            {
                "id": "sqli-1",
                "type": "SQL_INJECTION",
                "severity": "CRITICAL",
                "endpoint": "https://example.com/admin",
                "confidence": 0.9,
            },
        ]
        corr_ctx = ToolContext(
            target="https://example.com", engagement_id="test-pipeline"
        )
        corr_ctx._correlation_input = surface.findings + scanner_findings
        correlated = FindingCorrelationEngine().execute(corr_ctx)
        assert correlated.status == ToolStatus.SUCCESS
        assert any(f["type"] == "ATTACK_SURFACE" for f in correlated.findings)

        path_ctx = ToolContext(
            target="https://example.com", engagement_id="test-pipeline"
        )
        path_ctx._attack_path_input = correlated.findings
        paths = AttackPathGenerator().execute(path_ctx)
        evidence = next(
            f for f in paths.findings if f["type"] == "ATTACK_PATHS"
        )["evidence"]
        assert evidence["path_count"] == 1

        verify_ctx = ToolContext(
            target="https://example.com", engagement_id="test-pipeline"
        )
        verify_ctx._verification_input = correlated.findings
        verified = VerificationAgent().execute(verify_ctx)
        assert verified.status == ToolStatus.SUCCESS
        sql_finding = next(f for f in verified.findings if f["type"] == "SQL_INJECTION")
        # The chain ends where the evidence does: with no allowlist supplied the
        # supported SQLi strategy stops at the scope guard ("blocked"); an
        # unsupported type stops as "unsupported". Neither may confirm.
        assert sql_finding["status"] == "PENDING"
        assert sql_finding["evidence"]["proof_status"] in {"unsupported", "blocked"}
        summary = next(
            f for f in verified.findings if f["type"] == "VERIFICATION_SUMMARY"
        )["evidence"]
        assert summary["confirmed"] == 0


class TestYAMLDefinitions:
    """Verify YAML definitions exist for all new tools."""

    def test_yaml_files_exist(self):
        import os

        yaml_dir = os.path.join(os.path.dirname(__file__), "..", "tools", "definitions")
        expected = [
            "finding_correlation_engine.yaml",
            "attack_path_generator.yaml",
            "verification_agent.yaml",
            "browser_security_operator.yaml",
            "attack_surface_mapper.yaml",
            "evidence_intelligence_engine.yaml",
            "executive_report_generator.yaml",
            "threat_intelligence_aggregator.yaml",
            "vulnerability_knowledge_engine.yaml",
            "secure_code_intelligence_engine.yaml",
            "infrastructure_security_analyzer.yaml",
            "assessment_orchestrator.yaml",
            "workflow_intelligence_engine.yaml",
            "engagement_analytics_engine.yaml",
        ]
        for fname in expected:
            path = os.path.join(yaml_dir, fname)
            assert os.path.exists(path), f"YAML definition missing: {fname}"

    def test_yaml_files_valid(self):
        import os

        import yaml

        yaml_dir = os.path.join(os.path.dirname(__file__), "..", "tools", "definitions")
        expected = [
            "finding_correlation_engine.yaml",
            "attack_path_generator.yaml",
            "verification_agent.yaml",
            "browser_security_operator.yaml",
            "attack_surface_mapper.yaml",
            "evidence_intelligence_engine.yaml",
            "executive_report_generator.yaml",
            "threat_intelligence_aggregator.yaml",
            "vulnerability_knowledge_engine.yaml",
            "secure_code_intelligence_engine.yaml",
            "infrastructure_security_analyzer.yaml",
            "assessment_orchestrator.yaml",
            "workflow_intelligence_engine.yaml",
            "engagement_analytics_engine.yaml",
        ]
        for fname in expected:
            path = os.path.join(yaml_dir, fname)
            with open(path) as f:
                data = yaml.safe_load(f)
            assert "name" in data, f"{fname} missing 'name' field"
            assert "command" in data, f"{fname} missing 'command' field"
            assert "capabilities" in data, f"{fname} missing 'capabilities' field"
