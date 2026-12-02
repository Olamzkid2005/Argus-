"""Subsystem test groups for the Argus Python backend.

Every test module is assigned one or more groups. The groups exist so a
developer can run, for example, ``make test-orchestrator`` without paying for
swarm, database or reporting tests.

Assignment is content-aware, not filename-only:

1. ``EXPLICIT_GROUPS`` wins for a file whose subject cannot be inferred.
2. ``PATH_RULES`` match the file's path (stem and directories).
3. If no path rule matched, the file's imports are mapped to groups.
4. Anything left unclassified is a bug: ``tests/test_test_grouping.py`` fails.

A file may belong to several groups; ``tests/test_test_grouping.py`` keeps the
inventory honest. Do not delete a rule to make a file "fit" — add an explicit
entry or a narrower rule instead.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Final

#: Canonical group names, in the order shown in the documentation.
GROUPS: Final[tuple[str, ...]] = (
    "orchestrator",
    "agent",
    "swarm",
    "workers",
    "tools",
    "mcp",
    "database",
    "intelligence",
    "recon",
    "scanning",
    "security",
    "reporting",
    "continuity",
    "integration",
    "e2e",
)

#: Top-level packages and modules mapped to the groups they exercise.
IMPORT_GROUPS: dict[str, tuple[str, ...]] = {
    "orchestrator_pkg": ("orchestrator",),
    "orchestrator": ("orchestrator",),
    "agent": ("agent",),
    "swarm": ("swarm",),
    "tasks": ("workers",),
    "celery_app": ("workers",),
    "tools": ("tools",),
    "tool_core": ("tools",),
    "mcp": ("mcp",),
    "mcp_server": ("mcp",),
    "database": ("database",),
    "intelligence": ("intelligence",),
    "recon": ("recon",),
    "scanning": ("scanning",),
    "security": ("security",),
    "reporting": ("reporting",),
    "continuity": ("continuity",),
}

# Files whose content overlaps subsystems and whose dominant group cannot be
# inferred from a single rule. Keep this list short and justified.
EXPLICIT_GROUPS: dict[str, tuple[str, ...]] = {
    # The registry validation runs inside every group so membership is verified
    # automatically whichever group a developer executes.
    "test_test_grouping.py": GROUPS,
    # Masked scanners and their parsers: tool wrappers plus the scan pipeline
    # that consumes their output.
    "test_benchmark_false_negatives.py": ("scanning",),
    "test_commix.py": ("tools", "scanning"),
    "test_dalfox.py": ("tools", "scanning"),
    "test_gau.py": ("tools", "recon"),
    "test_gospider.py": ("tools", "recon"),
    "test_httpx.py": ("tools", "recon"),
    "test_katana.py": ("tools", "recon"),
    "test_naabu.py": ("tools", "recon"),
    "test_new_parsers.py": ("tools", "recon"),
    "test_nmap_parser.py": ("tools", "recon"),
    "test_npm_audit.py": ("tools", "scanning"),
    "test_parser.py": ("tools", "recon"),
    "test_parsers_base.py": ("tools",),
    "test_parsers_httpx.py": ("tools", "recon"),
    "test_pip_audit.py": ("tools", "scanning"),
    "test_jwt_tool.py": ("tools", "security"),
    "test_install_tools.py": ("tools",),
    "test_delegate_shim.py": ("tools",),
    "test_developer_fix_assistant.py": ("tools",),
    "test_poc_generator.py": ("intelligence", "scanning"),
    "test_playwright_scripts.py": ("scanning",),
    "test_pipeline_router.py": ("orchestrator", "recon", "scanning"),
    # Worker runtime primitives.
    "test_cache.py": ("workers",),
    "test_cache_enhanced.py": ("workers",),
    "test_concurrency.py": ("workers",),
    "test_di_container.py": ("workers",),
    "test_distributed_lock.py": ("workers",),
    "test_emit_events.py": ("workers",),
    "test_event_stream.py": ("workers", "continuity"),
    "test_execution_engine.py": ("workers",),
    "test_job_schema.py": ("workers",),
    "test_redis_config.py": ("workers",),
    "test_streaming.py": ("workers",),
    "test_tracing.py": ("workers",),
    "test_utils_retry.py": ("workers",),
    "test_preflight.py": ("workers",),
    "test_loop_budget_manager.py": ("orchestrator",),
    # Agent / LLM runtime.
    "test_llm_client.py": ("agent",),
    "test_llm_env.py": ("agent",),
    "test_llm_json_recovery.py": ("agent",),
    "test_llm_parser_fallback.py": ("agent",),
    "test_llm_retry_classification.py": ("agent",),
    "test_llm_run_config.py": ("agent",),
    "test_llm_service.py": ("agent",),
    "test_custom_models.py": ("agent",),
    "test_error_classifier.py": ("agent",),
    "test_error_hints.py": ("agent",),
    "test_memory.py": ("agent",),
    # Intelligence: findings, evidence, chains and scoring.
    "test_candidate_list.py": ("recon", "intelligence"),
    "test_chain_exploit_generator.py": ("intelligence", "scanning"),
    "test_chain_exploit_redaction.py": ("intelligence", "security"),
    "test_cve_cache.py": ("intelligence", "scanning"),
    "test_cve_finder_live.py": ("intelligence", "scanning"),
    "test_cvss_calculator.py": ("intelligence",),
    "test_feedback.py": ("intelligence",),
    "test_finding.py": ("intelligence",),
    "test_llm_synthesizer.py": ("intelligence",),
    "test_models.py": ("intelligence",),
    "test_normalizer.py": ("intelligence",),
    "test_post_finding_hooks.py": ("intelligence", "reporting"),
    # Security / configuration / governance.
    "test_config_manager.py": ("orchestrator", "workers"),
    "test_custom_rules.py": ("orchestrator", "scanning"),
    "test_custom_rules_self_validation.py": ("orchestrator",),
    "test_validator.py": ("orchestrator", "security"),
    "test_governance.py": ("security",),
    "test_intent_parser.py": ("security",),
    "test_logging_utils.py": ("security",),
    "test_utils_validation.py": ("security",),
    "test_validation.py": ("security",),
    "test_exceptions.py": ("agent", "workers", "tools"),
    "test_utils_result.py": ("tools", "agent"),
    # Continuity, orchestration and integration.
    "test_deterministic_runtime.py": ("orchestrator",),
    "test_engagement_budget.py": ("continuity", "orchestrator"),
    "test_engagement_state.py": ("continuity",),
    "test_engagement_state_obstacles.py": ("continuity",),
    "test_runtime_logging_schema.py": ("database",),
    "test_health_monitor_db.py": ("database", "workers"),
    "test_docker_airgap.py": ("integration",),
    "test_fixture_pipeline.py": ("e2e",),
    "test_lab_fixture_contract.py": ("e2e", "integration"),
    "test_livefire_harness_assertions.py": ("e2e",),
    # MCP / control plane.
    "test_control_plane_bridge.py": ("mcp",),
    "test_opencode_server_client.py": ("mcp",),
    "test_engine.py": ("orchestrator",),
    "test_websocket_events.py": ("workers",),
}

# Ordered (group, pattern) rules applied to the path relative to tests/.
# Several rules may match the same file on purpose.
PATH_RULES: tuple[tuple[str, str], ...] = (
    # Cross-subsystem suites first: they are deliberately not unit tests.
    ("e2e", r"(^|/)test_.*e2e"),
    ("e2e", r"real_boundary"),
    ("integration", r"_integration(\.py)?$"),
    ("integration", r"(^|/)test_integration"),
    ("integration", r"^stage[34]_"),
    ("integration", r"autonomy_workflows"),
    ("integration", r"cross_subsystem"),
    ("integration", r"end_to_end"),
    ("continuity", r"continuity"),
    ("continuity", r"checkpoint"),
    ("continuity", r"resum"),
    ("continuity", r"snapshot"),
    ("continuity", r"journal"),
    ("continuity", r"session_store"),
    ("continuity", r"state_cache"),
    ("continuity", r"target_memory"),
    ("continuity", r"crash"),
    ("orchestrator", r"orchestrat"),
    ("orchestrator", r"workflow"),
    ("orchestrator", r"phase"),
    ("orchestrator", r"replan"),
    ("orchestrator", r"planner"),
    ("orchestrator", r"planning"),
    ("orchestrator", r"(^|/)test_goal"),
    ("orchestrator", r"shadow_mode"),
    ("orchestrator", r"(^|/)test_steps"),
    ("agent", r"agent"),
    ("agent", r"(^|/)test_react"),
    ("agent", r"prompt"),
    ("agent", r"reasoning"),
    ("agent", r"run_agent"),
    ("agent", r"decision"),
    ("swarm", r"swarm"),
    ("swarm", r"specialist"),
    ("swarm", r"delegation"),
    ("workers", r"worker"),
    ("workers", r"celery"),
    ("workers", r"(^|/)test_task"),
    ("workers", r"(^|/)test_tasks_"),
    ("workers", r"dispatch"),
    ("workers", r"shutdown"),
    ("workers", r"stability"),
    ("workers", r"(^|/)test_retry"),
    ("workers", r"(^|/)test_queue"),
    ("mcp", r"mcp"),
    ("mcp", r"rpc"),
    ("database", r"database"),
    ("database", r"postgres"),
    ("database", r"sqlite"),
    ("database", r"repositor"),
    ("database", r"migration"),
    ("database", r"transaction"),
    ("database", r"storage"),
    ("database", r"settings_repository"),
    ("intelligence", r"intelligence"),
    ("intelligence", r"hypothes"),
    ("intelligence", r"attack_graph"),
    ("intelligence", r"attack_chain"),
    ("intelligence", r"attack_path"),
    ("intelligence", r"correlat"),
    ("intelligence", r"knowledge"),
    ("intelligence", r"explain"),
    ("intelligence", r"evidence"),
    ("intelligence", r"root_cause"),
    ("intelligence", r"threat_intel"),
    ("intelligence", r"verification"),
    ("intelligence", r"verifier"),
    ("intelligence", r"confidence"),
    ("recon", r"recon"),
    ("recon", r"discovery"),
    ("recon", r"crawl"),
    ("recon", r"subdomain"),
    ("recon", r"dns"),
    ("recon", r"endpoint"),
    ("recon", r"asset"),
    ("recon", r"surface"),
    ("recon", r"url_discovery"),
    ("recon", r"wayback"),
    ("recon", r"amass"),
    ("recon", r"subfinder"),
    ("recon", r"alterx"),
    ("scanning", r"scan"),
    ("scanning", r"vuln"),
    ("scanning", r"payload"),
    ("scanning", r"sqli"),
    ("scanning", r"xss"),
    ("scanning", r"ssti"),
    ("scanning", r"bola"),
    ("scanning", r"nuclei"),
    ("scanning", r"ffuf"),
    ("scanning", r"wpscan"),
    ("scanning", r"sqlmap"),
    ("scanning", r"trivy"),
    ("scanning", r"trufflehog"),
    ("scanning", r"bandit"),
    ("scanning", r"arjun"),
    ("scanning", r"testssl"),
    ("scanning", r"api_spec"),
    ("security", r"scope"),
    ("security", r"auth"),
    ("security", r"authoriz"),
    ("security", r"sanitiz"),
    ("security", r"secret"),
    ("security", r"safety"),
    ("security", r"policy"),
    ("security", r"(^|/)test_allowlist"),
    ("security", r"fail_closed"),
    ("security", r"failclosed"),
    ("security", r"submission_gate"),
    ("security", r"(^|/)test_review"),
    ("security", r"(^|/)test_security"),
    ("reporting", r"report"),
    ("reporting", r"compliance"),
    ("reporting", r"export"),
    ("reporting", r"sbom"),
    ("reporting", r"trend"),
    ("reporting", r"metrics"),
    ("tools", r"(^|/)test_tool"),
    ("tools", r"tool_core"),
    ("tools", r"registry"),
    ("tools", r"(^|/)test_shim"),
    ("tools", r"definitions"),
)

_IMPORT_RE = re.compile(
    r"^\s*(?:from\s+([A-Za-z_]\w*)[\w.]*\s+import|import\s+([A-Za-z_]\w*))",
    re.MULTILINE,
)


def relative_path(path: str | Path, tests_root: Path) -> str:
    """Return *path* relative to the tests root, with forward slashes."""
    resolved = Path(path).resolve()
    try:
        rel = resolved.relative_to(tests_root.resolve())
    except ValueError:  # pragma: no cover - only for out-of-tree collection
        rel = Path(resolved.name)
    return rel.as_posix()


def imports_in(path: Path) -> dict[str, tuple[str, ...]]:
    """Return the groups implied by the module's top-level imports."""
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:  # pragma: no cover - unreadable file is reported elsewhere
        return {}
    found: list[str] = []
    for top_level, plain in _IMPORT_RE.findall(source):
        module = top_level or plain
        for group in IMPORT_GROUPS.get(module, ()):
            if group not in found:
                found.append(group)
    return {group: (group,) for group in found}


def classify(path: str | Path, tests_root: Path) -> tuple[str, ...]:
    """Return the sorted groups a test module belongs to.

    Raises ``LookupError`` when no rule matches, so the caller can report the
    file instead of silently dropping it from every group.
    """
    rel = relative_path(path, tests_root)
    stem = Path(rel).name

    explicit = EXPLICIT_GROUPS.get(rel) or EXPLICIT_GROUPS.get(stem)
    if explicit:
        return tuple(sorted(set(explicit)))

    matched: set[str] = set()
    for group, pattern in PATH_RULES:
        if re.search(pattern, rel, re.IGNORECASE):
            matched.add(group)

    if not matched:
        matched.update(imports_in(tests_root / rel))

    if not matched:
        raise LookupError(f"test module is not assigned to any group: {rel}")
    return tuple(sorted(matched))
