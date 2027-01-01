"""Subsystem test groups for the Argus Python backend.

Every test module is assigned one or more groups. The groups exist so a
developer can run, for example, ``make test-orchestrator`` without paying for
swarm, database or reporting tests.

Assignment is content-aware, not filename-only:

1. ``EXPLICIT_GROUPS`` wins for a file whose subject cannot be inferred.
2. ``PATH_RULES`` match the file's path (stem and directories).
3. If no path rule matched, the file's imports are mapped to groups.
4. Anything left unclassified is a bug: ``tests/test_test_grouping.py`` fails.

Groups are exposed to pytest as ``group_<name>`` markers (see
``MARKER_PREFIX``), never as the bare names: ``integration`` and ``e2e`` are
pre-existing markers with their own meaning and CI selects on them
(``-m "... and not e2e"``), so the subsystem markers must not share those
names.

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

#: Markers that predate subsystem groups and keep their own meaning. CI selects
#: on ``e2e`` (``pytest -m "... and not e2e"``), so these names are never
#: reused as group markers and are never reported as "bare group names".
SEMANTIC_MARKERS: Final[tuple[str, ...]] = ("integration", "e2e")

#: Prefix of the pytest marker that exposes a group. Bare group names are the
#: developer-facing vocabulary (``make test-orchestrator``, ``run_test_groups.py
#: orchestrator``); the marker adds this prefix so grouping cannot change the
#: meaning of the pre-existing ``integration``/``e2e`` markers.
MARKER_PREFIX: Final[str] = "group_"


def marker_for(group: str) -> str:
    """Return the pytest marker name that selects *group*."""
    return f"{MARKER_PREFIX}{group}"


_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")


def bare_group_names_in(expression: str) -> list[str]:
    """Return group names used *unprefixed* in a pytest ``-m`` expression.

    ``pytest -m orchestrator`` matches no marker at all and (as pytest behaves
    for an unknown name) selects every test, so a stale habit silently turns a
    targeted run into a full-suite run. The collection hook rejects these
    instead. The pre-existing ``integration``/``e2e`` markers are exempt: they
    are real markers with their own meaning.
    """
    names = {token for token in _IDENTIFIER.findall(expression) if token in GROUPS}
    return sorted(names - set(SEMANTIC_MARKERS))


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
    "security_verification": ("security", "tools"),
    "mcp": ("mcp",),
    "mcp_server": ("mcp",),
    "database": ("database",),
    "spec": ("intelligence", "continuity"),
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
    # Engagement-id format compatibility spans local persistence, structured
    # logging and policy/scope lookups; it protects security attribution.
    "test_engagement_id_formats.py": ("security", "workers"),
    # The registry validation runs inside every group so membership is verified
    # automatically whichever group a developer executes.
    "test_test_grouping.py": GROUPS,
    # Tests for the grouping tooling itself (runner selection, inventory
    # freshness); runs in every group for the same reason.
    "test_test_tooling.py": GROUPS,
    # The guard that stops a test reaching a live model provider: it applies to
    # the whole suite, so it belongs to every group.
    "test_model_independence.py": GROUPS,
    # Strict-egress configuration is an authorization decision shared by the
    # workers and the browser; a disagreement is a safety regression.
    "test_strict_mode.py": ("security",),
    # Delegation capacity reclaim exercises the collaboration authority.
    "test_delegation_capacity_reclaim.py": ("agent",),
    # Cross-registry tool alignment covers the planning/execution registries.
    "test_tool_registry_coverage.py": ("tools",),
    # Documentation claim checks assert reported counts match the registries.
    "test_doc_claims_check.py": ("reporting",),
    # R3 Gate A canary: real verification pipeline against a loopback fixture.
    "test_r3_canary.py": ("tools", "security", "integration"),
    # Investigation-effectiveness programme: shared target backpressure is
    # transport safety and agent coordination; telemetry time accounting and
    # hypothesis state are agent; the application model and flow generation
    # are security verification of application behaviour.
    "test_target_backpressure.py": ("security", "agent"),
    "test_blitz_time_accounting.py": ("agent",),
    "test_application_model.py": ("security", "tools"),
    "test_business_flow_generation.py": ("security", "orchestrator"),
    "test_business_flow_planning.py": ("orchestrator", "agent"),
    "test_specialist_hypotheses.py": ("agent", "swarm"),
    "test_investigation_effectiveness_integration.py": (
        "integration",
        "orchestrator",
        "agent",
    ),
    # Autonomous investigation planning and attack-path intelligence: the
    # objective/plan/DAG services span orchestrator coordination, the database
    # repository and intelligence; graph/path security checks are security.
    "test_investigation_objectives.py": (
        "orchestrator",
        "intelligence",
        "database",
    ),
    "test_investigation_dag.py": (
        "orchestrator",
        "intelligence",
        "database",
    ),
    "test_investigation_graph_paths.py": (
        "intelligence",
        "security",
        "database",
    ),
    "test_investigation_prioritization.py": (
        "intelligence",
        "database",
    ),
    "test_investigation_bridge.py": (
        "intelligence",
        "orchestrator",
        "database",
    ),
    "test_investigation_commander.py": (
        "intelligence",
        "orchestrator",
        "database",
    ),
    "test_investigation_runtime.py": (
        "intelligence",
        "orchestrator",
        "security",
        "database",
    ),
    "test_investigation_lab.py": (
        "intelligence",
        "orchestrator",
        "security",
        "integration",
        "database",
    ),
    "test_investigation_benchmark.py": (
        "intelligence",
        "orchestrator",
        "integration",
    ),
    # Browser egress confinement is one claim spread over several files. The
    # pre-V2 boundary suite is security (proxy/authority enforcement and the
    # attestation lifecycle), workers (the proxy is worker runtime) and
    # integration (it runs real proxies and a real continuity journal).
    "test_browser_egress_boundary.py": ("security", "workers", "integration"),
    # Per-slot browser isolation: the slot manager is a worker runtime,
    # cross-slot leakage is a security claim, and the tests run real proxies.
    "test_browser_slots.py": ("security", "workers", "integration"),
    "test_browser_netns.py": ("security", "workers", "integration"),
    "test_browser_orphan.py": ("security", "workers", "integration"),
    # Masked scanners and their parsers: tool wrappers plus the scan pipeline
    # that consumes their output.
    "test_benchmark_false_negatives.py": ("scanning",),
    "test_assessment_lifecycle_benchmark.py": ("integration", "reporting"),
    # Shared assessment lifecycle contract: completion/authorization/proof
    # invariants across the Python CLI and TypeScript TUI entry points.
    "test_assessment_lifecycle_contract.py": ("orchestrator", "security", "reporting"),
    # Phase 9 security coverage: definitions and invariants are security data,
    # the coverage reports are reporting, and the loader is database access.
    "test_security_coverage_taxonomy.py": ("security", "reporting"),
    "test_security_coverage_mappings.py": ("security", "tools"),
    "test_security_coverage_engine.py": ("security", "reporting"),
    "test_security_coverage_aggregation.py": ("reporting",),
    "test_security_coverage_security.py": ("security",),
    # Stage 2-5 verification workstream tests: each exercises verification
    # oracles plus their security boundaries.
    "test_w1_4_trust_chain.py": ("tools", "security", "integration"),
    "test_w2_authorization.py": ("tools", "security"),
    "test_w3_business_flows.py": ("tools", "security"),
    "test_flows_cli.py": ("security", "tools"),
    "test_regression_matrix.py": ("tools",),
    "test_w4_session_upload_csrf.py": ("tools", "security"),
    "test_w4_graphql_ai_mass_rate.py": ("tools", "security"),
    "test_w5_source.py": ("tools", "security"),
    "test_w6_coverage_gate.py": ("tools", "security", "reporting"),
    # Source-map discovery is recon; extraction and artifact integrity are
    # tool execution concerns. The parser feeds the scan pipeline.
    "test_source_map_extraction.py": ("tools", "recon"),
    "test_source_map_methodology.py": ("tools", "recon"),
    "test_security_coverage_repository.py": ("database", "reporting"),
    "test_coverage_cli.py": ("reporting",),
    "test_commix.py": ("tools", "scanning"),
    "test_hydra.py": ("tools", "scanning"),
    "test_injector.py": ("tools", "scanning"),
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
    # The generated agent discovery page and the heads-up warnings it prints.
    "test_llms_txt.py": ("tools",),
    "test_mcp_tool_heads_up.py": ("mcp", "tools"),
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
    "test_execution_boundary_integration.py": ("workers", "agent", "integration"),
    # The scope authority every AEE path resolves through; security-sensitive.
    "test_execution_scope_authority.py": (
        "orchestrator",
        "workers",
        "security",
    ),
    # Deterministic orchestrator entry points (mode selection, per-target
    # fallback, safety net) must all cross the AEE boundary. Kept explicit
    # because the file is as much workers as orchestrator.
    "test_orchestrator_deterministic_boundary.py": (
        "orchestrator",
        "workers",
        "integration",
    ),
    "test_job_schema.py": ("workers",),
    "test_redis_config.py": ("workers",),
    "test_streaming.py": ("workers",),
    "test_tracing.py": ("workers",),
    "test_utils_retry.py": ("workers",),
    "test_preflight.py": ("workers",),
    # Phase 7 context and lifecycle: stage-scoped context, the read-only
    # pre-gate, engagement closeout and its MCP surface. Explicit because each
    # file spans more than one subsystem and the import fallback misclassifies
    # them (pre-gate reads the database; closeout imports agent modules).
    "test_context_stages.py": ("agent", "continuity"),
    "test_lifecycle_boundary.py": ("continuity", "workers", "orchestrator"),
    "test_pre_gate.py": ("orchestrator", "security", "continuity"),
    "test_engagement_closeout.py": ("continuity", "workers", "agent"),
    "test_mcp_lifecycle_methods.py": ("mcp", "continuity"),
    "test_lifecycle_cli.py": ("continuity", "workers"),
    # Phase 10 failure-to-pass gate: the verification vocabulary is security,
    # the append-only record is database access, and the `verify` wiring is the
    # tool surface it replaces the old heuristic on.
    "test_fix_gate.py": ("security", "tools", "database", "scanning"),
    # Phase 10 context reserve: the budget primitive is worker runtime, and the
    # integration cases drive the agent loop's prompt builder.
    "test_context_budget.py": ("workers", "agent"),
    # Worker health/heartbeat/self-healing. Caught by the import fallback only
    # because it imports tool_core._compat, which is not its subject.
    "test_health_monitor.py": ("workers",),
    "test_loop_budget_manager.py": ("orchestrator",),
    # Agent / LLM runtime.
    "test_llm_client.py": ("agent",),
    "test_llm_env.py": ("agent",),
    "test_llm_json_recovery.py": ("agent",),
    "test_llm_parser_fallback.py": ("agent",),
    "test_llm_retry_classification.py": ("agent",),
    "test_llm_run_config.py": ("agent",),
    "test_llm_service.py": ("agent",),
    "test_live_llm_integration.py": ("agent", "integration"),
    "test_llm_budget_and_failures.py": ("agent",),
    "test_metrics_feedback.py": ("orchestrator", "workers"),
    "test_bounded_soak.py": ("orchestrator", "agent", "workers"),
    "test_custom_models.py": ("agent",),
    "test_error_classifier.py": ("agent",),
    "test_error_hints.py": ("agent",),
    "test_memory.py": ("agent",),
    # Phase 3 invalidation model, cold reader and retention. Continuity owns
    # memory validity; the model itself is agent behaviour.
    "test_memory_invalidation.py": ("continuity", "agent"),
    "test_memory_cold_reader.py": ("continuity", "agent"),
    "test_memory_retention.py": ("continuity",),
    "test_memory_context_gating.py": ("continuity", "agent", "security"),
    # Phase 11 / P-B: an invalidated observation must not reach the prompt via
    # the MemoryRetriever window either. Prompt assembly is agent behaviour, the
    # invalidation verdict is continuity, and the exposure is a security claim.
    "test_phase11_memory_retrieval_guard.py": ("continuity", "agent", "security"),
    # Phase 11 / P-G: one argument redactor, and the persistence boundaries that
    # must use it. The claim is a security claim; the records it protects are
    # agent decisions and continuity payloads.
    "test_phase11_cross_redactor_guard.py": ("security", "agent"),
    "test_phase11_redaction_boundaries.py": ("security", "agent", "continuity"),
    # Phase 11 / P-D: mapped observations reaching the threat report. The claim
    # is about reporting, on top of the mapping contract in intelligence.
    "test_phase11_observation_reporting.py": ("intelligence", "reporting"),
    # Phase 11 / P-I: a failed or partial pre-gate evaluation visible on the plan
    # and in the audit log, and still fail-closed. The plan record is
    # orchestrator, the audit row is database access, and "an evaluation failure
    # is never permission" is a security claim.
    "test_phase11_pregate_visibility.py": ("orchestrator", "security", "database"),
    "test_phase7_wiring.py": ("orchestrator", "agent", "continuity"),
    # Phase 11 / P-C: the durable observation index's first production consumer.
    # The index is a continuity projection, the consumer is the pre-gate, and
    # the observations it exposes are recorded by the scanning path.
    "test_phase11_observation_reader.py": ("continuity", "orchestrator", "scanning"),
    # Phase 11 / P-C G2: the emission gate's durability. The claim lives in the
    # continuity index, the gate is the orchestrator/scanning hot path, and the
    # suppression decision is a finding-identity (scanning) concern.
    "test_phase11_durable_emission_dedup.py": (
        "continuity",
        "orchestrator",
        "scanning",
    ),
    "test_observation_index.py": ("continuity", "scanning", "intelligence"),
    "test_secret_redaction.py": ("security",),
    "test_threat_observation_mapping.py": ("intelligence",),
    "test_security_coverage_failure_modes.py": ("intelligence", "security"),
    "test_metrics_attribution.py": ("orchestrator", "database"),
    # Intelligence: findings, evidence, chains and scoring.
    "test_attack_mapping.py": ("intelligence",),
    "test_candidate_list.py": ("recon", "intelligence"),
    "test_chain_exploit_generator.py": ("intelligence", "scanning"),
    "test_chain_exploit_redaction.py": ("intelligence", "security"),
    "test_cve_cache.py": ("intelligence", "scanning"),
    "test_cve_finder_live.py": ("intelligence", "scanning"),
    "test_cve_enrichment.py": ("intelligence",),
    "test_cvss_calculator.py": ("intelligence",),
    "test_feedback.py": ("intelligence",),
    "test_footprint.py": ("intelligence", "reporting"),
    "test_finding.py": ("intelligence",),
    "test_llm_synthesizer.py": ("intelligence",),
    "test_models.py": ("intelligence",),
    "test_normalizer.py": ("intelligence",),
    "test_post_finding_hooks.py": ("intelligence", "reporting"),
    "test_threat_vocabulary.py": ("intelligence",),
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
    # Engagement state machine: continuity owns engagement state.
    "test_state_machine.py": ("continuity",),
    # CLI argument parsing and command dispatch: the orchestrator's command
    # surface, not persistence (the import fallback put it in database).
    "test_cli.py": ("orchestrator",),
    # Phase 4 analyst views over stored findings (surface/triage/chain/diff)
    # and the authorization/memory commands (scope/recon/remember/memory-gc).
    "test_phase4_cli_analyst_commands.py": ("reporting", "scanning"),
    "test_phase4_cli_scope_memory_commands.py": ("continuity", "security"),
    "test_runtime_logging_schema.py": ("database",),
    "test_health_monitor_db.py": ("database", "workers"),
    "test_docker_airgap.py": ("integration",),
    "test_fixture_pipeline.py": ("e2e",),
    "test_lab_fixture_contract.py": ("e2e", "integration"),
    "test_livefire_harness_assertions.py": ("e2e",),
    # AEE (task-scoped execution): contracts/execution/persistence are worker
    # primitives, the round trip is agent-facing, and isolation is a security
    # property. Kept explicit because "aee" is not a subsystem path token.
    "test_aee_contracts.py": ("workers", "agent", "security"),
    "test_aee_workspace.py": ("workers", "security"),
    "test_aee_backend.py": ("workers", "tools", "security"),
    "test_target_egress.py": ("workers", "tools", "security"),
    "test_target_egress_revalidation.py": (
        "workers",
        "tools",
        "security",
        "continuity",
    ),
    # Verdicts are security decisions; their durability is the continuity
    # journal and the read-only timeline is the reporting surface.
    "test_target_egress_journal.py": ("workers", "security", "continuity"),
    "test_target_egress_linux.py": ("workers", "security", "integration"),
    "test_egress_crash_recovery.py": (
        "workers",
        "security",
        "continuity",
        "integration",
    ),
    # The execution timeline is reconstructed from the continuity journal and
    # rendered by the reporting/export surface.
    "test_execution_timeline.py": ("continuity", "reporting"),
    "test_aee_persistence.py": ("workers", "database", "security"),
    "test_aee_agent_integration.py": ("agent", "workers", "mcp", "integration"),
    "test_aee_swarm.py": ("swarm", "workers", "security"),
    # Mocks must not bypass scope authorization or the execution boundary.
    "test_mock_boundary_invariants.py": ("security", "workers", "agent"),
    # MCP / control plane.
    "test_control_plane_bridge.py": ("mcp",),
    "test_opencode_server_client.py": ("mcp",),
    "test_engine.py": ("orchestrator",),
    "test_websocket_events.py": ("workers",),
    # Shared-state agent coordination runtime: database coordination substrate,
    # typed API, DAG/claims, governance, supervision, commander and the
    # deterministic multi-agent simulation.
    "test_coordination_store.py": ("database", "workers"),
    "test_coordination_api.py": ("database", "agent"),
    "test_coordination_claims.py": ("database", "workers"),
    "test_coordination_dag.py": ("database", "orchestrator"),
    "test_coordination_notes.py": ("intelligence", "database"),
    "test_coordination_commander.py": ("orchestrator", "agent"),
    "test_coordination_supervision.py": ("workers", "agent"),
    "test_coordination_acceptance.py": ("security", "intelligence", "database"),
    "test_coordination_governance.py": ("security", "database"),
    "test_coordination_observability.py": ("reporting", "workers"),
    "test_coordination_resources.py": ("workers", "database"),
    "test_coordination_postgres.py": ("database", "integration"),
    "test_coordination_simulation.py": ("agent", "integration", "database"),
    "test_coordination_integration.py": ("intelligence", "agent"),
    "test_coordination_worker_loop.py": ("agent", "workers"),
    "test_coordination_migration.py": ("database",),
    "test_coordination_supervision_recovery.py": ("workers", "agent", "continuity"),
    # Shared work contract (WP0/WP1): schemas, validators, schema persistence,
    # dispatch enforcement and dispatch-path conformance.
    "test_work_contract.py": ("agent", "workers", "security"),
    "test_work_contract_enforcement.py": ("database", "agent", "workers", "orchestrator"),
    "test_work_contract_schema.py": ("database",),
    "test_work_contract_dispatch_conformance.py": ("agent", "swarm", "workers", "orchestrator"),
    "test_work_replanning.py": ("agent", "swarm", "workers", "orchestrator"),
    "test_work_discoveries.py": ("agent", "workers", "orchestrator", "database"),
    "test_work_proof.py": ("agent", "workers", "database", "security"),
    "test_work_outcome.py": ("agent", "workers", "database", "orchestrator"),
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
    ("database", r"settings_key"),
    ("workers", r"test_init_command"),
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


def imports_in(path: Path) -> set[str]:
    """Return the groups implied by the module's top-level imports."""
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:  # pragma: no cover - unreadable file is reported elsewhere
        return set()
    found: set[str] = set()
    for top_level, plain in _IMPORT_RE.findall(source):
        module = top_level or plain
        found.update(IMPORT_GROUPS.get(module, ()))
    return found


def classify(path: str | Path, tests_root: Path) -> tuple[str, ...]:
    """Return the sorted groups a test module belongs to.

    Raises ``LookupError`` when no rule matches, so the caller can report the
    file instead of silently dropping it from every group.
    """
    rel = relative_path(path, tests_root)

    # Keys are paths relative to tests/. Matching on the bare stem too would
    # let one entry silently cover two files with the same name in different
    # directories (tests/test_x.py and tests/sub/test_x.py).
    explicit = EXPLICIT_GROUPS.get(rel)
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
