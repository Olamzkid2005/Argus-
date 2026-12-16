"""Build a deterministic context profile for an engagement.

The context is assembled from existing Argus sources only: recon context,
the dual-graph planner context, findings and engagement metadata/authorized
scope. It never invents technologies or conditions, and every free-text value
passes through SPEC's canonical sanitizer before it can become reusable
intelligence.
"""

from __future__ import annotations

import logging
from typing import Any

from incremental_intelligence.models import ContextProfile
from spec.models import EnvironmentProfile
from spec.redaction import sanitize_text

logger = logging.getLogger(__name__)

_LIST_FIELDS = (
    "technologies",
    "architecture",
    "infrastructure",
    "asset_relationships",
    "vulnerability_classes",
    "security_controls",
    "conditions",
)

_EXPLICIT_ALIASES: dict[str, tuple[str, ...]] = {
    "technologies": ("technologies", "technology", "tech_stack", "tech"),
    "architecture": ("architecture", "app_architecture", "deployment_model"),
    "infrastructure": ("infrastructure", "infra"),
    "asset_relationships": ("asset_relationships", "relationships"),
    "vulnerability_classes": (
        "vulnerability_classes",
        "vulnerability_types",
        "vuln_classes",
    ),
    "security_controls": ("security_controls", "controls", "security_control"),
    "conditions": ("conditions", "environmental_conditions"),
}

_ENV_ALIASES: dict[str, str] = {
    "platform": "platform",
    "operating_system": "operating_system",
    "os": "operating_system",
    "service": "service",
    "service_version": "service_version",
    "version": "service_version",
    "initial_access": "initial_access",
    "privileges": "privileges",
    "prerequisites": "prerequisites",
    "configuration_assumptions": "configuration_assumptions",
    "limitations": "limitations",
    "available_tools": "available_tools",
}


def _get(source: Any, name: str, default: Any = None) -> Any:
    if source is None:
        return default
    if isinstance(source, dict):
        return source.get(name, default)
    return getattr(source, name, default)


def _as_mapping(source: Any) -> dict[str, Any]:
    if isinstance(source, dict):
        return dict(source)
    if source is None:
        return {}
    to_dict = getattr(source, "to_dict", None)
    if callable(to_dict):
        try:
            result = to_dict()
            if isinstance(result, dict):
                return result
        except Exception:  # noqa: BLE001 - optional source
            return {}
    if hasattr(source, "__dict__"):
        try:
            return {
                key: value
                for key, value in vars(source).items()
                if not str(key).startswith("_")
            }
        except Exception:  # noqa: BLE001 - optional source
            return {}
    return {}


def _clean_list(values: Any) -> list[str]:
    if values is None:
        return []
    if isinstance(values, (str, bytes)):
        values = [values]
    if not isinstance(values, (list, tuple, set)):
        return []
    result: list[str] = []
    seen: set[str] = set()
    for item in values:
        if isinstance(item, dict):
            item = (
                item.get("service")
                or item.get("name")
                or item.get("type")
                or item.get("product")
                or ""
            )
        text = sanitize_text(str(item or "")).strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        result.append(text)
    return result


def _merge_lists(target: dict[str, list[str]], name: str, values: Any) -> None:
    target.setdefault(name, [])
    existing = {item.lower() for item in target[name]}
    for item in _clean_list(values):
        if item.lower() not in existing:
            target[name].append(item)
            existing.add(item.lower())


def _env_from_mapping(mapping: dict[str, Any]) -> EnvironmentProfile:
    values: dict[str, Any] = {}
    for source_key, target_key in _ENV_ALIASES.items():
        if source_key not in mapping:
            continue
        raw = mapping.get(source_key)
        if target_key in (
            "privileges",
            "prerequisites",
            "configuration_assumptions",
            "limitations",
            "available_tools",
        ):
            values[target_key] = _clean_list(raw)
        else:
            text = sanitize_text(str(raw or "")).strip()
            if text:
                values[target_key] = text
    return EnvironmentProfile.from_dict(values)


def _is_empty_environment(environment: EnvironmentProfile) -> bool:
    return not any(
        (
            environment.platform,
            environment.operating_system,
            environment.service,
            environment.service_version,
            environment.initial_access,
            environment.privileges,
            environment.prerequisites,
            environment.configuration_assumptions,
            environment.limitations,
            environment.available_tools,
        )
    )


def build_context_profile(
    *,
    engagement_id: str = "",
    engagement_record: dict[str, Any] | None = None,
    explicit: ContextProfile | dict[str, Any] | None = None,
    recon_context: Any = None,
    graph_context: Any = None,
    findings: list[dict[str, Any]] | None = None,
) -> ContextProfile:
    """Assemble a context profile from explicit input and existing sources."""
    lists: dict[str, list[str]] = {name: [] for name in _LIST_FIELDS}
    environments: list[EnvironmentProfile] = []

    # 1. Explicit context (highest signal: caller / test / engagement config).
    explicit_mapping: dict[str, Any] = {}
    if isinstance(explicit, ContextProfile):
        explicit_mapping = explicit.to_dict()
        for name in _LIST_FIELDS:
            _merge_lists(lists, name, explicit_mapping.get(name))
        environments.extend(explicit.environment_profiles())
    elif isinstance(explicit, dict):
        explicit_mapping = dict(explicit)
        for name, aliases in _EXPLICIT_ALIASES.items():
            for alias in aliases:
                if alias in explicit_mapping:
                    _merge_lists(lists, name, explicit_mapping.get(alias))
                    break
        # Some callers pass a full environment sub-mapping.
        for env_key in ("environment", "env"):
            raw_env = explicit_mapping.get(env_key)
            if isinstance(raw_env, dict):
                environments.append(_env_from_mapping(raw_env))
        environments.append(_env_from_mapping(explicit_mapping))

    # 2. Engagement metadata / authorized scope context hints (no target data).
    if isinstance(engagement_record, dict):
        for container_key in ("metadata", "authorized_scope"):
            container = engagement_record.get(container_key)
            if isinstance(container, str) and container.strip():
                try:
                    import json

                    container = json.loads(container)
                except (TypeError, ValueError):
                    container = None
            if not isinstance(container, dict):
                continue
            for nested_key in ("intelligence_context", "context", "environment"):
                nested = container.get(nested_key)
                if isinstance(nested, dict):
                    for name, aliases in _EXPLICIT_ALIASES.items():
                        for alias in aliases:
                            if alias in nested:
                                _merge_lists(lists, name, nested.get(alias))
                                break
                    for env_key in ("environment", "env"):
                        raw_env = nested.get(env_key)
                        if isinstance(raw_env, dict):
                            environments.append(_env_from_mapping(raw_env))
                    environments.append(_env_from_mapping(nested))
            for name, aliases in _EXPLICIT_ALIASES.items():
                for alias in aliases:
                    if alias in container:
                        _merge_lists(lists, name, container.get(alias))
                        break
            for env_key in ("environment", "env"):
                raw_env = container.get(env_key)
                if isinstance(raw_env, dict):
                    environments.append(_env_from_mapping(raw_env))
            environments.append(_env_from_mapping(container))
            # Do not treat a project id / sharing flags as context.

    # 3. Recon context: technologies and capability-shape relationships only.
    recon = _as_mapping(recon_context)
    _merge_lists(
        lists,
        "technologies",
        [
            *(recon.get("tech_stack") or []),
            *(recon.get("frameworks_detected") or []),
        ],
    )
    ports = recon.get("open_ports") or []
    if isinstance(ports, (list, tuple)):
        services = [
            entry.get("service")
            for entry in ports
            if isinstance(entry, dict) and entry.get("service")
        ]
        _merge_lists(lists, "infrastructure", services)
    shape_relationships: list[str] = []
    if recon.get("live_endpoints"):
        shape_relationships.append("has_web_endpoint")
    if recon.get("auth_endpoints") or recon.get("has_login_page"):
        shape_relationships.append("has_authentication_flow")
    if recon.get("api_endpoints") or recon.get("has_api"):
        shape_relationships.append("has_api_surface")
        _merge_lists(lists, "architecture", ["api"])
    if recon.get("has_file_upload"):
        shape_relationships.append("has_file_upload")
    if recon.get("has_ai_chatbot") or recon.get("ai_endpoints"):
        shape_relationships.append("has_ai_surface")
    _merge_lists(lists, "asset_relationships", shape_relationships)

    # 4. Dual-graph planner context: asset shapes and relationship types only.
    graph = _as_mapping(graph_context)
    if graph.get("available") is not False:
        asset_types = []
        technologies = []
        for asset in graph.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            asset_type = str(asset.get("asset_type") or "").strip()
            if asset_type:
                asset_types.append(asset_type)
            metadata = asset.get("metadata")
            if isinstance(metadata, dict):
                for key in ("technologies", "tech_stack", "technology", "framework"):
                    if metadata.get(key):
                        value = metadata.get(key)
                        if isinstance(value, (list, tuple)):
                            technologies.extend(value)
                        else:
                            technologies.append(value)
        _merge_lists(lists, "infrastructure", [f"asset_type:{t}" for t in asset_types])
        _merge_lists(lists, "technologies", technologies)
        relationships = []
        for relation in graph.get("asset_relationships") or []:
            if not isinstance(relation, dict):
                continue
            from_type = str(relation.get("from_type") or "")
            to_type = str(relation.get("to_type") or "")
            kind = str(relation.get("type") or "related")
            if from_type and to_type:
                relationships.append(f"{from_type}->{kind}->{to_type}")
        _merge_lists(lists, "asset_relationships", relationships)

    # 5. Findings: vulnerability classes from the current engagement.
    vuln_classes = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        for key in ("type", "finding_type", "vulnerability_type", "cwe_id", "cwe"):
            value = finding.get(key)
            if value:
                vuln_classes.append(str(value))
    _merge_lists(lists, "vulnerability_classes", vuln_classes)

    # Ensure at least one environment entry for the current context.
    cleaned_environments = [
        env for env in environments if not _is_empty_environment(env)
    ]
    return ContextProfile(
        technologies=lists["technologies"],
        architecture=lists["architecture"],
        infrastructure=lists["infrastructure"],
        asset_relationships=lists["asset_relationships"],
        vulnerability_classes=lists["vulnerability_classes"],
        security_controls=lists["security_controls"],
        conditions=lists["conditions"],
        environments=[env.to_dict() for env in cleaned_environments],
    )


def build_applicability(
    *,
    environment: EnvironmentProfile,
    base_context: ContextProfile | None = None,
    category: str = "",
    limitations: list[str] | None = None,
) -> ContextProfile:
    """Build the stored applicability for a discovery from SPEC + context.

    The verified environment comes from the SPEC record itself. The wider
    context (technologies, architecture, controls, conditions) is the
    discovering engagement's context, when available. Unknown dimensions stay
    empty rather than being guessed.
    """
    context = base_context or ContextProfile()
    technologies = list(context.technologies)
    if environment.service:
        technologies.append(environment.service)
    vulnerability_classes = list(context.vulnerability_classes)
    if category:
        vulnerability_classes.append(category)
    conditions = list(context.conditions)
    conditions.extend(environment.prerequisites)
    conditions.extend(environment.configuration_assumptions)
    environments = [environment.to_dict()] if not _is_empty_environment(environment) else []
    return ContextProfile(
        technologies=[sanitize_text(item) for item in technologies],
        architecture=[sanitize_text(item) for item in context.architecture],
        infrastructure=[sanitize_text(item) for item in context.infrastructure],
        asset_relationships=[
            sanitize_text(item) for item in context.asset_relationships
        ],
        vulnerability_classes=[
            sanitize_text(item) for item in vulnerability_classes
        ],
        security_controls=[
            sanitize_text(item) for item in context.security_controls
        ],
        conditions=[sanitize_text(item) for item in conditions],
        environments=environments,
    )


__all__ = ["build_applicability", "build_context_profile"]
