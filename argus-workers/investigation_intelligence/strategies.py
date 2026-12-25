"""Attack strategies, capability resolution and adaptive strategy revision.

The strategy engine answers a different question from tool selection:

    Given this investigation objective, which sequence of reasoning and
    testing steps would establish or disprove the security question?

Strategies are intent-first. Every step names the capability it needs, the
observation it expects and the observation that would disconfirm it. Tool
selection happens afterwards in :class:`CapabilityResolver`, which inspects
real registered tool metadata and input schemas and never invents a tool name.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

STRATEGY_SCHEMA_VERSION = 1


class StrategyStatus(StrEnum):
    PROPOSED = "PROPOSED"
    ACTIVE = "ACTIVE"
    BLOCKED = "BLOCKED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    REVISED = "REVISED"
    COMPLETED = "COMPLETED"
    INCONCLUSIVE = "INCONCLUSIVE"
    SUPPORTED = "SUPPORTED"
    REFUTED = "REFUTED"
    TERMINATED = "TERMINATED"
    SUPERSEDED = "SUPERSEDED"


class StepStatus(StrEnum):
    PENDING = "PENDING"
    READY = "READY"
    IN_PROGRESS = "IN_PROGRESS"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    SKIPPED = "SKIPPED"
    NO_CAPABILITY_AVAILABLE = "NO_CAPABILITY_AVAILABLE"
    MISSING_PREREQUISITE = "MISSING_PREREQUISITE"
    REQUIRES_OPERATOR_INPUT = "REQUIRES_OPERATOR_INPUT"
    REQUIRES_APPROVAL = "REQUIRES_APPROVAL"
    ALTERNATIVE_STRATEGY_AVAILABLE = "ALTERNATIVE_STRATEGY_AVAILABLE"


class CapabilityResolutionStatus(StrEnum):
    RESOLVED = "RESOLVED"
    NO_CAPABILITY_AVAILABLE = "NO_CAPABILITY_AVAILABLE"
    MISSING_PREREQUISITE = "MISSING_PREREQUISITE"
    REQUIRES_OPERATOR_INPUT = "REQUIRES_OPERATOR_INPUT"
    REQUIRES_APPROVAL = "REQUIRES_APPROVAL"
    ALTERNATIVE_STRATEGY_AVAILABLE = "ALTERNATIVE_STRATEGY_AVAILABLE"


class RevisionKind(StrEnum):
    INITIAL = "INITIAL"
    RETRY = "RETRY"
    REORDER = "REORDER"
    EXTENSION = "EXTENSION"
    BRANCH = "BRANCH"
    REPLACEMENT = "REPLACEMENT"
    TERMINATION = "TERMINATION"


class OutcomeVerdict(StrEnum):
    MATCHED = "MATCHED"
    DISCONFIRMED = "DISCONFIRMED"
    UNEXPECTED = "UNEXPECTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    FAILED = "FAILED"


class StrategyValidationError(ValueError):
    """A generated or revised strategy is not a testable investigation plan."""


def _now_iso(clock: Any = None) -> str:
    if clock is None:
        return datetime.now(UTC).isoformat()
    value = clock()
    if isinstance(value, str):
        return value
    if hasattr(value, "isoformat"):
        return value.isoformat()
    try:
        return datetime.fromtimestamp(float(value), UTC).isoformat()
    except Exception:
        return str(value)


def _digest(*parts: Any) -> str:
    encoded = json.dumps(parts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:24]


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, Mapping):
        return [str(item) for item in value.values() if str(item).strip()]
    if not isinstance(value, (list, tuple, set)):
        return [str(value)]
    return [str(item) for item in value if item is not None and str(item).strip()]


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(str(item).strip() for item in values if str(item).strip()))


def _clamp(value: Any, default: float = 0.5) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(0.0, min(1.0, number))


def strategy_id_for(engagement_id: str, objective_id: str, revision: int = 1) -> str:
    return "strategy:" + _digest(str(engagement_id), str(objective_id), int(revision))


def step_id_for(strategy_id: str, order: int, intent: str) -> str:
    return "step:" + _digest(str(strategy_id), int(order), str(intent))


@dataclass
class StrategyStep:
    """One investigation action described independently of a concrete tool."""

    id: str
    intent: str
    description: str
    target_entities: tuple[str, ...] = ()
    prerequisites: tuple[str, ...] = ()
    required_capabilities: tuple[str, ...] = ()
    expected_observation: str = ""
    disconfirming_observation: str = ""
    completion_condition: str = ""
    mapped_tool: str = ""
    mapped_arguments: dict[str, Any] = field(default_factory=dict)
    capability_resolution: dict[str, Any] = field(default_factory=dict)
    execution_status: str = StepStatus.PENDING.value
    result_refs: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    step_order: int = 0
    identity: str = ""
    expected_identity_behavior: str = ""

    def __post_init__(self) -> None:
        self.id = str(self.id or "")
        self.intent = str(self.intent or "").strip()
        self.description = str(self.description or "").strip()
        self.target_entities = tuple(_unique(_string_list(self.target_entities)))
        self.prerequisites = tuple(_unique(_string_list(self.prerequisites)))
        self.required_capabilities = tuple(
            _unique(_string_list(self.required_capabilities))
        )
        self.expected_observation = (
            self.expected_observation
            if isinstance(self.expected_observation, str)
            else json.dumps(self.expected_observation, sort_keys=True, default=str)
        )
        self.disconfirming_observation = (
            self.disconfirming_observation
            if isinstance(self.disconfirming_observation, str)
            else json.dumps(self.disconfirming_observation, sort_keys=True, default=str)
        )
        self.execution_status = str(
            getattr(self.execution_status, "value", self.execution_status)
            or StepStatus.PENDING.value
        )
        self.result_refs = tuple(_unique(_string_list(self.result_refs)))
        self.evidence_refs = tuple(_unique(_string_list(self.evidence_refs)))
        self.mapped_arguments = dict(self.mapped_arguments or {})
        self.capability_resolution = dict(self.capability_resolution or {})

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_id": self.id,
            "step_order": int(self.step_order),
            "intent": self.intent,
            "description": self.description,
            "target_entities": list(self.target_entities),
            "prerequisites": list(self.prerequisites),
            "required_capabilities": list(self.required_capabilities),
            "expected_observation": self.expected_observation,
            "disconfirming_observation": self.disconfirming_observation,
            "completion_condition": self.completion_condition,
            "mapped_tool": self.mapped_tool,
            "mapped_arguments": copy.deepcopy(self.mapped_arguments),
            "capability_resolution": copy.deepcopy(self.capability_resolution),
            "execution_status": self.execution_status,
            "result_refs": list(self.result_refs),
            "evidence_refs": list(self.evidence_refs),
            "identity": self.identity,
            "expected_identity_behavior": self.expected_identity_behavior,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> StrategyStep:
        return cls(
            id=str(raw.get("step_id") or raw.get("id") or ""),
            intent=str(raw.get("intent") or ""),
            description=str(raw.get("description") or ""),
            target_entities=tuple(_string_list(raw.get("target_entities"))),
            prerequisites=tuple(_string_list(raw.get("prerequisites"))),
            required_capabilities=tuple(
                _string_list(raw.get("required_capabilities"))
            ),
            expected_observation=str(raw.get("expected_observation") or ""),
            disconfirming_observation=str(raw.get("disconfirming_observation") or ""),
            completion_condition=str(raw.get("completion_condition") or ""),
            mapped_tool=str(raw.get("mapped_tool") or ""),
            mapped_arguments=dict(raw.get("mapped_arguments") or {}),
            capability_resolution=dict(raw.get("capability_resolution") or {}),
            execution_status=str(raw.get("execution_status") or StepStatus.PENDING.value),
            result_refs=tuple(_string_list(raw.get("result_refs"))),
            evidence_refs=tuple(_string_list(raw.get("evidence_refs"))),
            step_order=int(raw.get("step_order", raw.get("order", 0)) or 0),
            identity=str(raw.get("identity") or ""),
            expected_identity_behavior=str(raw.get("expected_identity_behavior") or ""),
        )


@dataclass
class AttackStrategy:
    """An ordered, evidence-driven investigation strategy for one objective."""

    id: str
    engagement_id: str
    objective_id: str
    hypothesis_ids: tuple[str, ...] = ()
    rationale: str = ""
    target_entities: tuple[str, ...] = ()
    required_identities: tuple[str, ...] = ()
    preconditions: tuple[str, ...] = ()
    steps: list[StrategyStep] = field(default_factory=list)
    expected_observations: tuple[str, ...] = ()
    disconfirming_observations: tuple[str, ...] = ()
    completion_criteria: tuple[str, ...] = ()
    risk_assessment: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.5
    priority: float = 0.5
    revision: int = 1
    parent_strategy_id: str | None = None
    status: str = StrategyStatus.PROPOSED.value
    revision_trigger: str = ""
    revision_reason: str = ""
    revision_kind: str = ""
    created_by: str = ""
    created_at: str = ""
    updated_at: str = ""
    reasoning_mode: str = "deterministic"

    def __post_init__(self) -> None:
        self.id = str(self.id or "")
        self.engagement_id = str(self.engagement_id or "")
        self.objective_id = str(self.objective_id or "")
        self.hypothesis_ids = tuple(_unique(_string_list(self.hypothesis_ids)))
        self.target_entities = tuple(_unique(_string_list(self.target_entities)))
        self.required_identities = tuple(
            _unique(_string_list(self.required_identities))
        )
        self.preconditions = tuple(_unique(_string_list(self.preconditions)))
        self.expected_observations = tuple(
            _unique(_string_list(self.expected_observations))
        )
        self.disconfirming_observations = tuple(
            _unique(_string_list(self.disconfirming_observations))
        )
        self.completion_criteria = tuple(
            _unique(_string_list(self.completion_criteria))
        )
        self.status = str(getattr(self.status, "value", self.status) or "")
        self.confidence = _clamp(self.confidence)
        self.priority = _clamp(self.priority)
        self.revision = max(1, int(self.revision or 1))
        self.steps = [
            step if isinstance(step, StrategyStep) else StrategyStep.from_dict(step)
            for step in (self.steps or [])
        ]
        self.steps.sort(key=lambda item: item.step_order)
        for index, step in enumerate(self.steps):
            if not step.id:
                step.id = step_id_for(self.id, index, step.intent)
            step.step_order = index
        if not self.created_at:
            self.created_at = _now_iso()
        if not self.updated_at:
            self.updated_at = self.created_at

    def to_dict(self, *, include_steps: bool = True) -> dict[str, Any]:
        payload = {
            "strategy_id": self.id,
            "engagement_id": self.engagement_id,
            "objective_id": self.objective_id,
            "hypothesis_ids": list(self.hypothesis_ids),
            "rationale": self.rationale,
            "target_entities": list(self.target_entities),
            "required_identities": list(self.required_identities),
            "preconditions": list(self.preconditions),
            "expected_observations": list(self.expected_observations),
            "disconfirming_observations": list(self.disconfirming_observations),
            "completion_criteria": list(self.completion_criteria),
            "risk_assessment": copy.deepcopy(self.risk_assessment),
            "confidence": float(self.confidence),
            "priority": float(self.priority),
            "revision": int(self.revision),
            "parent_strategy_id": self.parent_strategy_id,
            "status": self.status,
            "revision_trigger": self.revision_trigger,
            "revision_reason": self.revision_reason,
            "revision_kind": self.revision_kind,
            "created_by": self.created_by,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "reasoning_mode": self.reasoning_mode,
        }
        if include_steps:
            payload["steps"] = [step.to_dict() for step in self.steps]
        return payload

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AttackStrategy:
        return cls(
            id=str(raw.get("strategy_id") or raw.get("id") or ""),
            engagement_id=str(raw.get("engagement_id") or ""),
            objective_id=str(raw.get("objective_id") or ""),
            hypothesis_ids=tuple(_string_list(raw.get("hypothesis_ids"))),
            rationale=str(raw.get("rationale") or ""),
            target_entities=tuple(_string_list(raw.get("target_entities"))),
            required_identities=tuple(
                _string_list(raw.get("required_identities"))
            ),
            preconditions=tuple(_string_list(raw.get("preconditions"))),
            steps=[
                step
                if isinstance(step, StrategyStep)
                else StrategyStep.from_dict(step)
                for step in (raw.get("steps") or [])
                if isinstance(step, (Mapping, StrategyStep))
            ],
            expected_observations=tuple(
                _string_list(raw.get("expected_observations"))
            ),
            disconfirming_observations=tuple(
                _string_list(raw.get("disconfirming_observations"))
            ),
            completion_criteria=tuple(
                _string_list(raw.get("completion_criteria"))
            ),
            risk_assessment=dict(raw.get("risk_assessment") or {}),
            confidence=_clamp(raw.get("confidence")),
            priority=_clamp(raw.get("priority")),
            revision=int(raw.get("revision", 1) or 1),
            parent_strategy_id=raw.get("parent_strategy_id"),
            status=str(raw.get("status") or StrategyStatus.PROPOSED.value),
            revision_trigger=str(raw.get("revision_trigger") or ""),
            revision_reason=str(raw.get("revision_reason") or ""),
            revision_kind=str(raw.get("revision_kind") or ""),
            created_by=str(raw.get("created_by") or ""),
            created_at=str(raw.get("created_at") or ""),
            updated_at=str(raw.get("updated_at") or ""),
            reasoning_mode=str(raw.get("reasoning_mode") or "deterministic"),
        )

    def current_step(self) -> StrategyStep | None:
        """First unfinished step whose prerequisites are complete."""
        completed = {
            step.id
            for step in self.steps
            if step.execution_status == StepStatus.COMPLETED.value
        }
        for step in self.steps:
            if step.execution_status in {
                StepStatus.COMPLETED.value,
                StepStatus.SKIPPED.value,
            }:
                continue
            if all(prereq in completed for prereq in step.prerequisites):
                return step
        for step in self.steps:
            if step.execution_status not in {
                StepStatus.COMPLETED.value,
                StepStatus.SKIPPED.value,
            }:
                return step
        return None

    def signature(self) -> list[tuple[str, tuple[str, ...], int]]:
        """Intent/capability structure used to judge whether a revision is real."""
        return [
            (step.intent, tuple(step.required_capabilities), int(step.step_order))
            for step in self.steps
        ]


# ── Capability resolution ───────────────────────────────────────────────────


_CAPABILITY_ALIASES: dict[str, tuple[str, ...]] = {
    "http_request": (
        "http_request",
        "http_probe",
        "http_get",
        "http",
        "request_replay",
        "web_request",
        "content_fetch",
    ),
    "http_observe": (
        "http_request",
        "http_probe",
        "http_get",
        "http",
        "response_compare",
        "content_fetch",
        "api_probing",
    ),
    "authorization_test": (
        "authorization_testing",
        "authorization_test",
        "access_control_test",
        "access_validation",
        "access_control",
        "bola",
        "idor",
        "auth_detection",
        "browser_verification",
        "session_hijack_attempt",
    ),
    "identity_session": (
        "auth_session",
        "session",
        "authentication",
        "auth",
        "login",
        "register",
        "identity",
        "auth_detection",
    ),
    "state_read": (
        "state_read",
        "state_readback",
        "state_readback_check",
        "http_request",
        "http_probe",
        "api_probing",
        "content_fetch",
        "browser_verification",
    ),
    "state_transition": (
        "state_transition",
        "http_request",
        "http_probe",
        "api_probing",
        "workflow",
        "business_flow",
        "browser_verification",
    ),
    "response_compare": (
        "response_compare",
        "differential",
        "http_request",
        "http_probe",
        "api_probing",
        "browser_verification",
        "content_fetch",
    ),
    "independent_verification": (
        "independent_verification",
        "verification",
        "finding_verification",
        "browser_verification",
        "reproduction",
        "verify",
        "proof",
    ),
    "relationship_observation": (
        "relationship_observation",
        "http_request",
        "http_probe",
        "http_observe",
        "response_compare",
        "api_probing",
    ),
}

#: Tool-name hints for real registered tools whose declared capability is
#: shared with broader tools (for example http_probe also supports auth checks,
#: but the login/register tools are the right providers for identity_session).
_CAPABILITY_TOOL_HINTS: dict[str, tuple[str, ...]] = {
    "identity_session": ("login", "register", "auth", "session"),
    "authorization_test": ("bola", "privesc", "http_request", "web_scanner", "session"),
    "independent_verification": ("verifier", "verify", "bola", "browser"),
    "state_read": ("http_request", "browser", "playwright"),
    "state_transition": ("http_request", "playwright", "browser"),
    "response_compare": ("http_request", "playwright", "browser"),
}


def _normalize_capability(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


def _metadata_capabilities(metadata: Mapping[str, Any]) -> set[str]:
    declared = metadata.get("capabilities")
    if isinstance(declared, str):
        declared = [declared]
    caps = {
        _normalize_capability(item)
        for item in (declared or [])
        if _normalize_capability(item)
    }
    for key in (
        "capability",
        "capability_tags",
        "permissions",
        "exploit_categories",
    ):
        raw = metadata.get(key)
        if isinstance(raw, str):
            raw = [raw]
        if isinstance(raw, (list, tuple, set)):
            caps.update(
                _normalize_capability(item)
                for item in raw
                if _normalize_capability(item)
            )
    # Parameter shape is real metadata: a tool with a target/url parameter and
    # no stronger declaration can still carry an HTTP observation if its
    # description says it fetches/requests a target.
    params = metadata.get("parameters") or []
    param_names = {
        str(item.get("name") or "").lower()
        for item in params
        if isinstance(item, Mapping)
    }
    description = str(metadata.get("description") or "").lower()
    if {"target", "url", "endpoint"} & param_names:
        if any(
            marker in description
            for marker in ("http", "request", "fetch", "probe", "response", "endpoint", "url")
        ):
            caps.add("http_request")
    return caps


def _tool_requires_approval(metadata: Mapping[str, Any]) -> bool:
    if metadata.get("requires_approval") is True:
        return True
    requirements = metadata.get("approval_requirements") or metadata.get(
        "approval_requirement"
    )
    if isinstance(requirements, str) and requirements.strip().lower() not in {
        "",
        "none",
        "no",
        "false",
    }:
        return True
    if isinstance(requirements, (list, tuple, set)) and any(
        str(item).strip().lower() not in {"", "none", "no", "false"}
        for item in requirements
    ):
        return True
    risk = str(metadata.get("risk_level") or "").strip().lower()
    if risk in {"critical", "high"} and metadata.get("requires_approval") is None:
        # High-risk declaration alone is a risk signal, not approval metadata:
        # only an explicit approval declaration marks REQUIRES_APPROVAL.
        return False
    return False


def _tool_needs_identity(metadata: Mapping[str, Any]) -> bool:
    auth = metadata.get("auth_requirements") or metadata.get("requires_auth")
    if auth is True:
        return True
    if isinstance(auth, str) and auth.strip():
        return auth.strip().lower() not in {"none", "anonymous", "unauthenticated"}
    if isinstance(auth, (list, tuple, set)) and any(str(x).strip() for x in auth):
        return True
    params = metadata.get("parameters") or []
    for item in params:
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or "").lower()
        if name in {"identity", "session", "headers", "cookie", "token"} and item.get(
            "required"
        ):
            return True
    return False


@dataclass
class CapabilityResolution:
    status: str
    tool: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    required_capabilities: tuple[str, ...] = ()
    candidates: tuple[str, ...] = ()
    alternatives: tuple[str, ...] = ()

    @property
    def resolved(self) -> bool:
        return self.status == CapabilityResolutionStatus.RESOLVED.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "tool": self.tool,
            "arguments": copy.deepcopy(self.arguments),
            "reason": self.reason,
            "required_capabilities": list(self.required_capabilities),
            "candidates": list(self.candidates),
            "alternatives": list(self.alternatives),
        }


class CapabilityResolver:
    """Map an intent-first strategy step to a real registered capability.

    The resolver inspects each registered tool's declared capabilities,
    parameter schema, description, auth/prerequisite/approval metadata and
    builds arguments that satisfy the schema. It never selects a tool by title
    similarity alone and never invents a tool name.
    """

    def __init__(
        self,
        registry: Any,
        *,
        available_identities: Iterable[str] | None = None,
        context: Mapping[str, Any] | None = None,
    ) -> None:
        self.registry = registry
        self.available_identities = {
            str(item) for item in (available_identities or ()) if str(item).strip()
        }
        self.context = dict(context or {})

    def _catalog(self) -> list[dict[str, Any]]:
        try:
            tools = list(self.registry.list_tools() or [])
        except Exception:
            return []
        catalog: list[dict[str, Any]] = []
        for metadata in tools:
            if not isinstance(metadata, Mapping):
                continue
            name = str(metadata.get("name") or "").strip()
            if not name:
                continue
            try:
                registered = self.registry.get_tool(name) is not None
            except Exception:
                registered = False
            if not registered:
                continue
            catalog.append(
                {
                    "name": name,
                    "description": str(metadata.get("description") or ""),
                    "parameters": list(metadata.get("parameters") or []),
                    "capabilities": _metadata_capabilities(metadata),
                    "requires_approval": _tool_requires_approval(metadata),
                    "needs_identity": _tool_needs_identity(metadata),
                    "prerequisites": list(metadata.get("prerequisites") or []),
                    "metadata": dict(metadata),
                }
            )
        return catalog

    @staticmethod
    def _required_matches(required: str, tool_caps: set[str]) -> bool:
        needle = _normalize_capability(required)
        if not needle:
            return False
        aliases = _CAPABILITY_ALIASES.get(needle, (needle,))
        alias_set = {_normalize_capability(alias) for alias in aliases}
        if tool_caps & alias_set:
            return True
        # Accept explicit namespace prefixes such as "http:request" already
        # normalized to "http_request" or compound declarations.
        return any(
            needle in cap or cap in needle
            for cap in tool_caps
            if len(cap) >= 4 and len(needle) >= 4
        )

    def _missing_prerequisites(self, entry: Mapping[str, Any]) -> list[str]:
        missing: list[str] = []
        for prerequisite in entry.get("prerequisites") or []:
            name = str(prerequisite or "").strip()
            if not name:
                continue
            if name in self.context.get("satisfied_prerequisites", set()) or self.context.get(
                name
            ):
                continue
            if name.startswith("identity") or "auth" in name or "session" in name:
                if not self.available_identities and not self.context.get("identity"):
                    missing.append(name)
            elif name not in {
                "authorized_scope",
                "engagement_scope",
                "scope",
                "target_url",
                "network",
                "http",
            }:
                missing.append(name)
        return missing

    def _build_arguments(
        self,
        entry: Mapping[str, Any],
        step: StrategyStep,
        target: str,
        identity: str,
    ) -> tuple[dict[str, Any], list[str]]:
        params = [
            item for item in (entry.get("parameters") or []) if isinstance(item, Mapping)
        ]
        arguments: dict[str, Any] = {}
        values: dict[str, Any] = {
            "target": target,
            "url": target,
            "endpoint": target,
            "host": self.context.get("host", ""),
            "hostname": self.context.get("hostname", ""),
            "domain": self.context.get("domain", ""),
            "identity": identity,
            "session": identity,
            "method": self.context.get("method", "GET"),
            "headers": dict(self.context.get("headers") or {}),
            "body": self.context.get("body"),
            "expected": step.expected_observation,
            "observation": step.expected_observation,
            "objective": self.context.get("objective_statement", ""),
            "hypothesis": self.context.get("hypothesis_statement", ""),
            "step_id": step.id,
            "objective_id": self.context.get("objective_id", ""),
            "strategy_id": self.context.get("strategy_id", ""),
            "query": self.context.get("query", {}),
            "path": self.context.get("path", ""),
            "resource": self.context.get("resource", ""),
            "resource_id": self.context.get("resource_id", ""),
            "owner": self.context.get("owner", ""),
        }
        missing_required: list[str] = []
        for param in params:
            name = str(param.get("name") or "")
            if not name:
                continue
            required = bool(param.get("required", False))
            def _coerce(value: Any, param_type: str) -> Any:
                if param_type == "string" and not isinstance(value, str):
                    return json.dumps(value, sort_keys=True, default=str)
                return value

            param_type = str(param.get("type") or "").lower()
            tool_name = str(entry.get("name") or "").lower()
            if name == "extra" and tool_name in {"login", "register"} and identity:
                # The real login/register definitions expose a JSON "extra"
                # parameter, not an identity parameter. Carry the selected
                # identity's login name here; runtime credentials are added by
                # the authenticated adapter and never persisted in arguments.
                credentials: dict[str, Any] = {"email": identity}
                if "@" not in identity:
                    credentials = {"username": identity}
                arguments[name] = json.dumps(credentials, sort_keys=True)
                continue
            if name in values and values[name] not in (None, "", {}):
                arguments[name] = _coerce(values[name], param_type)
                continue
            if name in self.context and self.context[name] not in (None, "", {}):
                arguments[name] = _coerce(self.context[name], param_type)
                continue
            default = param.get("default")
            if default is not None:
                arguments[name] = default
                continue
            if required:
                missing_required.append(name)
        return arguments, missing_required

    def resolve(
        self,
        step: StrategyStep,
        *,
        target: str = "",
        identity: str = "",
        context: Mapping[str, Any] | None = None,
    ) -> CapabilityResolution:
        merged_context = dict(self.context)
        merged_context.update(dict(context or {}))
        if target:
            merged_context.setdefault("target_url", target)
        resolver_context = self
        previous_context = self.context
        self.context = merged_context
        try:
            catalog = self._catalog()
            required = list(step.required_capabilities)
            if not required:
                return CapabilityResolution(
                    status=CapabilityResolutionStatus.MISSING_PREREQUISITE.value,
                    reason="strategy step declares no required capability",
                    required_capabilities=(),
                )
            avoid_tools = {
                str(item).strip().lower()
                for item in (merged_context.get("avoid_tools") or ())
                if str(item).strip()
            }
            preferred_tools = {
                str(item).strip().lower()
                for item in (merged_context.get("preferred_tools") or ())
                if str(item).strip()
            }
            preferred_capabilities = {
                _normalize_capability(item)
                for item in (merged_context.get("preferred_capabilities") or ())
                if str(item).strip()
            }
            matched: list[dict[str, Any]] = []
            for entry in catalog:
                if entry["name"].lower() in avoid_tools:
                    continue
                if all(
                    self._required_matches(capability, entry["capabilities"])
                    for capability in required
                ):
                    matched.append(entry)
            if matched:
                hints = tuple(
                    hint
                    for capability in required
                    for hint in _CAPABILITY_TOOL_HINTS.get(
                        _normalize_capability(capability), ()
                    )
                )

                def _tool_hint_rank(entry: Mapping[str, Any]) -> int:
                    name = entry["name"].lower()
                    for index, hint in enumerate(hints):
                        if hint in name:
                            return index
                    return len(hints)

                matched.sort(
                    key=lambda entry: (
                        0 if entry["name"].lower() in preferred_tools else 1,
                        0
                        if entry["capabilities"] & preferred_capabilities
                        else 1,
                        _tool_hint_rank(entry),
                        entry["name"],
                    )
                )
            if not matched:
                return CapabilityResolution(
                    status=CapabilityResolutionStatus.NO_CAPABILITY_AVAILABLE.value,
                    reason=(
                        "no registered tool provides required capabilities "
                        + ", ".join(required)
                    ),
                    required_capabilities=tuple(required),
                    candidates=tuple(entry["name"] for entry in catalog[:20]),
                )
            from investigation_intelligence.identity_contract import (
                resolve_identity,
            )

            identity_resolution = resolve_identity(
                identity or step.identity,
                sorted(self.available_identities),
                context_identity=str(
                    identity or merged_context.get("identity") or ""
                ),
            )
            requires_identity_proof = bool(
                identity
                or step.identity
                or any(entry["needs_identity"] for entry in matched)
            )
            if not identity_resolution.resolved and requires_identity_proof:
                return CapabilityResolution(
                    status=CapabilityResolutionStatus.REQUIRES_OPERATOR_INPUT.value,
                    reason=identity_resolution.reason,
                    required_capabilities=tuple(required),
                    candidates=tuple(entry["name"] for entry in matched),
                )
            identity_value = identity_resolution.identity if identity_resolution.resolved else ""
            target_value = str(
                target
                or merged_context.get("target_url")
                or (
                    step.target_entities[0]
                    if step.target_entities
                    else ""
                )
                or ""
            )
            approvals: list[CapabilityResolution] = []
            missing_identity: list[CapabilityResolution] = []
            missing_prereqs: list[CapabilityResolution] = []
            schema_failures: list[CapabilityResolution] = []
            candidates = tuple(entry["name"] for entry in matched)
            for entry in matched:
                if entry["requires_approval"]:
                    approvals.append(
                        CapabilityResolution(
                            status=CapabilityResolutionStatus.REQUIRES_APPROVAL.value,
                            tool=entry["name"],
                            reason="tool metadata requires explicit approval",
                            required_capabilities=tuple(required),
                            candidates=candidates,
                        )
                    )
                    continue
                if entry["needs_identity"] and not identity_value:
                    missing_identity.append(
                        CapabilityResolution(
                            status=CapabilityResolutionStatus.REQUIRES_OPERATOR_INPUT.value,
                            tool=entry["name"],
                            reason="tool requires an explicit identity/session that is not configured",
                            required_capabilities=tuple(required),
                            candidates=candidates,
                        )
                    )
                    continue
                missing_prereqs_inner = self._missing_prerequisites(entry)
                if missing_prereqs_inner:
                    missing_prereqs.append(
                        CapabilityResolution(
                            status=CapabilityResolutionStatus.MISSING_PREREQUISITE.value,
                            tool=entry["name"],
                            reason="missing tool prerequisite(s): "
                            + ", ".join(missing_prereqs_inner),
                            required_capabilities=tuple(required),
                            candidates=candidates,
                        )
                    )
                    continue
                arguments, missing_args = self._build_arguments(
                    entry, step, target_value, identity_value
                )
                if missing_args:
                    missing_prereqs.append(
                        CapabilityResolution(
                            status=CapabilityResolutionStatus.MISSING_PREREQUISITE.value,
                            tool=entry["name"],
                            reason="required tool argument(s) cannot be supplied: "
                            + ", ".join(missing_args),
                            required_capabilities=tuple(required),
                            candidates=candidates,
                        )
                    )
                    continue
                if not self._validate_schema(entry["name"], arguments):
                    schema_failures.append(
                        CapabilityResolution(
                            status=CapabilityResolutionStatus.REQUIRES_OPERATOR_INPUT.value,
                            tool=entry["name"],
                            reason="supplied arguments do not satisfy the tool schema",
                            required_capabilities=tuple(required),
                            candidates=candidates,
                        )
                    )
                    continue
                return CapabilityResolution(
                    status=CapabilityResolutionStatus.RESOLVED.value,
                    tool=entry["name"],
                    arguments=arguments,
                    reason=f"capabilities matched: {', '.join(required)}",
                    required_capabilities=tuple(required),
                    candidates=candidates,
                )
            for bucket in (approvals, missing_identity, missing_prereqs, schema_failures):
                if bucket:
                    result = bucket[0]
                    result.alternatives = tuple(
                        item.tool for bucket_items in (approvals, missing_identity, missing_prereqs, schema_failures)
                        for item in bucket_items
                        if item.tool and item.tool != result.tool
                    )
                    return result
            return CapabilityResolution(
                status=CapabilityResolutionStatus.NO_CAPABILITY_AVAILABLE.value,
                reason="no registered capability satisfied the step constraints",
                required_capabilities=tuple(required),
                candidates=candidates,
            )
        finally:
            self.context = previous_context

    def _validate_schema(self, tool_name: str, arguments: Mapping[str, Any]) -> bool:
        """Use the registry's own schema validation without executing a tool."""
        validator = getattr(self.registry, "_validate_arguments", None)
        if callable(validator):
            try:
                validator(tool_name, dict(arguments))
                return True
            except Exception:
                return False
        # Fallback: minimal schema check from metadata.
        for metadata in self._catalog():
            if metadata["name"] != tool_name:
                continue
            params = metadata["parameters"]
            allowed = {
                str(param.get("name"))
                for param in params
                if isinstance(param, Mapping) and param.get("name")
            }
            if allowed and any(key not in allowed for key in arguments):
                return False
            for param in params:
                if not isinstance(param, Mapping):
                    continue
                if param.get("required") and str(param.get("name")) not in arguments:
                    return False
            return True
        return False


# ── Strategy generation ─────────────────────────────────────────────────────


def _step(
    strategy_id: str,
    order: int,
    intent: str,
    description: str,
    *,
    target_entities: Sequence[str] = (),
    prerequisites: Sequence[str] = (),
    capabilities: Sequence[str] = (),
    expected: str = "",
    disconfirming: str = "",
    completion: str = "",
    identity: str = "",
    expected_identity_behavior: str = "",
) -> StrategyStep:
    step_id = step_id_for(strategy_id, order, intent)
    return StrategyStep(
        id=step_id,
        step_order=order,
        intent=intent,
        description=description,
        target_entities=tuple(target_entities),
        prerequisites=tuple(prerequisites),
        required_capabilities=tuple(capabilities),
        expected_observation=expected,
        disconfirming_observation=disconfirming,
        completion_condition=completion or f"record observation for {intent}",
        identity=identity,
        expected_identity_behavior=expected_identity_behavior,
    )


class StrategyGenerator:
    """Generate an intent-first, testable strategy for an objective.

    Deterministic templates cover the core offensive investigation question
    families. An optional LLM proposer can suggest steps, but every proposal is
    validated with the same structural rules and falls back to the
    deterministic template when it is unavailable or invalid.
    """

    MAX_STEPS = 8

    def __init__(
        self,
        *,
        clock: Any = None,
        llm_proposer: Callable[[Mapping[str, Any]], Any] | None = None,
        identities: Iterable[str] | None = None,
    ) -> None:
        self._clock = clock
        self.llm_proposer = llm_proposer
        self.identities = [
            str(item) for item in (identities or ()) if str(item).strip()
        ]

    def generate(
        self,
        objective: Mapping[str, Any],
        *,
        revision: int = 1,
        parent_strategy_id: str | None = None,
        revision_kind: str = RevisionKind.INITIAL.value,
        revision_trigger: str = "",
        revision_reason: str = "",
        hypotheses: Sequence[Mapping[str, Any]] = (),
        extra_context: Mapping[str, Any] | None = None,
    ) -> AttackStrategy:
        engagement_id = str(objective.get("engagement_id") or "")
        objective_id = str(objective.get("objective_id") or "")
        if not engagement_id or not objective_id:
            raise StrategyValidationError("engagement_id and objective_id are required")
        strategy_id = strategy_id_for(engagement_id, objective_id, revision)
        context = dict(extra_context or {})
        targets = tuple(
            _string_list(objective.get("target_refs"))
            or _string_list(context.get("target_entities"))
        )
        question = str(
            objective.get("security_question")
            or objective.get("statement")
            or objective.get("title")
            or objective.get("description")
            or ""
        ).strip()
        statement = str(
            objective.get("statement")
            or objective.get("description")
            or objective.get("title")
            or ""
        ).strip()
        rationale = str(objective.get("rationale") or "").strip()
        if not rationale:
            rationale = (
                f"Resolve the security question: {question or statement}. "
                "The result must be backed by observed evidence and independent verification."
            )
        template_kind = classify_objective_template(
            objective, hypotheses=hypotheses, context=context
        )
        identities = _unique(
            [*self.identities, *(_string_list(context.get("identities")) or [])]
        )
        steps = self._template_steps(
            strategy_id,
            template_kind,
            question=question,
            statement=statement,
            targets=targets,
            identities=identities,
            objective=objective,
            context=context,
        )
        reasoning_mode = "deterministic"
        used_llm = False
        if self.llm_proposer is not None:
            from investigation_intelligence.context_safety import project_llm_request

            try:
                proposed = self.llm_proposer(
                    project_llm_request(
                        {
                            "objective": dict(objective),
                            "hypotheses": [dict(item) for item in hypotheses],
                            "template": template_kind,
                            "identities": identities,
                            "available_capabilities": list(
                                _string_list(context.get("available_capabilities"))
                            ),
                            "observations": list(context.get("observations") or []),
                            "previous_outcomes": list(
                                context.get("previous_outcomes") or []
                            ),
                            "context": {
                                key: value
                                for key, value in context.items()
                                if key
                                in {
                                    "objective_statement",
                                    "owner",
                                    "resource",
                                    "target_url",
                                }
                            },
                        }
                    )
                )
                llm_steps = self._parse_llm_steps(strategy_id, proposed)
                if llm_steps:
                    steps = llm_steps
                    used_llm = True
                    reasoning_mode = "llm_validated"
            except Exception:
                used_llm = False
        strategy = AttackStrategy(
            id=strategy_id,
            engagement_id=engagement_id,
            objective_id=objective_id,
            hypothesis_ids=tuple(
                _string_list(objective.get("hypothesis_refs"))
                or _string_list(objective.get("source_hypothesis_ids"))
            ),
            rationale=rationale,
            target_entities=targets,
            required_identities=tuple(identities[:2]) if template_kind in {
                "authorization_boundary",
                "role_boundary",
                "workflow_state",
                "cross_endpoint",
            } else tuple(identities[:1]),
            preconditions=tuple(
                _string_list(objective.get("preconditions"))
                or (
                    "engagement target scope is authorized",
                    "required identities and sessions are explicitly configured",
                )
            ),
            steps=steps,
            expected_observations=tuple(
                step.expected_observation for step in steps if step.expected_observation
            ),
            disconfirming_observations=tuple(
                step.disconfirming_observation
                for step in steps
                if step.disconfirming_observation
            ),
            completion_criteria=tuple(
                _string_list(objective.get("success_criteria"))
                or (
                    "every strategy step has an executed result or recorded blocker",
                    "the security question is answered as SUPPORTED, REFUTED or INCONCLUSIVE from evidence",
                )
            ),
            risk_assessment={
                "level": str(context.get("risk_level") or "moderate"),
                "authorization": "every step passes the existing engagement scope and policy gates",
                "requires_approval": bool(context.get("requires_approval", False)),
            },
            confidence=_clamp(
                objective.get("confidence", 0.6)
                if objective.get("confidence") is not None
                else 0.6
            ),
            priority=_clamp(objective.get("priority", 0.5)),
            revision=revision,
            parent_strategy_id=parent_strategy_id,
            status=StrategyStatus.PROPOSED.value,
            revision_trigger=revision_trigger,
            revision_reason=revision_reason,
            revision_kind=revision_kind,
            created_by="llm+direction" if used_llm else "deterministic",
            created_at=_now_iso(self._clock),
            updated_at=_now_iso(self._clock),
            reasoning_mode=reasoning_mode,
        )
        self.validate(strategy)
        return strategy

    @staticmethod
    def _parse_llm_steps(strategy_id: str, proposed: Any) -> list[StrategyStep]:
        """Validate LLM-proposed steps; return [] when the proposal is unusable."""
        if isinstance(proposed, Mapping):
            raw_steps = proposed.get("steps")
        else:
            raw_steps = proposed
        if not isinstance(raw_steps, (list, tuple)):
            return []
        steps: list[StrategyStep] = []
        for index, raw in enumerate(raw_steps[: StrategyGenerator.MAX_STEPS]):
            if not isinstance(raw, Mapping):
                return []
            intent = str(raw.get("intent") or "").strip()
            description = str(raw.get("description") or "").strip()
            capabilities = _string_list(raw.get("required_capabilities"))
            expected = str(raw.get("expected_observation") or "").strip()
            disconfirming = str(
                raw.get("disconfirming_observation") or ""
            ).strip()
            if (
                not intent
                or not description
                or not capabilities
                or not expected
                or not disconfirming
            ):
                return []
            steps.append(
                _step(
                    strategy_id,
                    index,
                    intent,
                    description,
                    target_entities=_string_list(raw.get("target_entities")),
                    prerequisites=_string_list(raw.get("prerequisites")),
                    capabilities=capabilities,
                    expected=expected,
                    disconfirming=disconfirming,
                    completion=str(raw.get("completion_condition") or ""),
                    identity=str(raw.get("identity") or ""),
                    expected_identity_behavior=str(
                        raw.get("expected_identity_behavior") or ""
                    ),
                )
            )
        return steps if len(steps) >= 2 else []

    def _template_steps(
        self,
        strategy_id: str,
        kind: str,
        *,
        question: str,
        statement: str,
        targets: tuple[str, ...],
        identities: Sequence[str],
        objective: Mapping[str, Any],
        context: Mapping[str, Any],
    ) -> list[StrategyStep]:
        target = targets[0] if targets else "target"
        target_entity = target
        primary = identities[0] if identities else str(context.get("owner") or "")
        secondary = identities[1] if len(identities) > 1 else str(context.get("identity") or "")
        owner = str(context.get("owner_identity") or primary or "resource owner")
        if kind == "authorization_boundary":
            s0 = _step(
                strategy_id,
                0,
                "establish_actor_identity",
                f"Establish a session for the authorized actor {secondary or 'secondary identity'} "
                f"without using any other identity's credentials.",
                target_entities=[target_entity],
                capabilities=["identity_session"],
                expected="a distinct authenticated session attributed to the actor",
                disconfirming="no session can be established; investigate as BLOCKED/INCONCLUSIVE",
                identity=secondary or "secondary",
                expected_identity_behavior="session belongs only to this actor",
            )
            s1 = _step(
                strategy_id,
                1,
                "establish_owner_session",
                f"Establish a separate session for the legitimate owner {owner} without "
                "reusing any other identity's credentials.",
                target_entities=[target_entity],
                prerequisites=[s0.id],
                capabilities=["identity_session"],
                expected="a distinct authenticated session attributed to the owner",
                disconfirming="the owner session cannot be established, so no authorized control exists",
                identity=owner,
                expected_identity_behavior="session belongs only to the owner",
            )
            s2 = _step(
                strategy_id,
                2,
                "establish_owner_baseline",
                f"Observe the legitimate owner {owner} accessing the resource at {target} "
                "as a baseline for comparison.",
                target_entities=[target_entity],
                prerequisites=[s1.id],
                capabilities=["http_observe", "state_read"],
                expected="owner access succeeds and the response identifies the owner's resource",
                disconfirming="owner baseline fails, so the differential cannot be attributed to authorization",
                identity=owner,
                expected_identity_behavior="owner is authorized",
            )
            s3 = _step(
                strategy_id,
                3,
                "probe_cross_identity_access",
                f"Request the owner's resource at {target} with {secondary or 'the other actor'}'s "
                "session and record status, body structure and ownership indicators.",
                target_entities=[target_entity],
                prerequisites=[s2.id],
                capabilities=["http_request", "authorization_test"],
                expected="a differential response (for example HTTP 200 with the owner's data) "
                "where the target denies another identity",
                disconfirming="the same denial or redirection as an unauthorized control, "
                "with no owner data returned",
                identity=secondary or "secondary",
                expected_identity_behavior="authorization boundary rejects cross-user access",
            )
            s4 = _step(
                strategy_id,
                4,
                "verify_differential_behavior",
                "Independently repeat the cross-identity request and an authorized control request "
                "to confirm the differential is real and evidence-linked.",
                target_entities=[target_entity],
                prerequisites=[s3.id],
                capabilities=["independent_verification", "http_observe"],
                expected="an independent verification record confirms the differential "
                "reproduces with an authorized control response",
                disconfirming="the differential does not reproduce or the control behaves the same way",
                identity=secondary or "secondary",
                expected_identity_behavior="unauthorized access is denied",
            )
            return [s0, s1, s2, s3, s4]
        if kind == "role_boundary":
            lower = str(context.get("lower_privilege_identity") or (identities[1] if len(identities) > 1 else secondary) or "restricted identity")
            higher = str(context.get("privileged_identity") or primary or "privileged identity")
            s0 = _step(
                strategy_id,
                0,
                "identify_role_requirements",
                f"Record the role and permission requirements for the restricted operation at {target}.",
                target_entities=[target_entity],
                capabilities=["http_observe"],
                expected="the operation's required role or permission is observable or documented",
                disconfirming="the operation or its authorization requirement cannot be observed",
            )
            s1 = _step(
                strategy_id,
                1,
                "establish_restricted_identity",
                f"Establish an authorized session for {lower} with its restricted role.",
                target_entities=[target_entity],
                prerequisites=[s0.id],
                capabilities=["identity_session"],
                expected="a session for the restricted role only",
                disconfirming="the restricted identity cannot be configured or authenticated",
                identity=lower,
                expected_identity_behavior="restricted role only",
            )
            s2 = _step(
                strategy_id,
                2,
                "attempt_restricted_operation",
                f"Invoke the restricted operation at {target} as {lower} and record the response "
                "and any state change.",
                target_entities=[target_entity],
                prerequisites=[s1.id],
                capabilities=["http_request", "authorization_test"],
                expected="the restricted role is denied and no restricted state changes",
                disconfirming="the restricted role is denied without state change",
                identity=lower,
                expected_identity_behavior="operation denied for restricted role",
            )
            s3 = _step(
                strategy_id,
                3,
                "compare_privileged_control",
                f"Repeat the same operation as {higher} as a control and verify the differential "
                "with an independent check.",
                target_entities=[target_entity],
                prerequisites=[s2.id],
                capabilities=["independent_verification", "http_observe"],
                expected="the privileged control succeeds while the restricted role is denied",
                disconfirming="both roles receive the same result or the control cannot be established",
                identity=higher,
                expected_identity_behavior="privileged role allowed",
            )
            return [s0, s1, s2, s3]
        if kind == "workflow_state":
            s0 = _step(
                strategy_id,
                0,
                "map_workflow_states",
                f"Enumerate the ordered steps and state transitions of the workflow at {target}.",
                target_entities=[target_entity],
                capabilities=["http_observe", "state_read"],
                expected="the workflow steps and their prerequisite states are identified",
                disconfirming="no workflow transition can be observed",
            )
            s1 = _step(
                strategy_id,
                1,
                "record_prerequisite_state",
                "Record the state of the resource before the protected transition, using "
                "the configured identity.",
                target_entities=[target_entity],
                prerequisites=[s0.id],
                capabilities=["state_read", "http_observe"],
                expected="the resource is in the state before the protected transition",
                disconfirming="the resource is already in the final state",
                identity=primary,
            )
            s2 = _step(
                strategy_id,
                2,
                "attempt_transition_without_prerequisite",
                f"Attempt the protected transition or later workflow step at {target} while the "
                "prerequisite state is unmet, then read the state back.",
                target_entities=[target_entity],
                prerequisites=[s1.id],
                capabilities=["state_transition", "authorization_test"],
                expected="the state transition is refused and the state is unchanged",
                disconfirming="the transition is refused without any state change",
                identity=primary,
            )
            s3 = _step(
                strategy_id,
                3,
                "verify_state_enforcement",
                "Independently repeat the transition attempt and a valid prerequisite control, "
                "and compare the resulting state.",
                target_entities=[target_entity],
                prerequisites=[s2.id],
                capabilities=["independent_verification", "state_read"],
                expected="an independent verification confirms the state change and the "
                "valid control succeeds",
                disconfirming="the control also fails or the state cannot be reproduced",
                identity=primary,
            )
            return [s0, s1, s2, s3]
        if kind == "cross_endpoint":
            creator = str(context.get("creator_endpoint") or target)
            consumer = str(context.get("consumer_endpoint") or target)
            s0 = _step(
                strategy_id,
                0,
                "observe_create_operation",
                f"Observe the endpoint that creates the shared resource at {creator} and record "
                "its response and returned resource identifier.",
                target_entities=[creator],
                capabilities=["http_request", "http_observe"],
                expected="a resource identifier is returned by the creating endpoint",
                disconfirming="the creating endpoint does not create a resource",
                identity=primary,
            )
            s1 = _step(
                strategy_id,
                1,
                "observe_referencing_operation",
                f"Observe how the second endpoint at {consumer} references or triggers the "
                "operation on the resource created by the first endpoint.",
                target_entities=[consumer],
                prerequisites=[s0.id],
                capabilities=["http_observe", "relationship_observation"],
                expected="the second endpoint references the resource identifier and triggers "
                "a sensitive operation",
                disconfirming="the endpoints do not share a resource or no sensitive operation exists",
                identity=primary,
            )
            s2 = _step(
                strategy_id,
                2,
                "test_combined_operation",
                f"Perform the combined sequence: create through {creator}, then invoke the "
                f"referencing operation at {consumer} with the configured identity.",
                target_entities=[creator, consumer],
                prerequisites=[s1.id],
                capabilities=["http_request", "authorization_test"],
                expected="the combined operation enforces authorization and ownership boundaries",
                disconfirming="the combined sequence is denied or has no security-relevant effect",
                identity=secondary or primary,
            )
            s3 = _step(
                strategy_id,
                3,
                "verify_combined_behavior",
                "Independently reproduce the combined sequence with a control identity and "
                "verify the resulting behavior.",
                target_entities=[creator, consumer],
                prerequisites=[s2.id],
                capabilities=["independent_verification", "http_observe"],
                expected="an independent verification confirms the combined behavior against a control",
                disconfirming="the combined behavior does not reproduce",
                identity=secondary or primary,
            )
            return [s0, s1, s2, s3]
        if kind == "observation_anomaly":
            s0 = _step(
                strategy_id,
                0,
                "reproduce_baseline",
                f"Reproduce the observed response at {target} with a benign baseline request.",
                target_entities=[target_entity],
                capabilities=["http_observe"],
                expected="the baseline response matches the recorded baseline without the anomaly",
                disconfirming="the baseline itself shows the anomaly (inconclusive)",
                identity=primary,
            )
            s1 = _step(
                strategy_id,
                1,
                "vary_observed_condition",
                f"Change the observed condition (parameter, identity, role or workflow state) at "
                f"{target} and compare status, structure and ownership indicators.",
                target_entities=[target_entity],
                prerequisites=[s0.id],
                capabilities=["http_request", "response_compare"],
                expected="the response differs in a security-relevant way when the condition changes",
                disconfirming="the response is identical and the anomaly has a benign explanation",
                identity=secondary or primary,
            )
            s2 = _step(
                strategy_id,
                2,
                "verify_anomaly_meaning",
                "Independently verify whether the anomaly violates a security boundary or "
                "has a benign explanation.",
                target_entities=[target_entity],
                prerequisites=[s1.id],
                capabilities=["independent_verification", "http_observe"],
                expected="an independent verification record confirms or refutes the security implication",
                disconfirming="verification is inconclusive or shows benign behavior",
                identity=secondary or primary,
            )
            return [s0, s1, s2]
        if kind == "access_validation":
            s0 = _step(
                strategy_id,
                0,
                "prepare_access_test",
                f"Confirm the resource, actor and intended operation for the access question at {target}.",
                target_entities=[target_entity],
                capabilities=["http_observe"],
                expected="the resource, actor and operation are identified",
                disconfirming="the actor or resource cannot be identified (MISSING_PREREQUISITE)",
                identity=primary,
            )
            s1 = _step(
                strategy_id,
                1,
                "test_access_boundary",
                f"Invoke the intended operation on {target} with the configured identity and record "
                "the observed authorization behavior.",
                target_entities=[target_entity],
                prerequisites=[s0.id],
                capabilities=["http_request", "authorization_test"],
                expected="the operation returns an authorization decision with evidence",
                disconfirming="the operation cannot be invoked through an authorized capability",
                identity=primary,
            )
            s2 = _step(
                strategy_id,
                2,
                "verify_access_result",
                "Independently verify the access result against the security boundary and record evidence.",
                target_entities=[target_entity],
                prerequisites=[s1.id],
                capabilities=["independent_verification", "http_observe"],
                expected="an independent verification record supports or refutes unauthorized access",
                disconfirming="verification cannot be established",
                identity=primary,
            )
            return [s0, s1, s2]
        # Generic evidence-driven investigation (still specific and testable).
        s0 = _step(
            strategy_id,
            0,
            "reproduce_observation",
            f"Reproduce the observation that motivated \"{question or statement}\" at {target}.",
            target_entities=[target_entity],
            capabilities=["http_observe"],
            expected="the motivating observation is reproduced with evidence",
            disconfirming="the observation does not reproduce",
            identity=primary,
        )
        s1 = _step(
            strategy_id,
            1,
            "test_security_question",
            f"Test the hypothesis directly against {target} using the configured identity and record "
            "supporting and disconfirming observations.",
            target_entities=[target_entity],
            prerequisites=[s0.id],
            capabilities=["http_request", "response_compare"],
            expected="the result answers the security question with observed evidence",
            disconfirming="the result contradicts the hypothesis or is inconclusive",
            identity=secondary or primary,
        )
        s2 = _step(
            strategy_id,
            2,
            "verify_security_conclusion",
            "Independently verify the conclusion and link the resulting evidence to the objective.",
            target_entities=[target_entity],
            prerequisites=[s1.id],
            capabilities=["independent_verification", "http_observe"],
            expected="an independent verification record confirms the security conclusion",
            disconfirming="verification is not established",
            identity=secondary or primary,
        )
        return [s0, s1, s2]

    @staticmethod
    def validate(strategy: AttackStrategy) -> None:
        errors: list[str] = []
        if not strategy.id or not strategy.engagement_id or not strategy.objective_id:
            errors.append("strategy id, engagement and objective are required")
        if len(strategy.steps) < 2:
            errors.append("a strategy needs at least two ordered steps")
        if len(strategy.steps) > StrategyGenerator.MAX_STEPS:
            errors.append("strategy exceeds the maximum step budget")
        if not strategy.rationale.strip():
            errors.append("strategy rationale is required")
        if not strategy.expected_observations:
            errors.append("strategy must declare expected observations")
        if not strategy.disconfirming_observations:
            errors.append("strategy must declare disconfirming observations")
        step_ids = {step.id for step in strategy.steps}
        seen_intents: set[str] = set()
        for index, step in enumerate(strategy.steps):
            label = f"step[{index}]"
            if not step.intent.strip() or not step.description.strip():
                errors.append(f"{label} needs an intent and description")
            if step.intent in seen_intents:
                errors.append(f"{label} duplicates intent {step.intent!r}")
            seen_intents.add(step.intent)
            if not step.required_capabilities:
                errors.append(f"{label} needs at least one required capability")
            if not step.expected_observation.strip():
                errors.append(f"{label} needs an expected observation")
            if not step.disconfirming_observation.strip():
                errors.append(f"{label} needs a disconfirming observation")
            if not step.completion_condition.strip():
                errors.append(f"{label} needs a completion condition")
            lowered = step.description.lower().strip()
            if lowered in {"test the endpoint for vulnerabilities", "test the endpoint"}:
                errors.append(f"{label} description is too vague")
            for prerequisite in step.prerequisites:
                if prerequisite not in step_ids:
                    errors.append(f"{label} references unknown prerequisite {prerequisite!r}")
                elif prerequisite == step.id:
                    errors.append(f"{label} cannot depend on itself")
            # prerequisites must point to earlier steps (ordered dependencies)
            for prerequisite in step.prerequisites:
                prereq_step = next(
                    (item for item in strategy.steps if item.id == prerequisite), None
                )
                if prereq_step is not None and prereq_step.step_order >= step.step_order:
                    errors.append(f"{label} prerequisite must precede the step")
        if errors:
            raise StrategyValidationError("; ".join(errors))


def classify_objective_template(
    objective: Mapping[str, Any],
    *,
    hypotheses: Sequence[Mapping[str, Any]] = (),
    context: Mapping[str, Any] | None = None,
) -> str:
    text = " ".join(
        str(
            objective.get(key)
            or ""
        )
        for key in ("security_question", "statement", "title", "description", "objective_type")
    ).lower()
    hyp_text = " ".join(
        str(item.get(key) or "")
        for item in hypotheses
        for key in ("statement", "suspected_behavior", "explanation", "security_question")
    ).lower()
    combined = f"{text} {hyp_text}"
    ctx = dict(context or {})
    if ctx.get("creator_endpoint") and ctx.get("consumer_endpoint"):
        return "cross_endpoint"
    if ctx.get("path_id") or "attack path" in combined or "multi-hop" in combined or "relationship" in combined:
        return "cross_endpoint" if ("endpoint" in combined or "resource" in combined) else "observation_anomaly"
    keywords = {
        "authorization_boundary": (
            "another user",
            "cross-user",
            "cross user",
            "owned by",
            "owned by ",
            "resource owned",
            "act on resource",
            "access another",
            "owner",
            "bola",
            "idor",
            "unauthorized access",
            "resource belongs",
            "ownership",
        ),
        "role_boundary": (
            "role",
            "privilege",
            "permission",
            "restricted operation",
            "admin",
            "escalation",
        ),
        "workflow_state": (
            "state transition",
            "workflow",
            "skip",
            "prerequisite state",
            "activation",
            "onboarding",
            "order",
        ),
        "cross_endpoint": (
            "two endpoints",
            "cross-endpoint",
            "cross endpoint",
            "combined",
            "creates resource",
            "referenced by",
        ),
        "access_validation": (
            "access",
            "permission",
            "authorization",
            "invoke",
            "restricted",
        ),
    }
    scores = {
        kind: sum(1 for marker in markers if marker in combined)
        for kind, markers in keywords.items()
    }
    best = max(scores, key=lambda kind: scores[kind])
    if scores[best] > 0:
        return best
    return "observation_anomaly"


# ── Outcome interpretation and adaptive revision ─────────────────────────────


@dataclass
class OutcomeEvaluation:
    verdict: str
    reason: str
    matched: bool = False
    disconfirmed: bool = False
    unexpected: bool = False
    evidence_refs: tuple[str, ...] = ()
    observation_ids: tuple[str, ...] = ()
    facts: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reason": self.reason,
            "matched": self.matched,
            "disconfirmed": self.disconfirmed,
            "unexpected": self.unexpected,
            "evidence_refs": list(self.evidence_refs),
            "observation_ids": list(self.observation_ids),
            "facts": copy.deepcopy(self.facts),
        }


class OutcomeInterpreter:
    """Compare executed results and structured observations with expectations."""

    @staticmethod
    def evaluate(
        step: StrategyStep,
        *,
        result_success: bool | None = None,
        result_error: str = "",
        observations: Sequence[Mapping[str, Any]] = (),
        result_output: str = "",
        verification: Mapping[str, Any] | None = None,
        status_code: int | None = None,
    ) -> OutcomeEvaluation:
        obs_list = [dict(item) for item in observations if isinstance(item, Mapping)]
        observation_ids = tuple(
            str(item.get("observation_id") or item.get("id") or "")
            for item in obs_list
            if str(item.get("observation_id") or item.get("id") or "")
        )
        evidence_refs = tuple(
            _unique(
                str(item.get("evidence_ref"))
                for item in obs_list
                if str(item.get("evidence_ref") or "")
            )
        )
        expected_text = step.expected_observation.lower()
        disconfirming_text = step.disconfirming_observation.lower()
        intent = step.intent.lower()
        facts = {
            "status_codes": [
                item.get("status_code")
                for item in obs_list
                if item.get("status_code") is not None
            ],
            "observation_kinds": _unique(
                str(item.get("kind") or "") for item in obs_list
            ),
            "result_success": result_success,
        }
        if verification and (
            verification.get("satisfied") is True
            or str(verification.get("proof_status") or "").lower()
            in {"reproduced", "verified", "confirmed"}
        ):
            return OutcomeEvaluation(
                verdict=OutcomeVerdict.MATCHED.value,
                reason="independent verification matched the expected outcome",
                matched=True,
                evidence_refs=evidence_refs,
                observation_ids=observation_ids,
                facts=facts,
            )
        if result_success is False:
            verdict = OutcomeVerdict.FAILED.value
            if "denied" in expected_text or "refus" in expected_text:
                verdict = OutcomeVerdict.MATCHED.value
            elif "contradict" in disconfirming_text or "refus" in disconfirming_text:
                verdict = OutcomeVerdict.DISCONFIRMED.value
            return OutcomeEvaluation(
                verdict=verdict,
                reason=result_error or "execution failed",
                matched=verdict == OutcomeVerdict.MATCHED.value,
                disconfirmed=verdict == OutcomeVerdict.DISCONFIRMED.value,
                unexpected=verdict == OutcomeVerdict.FAILED.value,
                evidence_refs=evidence_refs,
                observation_ids=observation_ids,
                facts=facts,
            )
        codes = [
            int(item["status_code"])
            for item in obs_list
            if isinstance(item.get("status_code"), (int, float))
            and not isinstance(item.get("status_code"), bool)
        ]
        status = status_code if status_code is not None else (codes[-1] if codes else None)
        if status is not None:
            facts["status_code"] = status
            if status >= 500:
                return OutcomeEvaluation(
                    verdict=OutcomeVerdict.UNEXPECTED.value,
                    reason=f"observed server error HTTP {status}",
                    unexpected=True,
                    evidence_refs=evidence_refs,
                    observation_ids=observation_ids,
                    facts=facts,
                )
            success_expected = any(
                marker in expected_text
                for marker in (
                    "succeeds",
                    "http 200",
                    "200",
                    "allowed",
                    "difference",
                    "differ",
                    "differential",
                    "distinct",
                    "resource identifier is returned",
                    "session",
                    "authenticated",
                    "confirmed",
                    "reproduces",
                    "authorization decision",
                    "authorization behavior",
                    "observed evidence",
                    "security question",
                    "security implication",
                    "security conclusion",
                )
            )
            # Observation-fact matching: real structured facts can satisfy a
            # step expectation even when the description has no status marker.
            fact_keys = {
                str(key).lower()
                for item in obs_list
                for key, value in (item.get("facts") or {}).items()
                if value not in (None, "", [], {})
            }
            if (
                "resource identifier" in expected_text or "resource id" in expected_text
            ) and any(
                key in fact_keys
                for key in ("resource", "resource_id", "created_resource", "referenced_resource")
            ):
                success_expected = True
            if "session" in expected_text and (
                "identity" in fact_keys
                or any(item.get("kind") in {"identity", "auth"} for item in obs_list)
            ):
                success_expected = True
            if "differential" in expected_text and "identity" in fact_keys:
                success_expected = True
            denial_expected = any(
                marker in expected_text
                for marker in ("denied", "refused", "403", "401", "unchanged")
            )
            success_observed = status < 400
            denial_observed = status in (401, 403)
            if denial_expected and denial_observed:
                return OutcomeEvaluation(
                    verdict=OutcomeVerdict.MATCHED.value,
                    reason=f"observed denial HTTP {status} matches the expected secure behavior",
                    matched=True,
                    evidence_refs=evidence_refs,
                    observation_ids=observation_ids,
                    facts=facts,
                )
            if denial_expected and success_observed and intent in {
                "probe_cross_identity_access",
                "attempt_restricted_operation",
                "attempt_transition_without_prerequisite",
                "test_access_boundary",
                "test_security_question",
                "attempt_restricted_operation",
            }:
                return OutcomeEvaluation(
                    verdict=OutcomeVerdict.UNEXPECTED.value,
                    reason=(
                        f"observed unexpected success HTTP {status} where denial was expected; "
                        "this warrants verification before any security claim"
                    ),
                    unexpected=True,
                    evidence_refs=evidence_refs,
                    observation_ids=observation_ids,
                    facts=facts,
                )
            if success_expected and success_observed:
                return OutcomeEvaluation(
                    verdict=OutcomeVerdict.MATCHED.value,
                    reason=f"observed HTTP {status} matches the expected successful observation",
                    matched=True,
                    evidence_refs=evidence_refs,
                    observation_ids=observation_ids,
                    facts=facts,
                )
            if success_expected and denial_observed:
                return OutcomeEvaluation(
                    verdict=OutcomeVerdict.DISCONFIRMED.value,
                    reason=f"observed denial HTTP {status} contradicts the expected success",
                    disconfirmed=True,
                    evidence_refs=evidence_refs,
                    observation_ids=observation_ids,
                    facts=facts,
                )
        # Identity/session establishment has no HTTP status code. Its positive
        # observation is an authenticated identity or session fact.
        if result_success is not False and any(
            marker in expected_text
            for marker in ("session", "authenticated", "login", "identity")
        ):
            output_lower = result_output.lower()
            identity_observed = any(
                (item.get("facts") or {}).get("identity")
                for item in obs_list
            ) or any(
                item.get("kind") in {"auth", "identity"} for item in obs_list
            )
            if identity_observed or any(
                marker in output_lower
                for marker in ("authenticated", "session established", "logged in", "login succeeded")
            ):
                return OutcomeEvaluation(
                    verdict=OutcomeVerdict.MATCHED.value,
                    reason="observed a distinct authenticated session/identity",
                    matched=True,
                    evidence_refs=evidence_refs,
                    observation_ids=observation_ids,
                    facts=facts,
                )
        if "error" in result_output.lower() or "exception" in result_output.lower():
            return OutcomeEvaluation(
                verdict=OutcomeVerdict.UNEXPECTED.value,
                reason="tool output reported an unexpected error condition",
                unexpected=True,
                evidence_refs=evidence_refs,
                observation_ids=observation_ids,
                facts=facts,
            )
        if obs_list:
            return OutcomeEvaluation(
                verdict=OutcomeVerdict.INCONCLUSIVE.value,
                reason="observations were recorded but do not clearly match or contradict the expectation",
                evidence_refs=evidence_refs,
                observation_ids=observation_ids,
                facts=facts,
            )
        return OutcomeEvaluation(
            verdict=OutcomeVerdict.INCONCLUSIVE.value,
            reason="no structured observation established the expected outcome",
            evidence_refs=evidence_refs,
            observation_ids=observation_ids,
            facts=facts,
        )


@dataclass
class RevisionBudget:
    max_revisions: int = 3
    max_steps: int = 12
    max_executions: int = 24
    max_cost_usd: float = 5.0
    stagnation_limit: int = 3
    max_depth: int = 8
    retry_limit: int = 2


@dataclass
class StrategyRevision:
    revision_number: int
    kind: str
    trigger: str
    reason: str
    previous_strategy_id: str
    strategy: AttackStrategy
    changed_steps: list[str] = field(default_factory=list)
    retained_steps: list[str] = field(default_factory=list)
    abandoned_steps: list[str] = field(default_factory=list)
    new_prerequisites: list[str] = field(default_factory=list)
    expected_outcomes: list[str] = field(default_factory=list)
    supporting_evidence_refs: list[str] = field(default_factory=list)
    triggering_observation_ids: list[str] = field(default_factory=list)
    meaningful: bool = False
    terminate: bool = False

    def to_history_dict(self) -> dict[str, Any]:
        return {
            "strategy_id": self.strategy.id,
            "objective_id": self.strategy.objective_id,
            "previous_strategy_id": self.previous_strategy_id,
            "revision_number": self.revision_number,
            "revision_kind": self.kind,
            "trigger": self.trigger,
            "triggering_observation_ids": list(self.triggering_observation_ids),
            "reason": self.reason,
            "changed_steps": list(self.changed_steps),
            "retained_steps": list(self.retained_steps),
            "abandoned_steps": list(self.abandoned_steps),
            "new_prerequisites": list(self.new_prerequisites),
            "expected_outcomes": list(self.expected_outcomes),
            "supporting_evidence_refs": list(self.supporting_evidence_refs),
            "previous_snapshot": {},
            "new_snapshot": self.strategy.to_dict(include_steps=True),
            "meaningful": bool(self.meaningful),
        }


class StrategyRevisionEngine:
    """Revise a strategy when execution evidence justifies a structural change.

    Bounded by revision, execution, cost, stagnation and depth budgets. A
    retry with different arguments alone is recorded as a RETRY and is not
    counted as a meaningful strategy revision. Every revised strategy is
    validated again and every resulting action still passes through the
    existing scope/policy gates at dispatch.
    """

    def __init__(
        self,
        generator: StrategyGenerator,
        *,
        budget: RevisionBudget | None = None,
        clock: Any = None,
    ) -> None:
        self.generator = generator
        self.budget = budget or RevisionBudget()
        self._clock = clock
        self._executions: dict[str, int] = {}
        self._failures: dict[str, int] = {}
        self._fingerprints: dict[str, dict[str, int]] = {}
        self._stagnant: dict[str, int] = {}

    def record_execution(self, objective_id: str, fingerprint: str) -> int:
        counts = self._fingerprints.setdefault(objective_id, {})
        counts[fingerprint] = counts.get(fingerprint, 0) + 1
        self._executions[objective_id] = self._executions.get(objective_id, 0) + 1
        return counts[fingerprint]

    def repeated_action_count(self, objective_id: str, fingerprint: str) -> int:
        return self._fingerprints.get(objective_id, {}).get(fingerprint, 0)

    def note_unproductive(self, objective_id: str) -> int:
        self._stagnant[objective_id] = self._stagnant.get(objective_id, 0) + 1
        return self._stagnant[objective_id]

    def reset_stagnation(self, objective_id: str) -> None:
        self._stagnant[objective_id] = 0

    def executions_for(self, objective_id: str) -> int:
        return self._executions.get(objective_id, 0)

    def budget_termination_reason(
        self, objective_id: str, *, revisions_used: int, depth: int = 0
    ) -> str:
        if self._executions.get(objective_id, 0) >= self.budget.max_executions:
            return "execution_budget_exhausted"
        if revisions_used >= self.budget.max_revisions:
            return "revision_budget_exhausted"
        if self._stagnant.get(objective_id, 0) >= self.budget.stagnation_limit:
            return "stagnation_detected"
        if depth >= self.budget.max_depth:
            return "maximum_investigation_depth_reached"
        return ""

    @staticmethod
    def _elongate(step: StrategyStep) -> StrategyStep:
        clone = StrategyStep.from_dict(step.to_dict())
        clone.execution_status = StepStatus.PENDING.value
        clone.result_refs = ()
        clone.evidence_refs = ()
        clone.mapped_tool = ""
        clone.mapped_arguments = {}
        clone.capability_resolution = {}
        return clone

    def decide(
        self,
        strategy: AttackStrategy,
        objective: Mapping[str, Any],
        evaluation: OutcomeEvaluation,
        *,
        revisions_used: int,
        hypotheses: Sequence[Mapping[str, Any]] = (),
        observation_ids: Sequence[str] = (),
        evidence_refs: Sequence[str] = (),
        result_observations: Sequence[Mapping[str, Any]] = (),
        depth: int = 0,
        capability_status: str = "",
        identity: str = "",
    ) -> StrategyRevision:
        objective_id = strategy.objective_id
        termination = self.budget_termination_reason(
            objective_id, revisions_used=revisions_used, depth=depth
        )
        if termination and evaluation.verdict not in {
            OutcomeVerdict.MATCHED.value,
        }:
            revised = self._revised_copy(
                strategy,
                status=StrategyStatus.TERMINATED.value,
                kind=RevisionKind.TERMINATION.value,
                trigger=termination,
                reason=f"bounded investigation stopped: {termination}",
                evaluation=evaluation,
                observation_ids=observation_ids,
                evidence_refs=evidence_refs,
            )
            return StrategyRevision(
                revision_number=revised.revision,
                kind=RevisionKind.TERMINATION.value,
                trigger=termination,
                reason=f"bounded investigation stopped: {termination}",
                previous_strategy_id=strategy.id,
                strategy=revised,
                abandoned_steps=[s.id for s in strategy.steps if s.execution_status != StepStatus.COMPLETED.value],
                triggering_observation_ids=list(observation_ids),
                supporting_evidence_refs=list(evidence_refs),
                meaningful=True,
                terminate=True,
            )
        if capability_status in {
            CapabilityResolutionStatus.NO_CAPABILITY_AVAILABLE.value,
            CapabilityResolutionStatus.MISSING_PREREQUISITE.value,
            CapabilityResolutionStatus.REQUIRES_OPERATOR_INPUT.value,
            CapabilityResolutionStatus.REQUIRES_APPROVAL.value,
        }:
            kind = (
                RevisionKind.REPLACEMENT.value
                if capability_status == CapabilityResolutionStatus.NO_CAPABILITY_AVAILABLE.value
                else RevisionKind.EXTENSION.value
            )
            revised = self._revised_copy(
                strategy,
                status=StrategyStatus.BLOCKED.value,
                kind=kind,
                trigger=f"capability:{capability_status}",
                reason=(
                    f"strategy step cannot be executed: {capability_status}; "
                    "objective preserved for alternative capability or operator input"
                ),
                evaluation=evaluation,
                observation_ids=observation_ids,
                evidence_refs=evidence_refs,
            )
            # Clear tool-specific mappings so the resolver re-runs on the new
            # revision instead of reusing a stale selection.
            for step in revised.steps:
                if step.execution_status in {
                    StepStatus.NO_CAPABILITY_AVAILABLE.value,
                    StepStatus.MISSING_PREREQUISITE.value,
                    StepStatus.REQUIRES_OPERATOR_INPUT.value,
                    StepStatus.REQUIRES_APPROVAL.value,
                }:
                    step.capability_resolution = {}
                    step.mapped_tool = ""
                    step.mapped_arguments = {}
            if capability_status == CapabilityResolutionStatus.NO_CAPABILITY_AVAILABLE.value:
                for step in revised.steps:
                    if step.execution_status in {
                        StepStatus.NO_CAPABILITY_AVAILABLE.value,
                    }:
                        # An alternative strategy uses a different capability
                        # class; it never invents a tool name.
                        step.required_capabilities = tuple(
                            "independent_verification"
                            if capability != "independent_verification"
                            else "http_observe"
                            for capability in step.required_capabilities
                        )
                        step.execution_status = StepStatus.PENDING.value
            meaningful = kind == RevisionKind.REPLACEMENT.value
            revised.status = (
                StrategyStatus.ACTIVE.value
                if meaningful
                else StrategyStatus.BLOCKED.value
            )
            return StrategyRevision(
                revision_number=revised.revision,
                kind=kind,
                trigger=f"capability:{capability_status}",
                reason=revised.revision_reason,
                previous_strategy_id=strategy.id,
                strategy=revised,
                changed_steps=[
                    step.id
                    for index, step in enumerate(revised.steps)
                    if step.execution_status == StepStatus.PENDING.value
                    and (
                        index >= len(strategy.steps)
                        or strategy.steps[index].required_capabilities
                        != step.required_capabilities
                    )
                ],
                retained_steps=[
                    revised.steps[index].id
                    for index, step in enumerate(strategy.steps)
                    if step.execution_status == StepStatus.COMPLETED.value
                    and index < len(revised.steps)
                ],
                abandoned_steps=[
                    step.id
                    for step in strategy.steps
                    if step.execution_status != StepStatus.COMPLETED.value
                ],
                triggering_observation_ids=list(observation_ids),
                supporting_evidence_refs=list(evidence_refs),
                meaningful=meaningful,
            )
        if evaluation.verdict == OutcomeVerdict.MATCHED.value:
            return StrategyRevision(
                revision_number=strategy.revision,
                kind=RevisionKind.INITIAL.value,
                trigger="step_matched_expectation",
                reason=evaluation.reason,
                previous_strategy_id=strategy.id,
                strategy=strategy,
                retained_steps=[s.id for s in strategy.steps if s.execution_status == StepStatus.COMPLETED.value],
                triggering_observation_ids=list(observation_ids),
                supporting_evidence_refs=list(evidence_refs),
                meaningful=False,
            )
        kind, trigger, reason, add_step, branch_question = self._choose_revision(
            strategy, evaluation, hypotheses=hypotheses
        )
        revised = self._revised_copy(
            strategy,
            status=StrategyStatus.ACTIVE.value,
            kind=kind,
            trigger=trigger,
            reason=reason,
            evaluation=evaluation,
            observation_ids=observation_ids,
            evidence_refs=evidence_refs,
        )
        abandoned: list[str] = []
        changed: list[str] = []
        retained: list[str] = []
        current = strategy.current_step()
        current_index = next(
            (
                index
                for index, step in enumerate(strategy.steps)
                if current is not None and step.id == current.id
            ),
            None,
        )
        for index, step in enumerate(revised.steps):
            original = strategy.steps[index] if index < len(strategy.steps) else None
            if original is None:
                changed.append(step.id)
                continue
            if original.execution_status == StepStatus.COMPLETED.value:
                step.execution_status = StepStatus.COMPLETED.value
                step.mapped_tool = original.mapped_tool
                step.mapped_arguments = dict(original.mapped_arguments)
                step.result_refs = original.result_refs
                step.evidence_refs = original.evidence_refs
                retained.append(step.id)
                continue
            if current is not None and index == current_index and kind == RevisionKind.RETRY.value:
                changed.append(step.id)
                abandoned.append(original.id)
                continue
            if current is not None and index == current_index and kind in {
                RevisionKind.REPLACEMENT.value,
                RevisionKind.BRANCH.value,
            }:
                abandoned.append(original.id)
                continue
        if kind == RevisionKind.RETRY.value and current is not None:
            # Retry keeps the same step intent but runs it against a new
            # identity/condition; this is explicitly not a strategy revision.
            retried = self._elongate(current)
            retried.execution_status = StepStatus.PENDING.value
            retried.result_refs = ()
            retried.evidence_refs = ()
            retried.mapped_tool = ""
            retried.mapped_arguments = {}
            retried.capability_resolution = {}
            if identity:
                retried.identity = (
                    "secondary" if identity == "primary" else identity
                )
            if current_index is not None and current_index < len(revised.steps):
                retried.id = step_id_for(
                    revised.id, current_index, retried.intent
                )
                retried.step_order = current_index
                revised.steps[current_index] = retried
            revised.status = StrategyStatus.ACTIVE.value
            return StrategyRevision(
                revision_number=revised.revision,
                kind=kind,
                trigger=trigger,
                reason=reason,
                previous_strategy_id=strategy.id,
                strategy=revised,
                changed_steps=[retried.id],
                retained_steps=retained,
                abandoned_steps=abandoned,
                triggering_observation_ids=list(observation_ids),
                supporting_evidence_refs=list(evidence_refs),
                meaningful=False,
            )
        if add_step is not None:
            old_to_new = {
                original.id: revised.steps[index].id
                for index, original in enumerate(strategy.steps)
                if index < len(revised.steps)
            }
            new_to_old = {new: old for old, new in old_to_new.items()}
            raw_prereqs = [
                str(item)
                for item in (add_step.get("prerequisites") or ())
                if str(item)
            ]
            if not raw_prereqs:
                raw_prereqs = [
                    original.id
                    for original in strategy.steps
                    if original.execution_status == StepStatus.COMPLETED.value
                ]
            new_step = _step(
                revised.id,
                0,
                add_step["intent"],
                add_step["description"],
                target_entities=add_step.get("target_entities", strategy.target_entities),
                prerequisites=raw_prereqs,
                capabilities=add_step.get("required_capabilities", ()),
                expected=add_step.get("expected_observation", ""),
                disconfirming=add_step.get("disconfirming_observation", ""),
                completion=add_step.get("completion_condition", ""),
                identity=add_step.get("identity")
                or identity
                or (current.identity if current is not None else "")
                or "primary",
                expected_identity_behavior=add_step.get("expected_identity_behavior", ""),
            )
            entries: list[tuple[StrategyStep, str | None, bool]] = [
                (
                    revised.steps[index],
                    strategy.steps[index].id
                    if index < len(strategy.steps)
                    else None,
                    False,
                )
                for index in range(len(revised.steps))
            ]
            current_completed = (
                current is not None
                and current.execution_status == StepStatus.COMPLETED.value
            )
            replace_position = (
                current_index is not None
                and not (
                    kind == RevisionKind.EXTENSION.value and current_completed
                )
            )
            removed_old_id: str | None = None
            if replace_position and current_index is not None:
                if current_index < len(strategy.steps):
                    removed_old_id = strategy.steps[current_index].id
                entries = (
                    entries[:current_index]
                    + [(new_step, None, True)]
                    + entries[current_index + 1 :]
                )
            else:
                insert_at = (
                    current_index + 1
                    if current_index is not None
                    else len(entries)
                )
                entries = entries[:insert_at] + [(new_step, None, True)] + entries[insert_at:]
            # Renumber all steps in their final order and remap prerequisites.
            old_to_final: dict[str, str] = {}
            new_step_final_id = ""
            final_ids: list[str] = []
            for index, (step, original_id, is_new) in enumerate(entries):
                final_id = step_id_for(revised.id, index, step.intent)
                final_ids.append(final_id)
                if original_id:
                    old_to_final[original_id] = final_id
                if is_new:
                    new_step_final_id = final_id
            if removed_old_id and new_step_final_id:
                old_to_final[removed_old_id] = new_step_final_id
            final_steps: list[StrategyStep] = []
            for index, (step, original_id, is_new) in enumerate(entries):
                if is_new:
                    prereq_old = [
                        item
                        for item in raw_prereqs
                        if item != removed_old_id
                    ]
                else:
                    prereq_old = [
                        new_to_old.get(item, item) for item in step.prerequisites
                    ]
                prereq_ids: list[str] = []
                for item in prereq_old:
                    mapped = old_to_final.get(item)
                    if mapped:
                        prereq_ids.append(mapped)
                # Prerequisites must precede the step, never reference itself.
                allowed_prereqs = {
                    final_ids[position]
                    for position in range(index)
                }
                step.id = final_ids[index]
                step.step_order = index
                step.prerequisites = tuple(
                    _unique(item for item in prereq_ids if item in allowed_prereqs)
                )
                final_steps.append(step)
            revised.steps = final_steps
            changed = _unique([
                *changed,
                new_step_final_id,
            ])
            if replace_position and removed_old_id:
                abandoned = _unique([*abandoned, removed_old_id])
            retained = [
                old_to_final[original.id]
                for original in strategy.steps
                if original.execution_status == StepStatus.COMPLETED.value
                and original.id in old_to_final
            ]
        if branch_question:
            branch_id = strategy_id_for(
                strategy.engagement_id,
                f"{objective_id}:branch:{revisions_used + 1}",
                revisions_used + 1,
            )
            branch = AttackStrategy(
                id=branch_id,
                engagement_id=strategy.engagement_id,
                objective_id=objective_id,
                hypothesis_ids=strategy.hypothesis_ids,
                rationale=branch_question,
                target_entities=strategy.target_entities,
                required_identities=strategy.required_identities,
                preconditions=strategy.preconditions + ("alternative explanation branch",),
                steps=[
                    _step(
                        branch_id,
                        0,
                        "test_alternative_explanation",
                        branch_question,
                        target_entities=strategy.target_entities,
                        capabilities=["http_observe", "response_compare"],
                        expected="evidence distinguishes the alternative explanation",
                        disconfirming="the alternative explanation is refuted",
                        identity=strategy.required_identities[0]
                        if strategy.required_identities
                        else "",
                    ),
                    _step(
                        branch_id,
                        1,
                        "verify_alternative_explanation",
                        "Independently verify the alternative explanation with recorded evidence.",
                        target_entities=strategy.target_entities,
                        prerequisites=[
                            step_id_for(
                                branch_id, 0, "test_alternative_explanation"
                            )
                        ],
                        capabilities=["independent_verification"],
                        expected="verification confirms or refutes the alternative explanation",
                        disconfirming="verification remains inconclusive",
                    ),
                ],
                expected_observations=("alternative explanation tested",),
                disconfirming_observations=("alternative explanation refuted",),
                completion_criteria=strategy.completion_criteria,
                risk_assessment=dict(strategy.risk_assessment),
                confidence=strategy.confidence,
                priority=strategy.priority,
                revision=strategy.revision + 1,
                parent_strategy_id=strategy.id,
                status=StrategyStatus.ACTIVE.value,
                revision_trigger=trigger,
                revision_reason=reason,
                revision_kind=kind,
                created_by="deterministic-branch",
                created_at=_now_iso(self._clock),
                updated_at=_now_iso(self._clock),
            )
            StrategyGenerator.validate(branch)
            revised = branch
        try:
            StrategyGenerator.validate(revised)
        except StrategyValidationError as exc:
            # A revision must never leave an invalid strategy executable.
            revised = self._revised_copy(
                strategy,
                status=StrategyStatus.TERMINATED.value,
                kind=RevisionKind.TERMINATION.value,
                trigger="revision_validation_failed",
                reason=f"revised strategy rejected: {exc}",
                evaluation=evaluation,
                observation_ids=observation_ids,
                evidence_refs=evidence_refs,
            )
            return StrategyRevision(
                revision_number=revised.revision,
                kind=RevisionKind.TERMINATION.value,
                trigger="revision_validation_failed",
                reason=revised.revision_reason,
                previous_strategy_id=strategy.id,
                strategy=revised,
                changed_steps=[],
                retained_steps=retained,
                abandoned_steps=abandoned,
                triggering_observation_ids=list(observation_ids),
                supporting_evidence_refs=list(evidence_refs),
                meaningful=False,
                terminate=True,
            )
        meaningful = self._is_meaningful(strategy, revised, kind)
        revised.status = StrategyStatus.ACTIVE.value if meaningful else revised.status
        revised.revision_kind = kind
        revised.revision_trigger = trigger
        revised.revision_reason = reason
        return StrategyRevision(
            revision_number=revised.revision,
            kind=kind,
            trigger=trigger,
            reason=reason,
            previous_strategy_id=strategy.id,
            strategy=revised,
            changed_steps=changed,
            retained_steps=retained,
            abandoned_steps=abandoned,
            new_prerequisites=sorted(
                {p for step in revised.steps for p in step.prerequisites}
                - {p for step in strategy.steps for p in step.prerequisites}
            ),
            expected_outcomes=[step.expected_observation for step in revised.steps],
            supporting_evidence_refs=list(evidence_refs),
            triggering_observation_ids=list(observation_ids),
            meaningful=meaningful,
        )

    def _revised_copy(
        self,
        strategy: AttackStrategy,
        *,
        status: str,
        kind: str,
        trigger: str,
        reason: str,
        evaluation: OutcomeEvaluation,
        observation_ids: Sequence[str],
        evidence_refs: Sequence[str],
    ) -> AttackStrategy:
        new_revision = strategy.revision + 1
        new_id = strategy_id_for(
            strategy.engagement_id, strategy.objective_id, new_revision
        )
        revised = AttackStrategy.from_dict(strategy.to_dict(include_steps=True))
        revised.id = new_id
        revised.revision = new_revision
        revised.parent_strategy_id = strategy.id
        revised.status = status
        revised.revision_kind = kind
        revised.revision_trigger = trigger
        revised.revision_reason = reason
        revised.created_at = _now_iso(self._clock)
        revised.updated_at = revised.created_at
        old_to_new: dict[str, str] = {}
        for index, step in enumerate(revised.steps):
            old_id = (
                strategy.steps[index].id
                if index < len(strategy.steps)
                else ""
            )
            step.id = step_id_for(new_id, index, step.intent)
            step.step_order = index
            if old_id:
                old_to_new[old_id] = step.id
        for step in revised.steps:
            step.prerequisites = tuple(
                old_to_new.get(item, item) for item in step.prerequisites
            )
        return revised

    @staticmethod
    def _is_meaningful(
        previous: AttackStrategy, revised: AttackStrategy, kind: str
    ) -> bool:
        if kind in {
            RevisionKind.REPLACEMENT.value,
            RevisionKind.BRANCH.value,
            RevisionKind.EXTENSION.value,
            RevisionKind.REORDER.value,
            RevisionKind.TERMINATION.value,
        }:
            if kind == RevisionKind.TERMINATION.value:
                return False
            return previous.signature() != revised.signature() or len(
                revised.steps
            ) != len(previous.steps)
        if kind == RevisionKind.RETRY.value:
            return False
        return previous.signature() != revised.signature()

    @staticmethod
    def _choose_revision(
        strategy: AttackStrategy,
        evaluation: OutcomeEvaluation,
        *,
        hypotheses: Sequence[Mapping[str, Any]] = (),
    ) -> tuple[str, str, str, dict[str, Any] | None, str]:
        current = strategy.current_step()
        intent = current.intent if current is not None else ""
        evidence = ", ".join(evaluation.evidence_refs[:3]) or "recorded result"
        if evaluation.verdict == OutcomeVerdict.DISCONFIRMED.value:
            # A disconfirming observation branches to an alternative
            # explanation instead of repeating the same test.
            if hypotheses:
                alt = str(
                    hypotheses[0].get("security_question")
                    or hypotheses[0].get("statement")
                    or ""
                ).strip()
            else:
                alt = ""
            if alt and alt.lower() != str(strategy.rationale).lower():
                return (
                    RevisionKind.BRANCH.value,
                    "disconfirming_observation",
                    f"disconfirming evidence ({evidence}) requires an alternative explanation: {alt}",
                    None,
                    f"Investigate the alternative explanation instead: {alt}",
                )
            return (
                RevisionKind.REPLACEMENT.value,
                "disconfirming_observation",
                f"disconfirming evidence ({evidence}) invalidates the current approach; "
                "replace it with an independent verification approach",
                {
                    "intent": "replan_independent_verification",
                    "description": (
                        "Replace the disconfirmed step with an independent verification "
                        "of the boundary using a different capability and control condition."
                    ),
                    "required_capabilities": ["independent_verification"],
                    "expected_observation": "an independent result distinguishes the boundary from a benign explanation",
                    "disconfirming_observation": "no independent distinction can be established",
                    "prerequisites": [s.id for s in strategy.steps if s.execution_status == StepStatus.COMPLETED.value],
                },
                "",
            )
        if evaluation.verdict == OutcomeVerdict.UNEXPECTED.value:
            if "500" in evaluation.reason or "server error" in evaluation.reason:
                return (
                    RevisionKind.EXTENSION.value,
                    "unexpected_observation",
                    f"unexpected result ({evaluation.reason}) requires a new probe before concluding",
                    {
                        "intent": "characterize_unexpected_response",
                        "description": (
                            "Repeat the request with a benign control parameter and a second "
                            "identity to determine whether the server error is input-specific "
                            "or an authorization failure."
                        ),
                        "required_capabilities": ["http_request", "response_compare"],
                        "expected_observation": "the control request differs from the anomalous request, identifying the trigger",
                        "disconfirming_observation": "both control and anomalous requests produce the same server error",
                        "prerequisites": [s.id for s in strategy.steps if s.execution_status == StepStatus.COMPLETED.value],
                    },
                    "",
                )
            if intent in {
                "probe_cross_identity_access",
                "attempt_restricted_operation",
                "attempt_transition_without_prerequisite",
                "test_access_boundary",
                "test_security_question",
            }:
                return (
                    RevisionKind.EXTENSION.value,
                    "unexpected_observation",
                    f"unexpected outcome ({evaluation.reason}) may indicate a boundary violation; "
                    "add a differential control step before verification",
                    {
                        "intent": "run_ownership_control",
                        "description": (
                            "Issue the same operation with the owner/privileged identity and "
                            "an unauthenticated control to distinguish authorized access from a "
                            "broken authorization boundary."
                        ),
                        "required_capabilities": ["http_observe", "response_compare"],
                        "expected_observation": "the owner control succeeds and the unauthenticated control is denied",
                        "disconfirming_observation": "the owner control also fails or anonymous access behaves identically",
                        "prerequisites": [s.id for s in strategy.steps if s.execution_status == StepStatus.COMPLETED.value],
                    },
                    "",
                )
            return (
                RevisionKind.EXTENSION.value,
                "unexpected_observation",
                f"unexpected outcome ({evaluation.reason}) extends the investigation",
                {
                    "intent": "explain_unexpected_outcome",
                    "description": "Probe the condition that produced the unexpected outcome and compare it with a control.",
                    "required_capabilities": ["http_request", "response_compare"],
                    "expected_observation": "the condition that triggers the unexpected outcome is isolated",
                    "disconfirming_observation": "the outcome does not reproduce under a controlled comparison",
                },
                "",
            )
        if evaluation.verdict == OutcomeVerdict.FAILED.value:
            # First failure is a justified retry with a different identity or a
            # prerequisite step; repeated failure extends with a prerequisite.
            execution_count = 0
            if "denied" in evaluation.reason.lower() or "auth" in evaluation.reason.lower():
                return (
                    RevisionKind.EXTENSION.value,
                    "prerequisite_cannot_be_established",
                    f"execution failed because a prerequisite is missing: {evaluation.reason}",
                    {
                        "intent": "establish_required_prerequisite",
                        "description": (
                            "Establish the missing prerequisite identity/session or resource "
                            "state before retrying the blocked step."
                        ),
                        "required_capabilities": ["identity_session", "http_observe"],
                        "expected_observation": "the required prerequisite is established and recorded",
                        "disconfirming_observation": "the prerequisite cannot be established within current constraints",
                    },
                    "",
                )
            return (
                RevisionKind.RETRY.value,
                "tool_failure",
                f"step execution failed ({evaluation.reason}); retry once with a changed condition",
                None,
                "",
            )
        # INCONCLUSIVE → add a discriminating step if not repetitive.
        return (
            RevisionKind.EXTENSION.value,
            "expected_observation_missing",
            f"expected observation was not established ({evaluation.reason}); add a discriminating observation step",
            {
                "intent": "discriminate_expected_observation",
                "description": (
                    "Add a control observation that distinguishes the expected behavior "
                    "from the inconclusive result at the same target."
                ),
                "required_capabilities": ["http_observe", "response_compare"],
                "expected_observation": "a clear matched or disconfirming observation is recorded",
                "disconfirming_observation": "the discriminating step remains inconclusive",
            },
            "",
        )


__all__ = [
    "AttackStrategy",
    "CapabilityResolution",
    "CapabilityResolutionStatus",
    "CapabilityResolver",
    "OutcomeEvaluation",
    "OutcomeInterpreter",
    "OutcomeVerdict",
    "RevisionBudget",
    "RevisionKind",
    "StepStatus",
    "StrategyGenerator",
    "StrategyRevision",
    "StrategyRevisionEngine",
    "StrategyStatus",
    "StrategyStep",
    "StrategyValidationError",
    "classify_objective_template",
    "step_id_for",
    "strategy_id_for",
]
