"""Pure stage-plan contract and deterministic validator (M1).

This module implements the todo item contract from
``docs/todo-driven-orchestration-plan.md`` §3 and the intent-quality rules
from §3.1. It does not touch the database or network: callers pass the
scope/allowlist snapshot in and receive either a normalized ``StagePlan`` or a
``StagePlanValidationError`` carrying every validation error for planner retry
feedback.

Contract summary:
- ``StagePlanItem`` fields: ``item_key``, ``todo_type``, ``stage``, optional
  ``phase``, ``objective``, ``intent``, ``targets``, ``depends_on``,
  ``acceptance``, ``evidence_expected``, ``priority``, ``estimated_cost`` and
  optional ``tools`` (validated against the phase/global tool allowlist).
- ``StagePlan`` fields: ``plan_summary`` and an ordered list of items.
- Canonical plan digest: SHA-256 over the canonical item JSON, independent of
  JSON key order and item order.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import posixpath
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any
from urllib.parse import unquote, urlsplit

# ---------------------------------------------------------------------------
# Contract constants
# ---------------------------------------------------------------------------

TODO_TYPES = frozenset(
    {
        "plan",
        "expand",
        "verify",
        "report",
        "reconcile",
        "scan",
        "analyze",
        "verify_finding",
        "replan",
    }
)

STAGE_KEYS = frozenset(
    {
        "recon",
        "scan",
        "analysis",
        "verification",
        "reporting",
        "post_exploitation",
        "explore",
    }
)

ITEM_KEY_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
REPLAN_PHASE_PATTERN = re.compile(r"^(?P<base>[a-z][a-z0-9_]*)_replan_(?P<number>[1-9][0-9]*)$")

MAX_OBJECTIVE_CHARS = 200
MAX_INTENT_CHARS = 1000
MAX_ACCEPTANCE_CRITERIA = 5
DEFAULT_MAX_PLAN_ITEMS = 50

PURPOSE_CONNECTIVES = (
    "to test",
    "in order to",
    "so that",
    "because",
    "to determine",
    "to establish",
    "to confirm",
    "to rule out",
    "to capture",
    "so the",
    "this proves",
    "this rules out",
)

#: The generic-label pattern from §3.1 (case-insensitive).
GENERIC_OBJECTIVE_PATTERN = re.compile(
    r"^(test|check|scan|probe|verify|analyze)?\s*(the\s+)?"
    r"(auth|authentication|login|api|target|app|site|web|cors|csrf|xss|sqli|ssrf|header|cookie)\b",
    re.IGNORECASE,
)

#: Explicit bare labels rejected even if a token count would allow them.
BANNED_BARE_LABELS = frozenset(
    {
        "auth login",
        "authentication",
        "login",
        "login check",
        "auth test",
        "test api",
        "test target",
        "test login",
        "test web",
        "test site",
        "scan target",
        "scan api",
        "scan web",
        "scan site",
        "check cors",
        "check csrf",
        "check xss",
        "check sqli",
        "check headers",
        "check cookies",
        "probe target",
        "verify auth",
        "analyze target",
    }
)

_NON_MEANINGFUL_TOKENS = frozenset(
    {
        "a",
        "an",
        "the",
        "and",
        "or",
        "for",
        "on",
        "of",
        "in",
        "to",
        "via",
        "with",
        "from",
        "at",
        "by",
        "test",
        "check",
        "scan",
        "probe",
        "verify",
        "analyze",
    }
)

_ITEM_FIELDS = frozenset(
    {
        "item_key",
        "todo_type",
        "stage",
        "phase",
        "objective",
        "intent",
        "targets",
        "depends_on",
        "acceptance",
        "evidence_expected",
        "priority",
        "estimated_cost",
        "tools",
    }
)

_PLAN_FIELDS = frozenset({"plan_summary", "items"})

_ESTIMATED_COST_FIELDS = frozenset({"tool_calls", "seconds"})

_URL_SCHEMES_DEFAULT_PORTS = {"http": 80, "https": 443, "ws": 80, "wss": 443}

_CONNECTIVE_PATTERNS = tuple(
    re.compile(r"\b" + r"\s+".join(re.escape(part) for part in phrase.split()) + r"\b", re.IGNORECASE)
    for phrase in PURPOSE_CONNECTIVES
)

_RETEST_PATTERN = re.compile(r"\b(?:re-?test)\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Errors and context
# ---------------------------------------------------------------------------


class TodoContractError(ValueError):
    """Base error for todo contract violations."""


@dataclass(frozen=True)
class ValidationError:
    """One deterministic validation failure, safe to store/feed back as JSON."""

    field: str
    code: str
    message: str
    extra: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "field": self.field,
            "code": self.code,
            "message": self.message,
        }
        data.update(self.extra)
        return data


class StagePlanValidationError(TodoContractError):
    """A plan or item failed contract validation; ``errors`` lists every issue."""

    def __init__(self, errors: Iterable[ValidationError]) -> None:
        self.errors = tuple(errors)
        if not self.errors:
            raise ValueError("StagePlanValidationError requires at least one error")
        super().__init__("; ".join(error.message for error in self.errors))

    def as_dicts(self) -> list[dict[str, Any]]:
        return [error.to_dict() for error in self.errors]

    def codes(self) -> list[str]:
        return [error.code for error in self.errors]


@dataclass(frozen=True)
class ValidationContext:
    """Purely-passed scope/duplicate context for validating one plan.

    M2/M3 snapshots can build this object or supply the same keys as a mapping.
    With no scope authority and no explicit allowed targets every target fails
    closed as ``scope_unavailable``.
    """

    authorized_scope: Any = None
    allowed_targets: tuple[str, ...] = ()
    completed_item_keys: tuple[str, ...] = ()
    completed_objectives: tuple[str, ...] = ()
    dedupe_keys: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...] | None = None


def _string_tuple(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        value = raw.strip()
        return (value,) if value else ()
    if not isinstance(raw, Iterable):
        return ()
    return tuple(str(item).strip() for item in raw if str(item).strip())


def _coerce_context(value: Any) -> ValidationContext:
    if isinstance(value, ValidationContext):
        return value
    if value is None:
        return ValidationContext()

    def _field(name: str, default: Any = None) -> Any:
        if isinstance(value, Mapping):
            return value.get(name, default)
        return getattr(value, name, default)

    allowed_tools_raw = _field("allowed_tools")
    return ValidationContext(
        authorized_scope=_field("authorized_scope"),
        allowed_targets=_string_tuple(_field("allowed_targets")),
        completed_item_keys=_string_tuple(_field("completed_item_keys")),
        completed_objectives=_string_tuple(_field("completed_objectives")),
        dedupe_keys=_string_tuple(_field("dedupe_keys")),
        allowed_tools=(
            _string_tuple(allowed_tools_raw) if allowed_tools_raw is not None else None
        ),
    )


# ---------------------------------------------------------------------------
# Normalization helpers
# ---------------------------------------------------------------------------


def _normalize_ws(value: str) -> str:
    return " ".join(value.split())


def _similarity_text(value: str) -> str:
    """Lowercase, collapse whitespace and drop trailing punctuation."""
    return _normalize_ws(value).lower().rstrip(" .!?:;")


def _has_purpose_connective(intent: str) -> bool:
    return any(pattern.search(intent) for pattern in _CONNECTIVE_PATTERNS)


def _meaningful_token_count(objective: str) -> int:
    tokens = re.findall(r"[a-z0-9][a-z0-9_./-]*", objective.lower())
    return sum(1 for token in tokens if token not in _NON_MEANINGFUL_TOKENS)


def _is_generic_objective(objective: str) -> bool:
    label = _similarity_text(objective)
    if label in BANNED_BARE_LABELS:
        return True
    if _meaningful_token_count(objective) >= 3:
        return False
    return bool(GENERIC_OBJECTIVE_PATTERN.match(_normalize_ws(objective).lower()))


def _intent_copies_objective(objective: str, intent: str) -> str | None:
    """Return an error message when intent restates the objective (§3.1 rule 2)."""
    obj = _similarity_text(objective)
    verb = _similarity_text(intent)
    if not obj:
        return None
    if verb == obj:
        return "intent must not copy the objective; explain why the action exists"
    if verb.startswith(obj):
        remainder_start = len(obj)
        boundary = remainder_start == len(verb) or not verb[remainder_start].isalnum()
        if boundary:
            remainder = verb[remainder_start:].strip(" -:;,.")
            if len(remainder.split()) < 6:
                return (
                    "intent may not start with the objective and add fewer than 6 words; "
                    "state what the action proves or rules out"
                )
    return None


def _is_retest(item: StagePlanItem) -> bool:
    """AC-SCAN-4: repeat work is allowed only when the intent marks a retest."""
    return bool(_RETEST_PATTERN.search(item.intent))


# ---------------------------------------------------------------------------
# Phase/tool allowlists sourced from PHASE_DEFINITIONS
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def registered_phases() -> frozenset[str]:
    """Registered phase names (the single source is ``PHASE_DEFINITIONS``)."""
    from orchestrator_pkg.planning.phases._registry import PHASE_DEFINITIONS

    return frozenset(definition.name for definition in PHASE_DEFINITIONS)


class _MaximalReconStub:
    """Minimal ReconContext stub that exercises every tool branch of a phase.

    Phase tool builders branch on recon signals. To derive the full allowlist
    from ``PHASE_DEFINITIONS`` without a live recon context, every boolean
    signal answers True and every list signal returns a usable sample URL;
    ``tech_stack`` carries the technology keywords the phase builders check.
    """

    tech_stack = (
        "jwt",
        "wordpress",
        "drupal",
        "joomla",
        "apache",
        "nginx",
        "php",
        "python",
        "node.js",
        "react",
        "vue",
        "angular",
        "django",
        "flask",
        "express",
        "spring",
        "rails",
        "graphql",
    )
    target_url = "https://example.com"
    scan_type = "url"

    def __getattr__(self, name: str) -> Any:
        if name.startswith(("has_", "is_")):
            return True
        return ["https://example.com/login?next=/"]


@lru_cache(maxsize=1)
def default_phase_tools() -> dict[str, frozenset[str]]:
    """Phase name → allowed tool names derived from ``PHASE_DEFINITIONS``."""
    from orchestrator_pkg.planning.phases._registry import PHASE_DEFINITIONS

    stub = _MaximalReconStub()
    mapping: dict[str, frozenset[str]] = {}
    for definition in PHASE_DEFINITIONS:
        try:
            tasks = definition.tools_fn(stub)
        except Exception:
            try:
                tasks = definition.tools_fn(None)
            except Exception:
                tasks = []
        mapping[definition.name] = frozenset(
            getattr(task, "tool_name", "") for task in tasks if getattr(task, "tool_name", "")
        )
    return mapping


# ---------------------------------------------------------------------------
# Scope matching (pure, mirrors the executor's domain/IP semantics)
# ---------------------------------------------------------------------------


def _parse_scope_authority(raw: Any) -> tuple[dict[str, list[str]] | None, str]:
    """Return ``(scope, error)``; ``(None, "")`` means no scope recorded."""
    value = raw
    if value is None:
        return None, ""
    if isinstance(value, (bytes, bytearray)):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            return None, "recorded scope is not valid UTF-8"
    if isinstance(value, str):
        if not value.strip():
            return None, ""
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return None, "recorded scope is not valid JSON"
    if isinstance(value, (list, tuple)):
        if not value:
            return None, ""
        domains = [
            str(entry).strip().lower()
            for entry in value
            if isinstance(entry, str) and entry.strip()
        ]
        if not domains:
            return None, "recorded scope list contains no usable target"
        return {"domains": domains, "ipRanges": []}, ""
    if isinstance(value, Mapping):
        if not value:
            return None, ""
        if "domains" not in value and "ipRanges" not in value and "ip_ranges" not in value:
            return None, "recorded scope object has no domains/ipRanges key"
        domains_raw = value.get("domains") or []
        ranges_raw = value.get("ipRanges")
        if ranges_raw is None:
            ranges_raw = value.get("ip_ranges") or []
        if not isinstance(domains_raw, (list, tuple)) or not isinstance(ranges_raw, (list, tuple)):
            return None, "recorded scope entry is not a list"
        domains = [str(entry).strip().lower() for entry in domains_raw if str(entry).strip()]
        ranges = [str(entry).strip() for entry in ranges_raw if str(entry).strip()]
        return {"domains": domains, "ipRanges": ranges}, ""
    return None, f"recorded scope has unsupported type {type(value).__name__}"


def _host_matches_domains(hostname: str, domains: list[str]) -> bool:
    host = hostname.strip().rstrip(".").lower()
    for entry in domains:
        pattern = str(entry).strip().lower()
        if "://" in pattern:
            pattern = urlsplit(pattern).hostname or ""
        pattern = pattern.rstrip(".")
        if not pattern:
            continue
        if host == pattern:
            return True
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if host.endswith(suffix):
                prefix = host[: -len(suffix)]
                if prefix and "." not in prefix:
                    return True
    return False


def _host_matches_ranges(hostname: str, ip_ranges: list[str]) -> bool:
    candidate = hostname.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    for entry in ip_ranges:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return True
    return False


def _url_parts(text: str) -> tuple[str, str, int | None, str] | None:
    if "://" not in text:
        return None
    try:
        parts = urlsplit(text.strip())
        host = (parts.hostname or "").strip().rstrip(".").lower()
        port: int | None = parts.port
    except ValueError:
        return None
    if not host:
        return None
    scheme = parts.scheme.lower()
    if port is None:
        port = _URL_SCHEMES_DEFAULT_PORTS.get(scheme)
    path = parts.path or "/"
    return scheme, host, port, path


def _normalize_target_path(path: str) -> str:
    """Decode and normalize a path before any allowlist prefix comparison."""
    text = (path or "/").split("#", 1)[0].split("?", 1)[0]
    text = unquote(text).replace("\\", "/")
    if not text.startswith("/"):
        text = "/" + text
    normalized = posixpath.normpath(text)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return normalized or "/"


def _path_within(target_path: str, base_path: str) -> bool:
    target = _normalize_target_path(target_path)
    base = _normalize_target_path(base_path).rstrip("/") or "/"
    if base == "/":
        return True
    return target == base or target.startswith(base + "/")


def _extract_target_host(target: str) -> str | None:
    text = target.strip()
    if not text or any(ch.isspace() for ch in text):
        return None
    if "://" in text:
        parts = _url_parts(text)
        return parts[1] if parts else None
    if text.startswith("/"):
        return None
    try:
        return str(ipaddress.ip_address(text.strip("[]"))).lower()
    except ValueError:
        pass
    try:
        parts = urlsplit("//" + text)
        host = (parts.hostname or "").strip().rstrip(".").lower()
        _ = parts.port  # triggers ValueError for an invalid port
    except ValueError:
        return None
    return host or None


def _target_in_explicit_targets(target: str, allowed_targets: tuple[str, ...]) -> bool:
    target_text = target.strip()
    if target_text.startswith("//"):
        return False
    target_low = target_text.lower()
    for raw_entry in allowed_targets:
        entry = raw_entry.strip()
        if not entry:
            continue
        entry_low = entry.lower()
        if target_low == entry_low:
            return True
        target_url = _url_parts(target_text)
        entry_url = _url_parts(entry)
        if target_url is not None and entry_url is not None:
            same_origin = (
                target_url[0] == entry_url[0]
                and target_url[1] == entry_url[1]
                and target_url[2] == entry_url[2]
            )
            if same_origin and _path_within(target_url[3], entry_url[3]):
                return True
        if entry_url is None:
            host = _extract_target_host(target_text)
            if host is not None:
                if _host_matches_domains(host, [entry]):
                    return True
                if _host_matches_ranges(host, [entry]):
                    return True
            if (
                entry.startswith("/")
                and target_text.startswith("/")
                and _path_within(target_text, entry)
            ):
                return True
    return False


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StagePlanItem:
    """One validated todo item from the §3 contract."""

    item_key: str
    todo_type: str
    stage: str
    objective: str
    intent: str
    targets: tuple[str, ...]
    acceptance: tuple[str, ...]
    phase: str | None = None
    depends_on: tuple[str, ...] = ()
    evidence_expected: tuple[str, ...] = ()
    priority: int = 0
    estimated_cost: Mapping[str, int] = field(default_factory=dict)
    tools: tuple[str, ...] = ()

    @classmethod
    def validated(
        cls,
        raw: Mapping[str, Any] | StagePlanItem,
        *,
        default_todo_type: str | None = None,
        validator: StagePlanValidator | None = None,
    ) -> StagePlanItem:
        """Parse and validate one item's fields; scope resolution is deferred."""
        active = validator or StagePlanValidator()
        return active.validate_item_fields(raw, default_todo_type=default_todo_type)

    def to_dict(self) -> dict[str, Any]:
        """Canonical JSON-ready form (defaults present, list order canonical)."""
        return {
            "item_key": self.item_key,
            "todo_type": self.todo_type,
            "stage": self.stage,
            "phase": self.phase,
            "objective": self.objective,
            "intent": self.intent,
            "targets": sorted(self.targets),
            "depends_on": sorted(self.depends_on),
            "acceptance": list(self.acceptance),
            "evidence_expected": list(self.evidence_expected),
            "priority": self.priority,
            "estimated_cost": {
                key: self.estimated_cost[key] for key in sorted(self.estimated_cost)
            },
            "tools": sorted(self.tools),
        }


@dataclass(frozen=True)
class StagePlan:
    """A validated plan: rationale plus ordered items."""

    plan_summary: str = ""
    items: tuple[StagePlanItem, ...] = ()

    @classmethod
    def validated(
        cls,
        raw: Mapping[str, Any] | StagePlan,
        *,
        validator: StagePlanValidator | None = None,
        snapshot: Any = None,
    ) -> StagePlan:
        active = validator or StagePlanValidator()
        return active.validate(raw, snapshot)

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        validator: StagePlanValidator | None = None,
        snapshot: Any = None,
    ) -> StagePlan:
        return cls.validated(raw, validator=validator, snapshot=snapshot)

    def canonical_dict(self) -> dict[str, Any]:
        ordered = sorted(self.items, key=lambda item: item.item_key)
        return {
            "plan_summary": self.plan_summary,
            "items": [item.to_dict() for item in ordered],
        }

    @property
    def digest(self) -> str:
        return canonical_plan_digest(self)


def canonical_plan_digest(plan: StagePlan) -> str:
    """SHA-256 over the canonical item JSON (stable across key/item order)."""
    ordered = sorted(plan.items, key=lambda item: item.item_key)
    canonical_json = json.dumps(
        [item.to_dict() for item in ordered],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def item_dedupe_key(item: StagePlanItem) -> str:
    """Stable per-item identity used for duplicate suppression."""
    canonical_json = json.dumps(
        item.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Validator
# ---------------------------------------------------------------------------


class StagePlanValidator:
    """Deterministic validator for the stage-plan contract (pure, no DB)."""

    def __init__(
        self,
        *,
        stage: str | None = None,
        phase: str | None = None,
        allowed_phases: Iterable[str] | None = None,
        phase_tools: Mapping[str, Iterable[str]] | None = None,
        allowed_tools: Iterable[str] | None = None,
        max_items: int = DEFAULT_MAX_PLAN_ITEMS,
        context: ValidationContext | Mapping[str, Any] | None = None,
    ) -> None:
        if stage is not None and stage not in STAGE_KEYS:
            raise ValueError(f"unknown stage {stage!r}; expected one of {sorted(STAGE_KEYS)}")
        if max_items < 0:
            raise ValueError("max_items must be zero or positive")
        self._stage = stage
        self._phase = phase
        registered = registered_phases()
        if allowed_phases is None:
            self._allowed_phases = registered
        else:
            requested = frozenset(allowed_phases)
            unknown_phases = sorted(requested - registered)
            if unknown_phases:
                raise ValueError(
                    f"unknown allowed phase(s) {unknown_phases}; "
                    f"expected registered phases from PHASE_DEFINITIONS"
                )
            self._allowed_phases = requested
        merged_tools = dict(default_phase_tools())
        if phase_tools:
            for phase_name, names in phase_tools.items():
                merged_tools[phase_name] = frozenset(names)
        self._phase_tools = {name: frozenset(tools) for name, tools in merged_tools.items()}
        self._allowed_tools = frozenset(allowed_tools) if allowed_tools is not None else None
        self._max_items = max_items
        self._context = _coerce_context(context)

    # ----- phase helpers -----

    def _phase_is_allowed(self, phase: str) -> bool:
        if phase in self._allowed_phases:
            return True
        match = REPLAN_PHASE_PATTERN.fullmatch(phase)
        return bool(match and match.group("base") in self._allowed_phases)

    def _allowed_tools_for(
        self, phase: str | None, context: ValidationContext | None
    ) -> tuple[frozenset[str] | None, str]:
        allowed: frozenset[str] | None = None
        labels: list[str] = []
        if phase is not None:
            phase_tools = self._phase_tools.get(phase)
            if phase_tools is None:
                replan_match = REPLAN_PHASE_PATTERN.fullmatch(phase)
                if replan_match:
                    phase_tools = self._phase_tools.get(replan_match.group("base"))
            allowed = phase_tools if phase_tools is not None else frozenset()
            labels.append(f"phase '{phase}'")
        if self._allowed_tools is not None:
            allowed = (
                self._allowed_tools
                if allowed is None
                else allowed & self._allowed_tools
            )
            labels.append("this validator")
        if context is not None and context.allowed_tools is not None:
            snapshot_tools = frozenset(context.allowed_tools)
            allowed = snapshot_tools if allowed is None else allowed & snapshot_tools
            labels.append("the snapshot")
        if allowed is None:
            return None, "this stage"
        return allowed, " and ".join(labels) if labels else "this stage"

    # ----- item validation -----

    def _validate_item(
        self,
        raw: Any,
        index: int,
        *,
        default_todo_type: str | None,
        context: ValidationContext | None,
    ) -> tuple[StagePlanItem | None, list[ValidationError]]:
        where = f"items[{index}]"
        errors: list[ValidationError] = []

        def add(field_name: str, code: str, message: str, **extra: Any) -> None:
            errors.append(
                ValidationError(f"{where}.{field_name}", code, message, extra=extra)
            )

        if isinstance(raw, StagePlanItem):
            mapping = raw.to_dict()
        elif isinstance(raw, Mapping):
            mapping = dict(raw)
        else:
            add("", "invalid_type", f"{where} must be an object")
            return None, errors

        extras = sorted(set(mapping) - _ITEM_FIELDS)
        if extras:
            add("", "unknown_field", f"{where} has unknown field(s): {extras}")
        if "todo_type" not in mapping and default_todo_type is not None:
            mapping["todo_type"] = default_todo_type

        # item_key
        item_key_raw = mapping.get("item_key")
        item_key: str | None = None
        if not isinstance(item_key_raw, str) or not item_key_raw.strip():
            add("item_key", "missing_item_key", f"{where}.item_key is required")
        elif not ITEM_KEY_PATTERN.fullmatch(item_key_raw):
            add(
                "item_key",
                "invalid_item_key",
                f"{where}.item_key {item_key_raw!r} must match "
                r"^[a-z0-9][a-z0-9_-]{1,63}$",
            )
        else:
            item_key = item_key_raw

        # todo_type
        todo_type_raw = mapping.get("todo_type")
        todo_type: str | None = None
        if isinstance(todo_type_raw, str) and todo_type_raw.strip() in TODO_TYPES:
            todo_type = todo_type_raw.strip()
        else:
            add(
                "todo_type",
                "invalid_todo_type",
                f"{where}.todo_type must be one of {sorted(TODO_TYPES)}; "
                f"got {todo_type_raw!r}",
            )

        # stage
        stage_raw = mapping.get("stage")
        stage: str | None = None
        if isinstance(stage_raw, str) and stage_raw.strip() in STAGE_KEYS:
            stage = stage_raw.strip()
        else:
            add(
                "stage",
                "invalid_stage",
                f"{where}.stage must be one of {sorted(STAGE_KEYS)}; got {stage_raw!r}",
            )
        if self._stage is not None and stage is not None and stage != self._stage:
            add(
                "stage",
                "stage_mismatch",
                f"{where}.stage {stage!r} does not match the plan stage {self._stage!r}",
            )

        # phase
        phase_raw = mapping.get("phase")
        phase: str | None = None
        if phase_raw is None or (isinstance(phase_raw, str) and not phase_raw.strip()):
            phase = None
        elif isinstance(phase_raw, str):
            phase = phase_raw.strip()
        else:
            add("phase", "invalid_phase", f"{where}.phase must be a string or null")
        if phase is not None and not self._phase_is_allowed(phase):
            add(
                "phase",
                "invalid_phase",
                f"{where}.phase {phase!r} is not a registered phase or an existing "
                "'<phase>_replan_<n>' name for a registered phase; "
                f"allowed phases: {sorted(self._allowed_phases)}",
            )
        if self._phase is not None:
            if phase != self._phase:
                add(
                    "phase",
                    "phase_mismatch",
                    f"{where}.phase must be {self._phase!r} for this stage plan; got {phase!r}",
                )
        elif self._stage is not None and phase is not None:
            add(
                "phase",
                "phase_not_allowed",
                f"{where}.phase must be null for the top-level stage {self._stage!r}",
            )

        # objective
        objective_raw = mapping.get("objective")
        objective: str | None = None
        if not isinstance(objective_raw, str):
            add("objective", "missing_objective", f"{where}.objective is required")
        else:
            normalized = _normalize_ws(objective_raw)
            if not normalized:
                add("objective", "missing_objective", f"{where}.objective is required")
            elif len(normalized) > MAX_OBJECTIVE_CHARS:
                add(
                    "objective",
                    "objective_too_long",
                    f"{where}.objective must be at most {MAX_OBJECTIVE_CHARS} characters "
                    f"(got {len(normalized)})",
                )
            elif normalized.endswith("."):
                add(
                    "objective",
                    "objective_trailing_period",
                    f"{where}.objective must not end with a period",
                )
            elif _is_generic_objective(normalized):
                add(
                    "objective",
                    "generic_objective",
                    f"{where}.objective {normalized!r} is a generic label; add the target "
                    "surface and technique, for example "
                    "'Probe /login for SQLi via the username field'",
                    objective=normalized,
                )
            objective = normalized

        # intent
        intent_raw = mapping.get("intent")
        intent: str | None = None
        if not isinstance(intent_raw, str):
            add("intent", "missing_intent", f"{where}.intent is required")
        else:
            normalized_intent = _normalize_ws(intent_raw)
            if not normalized_intent:
                add("intent", "missing_intent", f"{where}.intent is required")
            else:
                intent = normalized_intent
                word_count = len(normalized_intent.split())
                if len(normalized_intent) > MAX_INTENT_CHARS:
                    add(
                        "intent",
                        "intent_too_long",
                        f"{where}.intent must be at most {MAX_INTENT_CHARS} characters "
                        f"(got {len(normalized_intent)})",
                    )
                if word_count < 12:
                    add(
                        "intent",
                        "intent_too_few_words",
                        f"{where}.intent must be at least 12 words (got {word_count})",
                    )
                if len(normalized_intent) < 40:
                    add(
                        "intent",
                        "intent_too_short",
                        f"{where}.intent must be at least 40 characters "
                        f"(got {len(normalized_intent)})",
                    )
                if not _has_purpose_connective(normalized_intent):
                    add(
                        "intent",
                        "intent_missing_connective",
                        f"{where}.intent must state purpose using one of: "
                        f"{list(PURPOSE_CONNECTIVES)}",
                    )
                if objective is not None:
                    copy_error = _intent_copies_objective(objective, normalized_intent)
                    if copy_error:
                        add("intent", "intent_copies_objective", f"{where}.{copy_error}")

        # targets (structure only here; scope resolution runs in full validate)
        targets_raw = mapping.get("targets")
        targets: tuple[str, ...] | None = None
        if not isinstance(targets_raw, (list, tuple)) or isinstance(targets_raw, str):
            add("targets", "invalid_targets", f"{where}.targets must be a non-empty array")
        elif not targets_raw:
            add("targets", "missing_targets", f"{where}.targets must be a non-empty array")
        else:
            cleaned: list[str] = []
            bad_target = False
            for target_index, target in enumerate(targets_raw):
                if not isinstance(target, str) or not target.strip():
                    add(
                        f"targets[{target_index}]",
                        "invalid_target",
                        f"{where}.targets[{target_index}] must be a non-empty string",
                    )
                    bad_target = True
                else:
                    cleaned.append(target.strip())
            if not bad_target:
                targets = tuple(cleaned)

        # acceptance
        acceptance_raw = mapping.get("acceptance")
        acceptance: tuple[str, ...] | None = None
        if not isinstance(acceptance_raw, (list, tuple)) or isinstance(acceptance_raw, str):
            add("acceptance", "invalid_acceptance", f"{where}.acceptance must be an array")
        elif not acceptance_raw:
            add(
                "acceptance",
                "empty_acceptance",
                f"{where}.acceptance must contain 1-{MAX_ACCEPTANCE_CRITERIA} criteria",
            )
        elif len(acceptance_raw) > MAX_ACCEPTANCE_CRITERIA:
            add(
                "acceptance",
                "too_many_acceptance_criteria",
                f"{where}.acceptance must contain at most {MAX_ACCEPTANCE_CRITERIA} "
                f"criteria (got {len(acceptance_raw)})",
            )
        else:
            criteria: list[str] = []
            bad_criterion = False
            for criterion_index, criterion in enumerate(acceptance_raw):
                if not isinstance(criterion, str) or not _normalize_ws(criterion):
                    add(
                        f"acceptance[{criterion_index}]",
                        "invalid_acceptance_criterion",
                        f"{where}.acceptance[{criterion_index}] must be a non-empty string",
                    )
                    bad_criterion = True
                else:
                    criteria.append(_normalize_ws(criterion))
            if not bad_criterion:
                acceptance = tuple(criteria)

        # depends_on
        depends_raw = mapping.get("depends_on")
        depends_on: tuple[str, ...] = ()
        if depends_raw is None:
            depends_raw = ()
        if not isinstance(depends_raw, (list, tuple)) or isinstance(depends_raw, str):
            add("depends_on", "invalid_depends_on", f"{where}.depends_on must be an array")
        else:
            deps: list[str] = []
            seen_deps: set[str] = set()
            for dep_index, dep in enumerate(depends_raw):
                if not isinstance(dep, str) or not dep.strip():
                    add(
                        f"depends_on[{dep_index}]",
                        "invalid_dependency",
                        f"{where}.depends_on[{dep_index}] must be a non-empty item_key string",
                    )
                    continue
                dep_key = dep.strip()
                if dep_key in seen_deps:
                    add(
                        "depends_on",
                        "duplicate_dependency",
                        f"{where}.depends_on repeats item_key {dep_key!r}",
                    )
                    continue
                seen_deps.add(dep_key)
                if item_key is not None and dep_key == item_key:
                    add(
                        "depends_on",
                        "self_dependency",
                        f"{where} item {item_key!r} cannot depend on itself",
                    )
                    continue
                deps.append(dep_key)
            depends_on = tuple(sorted(deps))

        # evidence_expected
        evidence_raw = mapping.get("evidence_expected")
        evidence_expected: tuple[str, ...] = ()
        if evidence_raw is not None:
            evidence_values: list[str] | None
            if isinstance(evidence_raw, str):
                evidence_values = [evidence_raw]
            elif isinstance(evidence_raw, (list, tuple)):
                evidence_values = list(evidence_raw)
            else:
                add(
                    "evidence_expected",
                    "invalid_evidence_expected",
                    f"{where}.evidence_expected must be a string or array of strings",
                )
                evidence_values = None
            if evidence_values is not None:
                cleaned_evidence: list[str] = []
                for evidence_index, evidence_item in enumerate(evidence_values):
                    if not isinstance(evidence_item, str) or not _normalize_ws(evidence_item):
                        add(
                            f"evidence_expected[{evidence_index}]",
                            "invalid_evidence_expected",
                            f"{where}.evidence_expected[{evidence_index}] must be a "
                            "non-empty string",
                        )
                    else:
                        cleaned_evidence.append(_normalize_ws(evidence_item))
                evidence_expected = tuple(cleaned_evidence)

        # priority
        priority_raw = mapping.get("priority", 0)
        priority: int | None = 0
        if isinstance(priority_raw, bool) or not isinstance(priority_raw, int):
            add("priority", "invalid_priority", f"{where}.priority must be an integer 0-100")
            priority = None
        elif not 0 <= priority_raw <= 100:
            add(
                "priority",
                "invalid_priority",
                f"{where}.priority must be between 0 and 100 (got {priority_raw})",
            )
            priority = None
        else:
            priority = priority_raw

        # estimated_cost
        cost_raw = mapping.get("estimated_cost")
        estimated_cost: dict[str, int] | None = {}
        if cost_raw is None:
            estimated_cost = {}
        elif not isinstance(cost_raw, Mapping):
            add(
                "estimated_cost",
                "invalid_estimated_cost",
                f"{where}.estimated_cost must be an object with tool_calls/seconds",
            )
            estimated_cost = None
        else:
            cost: dict[str, int] = {}
            bad_cost = False
            for cost_key, cost_value in cost_raw.items():
                if cost_key not in _ESTIMATED_COST_FIELDS:
                    add(
                        "estimated_cost",
                        "invalid_estimated_cost",
                        f"{where}.estimated_cost has unknown field {cost_key!r}; "
                        f"allowed: {sorted(_ESTIMATED_COST_FIELDS)}",
                    )
                    bad_cost = True
                elif (
                    isinstance(cost_value, bool)
                    or not isinstance(cost_value, int)
                    or cost_value < 0
                ):
                    add(
                        f"estimated_cost.{cost_key}",
                        "invalid_estimated_cost",
                        f"{where}.estimated_cost.{cost_key} must be a non-negative integer",
                    )
                    bad_cost = True
                else:
                    cost[cost_key] = cost_value
            if not bad_cost:
                estimated_cost = cost
            else:
                estimated_cost = None

        # tools (optional extension used by the tool allowlist check)
        tools_raw = mapping.get("tools")
        tools: tuple[str, ...] = ()
        if tools_raw is not None:
            tool_values: list[str] | None
            if isinstance(tools_raw, str):
                tool_values = [tools_raw]
            elif isinstance(tools_raw, (list, tuple)):
                tool_values = list(tools_raw)
            else:
                add("tools", "invalid_tools", f"{where}.tools must be a string or array of strings")
                tool_values = None
            if tool_values is not None:
                cleaned_tools: list[str] = []
                for tool_index, tool_name in enumerate(tool_values):
                    if not isinstance(tool_name, str) or not tool_name.strip():
                        add(
                            f"tools[{tool_index}]",
                            "invalid_tool",
                            f"{where}.tools[{tool_index}] must be a non-empty string",
                        )
                    else:
                        cleaned_tools.append(tool_name.strip())
                tools = tuple(sorted(set(cleaned_tools)))

        if tools:
            allowed_tools, scope_label = self._allowed_tools_for(phase, context)
            if allowed_tools is None:
                add(
                    "tools",
                    "tool_allowlist_missing",
                    f"{where}.tools cannot be checked: no tool allowlist is configured for "
                    f"{scope_label}; declare allowed tools in the validator or snapshot",
                )
            else:
                rejected_tools = sorted(set(tools) - set(allowed_tools))
                if rejected_tools:
                    add(
                        "tools",
                        "disallowed_tool",
                        f"{where}.tools contains {rejected_tools} not allowed for "
                        f"{scope_label}; allowed tools: {sorted(allowed_tools)}",
                        tools=rejected_tools,
                    )

        if errors:
            return None, errors
        if (
            item_key is None
            or todo_type is None
            or stage is None
            or objective is None
            or intent is None
            or targets is None
            or acceptance is None
            or priority is None
            or estimated_cost is None
        ):  # defensive; individual checks above already recorded errors
            return None, errors
        item = StagePlanItem(
            item_key=item_key,
            todo_type=todo_type,
            stage=stage,
            phase=phase,
            objective=objective,
            intent=intent,
            targets=targets,
            depends_on=depends_on,
            acceptance=acceptance,
            evidence_expected=evidence_expected,
            priority=priority,
            estimated_cost=estimated_cost,
            tools=tools,
        )
        return item, errors

    def validate_item_fields(
        self,
        raw: Mapping[str, Any] | StagePlanItem,
        *,
        default_todo_type: str | None = None,
    ) -> StagePlanItem:
        """Validate one item's contract fields without scope/duplicate checks."""
        item, errors = self._validate_item(
            raw, 0, default_todo_type=default_todo_type, context=self._context
        )
        if errors:
            raise StagePlanValidationError(errors)
        assert item is not None
        return item

    def validate_item(
        self,
        raw: Mapping[str, Any] | StagePlanItem,
        *,
        default_todo_type: str | None = None,
        snapshot: Any = None,
    ) -> StagePlanItem:
        """Validate one item including target resolution against the context."""
        context = _coerce_context(snapshot) if snapshot is not None else self._context
        item, errors = self._validate_item(
            raw, 0, default_todo_type=default_todo_type, context=context
        )
        if item is not None:
            self._check_duplicates([(0, item)], context, errors)
            self._check_scope([(0, item)], context, errors)
        if errors:
            raise StagePlanValidationError(errors)
        assert item is not None
        return item

    def validate_items(
        self,
        raw_items: Iterable[Mapping[str, Any] | StagePlanItem],
        *,
        snapshot: Any = None,
        check_scope: bool = True,
        check_duplicates: bool = True,
    ) -> tuple[StagePlanItem, ...]:
        """Validate a batch of items and their shared dependency graph."""
        context = _coerce_context(snapshot) if snapshot is not None else self._context
        raw_list = list(raw_items)
        errors: list[ValidationError] = []
        valid_items: list[tuple[int, StagePlanItem]] = []
        for index, raw_item in enumerate(raw_list):
            item, item_errors = self._validate_item(
                raw_item, index, default_todo_type=None, context=context
            )
            errors.extend(item_errors)
            if item is not None:
                valid_items.append((index, item))
        self._check_plan_consistency(valid_items, errors)
        if check_duplicates:
            self._check_duplicates(valid_items, context, errors)
        if check_scope:
            self._check_scope(valid_items, context, errors)
        if errors:
            raise StagePlanValidationError(errors)
        return tuple(item for _, item in valid_items)

    # ----- plan validation -----

    def _validate_plan(
        self,
        raw: Any,
        *,
        context: ValidationContext,
        check_scope: bool,
        check_duplicates: bool,
    ) -> tuple[StagePlan, list[ValidationError]]:
        errors: list[ValidationError] = []
        if isinstance(raw, StagePlan):
            plan_summary = _normalize_ws(raw.plan_summary)
            raw_items = list(raw.items)
            if not plan_summary:
                errors.append(
                    ValidationError(
                        "plan_summary",
                        "missing_plan_summary",
                        "plan_summary is required; an empty plan must state the "
                        "'no remaining open work' rationale",
                    )
                )
        elif isinstance(raw, Mapping):
            extras = sorted(set(raw) - _PLAN_FIELDS)
            if extras:
                errors.append(
                    ValidationError(
                        "plan",
                        "unknown_field",
                        f"plan has unknown field(s): {extras}",
                    )
                )
            summary_raw = raw.get("plan_summary")
            if not isinstance(summary_raw, str) or not _normalize_ws(summary_raw):
                errors.append(
                    ValidationError(
                        "plan_summary",
                        "missing_plan_summary",
                        "plan_summary is required; an empty plan must state the "
                        "'no remaining open work' rationale",
                    )
                )
                plan_summary = ""
            else:
                plan_summary = _normalize_ws(summary_raw)
            items_raw = raw.get("items", [])
            if not isinstance(items_raw, (list, tuple)) or isinstance(items_raw, str):
                errors.append(
                    ValidationError("items", "invalid_items", "plan.items must be an array")
                )
                raw_items = []
            else:
                raw_items = list(items_raw)
        else:
            errors.append(
                ValidationError(
                    "plan", "invalid_type", "stage plan must be an object with plan_summary/items"
                )
            )
            return StagePlan(plan_summary="", items=()), errors

        if len(raw_items) > self._max_items:
            errors.append(
                ValidationError(
                    "items",
                    "too_many_items",
                    f"plan must contain at most {self._max_items} items "
                    f"(got {len(raw_items)})",
                )
            )

        valid_items: list[tuple[int, StagePlanItem]] = []
        for index, raw_item in enumerate(raw_items):
            item, item_errors = self._validate_item(
                raw_item, index, default_todo_type=None, context=context
            )
            errors.extend(item_errors)
            if item is not None:
                valid_items.append((index, item))

        self._check_plan_consistency(valid_items, errors)
        if check_duplicates:
            self._check_duplicates(valid_items, context, errors)
        if check_scope:
            self._check_scope(valid_items, context, errors)

        plan = StagePlan(plan_summary=plan_summary, items=tuple(item for _, item in valid_items))
        return plan, errors

    def _check_plan_consistency(
        self,
        valid_items: list[tuple[int, StagePlanItem]],
        errors: list[ValidationError],
    ) -> None:
        # Duplicate item keys.
        counts: dict[str, int] = {}
        for _, item in valid_items:
            counts[item.item_key] = counts.get(item.item_key, 0) + 1
        duplicated_keys = sorted(key for key, count in counts.items() if count > 1)
        for key in duplicated_keys:
            errors.append(
                ValidationError(
                    "items",
                    "duplicate_item_key",
                    f"item_key {key!r} is repeated within the plan",
                    extra={"item_key": key},
                )
            )

        key_set = set(counts)

        # Dependencies exist and reference keys inside this plan.
        edges: dict[str, tuple[str, ...]] = {}
        for index, item in valid_items:
            edges[item.item_key] = item.depends_on
            for dep in item.depends_on:
                if dep not in key_set:
                    errors.append(
                        ValidationError(
                            f"items[{index}].depends_on",
                            "unknown_dependency",
                            f"item {item.item_key!r} depends on unknown item_key {dep!r}; "
                            "depends_on must reference item_keys in the same plan",
                            extra={"item_key": item.item_key, "dependency": dep},
                        )
                    )

        cycle = _find_dependency_cycle(edges)
        if cycle:
            errors.append(
                ValidationError(
                    "depends_on",
                    "dependency_cycle",
                    "dependency cycle detected: " + " -> ".join(cycle),
                    extra={"cycle": cycle},
                )
            )

        # Duplicate objectives within the same plan.
        seen_objectives: dict[str, tuple[int, str]] = {}
        for index, item in valid_items:
            normalized = _similarity_text(item.objective)
            if normalized in seen_objectives:
                first_index, first_key = seen_objectives[normalized]
                errors.append(
                    ValidationError(
                        f"items[{index}].objective",
                        "duplicate_objective",
                        f"objective duplicates item {first_key!r} at items[{first_index}]; "
                        "merge the work or state distinct target surfaces",
                        extra={"item_key": item.item_key, "duplicate_of": first_key},
                    )
                )
            else:
                seen_objectives[normalized] = (index, item.item_key)

    def _check_duplicates(
        self,
        valid_items: list[tuple[int, StagePlanItem]],
        context: ValidationContext,
        errors: list[ValidationError],
    ) -> None:
        completed_keys = {key.strip() for key in context.completed_item_keys if key.strip()}
        completed_objectives = {
            _similarity_text(objective)
            for objective in context.completed_objectives
            if objective.strip()
        }
        dedupe_keys = {key.strip() for key in context.dedupe_keys if key.strip()}
        for index, item in valid_items:
            if _is_retest(item):
                continue
            if item.item_key in completed_keys:
                errors.append(
                    ValidationError(
                        f"items[{index}].item_key",
                        "duplicate_completed_item",
                        f"item_key {item.item_key!r} repeats completed work; only a retest "
                        "with a stated intent may repeat it",
                        extra={"item_key": item.item_key},
                    )
                )
            if _similarity_text(item.objective) in completed_objectives:
                errors.append(
                    ValidationError(
                        f"items[{index}].objective",
                        "duplicate_completed_work",
                        f"objective {item.objective!r} repeats completed work; mark the "
                        "item as a retest in its objective/intent and state why",
                        extra={"item_key": item.item_key},
                    )
                )
            dedupe = item_dedupe_key(item)
            if dedupe in dedupe_keys:
                errors.append(
                    ValidationError(
                        f"items[{index}]",
                        "duplicate_dedupe_key",
                        f"item {item.item_key!r} matches the dedupe key of existing work; "
                        "a retest must state its reason in the intent",
                        extra={"item_key": item.item_key, "dedupe_key": dedupe},
                    )
                )

    def _check_scope(
        self,
        valid_items: list[tuple[int, StagePlanItem]],
        context: ValidationContext,
        errors: list[ValidationError],
    ) -> None:
        for item_index, item in valid_items:
            for target_index, target in enumerate(item.targets):
                ok, code, message = self._resolve_target(target, context)
                if not ok:
                    errors.append(
                        ValidationError(
                            f"items[{item_index}].targets[{target_index}]",
                            code,
                            message,
                            extra={"target": target, "item_key": item.item_key},
                        )
                    )

    def _resolve_target(
        self, target: str, context: ValidationContext
    ) -> tuple[bool, str, str]:
        if _target_in_explicit_targets(target, context.allowed_targets):
            return True, "", ""
        scope, scope_error = _parse_scope_authority(context.authorized_scope)
        if scope_error:
            return (
                False,
                "scope_unavailable",
                f"target {target!r} cannot be resolved: authorized scope is unusable "
                f"({scope_error}); rejected targets are audited",
            )
        if scope is None:
            return (
                False,
                "scope_unavailable",
                f"target {target!r} cannot be resolved: no authorized scope recorded and "
                "it is not in the snapshot allowed targets; rejected targets are audited",
            )
        domains = scope["domains"]
        ranges = scope["ipRanges"]
        if not domains and not ranges:
            return (
                False,
                "out_of_scope",
                f"target {target!r} is out of authorized scope: the recorded scope is empty; "
                "rejected targets are audited",
            )
        host = _extract_target_host(target)
        if host and (
            _host_matches_domains(host, domains) or _host_matches_ranges(host, ranges)
        ):
            return True, "", ""
        if host:
            return (
                False,
                "out_of_scope",
                f"target {target!r} is out of authorized scope "
                f"(authorized domains: {domains}, ip ranges: {ranges}); rejected targets are audited",
            )
        return (
            False,
            "out_of_scope",
            f"target {target!r} is a relative reference that is not in the snapshot allowed "
            f"targets; use an in-scope URL or allowlist it (authorized domains: {domains}); "
            "rejected targets are audited",
        )

    # ----- public entry points -----

    def parse_plan(self, raw: Mapping[str, Any] | StagePlan) -> StagePlan:
        """Parse and validate structure/fields/deps without scope resolution."""
        plan, errors = self._validate_plan(
            raw,
            context=self._context,
            check_scope=False,
            check_duplicates=False,
        )
        if errors:
            raise StagePlanValidationError(errors)
        return plan

    def validate(self, raw: Mapping[str, Any] | StagePlan, snapshot: Any = None) -> StagePlan:
        """Full deterministic validation against the snapshot/context."""
        context = _coerce_context(snapshot) if snapshot is not None else self._context
        plan, errors = self._validate_plan(
            raw,
            context=context,
            check_scope=True,
            check_duplicates=True,
        )
        if errors:
            raise StagePlanValidationError(errors)
        return plan


def _find_dependency_cycle(edges: dict[str, tuple[str, ...]]) -> list[str] | None:
    """Return one dependency cycle as a node path, or None when acyclic."""
    state: dict[str, int] = dict.fromkeys(edges, 0)
    stack: list[str] = []

    def visit(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for dep in edges.get(node, ()):
            if dep not in state:
                continue
            if state[dep] == 1:
                start = stack.index(dep)
                return [*stack[start:], dep]
            if state[dep] == 0:
                found = visit(dep)
                if found:
                    return found
        stack.pop()
        state[node] = 2
        return None

    for node in edges:
        if state[node] == 0:
            found = visit(node)
            if found:
                return found
    return None
