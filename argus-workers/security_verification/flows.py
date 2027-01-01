"""Business-flow definition schema, dry-run, engine and verifier (W3.1-W3.5).

Flows are declarative data only — no arbitrary code is executed from a flow
file. Every state-changing step requires a recorded approval, every request is
scope/egress checked, variations and concurrency are bounded by explicit caps,
and findings come from state read-back comparison (a 200 that changes no state
is never a finding; unreadable state is inconclusive).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from security_verification.common import (
    Verdict,
    evidence_digest,
    json_body,
    redact_evidence,
    response_snapshot,
)

FLOW_KEYS = frozenset(
    {
        "id",
        "name",
        "description",
        "identities",
        "limits",
        "steps",
        "control",
        "cleanup",
        "lab_only",
        "regression_item_id",
        "target",
        "expected_rule",
        "domain",
        "tags",
        "variables",
    }
)
STEP_KEYS = frozenset(
    {
        "name",
        "identity",
        "request",
        "readback",
        "rule",
        "approval_required",
        "variation",
        "concurrency",
        "cleanup",
        "extract",
    }
)
REQUEST_KEYS = frozenset({"method", "path", "json", "form", "query", "headers"})
READBACK_KEYS = frozenset({"identity", "method", "path", "json_path"})
LIMIT_KEYS = frozenset(
    {
        "max_requests",
        "max_attempts",
        "max_parallel",
        "max_amount_cents",
        "max_number",
        "max_samples",
    }
)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_LIMITS = {
    "max_requests": 20,
    "max_attempts": 6,
    "max_parallel": 3,
    "max_amount_cents": 1_000_000,
    "max_number": 1_000_000,
    "max_samples": 6,
}
#: Engine-side ceilings a flow file can never exceed, regardless of its own
#: declared limits. The business-flow-abuse contract matches these caps.
HARD_LIMITS = {
    "max_requests": 24,
    "max_attempts": 12,
    "max_parallel": 4,
    "max_amount_cents": 1_000_000,
    "max_number": 1_000_000,
    "max_samples": 10,
}
TOTAL_TIMEOUT_SECONDS = 60.0
FLOW_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
VARIATION_KINDS = frozenset(
    {
        "values",
        "boundary",
        "amount",
        "number_range",
        "sequence",
        "random_sample",
        "null",
        "type_confusion",
        "duplicate",
        "append",
        "recipient",
        "currency",
        "extra_fields",
        "card_sample",
        "bill_sample",
        "reference_sample",
        "pin_sample",
    }
)
VARIATION_KEYS = frozenset(
    {
        "field",
        "values",
        "kind",
        "control_value",
        "target",
        "count",
        "pattern",
        "min",
        "max",
        "step",
        "start",
    }
)
RULE_KINDS = frozenset(
    {
        "forbidden_transition",
        "forbidden_state",
        "forbidden_delta",
        "predictable_sequence",
        "expected_status",
        "forbidden_value",
    }
)
VARIATION_TARGETS = frozenset({"json", "query", "form", "headers", "path"})
_VAR_RE = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\}\}")
_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SEQUENCE_TOKEN_RE = re.compile(r"\{i(?::0?(\d*)d)?\}")
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|"
    r"session|pin|cvv|card[_-]?number|account[_-]?number|ssn)"
)


class FlowValidationError(ValueError):
    """The flow definition is malformed."""


class FlowUnsupportedError(FlowValidationError):
    """The flow is well-formed but uses a rule kind this engine cannot judge."""


class FlowScopeError(RuntimeError):
    """The flow targets a destination outside the authorized scope."""


class FlowApprovalError(RuntimeError):
    """A state-changing flow step has no recorded approval."""

    def __init__(self, reason: str, *, auditable: bool = True):
        super().__init__(reason)
        self.auditable = auditable


def _check_keys(data: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise FlowValidationError(f"{where}: unknown key(s) {', '.join(unknown)}")


def _require_text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise FlowValidationError(f"{where}: expected a non-empty string")
    return value.strip()


def _iter_templates(value: Any) -> set[str]:
    """Collect ``{{name}}`` placeholders from any JSON value."""
    if isinstance(value, str):
        return set(_VAR_RE.findall(value))
    if isinstance(value, dict):
        found: set[str] = set()
        for key, item in value.items():
            if isinstance(key, str):
                found.update(_VAR_RE.findall(key))
            found.update(_iter_templates(item))
        return found
    if isinstance(value, list):
        found = set()
        for item in value:
            found.update(_iter_templates(item))
        return found
    return set()


def _render_templates(value: Any, env: dict[str, Any], *, strict: bool = True) -> Any:
    """Render ``{{var}}`` and ``{{captured.x}}`` placeholders."""
    if isinstance(value, str):
        matches = list(_VAR_RE.finditer(value))
        if len(matches) == 1 and matches[0].span() == (0, len(value)):
            name = matches[0].group(1)
            if name in env:
                return env[name]
            if strict:
                raise FlowValidationError(f"unknown template variable {name!r}")
            return ""

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name in env:
                return str(env[name])
            if strict:
                raise FlowValidationError(f"unknown template variable {name!r}")
            return ""

        return _VAR_RE.sub(replace, value)
    if isinstance(value, dict):
        rendered: dict[Any, Any] = {}
        for key, item in value.items():
            rendered_key = _render_templates(key, env, strict=strict)
            if not isinstance(rendered_key, str):
                raise FlowValidationError("template keys must render to strings")
            rendered[rendered_key] = _render_templates(item, env, strict=strict)
        return rendered
    if isinstance(value, list):
        return [_render_templates(item, env, strict=strict) for item in value]
    return value


def _render_request(
    request: dict[str, Any], env: dict[str, Any], *, strict: bool = True
) -> dict[str, Any]:
    """Render a request and re-check its path after substitution."""
    rendered = _render_templates(copy.deepcopy(request), env, strict=strict)
    if isinstance(rendered, dict) and "path" in rendered:
        rendered["path"] = _require_relative_path(rendered["path"], "request.path")
    return rendered


def _build_env(flow: dict[str, Any]) -> dict[str, Any]:
    env: dict[str, Any] = {}
    for name, value in (flow.get("variables") or {}).items():
        env[str(name)] = value
        env[f"variables.{name}"] = value
    return env


def _validate_placeholders(
    value: Any, available: set[str], where: str
) -> None:
    for name in sorted(_iter_templates(value)):
        if name not in available:
            raise FlowValidationError(
                f"{where}: unknown template variable {name!r}; "
                "declare it in flow.variables or extract it in an earlier step"
            )


def _flow_sha256(flow: dict[str, Any]) -> str:
    """Canonical hash binding an approval to the exact flow definition."""
    canonical = json.dumps(flow, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _require_relative_path(value: Any, where: str) -> str:
    path = _require_text(value, where)
    if path.startswith(("http://", "https://", "//")) or not path.startswith("/"):
        raise FlowValidationError(f"{where}: must be a path relative to the flow target")
    if ".." in path.split("/"):
        raise FlowValidationError(f"{where}: path traversal is not allowed")
    return path


def _require_string_dict(value: Any, where: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise FlowValidationError(f"{where}: expected an object")
    normalized: dict[str, str] = {}
    for key, item in value.items():
        if not isinstance(key, str) or not key.strip():
            raise FlowValidationError(f"{where}: keys must be non-empty strings")
        if isinstance(item, bool) or not isinstance(item, (str, int, float)):
            raise FlowValidationError(f"{where}.{key}: expected a scalar value")
        normalized[key] = str(item)
    return normalized


def _check_number_caps(value: Any, limits: dict[str, int], where: str) -> None:
    """Reject any request number beyond the flow's generic numeric cap."""
    if isinstance(value, dict):
        for key, item in value.items():
            if (
                isinstance(item, (int, float))
                and not isinstance(item, bool)
                and abs(item) > limits["max_number"]
            ):
                raise FlowValidationError(
                    f"{where}.{key}: {item} exceeds max_number "
                    f"{limits['max_number']}"
                )
            _check_number_caps(item, limits, f"{where}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _check_number_caps(item, limits, f"{where}[{index}]")


def _validate_request(
    req: Any,
    where: str,
    *,
    allow_state_change: bool,
    limits: dict[str, int],
) -> str:
    if not isinstance(req, dict):
        raise FlowValidationError(f"{where}: expected an object")
    _check_keys(req, REQUEST_KEYS, where)
    method = _require_text(req.get("method"), f"{where}.method").upper()
    if method not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        raise FlowValidationError(f"{where}.method: unsupported {method!r}")
    if not allow_state_change and method not in SAFE_METHODS:
        raise FlowValidationError(f"{where}.method: control run must be read-only")
    _require_relative_path(req.get("path"), f"{where}.path")
    for key in ("json", "form", "query", "headers"):
        if key in req and not isinstance(req[key], dict):
            raise FlowValidationError(f"{where}.{key}: expected an object")
    if "headers" in req:
        _require_string_dict(req["headers"], f"{where}.headers")
    for key in ("json", "form", "query"):
        if key in req:
            _check_number_caps(req[key], limits, f"{where}.{key}")
    return method


def _validate_readback(
    readback: Any,
    *,
    where: str,
    identities: dict[str, Any],
    step_identity: str,
) -> None:
    if readback is None:
        return
    if not isinstance(readback, dict):
        raise FlowValidationError(f"{where}: expected an object")
    _check_keys(readback, READBACK_KEYS, where)
    method = _require_text(readback.get("method", "GET"), f"{where}.method").upper()
    if method not in SAFE_METHODS:
        raise FlowValidationError(f"{where}.method: read-back must use a safe HTTP method")
    _require_relative_path(readback.get("path"), f"{where}.path")
    if readback.get("identity", step_identity) not in identities:
        raise FlowValidationError(f"{where}.identity: unknown role")
    _require_text(readback.get("json_path"), f"{where}.json_path")


def _validate_rule(rule: Any, where: str) -> None:
    if rule is None:
        return
    if not isinstance(rule, dict):
        raise FlowValidationError(f"{where}: expected an object")
    _check_keys(
        rule,
        frozenset(
            {
                "kind",
                "accepted_statuses",
                "state_change_required",
                "forbidden_values",
                "forbidden_contains",
                "max_delta",
                "expected_status",
            }
        ),
        where,
    )
    kind = rule.get("kind")
    if kind not in RULE_KINDS:
        raise FlowUnsupportedError(f"{where}.kind: unsupported {kind!r}")
    if "expected_status" in rule:
        expected = rule["expected_status"]
        if isinstance(expected, int) and not isinstance(expected, bool):
            expected = [expected]
        if not isinstance(expected, list) or not expected or any(
            isinstance(item, bool) or not isinstance(item, int) or item < 100 or item > 599
            for item in expected
        ):
            raise FlowValidationError(f"{where}.expected_status: expected HTTP status code(s)")
    if kind == "expected_status" and "expected_status" not in rule:
        raise FlowValidationError(f"{where}.expected_status: required for expected_status")
    if "accepted_statuses" in rule:
        statuses = rule["accepted_statuses"]
        if not isinstance(statuses, list) or any(
            isinstance(item, bool) or not isinstance(item, int) or item < 100 or item > 599
            for item in statuses
        ):
            raise FlowValidationError(f"{where}.accepted_statuses: expected HTTP status codes")
    if "state_change_required" in rule and not isinstance(rule["state_change_required"], bool):
        raise FlowValidationError(f"{where}.state_change_required: expected a boolean")
    if "forbidden_values" in rule:
        values = rule["forbidden_values"]
        if not isinstance(values, list) or any(isinstance(v, (dict, list)) for v in values):
            raise FlowValidationError(f"{where}.forbidden_values: expected a list of scalars")
    if "forbidden_contains" in rule and not isinstance(rule["forbidden_contains"], str):
        raise FlowValidationError(f"{where}.forbidden_contains: expected a string")
    if "max_delta" in rule and (
        isinstance(rule["max_delta"], bool)
        or not isinstance(rule["max_delta"], (int, float))
        or rule["max_delta"] < 0
    ):
        raise FlowValidationError(f"{where}.max_delta: expected a non-negative number")
    if kind == "forbidden_delta" and "max_delta" not in rule:
        raise FlowValidationError(f"{where}.max_delta: required for forbidden_delta")
    if kind == "forbidden_value" and not rule.get("forbidden_values"):
        raise FlowValidationError(
            f"{where}.forbidden_values: required for forbidden_value"
        )


def _validate_variation(
    variation: Any, where: str, limits: dict[str, int]
) -> None:
    if variation is None:
        return
    if not isinstance(variation, dict):
        raise FlowValidationError(f"{where}: expected an object")
    _check_keys(variation, VARIATION_KEYS, where)
    kind = variation.get("kind")
    if kind is not None and kind not in VARIATION_KINDS:
        raise FlowUnsupportedError(f"{where}.kind: unsupported {kind!r}")
    target = str(variation.get("target") or "json").lower()
    if target not in VARIATION_TARGETS:
        raise FlowValidationError(
            f"{where}.target: expected one of {', '.join(sorted(VARIATION_TARGETS))}"
        )
    if "control_value" in variation:
        control = variation["control_value"]
        if isinstance(control, bool) or not isinstance(control, (int, float)):
            raise FlowValidationError(f"{where}.control_value: expected a number")
        if abs(control) > limits["max_number"]:
            raise FlowValidationError(
                f"{where}.control_value: exceeds max_number "
                f"{limits['max_number']}"
            )
    if target != "path" and kind != "extra_fields":
        _require_text(variation.get("field"), f"{where}.field")
    for key in ("count",):
        if key in variation:
            value = variation[key]
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise FlowValidationError(f"{where}.{key}: expected a positive integer")
    for key in ("min", "max", "step", "start"):
        if key in variation:
            value = variation[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise FlowValidationError(f"{where}.{key}: expected a number")
            if abs(value) > limits["max_number"]:
                raise FlowValidationError(
                    f"{where}.{key}: exceeds max_number {limits['max_number']}"
                )
    if (
        "min" in variation
        and "max" in variation
        and variation["min"] > variation["max"]
    ):
        raise FlowValidationError(f"{where}: min must not exceed max")
    if "pattern" in variation:
        pattern = variation["pattern"]
        if not isinstance(pattern, str) or not pattern.strip():
            raise FlowValidationError(f"{where}.pattern: expected a non-empty string")
        if not _SEQUENCE_TOKEN_RE.search(pattern):
            raise FlowValidationError(f"{where}.pattern: expected an {{i}} token")
        leftover = _SEQUENCE_TOKEN_RE.sub("", pattern)
        if "{" in leftover or "}" in leftover:
            raise FlowValidationError(f"{where}.pattern: only {{i}} or {{i:04d}} tokens are allowed")
    values = variation.get("values")
    if values is not None:
        if not isinstance(values, list):
            raise FlowValidationError(f"{where}.values: expected a list")
        for value in values:
            if kind in ("extra_fields", "append") and isinstance(value, (dict, list)):
                _check_number_caps(value, limits, f"{where}.values")
            elif isinstance(value, (dict, list, bool)) or not isinstance(
                value, (int, float, str, type(None))
            ):
                raise FlowValidationError(f"{where}.values: unsafe value")
            elif isinstance(value, (int, float)) and abs(value) > limits["max_number"]:
                raise FlowValidationError(
                    f"{where}.values: {value} exceeds max_number "
                    f"{limits['max_number']}"
                )
        if kind == "extra_fields" and any(
            not isinstance(value, dict) for value in values
        ):
            raise FlowValidationError(f"{where}.values: expected objects")
        if target == "path":
            for value in values:
                if not isinstance(value, str):
                    raise FlowValidationError(
                        f"{where}.values: path variation needs strings"
                    )
                _require_relative_path(value, f"{where}.values")
    elif kind is None:
        raise FlowValidationError(f"{where}: needs explicit values or a bounded kind")
    elif kind in ("values", "append"):
        raise FlowValidationError(f"{where}.values: required for {kind}")


def _validate_extract(extract: Any, where: str) -> None:
    if extract is None:
        return
    if not isinstance(extract, dict):
        raise FlowValidationError(f"{where}: expected an object of name -> spec")
    for name, spec in extract.items():
        if not isinstance(name, str) or not _VAR_NAME_RE.fullmatch(name):
            raise FlowValidationError(f"{where}.{name}: invalid capture name")
        if not isinstance(spec, str) or not spec.strip():
            raise FlowValidationError(f"{where}.{name}: expected a non-empty spec")
        spec = spec.strip()
        valid = spec == "status"
        for prefix in ("json.", "body.", "header."):
            if spec.startswith(prefix) and spec[len(prefix):].strip():
                valid = True
        if not valid:
            raise FlowValidationError(
                f"{where}.{name}: expected status, header.<name>, json.<path> or body.<path>"
            )


def validate_flow(flow: Any) -> dict[str, Any]:
    """Validate a flow definition and return normalized limits/identities."""
    if not isinstance(flow, dict):
        raise FlowValidationError("flow must be an object")
    _check_keys(flow, FLOW_KEYS, "flow")
    flow_id = _require_text(flow.get("id"), "flow.id")
    if not FLOW_ID_RE.fullmatch(flow_id):
        raise FlowValidationError(
            "flow.id: must match [A-Za-z0-9][A-Za-z0-9._-]{0,79}"
        )
    _require_text(flow.get("name"), "flow.name")
    if "domain" in flow:
        _require_text(flow.get("domain"), "flow.domain")
    if "tags" in flow:
        tags = flow["tags"]
        if not isinstance(tags, list) or any(
            not isinstance(tag, str) or not tag.strip() for tag in tags
        ):
            raise FlowValidationError("flow.tags: expected a list of non-empty strings")
    if flow.get("lab_only", True) is not True:
        raise FlowValidationError(
            "flow.lab_only must be true; external or production targets are refused"
        )
    identities = flow.get("identities")
    if not isinstance(identities, dict) or not identities:
        raise FlowValidationError("flow.identities: expected a role -> identity mapping")
    limits = dict(DEFAULT_LIMITS)
    raw_limits = flow.get("limits") or {}
    if not isinstance(raw_limits, dict):
        raise FlowValidationError("flow.limits must be an object")
    _check_keys(raw_limits, LIMIT_KEYS, "flow.limits")
    for key, value in raw_limits.items():
        if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
            raise FlowValidationError(f"flow.limits.{key}: expected a positive integer")
        if value > HARD_LIMITS[key]:
            raise FlowValidationError(
                f"flow.limits.{key}: {value} exceeds the hard cap {HARD_LIMITS[key]}"
            )
        limits[key] = value
    if "max_amount_cents" in raw_limits and "max_number" not in raw_limits:
        limits["max_number"] = limits["max_amount_cents"]
    variables = flow.get("variables") or {}
    if not isinstance(variables, dict):
        raise FlowValidationError("flow.variables: expected an object")
    for name, value in variables.items():
        if not isinstance(name, str) or not _VAR_NAME_RE.fullmatch(name):
            raise FlowValidationError(f"flow.variables.{name}: invalid variable name")
        if not isinstance(value, (dict, list, str, int, float, bool, type(None))):
            raise FlowValidationError(f"flow.variables.{name}: unsupported value")
        _check_number_caps(value, limits, f"flow.variables.{name}")
    variable_names = set(variables)
    base_env = variable_names | {f"variables.{name}" for name in variable_names}
    captured_available: set[str] = set()
    steps = flow.get("steps")
    if not isinstance(steps, list) or not steps:
        raise FlowValidationError("flow.steps: expected a non-empty list")
    if len(steps) > limits["max_attempts"] + 4:
        raise FlowValidationError("flow.steps exceeds the flow attempt budget")
    for index, step in enumerate(steps):
        where = f"flow.steps[{index}]"
        if not isinstance(step, dict):
            raise FlowValidationError(f"{where}: expected an object")
        _check_keys(step, STEP_KEYS, where)
        _require_text(step.get("name"), f"{where}.name")
        _validate_extract(step.get("extract"), f"{where}.extract")
        identity = _require_text(step.get("identity"), f"{where}.identity")
        if identity not in identities:
            raise FlowValidationError(f"{where}.identity: unknown identity role {identity!r}")
        _validate_request(
            step.get("request"),
            f"{where}.request",
            allow_state_change=True,
            limits=limits,
        )
        _validate_readback(
            step.get("readback"),
            where=f"{where}.readback",
            identities=identities,
            step_identity=identity,
        )
        _validate_variation(step.get("variation"), f"{where}.variation", limits)
        concurrency = step.get("concurrency")
        if concurrency is not None:
            if not isinstance(concurrency, int) or isinstance(concurrency, bool):
                raise FlowValidationError(f"{where}.concurrency: expected an integer")
            if concurrency < 1 or concurrency > limits["max_parallel"]:
                raise FlowValidationError(
                    f"{where}.concurrency: {concurrency} exceeds max_parallel "
                    f"{limits['max_parallel']}"
                )
        _validate_rule(step.get("rule"), f"{where}.rule")
        available = base_env | captured_available
        _validate_placeholders(step.get("request"), available, f"{where}.request")
        own = {f"captured.{name}" for name in (step.get("extract") or {})}
        _validate_placeholders(step.get("readback"), available | own, f"{where}.readback")
        captured_available |= own
    for key, allow_state_change in (("control", False), ("cleanup", True)):
        section = flow.get(key)
        if section is None:
            continue
        if isinstance(section, list):
            steps_value = section
        elif isinstance(section, dict):
            _check_keys(
                section,
                frozenset({"kind", "readback", "steps", "description", "identity"}),
                f"flow.{key}",
            )
            steps_value = section.get("steps") or []
            if not isinstance(steps_value, list):
                raise FlowValidationError(f"flow.{key}.steps: expected a list")
        else:
            raise FlowValidationError(f"flow.{key} must be an object or list")
        if len(steps_value) > 5:
            raise FlowValidationError(f"flow.{key}: at most 5 steps are allowed")
        for index, extra_step in enumerate(steps_value):
            where = f"flow.{key}[{index}]"
            if not isinstance(extra_step, dict):
                raise FlowValidationError(f"{where}: expected an object")
            _check_keys(extra_step, STEP_KEYS, where)
            identity = _require_text(extra_step.get("identity"), f"{where}.identity")
            if identity not in identities:
                raise FlowValidationError(f"{where}.identity: unknown identity role {identity!r}")
            _validate_request(
                extra_step.get("request"),
                f"{where}.request",
                allow_state_change=allow_state_change,
                limits=limits,
            )
            _validate_readback(
                extra_step.get("readback"),
                where=f"{where}.readback",
                identities=identities,
                step_identity=identity,
            )
            _validate_rule(extra_step.get("rule"), f"{where}.rule")
            available = base_env if key == "control" else base_env | captured_available
            _validate_placeholders(
                extra_step.get("request"), available, f"{where}.request"
            )
            _validate_placeholders(
                extra_step.get("readback"),
                available,
                f"{where}.readback",
            )
    _ = _require_text(flow.get("target", flow.get("target_base", "target")), "flow.target")
    return {"limits": limits, "identities": identities}


def resolve_flow_target(flow: dict[str, Any], target: str) -> str:
    base = (target or flow.get("target") or "").rstrip("/")
    if not base:
        raise FlowValidationError("a target base URL is required")
    return base


def _flow_url(base: str, path: str) -> str:
    if path.startswith(("http://", "https://", "//")):
        raise FlowValidationError("absolute flow paths are not allowed")
    return f"{base}/{path.lstrip('/')}"


def _allowed_targets_from_guard(guard) -> list[str] | None:
    if guard is None:
        return None
    targets = getattr(guard, "allowed_targets", None)
    if targets:
        return [str(target) for target in targets]
    return None


def _flow_runner(engagement_id: str, runner=None):
    if runner is not None:
        return runner
    from tools.tool_runner import ToolRunner

    return ToolRunner(engagement_id=engagement_id or None)


def _check_flow_target(
    runner, url: str, allowed_targets: list[str] | None, guard=None
) -> None:
    if guard is not None:
        try:
            guard.authorize(url)
        except Exception as exc:  # noqa: BLE001 - normalized to a scope refusal
            raise FlowScopeError(str(exc)) from exc
    reason = runner.authorize_http_request(url, allowed_targets=allowed_targets)
    if reason:
        raise FlowScopeError(reason)


def _flow_request(
    runner,
    allowed_targets: list[str] | None,
    method: str,
    url: str,
    *,
    session=None,
    guard=None,
    timeout: float = 8.0,
    allow_redirects: bool = False,
    **kwargs,
):
    _check_flow_target(runner, url, allowed_targets, guard=guard)
    import requests

    # Every flow request goes through the same shared target governor as agent
    # and tool traffic: an active pause is respected and each response is
    # classified, so a 429 observed by a flow also changes the shared strategy.
    limiter = None
    host = None
    route = None
    try:
        from urllib.parse import urlsplit as _urlsplit

        from runtime.rate_limiter import PER_HOST_LIMITER, extract_host

        limiter = PER_HOST_LIMITER
        host = extract_host(url)
        route = _urlsplit(url).path or None
        if host:
            limiter.acquire(host, route=route)
    except Exception:  # noqa: BLE001 - the governor must never break a flow
        limiter = None
    sender = session if session is not None else requests
    response = sender.request(
        method.upper(),
        url,
        timeout=timeout,
        allow_redirects=allow_redirects,
        **kwargs,
    )
    if limiter is not None and host:
        try:
            retry_after = None
            try:
                header = response.headers.get("Retry-After") if response.headers else None
            except Exception:  # noqa: BLE001
                header = None
            if header:
                try:
                    retry_after = float(str(header).strip())
                except (TypeError, ValueError):
                    retry_after = None
            limiter.classify_response(
                host,
                status_code=getattr(response, "status_code", None),
                route=route,
                retry_after=retry_after,
            )
        except Exception:  # noqa: BLE001 - classification is best effort
            pass
    return response


def _merge_headers(req: dict[str, Any], identity_headers: dict[str, str]) -> dict[str, str]:
    declared = req.get("headers") or {}
    return {
        **{str(key): str(value) for key, value in declared.items()},
        **dict(identity_headers or {}),
    }


def _send_flow_request(
    runner,
    allowed_targets: list[str] | None,
    method: str,
    url: str,
    *,
    session,
    guard,
    req: dict[str, Any],
    identity_headers: dict[str, str],
    body: Any = None,
):
    kwargs: dict[str, Any] = {
        "headers": _merge_headers(req, identity_headers),
        "timeout": 8,
    }
    if req.get("query") is not None:
        kwargs["params"] = req.get("query")
    if method.upper() not in SAFE_METHODS:
        if "form" in req:
            kwargs["data"] = req.get("form")
        elif body is not None:
            kwargs["json"] = body
    return _flow_request(
        runner,
        allowed_targets,
        method,
        url,
        session=session,
        guard=guard,
        **kwargs,
    )


def _redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): "[redacted]"
            if _SENSITIVE_KEY_RE.search(str(key))
            else _redact_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, str):
        return redact_evidence(value)
    return value


def _redact_state(record: dict[str, Any], json_path: str) -> dict[str, Any]:
    if not isinstance(record, dict):
        return record
    if not _SENSITIVE_KEY_RE.search(str(json_path or "")):
        return record
    redacted = dict(record)
    if "value" in redacted:
        redacted["value_sha256"] = evidence_digest(redacted.get("value"))
        redacted["value"] = "[redacted]"
    return redacted


def check_flow_scope(
    flow: dict[str, Any],
    *,
    target: str,
    guard=None,
    runner=None,
) -> str:
    """Validate a flow and its target scope without sending any request.

    Returns the resolved target base URL. Raises ``FlowValidationError`` for a
    malformed flow or ``FlowScopeError`` when the target is not authorized.
    """
    validate_flow(flow)
    base = resolve_flow_target(flow, target)
    resolved_runner = _flow_runner("", runner)
    allowed = _allowed_targets_from_guard(guard)
    if guard is None:
        allowed = [base]
    _check_flow_target(resolved_runner, base, allowed, guard=guard)
    return base


def approval_requirement(
    flow: dict[str, Any],
    *,
    target: str,
    engagement_id: str = "",
    approval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Report whether a flow needs approval and whether it is already approved."""
    validate_flow(flow)
    base = resolve_flow_target(flow, target)
    if not _state_changing(flow):
        return {
            "requires_approval": False,
            "satisfied": True,
            "approval": approval,
            "reason": "flow is read-only",
            "target": base,
        }
    resolved, error = _resolve_approval(flow, base, engagement_id, approval)
    return {
        "requires_approval": True,
        "satisfied": not error,
        "approval": resolved,
        "reason": error or "approval recorded",
        "target": base,
    }


def dry_run_flow(
    flow: dict[str, Any],
    *,
    target: str,
    guard=None,
    engagement_id: str = "",
    runner=None,
) -> dict[str, Any]:
    """Validate requests and scope without sending any state-changing call."""
    info = validate_flow(flow)
    base = resolve_flow_target(flow, target)
    explicit_targets = _allowed_targets_from_guard(guard)
    if guard is None and not engagement_id:
        explicit_targets = [base]
    runner = _flow_runner(engagement_id, runner)
    env = _build_env(flow)
    plan: list[dict[str, Any]] = []
    requests_planned = 0
    for step in flow["steps"]:
        req = _render_request(step["request"], env, strict=False)
        url = _flow_url(base, req["path"])
        try:
            _check_flow_target(runner, url, explicit_targets, guard=guard)
        except Exception as exc:  # noqa: BLE001
            raise FlowScopeError(f"step {step['name']!r} is out of scope: {exc}") from exc
        requests_planned += 1
        readback = step.get("readback")
        if readback:
            rb_path = _require_relative_path(
                _render_templates(readback["path"], env, strict=False),
                "readback.path",
            )
            rb_url = _flow_url(base, rb_path)
            try:
                _check_flow_target(runner, rb_url, explicit_targets, guard=guard)
            except Exception as exc:  # noqa: BLE001
                raise FlowScopeError(
                    f"step {step['name']!r} read-back is out of scope: {exc}"
                ) from exc
            requests_planned += 2
        plan.append(
            {
                "step": step["name"],
                "identity": step["identity"],
                "method": req["method"].upper(),
                "url": url,
                "state_changing": req["method"].upper() not in SAFE_METHODS,
                "send": False,
            }
        )
    if requests_planned > info["limits"]["max_requests"] * 3:
        raise FlowValidationError("dry run exceeds the flow request budget")
    return {
        "flow_id": flow["id"],
        "dry_run": True,
        "target": base,
        "limits": info["limits"],
        "plan": plan,
        "requests_sent": 0,
    }


# ── Approval and lab policy (W3.4) ──────────────────────────────────────


def _flows_dir(engagement_id: str) -> Path:
    from tools import run_engagement

    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in engagement_id)
    return run_engagement.data_dir() / "engagements" / safe / "flows"


def approve_flow(
    engagement_id: str,
    flow_id: str | dict[str, Any],
    *,
    approved_by: str,
    target: str,
    reason: str = "",
    flow: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if not (approved_by or "").strip():
        raise ValueError("an approval must record who approved it")
    if isinstance(flow_id, dict):
        flow = flow_id
        flow_id = str(flow.get("id") or "")
    if flow is None:
        raise ValueError(
            "approve_flow requires the exact flow definition so the approval is bound to it"
        )
    validate_flow(flow)
    flow_id = str(flow.get("id") or flow_id)
    directory = _flows_dir(engagement_id)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "approvals.json"
    try:
        approvals = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(approvals, list):
            approvals = []
    except (OSError, json.JSONDecodeError):
        approvals = []
    approval = {
        "flow_id": flow_id,
        "flow_sha256": _flow_sha256(flow),
        "target": target,
        "approved_by": approved_by.strip(),
        "approved_at": datetime.now(UTC).isoformat(),
        "reason": reason,
    }
    approvals.append(approval)
    _write_json_atomic(path, approvals)
    return approval


def _write_json_atomic(path: Path, data: Any) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def load_flow_approvals(engagement_id: str) -> list[dict[str, Any]]:
    path = _flows_dir(engagement_id) / "approvals.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def consume_flow_approval(
    engagement_id: str, approval: dict[str, Any] | None
) -> bool:
    """Retire one recorded approval after the flow has executed.

    An approval authorises one execution of one exact flow definition on one
    target. Removing it after use means a later assessment scan cannot
    re-execute the state-changing flow without a new operator approval.
    """
    if not engagement_id or not isinstance(approval, dict):
        return False
    recorded = load_flow_approvals(engagement_id)
    wanted = {
        "flow_id": str(approval.get("flow_id") or ""),
        "flow_sha256": str(approval.get("flow_sha256") or ""),
        "target": _normalize_target(str(approval.get("target") or "")),
        "approved_by": str(approval.get("approved_by") or "").strip(),
        "approved_at": str(approval.get("approved_at") or ""),
    }
    kept: list[dict[str, Any]] = []
    removed = False
    for item in recorded:
        if isinstance(item, dict) and not removed and all(
            (
                str(item.get("flow_id") or "") == wanted["flow_id"],
                str(item.get("flow_sha256") or "") == wanted["flow_sha256"],
                _normalize_target(str(item.get("target") or "")) == wanted["target"],
                str(item.get("approved_by") or "").strip() == wanted["approved_by"],
                str(item.get("approved_at") or "") == wanted["approved_at"],
            )
        ):
            removed = True
            continue
        kept.append(item)
    if removed:
        _write_json_atomic(_flows_dir(engagement_id) / "approvals.json", kept)
    return removed


def lab_targets_path(engagement_id: str) -> Path:
    return _flows_dir(engagement_id) / "lab-targets.json"


def approve_lab_target(
    engagement_id: str, target: str, *, approved_by: str, reason: str = ""
) -> dict[str, Any]:
    """Record explicit operator approval for a disposable lab target."""
    if not (approved_by or "").strip():
        raise ValueError("lab target approval must record who approved it")
    directory = _flows_dir(engagement_id)
    directory.mkdir(parents=True, exist_ok=True)
    path = lab_targets_path(engagement_id)
    try:
        records = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(records, list):
            records = []
    except (OSError, json.JSONDecodeError):
        records = []
    record = {
        "target": target.rstrip("/"),
        "approved_by": approved_by.strip(),
        "approved_at": datetime.now(UTC).isoformat(),
        "reason": reason,
    }
    records = [
        item
        for item in records
        if not (
            isinstance(item, dict)
            and str(item.get("target") or "").rstrip("/") == record["target"]
        )
    ]
    records.append(record)
    _write_json_atomic(path, records)
    return record


def load_lab_targets(engagement_id: str) -> list[dict[str, Any]]:
    try:
        records = json.loads(lab_targets_path(engagement_id).read_text(encoding="utf-8"))
        return records if isinstance(records, list) else []
    except (OSError, json.JSONDecodeError):
        return []


def _normalize_target(value: str) -> str:
    parsed = urlsplit((value or "").strip())
    if not parsed.scheme or not parsed.netloc:
        return (value or "").rstrip("/").lower()
    path = parsed.path.rstrip("/")
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}"


def _is_lab_target(
    target: str,
    extra_lab_targets: list[str] | None = None,
) -> bool:
    """A lab target is approved explicitly, never inferred from a private IP."""
    wanted = _normalize_target(target)
    if not wanted:
        return False
    candidates = list(extra_lab_targets or [])
    return any(candidate and _normalize_target(candidate) == wanted for candidate in candidates)


def is_approved_lab_target(
    target: str,
    *,
    engagement_id: str = "",
    lab_targets: list[str] | None = None,
) -> bool:
    """True only when the target is an explicitly approved lab target."""
    approved = [str(item or "") for item in (lab_targets or [])]
    if engagement_id:
        approved.extend(
            str(item.get("target") or "")
            for item in load_lab_targets(engagement_id)
            if isinstance(item, dict)
            and str(item.get("approved_by") or "").strip()
        )
    return _is_lab_target(target, approved)


def _state_changing(flow: dict[str, Any]) -> bool:
    steps = list(flow["steps"])
    cleanup = flow.get("cleanup")
    if isinstance(cleanup, list):
        steps.extend(cleanup)
    elif isinstance(cleanup, dict):
        steps.extend(cleanup.get("steps") or [])
    for step in steps:
        if step["request"]["method"].upper() not in SAFE_METHODS:
            return True
        readback = step.get("readback") or {}
        if str(readback.get("method") or "GET").upper() not in SAFE_METHODS:
            return True
    return False


def _resolve_approval(
    flow: dict[str, Any],
    target: str,
    engagement_id: str,
    approval: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str]:
    """Resolve a supplied or recorded operator approval; never invent one."""
    wanted_sha = _flow_sha256(flow)
    if engagement_id:
        recorded = load_flow_approvals(engagement_id)
        same_flow = [
            item
            for item in recorded
            if isinstance(item, dict)
            and str(item.get("flow_id") or "") == flow["id"]
            and _normalize_target(str(item.get("target") or "")) == _normalize_target(target)
            and str(item.get("approved_by") or "").strip()
            and not item.get("consumed_at")
        ]
        matching = [
            item
            for item in same_flow
            if str(item.get("flow_sha256") or "") == wanted_sha
        ]
        if approval is None:
            if matching:
                return matching[-1], ""
            if same_flow:
                return None, (
                    "approval is not bound to this flow definition; record a new "
                    "approval for the current flow before execution"
                )
            return None, (
                "state-changing flow requires recorded operator approval for this flow "
                "and target before execution"
            )
        approver = str(approval.get("approved_by") or "").strip()
        if not approver:
            return None, "approval record has no approver"
        for item in reversed(matching):
            if str(item.get("approved_by") or "").strip() == approver:
                return item, ""
        if same_flow:
            return None, (
                "approval is not bound to this flow definition; record a new "
                "approval for the current flow before execution"
            )
        return None, (
            "approval is not recorded for this engagement, flow and target; "
            "use approve_flow() so who approved it is persisted"
        )
    if approval is None:
        return None, (
            "state-changing flow requires recorded operator approval before execution"
        )
    if not str(approval.get("approved_by") or "").strip():
        return None, "approval record has no approver"
    recorded_sha = str(approval.get("flow_sha256") or "")
    if recorded_sha and recorded_sha != wanted_sha:
        return None, "approval is not bound to this flow definition"
    return dict(approval), ""


def resolve_flow_identities(
    flow: dict[str, Any],
    identities: dict[str, Any] | None,
    engagement_id: str,
) -> dict[str, dict[str, str]]:
    """Resolve role headers from the engagement's identity-scoped sessions.

    A role that was not explicitly supplied with headers must resolve to an
    authenticated session in the engagement store. Missing or expired sessions
    raise so the flow blocks instead of running anonymously.
    """
    from agent.auth_sessions import (
        AuthExpiredError,
        AuthSessionError,
        get_engagement_sessions,
    )

    supplied = identities or {}
    resolved: dict[str, dict[str, str]] = {}
    store = get_engagement_sessions(engagement_id) if engagement_id else None
    for role, configured_identity in (flow.get("identities") or {}).items():
        if role in supplied:
            value = supplied.get(role)
            if isinstance(value, dict):
                resolved[role] = dict(value)
                continue
            if isinstance(value, str) and value.strip():
                if store is None:
                    raise AuthSessionError(
                        "unknown-identity",
                        f"no engagement session store for identity {value!r}",
                    )
                resolved[role] = store.headers_for(engagement_id, value.strip())
                continue
        if store is not None:
            found = False
            for candidate in (configured_identity, role):
                if not isinstance(candidate, str) or not candidate.strip():
                    continue
                try:
                    resolved[role] = store.headers_for(engagement_id, candidate.strip())
                    found = True
                    break
                except AuthExpiredError:
                    raise
                except AuthSessionError:
                    continue
            if found:
                continue
        raise AuthSessionError(
            "unknown-identity",
            f"no authenticated session resolved for flow role {role!r}",
        )
    return resolved


def _optional_steps(section: Any) -> list[dict[str, Any]]:
    if isinstance(section, list):
        return [step for step in section if isinstance(step, dict)]
    if isinstance(section, dict):
        return [step for step in (section.get("steps") or []) if isinstance(step, dict)]
    return []


def _read_value(payload: Any, json_path: str) -> Any:
    current = payload
    for part in str(json_path).split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            raise KeyError(json_path)
    return current


def _extract_captures(
    resp, extract: dict[str, Any] | None
) -> tuple[dict[str, Any], dict[str, str]]:
    """Capture values from a response according to ``step.extract``."""
    captured: dict[str, Any] = {}
    errors: dict[str, str] = {}
    for name, spec in (extract or {}).items():
        spec = str(spec).strip()
        try:
            if spec == "status":
                captured[name] = resp.status_code
            elif spec.startswith("header."):
                header = spec.split(".", 1)[1]
                value = resp.headers.get(header)
                if value is None:
                    raise KeyError(spec)
                captured[name] = value
            else:
                prefix = "json." if spec.startswith("json.") else "body."
                payload = json_body(resp)
                if payload is None:
                    raise KeyError(spec)
                captured[name] = _read_value(payload, spec[len(prefix):])
        except (KeyError, ValueError, FlowValidationError) as exc:
            errors[str(name)] = type(exc).__name__
    return captured, errors


def read_state(
    *,
    client,
    guard=None,
    base: str,
    readback: dict[str, Any],
    identities: dict[str, dict[str, str]],
    identity: str,
    runner=None,
    allowed_targets: list[str] | None = None,
    env: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read application state via a declared read-back request."""
    if not readback:
        return {"readable": False, "reason": "no read-back declared"}
    try:
        path = _render_templates(readback["path"], env or {})
        path = _require_relative_path(path, "readback.path")
        json_path = _render_templates(readback["json_path"], env or {})
    except FlowValidationError as exc:
        return {"readable": False, "reason": f"read-back template error: {exc}"}
    url = _flow_url(base, str(path))
    headers = identities.get(readback.get("identity", identity), {})
    runner = runner or _flow_runner("", None)
    if allowed_targets is None:
        allowed_targets = _allowed_targets_from_guard(guard)
    try:
        resp = _flow_request(
            runner,
            allowed_targets,
            readback.get("method", "GET").upper(),
            url,
            session=client,
            guard=guard,
            headers=headers,
            timeout=8,
        )
    except Exception as exc:  # noqa: BLE001
        return {"readable": False, "reason": f"read-back failed: {type(exc).__name__}"}
    if resp.status_code != 200:
        return {
            "readable": False,
            "reason": f"read-back returned {resp.status_code}",
            "response": response_snapshot(resp, include_body=False),
        }
    payload = json_body(resp)
    if payload is None:
        return {"readable": False, "reason": "read-back was not JSON"}
    try:
        value = _read_value(payload, str(json_path))
    except KeyError:
        return {"readable": False, "reason": f"json path {str(json_path)!r} missing"}
    return {
        "readable": True,
        "value": value,
        "status_code": resp.status_code,
        "response": response_snapshot(resp, max_chars=400),
    }


def _variation_base(variation: dict[str, Any]) -> int:
    control = variation.get("control_value", 100)
    return abs(int(control if control is not None else 100))


def _variation_count(variation: dict[str, Any], cap: int) -> int:
    return max(1, min(int(variation.get("count", cap) or cap), cap))


def _gen_values(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return list(v.get("values") or [])


def _gen_boundary(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    base = _variation_base(v)
    return [-base, 0, min(999_999, limits["max_number"])]


def _gen_number_range(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    low = int(v.get("min", 0))
    high = int(v.get("max", min(999_999, limits["max_number"])))
    step = abs(int(v.get("step", 1) or 1))
    if high < low:
        raise FlowValidationError("variation number_range: min must not exceed max")
    count = _variation_count(v, cap)
    values: list[int] = []
    current = low
    while len(values) < count and current <= high:
        values.append(current)
        current += step
    return values


def _format_sequence(pattern: str, index: int) -> str:
    def replace(match: re.Match[str]) -> str:
        width = match.group(1)
        return str(index).zfill(int(width)) if width else str(index)

    return _SEQUENCE_TOKEN_RE.sub(replace, pattern)


def _gen_sequence(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    pattern = str(v.get("pattern") or "ITEM-{i:04d}")
    start = int(v.get("start", 1))
    count = _variation_count(v, cap)
    return [_format_sequence(pattern, start + i) for i in range(count)]


def _gen_random_sample(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    import random

    low = int(v.get("min", 0))
    high = int(v.get("max", min(999_999, limits["max_number"])))
    if high < low:
        raise FlowValidationError("variation random_sample: min must not exceed max")
    count = _variation_count(v, cap)
    # A fixed seed keeps runs repeatable while still sampling arbitrary values.
    rng = random.Random(f"argus-flow-variation:{low}:{high}")
    return [rng.randint(low, high) for _ in range(count)]


def _gen_null(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return [None]


def _gen_type_confusion(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return [None, "", 0, [], {}, True]


def _gen_duplicate(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    control = v.get("control_value")
    if control is None:
        control = v.get("values", [1])[0] if v.get("values") else 1
    count = min(max(2, int(v.get("count", 2) or 2)), cap)
    return [control] * count


def _gen_append(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return list(v.get("values") or [])


def _gen_recipient(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return ["nonexistent-recipient", "other-user"]


def _gen_currency(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return ["EUR", "USD"]


def _gen_extra_fields(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return [{"role": "admin"}, {"is_admin": True}, {"credit_limit": 999999}]


def _gen_card_sample(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return [f"400000000000{i:04d}" for i in range(1, cap + 1)]


def _gen_bill_sample(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return [f"BILL-REF-{i:04d}" for i in range(1, cap + 1)]


def _gen_reference_sample(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    return [f"REF-{i:04d}" for i in range(1, cap + 1)]


def _gen_pin_sample(v: dict[str, Any], limits: dict[str, int], cap: int) -> list[Any]:
    # Bounded sample of the 3-digit keyspace; never brute-force it.
    return [f"{i:03d}" for i in range(cap)]


#: Data-driven generator registry. Banking names stay as aliases so existing
#: templates keep working; new templates pick generic generators instead.
VARIATION_GENERATORS: dict[str, Callable[..., list[Any]]] = {
    "values": _gen_values,
    "boundary": _gen_boundary,
    "amount": _gen_boundary,
    "number_range": _gen_number_range,
    "sequence": _gen_sequence,
    "random_sample": _gen_random_sample,
    "null": _gen_null,
    "type_confusion": _gen_type_confusion,
    "duplicate": _gen_duplicate,
    "append": _gen_append,
    "recipient": _gen_recipient,
    "currency": _gen_currency,
    "extra_fields": _gen_extra_fields,
    "card_sample": _gen_card_sample,
    "bill_sample": _gen_bill_sample,
    "reference_sample": _gen_reference_sample,
    "pin_sample": _gen_pin_sample,
}


@dataclass
class VariationController:
    max_attempts: int = 6

    def expand(self, variation: dict[str, Any], limits: dict[str, int]) -> list[Any]:
        if "values" in variation:
            values = list(variation["values"])
        else:
            kind = str(variation.get("kind") or "boundary")
            sample_cap = max(
                1,
                min(
                    int(limits.get("max_samples", 6)),
                    limits["max_attempts"],
                    self.max_attempts,
                    10,
                ),
            )
            generator = VARIATION_GENERATORS.get(kind)
            values = generator(variation, limits, sample_cap) if generator else []
        bounded = values[: max(1, min(limits["max_attempts"], self.max_attempts))]
        for value in bounded:
            if (
                isinstance(value, (int, float))
                and not isinstance(value, bool)
                and abs(int(value)) > limits["max_number"]
            ):
                raise FlowValidationError(
                    f"variation value {value} exceeds max_number {limits['max_number']}"
                )
        return bounded


def _set_path(container: Any, path: str, value: Any) -> None:
    """Set a dotted/bracketed path, e.g. ``items[0].quantity``."""
    parts = re.findall(r"[^.\[\]]+", str(path))
    if not parts:
        raise FlowValidationError(f"invalid variation field {path!r}")
    current: Any = container
    for index, part in enumerate(parts[:-1]):
        if isinstance(current, list):
            if not part.isdigit():
                raise FlowValidationError(f"invalid list index in {path!r}")
            position = int(part)
            while len(current) <= position:
                current.append({})
            current = current[position]
            continue
        if not isinstance(current, dict):
            raise FlowValidationError(f"cannot descend into {path!r}")
        if part not in current:
            current[part] = [] if parts[index + 1].isdigit() else {}
        current = current[part]
    last = parts[-1]
    if isinstance(current, list):
        if not last.isdigit():
            raise FlowValidationError(f"invalid list index in {path!r}")
        position = int(last)
        while len(current) <= position:
            current.append(None)
        current[position] = value
    elif isinstance(current, dict):
        current[last] = value
    else:
        raise FlowValidationError(f"cannot set {path!r} on a scalar")


def _append_path(container: Any, path: str, value: Any) -> None:
    """Append a value to the list at a dotted/bracketed path."""
    parts = re.findall(r"[^.\[\]]+", str(path))
    if not parts:
        raise FlowValidationError(f"invalid variation field {path!r}")
    current: Any = container
    for index, part in enumerate(parts[:-1]):
        if isinstance(current, list):
            if not part.isdigit():
                raise FlowValidationError(f"invalid list index in {path!r}")
            position = int(part)
            while len(current) <= position:
                current.append({})
            current = current[position]
            continue
        if not isinstance(current, dict):
            raise FlowValidationError(f"cannot descend into {path!r}")
        if part not in current:
            current[part] = [] if parts[index + 1].isdigit() else {}
        current = current[part]
    last = parts[-1]
    if isinstance(current, list):
        if not last.isdigit():
            raise FlowValidationError(f"invalid list index in {path!r}")
        position = int(last)
        while len(current) <= position:
            current.append(None)
        existing = current[position]
        if existing is None:
            current[position] = [copy.deepcopy(value)]
        elif isinstance(existing, list):
            existing.append(copy.deepcopy(value))
        else:
            raise FlowValidationError(f"{path!r} is not a list")
    elif isinstance(current, dict):
        existing = current.get(last)
        if existing is None:
            current[last] = [copy.deepcopy(value)]
        elif isinstance(existing, list):
            existing.append(copy.deepcopy(value))
        else:
            raise FlowValidationError(f"{path!r} is not a list")
    else:
        raise FlowValidationError(f"cannot append at {path!r}")


def _apply_variation(
    req: dict[str, Any], variation: dict[str, Any] | None, value: Any
) -> dict[str, Any]:
    """Apply one variation value to the request part it targets."""
    if not variation:
        return req
    kind = variation.get("kind")
    target = str(variation.get("target") or "json").lower()
    if target == "path":
        if not isinstance(value, str) or not value.strip():
            raise FlowValidationError("path variation needs a non-empty string path")
        req["path"] = _require_relative_path(value, "variation.path")
        return req
    section = copy.deepcopy(req.get(target) or {})
    if kind == "append":
        field = variation.get("field")
        if not field:
            raise FlowValidationError("append variation needs a field")
        _append_path(section, field, value)
    elif isinstance(value, dict) and not variation.get("field"):
        if not isinstance(section, dict):
            raise FlowValidationError(f"variation target {target!r} is not an object")
        section.update(copy.deepcopy(value))
    else:
        field = variation.get("field")
        if not field:
            raise FlowValidationError("variation needs a field for this value")
        _set_path(section, field, copy.deepcopy(value))
    req[target] = section
    return req


def run_concurrent(
    fn: Callable[[int], Any], count: int, *, max_parallel: int
) -> dict[str, Any]:
    """Run *count* duplicates started together, bounded by max_parallel."""
    import threading

    if count < 1 or count > max_parallel:
        raise FlowValidationError(f"concurrency {count} exceeds max_parallel {max_parallel}")
    barrier = threading.Barrier(count)
    results: list[Any] = []
    errors: list[str] = []

    def worker(index: int):
        try:
            barrier.wait(timeout=5)
        except Exception as exc:  # noqa: BLE001 - barrier failure is inconclusive
            errors.append(f"barrier: {type(exc).__name__}")
            return None
        try:
            return fn(index)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")
            return None

    with ThreadPoolExecutor(max_workers=count) as pool:
        futures = [pool.submit(worker, i) for i in range(count)]
        for future in futures:
            results.append(future.result())
    return {"count": count, "results": results, "errors": errors, "inconclusive": bool(errors)}


def _is_predictable_pair(previous: Any, current: Any) -> bool:
    if previous is None or current is None:
        return False
    if previous == current:
        return True
    a = re.search(r"(\d+)$", str(previous))
    b = re.search(r"(\d+)$", str(current))
    if not a or not b:
        return False
    try:
        return abs(int(a.group(1)) - int(b.group(1))) <= 1
    except ValueError:
        return False


def _decide_step(
    step: dict[str, Any],
    *,
    status: int,
    before: dict[str, Any],
    after: dict[str, Any],
    prior_value: Any = None,
) -> tuple[str, bool]:
    """Return (decision, finding_worthy) from state comparison."""
    rule = step.get("rule") or {}
    if not rule:
        return "observed", False
    kind = rule.get("kind")
    if kind == "expected_status":
        expected = rule.get("expected_status")
        if isinstance(expected, int) and not isinstance(expected, bool):
            expected = [expected]
        if status in (expected or []):
            return "expected_status", False
        return "violation", True
    before_readable = bool(before.get("readable"))
    after_readable = bool(after.get("readable"))
    if kind in ("forbidden_transition", "forbidden_delta", "predictable_sequence"):
        if not before_readable or not after_readable:
            return "inconclusive", False
    elif not after_readable:
        return "inconclusive", False
    changed = (
        before.get("value") != after.get("value")
        if before_readable and after_readable
        else None
    )
    accepted = rule.get("accepted_statuses") or [200, 201, 202, 204]
    is_accepted = status in accepted
    if kind == "forbidden_transition":
        if is_accepted and changed and rule.get("state_change_required", True):
            return "violation", True
        if is_accepted and not changed:
            return "no_state_change", False
        return "rejected_or_safe", False
    if kind == "forbidden_state":
        if not is_accepted:
            return "rejected_or_safe", False
        value = after.get("value")
        forbidden_values = rule.get("forbidden_values") or []
        contains = str(rule.get("forbidden_contains") or "")
        matched_value = any(value == item for item in forbidden_values) or bool(
            contains and contains in str(value)
        )
        if matched_value or (rule.get("state_change_required") and changed):
            return "violation", True
        return "observed", False
    if kind == "forbidden_delta":
        if not is_accepted:
            return "rejected_or_safe", False
        try:
            delta = abs(float(after["value"]) - float(before["value"]))
        except (TypeError, ValueError):
            return "inconclusive", False
        if delta > float(rule.get("max_delta", 0)):
            return "violation", True
        return "no_state_change" if delta == 0 else "observed", False
    if kind == "forbidden_value":
        if not is_accepted:
            return "rejected_or_safe", False
        value = after.get("value")
        forbidden_values = rule.get("forbidden_values") or []
        if any(value == item for item in forbidden_values):
            return "violation", True
        return "observed", False
    if kind == "predictable_sequence":
        if not is_accepted:
            return "rejected_or_safe", False
        if prior_value is None:
            return "observed", False
        if _is_predictable_pair(prior_value, after.get("value")):
            return "violation", True
        return "observed", False
    return "observed", False


def run_flow(
    flow: dict[str, Any],
    *,
    target: str,
    identities: dict[str, dict[str, str]],
    guard=None,
    client=None,
    engagement_id: str = "",
    approval: dict[str, Any] | None = None,
    dry_run: bool = False,
    lab_targets: list[str] | None = None,
    persist_evidence: bool = True,
    evidence_dir: Path | None = None,
    runner=None,
    verification_repo=None,
) -> dict[str, Any]:
    """Execute a validated flow under approval, lab policy and hard caps."""
    try:
        info = validate_flow(flow)
    except FlowUnsupportedError as exc:
        return _finalize_flow_result(
            {
                "flow_id": flow.get("id", "") if isinstance(flow, dict) else "",
                "engagement_id": engagement_id,
                "target": target,
                "unsupported": True,
                "blocked_reason": str(exc),
                "findings": [],
                "steps": [],
                "requests_made": 0,
                "regression_item_id": flow.get("regression_item_id") if isinstance(flow, dict) else None,
            },
            str(target or ""),
            engagement_id,
            verification_repo,
        )
    limits = info["limits"]
    base = resolve_flow_target(flow, target)
    explicit_targets = _allowed_targets_from_guard(guard)
    if guard is None and not engagement_id:
        explicit_targets = [base]
    runner = _flow_runner(engagement_id, runner)
    if dry_run:
        return dry_run_flow(
            flow,
            target=base,
            guard=guard,
            engagement_id=engagement_id,
            runner=runner,
        )

    result: dict[str, Any] = {
        "flow_id": flow["id"],
        "engagement_id": engagement_id,
        "target": base,
        "limits": limits,
        "approved": False,
        "approval": None,
        "lab_target": False,
        "requests_made": 0,
        "steps": [],
        "findings": [],
        "evidence_refs": [],
        "blocked_reason": "",
        "inconclusive": False,
        "regression_item_id": flow.get("regression_item_id"),
        "control_run": {},
        "cleanup": {"executed": False, "steps": []},
        "sampling": [],
    }
    state_changing = _state_changing(flow)
    resolved_approval = approval
    if state_changing:
        resolved_approval, approval_error = _resolve_approval(
            flow, base, engagement_id, approval
        )
        if approval_error:
            result["blocked_reason"] = approval_error
            return _finalize_flow_result(
                result, base, engagement_id, verification_repo
            )
        result["approved"] = True
        result["approval"] = resolved_approval

    stored_lab_records = load_lab_targets(engagement_id) if engagement_id else []
    stored_lab_targets = [
        str(item.get("target") or "")
        for item in stored_lab_records
        if isinstance(item, dict) and str(item.get("approved_by") or "").strip()
    ]
    is_lab = _is_lab_target(base, [*list(lab_targets or []), *stored_lab_targets])
    result["lab_target"] = is_lab
    if not is_lab:
        result["blocked_reason"] = (
            "flow is lab-only and the target is not an explicitly approved lab target"
        )
        return _finalize_flow_result(result, base, engagement_id, verification_repo)
    try:
        resolved_identities = resolve_flow_identities(flow, identities, engagement_id)
    except Exception as exc:  # noqa: BLE001 - missing stored identity blocks flow
        result["blocked_reason"] = (
            f"identity sessions could not be resolved from the engagement store: {exc}"
        )
        return _finalize_flow_result(result, base, engagement_id, verification_repo)
    identities = resolved_identities
    env = _build_env(flow)
    session = client
    max_requests = limits["max_requests"]
    deadline = time.monotonic() + TOTAL_TIMEOUT_SECONDS
    attempts = 0
    variation_ctl = VariationController(max_attempts=limits["max_attempts"])
    evidence_bundle: dict[str, Any] = {
        "flow_id": flow["id"],
        "engagement_id": engagement_id,
        "target": base,
        "approval": result["approval"],
        "limits": limits,
        "control_run": {},
        "steps": [],
        "cleanup": [],
    }

    # Control run: execute declared read-only control steps, or capture an
    # explicit pre-operation baseline read-back for template flows.
    control_config = flow.get("control") or {}
    control_steps = _optional_steps(control_config)
    control_run: dict[str, Any] = {
        "kind": (control_config.get("kind") if isinstance(control_config, dict) else "") or "read-only baseline",
        "executed": True,
        "steps": [],
        "baseline_readable": False,
    }
    for control_step in control_steps[:5]:
        try:
            req = _render_request(control_step["request"], env)
        except FlowValidationError as exc:
            result["blocked_reason"] = f"control step template error: {exc}"
            control_run["executed"] = False
            break
        method = req["method"].upper()
        url = _flow_url(base, req["path"])
        if result["requests_made"] + 1 > max_requests:
            result["capped"] = True
            control_run["executed"] = False
            control_run["reason"] = "request cap reached before control run"
            break
        if time.monotonic() > deadline:
            result["capped"] = True
            control_run["executed"] = False
            control_run["reason"] = "flow time budget exhausted before control run"
            break
        try:
            resp = _send_flow_request(
                runner,
                explicit_targets,
                method,
                url,
                session=session,
                guard=guard,
                req=req,
                identity_headers=identities.get(control_step["identity"], {}),
                body=req.get("json") if method != "GET" else None,
            )
            result["requests_made"] += 1
            control_run["steps"].append(
                {
                    "step": control_step.get("name", "control"),
                    "identity": control_step["identity"],
                    "method": method,
                    "url": url,
                    "status_code": resp.status_code,
                    "response": _redact_value(response_snapshot(resp, max_chars=250)),
                }
            )
        except FlowScopeError as exc:
            result["blocked_reason"] = f"control step is out of scope: {exc}"
            control_run["executed"] = False
            break
        except Exception as exc:  # noqa: BLE001
            control_run["executed"] = False
            control_run["steps"].append(
                {
                    "step": control_step.get("name", "control"),
                    "status": "error",
                    "reason": type(exc).__name__,
                }
            )
            break
    first_readback = next(
        (step.get("readback") for step in flow["steps"] if step.get("readback")), None
    )
    first_identity = next(
        (step.get("identity") for step in flow["steps"] if step.get("readback")), ""
    )
    if (
        first_readback
        and not result["blocked_reason"]
        and result["requests_made"] + 1 <= max_requests
    ):
        baseline = read_state(
            client=session,
            guard=guard,
            base=base,
            readback=first_readback,
            identities=identities,
            identity=first_identity,
            runner=runner,
            allowed_targets=explicit_targets,
            env=env,
        )
        result["requests_made"] += 1
        control_run["baseline"] = _redact_state(
            baseline, str(first_readback.get("json_path") or "")
        )
        control_run["baseline_readable"] = bool(baseline.get("readable"))
    result["control_run"] = control_run
    evidence_bundle["control_run"] = control_run

    for step in flow["steps"]:
        variant_values: list[Any] = [None]
        if step.get("variation"):
            variant_values = variation_ctl.expand(step["variation"], limits)
            result["sampling"].append(
                {
                    "step": step["name"],
                    "kind": step["variation"].get("kind", "explicit"),
                    "count": len(variant_values),
                    "max_samples": limits.get("max_samples"),
                }
            )
        for value in variant_values:
            if attempts >= limits["max_attempts"]:
                result["capped"] = True
                break
            attempts += 1
            if result["requests_made"] >= max_requests:
                result["capped"] = True
                break
            try:
                req = _render_request(step["request"], env)
                req = _apply_variation(req, step.get("variation"), value)
            except FlowValidationError as exc:
                result["inconclusive"] = True
                result["steps"].append(
                    {
                        "step": step["name"],
                        "variant": value,
                        "status": "error",
                        "reason": f"template error: {exc}",
                    }
                )
                continue
            body = req.get("json")
            method = req["method"].upper()
            url = _flow_url(base, req["path"])
            if result["requests_made"] >= max_requests:
                result["capped"] = True
                break
            _check_flow_target(runner, url, explicit_targets)
            before = read_state(
                client=session, guard=guard, base=base,
                readback=step.get("readback") or {},
                identities=identities, identity=step["identity"],
                runner=runner, allowed_targets=explicit_targets,
                env=env,
            ) if step.get("readback") else {"readable": False, "reason": "no read-back declared"}
            if step.get("readback"):
                result["requests_made"] += 1
            headers = identities.get(step["identity"], {})
            try:
                if step.get("concurrency"):
                    def send_one(_index: int):
                        return _send_flow_request(
                            runner,
                            explicit_targets,
                            method,
                            url,
                            session=session,
                            guard=guard,
                            req=req,
                            identity_headers=headers,
                            body=body,
                        )
                    if result["requests_made"] + step["concurrency"] > max_requests:
                        result["capped"] = True
                        break
                    concurrent_result = run_concurrent(
                        send_one, step["concurrency"], max_parallel=limits["max_parallel"]
                    )
                    result["requests_made"] += step["concurrency"]
                    resps = [r for r in concurrent_result["results"] if r is not None]
                    if concurrent_result["inconclusive"] or not resps:
                        result["inconclusive"] = True
                        result["steps"].append(
                            {
                                "step": step["name"],
                                "variant": value,
                                "status": "inconclusive",
                                "reason": "concurrent execution failed",
                                "errors": concurrent_result["errors"],
                            }
                        )
                        continue
                    resp = resps[-1]
                    concurrency_evidence = {
                        "count": concurrent_result["count"],
                        "statuses": [r.status_code for r in resps],
                        "errors": concurrent_result["errors"],
                    }
                else:
                    resp = _send_flow_request(
                        runner,
                        explicit_targets,
                        method,
                        url,
                        session=session,
                        guard=guard,
                        req=req,
                        identity_headers=headers,
                        body=body,
                    )
                    result["requests_made"] += 1
                    concurrency_evidence = None
            except FlowScopeError:
                raise
            except Exception as exc:  # noqa: BLE001
                result["inconclusive"] = True
                result["steps"].append(
                    {
                        "step": step["name"],
                        "variant": value,
                        "status": "inconclusive",
                        "reason": f"request failed: {type(exc).__name__}",
                    }
                )
                continue
            step_captures: dict[str, Any] = {}
            extract_errors: dict[str, str] = {}
            if step.get("extract"):
                step_captures, extract_errors = _extract_captures(
                    resp, step.get("extract")
                )
                for capture_name, captured_value in step_captures.items():
                    env[f"captured.{capture_name}"] = captured_value
            after = read_state(
                client=session, guard=guard, base=base,
                readback=step.get("readback") or {},
                identities=identities, identity=step["identity"],
                runner=runner, allowed_targets=explicit_targets,
                env=env,
            ) if step.get("readback") else {"readable": False, "reason": "no read-back declared"}
            if step.get("readback"):
                result["requests_made"] += 1
            decision, worthy = _decide_step(
                step, status=resp.status_code, before=before, after=after
            )
            if decision == "inconclusive":
                result["inconclusive"] = True
            step_record = {
                "step": step["name"],
                "identity": step["identity"],
                "method": method,
                "url": url,
                "variant": value,
                "status_code": resp.status_code,
                "state_before": before,
                "state_after": after,
                "state_changed": (
                    before.get("value") != after.get("value")
                    if before.get("readable") and after.get("readable")
                    else None
                ),
                "decision": decision,
                "concurrency": concurrency_evidence,
                "captured": _redact_value(step_captures),
                "extract_errors": extract_errors,
                "request": {
                    "method": method,
                    "url": url,
                    "body": body,
                    "json_sha256": evidence_digest(body),
                },
                "response": response_snapshot(resp, max_chars=400),
            }
            result["steps"].append(step_record)
            evidence_bundle["steps"].append(step_record)
            if worthy:
                evidence = {
                    "flow_id": flow["id"],
                    "step": step["name"],
                    "variant": value,
                    "status_code": resp.status_code,
                    "state_before": before.get("value"),
                    "state_after": after.get("value"),
                    "request": step_record["request"],
                    "response": step_record["response"],
                    "control": (flow.get("control") or {}),
                    "control_run": control_run,
                    "limits": limits,
                    "approval": result["approval"],
                }
                ref = evidence_digest(evidence)
                result["evidence_refs"].append(ref)
                result["findings"].append(
                    {
                        "type": "BUSINESS_FLOW_ABUSE",
                        "title": f"Business rule violated by {flow['id']} step {step['name']}",
                        "severity": "HIGH",
                        "endpoint": url,
                        "confidence": 0.9,
                        "evidence": evidence,
                        "evidence_ref": ref,
                    }
                )
    cleanup_steps = _optional_steps(flow.get("cleanup"))
    cleanup_result: dict[str, Any] = {
        "executed": bool(cleanup_steps),
        "steps": [],
    }
    for cleanup_step in cleanup_steps[:5]:
        if result["requests_made"] >= max_requests:
            cleanup_result["capped"] = True
            result["capped"] = True
            break
        try:
            req = _render_request(cleanup_step["request"], env)
        except FlowValidationError as exc:
            cleanup_result["steps"].append(
                {
                    "step": cleanup_step.get("name", "cleanup"),
                    "status": "error",
                    "reason": f"template error: {exc}",
                }
            )
            continue
        method = req["method"].upper()
        url = _flow_url(base, req["path"])
        try:
            _check_flow_target(runner, url, explicit_targets)
            resp = _send_flow_request(
                runner,
                explicit_targets,
                method,
                url,
                session=session,
                guard=guard,
                req=req,
                identity_headers=identities.get(cleanup_step["identity"], {}),
                body=req.get("json") if method != "GET" else None,
            )
            result["requests_made"] += 1
            cleanup_result["steps"].append(
                {
                    "step": cleanup_step.get("name", "cleanup"),
                    "identity": cleanup_step["identity"],
                    "method": method,
                    "url": url,
                    "status_code": resp.status_code,
                    "response": response_snapshot(resp, max_chars=200),
                }
            )
        except FlowScopeError:
            raise
        except Exception as exc:  # noqa: BLE001
            cleanup_result["steps"].append(
                {
                    "step": cleanup_step.get("name", "cleanup"),
                    "status": "error",
                    "reason": type(exc).__name__,
                }
            )
    result["cleanup"] = cleanup_result
    evidence_bundle["cleanup"] = cleanup_result["steps"]

    if result["requests_made"] > max_requests or attempts >= limits["max_attempts"]:
        result["capped"] = True

    # Evidence artifact with hashes supports the regression record.
    if persist_evidence and engagement_id:
        directory = Path(evidence_dir) if evidence_dir else _flows_dir(engagement_id) / "evidence"
        directory.mkdir(parents=True, exist_ok=True)
        artifact = directory / f"{flow['id']}-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}.json"
        artifact.write_text(
            json.dumps(evidence_bundle, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        result["evidence_file"] = str(artifact)
        import hashlib

        result["evidence_sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
    return _finalize_flow_result(result, base, engagement_id, verification_repo)


def verify_flow_result(result: dict[str, Any]) -> Verdict:
    """Turn a flow run into the business-flow contract verdict."""
    if result.get("unsupported"):
        return Verdict(
            supported=False,
            completed=True,
            reproduced=None,
            reason=str(result.get("blocked_reason") or "flow is unsupported"),
            evidence={"unsupported": True, "flow_id": result.get("flow_id", "")},
        )
    if result.get("blocked_reason"):
        return Verdict(
            supported=False,
            completed=True,
            blocked=True,
            reproduced=None,
            reason=str(result["blocked_reason"]),
            evidence={"blocked_reason": result["blocked_reason"]},
        )
    if result.get("findings"):
        return Verdict(
            reproduced=True,
            completed=True,
            reason=str(result["findings"][0]["title"]),
            evidence={
                "steps": result.get("steps", []),
                "approval": result.get("approval"),
                "limits": result.get("limits"),
                "control_run": result.get("control_run", {}),
                "cleanup": result.get("cleanup", {}),
                "sampling": result.get("sampling", []),
            },
            evidence_refs=list(result.get("evidence_refs", [])),
            control_refs=["state-readback", "control-run"],
            findings=result["findings"],
        )
    if result.get("inconclusive"):
        return Verdict(
            reproduced=None,
            completed=True,
            inconclusive=True,
            reason="flow state could not be read back or a concurrent step failed",
            evidence={"steps": result.get("steps", [])},
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason="no forbidden state transition was observed",
        evidence={
            "steps": result.get("steps", []),
            "approval": result.get("approval"),
            "limits": result.get("limits"),
            "control_run": result.get("control_run", {}),
            "cleanup": result.get("cleanup", {}),
            "sampling": result.get("sampling", []),
        },
        control_refs=["state-readback", "control-run"],
    )


def _finalize_flow_result(
    result: dict[str, Any],
    base: str,
    engagement_id: str,
    verification_repo,
) -> dict[str, Any]:
    if engagement_id:
        _attach_flow_findings(result, base, engagement_id)
        _record_flow_verdict(result, base, engagement_id, verification_repo)
        if (
            result.get("approved")
            and int(result.get("requests_made") or 0) > 0
        ):
            consume_flow_approval(engagement_id, result.get("approval"))
    return result


def _attach_flow_findings(
    result: dict[str, Any], base: str, engagement_id: str
) -> None:
    findings = result.get("findings") or []
    if not findings:
        return
    try:
        from tools import run_engagement

        attachment = run_engagement.attach_run(
            engagement_id, "business_flow", base, findings
        )
        result["attachment"] = attachment
        finding_ids = [str(item) for item in attachment.get("finding_ids") or []]
        result["finding_ids"] = finding_ids
        if len(finding_ids) == len(findings):
            for finding, finding_id in zip(findings, finding_ids, strict=False):
                if finding_id:
                    finding["finding_id"] = finding_id
    except Exception as exc:  # noqa: BLE001 - attachment is reported, not hidden
        result["attachment_error"] = f"{type(exc).__name__}: {exc}"


def _record_flow_verdict(
    result: dict[str, Any],
    base: str,
    engagement_id: str,
    verification_repo,
) -> None:
    repo = verification_repo
    owns_repo = False
    if repo is None:
        if (
            not os.environ.get("DATABASE_URL")
            or os.environ.get("ARGUS_LOCAL_MODE", "").lower() in ("1", "true")
        ):
            result["verification_skipped"] = "no verification repository configured"
            return
        try:
            from database.repositories.verification_repository import (
                VerificationRepository,
            )

            repo = VerificationRepository()
            owns_repo = True
        except Exception as exc:  # noqa: BLE001
            result["verification_error"] = f"{type(exc).__name__}: {exc}"
            return
    try:
        from security_verification.common import record_verification
        from tools.verification.contracts import contract_by_id

        contract = contract_by_id("business-flow-abuse")
        if contract is None:
            result["verification_error"] = "business-flow-abuse contract missing"
            return
        verdict = verify_flow_result(result)
        findings = result.get("findings") or []
        finding_ids = [str(item) for item in result.get("finding_ids") or []]
        if not finding_ids and findings:
            finding_ids = [str(item.get("finding_id") or "") for item in findings]
        if not finding_ids:
            finding_ids = [""]
        rows: list[Any] = []
        for index, finding_id in enumerate(finding_ids):
            row = record_verification(
                repo,
                engagement_id=engagement_id,
                finding_id=finding_id,
                contract=contract,
                verdict=verdict,
                target=base,
            )
            rows.append(row)
            if row and index < len(findings):
                findings[index]["verification_id"] = str(row)
        result["verification_rows"] = rows
        result["verification_recorded"] = any(row is not None for row in rows)
    except Exception as exc:  # noqa: BLE001 - persistence failure is visible
        result["verification_error"] = f"{type(exc).__name__}: {exc}"
    finally:
        if owns_repo:
            close = getattr(repo, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 - close failure is non-fatal
                    pass


def flow_result_to_regression_record(
    result: dict[str, Any],
    *,
    verifier: str = "security_verification.flows.verify_flow_result",
    contract_id: str = "business-flow-abuse",
) -> dict[str, Any]:
    """Convert a flow result into an ARGUS-REGRESSION record."""
    verdict = verify_flow_result(result)
    evidence_hashes = []
    if result.get("evidence_file"):
        evidence_hashes.append(
            {"path": result["evidence_file"], "sha256": result.get("evidence_sha256", "")}
        )
    first_finding = (result.get("findings") or [{}])[0]
    if verdict.reproduced is True:
        status = "verified"
        verifier_result = "reproduced"
    elif verdict.inconclusive:
        status = "inconclusive"
        verifier_result = "inconclusive"
    elif result.get("blocked_reason"):
        status = "not_assessable"
        verifier_result = "blocked"
    else:
        status = "missed"
        verifier_result = "not_reproduced"
    return {
        "item_id": result.get("regression_item_id") or result.get("flow_id"),
        "engagement_id": result.get("engagement_id"),
        "tool_execution_id": f"flow:{result.get('flow_id')}",
        "endpoint": first_finding.get("endpoint") or result.get("target"),
        "identity": "flow",
        "scope_decision": "allowed" if not result.get("blocked_reason") else "denied",
        "request_response_refs": {
            "request": json.dumps({"flow": result.get("flow_id")}),
            "response": json.dumps({"steps": len(result.get("steps", []))}),
        },
        "evidence_hashes": evidence_hashes,
        "verification_contract": contract_id if verifier_result == "reproduced" else None,
        "verifier_result": verifier_result,
        "verifier": verifier if verifier_result == "reproduced" else None,
        "controls": ["state-readback"] if verifier_result == "reproduced" else None,
        "finding_refs": (
            [f"flow:{result.get('flow_id')}:{result.get('regression_item_id')}"]
            if verdict.reproduced
            else []
        ),
        "claimed_coverage_status": status,
        "coverage_status": status,
    }
