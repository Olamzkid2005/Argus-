"""Pure delegation policy decisions.

Keeping these checks in one side-effect-free module separates *what a child is
allowed to inherit* from execution (runtime) and persistence (store). The
authority calls these helpers inside its transaction so every delegation path
shares exactly one policy implementation.
"""

from __future__ import annotations

import fnmatch
from typing import Any


def tool_allowed(tool: str, tools: list[str]) -> bool:
    """Whether a tool is inside an explicit authorization grant.

    ``["*"]`` means unrestricted; an empty grant means no tools are
    authorized (fail closed).
    """
    if not tools:
        return False
    allowed = {str(item).lower() for item in tools if str(item).strip()}
    if "*" in allowed:
        return True
    lowered = str(tool or "").lower()
    if not lowered:
        return False
    if lowered in allowed:
        return True
    return any(
        fnmatch.fnmatch(lowered, pattern)
        for pattern in allowed
        if "*" in pattern or "?" in pattern
    )


def scope_covered(child_scope: list[str], parent_scope: list[str]) -> bool:
    """A child may only narrow its parent scope, never widen it.

    An empty child scope means inherit. An empty parent scope means the parent
    placed no explicit narrowing of its own; the engagement's own scope
    authority remains the outer boundary, so a child may still declare a
    narrower explicit scope. (Real roots are created without a scope and rely on
    that engagement gate, so denying here would reject every narrowing child.)
    """
    if not child_scope:
        return True
    if not parent_scope:
        return True
    for target in child_scope:
        lowered = target.lower()
        if not any(
            fnmatch.fnmatch(lowered, str(allowed).lower())
            or lowered == str(allowed).lower()
            for allowed in parent_scope
        ):
            return False
    return True


def target_covered(
    child_target: str, parent_target: str, parent_scope: list[str]
) -> bool:
    """Whether a child may act on a different explicit target than its parent.

    A child may only move to a different target when the parent carries an
    explicit scope that covers it. When the parent has no explicit scope — the
    common case, since roots inherit the engagement's scope authority — defer to
    that outer engagement gate instead of denying every differing target (which
    would reject legitimate same-engagement sub-target delegation).
    """
    if not child_target or not parent_target or child_target == parent_target:
        return True
    if not parent_scope:
        return True
    lowered = str(child_target).lower()
    return any(
        fnmatch.fnmatch(lowered, str(allowed).lower())
        or lowered == str(allowed).lower()
        for allowed in parent_scope
    )


def tools_covered(child_tools: list[str], parent_tools: list[str]) -> bool:
    """A child may only narrow its parent's tool grant, never widen it.

    An empty child request means "inherit the parent's grant", not "allow
    everything". An empty parent grant authorizes no tools, so any non-empty
    child request fails closed.
    """
    if not child_tools:
        return True
    if not parent_tools:
        return False
    allowed = {tool.lower() for tool in parent_tools}
    if "*" in allowed:
        return True
    for tool in child_tools:
        lowered = tool.lower()
        if lowered in allowed:
            continue
        if any(
            fnmatch.fnmatch(lowered, pattern)
            for pattern in allowed
            if "*" in pattern or "?" in pattern
        ):
            continue
        return False
    return True


def budget_violation(
    requested: dict[str, Any],
    parent_remaining: dict[str, Any],
    parent_budget: dict[str, Any],
) -> tuple[str, str] | None:
    """Return ``(reason, message)`` when a child budget request is invalid.

    A child may not invent budget dimensions its parent does not have, request
    a non-numeric or negative value, or consume more than the parent's
    remaining allowance.
    """
    if not requested:
        return None
    for key, value in requested.items():
        if key not in parent_remaining:
            if parent_budget and key not in parent_budget:
                return (
                    "budget_escape",
                    f"resource budget {key} is not part of the parent's budget",
                )
            if parent_budget and key in parent_budget and key not in parent_remaining:
                return (
                    "budget_exhausted",
                    f"resource budget {key} is exhausted on the parent",
                )
        try:
            requested_val = float(value)
            remaining_val = float(parent_remaining.get(key, 0))
        except (TypeError, ValueError):
            return ("invalid_budget", f"resource budget {key} must be numeric")
        if requested_val < 0:
            return ("invalid_budget", f"resource budget {key} cannot be negative")
        if key in parent_remaining and requested_val > remaining_val:
            return (
                "budget_exhausted",
                f"requested {key}={requested_val} exceeds parent's "
                f"remaining budget {remaining_val}",
            )
    return None
