"""Approved execution profiles and deterministic profile selection.

The agent describes its objective and capabilities; it never picks a profile,
a privilege level or an executable. Selection is a fixed lookup from requested
capabilities to one of a small set of profiles that ship with the worker.
Requests that need isolation the backend cannot enforce are rejected instead of
being silently downgraded.
"""

from __future__ import annotations

import importlib.util
from collections.abc import Mapping

from .contracts import (
    ContractError,
    ExecutionProfile,
    ExecutionRequest,
    NetworkPolicy,
    PolicyViolation,
)

#: Capability tokens that ask for isolation this backend cannot provide.
#: ``target_only_network`` / ``egress_isolation`` are deliberately absent: the
#: backend now enforces them when the host offers sandbox-exec or seccomp, and
#: the manager checks the *reported* capability before running. On a host where
#: enforcement is unavailable the request is refused by that capability check,
#: not accepted and downgraded.
UNSUPPORTED_ISOLATION_CAPABILITIES = frozenset(
    {
        "container",
        "container_isolation",
        "filesystem_isolation",
        "vm_isolation",
        "kernel_isolation",
    }
)

#: Requested capabilities that select each network-capable profile, most
#: capable first. The order is the determinism: a request naming both
#: ``web_assessment`` and ``http`` gets ``web-assessment`` every time.
_PROFILE_TRIGGERS: tuple[tuple[str, frozenset[str]], ...] = (
    (
        "web-assessment",
        frozenset(
            {
                "web",
                "web_assessment",
                "web_testing",
                "exploitation",
                "browser",
                "browser_automation",
            }
        ),
    ),
    (
        "http-testing",
        frozenset({"http", "http_testing", "network", "api_testing", "api"}),
    ),
    (
        "static-analysis",
        frozenset({"static_analysis", "static_analysis_of_source", "sast", "source_review"}),
    ),
)


def available_dependencies() -> dict[str, bool]:
    """Probe optional preinstalled libraries without importing them."""
    return {
        name: importlib.util.find_spec(name) is not None
        for name in ("requests", "bs4", "lxml", "yaml")
    }


def default_profiles() -> dict[str, ExecutionProfile]:
    """The approved profile registry.

    Only interpreters/libraries already present on the worker are listed.
    There is deliberately no package installation capability in this
    milestone: ``dependencies`` is descriptive, not a resolver instruction.
    """
    deps = available_dependencies()
    python_deps = ["stdlib"]
    if deps.get("requests"):
        python_deps.append("requests")
    web_deps = list(python_deps)
    for optional in ("bs4", "lxml"):
        if deps.get(optional):
            web_deps.append(optional)

    return {
        "python-basic": ExecutionProfile(
            profile_id="python-basic",
            runtime="python3",
            approved_executables=("python3",),
            env_allowlist=("LANG", "LC_ALL"),
            network_policy=NetworkPolicy.NONE,
            timeout_limit=120,
            output_limit_bytes=256 * 1024,
            memory_limit_mb=256,
            cpu_seconds=60,
            max_processes=32,
            dependencies=tuple(python_deps),
            description="Local Python computation with no target access.",
        ),
        "http-testing": ExecutionProfile(
            profile_id="http-testing",
            runtime="python3",
            approved_executables=("python3",),
            env_allowlist=("LANG", "LC_ALL"),
            # Static URLs are always validated; when the host can confine
            # egress, every runtime connection is additionally brokered.
            network_policy=NetworkPolicy.TARGET_ONLY_STATIC,
            timeout_limit=300,
            output_limit_bytes=512 * 1024,
            memory_limit_mb=512,
            cpu_seconds=180,
            max_processes=48,
            dependencies=tuple(python_deps),
            description="HTTP requests to authorized targets only.",
        ),
        "static-analysis": ExecutionProfile(
            profile_id="static-analysis",
            runtime="python3",
            approved_executables=("python3",),
            env_allowlist=("LANG", "LC_ALL"),
            network_policy=NetworkPolicy.NONE,
            timeout_limit=300,
            output_limit_bytes=1024 * 1024,
            memory_limit_mb=512,
            cpu_seconds=240,
            max_processes=64,
            dependencies=(
                *python_deps,
                *(("yaml",) if deps.get("yaml") else ()),
            ),
            description="Source and artifact inspection with no target access.",
        ),
        "web-assessment": ExecutionProfile(
            profile_id="web-assessment",
            runtime="python3",
            approved_executables=("python3",),
            env_allowlist=("LANG", "LC_ALL"),
            # Static URLs are always validated; when the host can confine
            # egress, every runtime connection is additionally brokered.
            network_policy=NetworkPolicy.TARGET_ONLY_STATIC,
            timeout_limit=600,
            output_limit_bytes=1024 * 1024,
            memory_limit_mb=768,
            cpu_seconds=300,
            max_processes=64,
            dependencies=tuple(web_deps),
            description="Web assessment scripts against authorized targets.",
        ),
    }


class ProfileSelector:
    """Select an approved profile from a request's declared capabilities."""

    def __init__(self, profiles: Mapping[str, ExecutionProfile] | None = None):
        self._profiles = dict(profiles or default_profiles())
        if not self._profiles:
            raise ContractError("at least one execution profile must be registered")

    @property
    def profiles(self) -> dict[str, ExecutionProfile]:
        return dict(self._profiles)

    def get(self, profile_id: str) -> ExecutionProfile:
        try:
            return self._profiles[profile_id]
        except KeyError as exc:
            raise PolicyViolation(f"unknown execution profile: {profile_id!r}") from exc

    def select(self, request: ExecutionRequest) -> ExecutionProfile:
        """Return the profile for *request*, or raise ``PolicyViolation``."""
        capabilities = set(request.requested_capabilities)
        unsupported = capabilities & UNSUPPORTED_ISOLATION_CAPABILITIES
        if unsupported:
            raise PolicyViolation(
                "requested isolation is not provided by the restricted subprocess "
                f"backend: {', '.join(sorted(unsupported))}"
            )
        for profile_id, triggers in _PROFILE_TRIGGERS:
            if capabilities & triggers:
                return self.get(profile_id)
        return self.get("python-basic")
