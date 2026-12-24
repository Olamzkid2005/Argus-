"""Capability-based tool eligibility for Blitz objectives.

The Phase 8 YAML registry is the single source of capability declarations, and
the Phase 9 capability mappings connect capabilities to taxonomy objectives.
This module does not restate either: it reads them and answers, for one
delegated objective:

1. which tools are registered,
2. which are operationally available (in the phase catalogue),
3. which are eligible for the objective's capabilities,
4. which the agent selected,
5. which actually executed or failed, and
6. which relevant tools were skipped, and why.

Discoveries reconsider relevance (for example an authentication endpoint makes
authentication/JWT/session capabilities relevant) without automatically
running every tool.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

#: Recon/helper capabilities that support almost any investigative objective.
#: They are still restricted to the phase catalogue, so a phase never exposes
#: every registered tool.
BASE_HELPER_CAPABILITIES: frozenset[str] = frozenset(
    {
        "http_probe",
        "web_recon",
        "content_discovery",
        "technology_detection",
    }
)

#: Deterministic capability relevance triggered by discovered facts.
DISCOVERY_CAPABILITY_TRIGGERS: dict[str, tuple[str, ...]] = {
    "auth_endpoint": (
        "auth_detection",
        "jwt_analysis",
        "session_hijack_attempt",
        "finding_verification",
    ),
    "auth_behaviour": (
        "auth_detection",
        "session_hijack_attempt",
        "finding_verification",
    ),
    "jwt_token": ("jwt_analysis", "finding_verification"),
    "api_endpoint": ("api_probing", "api_docs_analysis", "finding_verification"),
    "api_spec": ("api_probing", "api_docs_analysis"),
    "graphql": ("graphql_assessment", "finding_verification"),
    "parameter": (
        "sqli_detection",
        "xss_detection",
        "ssrf_check",
        "command_injection",
        "finding_verification",
    ),
    "technology": ("technology_detection", "vulnerability_scanning"),
    "new_service": ("port_scanning", "technology_detection"),
    "secret": ("secret_detection", "finding_verification"),
    "upload": ("finding_verification",),
    # An observed access-control barrier activates the existing tools that
    # inspect identity, HTTP, API description, TLS and verification evidence.
    "access_control_boundary": (
        "api_probing",
        "api_docs_analysis",
        "auth_detection",
        "jwt_analysis",
        "session_hijack_attempt",
        "technology_detection",
        "vulnerability_scanning",
        "browser_verification",
        "finding_verification",
        "security_analysis",
    ),
}

_ACCESS_CONTROL_OBJECTIVE_PATTERN = re.compile(
    r"\b(?:access[-_ ]control|access boundary|authorization boundary|"
    r"authorisation boundary|identity lifecycle|security model|"
    r"enrol(?:l)?ment|enrol(?:l)?ed|peer identity|peer header|"
    r"permission check|trust boundary|unrecognised identity|unrecognized identity)"
    r"|\b(?:enrol|enroll)\b",
    re.IGNORECASE,
)

#: Objective text markers mapped to discovery kinds. Objective-specific
#: eligibility narrows the phase capability set; it never widens it beyond the
#: phase's declared capabilities or reconsidered discoveries.
_OBJECTIVE_KIND_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "auth_endpoint",
        re.compile(
            r"\b(?:auth|authentication|authorization|login|signin|sign-in|"
            r"jwt|token|session|oauth|sso|credential|credentials)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "api_endpoint",
        re.compile(
            r"\b(?:api|apis|rest|swagger|openapi|route|routes)\b",
            re.IGNORECASE,
        ),
    ),
    ("graphql", re.compile(r"\bgraphql\b", re.IGNORECASE)),
    (
        "parameter",
        re.compile(
            r"\b(?:parameter|parameters|input|query|payload|inject|injection|"
            r"sqli|xss|ssrf|template)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secret",
        re.compile(
            r"\b(?:secret|secrets|credential|credentials|api[ _]key)\b",
            re.IGNORECASE,
        ),
    ),
    ("upload", re.compile(r"\bupload(?:s|ing)?\b", re.IGNORECASE)),
    (
        "technology",
        re.compile(
            r"\b(?:technology|technologies|fingerprint|version)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "new_service",
        re.compile(
            r"\b(?:service|services|port|ports|host|hosts|subdomain|subdomains)\b",
            re.IGNORECASE,
        ),
    ),
    ("access_control_boundary", _ACCESS_CONTROL_OBJECTIVE_PATTERN),
)
_VERIFICATION_OBJECTIVE_PATTERN = re.compile(
    r"\b(?:verify|verification|confirm|reproduce|reproduc\w*|exploit|validate)\b",
    re.IGNORECASE,
)

_AUTH_MARKERS = (
    "/login",
    "/signin",
    "/sign-in",
    "/auth",
    "/oauth",
    "/token",
    "/sso",
    "/session",
    "authorization",
    "bearer",
    "jwt",
)
_ACCESS_CONTROL_MARKERS = (
    "access_control",
    "access-control",
    "access control",
    "peer_not_identified",
    "peer_not_enrolled",
    "enrolment",
    "enrollment",
    "enrolled",
    "peer identity",
    "peer-identity",
    "x-estate-peer",
    "trust boundary",
    "identity boundary",
    "permission_denied",
    "access_denied",
    "authentication_required",
    "x-peer",
)
_API_MARKERS = ("/api/", "/api", "/graphql", "/v1/", "/v2/", "swagger", "openapi")
_SECRET_MARKERS = ("api_key", "apikey", "secret", "password", "token=", "aws_")
_UPLOAD_MARKERS = ("/upload", "multipart", "file")


def _tool_capabilities_from_registry(names: set[str]) -> dict[str, tuple[str, ...]]:
    try:
        from security_coverage.capabilities import load_tool_registry

        registry = load_tool_registry()
    except Exception:  # noqa: BLE001 - capability data may be unavailable offline
        return {}
    return {
        name: tuple(tool.capabilities)
        for name, tool in registry.tools.items()
        if name in names
    }


def _registered_tool_names() -> set[str]:
    names: set[str] = set()
    try:
        from security_coverage.capabilities import load_tool_registry

        names.update(load_tool_registry().tools)
    except Exception:  # noqa: BLE001
        pass
    try:
        from tool_definitions import TOOLS

        names.update(TOOLS)
    except Exception:  # noqa: BLE001
        pass
    return names


def _available_from_registry(name: str) -> bool | None:
    try:
        from security_coverage.capabilities import default_availability

        return default_availability(name)
    except Exception:  # noqa: BLE001
        return None


@dataclass
class ToolEligibility:
    """Explicit tool availability and relevance for one objective."""

    phase: str = ""
    capabilities: tuple[str, ...] = ()
    relevant_capabilities: tuple[str, ...] = ()
    registered_tools: list[str] = field(default_factory=list)
    available_tools: list[str] = field(default_factory=list)
    eligible_tools: list[str] = field(default_factory=list)
    skipped_tools: list[dict[str, str]] = field(default_factory=list)
    missing_tools: list[dict[str, str]] = field(default_factory=list)
    tool_capabilities: dict[str, list[str]] = field(default_factory=dict)
    basis: str = ""
    objective: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "objective": self.objective,
            "capabilities": list(self.capabilities),
            "relevant_capabilities": list(self.relevant_capabilities),
            "registered_tools": list(self.registered_tools),
            "available_tools": list(self.available_tools),
            "eligible_tools": list(self.eligible_tools),
            "skipped_tools": [dict(item) for item in self.skipped_tools],
            "missing_tools": [dict(item) for item in self.missing_tools],
            "tool_capabilities": {
                name: list(caps) for name, caps in self.tool_capabilities.items()
            },
            "basis": self.basis,
        }


class ToolSelector:
    """Builds and updates eligibility from the existing capability registry."""

    def __init__(
        self,
        catalogue: dict[str, dict[str, Any]],
        capabilities: tuple[str, ...] | list[str] = (),
        *,
        phase: str = "",
    ) -> None:
        self.catalogue = dict(catalogue)
        self.phase = phase
        self.capabilities = tuple(
            sorted({str(cap) for cap in capabilities if str(cap).strip()})
        )
        available = sorted(self.catalogue)
        registered = _registered_tool_names() | set(available)
        capability_map = _tool_capabilities_from_registry(
            set(available) | registered
        )
        self.registered_tools = sorted(registered)
        self.capability_map = capability_map
        self.available_tools = available
        self.extra_capabilities: set[str] = set()
        self.reconsidered: list[dict[str, Any]] = []

    # ── eligibility ───────────────────────────────────────────────────────

    def _relevant_capabilities(self) -> tuple[str, ...]:
        if not self.capabilities:
            return ()
        relevant = set(self.capabilities) | set(BASE_HELPER_CAPABILITIES)
        relevant |= self.extra_capabilities
        return tuple(sorted(relevant))

    @staticmethod
    def _objective_capabilities(objective: str, role: str = "") -> set[str]:
        text = f"{objective or ''} {role or ''}".strip()
        if not text:
            return set()
        kinds = {
            kind
            for kind, pattern in _OBJECTIVE_KIND_PATTERNS
            if pattern.search(text)
        }
        capabilities: set[str] = set()
        for kind in kinds:
            capabilities.update(DISCOVERY_CAPABILITY_TRIGGERS.get(kind, ()))
        if _VERIFICATION_OBJECTIVE_PATTERN.search(text):
            capabilities.add("finding_verification")
        return capabilities

    def build_for_objective(
        self, objective: str, *, role: str = ""
    ) -> ToolEligibility:
        """Eligibility narrowed to the capabilities one objective needs.

        The phase capability set (plus reconsidered discoveries) stays the
        ceiling. An objective-specific capability only filters it; base helper
        capabilities remain available so an agent can still probe the target.
        """
        if not self.capabilities:
            return self.build(objective=objective)
        phase_relevant = self._relevant_capabilities()
        strict_phase = set(self.capabilities) | set(self.extra_capabilities)
        inferred = self._objective_capabilities(objective, role)
        access_control_objective = bool(
            _ACCESS_CONTROL_OBJECTIVE_PATTERN.search(f"{objective or ''} {role or ''}")
        )
        if inferred:
            selected = set(BASE_HELPER_CAPABILITIES) | (inferred & strict_phase)
            basis = "objective_capability_intersection"
            if access_control_objective:
                # An access-control objective explicitly activates the existing
                # capability families relevant to identity, TLS, API and
                # verification tools, bounded by the phase tool catalogue.
                selected |= inferred
                basis = "access_control_objective_activation"
        else:
            selected = set(phase_relevant)
            basis = "capability_intersection"
        return self._build_with_relevant(
            tuple(sorted(selected)),
            objective=objective,
            basis=basis,
        )

    def build(self, *, objective: str = "") -> ToolEligibility:
        relevant = self._relevant_capabilities()
        return self._build_with_relevant(
            relevant,
            objective=objective,
            basis=(
                "phase_catalogue_no_capability_filter"
                if not self.capabilities
                else "capability_intersection"
            ),
        )

    def _build_with_relevant(
        self, relevant: tuple[str, ...], *, objective: str, basis: str
    ) -> ToolEligibility:
        available = list(self.available_tools)
        if not self.capabilities:
            eligible = list(available)
            skipped: list[dict[str, str]] = []
        else:
            eligible = []
            skipped = []
            relevant_set = set(relevant)
            for name in available:
                caps = set(self.capability_map.get(name, ()))
                if not caps:
                    # Unknown declarations cannot be claimed as relevant: report
                    # it rather than silently exposing it for every objective.
                    skipped.append(
                        {
                            "tool": name,
                            "reason": "capability_declaration_unknown",
                        }
                    )
                    continue
                if caps & relevant_set:
                    eligible.append(name)
                else:
                    skipped.append(
                        {
                            "tool": name,
                            "reason": "capability_not_relevant:"
                            + ",".join(sorted(caps)),
                        }
                    )
        missing: list[dict[str, str]] = []
        if self.capabilities:
            relevant_set = set(relevant)
            for name in self.registered_tools:
                if name in self.catalogue:
                    continue
                caps = set(self.capability_map.get(name, ()))
                if not (caps & relevant_set):
                    continue
                reason = "not_in_phase_catalogue"
                availability = _available_from_registry(name)
                if availability is False:
                    reason = "registered_but_unavailable"
                missing.append({"tool": name, "reason": reason})
        tool_caps = {
            name: list(self.capability_map.get(name, ()))
            for name in sorted(set(available) | set(eligible))
        }
        return ToolEligibility(
            phase=self.phase,
            capabilities=self.capabilities,
            relevant_capabilities=relevant,
            registered_tools=list(self.registered_tools),
            available_tools=available,
            eligible_tools=sorted(eligible),
            skipped_tools=skipped,
            missing_tools=missing,
            tool_capabilities=tool_caps,
            basis=basis,
            objective=objective,
        )

    def reconsider(self, discoveries: dict[str, list[str]] | list[str]) -> list[str]:
        """Add capabilities made relevant by new discoveries; returns added ones."""
        kinds: set[str] = set()
        if isinstance(discoveries, dict):
            for kind, values in discoveries.items():
                if values:
                    kinds.add(str(kind))
                for value in values or ():
                    kinds.update(self._classify(str(value)))
        else:
            for value in discoveries:
                kinds.update(self._classify(str(value)))
        added: list[str] = []
        for kind in sorted(kinds):
            for capability in DISCOVERY_CAPABILITY_TRIGGERS.get(kind, ()):
                if capability not in self.extra_capabilities:
                    self.extra_capabilities.add(capability)
                    added.append(capability)
        if added:
            self.reconsidered.append(
                {"discoveries": sorted(kinds), "added_capabilities": added}
            )
        return added

    @staticmethod
    def _classify(value: str) -> set[str]:
        text = str(value or "").strip().lower()
        if not text:
            return set()
        kinds: set[str] = set()
        if any(marker in text for marker in _AUTH_MARKERS):
            kinds.add("auth_endpoint")
        if any(marker in text for marker in _API_MARKERS):
            kinds.add("api_endpoint")
        if "graphql" in text:
            kinds.add("graphql")
        if "?" in text or "=" in text:
            kinds.add("parameter")
        if any(marker in text for marker in _SECRET_MARKERS):
            kinds.add("secret")
        if any(marker in text for marker in _UPLOAD_MARKERS):
            kinds.add("upload")
        if "eyj" in text:
            kinds.add("jwt_token")
        if any(marker in text for marker in _ACCESS_CONTROL_MARKERS):
            kinds.add("access_control_boundary")
        return kinds


def relevant_tools_for(eligibility: ToolEligibility, capability: str) -> list[str]:
    """Tools declared with *capability* that are in the phase catalogue."""
    return [
        name
        for name in eligibility.eligible_tools
        if capability in (eligibility.tool_capabilities.get(name) or ())
    ]


def discoverable_facts(reports: list[Any]) -> dict[str, list[str]]:
    """Collect discovery kinds from completed agent reports (bounded)."""
    facts: dict[str, list[str]] = {
        "endpoints": [],
        "auth_endpoint": [],
        "api_endpoint": [],
        "parameter": [],
        "jwt_token": [],
        "graphql": [],
        "secret": [],
        "upload": [],
        "access_control_boundary": [],
    }
    for report in reports or ():
        findings = getattr(report, "findings", None) or []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            for key in ("endpoint", "url", "target"):
                value = finding.get(key)
                if isinstance(value, str) and value.startswith("http"):
                    if value not in facts["endpoints"]:
                        facts["endpoints"].append(value)
                    for kind in ToolSelector._classify(value):
                        if kind in facts and value not in facts[kind]:
                            facts[kind].append(value)
                    break
            if finding.get("type"):
                kind = str(finding.get("type")).lower()
                if (
                    "jwt" in kind
                    and finding.get("endpoint")
                    and finding["endpoint"] not in facts["jwt_token"]
                ):
                    facts["jwt_token"].append(str(finding["endpoint"]))
            if finding.get("parameter") or finding.get("params"):
                target = str(finding.get("endpoint") or finding.get("url") or "")
                if target and target not in facts["parameter"]:
                    facts["parameter"].append(target)
        for question in getattr(report, "unresolved", None) or ():
            for kind in ToolSelector._classify(str(question)):
                if kind in facts and not facts[kind]:
                    facts[kind].append(str(question)[:120])
        coverage = getattr(report, "coverage", None)
        if isinstance(coverage, dict):
            ac = coverage.get("access_control")
            boundaries = []
            if isinstance(ac, dict):
                boundaries = list(ac.get("boundaries") or [])[:10]
            for boundary in boundaries:
                if not isinstance(boundary, dict):
                    continue
                marker = " ".join(
                    str(boundary.get(key) or "")
                    for key in ("boundary_id", "service", "resource", "mechanism")
                )
                if not marker.strip():
                    continue
                marker = f"access_control boundary {marker}"
                if marker not in facts["access_control_boundary"]:
                    facts["access_control_boundary"].append(marker[:200])
                service = str(boundary.get("service") or "").strip()
                if service and not service.startswith("http"):
                    service = f"http://{service}"
                if service and service not in facts["endpoints"]:
                    facts["endpoints"].append(service[:200])
    return {kind: values[:20] for kind, values in facts.items() if values}
