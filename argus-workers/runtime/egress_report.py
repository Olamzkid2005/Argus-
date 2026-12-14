"""What each network path in Argus actually enforces, stated honestly.

The vocabulary is fixed:

* ``ENFORCED``  - the destination boundary exists, the connection decision is
  durable, and a bypass test exercises the boundary.
* ``PARTIAL``   - some boundary or some auditing exists, but a required
  property is missing (e.g. interception without an OS-level boundary).
* ``STATIC_ONLY`` - only the invocation arguments were validated; the process's
  own connections are neither constrained nor observed.
* ``UNSUPPORTED`` - this host offers no mechanism for the path's required
  transports.
* ``FAILED``    - the boundary was expected to work and could not (audit sink
  unavailable, confinement failed to start).

A path is never reported ``ENFORCED`` because its arguments parsed. The report
is built from the same facts the enforcement code uses, so it cannot drift into
marketing.
"""

from __future__ import annotations

import platform
import sys
from dataclasses import dataclass, field

ENFORCED = "ENFORCED"
PARTIAL = "PARTIAL"
STATIC_ONLY = "STATIC_ONLY"
UNSUPPORTED = "UNSUPPORTED"
FAILED = "FAILED"

STATUSES: tuple[str, ...] = (ENFORCED, PARTIAL, STATIC_ONLY, UNSUPPORTED, FAILED)


@dataclass(frozen=True)
class PathCapability:
    """One path's enforcement facts."""

    path: str
    status: str
    mechanism: str = ""
    visibility: str = "invocation"
    tested: bool = False
    limitations: tuple[str, ...] = ()
    reason: str = ""
    transports: tuple[str, ...] = ()
    #: Extra facts for this path (for the browser: per-session lifecycle).
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "status": self.status,
            "mechanism": self.mechanism,
            "visibility": self.visibility,
            "tested": self.tested,
            "limitations": list(self.limitations),
            "reason": self.reason,
            "transports": list(self.transports),
            "detail": dict(self.detail),
        }


@dataclass
class EgressCapabilityReport:
    """The whole picture, plus whether strict mode can run each path."""

    paths: list[PathCapability] = field(default_factory=list)
    platform: str = field(default_factory=lambda: platform.system())

    def add(self, capability: PathCapability) -> None:
        self.paths.append(capability)

    def for_path(self, path: str) -> PathCapability | None:
        for capability in self.paths:
            if capability.path == path:
                return capability
        return None

    def strict_refusal(self, path: str) -> str | None:
        """Why strict mode must refuse *path*, or None when it is ENFORCED."""
        capability = self.for_path(path)
        if capability is None:
            return f"no enforcement capability is known for {path}"
        if capability.status != ENFORCED:
            return (
                f"{path} is {capability.status}"
                + (f" ({capability.reason})" if capability.reason else "")
                + "; strict egress requires ENFORCED"
            )
        return None

    def summary(self) -> dict[str, str]:
        return {capability.path: capability.status for capability in self.paths}

    def to_dict(self) -> dict:
        return {
            "platform": self.platform,
            "python": sys.version.split()[0],
            "statuses": list(STATUSES),
            "paths": [capability.to_dict() for capability in self.paths],
        }


def _aee_capability() -> PathCapability:
    try:
        from aee.target_egress import confinement_kind

        kind = confinement_kind()
    except Exception:  # noqa: BLE001 - probe failure is "unavailable"
        kind = ""
    if kind:
        return PathCapability(
            "aee_script",
            ENFORCED,
            mechanism=f"AEE broker + {kind}",
            visibility="connection",
            # Executed in this suite: test_target_egress.py and
            # test_egress_adversarial.py run a real confined child that tries
            # direct sockets, DNS and a redirect to an unauthorized port.
            tested=True,
            transports=("tcp",),
            limitations=(
                "HTTPS tunnels are opaque: method, path and status are not visible",
                "seccomp on Linux blocks socket creation but cannot filter connect addresses for non-AEE children",
            ),
        )
    return PathCapability(
        "aee_script",
        STATIC_ONLY,
        mechanism="static URL validation before dispatch",
        visibility="invocation",
        # The fail-closed contract is exercised on hosts without confinement.
        tested=True,
        reason="no host egress confinement mechanism (sandbox-exec or seccomp)",
        transports=("tcp",),
    )


def strict_refuses_path(path: str) -> str | None:
    """Why strict mode must refuse *path* right now, or None when it may run.

    This is the single gate every enforcing path calls before doing network
    work. It reads the same report the operator sees, so a path can never be
    advertised as refused while it actually runs, or vice versa.
    """
    from runtime.egress_authority import strict_egress_enabled

    if not strict_egress_enabled():
        return None
    return build_egress_report().strict_refusal(path)


def _scanner_capability() -> PathCapability:
    """External scanners: only HTTP-proxy traffic has a boundary, and not yet wired here."""
    try:
        from aee.target_egress import confinement_kind

        kind = confinement_kind()
    except Exception:  # noqa: BLE001
        kind = ""
    if not kind:
        return PathCapability(
            "external_scanners",
            STATIC_ONLY,
            mechanism="tools.egress_policy argument inspection",
            visibility="invocation",
            tested=True,
            reason="no host egress confinement mechanism",
            transports=("http_proxy", "tcp", "udp", "dns"),
        )
    return PathCapability(
        "external_scanners",
        PARTIAL,
        mechanism="argument inspection + per-host rate limiting; no per-connection boundary for the scanner process",
        visibility="invocation",
        tested=True,
        limitations=(
            "the scanner process runs unconfined: raw TCP, UDP and DNS are not constrained",
            "HTTP proxy confinement exists only for tools that use the broker proxy",
        ),
        transports=("http_proxy", "tcp", "udp", "dns"),
    )


def _http_capability() -> PathCapability:
    return PathCapability(
        "first_party_http",
        PARTIAL,
        mechanism="hostname scope authorization per hop; pinned transport where the client supports it",
        visibility="http_metadata",
        tested=True,
        limitations=(
            "DNS pinning depends on the injected client honoring the pinned adapter",
            "opaque HTTPS tunnels expose only connection-level information",
        ),
        transports=("http_proxy", "tcp"),
    )


def _browser_capability() -> PathCapability:
    """The browser path, read from the last runtime attestation.

    Deliberately not a static claim: the status comes from
    :mod:`runtime.browser_egress_state`, which only a completed boundary
    attestation can set to ``ENFORCED``. Request routing and a scope guard are
    ``PARTIAL`` controls and stay that way until an OS boundary, a forced
    proxy, a durable journal and confined bypass probes have all succeeded.
    """
    from runtime import browser_egress_state as browser_state

    current = browser_state.current_state()
    boundary_class = str(current.detail.get("boundary_class") or "network-only")
    if (
        current.status == PARTIAL
        and current.phase == browser_state.PHASE_ATTESTED
    ) or (current.status == ENFORCED and boundary_class != "network+renderer"):
        # The network path is genuinely confined, but the renderer is not. A
        # user/network namespace with ``--no-sandbox`` leaves the host mount,
        # PID and AF_UNIX view reachable from a compromised renderer, which is
        # an alternate route out (a Docker or D-Bus socket is a host service).
        # Reporting ENFORCED here would claim a guarantee this backend has not
        # established, so the path is PARTIAL and the missing property is named.
        return PathCapability(
            "browser",
            PARTIAL,
            mechanism=current.mechanism or "linux network namespace + authorized proxy",
            visibility="connection",
            tested=True,
            reason=(
                "the browser's network egress is confined, but renderer and "
                "filesystem containment is not established on this backend "
                f"(boundary class: {boundary_class}); not production-ready"
            ),
            limitations=(
                "HTTPS tunnels are opaque: method, path and status are not visible inside CONNECT",
                "enforcement is per launched browser process; an unconfined attached browser is not covered",
                "Linux uses a user/network namespace; if unprivileged user namespaces are disabled the run refuses instead of degrading",
                "Linux is not production-ready: Chromium runs with --no-sandbox, and the user/network namespace does not isolate the host filesystem, AF_UNIX sockets or process visibility",
                "a renderer compromise could reach a host service over an inherited AF_UNIX socket, which is an alternate egress route the network namespace does not close",
            ),
            transports=("http_proxy",),
            detail={
                "active_sessions": current.detail.get("active_sessions", 0),
                "sessions": current.detail.get("sessions", []),
                "engagements": current.detail.get("additional_engagements", []),
                "phase": current.phase,
                "slot_id": current.slot_id,
                "proxy_instance_id": current.proxy_instance_id,
                "policy_version": current.policy_version,
                "boundary_class": boundary_class,
                "network_boundary": ENFORCED,
                "renderer_boundary": UNSUPPORTED,
            },
        )
    if current.status == ENFORCED:
        return PathCapability(
            "browser",
            ENFORCED,
            mechanism=current.mechanism or "seatbelt + authorized proxy",
            visibility="connection",
            tested=True,
            reason=current.reason,
            limitations=(
                "HTTPS tunnels are opaque: method, path and status are not visible inside CONNECT",
                "enforcement is per launched browser process; an unconfined attached browser is not covered",
            ),
            transports=("http_proxy",),
            detail={
                "active_sessions": current.detail.get("active_sessions", 0),
                "sessions": current.detail.get("sessions", []),
                "engagements": current.detail.get("additional_engagements", []),
                "phase": current.phase,
                "slot_id": current.slot_id,
                "proxy_instance_id": current.proxy_instance_id,
                "policy_version": current.policy_version,
                "boundary_class": boundary_class or "network+renderer",
            },
        )
    if current.status == browser_state.FAILED:
        return PathCapability(
            "browser",
            FAILED,
            mechanism=current.mechanism or "browser_egress",
            visibility="connection",
            tested=True,
            reason=current.reason or "the browser boundary could not be attested",
            limitations=(
                "strict egress refuses browser execution in this state",
            ),
            transports=("http_proxy", "tcp", "dns", "udp"),
            detail={"phase": current.phase, "run_id": current.run_id},
        )
    if current.status == browser_state.UNSUPPORTED:
        return PathCapability(
            "browser",
            UNSUPPORTED,
            mechanism=current.mechanism or "none",
            visibility="invocation",
            tested=True,
            reason=current.reason
            or "this platform offers no Chromium-compatible OS network boundary",
            transports=("http_proxy", "tcp", "dns", "udp"),
            detail={"phase": current.phase, "platform": platform.system()},
        )
    return PathCapability(
        "browser",
        PARTIAL,
        mechanism="Playwright context routing + scope guard",
        visibility="http_metadata",
        tested=True,
        reason=current.reason
        or "no browser egress boundary has been attested for this process",
        limitations=(
            "route interception is not an OS-level network boundary: a resolution race can still reach another address",
            "durable journal bridge is required before browser execution can be ENFORCED",
            "an environment variable cannot attest enforcement; only a completed runtime attestation can",
            "a session that has ended, crashed or lost its supervisor/proxy is no longer ENFORCED",
        ),
        transports=("http_proxy", "tcp", "dns", "udp"),
        detail={
            "phase": current.phase or "none",
            "run_id": current.run_id,
            "active_sessions": current.detail.get("active_sessions", 0),
            "sessions": current.detail.get("sessions", []),
        },
    )


def build_egress_report() -> EgressCapabilityReport:
    """The current, honest capability report for every network path."""
    report = EgressCapabilityReport()
    report.add(_aee_capability())
    report.add(_scanner_capability())
    report.add(_http_capability())
    report.add(_browser_capability())
    return report


def egress_report_dict() -> dict:
    """Serializable report, safe to embed in capability details."""
    return build_egress_report().to_dict()
