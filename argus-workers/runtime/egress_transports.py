"""Which network transports each external tool actually needs.

An HTTP proxy only governs traffic that actually uses it. A port scanner that
opens raw TCP sockets, a resolver that sends UDP DNS queries or a crawler that
speaks its own protocol are not confined by CONNECT proxying, so a boundary
that only covers HTTP must not be reported as covering the tool.

The matrix is a statement of requirements, not of enforcement. Enforcement is
decided per host by :mod:`runtime.egress_report`: on this platform there is a
destination-specific boundary for HTTP proxy traffic (macOS Seatbelt to one
broker endpoint); raw TCP, UDP and DNS have no such mechanism, so a tool that
needs them is ``UNSUPPORTED`` in strict mode.

Requirements are deliberately conservative. A tool that is documented as
"mostly HTTP" but can open raw sockets is listed with the raw transport: the
cost of over-claiming confinement is a silent bypass.
"""

from __future__ import annotations

from dataclasses import dataclass, field

#: Transport names.
HTTP_PROXY = "http_proxy"
TCP = "tcp"
UDP = "udp"
DNS = "dns"
IPV6 = "ipv6"
CHILD_PROCESS = "child_process"

ALL_TRANSPORTS: tuple[str, ...] = (
    HTTP_PROXY,
    TCP,
    UDP,
    DNS,
    IPV6,
    CHILD_PROCESS,
)

#: Transports that can be confined by a destination-specific OS boundary today
#: (the confined child is allowed to reach exactly one broker endpoint).
_ENFORCEABLE_TRANSPORTS = frozenset({HTTP_PROXY})


@dataclass(frozen=True)
class ToolTransportProfile:
    """The transports one tool needs, and which of them can be confined."""

    tool: str
    transports: frozenset[str]
    note: str = ""
    #: Extra transports seen only under specific flags (e.g. nuclei's update).
    conditional: frozenset[str] = field(default_factory=frozenset)

    def unconfined(self) -> tuple[str, ...]:
        """Required transports with no destination-specific boundary."""
        return tuple(
            sorted(
                (self.transports | self.conditional) - _ENFORCEABLE_TRANSPORTS
            )
        )

    def confinable(self) -> bool:
        """Whether every required transport has an enforceable boundary."""
        return not self.unconfined()


def _profile(
    tool: str,
    *transports: str,
    note: str = "",
    conditional: frozenset[str] = frozenset(),
) -> ToolTransportProfile:
    return ToolTransportProfile(
        tool, frozenset(transports), note=note, conditional=conditional
    )


#: Known requirements per normalized tool name. A tool not listed here is
#: treated as requiring raw TCP by default (the conservative assumption), so
#: an unknown binary is never quietly declared proxy-only.
MATRIX: dict[str, ToolTransportProfile] = {
    # HTTP(S) crawlers/probers: they use the proxy when one is configured, but
    # katana also follows websockets and can exec headless browsers.
    "katana": _profile(
        "katana",
        HTTP_PROXY,
        TCP,
        DNS,
        CHILD_PROCESS,
        note="crawls over HTTP but also follows websockets and can launch a browser",
    ),
    "httpx": _profile(
        "httpx",
        HTTP_PROXY,
        TCP,
        DNS,
        note="HTTP probing; also opens raw TCP for non-HTTP services when asked",
    ),
    "ffuf": _profile("ffuf", HTTP_PROXY, TCP, DNS),
    "feroxbuster": _profile(
        "feroxbuster", HTTP_PROXY, TCP, UDP, DNS, note="HTTP fuzzing; DNS via the resolver"
    ),
    "gobuster": _profile("gobuster", HTTP_PROXY, TCP, UDP, DNS),
    "dirsearch": _profile("dirsearch", HTTP_PROXY, TCP, DNS),
    "whatweb": _profile("whatweb", HTTP_PROXY, TCP, DNS),
    "nikto": _profile("nikto", HTTP_PROXY, TCP, DNS, note="HTTP scanner; also probes TLS"),
    "nuclei": _profile(
        "nuclei",
        HTTP_PROXY,
        TCP,
        DNS,
        conditional=frozenset({HTTP_PROXY}),
        note="HTTP templates plus network/DNS templates; -update reaches the vendor",
    ),
    "sqlmap": _profile("sqlmap", HTTP_PROXY, TCP, DNS),
    "wpscan": _profile("wpscan", HTTP_PROXY, TCP, DNS),
    "zap-cli": _profile("zap-cli", HTTP_PROXY, TCP, DNS),
    "arjun": _profile("arjun", HTTP_PROXY, TCP, DNS),
    # Port/network scanners: raw sockets by design.
    "nmap": _profile("nmap", TCP, UDP, DNS, IPV6),
    "masscan": _profile("masscan", TCP, UDP, IPV6),
    "naabu": _profile("naabu", TCP, UDP, DNS, IPV6),
    "rustscan": _profile("rustscan", TCP, UDP, DNS),
    "nc": _profile("nc", TCP, UDP, DNS),
    "ncat": _profile("ncat", TCP, UDP, DNS),
    "telnet": _profile("telnet", TCP, DNS),
    # DNS and subdomain discovery.
    "subfinder": _profile("subfinder", UDP, DNS, TCP, HTTP_PROXY),
    "amass": _profile("amass", UDP, DNS, TCP, HTTP_PROXY),
    "dnsx": _profile("dnsx", UDP, DNS, TCP),
    "dig": _profile("dig", UDP, DNS, TCP),
    "host": _profile("host", UDP, DNS, TCP),
    "nslookup": _profile("nslookup", UDP, DNS, TCP),
    # Exploitation / multi-protocol tools.
    "curl": _profile("curl", HTTP_PROXY, TCP, DNS),
    "wget": _profile("wget", HTTP_PROXY, TCP, DNS),
    "sqlmap-dev": _profile("sqlmap-dev", HTTP_PROXY, TCP, DNS),
    "sn1per": _profile("sn1per", HTTP_PROXY, TCP, UDP, DNS, CHILD_PROCESS),
    "metasploit": _profile("metasploit", TCP, UDP, DNS, CHILD_PROCESS),
    "hydra": _profile("hydra", TCP, DNS),
    "ssh": _profile("ssh", TCP, DNS),
    "openssl": _profile("openssl", TCP, DNS),
}

DEFAULT_PROFILE = ToolTransportProfile(
    "unknown", frozenset({TCP, DNS}), note="unknown tool: assumed raw TCP + DNS"
)


def transport_profile(tool: str) -> ToolTransportProfile:
    """The transport requirements for *tool* (conservative default)."""
    import os

    name = os.path.basename(str(tool or "").strip()).lower()
    return MATRIX.get(name, ToolTransportProfile(name or "unknown", DEFAULT_PROFILE.transports, note=DEFAULT_PROFILE.note))


def strict_transport_block(tool: str) -> str | None:
    """Why strict mode must refuse *tool*, or None when all transports are covered."""
    profile = transport_profile(tool)
    missing = profile.unconfined()
    if not missing:
        return None
    return (
        f"Tool '{profile.tool}' requires network transports this host cannot "
        f"confine to the engagement boundary: {', '.join(missing)}. Strict "
        f"egress refuses it rather than running it unconfined."
    )


def direct_execution_block(tool: str) -> str | None:
    """Guard for a network tool launched outside ToolRunner.

    A direct ``subprocess.run`` has none of the pre-spawn policy, scope or audit
    that ToolRunner applies. Under strict egress it is refused outright (the
    tool would run with no enforceable boundary); otherwise it is permitted as
    before, but the caller is expected to record that it ran unconfined.
    """
    from runtime.egress_authority import strict_egress_enabled

    if not strict_egress_enabled():
        return None
    profile = transport_profile(tool)
    return (
        f"Tool '{profile.tool}' was launched directly, outside the audited "
        f"ToolRunner boundary. Strict egress refuses unconfined network "
        f"execution (transports: {', '.join(sorted(profile.transports))})."
    )
