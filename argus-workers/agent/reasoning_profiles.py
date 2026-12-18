"""Domain-specific reasoning profiles for tool selection (advisory only).

SECURITY COVERAGE TAXONOMY DOMAINS, NOT AUTHORITY
--------------------------------------------------
A reasoning profile is a bounded *lens* that shapes how an agent interprets
evidence, orders its hypotheses and chooses which eligible tool to try next.
The domain identifiers mirror ``security_coverage/definitions/taxonomy.yaml``
(``RECON``, ``WEB``, ``API``, ...) so a profile and the coverage taxonomy name
the same domains.

A profile grants nothing:

* it cannot add, remove or reorder the tool catalogue;
* it cannot authorize a target, bypass scope/egress checks, approval gates,
  budget limits or the engagement policy;
* its ``tool_hints`` are advisory preferences only — a hint that is absent,
  disabled or out of scope is simply not a candidate. The agent still chooses
  through its normal selection path and every action still passes governance.

Resolution is deterministic and signal-driven (phase affinity + objective,
technology, capability and recon signals). With no evidence at all it returns
``None`` instead of inventing a domain, mirroring the fail-closed philosophy of
:mod:`agent.context_stages`.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

#: Maximum characters of the rendered guidance block. Kept small because the
#: profile is inserted before the tool list and the prompt has a token budget.
MAX_GUIDANCE_CHARS = 2000

#: Maximum characters of the compact system-prompt directive. The full block
#: lives in the tool-selection user prompt; the system prompt only names the
#: active lens so the model's overall stance matches it without duplicating
#: the whole profile.
SYSTEM_DIRECTIVE_MAX_CHARS = 500

#: Hard caps on how much caller-provided text is scanned for signals.
_MAX_OBJECTIVE_CHARS = 2000
_MAX_ITEMS = 25

_PROFILE_HEADER = (
    "=== DOMAIN REASONING PROFILE ===\n"
    "Advisory reasoning lens only: it orders your investigation and tool "
    "choices. It grants no authority, adds no tools, and does not change "
    "scope, policy, approval or the available tool list."
)
_PROFILE_FOOTER = "=== END DOMAIN REASONING PROFILE ==="


@dataclass(frozen=True)
class ReasoningProfile:
    """One bounded domain reasoning lens."""

    id: str
    name: str
    stance: str
    focus: tuple[str, ...]
    tool_hints: tuple[str, ...]
    evidence: tuple[str, ...]
    pitfalls: tuple[str, ...]
    phase_affinity: frozenset[str] = frozenset()
    signals: tuple[str, ...] = ()
    priority: int = 0

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "stance": self.stance,
            "focus": list(self.focus),
            "tool_hints": list(self.tool_hints),
            "evidence": list(self.evidence),
            "pitfalls": list(self.pitfalls),
            "phase_affinity": sorted(self.phase_affinity),
            "signals": list(self.signals),
            "priority": self.priority,
        }


@dataclass(frozen=True)
class ProfileSelection:
    """The resolved profile and why it won (audit-friendly, deterministic)."""

    profile: ReasoningProfile
    score: float
    reasons: tuple[str, ...]

    def as_dict(self) -> dict:
        return {
            "profile": self.profile.id,
            "score": self.score,
            "reasons": list(self.reasons),
        }


def _p(
    domain_id: str,
    name: str,
    stance: str,
    *,
    focus: tuple[str, ...],
    tool_hints: tuple[str, ...],
    evidence: tuple[str, ...],
    pitfalls: tuple[str, ...],
    phase_affinity: Iterable[str] = (),
    signals: Iterable[str] = (),
    priority: int,
) -> ReasoningProfile:
    profile = ReasoningProfile(
        id=domain_id,
        name=name,
        stance=stance,
        focus=tuple(focus),
        tool_hints=tuple(tool_hints),
        evidence=tuple(evidence),
        pitfalls=tuple(pitfalls),
        phase_affinity=frozenset(phase_affinity),
        signals=tuple(signals),
        priority=priority,
    )
    if not all(
        (
            profile.id,
            profile.name,
            profile.stance,
            profile.focus,
            profile.evidence,
            profile.pitfalls,
        )
    ):
        raise ValueError(f"incomplete reasoning profile: {domain_id!r}")
    return profile


#: Ordered by priority (lower runs first). The tuple is the sole source of
#: profile definitions; resolution tie-breaks by this order.
PROFILES: tuple[ReasoningProfile, ...] = (
    _p(
        "RECON",
        "Reconnaissance and Attack Surface Discovery",
        "Map what exists before probing what might be wrong; passive discovery "
        "first, active scanning only on newly discovered surface.",
        focus=(
            "What hosts, ports, services, paths and technologies are reachable?",
            "What is already known, so discovery extends coverage instead of repeating it?",
            "Which discovered surface most warrants a deeper test next?",
        ),
        tool_hints=(
            "subfinder",
            "amass",
            "dnsx",
            "naabu",
            "nmap",
            "httpx",
            "whatweb",
            "katana",
            "ffuf",
            "gau",
            "waybackurls",
        ),
        evidence=(
            "A completed execution that identifies a new asset, port, endpoint or technology.",
            "Discovery alone does not assert a vulnerability; it establishes scope for testing.",
        ),
        pitfalls=(
            "Treating empty output as a finding or as proof the surface is clean.",
            "Scanning hosts or ports that were not authorized.",
            "Repeating discovery a previous tool already completed.",
        ),
        phase_affinity=("recon", "reconnaissance"),
        signals=(
            "recon",
            "reconnaissance",
            "enumerate",
            "subdomain",
            "discover",
            "attack surface",
            "fingerprint",
        ),
        priority=0,
    ),
    _p(
        "WEB",
        "Web Application Testing",
        "Follow untrusted input to a dangerous sink, then confirm with a "
        "controlled differential rather than a scanner's self-report.",
        focus=(
            "Which parameters, headers or paths reach an injection sink (SQL, XSS, command, template, SSRF, redirect, traversal)?",
            "What does the application return for a benign versus a probing input?",
            "Which web configuration exposures (headers, CORS, misconfiguration, disclosure) are observable?",
        ),
        tool_hints=(
            "nuclei",
            "nikto",
            "sqlmap",
            "dalfox",
            "commix",
            "wpscan",
            "arjun",
            "web_scanner",
            "playwright-xss",
            "browser_security_operator",
        ),
        evidence=(
            "A deterministic response difference to a controlled payload, reproducible on repeat.",
            "The observed sink behaviour or leaked response content, referenced to an execution.",
        ),
        pitfalls=(
            "Reflected input without execution counted as XSS.",
            "A WAF block page mistaken for a clean (negative) result.",
            "Trusting a scanner finding without an execution reference.",
        ),
        phase_affinity=(
            "scan",
            "scanning",
            "deep_scan",
            "analysis",
            "analyze",
            "analyzing",
            "exploitation",
            "post_exploitation",
            "pivot",
            "verification",
            "validate",
            "validation",
        ),
        signals=(
            "web",
            "http",
            "website",
            "xss",
            "sql",
            "sql injection",
            "injection",
            "template",
            "ssrf",
            "redirect",
            "traversal",
            "smuggling",
            "cms",
            "wordpress",
            "waf",
        ),
        priority=1,
    ),
    _p(
        "API",
        "API and Contract Testing",
        "Treat the API contract and object model as the attack surface: test "
        "shape, authorization boundaries and rate limits, not just endpoints.",
        focus=(
            "What does the schema/contract (OpenAPI, GraphQL) declare versus what is enforced?",
            "Can one identity read or act on another identity's object or function (BOLA/BFLA)?",
            "What does the API allow for mass assignment, introspection and rate limiting?",
        ),
        tool_hints=(
            "api-spec",
            "graphql",
            "playwright-bola",
            "arjun",
            "nuclei",
            "web_scanner",
        ),
        evidence=(
            "A cross-identity response difference or schema-confirmed contract violation.",
            "An execution reference showing the over-return, mutation or missing limit.",
        ),
        pitfalls=(
            "Testing only unauthenticated requests and calling the API clean.",
            "Confusing a 401/403 response with a proven authorization flaw.",
            "Treating a documented public field as sensitive data.",
        ),
        signals=(
            "api",
            "graphql",
            "openapi",
            "swagger",
            "rest",
            "endpoint",
            "bola",
            "bfla",
            "mass assignment",
            "rate limit",
        ),
        priority=2,
    ),
    _p(
        "AUTHN",
        "Authentication Testing",
        "Establish what it takes to become an authenticated identity, and "
        "whether authentication can be bypassed or weakened.",
        focus=(
            "Which login, registration, MFA/OTP or password-reset flows exist?",
            "Can authentication be bypassed, defaulted, replayed or enumerated?",
            "What identity does a successful login actually establish?",
        ),
        tool_hints=(
            "login",
            "register",
            "browser_security_operator",
            "jwt-tool",
            "web_scanner",
        ),
        evidence=(
            "A successful or bypassed authentication observed with the controlled account.",
            "An execution reference showing the flow, response or token that proves the outcome.",
        ),
        pitfalls=(
            "Locking out accounts without a plan for reset or alternate identities.",
            "Treating an email-verification gap as expected without checking the contract.",
            "Assuming a 200 response to a login means authenticated access.",
        ),
        signals=(
            "login",
            "auth",
            "authentication",
            "register",
            "registration",
            "signup",
            "sign in",
            "mfa",
            "otp",
            "password",
            "default credentials",
        ),
        priority=3,
    ),
    _p(
        "SESS",
        "Session and Token Management",
        "A session credential is only as strong as its issuance, scope, "
        "expiry and ability to survive replay or fixation.",
        focus=(
            "How are cookies, JWTs and session identifiers issued, scoped and expired?",
            "Can a token be replayed after logout/expiry or fixed before login?",
            "Do token claims match the identity and privileges actually granted?",
        ),
        tool_hints=("jwt-tool", "session-hijack", "browser_security_operator", "web_scanner"),
        evidence=(
            "A replayed token accepted after logout/expiry, or a fixed session accepted after authentication.",
            "An execution reference showing the token/claim and the server's acceptance.",
        ),
        pitfalls=(
            "Missing cookie flags alone do not prove a session can be stolen.",
            "Decoding a JWT is not proof its signature or claims are unchecked.",
            "Testing one expired token once and calling sessions secure.",
        ),
        signals=(
            "session",
            "cookie",
            "jwt",
            "token",
            "fixation",
            "logout",
            "sso",
        ),
        priority=4,
    ),
    _p(
        "AUTHZ",
        "Authorization and Access Control",
        "Authorization flaws are proven by a differential: the same request "
        "with a different identity or privilege must yield different access.",
        focus=(
            "Can identity A reach or mutate an object belonging to identity B (IDOR/BOLA)?",
            "Can a lower-privileged identity invoke an admin/other-role function (BFLA/privesc)?",
            "Which object, function or attribute boundary is actually enforced?",
        ),
        tool_hints=(
            "playwright-bola",
            "playwright-privesc",
            "credential_replay",
            "web_scanner",
        ),
        evidence=(
            "A two-identity differential proving access across an authorization boundary.",
            "An execution reference tying both identities and responses to the claim.",
        ),
        pitfalls=(
            "Comparing two requests from the same identity and calling it BOLA.",
            "Guessing object ids without a second identity or an authorization boundary.",
            "Treating a hidden UI control as an enforced backend restriction.",
        ),
        signals=(
            "authorization",
            "authorisation",
            "idor",
            "bola",
            "bfla",
            "privilege",
            "escalation",
            "access control",
            "rbac",
            "admin",
            "sudo",
        ),
        priority=5,
    ),
    _p(
        "DATA",
        "Sensitive Data Handling",
        "Data exposure is only a finding when the disclosed value is sensitive "
        "and reachable; proving reachability and sensitivity comes first.",
        focus=(
            "What sensitive data is reachable without the required authorization?",
            "Where is data stored, exposed, logged or retained beyond its purpose?",
            "Is the disclosed value actually sensitive or intentionally public?",
        ),
        tool_hints=("web_scanner", "nuclei", "gitleaks", "trivy"),
        evidence=(
            "An execution reference showing the disclosed value and the path that exposed it.",
            "Confirmation that the value is sensitive in the target's own context.",
        ),
        pitfalls=(
            "Public or fixture data reported as a leak.",
            "Inferring sensitivity from a field name without observing the value.",
            "An error message that leaks only a non-sensitive path.",
        ),
        signals=(
            "data",
            "sensitive",
            "exposure",
            "pii",
            "leak",
            "disclosure",
            "storage",
            "retention",
        ),
        priority=6,
    ),
    _p(
        "CRYPTO",
        "Cryptography and TLS",
        "Observed protocol, cipher and certificate facts establish weakness; "
        "configuration alone must be interpreted against the requirement.",
        focus=(
            "Which TLS versions, ciphers and certificate properties are actually negotiated?",
            "Where are keys, hashes, randomness or encryption used insecurely?",
            "Does the observed configuration violate the stated security requirement?",
        ),
        tool_hints=("testssl", "web_scanner", "nuclei"),
        evidence=(
            "A negotiated weak protocol/cipher or an observed certificate property from a real handshake.",
            "An execution reference recording the TLS/configuration observation.",
        ),
        pitfalls=(
            "A self-signed certificate is not automatically a vulnerability.",
            "Reporting a scanner's TLS finding without the negotiated value.",
            "Assuming weak crypto where the target never uses it.",
        ),
        signals=(
            "tls",
            "ssl",
            "crypto",
            "cipher",
            "certificate",
            "encryption",
            "hash",
            "key",
        ),
        priority=7,
    ),
    _p(
        "CODE",
        "Source, Dependency and Secret Analysis",
        "A source finding is real only when the sink is reachable from "
        "trusted input or the dependency/secret is actually in effect.",
        focus=(
            "Which source sink is reachable from untrusted input?",
            "Which dependency version is installed and affected by a known CVE?",
            "Which secret or credential is committed and live?",
        ),
        tool_hints=(
            "semgrep",
            "bandit",
            "gitleaks",
            "trivy",
            "npm-audit",
            "pip-audit",
            "eslint",
            "spotbugs",
            "brakeman",
            "gosec",
            "phpcs",
        ),
        evidence=(
            "A reachable source-to-sink path, or a dependency/secret observed in the deployed build.",
            "An execution reference with file path, line or package identity.",
        ),
        pitfalls=(
            "Test or example code reported as production exposure.",
            "An unreachable sink reported as exploitable.",
            "A vulnerable dev dependency not present in the deployed artifact.",
        ),
        phase_affinity=("source_analysis", "repo_scan"),
        signals=(
            "source",
            "repository",
            "repo",
            "sast",
            "code",
            "dependency",
            "secrets",
            "docker",
            "terraform",
        ),
        priority=8,
    ),
    _p(
        "NET",
        "Network and Service Testing",
        "Establish which services are actually reachable and what they expose "
        "before inferring a network weakness.",
        focus=(
            "Which hosts, ports and services are reachable from the tested position?",
            "Does a banner/version indicate a known weakness, and is it applicable?",
            "Can the service be reached or pivoted through beyond its intended boundary?",
        ),
        tool_hints=("nmap", "naabu", "testssl", "internal_probe", "masscan"),
        evidence=(
            "An observed reachable service, banner or unauthorized network path.",
            "An execution reference with host, port and response.",
        ),
        pitfalls=(
            "A filtered port reported as closed.",
            "Trusting a banner version that does not match the actual service.",
            "Probing internal hosts without scope authorization.",
        ),
        signals=(
            "network",
            "port",
            "service",
            "host",
            "dns",
            "smb",
            "ssh",
            "internal",
            "pivot",
        ),
        priority=9,
    ),
    _p(
        "CLOUD",
        "Cloud and Container Exposure",
        "Cloud exposure is proven by access from outside the intended boundary: "
        "anonymous read/write, metadata reachability or identity misuse.",
        focus=(
            "Which cloud assets, buckets, metadata endpoints and identities are exposed?",
            "Can an anonymous principal list, read or write the resource?",
            "What identity/role can be reached from the tested position?",
        ),
        tool_hints=("cloud-enum", "s3scanner", "bucket-upload", "cloud-metadata-probe"),
        evidence=(
            "An anonymous list/read/write or metadata response observed from outside.",
            "An execution reference showing the action and the cloud response.",
        ),
        pitfalls=(
            "A public bucket the owner intentionally serves.",
            "Claiming SSRF to metadata without a reachable request path.",
            "Reporting an account name or ARN that is not itself a secret.",
        ),
        signals=(
            "cloud",
            "aws",
            "azure",
            "gcp",
            "s3",
            "bucket",
            "metadata",
            "iam",
            "kubernetes",
            "container",
        ),
        priority=10,
    ),
    _p(
        "BIZ",
        "Business Logic and Workflow Abuse",
        "Logic flaws require reproducing an unintended state transition through "
        "the real application flow, not inspecting a single endpoint.",
        focus=(
            "Which workflow rules (sequence, limits, ownership, pricing) can be violated?",
            "Can the flow be raced, skipped or replayed for unintended effect?",
            "What is the end-to-end state change that proves the abuse?",
        ),
        tool_hints=("browser_security_operator", "playwright-bola", "web_scanner"),
        evidence=(
            "A reproduced end-to-end state transition that violates the expected rule.",
            "An execution reference covering each request in the abused flow.",
        ),
        pitfalls=(
            "A UI-only observation without the state change.",
            "Reporting a race from a single attempt.",
            "Assuming a rule exists without confirming it in the application.",
        ),
        signals=(
            "business logic",
            "workflow",
            "race",
            "rate limit",
            "coupon",
            "payment",
            "order",
            "cart",
            "billing",
        ),
        priority=11,
    ),
    _p(
        "MONITOR",
        "Monitoring and Observability",
        "A monitoring gap is a finding only when it is observable: an action "
        "happened and the expected log, metric or alert did not.",
        focus=(
            "Which security-relevant actions are expected to be logged or alerted?",
            "Did an observed action produce the expected record/alert?",
            "Which telemetry is missing, unauthenticated or suppressible?",
        ),
        tool_hints=("web_scanner", "nuclei", "threat-intelligence-aggregator"),
        evidence=(
            "An observed action paired with the absence of its expected log/alert.",
            "An execution reference for the action and the telemetry query.",
        ),
        pitfalls=(
            "Inferring missing logging without observing the telemetry.",
            "Treating a public metrics endpoint as a vulnerability by itself.",
            "Reporting a gap that a second observation contradicts.",
        ),
        signals=(
            "monitor",
            "monitoring",
            "logging",
            "alert",
            "metrics",
            "observability",
            "audit",
        ),
        priority=12,
    ),
    _p(
        "AI",
        "AI and LLM Surface Testing",
        "An AI finding needs a controlled input that changes observable model "
        "behaviour; generic or probabilistic output is not proof of injection.",
        focus=(
            "Which AI endpoints, prompts, tools, MCP servers or model gateways are exposed?",
            "Does a controlled prompt change behavior, leak context or invoke a tool?",
            "What is the reproducible evidence of the model's response change?",
        ),
        tool_hints=(
            "ai-vuln-scanner",
            "ai-surface",
            "llm-polyglot",
            "sqli-polyglot",
            "web_scanner",
        ),
        evidence=(
            "A controlled prompt injection producing an observable, repeatable behaviour change.",
            "An execution reference capturing the prompt, response and the changed behaviour.",
        ),
        pitfalls=(
            "Treating any LLM output as prompt injection.",
            "Reporting a single non-deterministic response as confirmed.",
            "Assuming an AI feature exists without observing the endpoint or surface.",
        ),
        signals=(
            "ai",
            "llm",
            "prompt",
            "chatbot",
            "model",
            "mcp",
            "rag",
            "agent",
            "vector",
        ),
        priority=13,
    ),
)

_BY_ID: dict[str, ReasoningProfile] = {profile.id: profile for profile in PROFILES}


def get_profile(profile_id: str) -> ReasoningProfile | None:
    """Return the profile with this domain id, or ``None`` when unknown."""
    if not profile_id:
        return None
    return _BY_ID.get(str(profile_id).strip().upper())


def list_profiles() -> tuple[ReasoningProfile, ...]:
    """All defined profiles in deterministic priority order."""
    return PROFILES


def _normalize(text: str) -> str:
    """Lower-case, punctuation-to-space form used for token-boundary matching.

    Token boundaries keep a short signal such as ``api`` from matching
    ``rapid`` or ``capital``. Signals with spaces are matched as phrases.
    """
    cleaned = str(text or "")[:_MAX_OBJECTIVE_CHARS].lower()
    return re.sub(r"[^a-z0-9+#.]+", " ", cleaned)


def _contains(haystack: str, signal: str) -> bool:
    token = _normalize(signal).strip()
    if not token:
        return False
    return f" {token} " in f" {haystack} "


def _iter_texts(values: Iterable, *, limit: int = _MAX_ITEMS) -> list[str]:
    texts: list[str] = []
    for value in values or ():
        if value is None:
            continue
        text = str(value).strip()
        if text:
            texts.append(text)
        if len(texts) >= limit:
            break
    return texts


def select_reasoning_profile(
    *,
    phase: str | None = None,
    objective: str = "",
    tech_stack: Iterable[str] = (),
    capabilities: Iterable[str] = (),
    recon_signals: Iterable[str] = (),
) -> ProfileSelection | None:
    """Resolve the best domain reasoning profile, deterministically.

    Weights:
      * phase affinity: +3 (a generic default, not a fact about the target)
      * technology match: +4 per distinct signal
      * recon signal match: +4 per distinct signal
      * capability match: +4 per distinct signal
      * objective match: +2 per distinct signal

    Explicit target facts (technology, recon signals, capabilities) outrank the
    phase default, so a "validation" phase on an API target resolves to API
    rather than falling back to the generic web lens.

    Ties are broken by :data:`PROFILES` order (``priority``). Returns ``None``
    when no profile has any evidence; unknown domains are not fabricated.
    """
    normalized_objective = _normalize(objective)
    tech_text = " ".join(_normalize(item) for item in _iter_texts(tech_stack))
    capability_text = " ".join(_normalize(item) for item in _iter_texts(capabilities))
    recon_text = " ".join(_normalize(item) for item in _iter_texts(recon_signals))
    phase_name = str(phase or "").strip().lower()

    best: tuple[float, ReasoningProfile, list[str]] | None = None
    for profile in PROFILES:
        score = 0.0
        reasons: list[str] = []
        if phase_name and phase_name in profile.phase_affinity:
            score += 3.0
            reasons.append(f"phase={phase_name}")
        for signal in profile.signals:
            if _contains(normalized_objective, signal):
                score += 2.0
                reasons.append(f"objective~{signal}")
            if _contains(tech_text, signal):
                score += 4.0
                reasons.append(f"tech~{signal}")
            if _contains(capability_text, signal):
                score += 4.0
                reasons.append(f"capability~{signal}")
            if _contains(recon_text, signal):
                score += 4.0
                reasons.append(f"recon~{signal}")
        if score <= 0.0:
            continue
        if best is None or score > best[0]:
            best = (score, profile, reasons)

    if best is None:
        return None
    score, profile, reasons = best
    return ProfileSelection(profile=profile, score=score, reasons=tuple(reasons))


def resolve_reasoning_profile(**kwargs) -> ReasoningProfile | None:
    """Convenience wrapper returning just the profile (or ``None``)."""
    selection = select_reasoning_profile(**kwargs)
    return selection.profile if selection is not None else None


def build_reasoning_profile_guidance(
    selection: ReasoningProfile | ProfileSelection | None,
    *,
    max_chars: int = MAX_GUIDANCE_CHARS,
) -> str:
    """Render one profile as a bounded, clearly-labelled advisory prompt block.

    Returns ``""`` when there is no profile, so the selection prompt is
    unchanged when no domain can be established. The content is static module
    data (never tool output), but it is still bounded so a small model is not
    flooded before the tool catalogue.
    """
    if selection is None:
        return ""
    profile = selection.profile if isinstance(selection, ProfileSelection) else selection
    if not isinstance(profile, ReasoningProfile):
        return ""

    lines = [
        f"{_PROFILE_HEADER}",
        f"DOMAIN: {profile.id} — {profile.name}",
        f"Reasoning stance: {profile.stance}",
        "Focus (in priority order):",
        *(f"  - {item}" for item in profile.focus),
    ]
    if profile.tool_hints:
        lines.append(
            "Prefer these tools/capabilities when they are eligible and applicable "
            "(advisory; unavailable tools are simply not candidates):"
        )
        lines.extend(f"  - {item}" for item in profile.tool_hints)
    lines.append("Evidence that confirms a claim:")
    lines.extend(f"  - {item}" for item in profile.evidence)
    lines.append("Avoid / common false positives:")
    lines.extend(f"  - {item}" for item in profile.pitfalls)
    lines.append(_PROFILE_FOOTER)

    text = "\n".join(lines)
    if len(text) > max_chars:
        text = text[: max_chars - 1].rstrip() + "…"
    return text


def build_reasoning_profile_directive(
    selection: ReasoningProfile | ProfileSelection | None,
    *,
    max_chars: int = SYSTEM_DIRECTIVE_MAX_CHARS,
) -> str:
    """Render a compact system-prompt directive naming the active domain lens.

    The full reasoning profile (focus, tool hints, evidence, pitfalls) is
    rendered into the tool-selection user prompt by
    :func:`build_reasoning_profile_guidance`. This directive goes into the
    system prompt so every system-prompt variant (web, repo, bug-bounty) shares
    the same advisory stance without repeating the whole block.

    Returns ``""`` when there is no profile.
    """
    if selection is None:
        return ""
    profile = selection.profile if isinstance(selection, ProfileSelection) else selection
    if not isinstance(profile, ReasoningProfile):
        return ""
    text = (
        f"ACTIVE DOMAIN REASONING LENS: {profile.id} — {profile.name}\n"
        "Apply this lens to how you interpret evidence and order tool choices. "
        "It is advisory only: it grants no authority and cannot add or change "
        "tools, scope, policy or approval.\n"
        f"Reasoning stance: {profile.stance}"
    )
    if len(text) > max_chars:
        text = text[: max_chars - 1].rstrip() + "…"
    return text
