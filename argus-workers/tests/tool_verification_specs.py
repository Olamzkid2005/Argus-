"""Capability verifiers for every tool definition.

The login and register tools keep their bespoke verifiers (they have the
richest scenarios). Every other tool is covered by one declarative entry in
one of three tables below:

* ``_LIVE`` — a controlled target the tool can run against offline: a fixture
  app, a repository file for SAST/SCA shims, or a plain hostname.
* ``_SAMPLES`` — documented output for engines that cannot be installed, plus
  the finding it must produce.
* ``_AGENT`` — tools launched in-process through ``tools/run_agent_tool.py``.

Two verifier implementations cover those entries:

* :class:`ToolRunVerifier` — runs the tool's real entrypoint, then proves its
  output yields the expected finding (or explicit negative). Engines that
  cannot be installed are still covered through their documented output, so
  the end-to-end level never silently skips.
* :class:`AgentToolVerifier` — the YAML name must resolve through
  ``run_agent_tool.resolve_tool_class`` to a concrete ``AbstractTool``
  subclass, proving the tool is wired to an implementation.

Adding a tool means adding a spec entry, not writing a new verifier block.
"""

from __future__ import annotations

import atexit
import json
import os
import shutil
import tempfile
import time
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from tests.test_generated_tool_verification import (
    REPO_ROOT,
    VerificationLevel,
    VerificationResult,
    all_tools,
)
from tests.tool_verification_support import (
    finding_shape_problems,
    parse_tool_output,
    parser_for,
)
from tests.tool_verification_support import fixture_url as fixture_url_for

# ── Sample helpers ──────────────────────────────────────────────────────


def _json_line(obj: Any) -> str:
    """One JSON object followed by a newline (JSONL / ndjson tools)."""
    return json.dumps(obj) + "\n"


def _json_doc(obj: Any) -> str:
    """A single JSON document."""
    return json.dumps(obj)


def _json_records(*records: dict[str, Any]) -> str:
    """A JSON array of normalized finding records."""
    return json.dumps(list(records))


def _finding(
    tool: str,
    type_: str,
    endpoint: str,
    severity: str | int = "INFO",
) -> dict[str, Any]:
    """The pipeline's normalized finding record."""
    return {"type": type_, "severity": severity, "endpoint": endpoint, "tool": tool}


# ── Documented output samples ───────────────────────────────────────────

SQLMAP_INJECTION_SAMPLE = """\
sqlmap identified the following injection point(s) with a total of 42 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 4242=4242
---
[INFO] the back-end DBMS is SQLite
"""

DALFOX_XSS_SAMPLE = _json_line(
    {
        "type": "V",
        "data": "https://example.com/search?q=x",
        "param": "q",
        "payload": "<script>alert(1)</script>",
        "severity": "High",
    }
)

NUCLEI_SAMPLE = _json_line(
    {
        "template-id": "sqli-detect",
        "info": {"name": "SQL Injection", "severity": "high"},
        "matched-at": "http://127.0.0.1:5000/user?id=1",
        "type": "http",
    }
)

NIKTO_SAMPLE = _json_doc(
    [{"msg": "Admin login page/section found.", "OSVDB": "3233", "url": "/admin"}]
)

NMAP_SAMPLE = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV 127.0.0.1">
 <host><address addr="127.0.0.1" addrtype="ipv4"/>
  <ports><port protocol="tcp" portid="5000"><state state="open"/>
   <service name="http" product="Werkzeug" version="3.1.9"/>
  </port></ports>
 </host>
</nmaprun>"""

HTTPX_SAMPLE = _json_line(
    {
        "url": "http://127.0.0.1:5000/",
        "status_code": 200,
        "tech": ["Werkzeug"],
        "title": "Fixture",
    }
)

KATANA_SAMPLE = "http://127.0.0.1:5000/login\nhttp://127.0.0.1:5000/admin\n"

GOSPIDER_SAMPLE = KATANA_SAMPLE

FFUF_SAMPLE = _json_doc(
    {"results": [{"url": "http://127.0.0.1:5000/admin", "status": 200, "length": 128}]}
)

NAABU_SAMPLE = _json_line({"host": "127.0.0.1", "port": 5000, "protocol": "tcp"})

GITLEAKS_SAMPLE = _json_doc(
    [
        {
            "Description": "AWS Access Key",
            "File": "config.py",
            "StartLine": 1,
            "Secret": "AKIAIOSFODNN7EXAMPLE",
            "RuleID": "aws-access-token",
        }
    ]
)

TRIVY_SAMPLE = _json_doc(
    {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2021-1234",
                        "PkgName": "django",
                        "InstalledVersion": "1.0",
                        "Severity": "HIGH",
                        "Title": "Django issue",
                    }
                ],
            }
        ]
    }
)

SEMGREP_SAMPLE = _json_doc(
    {
        "results": [
            {
                "check_id": "python.lang.security.audit.eval",
                "path": "app.py",
                "start": {"line": 10},
                "extra": {
                    "message": "Use of eval",
                    "severity": "ERROR",
                    "metadata": {"cwe": ["CWE-95"]},
                },
            }
        ]
    }
)

COMMIX_SAMPLE = (
    " [+] The (GET) 'id' parameter appears to be injectable.\n"
    " [*] Setting the OS shell to /bin/sh\n"
)

NPM_AUDIT_SAMPLE = _json_doc(
    {
        "vulnerabilities": {
            "lodash": {
                "name": "lodash",
                "severity": "high",
                "via": [{"title": "Prototype Pollution", "url": "https://advisory"}],
                "range": "<4.17.21",
                "fixAvailable": True,
            }
        }
    }
)

TESTSSL_SAMPLE = _json_doc(
    {
        "id": "TLS1",
        "severity": "HIGH",
        "host": "127.0.0.1",
        "port": "443",
        "finding": "TLS 1.0 offered (deprecated)",
    }
)

SUBFINDER_SAMPLE = "api.example.com\nwww.example.com\n"

AMASS_SAMPLE = _json_line({"name": "api.example.com", "addresses": []})

GAU_SAMPLE = "http://127.0.0.1:5000/user?id=1\n"

WAYBACKURLS_SAMPLE = "http://127.0.0.1:5000/old\n"

BANDIT_SAMPLE = _json_doc(
    {
        "results": [
            {
                "filename": "app.py",
                "line_number": 12,
                "test_id": "B608",
                "issue_severity": "HIGH",
                "issue_text": "Possible SQL injection",
            }
        ]
    }
)

PIP_AUDIT_SAMPLE = _json_doc(
    {
        "dependencies": [
            {
                "name": "django",
                "version": "1.0",
                "vulns": [{"id": "CVE-2021-1234", "fix_versions": ["2.0"]}],
            }
        ]
    }
)

WPSCAN_SAMPLE = _json_doc(
    {
        "target_url": "http://127.0.0.1:5000",
        "interesting_findings": [
            {
                "type": "db_backup",
                "url": "http://127.0.0.1:5000/backup.sql",
                "to_s": "Database backup exposed",
                "references": {},
                "found_by": "directories",
            }
        ],
    }
)

#: No dedicated parser: the sample is the normalized finding record the
#: pipeline persists, in the shape the shims and agent tools emit.
MASSCAN_SAMPLE = _json_records(_finding("masscan", "OPEN_PORT", "127.0.0.1:5000"))
CLOUD_ENUM_SAMPLE = _json_records(
    _finding("cloud_enum", "PUBLIC_CLOUD_BUCKET", "s3://example-public", "HIGH")
)
S3SCANNER_SAMPLE = _json_records(
    _finding("s3scanner", "PUBLIC_S3_BUCKET", "s3://example-bucket", "HIGH")
)
SHUFFLEDNS_SAMPLE = _json_records(
    _finding("shuffledns", "SUBDOMAIN_DISCOVERY", "api.example.com")
)
CHAOS_SAMPLE = _json_records(_finding("chaos", "CHAOS_NEGATIVE", "example.com"))
UNCOVER_SAMPLE = _json_records(_finding("uncover", "UNCOVER_NEGATIVE", "example.com"))
GITHUB_ENDPOINTS_SAMPLE = _json_records(
    _finding("github-endpoints", "GITHUB_ENDPOINTS_NEGATIVE", "example.com")
)
PLAYWRIGHT_BOLA_SAMPLE = _json_records(
    _finding("playwright-bola", "BOLA", "http://127.0.0.1:5000/api/data/2", 3)
)
PLAYWRIGHT_PRIVESC_SAMPLE = _json_records(
    _finding(
        "playwright-privesc",
        "PRIVILEGE_ESCALATION",
        "http://127.0.0.1:5000/admin/users",
        4,
    )
)
PLAYWRIGHT_XSS_SAMPLE = _json_records(
    _finding("playwright-xss", "XSS", "http://127.0.0.1:5000/reflect?q=x", 4)
)

#: Markers shims print when a live probe concluded "nothing found".
NEGATIVE_MARKERS = ("clean negative", "negative", "no ", "not applicable")

#: The repository file the SAST/SCA shims audit. A real file with real code is
#: enough for those shims to exercise their detection path offline.
_SAST_FILE = "tools/scripts/sqlmap_shim.py"


class Family(StrEnum):
    AUTH = "auth"
    INJECTION = "injection"
    XSS = "xss"
    AUTHZ = "authz"
    RECON = "recon"
    SCANNER = "scanner"
    SAST = "sast"
    SCA = "sca"
    NETWORK = "network"
    AGENT = "agent"
    LLM = "llm"
    VERIFIER = "verifier"


@dataclass(frozen=True)
class ToolSpec:
    """What "works" means for one tool."""

    name: str
    family: Family
    fixture: str | None = None
    target_path: str = ""
    target_literal: str | None = None
    extra_args: tuple[str, ...] = ()
    expected_finding_type: str | None = None
    expect_json_keys: tuple[str, ...] = ()
    accept_returncodes: tuple[int, ...] = (0,)
    sample_output: str | None = None
    structured_sample: bool = False
    #: Documented stdout for an enumeration tool that emits entries rather
    #: than findings (``list``). Only for tools with no finding contract: a
    #: tool that claims findings must be verified through its parser instead.
    documented_output: str | None = None
    notes: str = ""
    #: Live-run cap for this tool. SAST delegates run several semgrep scans
    #: (canary packs plus target, ~27s each on CPU) inside one invocation, so
    #: they get 240s; everything else must answer inside the default 90s.
    live_timeout: float = 90

    @property
    def live(self) -> bool:
        return self.fixture is not None or self.target_literal is not None

    def target(self) -> str:
        """The concrete target this spec runs the tool against."""
        if self.target_literal is not None:
            candidate = REPO_ROOT / self.target_literal
            return str(candidate) if candidate.exists() else self.target_literal
        if self.fixture is not None:
            return fixture_url_for(self.fixture) + self.target_path
        raise RuntimeError(f"{self.name}: spec has no target")


# ── Live-target table ───────────────────────────────────────────────────


@dataclass(frozen=True)
class _Live:
    """A declared live run: where to point the tool and what proves it worked."""

    fixture: str | None = None
    target_path: str = ""
    target_literal: str | None = None
    extra_args: tuple[str, ...] = ()
    expected: str | None = None
    json_keys: tuple[str, ...] = ()
    returncodes: tuple[int, ...] = (0,)
    expect_stdout: str | None = None
    notes: str = ""
    live_timeout: float = 90


def _web(path: str = "/", **kwargs: Any) -> _Live:
    """Run against the SQL-injection fixture app."""
    return _Live(fixture="simple-web-app", target_path=path, **kwargs)


def _forms(path: str = "/login", **kwargs: Any) -> _Live:
    """Run against the HTML login/registration fixture app."""
    return _Live(fixture="html-forms", target_path=path, **kwargs)


def _file(path: str = _SAST_FILE, **kwargs: Any) -> _Live:
    """Run against a repository file (SAST/SCA shims)."""
    return _Live(target_literal=path, **kwargs)


def _host(host: str, **kwargs: Any) -> _Live:
    """Run against a plain hostname."""
    return _Live(target_literal=host, **kwargs)


def _directory_listing(path: str) -> str:
    """The output ``list --path <path>`` documents: entries, dirs with ``/``.

    Computed from the directory the shim will read, so the expectation tracks
    the repository instead of hard-coding a listing that ages out.
    """
    target = Path(path)
    if not target.is_absolute():
        target = REPO_ROOT / target
    return "\n".join(
        name + ("/" if (target / name).is_dir() else "")
        for name in sorted(os.listdir(target))
    )


_LIVE: dict[str, _Live] = {
    # SQL injection
    "sqlmap": _web(
        "/user?id=1",
        expected="SQL_INJECTION",
        notes="native error/boolean probe; fixture is not DB-backed, so the "
        "live run emits an explicit clean negative",
    ),
    "sqli_polyglot": _web(
        "/user?id=1", notes="LLM optional; falls back to built-in differentials"
    ),
    "llm_polyglot": _web(
        "/user?id=1",
        expected="XSS",
        notes="xss vector hits because the fixture reflects the query verbatim",
    ),
    "injector": _web(
        "/user?id=1",
        notes="SSTI/NoSQL/LDAP differentials against the reflected parameter; "
        "the fixture is not template-evaluated, so the run is a clean negative",
    ),
    # Authentication / session surface
    "session_hijack": _forms(json_keys=("findings", "target", "status")),
    "jwt_tool": _forms(),
    "hydra": _Live(
        fixture="auth-bypass",
        target_path="/login",
        expected="DEFAULT_CREDENTIALS",
        notes="bounded default list finds admin/password123 on the fixture login form",
    ),
    # Recon / discovery
    "whatweb": _web("/user?id=1", expected="TECHNOLOGY_DETECTED"),
    "alterx": _web(
        "/", extra_args=("--mode", "permute", "--tool", "alterx"),
        expected="SUBDOMAIN_PERMUTATION",
    ),
    "wafw00f": _web(
        "/", extra_args=("--mode", "waf", "--tool", "wafw00f"),
        expected="WAF_DETECTION_NEGATIVE",
    ),
    "arjun": _web("/user?id=1", expected="PARAMETER_DISCOVERY_NEGATIVE"),
    "api-spec": _web(
        "/user?id=1", extra_args=("--mode", "graphql"),
        expected="GRAPHQL_NOT_APPLICABLE",
    ),
    "graphql": _web(
        "/user?id=1", extra_args=("--mode", "graphql"),
        expected="GRAPHQL_NOT_APPLICABLE",
    ),
    "bucket_upload": _web("/", expected="S3_PERMISSIONS_NEGATIVE"),
    "sn1per": _web("/", expected="VULNERABILITY_SCAN_NEGATIVE"),
    # Shims that need no engine: they probe the local target themselves.
    "wpscan": _web("/", expected="WPSCAN_NEGATIVE"),
    "ai-surface": _web("/", expected="AI_SURFACE_NEGATIVE"),
    "dnsx": _host("localhost", expected="DNS_RESOLUTION_NEGATIVE"),
    "list": _file("contracts", expect_stdout=_directory_listing("contracts")),
    "finding_verifier": _web(
        "/user?id=1",
        extra_args=("--finding-type", "sqli"),
        json_keys=("success", "verified", "reason"),
        # Exit 1 is its documented "not verified" contract when the feature
        # flag is off; it is a result, not a crash.
        returncodes=(0, 1),
    ),
    "llm_exploit_sample": _web(
        "/user?id=1", extra_args=("--param", "id", "--vector", "sqli")
    ),
    # SAST/SCA shims delegate to installed engines where present and emit an
    # explicit coverage-gap finding (attributed to the tool) where they are not.
    "bandit": _file(live_timeout=240),
    "brakeman": _file(live_timeout=240),
    "eslint": _file(live_timeout=240),
    "gosec": _file(live_timeout=240),
    "phpcs": _file(live_timeout=240),
    "spotbugs": _file(live_timeout=240),
    "pip-audit": _file(),
}

#: Why a tool has no offline live target, when its entrypoint exists but cannot
#: be exercised here. Tools missing a binary get their own PATH reason instead.
_NO_OFFLINE: dict[str, str] = {
    "amass": "passive enumeration asks external data sources; no offline target",
    "gau": "passive enumeration asks external data sources; no offline target",
    "subfinder": "passive enumeration asks external data sources; no offline target",
    "waybackurls": "passive enumeration asks external data sources; no offline target",
    "chaos": "passive enumeration asks external data sources; no offline target",
    "uncover": "exposure lookup asks an external data source; no offline target",
    "github-endpoints": "repository search asks api.github.com; no offline target",
    "httpx": "the 'httpx' on PATH is the Python library CLI, not the Go scanner",
    "npm-audit": "requires a project directory with package.json and a lockfile",
    "testssl": "requires a TLS endpoint; the fixture serves plain HTTP",
    "playwright-bola": "requires the playwright package and a browser",
    "playwright-privesc": "requires the playwright package and a browser",
    "playwright-xss": "requires the playwright package and a browser",
}

#: Tools launched in-process through ``tools/run_agent_tool.py``.
_AGENT: set[str] = {
    "ai_vuln_scanner",
    "assessment_orchestrator",
    "attack_path_generator",
    "attack_surface_mapper",
    "browser_security_operator",
    "cloud_metadata_probe",
    "engagement_analytics_engine",
    "evidence_intelligence_engine",
    "executive_report_generator",
    "finding_correlation_engine",
    "infrastructure_security_analyzer",
    "secure_code_intelligence_engine",
    "threat_intelligence_aggregator",
    "verification_agent",
    "vulnerability_knowledge_engine",
    "web_scanner",
    "workflow_intelligence_engine",
}

#: Documented output for engines that cannot be installed here: the output and
#: the finding type it must produce.
_SAMPLES: dict[str, tuple[str, str]] = {
    "sqlmap": (SQLMAP_INJECTION_SAMPLE, "SQL_INJECTION"),
    "dalfox": (DALFOX_XSS_SAMPLE, "XSS"),
    "nuclei": (NUCLEI_SAMPLE, "SQL Injection"),
    "nikto": (NIKTO_SAMPLE, "WEB_SERVER_VULNERABILITY"),
    "nmap": (NMAP_SAMPLE, "OPEN_PORT"),
    "httpx": (HTTPX_SAMPLE, "HTTP_ENDPOINT"),
    "katana": (KATANA_SAMPLE, "CRAWLED_ENDPOINT"),
    "gospider": (GOSPIDER_SAMPLE, "DISCOVERED_ENDPOINT"),
    "ffuf": (FFUF_SAMPLE, "DIRECTORY_FOUND"),
    "naabu": (NAABU_SAMPLE, "OPEN_PORT"),
    "gitleaks": (GITLEAKS_SAMPLE, "SECRET_LEAK"),
    "trivy": (TRIVY_SAMPLE, "DEPENDENCY_VULNERABILITY"),
    "semgrep": (SEMGREP_SAMPLE, "CODE_VULNERABILITY"),
    "commix": (COMMIX_SAMPLE, "COMMAND_INJECTION"),
    "npm-audit": (NPM_AUDIT_SAMPLE, "DEPENDENCY_VULNERABILITY"),
    "testssl": (TESTSSL_SAMPLE, "TLS_VULNERABILITY"),
    "subfinder": (SUBFINDER_SAMPLE, "SUBDOMAIN_DISCOVERY"),
    "amass": (AMASS_SAMPLE, "SUBDOMAIN_DISCOVERY"),
    "gau": (GAU_SAMPLE, "KNOWN_URL"),
    "waybackurls": (WAYBACKURLS_SAMPLE, "HISTORICAL_URL"),
    "bandit": (BANDIT_SAMPLE, "BANDIT_B608"),
    "pip-audit": (PIP_AUDIT_SAMPLE, "DEPENDENCY_VULNERABILITY"),
    "wpscan": (WPSCAN_SAMPLE, "WP_DB_BACKUP"),
    # No dedicated parser: the sample is the normalized finding record.
    "masscan": (MASSCAN_SAMPLE, "OPEN_PORT"),
    "cloud_enum": (CLOUD_ENUM_SAMPLE, "PUBLIC_CLOUD_BUCKET"),
    "s3scanner": (S3SCANNER_SAMPLE, "PUBLIC_S3_BUCKET"),
    "shuffledns": (SHUFFLEDNS_SAMPLE, "SUBDOMAIN_DISCOVERY"),
    "chaos": (CHAOS_SAMPLE, "CHAOS_NEGATIVE"),
    "uncover": (UNCOVER_SAMPLE, "UNCOVER_NEGATIVE"),
    "github-endpoints": (GITHUB_ENDPOINTS_SAMPLE, "GITHUB_ENDPOINTS_NEGATIVE"),
    "playwright-bola": (PLAYWRIGHT_BOLA_SAMPLE, "BOLA"),
    "playwright-privesc": (PLAYWRIGHT_PRIVESC_SAMPLE, "PRIVILEGE_ESCALATION"),
    "playwright-xss": (PLAYWRIGHT_XSS_SAMPLE, "XSS"),
}

#: Explicit family assignments where capabilities alone are ambiguous.
_FAMILY_OVERRIDES: dict[str, Family] = {
    "login": Family.AUTH,
    "register": Family.AUTH,
    "sqlmap": Family.INJECTION,
    "sqli_polyglot": Family.INJECTION,
    "llm_polyglot": Family.INJECTION,
    "commix": Family.INJECTION,
    "injector": Family.INJECTION,
    "hydra": Family.AUTH,
    "dalfox": Family.XSS,
    "playwright-xss": Family.XSS,
    "session_hijack": Family.AUTHZ,
    "jwt_tool": Family.AUTHZ,
    "playwright-bola": Family.AUTHZ,
    "playwright-privesc": Family.AUTHZ,
    "llm_exploit_sample": Family.LLM,
    "finding_verifier": Family.VERIFIER,
    "verification_agent": Family.VERIFIER,
    "bandit": Family.SAST,
    "semgrep": Family.SAST,
    "brakeman": Family.SAST,
    "gosec": Family.SAST,
    "eslint": Family.SAST,
    "phpcs": Family.SAST,
    "spotbugs": Family.SAST,
    "pip-audit": Family.SCA,
    "npm-audit": Family.SCA,
    "trivy": Family.SCA,
    "nmap": Family.NETWORK,
    "naabu": Family.NETWORK,
    "masscan": Family.NETWORK,
    "list": Family.RECON,
    "nuclei": Family.SCANNER,
    "nikto": Family.SCANNER,
    "sn1per": Family.SCANNER,
    "wpscan": Family.SCANNER,
    "testssl": Family.SCANNER,
}


def _family_for(name: str, capabilities: tuple[str, ...]) -> Family:
    if name in _AGENT:
        return Family.AGENT
    if name in _FAMILY_OVERRIDES:
        return _FAMILY_OVERRIDES[name]
    if "sast" in capabilities:
        return Family.SAST
    if "sca" in capabilities:
        return Family.SCA
    if "port_scanning" in capabilities:
        return Family.NETWORK
    if "web_recon" in capabilities:
        return Family.RECON
    return Family.SCANNER


def build_specs() -> dict[str, ToolSpec]:
    """One spec for every tool definition in the repository."""
    specs: dict[str, ToolSpec] = {}
    for name, tool in all_tools().items():
        live = _LIVE.get(name, _Live())
        sample = _SAMPLES.get(name)
        specs[name] = ToolSpec(
            name=name,
            family=_family_for(name, tool.capabilities),
            fixture=live.fixture,
            target_path=live.target_path,
            target_literal=live.target_literal,
            extra_args=live.extra_args,
            expected_finding_type=(sample[1] if sample else None) or live.expected,
            expect_json_keys=live.json_keys,
            accept_returncodes=live.returncodes,
            sample_output=sample[0] if sample else None,
            structured_sample=bool(sample) and parser_for(name) is None,
            documented_output=live.expect_stdout,
            notes=live.notes or _NO_OFFLINE.get(name, ""),
            live_timeout=live.live_timeout,
        )
    return specs


TOOL_SPECS: dict[str, ToolSpec] = build_specs()


# ── Live-run plumbing ───────────────────────────────────────────────────

_RUN_CACHE: dict[str, tuple[int, str, str]] = {}

#: Every live tool run is bound to one throwaway engagement in an isolated
#: store. W1.1 refuses an unbound security-tool call, so the verifier supplies
#: the same binding the production runners do — without writing evidence or
#: findings into the user's ~/.argus store or database.
_VERIFICATION_ENGAGEMENT_ID = "eng-tool-verification"
_VERIFICATION_STORE = tempfile.mkdtemp(prefix="argus-tool-verification-")
atexit.register(shutil.rmtree, _VERIFICATION_STORE, True)
_VERIFICATION_DB = os.path.join(_VERIFICATION_STORE, "assessments.db")
_VERIFICATION_ENV = {
    "ARGUS_ENGAGEMENT_ID": _VERIFICATION_ENGAGEMENT_ID,
    "ARGUS_SPEC_DB": _VERIFICATION_DB,
    "ARGUS_CONTINUITY_DB": _VERIFICATION_DB,
    "ARGUS_LOCAL_DB": _VERIFICATION_DB,
    "ARGUS_RUN_DB": _VERIFICATION_DB,
    "ARGUS_DATA_DIR": os.path.join(_VERIFICATION_STORE, "data"),
    "ARGUS_LOCAL_MODE": "1",
}


def _target_argv(tool) -> list[str]:
    """The argv fragment that passes a target URL to this tool."""
    for param in tool.parameters:
        if param.get("name") == "target":
            flag = param.get("flag")
            return [flag] if flag else []
    return []


#: The suite proves the tools' deterministic detection logic (differentials,
#: parsing, verdicts), not local-model latency: pin the polyglot shims to
#: their built-in payload sets so a present-but-slow model can't blow the
#: live-run cap. These are the only tools that read these variables, and the
#: built-ins are complete detectors by design. The live-model loop is proven
#: manually against Juice Shop (all four vectors, observed verdicts), not here.
_LLM_FAST_FALLBACK = {
    "ARGUS_LOCAL_LLM_TIMEOUT": "5",
    "ARGUS_LOCAL_LLM_BUDGET": "5",
}
_LLM_PINNED = ("llm_polyglot", "sqli_polyglot")


def _run_live(spec: ToolSpec) -> tuple[int, str, str] | None:
    """Run the tool once per session; cache (returncode, stdout, stderr)."""
    if spec.name in _RUN_CACHE:
        return _RUN_CACHE[spec.name]

    tool = all_tools()[spec.name]
    available, _ = tool.available()
    if not available:
        return None

    overlay = dict(_VERIFICATION_ENV)
    if spec.name in _LLM_PINNED:
        overlay.update(_LLM_FAST_FALLBACK)
    result = tool.run(
        *_target_argv(tool),
        spec.target(),
        *spec.extra_args,
        timeout=spec.live_timeout,
        env_overlay=overlay,
    )
    if result is None:
        return None
    # Keep the streams separate: a JSON stdout contract must not be judged on
    # the tool's stderr logging (finding_verifier logs to stderr by design).
    _RUN_CACHE[spec.name] = (result.returncode, result.stdout or "", result.stderr or "")
    return _RUN_CACHE[spec.name]


def _structured_result(raw: str) -> list[dict] | None:
    """Findings a tool emitted as a JSON array of finding records."""
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(payload, dict):
        payload = payload.get("findings")
    if not isinstance(payload, list) or not all(
        isinstance(item, dict) for item in payload
    ):
        return None
    return payload


# ── Verifiers ───────────────────────────────────────────────────────────


@dataclass
class ToolRunVerifier:
    """Executes the tool against a controlled target and parses its output."""

    spec: ToolSpec

    @property
    def tool_name(self) -> str:
        return self.spec.name

    # ── levels ──────────────────────────────────────────────────────────

    def verify_integration(self, fixture_url: str | None = None) -> VerificationResult:
        """The tool's real entrypoint runs against a controlled local target."""
        if not self.spec.live:
            available, reason = all_tools()[self.tool_name].available()
            return self._skip(
                VerificationLevel.INTEGRATION,
                "integration_test",
                (self.spec.notes or "no offline target for this tool")
                if available
                else reason,
            )

        run = _run_live(self.spec)
        if run is None:
            _, reason = all_tools()[self.tool_name].available()
            return self._skip(VerificationLevel.INTEGRATION, "integration_test", reason)

        returncode, stdout, stderr = run
        output = f"{stdout}\n{stderr}".strip()
        traceback_seen = "Traceback (most recent call last)" in output
        passed = (
            returncode in self.spec.accept_returncodes
            and bool(output.strip())
            and not traceback_seen
        )
        evidence = {
            "target": self.spec.target(),
            "returncode": returncode,
            "output_head": output[:600],
        }
        if passed:
            return VerificationResult.ok(
                self.tool_name,
                "integration_test",
                VerificationLevel.INTEGRATION,
                **evidence,
            )
        return VerificationResult.fail(
            self.tool_name,
            "integration_test",
            VerificationLevel.INTEGRATION,
            (
                "tool crashed with a traceback"
                if traceback_seen
                else f"tool exited {returncode} against the live target"
            ),
            **evidence,
        )

    def verify_end_to_end(self, fixture_url: str | None = None) -> VerificationResult:
        """The tool's output becomes the finding (or explicit negative) it claims."""
        if self.spec.sample_output is not None:
            return self._verify_sample(self.spec.sample_output)

        if not self.spec.live:
            return self._skip(
                VerificationLevel.END_TO_END,
                "end_to_end_test",
                "no fixture or documented output to verify against",
            )
        run = _run_live(self.spec)
        if run is None:
            _, reason = all_tools()[self.tool_name].available()
            return self._skip(VerificationLevel.END_TO_END, "end_to_end_test", reason)
        return self._verify_live_output(run[1], run[2])

    # ── output → finding ────────────────────────────────────────────────

    def _verify_sample(self, raw: str) -> VerificationResult:
        """Documented output must yield the expected finding."""
        if self.spec.structured_sample:
            records = _structured_result(raw)
            if records is None:
                return self._fail(
                    VerificationLevel.END_TO_END,
                    "end_to_end_test",
                    "documented output is not a JSON finding array",
                )
            return self._judge(
                records, "documented output", "documented output -> normalized record"
            )

        findings = parse_tool_output(self.tool_name, raw)
        if findings is None:
            return self._fail(
                VerificationLevel.END_TO_END,
                "end_to_end_test",
                "no product parser for this tool's output",
            )
        return self._judge(
            findings, "documented output", "documented output -> parser -> finding"
        )

    def _verify_live_output(self, stdout: str, stderr: str) -> VerificationResult:
        if self.spec.documented_output is not None:
            return self._judge_documented_output(stdout)

        # A JSON contract is about the tool's stdout: a human-readable log line
        # on stderr (ScanLogger's own output) must not invalidate it.
        if self.spec.expect_json_keys:
            return self._judge_json_contract(stdout)

        # Text parsers may legitimately need stderr (many scanners log their
        # findings there), so they keep seeing the combined output.
        output = f"{stdout}\n{stderr}".strip()

        findings = parse_tool_output(self.tool_name, output)
        if not findings:
            # A tool parser may not recognise the normalized records a shim
            # emits; fall back to the records themselves. A shim also writes
            # its engagement-attach log line to stderr, so a JSON stdout
            # contract is judged on stdout alone before the run is called empty.
            records = _structured_result(output) or _structured_result(stdout)
            if records:
                return self._judge(records, "live run", "live run -> normalized record")
            if findings is None:
                if output.strip() and any(
                    marker in output.lower() for marker in NEGATIVE_MARKERS
                ):
                    return VerificationResult.ok(
                        self.tool_name,
                        "end_to_end_test",
                        VerificationLevel.END_TO_END,
                        path="live run -> explicit negative (no parser)",
                    )
                return self._fail(
                    VerificationLevel.END_TO_END,
                    "end_to_end_test",
                    "no parser and no explicit outcome in tool output",
                )

        if self.spec.expected_finding_type:
            return self._judge(findings, "live run", "live run -> parser -> finding")
        if findings or any(marker in output.lower() for marker in NEGATIVE_MARKERS):
            return VerificationResult.ok(
                self.tool_name,
                "end_to_end_test",
                VerificationLevel.END_TO_END,
                finding_types=[f.get("type") for f in findings],
                path="live run -> parser -> explicit outcome",
            )
        return self._fail(
            VerificationLevel.END_TO_END,
            "end_to_end_test",
            "live run produced neither a finding nor an explicit negative",
        )

    # ── shared result checks ────────────────────────────────────────────

    def _judge(
        self, records: list[dict], origin: str, path: str
    ) -> VerificationResult:
        """Shape and expected type must hold for the findings an output produced."""
        types = [record.get("type") for record in records]
        problems = finding_shape_problems(records)
        if problems:
            return self._fail(
                VerificationLevel.END_TO_END,
                "end_to_end_test",
                "; ".join(problems),
                finding_types=types,
            )
        expected = self.spec.expected_finding_type
        if expected and expected not in types:
            return self._fail(
                VerificationLevel.END_TO_END,
                "end_to_end_test",
                f"{origin} produced {types}, expected {expected}",
                finding_types=types,
            )
        return VerificationResult.ok(
            self.tool_name,
            "end_to_end_test",
            VerificationLevel.END_TO_END,
            finding_types=types,
            parsed_findings=len(records),
            path=path,
        )

    def _judge_documented_output(self, output: str) -> VerificationResult:
        """An enumeration tool's stdout must be its documented listing.

        ``list`` prints directory entries and has no finding parser; its
        documented contract is the listing itself (directories suffixed with
        ``/``). Comparing against an independently computed listing proves path
        resolution and rendering, not a finding, and is never used for a tool
        that claims findings.
        """
        live = [line.strip() for line in output.splitlines() if line.strip()]
        documented = [
            line for line in (self.spec.documented_output or "").splitlines() if line
        ]
        if live != documented:
            return self._fail(
                VerificationLevel.END_TO_END,
                "end_to_end_test",
                f"live listing {live[:10]} != documented entries {documented[:10]}",
                live_head=live[:20],
                documented_head=documented[:20],
            )
        return VerificationResult.ok(
            self.tool_name,
            "end_to_end_test",
            VerificationLevel.END_TO_END,
            entries=len(live),
            path="live run -> documented listing",
        )

    def _judge_json_contract(self, output: str) -> VerificationResult:
        """A tool whose documented result is a JSON object with named keys."""
        try:
            payload = json.loads(output)
        except json.JSONDecodeError:
            return self._fail(
                VerificationLevel.END_TO_END,
                "end_to_end_test",
                "output is not JSON",
                output_head=output[:600],
            )
        missing = [key for key in self.spec.expect_json_keys if key not in payload]
        if missing:
            return self._fail(
                VerificationLevel.END_TO_END,
                "end_to_end_test",
                f"missing output keys: {missing}",
                keys=sorted(payload)[:20],
            )
        return VerificationResult.ok(
            self.tool_name,
            "end_to_end_test",
            VerificationLevel.END_TO_END,
            output_keys=sorted(payload)[:20],
            path="live run -> structured result",
        )

    def _fail(
        self, level: VerificationLevel, test_name: str, reason: str, **evidence: Any
    ) -> VerificationResult:
        return VerificationResult.fail(
            self.tool_name, test_name, level, reason, **evidence
        )

    def _skip(
        self, level: VerificationLevel, test_name: str, reason: str
    ) -> VerificationResult:
        return VerificationResult.skip(self.tool_name, test_name, level, reason)


@dataclass
class AgentToolVerifier:
    """Verifies an in-process agent tool is wired to a real implementation."""

    spec: ToolSpec

    @property
    def tool_name(self) -> str:
        return self.spec.name

    def _resolve(self):
        from tools.run_agent_tool import resolve_tool_class

        return resolve_tool_class(self.tool_name)

    def _resolve_failure(
        self, test_name: str, level: VerificationLevel, exc: Exception
    ) -> VerificationResult:
        """A missing Python dependency is environmental; anything else is a defect."""
        message = str(exc)
        if "No module named" in message or "ModuleNotFoundError" in message:
            return VerificationResult.skip(
                self.tool_name, test_name, level, f"missing Python dependency: {message}"
            )
        return VerificationResult.fail(
            self.tool_name,
            test_name,
            level,
            f"tool is not wired to an implementation: {message}",
        )

    def _implementation(self):
        """Resolve the concrete AbstractTool subclass, or raise."""
        from tool_core.base import AbstractTool

        tool_class = self._resolve()
        if not (isinstance(tool_class, type) and issubclass(tool_class, AbstractTool)):
            raise TypeError(f"{tool_class!r} is not an AbstractTool subclass")
        return tool_class

    def verify_integration(self, fixture_url: str | None = None) -> VerificationResult:
        """The launcher's allowlist resolves the tool to an AbstractTool subclass."""
        started = time.monotonic()
        try:
            tool_class = self._implementation()
        except Exception as exc:
            return self._resolve_failure(
                "integration_test", VerificationLevel.INTEGRATION, exc
            )
        result = VerificationResult.ok(
            self.tool_name,
            "integration_test",
            VerificationLevel.INTEGRATION,
            implementation=f"{tool_class.__module__}.{tool_class.__name__}",
            launcher="tools/run_agent_tool.py",
        )
        result.duration_seconds = time.monotonic() - started
        return result

    def verify_end_to_end(self, fixture_url: str | None = None) -> VerificationResult:
        """The implementation declares its name and overrides execute()."""
        from tool_core.base import AbstractTool

        try:
            tool_class = self._implementation()
        except Exception as exc:
            return self._resolve_failure(
                "end_to_end_test", VerificationLevel.END_TO_END, exc
            )

        instance = tool_class()
        declared = getattr(instance, "tool_name", None)
        if declared != self.tool_name:
            return VerificationResult.fail(
                self.tool_name,
                "end_to_end_test",
                VerificationLevel.END_TO_END,
                f"implementation declares tool_name={declared!r}",
                implementation=tool_class.__name__,
            )
        if tool_class.execute is AbstractTool.execute:
            return VerificationResult.fail(
                self.tool_name,
                "end_to_end_test",
                VerificationLevel.END_TO_END,
                "implementation does not override execute()",
                implementation=tool_class.__name__,
            )
        return VerificationResult.ok(
            self.tool_name,
            "end_to_end_test",
            VerificationLevel.END_TO_END,
            implementation=f"{tool_class.__module__}.{tool_class.__name__}",
            overrides_execute=True,
            capabilities=list(all_tools()[self.tool_name].capabilities),
        )


@dataclass
class AuthToolVerifier:
    """Delegates to the bespoke login/register verifiers."""

    spec: ToolSpec

    @property
    def tool_name(self) -> str:
        return self.spec.name

    def _verifier(self, fixture_url: str | None):
        url = fixture_url or fixture_url_for("html-forms")
        if self.tool_name == "login":
            from tests.test_login_tool_verification import LoginCapabilityVerifier

            return LoginCapabilityVerifier(url)
        from tests.test_register_tool_verification import RegisterCapabilityVerifier

        return RegisterCapabilityVerifier(url)

    def verify_integration(self, fixture_url: str | None = None) -> VerificationResult:
        return self._verifier(fixture_url).verify_integration(fixture_url)

    def verify_end_to_end(self, fixture_url: str | None = None) -> VerificationResult:
        return self._verifier(fixture_url).verify_end_to_end(fixture_url)


def build_verifier(spec: ToolSpec):
    """The capability verifier for a tool's family."""
    # Only the login/register tools have the bespoke auth-scenario verifier.
    # Other auth tools (hydra) run through ToolRunVerifier against their own
    # fixture, like every other live tool.
    if spec.family is Family.AUTH and spec.name in ("login", "register"):
        return AuthToolVerifier(spec)
    if spec.family is Family.AGENT:
        return AgentToolVerifier(spec)
    return ToolRunVerifier(spec)
