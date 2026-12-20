"""Parser for injector output — deterministic SSTI / NoSQL / LDAP blocks.

The injector shim prints the same sqlmap-style block the other injection
parsers understand, with its own vector on the ``Type:`` line::

    sqlmap identified the following injection point(s):
    URL: http://127.0.0.1:5000/search?q=1
    Parameter: q
    Type: SSTI
    Title: [injector] ssti: jinja/twig {{7*7}} evaluated 49 server-side
    Payload: MARK{{7*7}}MARK

The finding type comes from the ``Type:`` line, never from the block header.
"""

from __future__ import annotations

import re

from parsers.parsers.base import BaseParser

_TYPE_MAP: tuple[tuple[str, str], ...] = (
    ("SSTI", "SSTI"),
    ("TEMPLATE", "SSTI"),
    ("NOSQL", "NOSQL_INJECTION"),
    ("NO_SQL", "NOSQL_INJECTION"),
    ("LDAP", "LDAP_INJECTION"),
)

_SEVERITY = {
    "SSTI": "HIGH",
    "NOSQL_INJECTION": "HIGH",
    "LDAP_INJECTION": "HIGH",
}

_BLOCK_RE = re.compile(
    r"URL:\s*(?P<url>\S+)\s*\n"
    r"(?:.*?\n)??"
    r"Parameter:\s*(?P<param>[^\n]*)\s*\n"
    r"Type:\s*(?P<type>[^\n]*)\s*\n"
    r"(?:Title:\s*(?P<title>[^\n]*)\s*\n)?"
    r"(?:Payload:\s*(?P<payload>[^\n]*))?"
)


def _finding_type(raw_type: str) -> str:
    value = (raw_type or "").upper().replace("-", "_")
    for needle, finding_type in _TYPE_MAP:
        if needle in value:
            return finding_type
    return "VULNERABILITY"


class InjectorParser(BaseParser):
    """Parse deterministic injector blocks into typed injection findings."""

    tool_name = "injector"

    def parse(self, raw_output: str) -> list[dict]:
        if not raw_output or "injection point" not in raw_output.lower():
            return []

        findings: list[dict] = []
        for match in _BLOCK_RE.finditer(raw_output):
            raw_type = (match.group("type") or "").strip()
            title = (match.group("title") or "").strip()
            finding_type = _finding_type(raw_type)
            url = match.group("url").strip().rstrip(",")
            param = (match.group("param") or "").strip()
            findings.append(
                {
                    "type": finding_type,
                    "severity": _SEVERITY.get(finding_type, "MEDIUM"),
                    "endpoint": f"{url}#{param}" if param else url,
                    "evidence": {
                        "url": url,
                        "parameter": param,
                        "reported_type": raw_type,
                        "title": title,
                        "payload": (match.group("payload") or "").strip(),
                    },
                    "confidence": 0.85,
                    "tool": self.tool_name,
                }
            )
        return findings
