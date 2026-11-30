"""Parser for llm_polyglot output — sqlmap-style blocks, multi-vector.

The shim prints the block sqlmap parsers already recognise, but one block per
confirmed vector, with a ``Type:`` line that names the vector rather than a SQL
technique::

    sqlmap identified the following injection point(s):
    URL: http://127.0.0.1:5000/user?id=1
    Parameter: id
    Type: XSS_REFLECTED
    Title: [xss] Reflected XSS via reflected (raw reflection in executable context)
    Payload: `<svg onload="llmprobe12345">1</svg>`

Reusing the sqlmap parser would report every one of those as SQL_INJECTION:
the block header says "sqlmap". The type has to come from the ``Type:`` line, so
the finding says what the probe actually confirmed (XSS, SSTI, command
injection, SQL injection) instead of crediting a SQL finding to a reflected
XSS.

Reflections the shim marks ``UNCONFIRMED`` are dropped: a token the response
echoes without an executable context is not a finding, and the shim already
excluded them from its own count.
"""

from __future__ import annotations

import re

from parsers.parsers.base import BaseParser

#: ``Type:`` value (upper-cased) -> finding type used by the product.
_TYPE_MAP: tuple[tuple[str, str], ...] = (
    ("XSS", "XSS"),
    ("SSTI", "SSTI"),
    ("TEMPLATE", "SSTI"),
    ("CMDI", "COMMAND_INJECTION"),
    ("COMMAND", "COMMAND_INJECTION"),
    ("RCE", "COMMAND_INJECTION"),
    ("SQL", "SQL_INJECTION"),
    ("BOOLEAN", "SQL_INJECTION"),
    ("ERROR", "SQL_INJECTION"),
    ("TIME", "SQL_INJECTION"),
    ("UNION", "SQL_INJECTION"),
    ("STACKED", "SQL_INJECTION"),
)

#: Severity per reported family. A confirmed reflected XSS is real but not the
#: same claim as an injectable database, so they do not share CRITICAL.
_SEVERITY = {
    "SQL_INJECTION": "CRITICAL",
    "COMMAND_INJECTION": "CRITICAL",
    "SSTI": "HIGH",
    "XSS": "HIGH",
}

_BLOCK_RE = re.compile(
    r"URL:\s*(?P<url>\S+)\s*\n"
    r"(?:.*?\n)??"
    r"Parameter:\s*(?P<param>[^\n]*)\s*\n"
    r"Type:\s*(?P<type>[^\n]*)\s*\n"
    r"(?:Title:\s*(?P<title>[^\n]*)\s*\n)?"
    r"(?:Payload:\s*(?P<payload>[^\n]*))?",
)


def _finding_type(raw_type: str) -> str:
    """Map a shim ``Type:`` value onto a product finding type."""
    value = (raw_type or "").upper().replace("-", "_")
    for needle, finding_type in _TYPE_MAP:
        if needle in value:
            return finding_type
    return "VULNERABILITY"


def _is_unconfirmed(raw_type: str, title: str) -> bool:
    """Whether the shim labelled this probe as not-proven.

    ``*_REFLECTION_ONLY`` types and ``UNCONFIRMED:`` titles mean the target
    echoed the token without proving execution (or template evaluation). Those
    are observations, not findings, and the shim itself excludes them from its
    hit count — the parser must agree, or a reflected ``echo`` becomes a
    COMMAND_INJECTION.
    """
    value = (raw_type or "").upper()
    return (
        "REFLECTION_ONLY" in value
        or "UNCONFIRMED" in value
        or (title or "").strip().upper().startswith("UNCONFIRMED")
        or "NOT PROVEN" in (title or "").upper()
    )


class LlmPolyglotParser(BaseParser):
    """Parse the sqlmap-style block llm_polyglot prints, typed per vector."""

    tool_name = "llm_polyglot"

    def parse(self, raw_output: str) -> list[dict]:
        if not raw_output or "injection point" not in raw_output.lower():
            return []

        findings: list[dict] = []
        for match in _BLOCK_RE.finditer(raw_output):
            title = (match.group("title") or "").strip()
            raw_type = (match.group("type") or "").strip()
            if _is_unconfirmed(raw_type, title):
                continue  # reflection without proven execution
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
