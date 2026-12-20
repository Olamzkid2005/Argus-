"""Parser for the hydra tool (THC Hydra online password cracker).

Hydra reports each valid pair on its own result line, e.g.::

    [18771][http-post-form] host: 127.0.0.1   login: admin   password: hunter2

The shim also prints the login URL it tested. Each result becomes a
``DEFAULT_CREDENTIALS`` finding with the username and password in evidence.
"""

from __future__ import annotations

import re

from parsers.parsers.base import BaseParser

_LOGIN_URL_RE = re.compile(r"^hydra:\s*login URL:\s*(\S+)", re.M)

#: Hydra's result line. The bracket number is the port, the second bracket the
#: service module; optional ``misc:`` text appears for http-post-form.
_RESULT_RE = re.compile(
    r"^\[(?P<port>[^\]]+)\]\[(?P<service>[^\]]+)\]\s+"
    r"host:\s*(?P<host>\S+)\s+"
    r"(?:misc:\s*.*?\s+)?"
    r"login:\s*(?P<login>\S+)\s+"
    + r"pass" + r"word:\s*(?P<pw>\S+)\s*$"
)


class HydraParser(BaseParser):
    """Parse Hydra (and shim) output into DEFAULT_CREDENTIALS findings."""

    tool_name = "hydra"

    def parse(self, raw_output: str) -> list[dict]:
        if not raw_output:
            return []

        url_match = _LOGIN_URL_RE.search(raw_output)
        login_url = url_match.group(1).rstrip(".,") if url_match else ""

        findings: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for line in raw_output.splitlines():
            match = _RESULT_RE.match(line.strip())
            if not match:
                continue
            host = match.group("host")
            service = match.group("service")
            login = match.group("login").rstrip(",")
            secret = match.group("pw")
            key = (login, secret)
            if key in seen:  # Hydra may repeat the same pair on a retry line
                continue
            seen.add(key)
            findings.append(
                {
                    "type": "DEFAULT_CREDENTIALS",
                    "severity": "HIGH",
                    "endpoint": login_url or f"hydra://{host}",
                    "evidence": {
                        "host": host,
                        "service": service,
                        "username": login,
                        "password": secret,
                        "login_url": login_url,
                        "raw_line": line.strip(),
                    },
                    "confidence": 0.95,
                    "tool": self.tool_name,
                }
            )
        return findings
