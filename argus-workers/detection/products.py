"""Derive CVE lookup inputs from technology evidence already collected.

The CVE path reuses :class:`cve_finder.CveFinder`, which searches NVD by
vendor/product. This module only translates fingerprints that existing parsers
already wrote (WhatWeb ``plugins``, httpx ``technologies``/``webserver``) into
that shape. It collects nothing new: no host is resolved, no port is probed and
no request is sent.

Products deliberately carry no endpoint, hostname, IP, parameter or payload.
What leaves the process on a lookup is the vendor, product and version strings,
which is what :mod:`detection.cve` documents to the caller.
"""

from __future__ import annotations

import re
from typing import Any

#: Parsers whose technology evidence is trusted for this translation.
TECHNOLOGY_SOURCES = ("whatweb", "httpx")

#: WhatWeb plugins that are not software (location, headers, page metadata).
_NON_SOFTWARE_PLUGINS = frozenset(
    {
        "ip",
        "country",
        "title",
        "html5",
        "script",
        "cookies",
        "email",
        "redirectlocation",
        "uncommonheaders",
        "httpheaders",
        "meta-author",
        "open-graph",
        "passwordfield",
        "frame",
        "object",
        "embed",
    }
)

#: Plugins whose value names the software (``nginx/1.18.0``, ``PHP/7.4.3``).
_VALUE_NAMED_PLUGINS = frozenset({"httpserver", "x-powered-by"})

#: A default vendor hint for common products. It is only a hint: CPE scoring
#: still requires the CPE record itself to name the vendor and the product, so
#: a wrong hint yields no CPE instead of a wrong one.
_VENDOR_HINTS = {
    "apache": "apache",
    "httpd": "apache",
    "tomcat": "apache",
    "nginx": "nginx",
    "openssl": "openssl",
    "php": "php",
    "iis": "microsoft",
    "microsoft-iis": "microsoft",
    "jetty": "eclipse",
    "flask": "pallets",
    "django": "djangoproject",
    "express": "expressjs",
    "jquery": "jquery",
    "wordpress": "wordpress",
    "drupal": "drupal",
    "joomla": "joomla",
    "spring": "vmware",
    "spring_framework": "vmware",
    "log4j": "apache",
    "nodejs": "nodejs",
    "node.js": "nodejs",
    "bootstrap": "getbootstrap",
    "angular": "google",
    "vue.js": "vuejs",
}

_NAME_VERSION_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9][\w.+-]*)\s*(?:[/:]\s*|\s+)(?P<version>\d[\w.+-]*)$"
)
_VERSION_ONLY_RE = re.compile(r"^\d[\w.+-]*$")


def _normalise_name(value: Any) -> str:
    return str(value or "").strip().lower().replace(" ", "_")


def parse_technology(text: Any) -> tuple[str, str | None]:
    """Split ``"Flask:2.0.1"`` / ``"nginx/1.18.0"`` into (name, version)."""
    value = str(text or "").strip()
    if not value:
        return "", None
    match = _NAME_VERSION_RE.match(value)
    if match:
        return _normalise_name(match.group("name")), match.group("version")
    return _normalise_name(value), None


def _vendor_for(name: str) -> str:
    return _VENDOR_HINTS.get(name, "")


def _from_whatweb(plugin: str, value: Any) -> list[tuple[str, str | None]]:
    name = _normalise_name(plugin)
    if not name:
        return []
    text = str(value or "").strip()
    if name in _VALUE_NAMED_PLUGINS:
        parsed = parse_technology(text)
        return [parsed] if parsed[0] else []
    if name in _NON_SOFTWARE_PLUGINS:
        return []
    if _VERSION_ONLY_RE.match(text):
        return [(name, text)]
    parsed_name, parsed_version = parse_technology(text)
    if parsed_name and parsed_version:
        # ``PHP[7.4.3]`` names the product in the key; a value that itself
        # names software and a version (``HTTPServer[nginx/1.18.0]``) is handled
        # above, so keep the key's product when it looks like a product name.
        return [(name, parsed_version)]
    return [(name, None)]


def _httpx_entries(evidence: dict) -> list[tuple[str, str | None]]:
    entries: list[tuple[str, str | None]] = []
    tech = evidence.get("technologies") or evidence.get("tech") or []
    if isinstance(tech, str):
        tech = [item for item in tech.split(",") if item.strip()]
    if isinstance(tech, (list, tuple)):
        entries.extend(parse_technology(item) for item in tech)
    entries.append(parse_technology(evidence.get("webserver")))
    return entries


def collect_products(findings: list[dict]) -> list[dict]:
    """Translate existing technology findings into CveFinder products.

    Args:
        findings: Findings already collected by the assessment.

    Returns:
        Deterministically ordered products, each carrying only
        ``vendor``/``product``/``component``/``version``/``evidence_source``
        and a ``vendor_hint`` flag. No endpoint is included.
    """
    collected: dict[tuple[str, str], dict] = {}
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        tool = str(finding.get("source_tool") or finding.get("tool") or "").lower()
        if tool not in TECHNOLOGY_SOURCES:
            continue
        evidence = finding.get("evidence")
        if not isinstance(evidence, dict):
            continue

        entries: list[tuple[str, str | None]] = []
        if tool == "whatweb":
            plugins = evidence.get("plugins")
            if isinstance(plugins, dict):
                for plugin, value in plugins.items():
                    entries.extend(_from_whatweb(plugin, value))
        else:
            entries.extend(_httpx_entries(evidence))

        for name, version in entries:
            if not name:
                continue
            key = (name, version or "")
            if key in collected:
                continue
            vendor = _vendor_for(name)
            collected[key] = {
                "vendor": vendor,
                "product": name,
                "component": name,
                "version": version,
                "evidence_source": tool,
                "vendor_hint": bool(vendor),
            }

    return [collected[key] for key in sorted(collected)]
