"""Per-invocation identity-scoped auth environment for subprocess tools.

The agent used to export the last successful login into ``os.environ``
(``ARGUS_AUTH_HEADERS``), which is process-global: logging in as Bob silently
replaced Alice's exported credentials, so a later action explicitly taken as
Alice still ran its subprocess with Bob's cookies. It also put every tool's
credentials into one shared environment, handing them to tools that never
needed them.

This module keeps one auth environment per identity and hands it to a tool
invocation only when that tool actually consumes it. Nothing here touches
``os.environ``.

Usage (agent side)::

    register_identity("alice@example.com", headers, cookies, bearer)
    overlay = env_for("alice@example.com") if tool_accepts_auth("llm_polyglot") else {}
    runner.run("llm_polyglot", args, env_overlay=overlay)

Shim side (unchanged): ``request_surface.auth_headers()`` reads
``ARGUS_AUTH_HEADERS`` / ``ARGUS_AUTH_COOKIES`` / ``ARGUS_AUTH_BEARER`` from
the subprocess environment. Those variables now exist only in that child.
"""

from __future__ import annotations

import json
import threading

_IDENTITIES: dict[str, dict[str, str]] = {}
_LOCK = threading.Lock()

#: Tools whose subprocess implementation reads the ARGUS_AUTH_* variables.
#: Everything else gets no credentials at all; CLI tools with their own auth
#: injectors (sqlmap, nuclei, ffuf, ...) receive flags instead.
AUTH_ENV_TOOLS: frozenset[str] = frozenset({
    "llm_polyglot",
    "sqli_polyglot",
    "llm_exploit_sample",
    "request_surface",
    "playwright-xss",
    "playwright_xss",
    "sqlmap_shim",
    "xss_verify",
})


def tool_accepts_auth(tool: str) -> bool:
    """Whether this tool's subprocess consumes an auth environment."""
    return tool in AUTH_ENV_TOOLS


def register_identity(
    identity: str,
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    bearer: str = "",
    csrf_token: str = "",
) -> None:
    """Store (or replace) one identity's subprocess auth environment.

    Only that identity's entry changes; a second login cannot overwrite the
    first, and no other process state is touched.
    """
    key = identity or "default"
    headers = {str(k): str(v) for k, v in (headers or {}).items() if v}
    cookies = {str(k): str(v) for k, v in (cookies or {}).items() if v}
    entry: dict[str, str] = {}
    if headers:
        entry["ARGUS_AUTH_HEADERS"] = json.dumps(headers)
    if cookies:
        entry["ARGUS_AUTH_COOKIES"] = json.dumps(cookies)
    if bearer:
        entry["ARGUS_AUTH_BEARER"] = bearer
    if csrf_token:
        entry["ARGUS_CSRF_TOKEN"] = csrf_token
    with _LOCK:
        if entry:
            _IDENTITIES[key] = entry
        else:
            _IDENTITIES.pop(key, None)


def env_for(identity: str | None) -> dict[str, str]:
    """The isolated environment for exactly this identity ({} when unknown).

    A missing identity returns nothing: an untagged invocation must not
    fall back to whichever user logged in last.
    """
    with _LOCK:
        return dict(_IDENTITIES.get(identity or "", {}))


def env_for_invocation(identity: str | None) -> dict[str, str]:
    """Credentials for a tool call that did not name an identity.

    Only unambiguous cases resolve: exactly one identity registered in this
    process. With two sessions open, an untagged call gets nothing rather
    than guessing whose credentials to use.
    """
    if identity:
        return env_for(identity)
    identities = known_identities()
    return env_for(identities[0]) if len(identities) == 1 else {}


def known_identities() -> list[str]:
    with _LOCK:
        return sorted(_IDENTITIES)


def clear() -> None:
    """Drop every stored identity (tests, and engagement teardown)."""
    with _LOCK:
        _IDENTITIES.clear()
