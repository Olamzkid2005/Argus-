"""Per-engagement, per-identity auth environment for subprocess tools.

The agent used to export the last successful login into ``os.environ``
(``ARGUS_AUTH_HEADERS``), which is process-global: logging in as Bob silently
replaced Alice's exported credentials, so a later action explicitly taken as
Alice still ran its subprocess with Bob's cookies. It also put every tool's
credentials into one shared environment, handing them to tools that never
needed them.

This module keeps one auth environment per (engagement, identity) and hands it
to a tool invocation only when that tool actually consumes it. Nothing here
touches ``os.environ``. Keying on the engagement matters too: the same user
can log into two engagements at once, receive two different sessions, and one
must never overwrite the other.

Usage (agent side)::

    register_identity("alice@example.com", engagement_id="eng-1",
                      headers=headers, cookies=cookies, bearer=bearer)
    overlay = env_for("alice@example.com", "eng-1") if tool_accepts_auth("llm_polyglot") else {}
    runner.run("llm_polyglot", args, env_overlay=overlay)

Shim side (unchanged): ``request_surface.auth_headers()`` reads
``ARGUS_AUTH_HEADERS`` / ``ARGUS_AUTH_COOKIES`` / ``ARGUS_AUTH_BEARER`` /
``ARGUS_CSRF_TOKEN`` from the subprocess environment. Those variables now exist
only in that child.
"""

from __future__ import annotations

import json
import threading

#: (engagement_id, identity) -> subprocess auth environment.
_CREDENTIALS: dict[tuple[str, str], dict[str, str]] = {}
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
    engagement_id: str = "",
) -> None:
    """Store (or replace) one engagement+identity subprocess auth environment.

    Only that pair's entry changes: a second login cannot overwrite the
    first user's session, and the same user in another engagement keeps a
    separate entry with its own session cookie.
    """
    key = (engagement_id or "", identity or "default")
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
            _CREDENTIALS[key] = entry
        else:
            _CREDENTIALS.pop(key, None)


def _resolve(identity: str, engagement_id: str | None) -> dict[str, str]:
    if engagement_id is not None:
        exact = _CREDENTIALS.get((engagement_id, identity))
        if exact is not None:
            return dict(exact)
        # Entries registered without an engagement (single-engagement runs,
        # tests and callers that predate scoping) are still addressable.
        return dict(_CREDENTIALS.get(("", identity), {}))
    matches = {
        json.dumps(entry, sort_keys=True): entry
        for (_eng, ident), entry in _CREDENTIALS.items()
        if ident == identity
    }
    # Unscoped lookups are only safe when every registration for this
    # identity carries identical credentials.
    return dict(next(iter(matches.values()))) if len(matches) == 1 else {}


def env_for(identity: str | None, engagement_id: str | None = None) -> dict[str, str]:
    """The isolated environment for exactly this identity ({} when unknown).

    A missing identity returns nothing: an untagged invocation must not
    fall back to whichever user logged in last. When ``engagement_id`` is
    given, another engagement's session for the same user is never returned.
    """
    with _LOCK:
        return _resolve(identity or "", engagement_id)


def env_for_invocation(
    identity: str | None, engagement_id: str | None = None
) -> dict[str, str]:
    """Credentials for a tool call that did not name an identity.

    Only unambiguous cases resolve: exactly one identity registered for this
    engagement (or in the process, when no engagement is known). With two
    sessions open, an untagged call gets nothing rather than guessing whose
    credentials to use.
    """
    if identity:
        return env_for(identity, engagement_id)
    identities = known_identities(engagement_id)
    return env_for(identities[0], engagement_id) if len(identities) == 1 else {}


def known_identities(engagement_id: str | None = None) -> list[str]:
    with _LOCK:
        return sorted({
            ident
            for (eng, ident) in _CREDENTIALS
            if engagement_id is None or eng == engagement_id
        })


def clear() -> None:
    """Drop every stored identity (tests, and engagement teardown)."""
    with _LOCK:
        _CREDENTIALS.clear()
