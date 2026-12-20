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
import logging
import os
import threading
from typing import Any

logger = logging.getLogger(__name__)

#: (engagement_id, identity) -> subprocess auth environment.
_CREDENTIALS: dict[tuple[str, str], dict[str, str]] = {}
#: Keys whose session is known to be expired. They must pause for operator
#: credentials instead of running unauthenticated (which reads as a clean
#: negative) or with stale cookies.
_EXPIRED: set[tuple[str, str]] = set()
_LOCK = threading.Lock()

#: Tools whose subprocess implementation reads the ARGUS_AUTH_* variables.
#: Everything else gets no credentials at all; CLI tools with their own auth
#: injectors (sqlmap, nuclei, ffuf, ...) receive flags instead.
#: Entries are the tool definition names the runner actually dispatches, with
#: script names kept as aliases for callers that use them directly.
AUTH_ENV_TOOLS: frozenset[str] = frozenset({
    # request_surface-based shims read HEADERS/COOKIES/BEARER/CSRF
    "llm_polyglot",
    "sqli_polyglot",
    "llm_exploit_sample",
    "request_surface",
    "sqlmap",
    "sqlmap_shim",
    "llm_polyglot_shim",
    "sqli_polyglot_shim",
    "injector",
    "injector_shim",
    # playwright XSS reads HEADERS/COOKIES/BEARER
    "playwright-xss",
    "playwright_xss",
    "xss_verify",
    # api_spec_scan.py (api-spec and graphql definitions) reads API_AUTH_HEADER
    "api-spec",
    "graphql",
    "api_spec_scan",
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
    # api_spec_scan.py (api-spec/graphql) reads one "Name: value" header line.
    # Derive it from the same session so a tool that only understands that
    # transport still receives the identity's credentials.
    if entry:
        auth_header = ""
        for key_name, value in headers.items():
            if key_name.lower() == "authorization" and value:
                auth_header = value
                break
        if not auth_header and bearer:
            auth_header = f"Bearer {bearer}"
        if auth_header:
            entry["ARGUS_API_AUTH_HEADER"] = (
                auth_header
                if auth_header.lower().startswith("authorization:")
                else f"Authorization: {auth_header}"
            )
    with _LOCK:
        if entry:
            _CREDENTIALS[key] = entry
            _EXPIRED.discard(key)
        else:
            _CREDENTIALS.pop(key, None)
            _EXPIRED.discard(key)


def register_context(
    identity: str, context: Any, engagement_id: str = ""
) -> None:
    """Register one identity's AuthContext into its isolated env.

    This is the one adapter between an AuthContext and the subprocess
    transport. It only extracts transport headers/cookies; the credentials
    never touch ``os.environ`` or a log line.
    """
    if context is None:
        return
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    bearer = ""
    authorization = getattr(context, "authorization", "") or ""
    cookie_string = getattr(context, "cookie_string", "") or ""
    if authorization.lower().startswith("bearer "):
        bearer = authorization[7:].strip()
    elif authorization:
        headers["Authorization"] = authorization
    if cookie_string:
        headers["Cookie"] = cookie_string
        for part in cookie_string.split(";"):
            name, _, value = part.strip().partition("=")
            if name and value:
                cookies[name] = value
    session = getattr(context, "session", None)
    if session is not None:
        try:
            for name, value in session.cookies.items():
                cookies.setdefault(name, value)
        except Exception:  # noqa: BLE001 - a session without cookies is valid
            logger.debug("Could not read session cookies", exc_info=True)
        try:
            auth_header = session.headers.get("Authorization", "")
            if auth_header and "Authorization" not in headers:
                headers["Authorization"] = auth_header
                if auth_header.lower().startswith("bearer "):
                    bearer = bearer or auth_header[7:].strip()
        except Exception:  # noqa: BLE001 - a session without headers is valid
            logger.debug("Could not read session headers", exc_info=True)
    register_identity(
        identity,
        headers=headers,
        cookies=cookies,
        bearer=bearer,
        csrf_token=getattr(context, "csrf_token", "") or "",
        engagement_id=engagement_id,
    )


def mark_expired(identity: str, engagement_id: str = "") -> None:
    """Forget a session's credentials and record that it must pause."""
    key = (engagement_id or "", identity or "default")
    with _LOCK:
        _CREDENTIALS.pop(key, None)
        _EXPIRED.add(key)


def forget_engagement(engagement_id: str) -> None:
    """Drop credentials and expiry state for one engagement only."""
    with _LOCK:
        keys = [key for key in _CREDENTIALS if key[0] == engagement_id]
        keys += [key for key in _EXPIRED if key[0] == engagement_id]
        for key in keys:
            _CREDENTIALS.pop(key, None)
            _EXPIRED.discard(key)


def expired_identities(engagement_id: str | None = None) -> list[str]:
    with _LOCK:
        return sorted(
            {
                ident
                for (eng, ident) in _EXPIRED
                if engagement_id is None or eng == engagement_id
            }
        )


def _expired(identity: str, engagement_id: str) -> bool:
    key = (engagement_id or "", identity or "default")
    with _LOCK:
        return key in _EXPIRED


def _raise_expired(identity: str, engagement_id: str) -> None:
    from agent.auth_sessions import AuthExpiredError

    raise AuthExpiredError(
        engagement_id,
        identity,
        "the stored session expired; provide fresh operator credentials",
    )


def hydrate_from_checkpoints(engagement_id: str) -> list[str]:
    """Load encrypted checkpoints for an engagement into this process.

    A login or register tool runs in its own subprocess; its encrypted
    checkpoint is the one store both processes can read. Loading is explicit
    at the transport boundary and never logs a credential.
    """
    if not engagement_id:
        return []
    if not os.environ.get("DATABASE_URL") or not os.environ.get("AUTH_CHECKPOINT_KEY"):
        return []
    if os.environ.get("ARGUS_LOCAL_MODE", "").lower() in ("1", "true"):
        return []
    try:
        from agent.auth_checkpoint import load_auth_checkpoints
    except Exception:  # noqa: BLE001 - checkpoints are optional
        return []
    loaded = load_auth_checkpoints(engagement_id)
    identities: list[str] = []
    for identity, context in loaded:
        register_context(identity, context, engagement_id)
        identities.append(identity)
    return identities


def _resolve(identity: str, engagement_id: str | None) -> dict[str, str]:
    if engagement_id is not None:
        # An explicit engagement is an isolation boundary: only that exact
        # pair may resolve. Falling back to an unscoped registration would
        # hand one engagement's tool call credentials from another context.
        key = (engagement_id, identity)
        if key in _EXPIRED:
            _raise_expired(identity, engagement_id)
        return dict(_CREDENTIALS.get(key, {}))
    key = ("", identity)
    if key in _EXPIRED:
        _raise_expired(identity, "")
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
    An identity whose session expired raises ``AuthExpiredError`` so the
    caller pauses instead of scanning anonymously.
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
    if len(identities) == 1:
        return env_for(identities[0], engagement_id)
    if not identities:
        expired = expired_identities(engagement_id)
        if len(expired) == 1:
            _raise_expired(expired[0], engagement_id or "")
    return {}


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
        _EXPIRED.clear()


def main(argv: list[str] | None = None) -> int:
    """Print the isolated auth environment for one native tool invocation.

    Used by the TUI direct-spawn path so a saved encrypted checkpoint is
    hydrated into this short-lived helper process only. Credentials go to
    stdout as JSON and never appear in argv, prompts or logs. Exit code 4
    means the stored session expired and the caller must pause for operator
    credentials.
    """
    import argparse
    import sys

    parser = argparse.ArgumentParser(
        description="Resolve ARGUS_AUTH_* values for one tool invocation."
    )
    parser.add_argument("--engagement-id", default="")
    parser.add_argument("--tool", default="")
    parser.add_argument("--identity", default="")
    args = parser.parse_args(argv)

    if not tool_accepts_auth(args.tool):
        print("{}")
        return 0
    try:
        hydrate_from_checkpoints(args.engagement_id)
        env = env_for_invocation(args.identity or None, args.engagement_id or None)
    except Exception as exc:  # noqa: BLE001 - classify expiry without echoing secrets
        from agent.auth_sessions import AuthExpiredError

        if isinstance(exc, AuthExpiredError):
            print(f"auth session expired: {exc}", file=sys.stderr)
            return 4
        print(
            f"auth checkpoint hydration failed: {type(exc).__name__}",
            file=sys.stderr,
        )
        return 2
    print(json.dumps(env, sort_keys=True))
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
