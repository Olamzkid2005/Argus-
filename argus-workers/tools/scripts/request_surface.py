#!/usr/bin/env python3
"""Shared attack-surface layer for the Argus detection shims.

Before this module the polyglot probes only mutated URL query strings over
GET (forms were flattened to GET URLs, JSON/GraphQL never tested), so a
`supports_api: true` label overstated what the code exercised. This module
provides:

- ``discover_templates``: request templates across four kinds —
  ``get`` (query params), ``post_form`` (URL-encoded bodies), ``post_json``
  (JSON bodies with the same fields, for APIs that accept both), and
  ``graphql`` (string arguments on scalar-returning fields, found via
  introspection).
- ``send``: execute a template with mutated values, returning
  ``(body, status, elapsed)`` or ``None`` on transport failure.
- ``ledger``: append a JSONL coverage entry to ``$ARGUS_COVERAGE_FILE`` when
  set, so Argus knows what it tested, what was inconclusive, and why it
  stopped. Entries are also echoed as ``coverage: {...}`` lines for log parsers.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:  # pragma: no cover - import shim fallback
    from tools.scripts.sqlmap_shim import (  # type: ignore
        _FORM_RE,
        _HREF_RE,
        _INPUT_RE,
        discover,
    )
except Exception:  # pragma: no cover - standalone fallback
    _HREF_RE = re.compile(r"href=[\"']([^\"'#]+)", re.I)
    _FORM_RE = re.compile(
        r"<form[^>]*action=[\"']([^\"']*)[\"'][^>]*>(.*?)</form>", re.I | re.S
    )
    _INPUT_RE = re.compile(r"<input[^>]+name=[\"']([^\"']+)[\"']", re.I)

    def discover(target: str) -> list[str]:  # type: ignore
        return [target] if "?" in target else []


_UA = {"User-Agent": "Mozilla/5.0 (Argus)"}
_FETCH_TIMEOUT = 20

# Environment variables carrying the engagement's authorized auth into
# subprocess shims (the worker passes these through its locked env
# allowlist). The agent exports them from the identity-scoped session
# after login/register; every request below inherits them.
_AUTH_ENV_VARS = (
    "ARGUS_AUTH_HEADERS",  # JSON object of extra headers
    "ARGUS_AUTH_COOKIES",  # JSON object of cookie name -> value
    "ARGUS_AUTH_BEARER",  # raw bearer token
    "ARGUS_API_AUTH_HEADER",  # legacy "Authorization: Bearer <token>" line
)


def _ctx() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def auth_headers() -> dict[str, str]:
    """Authorized auth headers for this engagement, from the environment.

    Returns {} when no auth is configured — probes then run unauthenticated
    and the ledger records that. Never raises: malformed env is ignored so
    a bad cookie export cannot break the whole surface scan.
    """
    headers: dict[str, str] = {}
    raw_cookies = os.environ.get("ARGUS_AUTH_COOKIES", "").strip()
    if raw_cookies:
        try:
            cookies = json.loads(raw_cookies)
            if isinstance(cookies, dict) and cookies:
                headers["Cookie"] = "; ".join(
                    f"{k}={v}" for k, v in cookies.items()
                )
        except (ValueError, AttributeError):
            pass
    bearer = os.environ.get("ARGUS_AUTH_BEARER", "").strip()
    if bearer and "Authorization" not in headers:
        headers["Authorization"] = f"Bearer {bearer}"
    legacy = os.environ.get("ARGUS_API_AUTH_HEADER", "").strip()
    if legacy and ":" in legacy and "Authorization" not in headers:
        name, _, value = legacy.partition(":")
        if name.strip().lower() == "authorization" and value.strip():
            headers["Authorization"] = value.strip()
    raw_headers = os.environ.get("ARGUS_AUTH_HEADERS", "").strip()
    if raw_headers:
        try:
            extra = json.loads(raw_headers)
            if isinstance(extra, dict):
                for k, v in extra.items():
                    headers.setdefault(str(k), str(v))
        except (ValueError, AttributeError):
            pass
    return headers


def _read(url: str, data: bytes | None = None,
          headers: dict | None = None) -> tuple[str, int, float]:
    merged = {**_UA, **auth_headers(), **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=merged)
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=_FETCH_TIMEOUT, context=_ctx()) as resp:
            return resp.read(400_000).decode("utf-8", "replace"), resp.status, (
                time.monotonic() - started
            )
    except urllib.error.HTTPError as http_err:
        # 4xx/5xx IS a server response (CSRF rejections, WAF blocks, error
        # pages) — it carries differential evidence. Only connection-level
        # failures (URLError/OSError) mean "unreachable".
        try:
            body = http_err.read(400_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return body, http_err.code, time.monotonic() - started


def _base_page(target: str) -> str:
    try:
        body, _, _ = _read(target)
        return body
    except (urllib.error.URLError, OSError):
        return ""


_FORM_METHOD_RE = re.compile(r"<form[^>]*>", re.I | re.S)


def _form_is_post(form_tag: str) -> bool:
    return bool(re.search(r"""method\s*=\s*["']?\s*post""", form_tag, re.I))


def _forms(page: str) -> list[tuple[str, str, bool]]:
    """(action, inner_html, is_post) for each form on the page."""
    out: list[tuple[str, str, bool]] = []
    for match in _FORM_METHOD_RE.finditer(page):
        tag = match.group(0)
        rest = page[match.end():]
        close = re.search(r"</form>", rest, re.I)
        inner = rest[: close.start()] if close else ""
        action_m = re.search(r"""action\s*=\s*["']([^"']*)["']""", tag, re.I)
        action = action_m.group(1) if action_m else ""
        out.append((action, inner, _form_is_post(tag)))
    return out


def _graphql_alive(url: str) -> bool:
    try:
        body, status, _ = _read(
            url, data=json.dumps({"query": "{__typename}"}).encode(),
            headers={"Content-Type": "application/json"},
        )
        return status == 200 and "__typename" in body
    except (urllib.error.URLError, OSError):
        return False


def _graphql_string_args(url: str) -> list[tuple[str, str, bool]]:
    """Scalar-returning (field, arg) pairs taking String input, via introspection.

    Returns (field, arg_name, needs_typename) — needs_typename is True when the
    field returns an object type, in which case probes select {__typename}.
    Only scalar String args are returned; other types are skipped, not guessed.
    """
    introspection = {
        "query": "{__schema{queryType{fields{name args{name type{name kind ofType{name kind}}} type{name kind ofType{name}}}}}}"
    }
    try:
        raw, status, _ = _read(
            url, data=json.dumps(introspection).encode(),
            headers={"Content-Type": "application/json"},
        )
        if status != 200:
            return []
        schema = json.loads(raw)["data"]["__schema"]["queryType"]["fields"] or []
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError):
        return []
    out: list[tuple[str, str, bool]] = []
    for field in schema:
        ftype = field.get("type") or {}
        kind = ftype.get("kind")
        if kind == "NON_NULL":
            inner = ftype.get("ofType") or {}
            scalar = inner.get("name")
            needs_typename = False
        elif kind == "SCALAR":
            scalar = ftype.get("name")
            needs_typename = False
        elif kind == "OBJECT":
            scalar, needs_typename = None, True
        else:
            continue
        if scalar is not None and scalar not in (
            "String", "Int", "Float", "Boolean", "ID",
        ):
            continue
        for arg in field.get("args") or []:
            atype = arg.get("type") or {}
            aname = (atype.get("name") or ""
                     if atype.get("kind") == "SCALAR"
                     else ((atype.get("ofType") or {}).get("name")))
            if aname in ("String", "ID"):
                out.append((field["name"], arg["name"], needs_typename))
                if len(out) >= 6:
                    return out
    return out


def _graphql_query(field: str, arg: str, value: str, needs_typename: bool) -> str:
    safe = value.replace("\\", "\\\\").replace('"', '\\"')
    sel = " { __typename }" if needs_typename else ""
    return f'{{ probe: {field}({arg}: "{safe}"){sel} }}'


_GRAPHQL_PATHS = ("/graphql", "/api/graphql", "/v1/graphql", "/query", "/gql")


def discover_templates(target: str, budget: int = 8) -> list[dict]:
    """Request templates covering GET, POST form, POST JSON and GraphQL.

    Form methods are respected:GET forms yield GET templates only; POST
    forms yield POST-form templates, plus a JSON variant only when the
    action looks like an API endpoint. Units beyond the budget are
    reported as SKIPPED ledger entries — never silently dropped.
    """
    templates: list[dict] = []
    seen: set[str] = set()
    dropped = 0

    def _add(tpl: dict) -> None:
        nonlocal dropped
        key = f"{tpl['kind']}:{tpl['url']}:{','.join(sorted(tpl.get('fields') or {}))}"
        if key not in seen:
            seen.add(key)
            if len(templates) < budget:
                templates.append(tpl)
            else:
                dropped += 1
                ledger("discovery", target, tpl, "",
                       "*", "SKIPPED", "beyond template budget")

    base = target if target.startswith(("http://", "https://")) else "http://" + target
    parts = urllib.parse.urlsplit(base)

    for url in discover(base):
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query,
                                        keep_blank_values=True))
        _add({"kind": "get", "url": url, "fields": q})

    page = _base_page(base)
    if page:
        for action, inner, is_post in _forms(page):
            names = [n for n in _INPUT_RE.findall(inner)
                     if n.lower() not in ("submit", "reset")]
            if not names:
                continue
            action_url = urllib.parse.urljoin(base, action or base)
            if urllib.parse.urlsplit(action_url).netloc != parts.netloc:
                continue
            fields = dict.fromkeys(names, "1")
            if is_post:
                _add({"kind": "post_form", "url": action_url,
                      "fields": dict(fields)})
                if "/api/" in action_url or action_url.endswith(".json"):
                    _add({"kind": "post_json", "url": action_url,
                          "fields": dict(fields)})
            else:
                query = urllib.parse.urlencode(fields)
                sep = "&" if "?" in action_url else "?"
                _add({"kind": "get", "url": f"{action_url}{sep}{query}",
                      "fields": dict(fields)})

    for path in _GRAPHQL_PATHS:
        gql_url = urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))
        if not _graphql_alive(gql_url):
            continue
        args = _graphql_string_args(gql_url)
        if not args:
            ledger("discovery", target,
                   {"kind": "graphql", "url": gql_url, "fields": {}},
                   "", "graphql", "SKIPPED",
                   "endpoint alive but introspection disabled — schema unknown")
            break
        for field, arg, needs_typename in args:
            _add({"kind": "graphql", "url": gql_url,
                  "fields": {f"{field}.{arg}": "1"},
                  "meta": {"field": field, "arg": arg,
                           "needs_typename": needs_typename}})
        break
    if dropped:
        print(f"request_surface: {dropped} template(s) beyond budget {budget} "
              "left untested (SKIPPED in ledger).", file=sys.stderr)
    return templates


def send(tpl: dict, values: dict) -> tuple[str, int, float] | None:
    """Execute a template with mutated field values. None on transport failure."""
    try:
        kind = tpl["kind"]
        if kind == "get":
            split = urllib.parse.urlsplit(tpl["url"])
            query = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
            merged = [(n, values.get(n, v)) for n, v in query]
            url = urllib.parse.urlunsplit(
                split._replace(query=urllib.parse.urlencode(merged)))
            return _read(url)
        if kind == "post_form":
            body = urllib.parse.urlencode(
                {n: values.get(n, v) for n, v in tpl["fields"].items()}).encode()
            return _read(tpl["url"], data=body,
                         headers={"Content-Type": "application/x-www-form-urlencoded"})
        if kind == "post_json":
            payload = {n: values.get(n, v) for n, v in tpl["fields"].items()}
            return _read(tpl["url"], data=json.dumps(payload).encode(),
                         headers={"Content-Type": "application/json"})
        if kind == "graphql":
            meta = tpl.get("meta") or {}
            key = next(iter(tpl["fields"]))
            value = values.get(key, "1")
            query = _graphql_query(meta.get("field", ""), meta.get("arg", ""),
                                   str(value), bool(meta.get("needs_typename")))
            return _read(tpl["url"], data=json.dumps({"query": query}).encode(),
                         headers={"Content-Type": "application/json"})
    except (urllib.error.URLError, OSError):
        return None
    return None


def ledger(tool: str, target: str, tpl: dict, field: str, vector: str,
           verdict: str, reason: str) -> None:
    """Record one tested (template, field, vector) unit.

    verdict: HIT | CLEAN | INCONCLUSIVE | SKIPPED. Written as JSONL to
    $ARGUS_COVERAGE_FILE when set, and always echoed as a `coverage:` line
    for log parsers.
    """
    entry = {"tool": tool, "target": target, "kind": tpl.get("kind"),
             "url": tpl.get("url"), "field": field, "vector": vector,
             "verdict": verdict, "reason": reason}
    line = "coverage: " + json.dumps(entry)
    print(line)
    path = os.environ.get("ARGUS_COVERAGE_FILE")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass
