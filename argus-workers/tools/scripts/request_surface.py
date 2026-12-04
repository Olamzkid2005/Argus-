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
    "ARGUS_CSRF_TOKEN",  # anti-CSRF token for header-based frameworks
    "ARGUS_API_AUTH_HEADER",  # legacy "Authorization: Bearer <token>" line
)

#: Statuses that mean the server refused the request before the application
#: logic ran (missing/expired session, CSRF rejection, WAF block). A probe
#: answered this way tested nothing: it is INCONCLUSIVE, never CLEAN.
_AUTH_REJECT_STATUSES = frozenset({401, 403, 407, 419, 440})


def is_auth_rejection(status: int) -> bool:
    """True when *status* is an auth/CSRF/WAF refusal, not a test result."""
    return status in _AUTH_REJECT_STATUSES


def _ctx() -> ssl.SSLContext:
    # Certificate verification is ON by default: auth headers must never go
    # to an unauthenticated server. Lab/self-signed targets opt out via
    # ARGUS_INSECURE_TLS=1 (internal targets the operator explicitly runs).
    if os.environ.get("ARGUS_INSECURE_TLS", "").lower() in ("1", "true"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    # Trust the certifi bundle rather than the platform default store, which
    # is unpopulated on some macOS/Python builds and made every baseline probe
    # look "unreachable" (TLS verify failure) on otherwise valid certificates.
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except Exception:  # pragma: no cover - certifi is a hard requests dep
        return ssl.create_default_context()


class _ScopedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only within the same origin.

    urllib's default handler forwards every header — including Cookie and
    Authorization — to wherever the redirect points. Credentials must never
    leave the origin they were issued for, so cross-origin redirects are
    NOT followed: returning None makes urlopen hand back the 3xx response
    itself, which still carries differential evidence.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        absolute = urllib.parse.urljoin(req.full_url, newurl)
        old = urllib.parse.urlsplit(req.full_url)
        new = urllib.parse.urlsplit(absolute)
        if (old.scheme, old.hostname, old.port) != (
            new.scheme, new.hostname, new.port,
        ):
            return None
        return super().redirect_request(req, fp, code, msg, headers, absolute)


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _ScopedRedirectHandler, urllib.request.HTTPSHandler(context=_ctx())
    )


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
    # Anti-CSRF token exported from the identity's session. Frameworks that
    # expect it as a header (Django, Rails, Laravel, Spring) reject an
    # authenticated POST without it, which looked like a clean negative.
    csrf = os.environ.get("ARGUS_CSRF_TOKEN", "").strip()
    if csrf:
        headers.setdefault("X-CSRF-Token", csrf)
        headers.setdefault("X-CSRFToken", csrf)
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
        with _opener().open(req, timeout=_FETCH_TIMEOUT) as resp:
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


_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.I)
_ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")


def _form_fields(inner: str) -> dict[str, str]:
    """Field defaults for a form, preserving hidden inputs' real values.

    Seeding every field with "1" sent a bogus anti-CSRF token on every
    authenticated POST, so the server rejected the request before the tested
    logic ran and the probe looked clean. Hidden inputs carry on-purpose
    values — CSRF tokens, ids, version stamps — and are kept verbatim.
    """
    fields: dict[str, str] = {}
    for tag in _INPUT_TAG_RE.findall(inner):
        attrs: dict[str, str] = {}
        for match in _ATTR_RE.finditer(tag):
            name = match.group(1).lower()
            attrs[name] = next(
                (g for g in match.groups()[1:] if g is not None), ""
            )
        name = attrs.get("name", "")
        if not name or name.lower() in ("submit", "reset", "button"):
            continue
        if attrs.get("type", "text").lower() == "hidden":
            fields[name] = attrs.get("value", "") or "1"
        else:
            fields[name] = "1"
    return fields


def _graphql_alive(url: str) -> bool:
    try:
        body, status, _ = _read(
            url, data=json.dumps({"query": "{__typename}"}).encode(),
            headers={"Content-Type": "application/json"},
        )
        return status == 200 and "__typename" in body
    except (urllib.error.URLError, OSError):
        return False


_GRAPHQL_SCALARS = ("String", "ID", "Int", "Float", "Boolean")


def _named_type(type_node: dict) -> tuple[str | None, str]:
    """Unwrap NON_NULL/LIST to the underlying named type: (name, kind)."""
    node = type_node or {}
    while node.get("kind") in ("NON_NULL", "LIST") and node.get("ofType"):
        node = node["ofType"]
    return node.get("name"), node.get("kind") or ""


def _graphql_testable_args(
    url: str,
) -> tuple[list[tuple[str, str, str, bool, str]], list[str]]:
    """Testable (operation, field, arg, needs_typename, arg_type) triples.

    Covers query AND mutation roots. Scalar-typed args are returned; an
    INPUT_OBJECT/ENUM/custom-scalar arg is reported in the second list as a
    SKIPPED reason, so unsupported shapes are recorded rather than guessed.
    """
    introspection = {
        "query": (
            "{__schema{"
            "queryType{fields{name args{name type{name kind ofType{name kind}}}"
            " type{name kind ofType{name kind ofType{name kind}}}}}"
            "mutationType{fields{name args{name type{name kind ofType{name kind}}}"
            " type{name kind ofType{name kind ofType{name kind}}}}}"
            "}}"
        )
    }
    try:
        raw, status, _ = _read(
            url, data=json.dumps(introspection).encode(),
            headers={"Content-Type": "application/json"},
        )
        if status != 200:
            return [], [f"introspection HTTP {status}"]
        schema = json.loads(raw)["data"]["__schema"]
    except (urllib.error.URLError, OSError, ValueError, KeyError, TypeError) as exc:
        return [], [f"introspection failed: {exc}"]
    out: list[tuple[str, str, str, bool, str]] = []
    skipped: list[str] = []
    for root, op in (("queryType", "query"), ("mutationType", "mutation")):
        for field in (schema.get(root) or {}).get("fields") or []:
            ret_name, ret_kind = _named_type(field.get("type") or {})
            if ret_kind == "OBJECT":
                needs_typename = True
            elif ret_kind == "SCALAR" and ret_name in _GRAPHQL_SCALARS:
                needs_typename = False
            else:
                skipped.append(
                    f"{op}.{field.get('name')}: return {ret_kind}/{ret_name}"
                )
                continue
            for arg in field.get("args") or []:
                arg_name, arg_kind = _named_type(arg.get("type") or {})
                if arg_kind == "SCALAR" and arg_name in _GRAPHQL_SCALARS:
                    out.append(
                        (op, field["name"], arg["name"], needs_typename, arg_name)
                    )
                else:
                    skipped.append(
                        f"{op}.{field.get('name')}({arg.get('name')}): "
                        f"arg {arg_kind}/{arg_name}"
                    )
    return out, skipped


def _graphql_literal(value: object, arg_type: str) -> tuple[str, str]:
    """(GraphQL literal, skip reason) for one probe value.

    A literal that does not actually carry the probe value is not a test:
    sending 1 for both the baseline and an injection payload produces no
    differential and used to be recorded as CLEAN. Values that cannot be
    expressed as the argument's type return a reason, and the caller records
    SKIPPED instead of probing.
    """
    text = str(value).strip()
    if arg_type == "Int":
        if re.fullmatch(r"[+-]?\d+", text):
            return str(int(text)), ""
        return "", f"Int argument cannot carry probe value {text[:40]!r}"
    if arg_type == "Float":
        try:
            return str(float(text)), ""
        except ValueError:
            return "", f"Float argument cannot carry probe value {text[:40]!r}"
    if arg_type == "Boolean":
        if text.lower() in ("true", "false"):
            return text.lower(), ""
        return "", f"Boolean argument cannot carry probe value {text[:40]!r}"
    safe = text.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{safe}"', ""


def unsupported_reason(tpl: dict, values: dict | None = None) -> str | None:
    """Why this (template, value) pair cannot be sent as a real probe.

    GraphQL arguments are typed: only a value of the argument's type is a
    test of that argument. Shims call this before sending so an unbuildable
    probe is ledgered as SKIPPED rather than mistaken for a negative.
    """
    if tpl.get("kind") != "graphql":
        return None
    meta = tpl.get("meta") or {}
    fields = tpl.get("fields") or {}
    key = next(iter(fields), "")
    value = (values or {}).get(key, fields.get(key, "1"))
    _, reason = _graphql_literal(value, meta.get("arg_type") or "String")
    return reason or None


def _graphql_query(
    field: str,
    arg: str,
    value: str,
    needs_typename: bool,
    arg_type: str = "String",
    operation: str = "query",
) -> str:
    literal, reason = _graphql_literal(value, arg_type)
    if reason:
        raise ValueError(reason)
    sel = " { __typename }" if needs_typename else ""
    body = f"probe: {field}({arg}: {literal}){sel}"
    # A mutation discovered from the schema's mutationType must be sent as a
    # mutation; sending it as a query is a validation error, not a test.
    if operation == "mutation":
        return f"mutation {{ {body} }}"
    return f"{{ {body} }}"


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
            fields = _form_fields(inner)
            if not fields:
                continue
            action_url = urllib.parse.urljoin(base, action or base)
            if urllib.parse.urlsplit(action_url).netloc != parts.netloc:
                continue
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

    # Every candidate path is probed: one endpoint that answers but hides its
    # schema must not stop the search for a second endpoint that does not.
    for path in _GRAPHQL_PATHS:
        gql_url = urllib.parse.urljoin(base.rstrip("/") + "/", path.lstrip("/"))
        if not _graphql_alive(gql_url):
            continue
        args, skipped = _graphql_testable_args(gql_url)
        for reason in skipped:
            ledger("discovery", target,
                   {"kind": "graphql", "url": gql_url, "fields": {}},
                   "", "graphql", "SKIPPED", reason)
        if not args:
            ledger("discovery", target,
                   {"kind": "graphql", "url": gql_url, "fields": {}},
                   "", "graphql", "SKIPPED",
                   "endpoint alive but introspection yielded no testable scalar args")
            continue
        for op, field, arg, needs_typename, arg_type in args:
            _add({"kind": "graphql", "url": gql_url,
                  "fields": {f"{field}.{arg}": "1"},
                  "meta": {"operation": op, "field": field, "arg": arg,
                           "needs_typename": needs_typename,
                           "arg_type": arg_type}})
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
            try:
                query = _graphql_query(
                    meta.get("field", ""), meta.get("arg", ""), str(value),
                    bool(meta.get("needs_typename")), meta.get("arg_type", "String"),
                    meta.get("operation", "query"),
                )
            except ValueError:
                # Unbuildable probe (typed argument, wrong shape): nothing was
                # sent, so there is no response to judge. Callers that care
                # call unsupported_reason() first and ledger SKIPPED.
                return None
            return _read(tpl["url"], data=json.dumps({"query": query}).encode(),
                         headers={"Content-Type": "application/json"})
    except (urllib.error.URLError, OSError):
        return None
    return None


#: In-process tally of this run's coverage entries. Shims use it to decide
#: whether their final sentence may claim a clean negative: a run whose probes
#: were rejected or skipped tested nothing, so it must not print CLEAN.
_COVERAGE_RUN: list[dict] = []


def reset_coverage() -> None:
    """Start a fresh run-local coverage tally (called once per shim main)."""
    _COVERAGE_RUN.clear()


def coverage_counts(tool: str | None = None) -> dict[str, int]:
    """Count run-local ledger verdicts, optionally for one tool only."""
    counts: dict[str, int] = {}
    for entry in _COVERAGE_RUN:
        if tool is not None and entry.get("tool") != tool:
            continue
        verdict = str(entry.get("verdict") or "INCONCLUSIVE")
        counts[verdict] = counts.get(verdict, 0) + 1
    return counts


def coverage_verdict(tool: str) -> tuple[str, str]:
    """Overall verdict for one shim run, derived from its coverage units.

    CLEAN requires that at least one unit actually ran and produced negative
    evidence, and that no unit was rejected or skipped. Partial coverage is
    INCONCLUSIVE; a run where every unit was skipped is SKIPPED; a run with no
    units at all is INCONCLUSIVE. HIT means a unit confirmed a finding.
    """
    counts = coverage_counts(tool)
    total = sum(counts.values())
    detail = ", ".join(f"{k.lower()}={v}" for k, v in sorted(counts.items()))
    if counts.get("HIT"):
        return "HIT", detail or "hit recorded"
    if not total:
        return "INCONCLUSIVE", "no probes were recorded"
    clean = counts.get("CLEAN", 0)
    if clean and counts.get("INCONCLUSIVE", 0) == 0 and counts.get("SKIPPED", 0) == 0:
        return "CLEAN", detail
    if not clean:
        return ("SKIPPED" if counts.get("SKIPPED", 0) == total else "INCONCLUSIVE"), detail
    return "INCONCLUSIVE", detail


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
    _COVERAGE_RUN.append(entry)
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
