#!/usr/bin/env python3
"""Deterministic multi-vector payload injector (SSTI, NoSQL, LDAP).

The LLM-driven polyglot probes cover sqli/xss/ssti/cmdi from a model's
payload suggestions. This tool is the deterministic counterpart for the
injection classes Argus otherwise only reaches through nuclei tags:

  - ssti  — marker-wrapped arithmetic/string template differentials
            (``{{7*7}}``, ``${7*7}``, ``<%= 7*7 %>``, ``#{7*7}``,
            ``{{7*'7'}}``). A hit requires the *marker-wrapped* evaluated
            result in the reply (``MARK49MARK``), never a bare "49".
  - nosql — MongoDB operator injection: a JSON field set to ``{"$ne": null}``
            / ``{"$gt": ""}``, or an operator parameter ``field[$ne]=x`` for
            GET/form templates. A status change to a non-error reply is a
            hit; a same-status body change is recorded INCONCLUSIVE.
  - ldap  — filter metacharacters (``*``, ``*)(|(uid=*))``, ...). Same
            status-differential rule as NoSQL.

Every (request template, field, vector) unit is written to the shared
coverage ledger, so a clean run is only CLEAN when every unit actually ran.
Hits print the sqlmap-style block the injector parser understands::

    sqlmap identified the following injection point(s):
    URL: http://target/search?q=1
    Parameter: q
    Type: SSTI
    Title: [injector] ssti: jinja/twig {{7*7}} evaluated to 49
    Payload: MARK{{7*7}}MARK
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

try:  # shared request layer (GET, POST form, JSON, GraphQL)
    from tools.scripts.request_surface import (
        coverage_verdict,
        discover_templates,
        ledger,
        reset_coverage,
        send,
        unsupported_reason,
    )
except Exception:  # pragma: no cover - standalone fallback
    discover_templates = None  # type: ignore

VECTORS = ("ssti", "nosql", "ldap")

#: (engine/technique label, payload template, expected evaluated value)
_SSTI_PAYLOADS: list[tuple[str, str, str]] = [
    ("jinja/twig {{7*7}}", "{TOKEN}{{7*7}}{TOKEN}", "49"),
    ("freemarker/jsp-el ${7*7}", "{TOKEN}${7*7}{TOKEN}", "49"),
    ("ejs/erb <%= 7*7 %>", "{TOKEN}<%= 7*7 %>{TOKEN}", "49"),
    ("pug #{7*7}", "{TOKEN}#{7*7}{TOKEN}", "49"),
    ("jinja/twig {{7*'7'}}", "{TOKEN}{{7*'7'}}{TOKEN}", "7777777"),
]

_NOSQL_OPERATORS: tuple[tuple[str, object, str], ...] = (
    ("$ne", {"$ne": None}, "x"),
    ("$gt", {"$gt": ""}, ""),
)

_LDAP_PAYLOADS: tuple[tuple[str, str], ...] = (
    ("wildcard *", "*"),
    ("or-filter *)(|(uid=*))", "*)(|(uid=*))"),
    ("auth-bypass *)(uid=*))(|(uid=*)", "*)(uid=*))(|(uid=*)"),
    ("admin)(|(uid=*))", "admin)(|(uid=*))"),
)


def _new_marker() -> str:
    return "arg" + f"{int(time.time()) % 100000:05d}" + "x"


def _status_diff(base_status: int, base_body: str, status: int, body: str) -> str:
    """Classify a probe reply against the baseline.

    Returns "hit" for a status improvement (error -> non-error, or a changed
    non-error status), "inconclusive" for a same-status body change, and ""
    when the reply is indistinguishable from the baseline.
    """
    if status >= 400:
        return ""
    if base_status >= 400:
        return "hit"
    if status != base_status:
        return "hit"
    if base_body and abs(len(body) - len(base_body)) > max(20, len(base_body) // 5):
        return "inconclusive"
    return ""


def _send_or_none(tpl: dict, field: str, value: object):
    try:
        return send(tpl, {**dict(tpl.get("fields") or {}), field: value})
    except Exception:
        return None


def _operator_template(tpl: dict, field: str, operator: str, value: str) -> dict | None:
    """A template with the field name rewritten to ``field[$ne]`` style."""
    name = f"{field}[{operator}]"
    kind = tpl.get("kind")
    if kind == "post_form":
        fields = {f: v for f, v in (tpl.get("fields") or {}).items() if f != field}
        fields[name] = value
        return {"kind": "post_form", "url": tpl["url"], "fields": fields}
    if kind == "get":
        split = urllib.parse.urlsplit(tpl["url"])
        query = [
            (n if n != field else name, v)
            for n, v in urllib.parse.parse_qsl(split.query, keep_blank_values=True)
        ]
        query.append((name, value))
        return {
            "kind": "get",
            "url": urllib.parse.urlunsplit(split._replace(query=urllib.parse.urlencode(query))),
            "fields": dict(query),
        }
    return None


class _Prober:
    """One run's probe logic, shared across templates/fields."""

    def __init__(self, target: str):
        self.target = target
        self.marker = _new_marker()
        self.findings: list[dict] = []

    def _record(self, tpl, field, vector, verdict, reason, payload=""):
        ledger("injector", self.target, tpl, field, vector, verdict, reason)
        if verdict == "HIT":
            self.findings.append(
                {
                    "url": tpl.get("url", self.target),
                    "field": field,
                    "vector": vector,
                    "payload": payload,
                    "title": reason,
                }
            )

    # ── vectors ──────────────────────────────────────────────────────

    def ssti(self, tpl: dict, field: str, base_value: str, base_body: str):
        got_reply = False
        for label, template, expected_value in _SSTI_PAYLOADS:
            expected = f"{self.marker}{expected_value}{self.marker}"
            payload_value = (
                template.replace("{TOKEN}", self.marker).replace("{V}", base_value)
            )
            res = _send_or_none(tpl, field, payload_value)
            if res is None:
                continue
            got_reply = True
            body, _status, _ = res
            if expected in body and expected not in base_body:
                self._record(
                    tpl, field, "ssti", "HIT",
                    f"{label} evaluated {expected_value} server-side",
                    payload_value,
                )
                return True
        if got_reply:
            self._record(tpl, field, "ssti", "CLEAN", "template expressions not evaluated")
        else:
            self._record(tpl, field, "ssti", "INCONCLUSIVE", "no reply to SSTI probes")
        return False

    def nosql(self, tpl: dict, field: str, base_value: str, base_body: str):
        base_status = getattr(self, "_base_status", 200)
        got_reply = False
        inconclusive = ""
        kind = tpl.get("kind")
        for operator, json_value, param_value in _NOSQL_OPERATORS:
            if kind == "post_json":
                res = _send_or_none(tpl, field, json_value)
                payload_repr = json.dumps({field: json_value})
            elif kind in ("get", "post_form"):
                mod = _operator_template(tpl, field, operator, param_value)
                if mod is None:
                    continue
                res = _send_or_none(mod, f"{field}[{operator}]", param_value)
                payload_repr = f"{field}[{operator}]={param_value}"
            else:
                continue  # GraphQL scalar args cannot carry a JSON operator
            if res is None:
                continue
            got_reply = True
            body, status, _ = res
            verdict = _status_diff(base_status, base_body, status, body)
            if verdict == "hit":
                self._record(
                    tpl, field, "nosql", "HIT",
                    f"operator {operator} changed the response status {base_status}->{status}",
                    payload_repr,
                )
                return True
            if verdict == "inconclusive":
                inconclusive = f"operator {operator} changed the response body at status {status}"
        if got_reply:
            if inconclusive:
                self._record(tpl, field, "nosql", "INCONCLUSIVE", inconclusive)
            else:
                self._record(tpl, field, "nosql", "CLEAN", "no operator differential")
        else:
            self._record(tpl, field, "nosql", "SKIPPED", "no operator probe applicable")
        return False

    def ldap(self, tpl: dict, field: str, base_value: str, base_body: str):
        base_status = getattr(self, "_base_status", 200)
        got_reply = False
        inconclusive = ""
        for label, payload in _LDAP_PAYLOADS:
            res = _send_or_none(tpl, field, payload)
            if res is None:
                continue
            got_reply = True
            body, status, _ = res
            verdict = _status_diff(base_status, base_body, status, body)
            if verdict == "hit":
                self._record(
                    tpl, field, "ldap", "HIT",
                    f"{label} changed the response status {base_status}->{status}",
                    payload,
                )
                return True
            if verdict == "inconclusive":
                inconclusive = f"{label} changed the response body at status {status}"
        if got_reply:
            if inconclusive:
                self._record(tpl, field, "ldap", "INCONCLUSIVE", inconclusive)
            else:
                self._record(tpl, field, "ldap", "CLEAN", "no filter differential")
        else:
            self._record(tpl, field, "ldap", "INCONCLUSIVE", "no reply to LDAP probes")
        return False

    # ── driver ───────────────────────────────────────────────────────

    def run(self, templates: list[dict], vectors: list[str], deadline: float):
        for tpl in templates:
            fields = tpl.get("fields") or {}
            if not fields:
                continue
            for field, base_value in list(fields.items()):
                if time.monotonic() > deadline:
                    return
                if tpl.get("kind") == "graphql":
                    reason = unsupported_reason(tpl, {field: "1"})
                    if reason:
                        for vector in vectors:
                            self._record(tpl, field, vector, "SKIPPED", reason)
                        continue
                # One baseline per (template, field).
                base_res = _send_or_none(tpl, field, base_value)
                if base_res is None:
                    for vector in vectors:
                        self._record(
                            tpl, field, vector, "INCONCLUSIVE", "baseline request failed"
                        )
                    continue
                base_body, base_status, _ = base_res
                self._base_status = base_status
                base_body = base_body or ""
                for vector in vectors:
                    if vector == "ssti":
                        self.ssti(tpl, field, str(base_value), base_body)
                    elif vector == "nosql":
                        self.nosql(tpl, field, str(base_value), base_body)
                    elif vector == "ldap":
                        self.ldap(tpl, field, str(base_value), base_body)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument(
        "--vector",
        default="all",
        help="comma-separated vectors (ssti,nosql,ldap) or all",
    )
    parser.add_argument("--budget", type=float, default=90.0)
    args = parser.parse_args()

    target = (
        args.target
        if args.target.startswith(("http://", "https://"))
        else "http://" + args.target
    )
    requested = [v.strip().lower() for v in args.vector.split(",") if v.strip()]
    vectors = list(VECTORS) if (not requested or "all" in requested) else [
        v for v in VECTORS if v in requested
    ]
    if not vectors:
        print(f"injector: unknown vector selection {args.vector!r} — nothing to do.")
        return 0

    reset_coverage()
    started = time.monotonic()
    if discover_templates is None:
        print("injector: request surface unavailable — cannot probe.")
        return 0
    try:
        templates = discover_templates(target)
    except Exception as exc:
        print(f"injector: discovery failed for {target}: {exc}")
        return 0

    if not templates:
        print(
            "injector: NOT TESTED — no parameterised request discovered on "
            f"{target}. Insufficient coverage, not a negative verdict."
        )
        try:
            ledger("injector", target, {"kind": "*", "url": target, "fields": {}},
                   "", "*", "SKIPPED", "no parameterised request discovered")
        except Exception:
            pass
        return 0

    prober = _Prober(target)
    prober.run(templates, vectors, started + max(10.0, args.budget))

    if prober.findings:
        print("sqlmap identified the following injection point(s):")
        for finding in prober.findings:
            print(f"URL: {finding['url']}")
            print(f"Parameter: {finding['field']}")
            print(f"Type: {finding['vector'].upper()}")
            print(f"Title: [injector] {finding['vector']}: {finding['title']}")
            print(f"Payload: {finding['payload']}")
        print(
            f"injector: {len(prober.findings)} deterministic injection "
            f"point(s) confirmed across {len(templates)} request template(s)."
        )
        return 0

    verdict, detail = coverage_verdict("injector")
    if verdict == "CLEAN":
        print(
            f"injector: {len(templates)} request template(s) tested with "
            "deterministic differentials — target does not seem injectable "
            "for the selected vectors. Clean negative."
        )
    else:
        print(
            f"injector: {len(templates)} request template(s) probed — "
            f"verdict {verdict} ({detail}); coverage was incomplete, so this "
            "is not a negative verdict."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
