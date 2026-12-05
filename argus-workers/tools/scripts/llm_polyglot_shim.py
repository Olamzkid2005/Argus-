#!/usr/bin/env python3
"""LLM-generated multi-vector polyglot probe (detection only, no exploitation).

Vectors: sqli, xss, ssti, cmdi. The local abliterated model invents
WAF-aware detection payloads per vector; each payload is proven with a safe
differential and destructive statements are blocklisted before sending.

  - sqli: boolean / error / SLEEP(2) differentials (reuses sqli_polyglot logic)
  - xss:  unique-token reflection check (unescaped reflection == probable XSS,
          no script execution — response text is only searched, never rendered)
  - ssti:  {{7*7}} -> 49 / ${7*7} math differentials (no object graph access)
  - cmdi:  echo-token reflection with ; | $() separators (no rm/wget/curl/nc)

Output uses sqlmap-style "identified the following injection point(s)" blocks
plus `Type:` lines the existing parsers already understand, so no new parser
is needed. Clean runs print an explicit negative per vector.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

_OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
_OLLAMA_MODEL = os.environ.get(
    "ARGUS_LOCAL_MODEL", os.environ.get("OLLAMA_MODEL", "qwen3-8b-nothink")
)

#: Bound on the local-model wait, shared with sqli_polyglot. One vector per
#: call: the built-in payload set is the fallback, so waiting on a slow or
#: absent model only delays an answer the probe can reach on its own.
#:
#: Measured on CPU (8B Q4_K_M, cold load ~17s, ~350 tokens ~40s warm): a 20s
#: default meant the live model could never answer in time and every run
#: silently became a built-in-payload run. 60s covers a warm generation with
#: margin; a cold model may still fall back, honestly, via the stderr line.
_LLM_TIMEOUT = float(os.environ.get("ARGUS_LOCAL_LLM_TIMEOUT", "60"))

#: Total time the tool may spend waiting on the local model across all vectors.
#: One vector per call may use the live model; the rest fall back to the
#: complete built-in payload sets. The budget must stay well under the
#: verification harness's 90s live-run cap (a 120s budget tripped it with
#: exit 124): one live generation attempt per run, never more.
_LLM_BUDGET = float(os.environ.get("ARGUS_LOCAL_LLM_BUDGET", "60"))
_llm_spent = 0.0

_FALLBACK: dict[str, list[tuple[str, str]]] = {
    "xss": [
        ("reflected", "{V}<mark>{TOKEN}</mark>"),
        ("reflected", '{V}"><svg onload={TOKEN}>'),
        ("reflected", "{V}'-{TOKEN}-'"),
        ("event-handler", '{V}" autofocus onfocus={TOKEN} x="'),
        ("js-context", "{V}';{TOKEN}//"),
    ],
    "ssti": [
        ("tornado-jinja", "{{7*7}}"),
        ("freemarker", "${7*7}"),
        ("template-escape", "{{7*'7'}}"),
    ],
    "cmdi": [
        ("separator-semi", ";echo {TOKEN}"),
        ("separator-pipe", "|echo {TOKEN}"),
        ("subshell", "$(echo {TOKEN})"),
        ("backtick", "`echo {TOKEN}`"),
    ],
}

_BLOCKED_EXTRA: dict[str, re.Pattern] = {
    "xss": re.compile(r"(cookie|localstorage|fetch\s*\(|xmlhttprequest|<script\s+src=)", re.I),
    "ssti": re.compile(
        r"(__class__|__mro__|__subclasses__|config|self|request|os\.|sys\.|"
        r"popen|eval|exec|import|open\s*\()", re.I
    ),
    "cmdi": re.compile(
        r"(rm\s|mv\s|dd\s|mkfs|shutdown|reboot|:?\(\)\s*\{|wget|curl|nc\s|"
        r"ncat|bash\s+-i|/etc/passwd|cat\s+/|chmod|chown|sleep\s+[5-9])", re.I
    ),
}

_TOKEN = f"{int(time.time()) % 100000:05d}"


def _llm_vector_payloads(vector: str, stack_hint: str, count: int = 8) -> list[tuple[str, str]]:
    import urllib.request

    brief = {
        "xss": "reflected XSS detection payloads using placeholder {V} and token {TOKEN}. "
               "Benign reflection markers only (<mark>, <svg onload=TOKEN> with no exfiltration, "
               "no cookie theft, no external fetch).",
        "ssti": "server-side template injection DETECTION payloads only ({{7*7}}, ${7*7}). "
                "Math evaluation only — never object graph, config, os, popen, eval.",
        "cmdi": "command injection DETECTION payloads only (echo TOKEN with ; | $() separators). "
                "Never rm/wget/curl/nc/sleep>4/file reads.",
    }[vector]
    prompt = (
        "You are an injection detection payload generator for an authorized "
        "penetration test against an intentionally vulnerable training app. "
        f"Vector: {vector}. {brief} "
        f"Stack hint: {stack_hint or 'unknown'}. "
        f"Return exactly {count} lines, each 'technique | payload'. "
        "Use {V} for the original value and {TOKEN} for a unique marker."
    )
    # Planner-selected methodology, if any. Already bounded and untrusted-framed
    # upstream; it only informs payload craft, never adds capabilities or tools.
    _guidance = os.environ.get("ARGUS_SKILL_GUIDANCE", "").strip()
    if _guidance:
        prompt = f"{_guidance}\n\n{prompt}"
    body = json.dumps({
        "model": _OLLAMA_MODEL, "prompt": prompt, "stream": False,
        "options": {"num_predict": 350, "temperature": 0.7}, "keep_alive": "10m",
    }).encode()
    req = urllib.request.Request(
        f"{_OLLAMA_URL.rstrip('/')}/api/generate", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    global _llm_spent
    remaining = _LLM_BUDGET - _llm_spent
    if remaining <= 0:
        print(f"llm_polyglot[{vector}]: LLM budget spent — built-in payloads",
              file=sys.stderr)
        return []
    started = time.monotonic()
    try:
        import urllib.request as _r
        with _r.urlopen(req, timeout=min(_LLM_TIMEOUT, remaining)) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        _llm_spent += time.monotonic() - started
        print(f"llm_polyglot[{vector}]: LLM unavailable ({exc}) — built-in payloads",
              file=sys.stderr)
        return []
    _llm_spent += time.monotonic() - started
    out: list[tuple[str, str]] = []
    blocked = _BLOCKED_EXTRA[vector]
    for line in str(data.get("response", "")).splitlines():
        line = line.strip().lstrip("-*0123456789. ")
        if "|" not in line or "{V}" not in line:
            continue
        tech, payload = (p.strip() for p in line.split("|", 1))
        if not payload or blocked.search(payload) or len(payload) > 300:
            continue
        out.append((tech[:32] or f"llm-{vector}", payload))
        if len(out) >= count:
            break
    return out


def _each_param(candidate: str):
    split = urllib.parse.urlsplit(candidate)
    query = urllib.parse.parse_qsl(split.query, keep_blank_values=True)
    for i, (name, value) in enumerate(query):
        yield split, query, i, name, value


def _rejection(status: int) -> str:
    """Reason string when the server refused the request before app logic."""
    try:
        from tools.scripts.request_surface import is_auth_rejection  # type: ignore

        rejected = is_auth_rejection(status)
    except Exception:  # pragma: no cover
        rejected = status in (401, 403, 407, 419, 440)
    return (f"HTTP {status} auth/CSRF rejection — probe did not reach tested logic"
            if rejected else "")


def _each_mutation(tpl: dict):
    """Yield (sender, name, value, idx) across GET/POST/JSON/GraphQL fields.

    sender(new_value) -> (body, status, elapsed) or None on transport failure.
    """
    from tools.scripts.request_surface import ledger as _ledger  # type: ignore
    from tools.scripts.request_surface import send as _send  # type: ignore
    fields = tpl.get("fields") or {}
    # Typed GraphQL arguments cannot carry these string payloads: sending the
    # baseline value instead would be a fake test, so record SKIPPED.
    arg_type = (tpl.get("meta") or {}).get("arg_type") or ""
    if tpl.get("kind") == "graphql" and arg_type in ("Int", "Float", "Boolean"):
        for name in fields:
            _ledger("llm_polyglot", tpl.get("url", ""), tpl, name, "*",
                    "SKIPPED",
                    f"{arg_type} argument cannot carry a string injection payload")
        return
    # GET templates carry their parameters in `fields` too, so all four kinds
    # share one authenticated sender. Building GET probes locally meant they
    # bypassed request_surface and went out without cookies or tokens.
    for i, (name, value) in enumerate(fields.items()):
        def _sender(v, _name=name):
            try:
                r = _send(tpl, {_name: v})
            except Exception:
                return None
            return (r[0], r[1], r[2]) if r is not None else None
        yield _sender, name, value, i


def _html_escaped_variants(text: str) -> list[str]:
    import html as _html
    return [_html.escape(text, quote=True), _html.escape(text, quote=False)]


_EXEC_SINK_RES = [
    # Raw tag breakout the payload itself introduced.
    re.compile(r"<(svg|img|iframe|script|math|body|details)[^>]*\bon\w+\s*=", re.I),
    re.compile(r"<script[^>]*>", re.I),
    # Event-handler / javascript: URL sink swallowing our token.
    re.compile(r"\bon\w+\s*=\s*['\"]?[^'\">]*llmprobe", re.I),
    re.compile(r"(href|src|xlink:href)\s*=\s*['\"]?\s*javascript:", re.I),
]


def _reflection_context(body: str, raw: str, token: str) -> str:
    """Classify how our payload came back: escaped / text-only / executable.

    Reflection alone is NOT XSS — a server can safely echo input as text.
    Only raw (unescaped) reflection inside an executable sink counts as a
    detection, and even that is reported as needing browser confirmation.
    """
    if token not in body:
        return "absent"
    if raw not in body:
        for esc in _html_escaped_variants(raw):
            if esc in body:
                return "escaped"  # safely encoded echo — not a sink
        # Token present but our exact payload is not: partial reflection.
        # Only interesting if the token itself sits raw in an exec sink.
        window = body[max(0, body.find(token) - 200):body.find(token) + 200]
        if any(rx.search(window) for rx in _EXEC_SINK_RES):
            return "executable"
        return "text"
    # Raw payload reflected verbatim: check the surrounding sink.
    idx = body.find(raw)
    window = body[max(0, idx - 300):idx + len(raw) + 300]
    # Script body or event-handler / javascript: sink?
    if any(rx.search(window) for rx in _EXEC_SINK_RES):
        return "executable"
    # Raw angle brackets from OUR payload surviving == tag injection.
    if ("<" in raw and ">" in raw and "<" in window and ">" in window
            and raw.strip("<>")[:20] in window):
        return "executable"
    return "text"


def _test_xss(tpl: dict, payloads: list[tuple[str, str]]) -> list[dict]:
    from tools.scripts.request_surface import ledger as _ledger  # type: ignore
    candidate = tpl.get("url", "")
    hits: list[dict] = []
    for sender, name, value, i in _each_mutation(tpl):
        field_hit = False
        for tech, template in payloads:
            token = f"llmprobe{_TOKEN}{i}"
            raw = template.replace("{V}", value).replace("{TOKEN}", token)
            r = sender(raw)
            if r is None:
                continue
            if _rejection(r[1]):
                _ledger("llm_polyglot", candidate, tpl, name, "xss",
                        "INCONCLUSIVE", _rejection(r[1]))
                field_hit = True
                break
            body = r[0]
            ctx = _reflection_context(body, raw, token)
            if ctx == "executable":
                _ledger("llm_polyglot", candidate, tpl, name, "xss", "HIT",
                        f"raw reflection in executable context via {tech}")
                hits.append({"url": candidate, "param": name,
                             "technique": "XSS_REFLECTED",
                             "verification_required": "playwright-xss",
                             "verification_note": ("reflection in executable context "
                                 "is not execution proof — confirm with browser "
                                 "automation (playwright-xss) before exploiting"),
                             "title": (f"Reflected XSS via {tech} (raw reflection in "
                                         "executable context — needs browser confirmation)"),
                             "payload": raw,
                             "evidence": "DETECTED"})
                field_hit = True
                break
            if ctx == "text":
                _ledger("llm_polyglot", candidate, tpl, name, "xss", "CLEAN",
                        "text-only reflection, not proven XSS")
                hits.append({"url": candidate, "param": name,
                             "technique": "XSS_REFLECTION_ONLY",
                             "title": (f"Unconfirmed reflection via {tech} (token echoed "
                                         "as text — NOT proven XSS, no execution observed)"),
                             "payload": raw,
                             "evidence": "WEAK"})
                field_hit = True
                break
            # "escaped" / "absent": safe echo or no reflection — keep testing.
        if not field_hit:
            _ledger("llm_polyglot", candidate, tpl, name, "xss", "CLEAN",
                    "no unescaped reflection in executable context")
    return hits


def _test_ssti(tpl: dict, payloads: list[tuple[str, str]]) -> list[dict]:
    from tools.scripts.request_surface import ledger as _ledger  # type: ignore
    candidate = tpl.get("url", "")
    hits: list[dict] = []
    muts = list(_each_mutation(tpl))
    _base_body = ""
    if muts:
        try:
            _b = muts[0][0](muts[0][2])
            _base_body = _b[0] if _b else ""
        except Exception:
            _base_body = ""
    _base_has_49 = "49" in _base_body
    _base_has_64 = "64" in _base_body
    for sender, name, value, _i in muts:
        field_hit = False
        for tech, template in payloads:
            if "{V}" in template:
                probe_val = template.replace("{V}", value)
            else:
                probe_val = value + template
            r = sender(probe_val)
            if r is None:
                continue
            if _rejection(r[1]):
                _ledger("llm_polyglot", candidate, tpl, name, "ssti",
                        "INCONCLUSIVE", _rejection(r[1]))
                field_hit = True
                break
            body = r[0]
            # Math evaluation differential: 7*7 template renders as 49.
            # Guard: 49 must NOT already be in the baseline page (natural
            # coincidence), otherwise any template probe would false-positive.
            if ("49" in body and not _base_has_49
                    and ("{{" in probe_val or "${" in probe_val)):
                # Confirm with a second expression to rule out coincidence.
                confirm = value + ("{{8*8}}" if "{{" in probe_val else "${8*8}")
                r2 = sender(confirm)
                if r2 is None:
                    continue
                if _rejection(r2[1]):
                    # The confirmation request was refused before the template
                    # engine ran: the first 49 is not corroborated.
                    _ledger("llm_polyglot", candidate, tpl, name, "ssti",
                            "INCONCLUSIVE", _rejection(r2[1]))
                    field_hit = True
                    break
                body2 = r2[0]
                if "64" in body2 and not _base_has_64:
                    _ledger("llm_polyglot", candidate, tpl, name, "ssti", "HIT",
                            f"7*7=49 and 8*8=64 via {tech}")
                    hits.append({"url": candidate, "param": name,
                                 "technique": "SSTI",
                                 "title": f"Server-side template injection via {tech} (7*7=49, 8*8=64)",
                                 "payload": probe_val})
                    field_hit = True
                    break
        if not field_hit:
            _ledger("llm_polyglot", candidate, tpl, name, "ssti", "CLEAN",
                    "no math-evaluation differential")
    return hits


def _test_cmdi(tpl: dict, payloads: list[tuple[str, str]]) -> list[dict]:
    """Execution-vs-reflection differential: a server that merely echoes input
    will reflect the FULL probe literal (separators included). Real execution
    consumes the separator/expression wrapper, so the token appears WITHOUT
    the literal probe text. Token-echo alone is reported as unconfirmed
    reflection, never as command injection."""
    from tools.scripts.request_surface import ledger as _ledger  # type: ignore
    candidate = tpl.get("url", "")
    hits: list[dict] = []
    for sender, name, value, i in _each_mutation(tpl):
        field_hit = False
        # Baseline timing for the delay probe (median of 3).
        base_samples: list[float] = []
        for _ in range(3):
            try:
                _r0 = sender(value)
            except Exception:
                break
            if _r0 is None:
                break
            base_samples.append(_r0[2])
        base_samples.sort()
        base_elapsed = base_samples[len(base_samples) // 2] if base_samples else 0.0
        for tech, template in payloads:
            token = f"llmprobe{_TOKEN}{i}"
            probe_val = template.replace("{V}", value).replace("{TOKEN}", token)
            r = sender(probe_val)
            if r is None:
                continue
            if _rejection(r[1]):
                _ledger("llm_polyglot", candidate, tpl, name, "cmdi",
                        "INCONCLUSIVE", _rejection(r[1]))
                field_hit = True
                break
            body = r[0]
            if token not in body:
                continue
            if probe_val in body:
                # Literal probe echoed back verbatim: pure reflection.
                _ledger("llm_polyglot", candidate, tpl, name, "cmdi",
                        "CLEAN", "probe echoed verbatim, no execution evidence")
                hits.append({"url": candidate, "param": name,
                             "technique": "CMDI_REFLECTION_ONLY",
                             "title": (f"Unconfirmed reflection via {tech} (probe echoed "
                                         "verbatim — NOT proven command execution)"),
                             "payload": probe_val,
                             "evidence": "WEAK"})
                field_hit = True
                break
            # Token present, wrapper consumed: the separator was interpreted.
            _ledger("llm_polyglot", candidate, tpl, name, "cmdi", "HIT",
                    f"separator interpreted via {tech}")
            hits.append({"url": candidate, "param": name,
                         "technique": "COMMAND_INJECTION",
                         "title": (f"Command injection via {tech} (separator interpreted: "
                                     "token present, probe literal consumed)"),
                         "payload": probe_val,
                         "evidence": "DETECTED"})
            field_hit = True
            break
        else:
            # Delay differential: `; sleep 2` must stall vs baseline.
            if base_elapsed and base_elapsed < 1.0:
                r = sender(value + "; sleep 2")
                if r is None:
                    continue
                if _rejection(r[1]):
                    # A rejected request never reached the command runner, so
                    # its timing is not evidence of injection: record the
                    # refusal and never evaluate this response's delay.
                    _ledger("llm_polyglot", candidate, tpl, name, "cmdi",
                            "INCONCLUSIVE", _rejection(r[1]))
                    field_hit = True
                elif r[2] >= base_elapsed + 1.5:
                    _ledger("llm_polyglot", candidate, tpl, name, "cmdi", "HIT",
                            "sleep-2 time differential")
                    hits.append({"url": candidate, "param": name,
                                 "technique": "COMMAND_INJECTION",
                                 "title": ("Command injection (time differential: sleep 2 "
                                             f"delayed {r[2]:.1f}s vs {base_elapsed:.1f}s baseline)"),
                                 "payload": value + "; sleep 2",
                                 "evidence": "DETECTED"})
                    field_hit = True
        if not field_hit:
            _ledger("llm_polyglot", candidate, tpl, name, "cmdi", "CLEAN",
                    "no separator-interpretation or delay differential")
    return hits


_VECTOR_TESTERS = {"xss": _test_xss, "ssti": _test_ssti, "cmdi": _test_cmdi}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--vector", default="all",
                        help="sqli,xss,ssti,cmdi or all (comma-separated)")
    parser.add_argument("--budget", type=int, default=150)
    args = parser.parse_args()

    target = args.target if args.target.startswith(("http://", "https://")) else "http://" + args.target
    vectors = [v.strip().lower() for v in args.vector.split(",")]
    if "all" in vectors:
        vectors = ["sqli", "xss", "ssti", "cmdi"]
    vectors = [v for v in vectors if v in ("sqli", "xss", "ssti", "cmdi")]
    if not vectors:
        print("llm_polyglot: no valid vectors requested — nothing was tested, "
              "so this is not a negative verdict.")
        return 0

    started = time.monotonic()
    try:
        from tools.scripts.request_surface import (
            coverage_verdict,
            discover_templates,
            reset_coverage,
        )
        reset_coverage()
        templates = discover_templates(target)
    except Exception as exc:
        print(f"llm_polyglot: discovery failed for {target}: {exc}")
        return 0
    if not templates:
        print(f"llm_polyglot: NOT TESTED — no parameterised requests discovered "
              f"on {target}. Insufficient coverage, not a negative verdict.")
        try:
            from tools.scripts import request_surface as _rs  # type: ignore
            _rs.ledger("llm_polyglot", target,
                       {"kind": "*", "url": target, "fields": {}},
                       "", "all", "SKIPPED", "no parameterised requests discovered")
        except Exception:
            pass
        return 0

    confirmed: list[dict] = []
    kinds = sorted({t["kind"] for t in templates})
    for vector in vectors:
        if time.monotonic() - started > args.budget:
            break
        if vector == "sqli":
            from tools.scripts.sqli_polyglot_shim import (
                _BLOCKED,
                FALLBACK_PAYLOADS,
                _llm_payloads,
                _test_template,
            )
            payloads = _llm_payloads("mysql/postgres generic") or list(FALLBACK_PAYLOADS)
            payloads = [(t, p) for (t, p) in payloads if not _BLOCKED.search(p)][:14]
            for tpl in templates:
                if time.monotonic() - started > args.budget:
                    break
                confirmed.extend([{**c, "vector": "sqli"}
                                  for c in _test_template(tpl, payloads,
                                                          tool="llm_polyglot")])
            continue
        payloads = _llm_vector_payloads(vector, "generic") or [
            (t, p) for (t, p) in _FALLBACK[vector]
        ]
        blocked = _BLOCKED_EXTRA[vector]
        payloads = [(t, p) for (t, p) in payloads if not blocked.search(p)][:10]
        tester = _VECTOR_TESTERS[vector]
        for tpl in templates:
            if time.monotonic() - started > args.budget:
                break
            confirmed.extend([{**c, "vector": vector} for c in tester(tpl, payloads)])

    if confirmed:
        # Mark reflections without an executable context *before* printing the
        # block. Consumers (the parser, an analyst reading the transcript) must
        # never see a bare "injection point" header for a probe that was not
        # proven: a token the target echoes back is not command execution.
        hits = [c for c in confirmed if c.get("evidence") != "WEAK"]
        weak = len(confirmed) - len(hits)
        for c in confirmed:
            if c.get("evidence") == "WEAK":
                c["title"] = "UNCONFIRMED: " + c["title"]
        print("sqlmap identified the following injection point(s):")
        for c in confirmed:
            print(f"URL: {c['url']}")
            print(f"Parameter: {c['param']}")
            print(f"Type: {c.get('technique', c.get('vector', ''))}")
            print(f"Title: [{c.get('vector', '')}] {c['title']}")
            print(f"Payload: {c['payload']}")
        print(f"llm_polyglot: {len(hits)} LLM-probed injection point(s) "
              f"across {len(templates)} request template(s) [{','.join(vectors)}] "
              f"(kinds: {','.join(kinds)}; {weak} unconfirmed reflection(s) excluded).")
    else:
        verdict, detail = coverage_verdict("llm_polyglot")
        if verdict == "CLEAN":
            print(f"llm_polyglot: {len(templates)} request template(s) tested with "
                  f"LLM-generated polyglots [{','.join(vectors)}] — target does not "
                  "seem to be injectable. Clean negative.")
        else:
            print(f"llm_polyglot: {len(templates)} request template(s) probed "
                  f"[{','.join(vectors)}] — verdict {verdict} ({detail}); coverage "
                  "was incomplete, so this is not a negative verdict.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
