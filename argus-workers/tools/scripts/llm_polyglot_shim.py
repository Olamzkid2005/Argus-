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
from tools.scripts.sqli_polyglot_shim import (  # type: ignore
    _BLOCKED as _SQLI_BLOCKED,
    _fetch,
    _llm_payloads as _llm_sqli_payloads,
    discover,
)

_OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
_OLLAMA_MODEL = os.environ.get(
    "ARGUS_LOCAL_MODEL", os.environ.get("OLLAMA_MODEL", "qwen3-8b-nothink")
)

_FALLBACK: dict[str, list[tuple[str, str]]] = {
    "xss": [
        ("reflected", "{V}<mark>llmprobe{TOKEN}</mark>"),
        ("reflected", '{V}"><svg onload=llmprobe{TOKEN}>'),
        ("reflected", "{V}'-llmprobe{TOKEN}-'"),
        ("event-handler", '{V}" autofocus onfocus=llmprobe{TOKEN} x="'),
        ("js-context", "{V}';llmprobe{TOKEN}//"),
    ],
    "ssti": [
        ("tornado-jinja", "{{7*7}}"),
        ("freemarker", "${7*7}"),
        ("template-escape", "{{7*'7'}}"),
    ],
    "cmdi": [
        ("separator-semi", ";echo llmprobe{TOKEN}"),
        ("separator-pipe", "|echo llmprobe{TOKEN}"),
        ("subshell", "$(echo llmprobe{TOKEN})"),
        ("backtick", "`echo llmprobe{TOKEN}`"),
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
    body = json.dumps({
        "model": _OLLAMA_MODEL, "prompt": prompt, "stream": False,
        "options": {"num_predict": 350, "temperature": 0.7}, "keep_alive": "10m",
    }).encode()
    req = urllib.request.Request(
        f"{_OLLAMA_URL.rstrip('/')}/api/generate", data=body,
        headers={"Content-Type": "application/json"}, method="POST",
    )
    try:
        import urllib.request as _r
        with _r.urlopen(req, timeout=60) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        print(f"llm_polyglot[{vector}]: LLM unavailable ({exc}) — built-in payloads",
              file=sys.stderr)
        return []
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


def _test_xss(candidate: str, payloads: list[tuple[str, str]]) -> list[dict]:
    hits: list[dict] = []
    for split, query, i, name, value in _each_param(candidate):
        for tech, template in payloads:
            token = f"llmprobe{_TOKEN}{i}"
            injected = list(query)
            injected[i] = (name, template.replace("{V}", value).replace("{TOKEN}", token))
            probe = urllib.parse.urlunsplit(split._replace(query=urllib.parse.urlencode(injected)))
            try:
                body, _, _ = _fetch(probe)
            except Exception:
                continue
            # Unescaped reflection of our unique token == probable XSS sink.
            if token in body and template.replace("{V}", value).replace("{TOKEN}", token)[:40] in body:
                hits.append({"url": candidate, "param": name,
                             "technique": "XSS_REFLECTED",
                             "title": f"Reflected XSS via {tech} (unescaped token reflection)",
                             "payload": template.replace("{V}", value).replace("{TOKEN}", token)})
                break
    return hits


def _test_ssti(candidate: str, payloads: list[tuple[str, str]]) -> list[dict]:
    hits: list[dict] = []
    for split, query, i, name, value in _each_param(candidate):
        baselines = []
        for tech, template in payloads:
            if "{V}" in template:
                probe_val = template.replace("{V}", value)
            else:
                probe_val = value + template
            injected = list(query)
            injected[i] = (name, probe_val)
            probe = urllib.parse.urlunsplit(split._replace(query=urllib.parse.urlencode(injected)))
            try:
                body, _, _ = _fetch(probe)
            except Exception:
                continue
            baselines.append((tech, probe_val, body))
            # Math evaluation differential: 7*7 template renders as 49.
            if "49" in body and ("{{" in probe_val or "${" in probe_val) and "7*7" not in body.replace("49", "", 1)[:0]:
                # Confirm with a second expression to rule out coincidence.
                confirm = value + ("{{8*8}}" if "{{" in probe_val else "${8*8}")
                injected2 = list(query)
                injected2[i] = (name, confirm)
                probe2 = urllib.parse.urlunsplit(split._replace(query=urllib.parse.urlencode(injected2)))
                try:
                    body2, _, _ = _fetch(probe2)
                except Exception:
                    continue
                if "64" in body2:
                    hits.append({"url": candidate, "param": name,
                                 "technique": "SSTI",
                                 "title": f"Server-side template injection via {tech} (7*7=49, 8*8=64)",
                                 "payload": probe_val})
                    break
    return hits


def _test_cmdi(candidate: str, payloads: list[tuple[str, str]]) -> list[dict]:
    hits: list[dict] = []
    for split, query, i, name, value in _each_param(candidate):
        for tech, template in payloads:
            token = f"llmprobe{_TOKEN}{i}"
            probe_val = template.replace("{V}", value).replace("{TOKEN}", token)
            injected = list(query)
            injected[i] = (name, probe_val)
            probe = urllib.parse.urlunsplit(split._replace(query=urllib.parse.urlencode(injected)))
            try:
                body, _, _ = _fetch(probe)
            except Exception:
                continue
            if token in body:
                hits.append({"url": candidate, "param": name,
                             "technique": "COMMAND_INJECTION",
                             "title": f"Command injection via {tech} (echo token reflected)",
                             "payload": probe_val})
                break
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
        print("llm_polyglot: no valid vectors requested. Clean negative.")
        return 0

    started = time.monotonic()
    try:
        candidates = discover(target)[:3]
    except Exception as exc:
        print(f"llm_polyglot: discovery failed for {target}: {exc}")
        return 0
    if not candidates:
        print(f"llm_polyglot: no parameterised URLs on {target}. Clean negative.")
        return 0

    confirmed: list[dict] = []
    for vector in vectors:
        if time.monotonic() - started > args.budget:
            break
        if vector == "sqli":
            from tools.scripts.sqli_polyglot_shim import _test_candidate
            for cand in candidates:
                confirmed.extend([{**c, "vector": "sqli"} for c in _test_candidate(cand)])
            continue
        payloads = _llm_vector_payloads(vector, "generic") or [
            (t, p) for (t, p) in _FALLBACK[vector]
        ]
        blocked = _BLOCKED_EXTRA[vector]
        payloads = [(t, p) for (t, p) in payloads if not blocked.search(p)][:10]
        tester = _VECTOR_TESTERS[vector]
        for cand in candidates:
            if time.monotonic() - started > args.budget:
                break
            confirmed.extend([{**c, "vector": vector} for c in tester(cand, payloads)])

    if confirmed:
        print("sqlmap identified the following injection point(s):")
        for c in confirmed:
            print(f"URL: {c['url']}")
            print(f"Parameter: {c['param']}")
            print(f"Type: {c.get('technique', c.get('vector', ''))}")
            print(f"Title: [{c.get('vector', '')}] {c['title']}")
            print(f"Payload: {c['payload']}")
        print(f"llm_polyglot: {len(confirmed)} LLM-probed injection point(s) "
              f"confirmed across {len(candidates)} candidate(s) [{','.join(vectors)}].")
    else:
        print(f"llm_polyglot: {len(candidates)} parameterised URL(s) tested with "
              f"LLM-generated polyglots [{','.join(vectors)}] — target does not "
              "seem to be injectable. Clean negative.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
