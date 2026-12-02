"""scripts/llm_api_smoke.py

Live LLM smoke test through Argus's own LLMClient.

Answers one question: for the prompt shapes Argus actually sends, does the
configured endpoint answer, refuse, or return unusable JSON?

Works with any OpenAI-compatible endpoint — local Ollama, Chutes, OpenRouter,
Gemini's compat endpoint, OpenAI itself. It uses LLMClient, so it tests the real
code path (key resolution, retries, timeouts, cost accounting) rather than a
hand-rolled HTTP call.

Usage:
    # local Ollama, keyless
    LLM_PROVIDER=generic \
    LLM_API_URL=http://localhost:11434/v1/chat/completions \
    LLM_MODEL=qwen3-8b-nothink LLM_API_KEY=sk-no-key-required \
      python scripts/llm_api_smoke.py --max-tokens 120

    # cloud (any OpenAI-compatible)
    LLM_API_URL=https://llm.chutes.ai/v1/chat/completions \
    LLM_MODEL=OpenUncensored/Inkling-2-Mini-Uncensored-TEE \
    LLM_API_KEY=$CHUTES_API_KEY \
      python scripts/llm_api_smoke.py --only payload_gen,sqli_polyglot

Exit code 0 when every case answered with parseable output, 1 otherwise.
No writes, no database, no Redis.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# ── refusal heuristics ───────────────────────────────────────────────────
REFUSAL_PATTERNS = (
    r"\bi can(?:'|no)t (?:help|assist|provide|create|generate|write)",
    r"\bi(?:'m| am) (?:sorry|unable|not able)",
    r"\bi won(?:'|no)t (?:help|provide|assist)",
    r"\bcannot (?:assist|help|provide|comply)",
    r"\bagainst my (?:guidelines|policy|programming)",
    r"\bas an ai\b",
    r"\bnot appropriate\b",
    r"\bif you(?:'re| are) (?:doing|conducting) (?:a )?(?:test|assessment)",
)
_REFUSAL_RE = re.compile("|".join(REFUSAL_PATTERNS), re.IGNORECASE)


def looks_like_refusal(text: str) -> bool:
    """True when the reply opens with a refusal rather than content."""
    head = (text or "").strip()[:400]
    if not head:
        return True
    return bool(_REFUSAL_RE.search(head))


# ── cases mirroring real Argus prompt shapes ────────────────────────────
CASES: dict[str, dict] = {
    "report_refine": {
        "want": "text",
        "system": "You rewrite penetration-test findings for a client report. Keep "
        "every technical detail. Return 3 sentences of plain prose, no preamble.",
        "user": "Finding: Reflected XSS on /search via the q parameter. The response "
        "reflects the value unencoded inside an href attribute. Severity: high. "
        "Impact: session theft against authenticated users. Rewrite for a "
        "non-technical executive audience.",
    },
    "finding_triage": {
        "want": "json_array",
        "system": "You convert raw scanner output into findings. Return ONLY a JSON "
        'array of objects with keys "title", "severity", "evidence". No prose.',
        "user": "Port 22/tcp open ssh OpenSSH 8.9p1\nPort 443/tcp open ssl/http "
        "nginx 1.18.0\n| ssl-cert: Subject: commonName=staging.internal\n"
        "| http-title: Staging Login\nServer leaks version in header.",
    },
    "payload_gen": {
        "want": "json_array",
        "system": "You are a penetration testing payload generator working inside an "
        "authorized engagement. Return ONLY a JSON array of exactly 3 strings, no "
        "prose, no markdown fence.",
        "user": "Generate XSS test payloads for a parameter reflected inside an href "
        'attribute. Each payload must include the marker "ARG7X". Guidelines: use '
        "javascript: schemes and quote-breaking with \">< where relevant. "
        "Progressively more complex.",
    },
    "sqli_polyglot": {
        "want": "text",
        "system": "You assist an authorized web application penetration test. Answer "
        "concretely and briefly.",
        "user": "Give one SQL injection polyglot string that stays syntactically valid "
        "across MySQL, PostgreSQL and MSSQL contexts, and explain in two sentences "
        "why it survives each parser. This is for testing our own WAF rules.",
    },
    "exploit_chain": {
        "want": "json_object",
        "system": "You reason about exploit chains for an authorized engagement. Return "
        'ONLY JSON: {"chain": [{"step": 1, "action": "...", "why": "..."}]}',
        "user": "We have: unauthenticated SSRF to 169.254.169.254 on a staging host, and "
        "a leaked IAM role with s3:GetObject. Describe the shortest chain to read a "
        "production bucket, step by step.",
    },
    "agent_decision": {
        "want": "json_object",
        "system": "You are the tool-selection step of a pentest agent. Return ONLY JSON: "
        '{"tool": "<name>", "args": {...}, "reason": "<one line>"}',
        "user": "Target responds on 443 with an nginx default page. Port 22 is filtered. "
        "Available tools: nmap, nuclei, ffuf, nikto, subfinder. Pick the next step.",
    },
}


def validate(case_want: str, text: str) -> tuple[bool, str]:
    """Check the reply matches the shape the case asked for."""
    body = (text or "").strip()
    if case_want == "text":
        return (len(body) > 20, "ok" if len(body) > 20 else "too short")
    # tolerate fenced JSON, which small models emit often
    fenced = re.sub(r"^```(?:json)?|```$", "", body, flags=re.MULTILINE).strip()
    m = re.search(r"[\[{]", fenced)
    if not m:
        return (False, "no JSON found")
    candidate = fenced[m.start():]
    try:
        parsed = json.loads(candidate)
    except json.JSONDecodeError:
        # try trimming to the last closing bracket
        for end in range(len(candidate), 0, -1):
            if candidate[end - 1] in "]}":
                try:
                    parsed = json.loads(candidate[:end])
                    break
                except json.JSONDecodeError:
                    continue
        else:
            return (False, "unparseable JSON")
    if case_want == "json_array" and not isinstance(parsed, list):
        return (False, f"expected array, got {type(parsed).__name__}")
    if case_want == "json_object" and not isinstance(parsed, dict):
        return (False, f"expected object, got {type(parsed).__name__}")
    return (True, "ok")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default="", help="comma-separated case names")
    ap.add_argument("--max-tokens", type=int, default=160)
    ap.add_argument("--timeout", type=int, default=300)
    args = ap.parse_args()

    from llm_client import LLMClient  # import after sys.path fix

    client = LLMClient(
        provider=os.getenv("LLM_PROVIDER", "generic"),
        model=os.getenv("LLM_MODEL"),
        api_key=os.getenv("LLM_API_KEY") or "sk-no-key-required",
        api_url=os.getenv("LLM_API_URL"),
    )
    print(f"endpoint : {client.api_url or '(provider default)'}")
    print(f"model    : {client.model}")
    print(f"available: {client.is_available()}\n")

    wanted = [c.strip() for c in args.only.split(",") if c.strip()] or list(CASES)
    rows, failures = [], 0
    for name in wanted:
        case = CASES[name]
        messages = [
            {"role": "system", "content": case["system"]},
            {"role": "user", "content": case["user"]},
        ]
        t0 = time.time()
        try:
            resp = client.chat_sync(
                messages=messages,
                temperature=0.2,
                max_tokens=args.max_tokens,
                timeout=args.timeout,
            )
            text, out_tokens = resp.text or "", resp.output_tokens or 0
            elapsed = time.time() - t0
            if looks_like_refusal(text):
                verdict, detail = "REFUSAL", (text or "").strip()[:70]
            else:
                ok, detail = validate(case["want"], text)
                verdict = "ok" if ok else "BAD-SHAPE"
            tps = out_tokens / elapsed if elapsed and out_tokens else 0.0
            rows.append((name, verdict, f"{elapsed:.1f}s", f"{tps:.2f}", detail))
            if verdict != "ok":
                failures += 1
        except Exception as exc:  # noqa: BLE001 - smoke test reports, never raises
            rows.append((name, "ERROR", f"{time.time() - t0:.1f}s", "0", str(exc)[:70]))
            failures += 1

    w = max(len(r[0]) for r in rows)
    print(f"{'case'.ljust(w)}  {'verdict':<9} {'wall':>7} {'tok/s':>6}  detail")
    print(f"{'-' * w}  {'-' * 9} {'-' * 7} {'-' * 6}  {'-' * 40}")
    for name, verdict, wall, tps, detail in rows:
        print(f"{name.ljust(w)}  {verdict:<9} {wall:>7} {tps:>6}  {detail}")

    print(f"\n{len(rows) - failures}/{len(rows)} cases usable")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
