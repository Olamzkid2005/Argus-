"""Proof-quality tests for the polyglot detection shims.

Guards the P0 fixes: reflection alone must never confirm XSS/CMDi, SQLi
differentials must be order-independent and baseline-compared, and every
tested unit must land in the coverage ledger.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from tools.scripts import llm_polyglot_shim as poly  # noqa: E402
from tools.scripts import request_surface as rs  # noqa: E402
from tools.scripts import sqli_polyglot_shim as sqli  # noqa: E402


def _get_tpl(url="http://target/s?q=hello"):
    return {"kind": "get", "url": url, "fields": {"q": "hello"}}


def _patch_body(monkeypatch, responder):
    """Serve probe bodies through the one transport the shims now use.

    Every method — GET included — goes through ``request_surface.send``, so
    tests fake that instead of a shim-private fetch helper. ``responder``
    receives the mutated query value and returns the response body.
    """
    import urllib.parse as up

    def fake_send(tpl, values):
        split = up.urlsplit(tpl["url"])
        query = [(n, values.get(n, v)) for n, v in
                 up.parse_qsl(split.query, keep_blank_values=True)]
        value = query[0][1] if query else ""
        return (responder(value), 200, 0.05)

    monkeypatch.setattr(rs, "send", fake_send)
    return fake_send


# ── XSS context classification ────────────────────────────────────────────


def test_reflection_context_escaped_echo():
    raw = "<mark>llmprobe00001</mark>"
    body = "<p>&lt;mark&gt;llmprobe00001&lt;/mark&gt;</p>"
    assert poly._reflection_context(body, raw, "llmprobe00001") == "escaped"


def test_reflection_context_text_only():
    raw = "hello-llmprobe00002"
    body = "<p>you typed hello-llmprobe00002</p>"
    assert poly._reflection_context(body, raw, "llmprobe00002") == "text"


def test_reflection_context_executable_event_handler():
    raw = '" autofocus onfocus=llmprobe00003 x="'
    body = f'<input value="{raw}" autofocus>'
    assert poly._reflection_context(body, raw, "llmprobe00003") == "executable"


def test_reflection_context_absent():
    assert poly._reflection_context("<p>hi</p>", "llmprobe00004", "llmprobe00004") == "absent"


def test_xss_escaped_echo_produces_no_hit(monkeypatch):
    tpl = _get_tpl()
    _patch_body(monkeypatch, lambda _v: "<p>&lt;svg onload=llmprobe000000&gt;</p>")
    payloads = [("reflected", '{V}\"><svg onload=llmprobe{TOKEN}>')]
    assert poly._test_xss(tpl, payloads) == []


def test_xss_text_reflection_is_weak_not_probable(monkeypatch):
    tpl = _get_tpl()
    _patch_body(monkeypatch, lambda q: f"<p>echo {q}</p>")
    payloads = [("reflected", "{V}-llmprobe{TOKEN}")]
    hits = poly._test_xss(tpl, payloads)
    assert len(hits) == 1
    assert hits[0]["technique"] == "XSS_REFLECTION_ONLY"
    assert hits[0]["evidence"] == "WEAK"


def test_xss_executable_context_is_detected(monkeypatch):
    tpl = _get_tpl()
    _patch_body(monkeypatch, lambda q: f'<input value="{q}" autofocus>')
    payloads = [("event-handler", '{V}\" autofocus onfocus=llmprobe{TOKEN} x=\"')]
    hits = poly._test_xss(tpl, payloads)
    assert len(hits) == 1
    assert hits[0]["technique"] == "XSS_REFLECTED"
    assert hits[0]["evidence"] == "DETECTED"


# ── CMDi execution-vs-reflection ───────────────────────────────────────────


def test_cmdi_verbatim_echo_is_not_execution(monkeypatch):
    tpl = _get_tpl()
    _patch_body(monkeypatch, lambda q: f"<p>ran: {q}</p>")
    payloads = [("separator-semi", ";echo llmprobe{TOKEN}")]
    hits = poly._test_cmdi(tpl, payloads)
    assert len(hits) == 1
    assert hits[0]["technique"] == "CMDI_REFLECTION_ONLY"
    assert hits[0]["evidence"] == "WEAK"


def test_cmdi_consumed_separator_is_execution(monkeypatch):
    tpl = _get_tpl()

    def responder(q):
        # Server executed: only the token output remains, wrapper consumed.
        if ";echo " in q:
            token = q.split(";echo ", 1)[1]
            return f"<p>{token}</p>"
        return "<p>hello</p>"

    _patch_body(monkeypatch, responder)
    payloads = [("separator-semi", ";echo llmprobe{TOKEN}")]
    hits = poly._test_cmdi(tpl, payloads)
    assert len(hits) == 1
    assert hits[0]["technique"] == "COMMAND_INJECTION"
    assert hits[0]["evidence"] == "DETECTED"


# ── SQLi order-independent pairs + baseline-compared timing ───────────────


def _bool_probe_factory(base_len=1000):
    def fake(tpl, name, raw):
        if "1'='1" in raw or '1"="1' in raw:
            return ("A" * base_len, 0.05, 200)
        if "1'='2" in raw or '1"="2' in raw:
            return ("A" * (base_len + 500), 0.05, 200)
        return ("A" * base_len, 0.05, 200)

    return fake


def test_boolean_pair_order_independent(monkeypatch):
    tpl = _get_tpl()
    monkeypatch.setattr(sqli, "_probe", _bool_probe_factory())
    hit = sqli._test_boolean_pair(tpl, "q", "hello", 1000)
    assert hit is not None
    assert hit["evidence"] == "CONFIRMED"


def test_boolean_pair_negative_when_identical(monkeypatch):
    tpl = _get_tpl()

    def fake(tpl, name, raw):
        return ("A" * 1000, 0.05, 200)

    monkeypatch.setattr(sqli, "_probe", fake)
    assert sqli._test_boolean_pair(tpl, "q", "hello", 1000) is None


def test_time_differential_requires_baseline_and_control(monkeypatch):
    tpl = _get_tpl()
    calls = []

    def fake(tpl, name, raw):
        calls.append(raw)
        if "SLEEP(" in raw.upper():
            return ("ok", 2.4, 200)
        return ("ok", 0.1, 200)

    monkeypatch.setattr(sqli, "_probe", fake)
    hit = sqli._test_time_differential(tpl, "q", "hello", 0.1)
    assert hit is not None
    assert hit["evidence"] == "CONFIRMED"


def test_time_differential_rejects_single_slow_sample(monkeypatch):
    tpl = _get_tpl()

    def fake(tpl, name, raw):
        return ("ok", 2.5, 200)  # everything slow, including control

    monkeypatch.setattr(sqli, "_probe", fake)
    assert sqli._test_time_differential(tpl, "q", "hello", 0.1) is None


def test_time_differential_rejects_flaky_baseline(monkeypatch):
    tpl = _get_tpl()
    monkeypatch.setattr(sqli, "_probe", lambda t, n, r: ("ok", 0.1, 200))
    assert sqli._test_time_differential(tpl, "q", "hello", 1.8) is None


# ── Coverage ledger ───────────────────────────────────────────────────────


def test_ledger_writes_jsonl_and_echoes(capsys, tmp_path):
    ledger_file = tmp_path / "coverage.jsonl"
    monkeypatch_env = {"ARGUS_COVERAGE_FILE": str(ledger_file)}
    old = os.environ.get("ARGUS_COVERAGE_FILE")
    os.environ.update(monkeypatch_env)
    try:
        tpl = _get_tpl()
        rs.ledger("probe", "http://target/s?q=hello", tpl, "q", "sqli",
                  "CLEAN", "negative")
    finally:
        if old is None:
            os.environ.pop("ARGUS_COVERAGE_FILE", None)
        else:
            os.environ["ARGUS_COVERAGE_FILE"] = old
    out = capsys.readouterr().out
    assert out.startswith("coverage: ")
    rows = ledger_file.read_text().strip().splitlines()
    assert len(rows) == 1
    entry = json.loads(rows[0])
    assert entry["verdict"] == "CLEAN" and entry["field"] == "q"


def test_graphql_query_escapes_quotes():
    q = rs._graphql_query("search", "term", 'a"b\\c', False)
    assert '\\"a\\"b' not in q  # sanity: no raw quote breakout
    assert 'a\\"b\\\\c' in q


# ── Final verdicts must agree with the coverage ledger ────────────────────


def test_coverage_verdict_requires_negative_evidence_from_real_probes():
    tpl = _get_tpl()
    rs.reset_coverage()
    try:
        assert rs.coverage_verdict("probe")[0] == "INCONCLUSIVE"
        rs.ledger("probe", "u", tpl, "q", "sqli", "CLEAN", "negative")
        assert rs.coverage_verdict("probe")[0] == "CLEAN"
        rs.ledger("probe", "u", tpl, "q", "sqli", "INCONCLUSIVE", "HTTP 403")
        assert rs.coverage_verdict("probe")[0] == "INCONCLUSIVE"
        rs.reset_coverage()
        rs.ledger("probe", "u", tpl, "q", "sqli", "SKIPPED", "typed arg")
        assert rs.coverage_verdict("probe")[0] == "SKIPPED"
    finally:
        rs.reset_coverage()


def test_sqli_summary_is_not_clean_when_probes_were_rejected(monkeypatch, capsys):
    tpl = _get_tpl()

    def fake_test(tpl_, payloads, tool="sqli_polyglot"):
        rs.ledger(tool, tpl_["url"], tpl_, "q", "sqli", "INCONCLUSIVE", "HTTP 403")
        return []

    monkeypatch.setattr(rs, "discover_templates", lambda _t: [tpl])
    monkeypatch.setattr(sqli, "_llm_payloads", lambda *a, **k: [])
    monkeypatch.setattr(sqli, "_test_template", fake_test)
    monkeypatch.setattr(
        sys, "argv", ["sqli_polyglot", "--target", "http://target/s?q=hello"]
    )
    assert sqli.main() == 0
    out = capsys.readouterr().out
    assert "Clean negative" not in out
    assert "INCONCLUSIVE" in out
    assert "not a negative verdict" in out


def test_sqli_summary_still_prints_clean_for_clean_units(monkeypatch, capsys):
    tpl = _get_tpl()

    def fake_test(tpl_, payloads, tool="sqli_polyglot"):
        rs.ledger(tool, tpl_["url"], tpl_, "q", "sqli", "CLEAN", "no differential")
        return []

    monkeypatch.setattr(rs, "discover_templates", lambda _t: [tpl])
    monkeypatch.setattr(sqli, "_llm_payloads", lambda *a, **k: [])
    monkeypatch.setattr(sqli, "_test_template", fake_test)
    monkeypatch.setattr(
        sys, "argv", ["sqli_polyglot", "--target", "http://target/s?q=hello"]
    )
    assert sqli.main() == 0
    assert "Clean negative" in capsys.readouterr().out


def test_llm_summary_is_not_clean_when_probes_were_rejected(monkeypatch, capsys):
    tpl = _get_tpl()

    def fake_cmdi(tpl_, payloads):
        rs.ledger("llm_polyglot", tpl_["url"], tpl_, "q", "cmdi",
                  "INCONCLUSIVE", "HTTP 403")
        return []

    monkeypatch.setattr(rs, "discover_templates", lambda _t: [tpl])
    monkeypatch.setattr(poly, "_llm_vector_payloads", lambda *a, **k: [])
    monkeypatch.setitem(poly._VECTOR_TESTERS, "cmdi", fake_cmdi)
    monkeypatch.setattr(
        sys, "argv",
        ["llm_polyglot", "--target", "http://target/s?q=hello", "--vector", "cmdi"],
    )
    assert poly.main() == 0
    out = capsys.readouterr().out
    assert "Clean negative" not in out
    assert "not a negative verdict" in out


# ── Rejected responses are never evidence ────────────────────────────────


def test_cmdi_rejected_delay_probe_is_not_a_hit(monkeypatch):
    """A slow 403 is a refusal, not a 2s command delay."""
    tpl = _get_tpl()

    def fake_send(tpl_, values):
        value = list(values.values())[0]
        if value.endswith("; sleep 2"):
            return ("forbidden", 403, 3.0)
        return ("hello", 200, 0.05)

    monkeypatch.setattr(rs, "send", fake_send)
    hits = poly._test_cmdi(tpl, [("separator-semi", ";echo {TOKEN}")])
    assert hits == []


def test_ssti_rejected_confirmation_is_inconclusive(monkeypatch, capsys):
    """49 alone is not proof if the 8*8 confirmation was refused."""
    tpl = _get_tpl()

    def fake_send(tpl_, values):
        value = list(values.values())[0]
        if value.endswith("{{8*8}}"):
            return ("64", 403, 0.05)
        if value.endswith("{{7*7}}"):
            return ("49", 200, 0.05)
        return ("hello", 200, 0.05)

    monkeypatch.setattr(rs, "send", fake_send)
    assert poly._test_ssti(tpl, [("jinja", "{{7*7}}")]) == []
    out = capsys.readouterr().out
    verdicts = [
        json.loads(line[len("coverage: "):])["verdict"]
        for line in out.splitlines() if line.startswith("coverage: ")
    ]
    assert "INCONCLUSIVE" in verdicts
    assert "HIT" not in verdicts
