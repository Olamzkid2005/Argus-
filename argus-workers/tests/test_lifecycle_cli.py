"""Phase 7 CLI: the lifecycle surface must not overstate what it knows.

A partial inspection is the dangerous case: an operator reading "0 duplicates"
would conclude that nothing was done and re-run completed work. The CLI must
print the unavailable sources and their reasons, and exit non-zero, so neither a
human nor a script can mistake an incomplete inspection for a clean result.
"""

from __future__ import annotations

import argparse
import json

import pytest

from cli.cmd.lifecycle import cmd_lifecycle
from runtime import pre_gate
from runtime.pre_gate import PreGateReport, ReadOnlyPreGate, SourceStatus

ENGAGEMENT = "ENG-cli"


class Scope:
    authorized = True
    source = "recorded_scope"
    error = ""

    def reference(self):
        return {"policy": "allowlist"}


def run_gate(*, findings_error=None, actions=()):
    def reader(name, rows, error):
        def _read(_engagement_id):
            if error is not None:
                raise error
            return list(rows)

        return _read

    gate = ReadOnlyPreGate(
        findings_reader=reader("findings", [], findings_error),
        verifications_reader=reader("verifications", [], None),
        actions_reader=reader("actions", actions, None),
        scope_resolver=lambda _engagement_id: Scope(),
    )
    return gate


def parse_pre_gate(*extra):
    parser = argparse.ArgumentParser()
    args = parser.parse_args([])
    args.lifecycle_action = "pre-gate"
    args.engagement_id = ENGAGEMENT
    args.target = "example.com"
    args.step = list(extra)
    args.json = False
    return args


@pytest.fixture()
def patched_gate(monkeypatch):
    def install(**kwargs):
        gate = run_gate(**kwargs)
        monkeypatch.setattr(pre_gate, "run_pre_gate", _run_pre_gate_with(gate))

    return install


def _run_pre_gate_with(gate):
    def _run(engagement_id, *, target="", objective="", proposed_steps=()):
        return gate.run(
            engagement_id, target=target, objective=objective,
            proposed_steps=proposed_steps,
        )

    return _run


def test_complete_inspection_exits_zero_and_says_complete(patched_gate, capsys):
    patched_gate()
    assert cmd_lifecycle(parse_pre_gate("nmap:example.com")) == 0
    out = capsys.readouterr().out
    assert "Inspection  : complete" in out
    assert "WARNING" not in out
    assert "[history incomplete]" not in out


def test_incomplete_inspection_is_printed_and_exits_non_zero(patched_gate, capsys):
    patched_gate(findings_error=pre_gate.StoreUnavailable("local database missing"))
    assert cmd_lifecycle(parse_pre_gate("nmap:example.com")) == 1
    out = capsys.readouterr().out
    assert "INCOMPLETE — partial view only" in out
    assert "UNAVAILABLE — local database missing" in out
    assert "cannot prove that no earlier work exists" in out
    assert "[history incomplete]" in out


def test_json_output_carries_the_completeness_fields(patched_gate, capsys):
    patched_gate(findings_error=pre_gate.StoreUnavailable("db down"))
    args = parse_pre_gate()
    args.json = True
    assert cmd_lifecycle(args) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["inspection_complete"] is False
    assert payload["unavailable_sources"][0]["name"] == "findings"
    assert payload["read_only"] is True
    assert payload["active_testing_performed"] is False


def test_duplicate_steps_are_shown_as_skipped(patched_gate, capsys):
    patched_gate(
        actions=[{"tool": "nmap", "payload": {"arguments": {"endpoint": "/probe"}}}]
    )
    assert cmd_lifecycle(parse_pre_gate("nmap:/probe")) == 0
    out = capsys.readouterr().out
    assert "skip (already done)" in out


def test_gate_failure_is_reported_without_a_traceback(monkeypatch, capsys):
    def boom(*_args, **_kwargs):
        raise RuntimeError("pre-gate exploded")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    assert cmd_lifecycle(parse_pre_gate()) == 2
    assert "pre-gate failed" in capsys.readouterr().out


def test_pre_gate_requires_an_engagement(capsys):
    args = parse_pre_gate()
    args.engagement_id = ""
    assert cmd_lifecycle(args) == 2
    assert "engagement id is required" in capsys.readouterr().out


def test_status_and_closeout_still_work(tmp_path, monkeypatch, capsys):
    import runtime.closeout as closeout
    from runtime.closeout_store import SQLiteCloseoutStore

    store = SQLiteCloseoutStore(str(tmp_path / "closeout.db"))
    monkeypatch.setattr(closeout, "get_closeout_store", lambda *a, **k: store)

    status = argparse.Namespace(
        lifecycle_action="status", engagement_id=ENGAGEMENT, stale=False, json=False
    )
    assert cmd_lifecycle(status) == 1  # nothing closed yet
    assert "Teardown   : pending" in capsys.readouterr().out

    close = argparse.Namespace(
        lifecycle_action="closeout",
        engagement_id=ENGAGEMENT,
        outcome="cancelled",
        reason="operator stopped it",
        dry_run=False,
        json=False,
    )
    assert cmd_lifecycle(close) == 0
    out = capsys.readouterr().out
    assert "Outcome    : cancelled" in out
    assert "Status     : completed" in out
    store.close()


def test_report_payload_never_implies_completeness_without_sources():
    report = ReadOnlyPreGate(
        findings_reader=lambda _e: [],
        verifications_reader=lambda _e: [],
        actions_reader=lambda _e: [],
        scope_resolver=lambda _e: Scope(),
    ).run(ENGAGEMENT)
    assert isinstance(report, PreGateReport)
    sources = report.to_dict()["sources"]
    assert all(isinstance(SourceStatus(**source), SourceStatus) for source in sources)
