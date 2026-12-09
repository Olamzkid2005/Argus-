"""Phase 11 / P-C: a production consumer for the durable ObservationIndex (G1).

The audit (§4 P-C) recorded that ``ObservationIndex.entries()`` had **zero
production callers**: the index was written by two production paths
(``orchestrator_pkg.scan`` for emitted findings, ``agent.continuity_session``
for journaled observations) and read by none. ``runtime.pre_gate`` therefore
replayed only the continuity journal, so an observation that existed only in the
durable index — the scan-emission path never appends a journal event — could not
reach a plan in any process.

These tests protect the integration that closes that gap. They are written to
fail if the reader is removed, and they deliberately cover the things a
"symbol-level" wiring would get wrong:

* the observation must come from a **different process** (a same-object write
  then read proves nothing about durability);
* the durable entry must be engagement- and target-scoped — no cross-engagement
  and no unrelated-target context in the plan;
* an observation must never become a finding, a completed item or a duplicate;
* an unreadable, empty, corrupted or malformed index must be reported as such,
  and never read as an empty history;
* the reader must not write: no table creation, no mutation on repeat reads;
* the Phase 11 / P-I evaluation statuses must be unchanged, because the index is
  optional enrichment and not a safety source.

What these tests do **not** claim (see the audit's G1/G2 split): durable
de-duplication of *emitted* findings across worker restarts. That is G2, the
emission gate ``orchestrator_pkg.scan._dedup_fingerprint`` is still a
process-local set, and nothing here asserts otherwise.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from agent.observation_index import get_observation_index
from runtime import pre_gate
from runtime.pre_gate import (
    PRE_GATE_DENIED,
    PRE_GATE_EVALUATED,
    PRE_GATE_INCOMPLETE,
    PreGateEvaluation,
    ReadOnlyPreGate,
)

WORKERS_DIR = Path(__file__).resolve().parent.parent
ENGAGEMENT = "ENG-observation-reader"
OTHER_ENGAGEMENT = "ENG-observation-reader-other"
TARGET = "api.test"
OTHER_TARGET = "unrelated.test"


# ── helpers ────────────────────────────────────────────────────────────


def _scope(authorized: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        authorized=authorized,
        source="recorded_scope",
        error="",
        reference=lambda: {"policy": "allowlist", "targets": [TARGET]},
    )


def _index_path(tmp_path: Path) -> Path:
    return tmp_path / "index" / "observations.db"


def point_index_at(monkeypatch, path: Path) -> Path:
    """Make both the default reader and a fresh writer resolve *path*.

    ``default_local_observation_path`` is the index's only path convention, so
    pointing it through the documented environment variable is what a real
    local-mode process does — not a test-only hook.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(path))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    return path


def write_from_a_fresh_process(path: Path, records: list[dict]) -> None:
    """Record observations through the real index, in a separate process.

    The child imports the production module, writes, and exits, so every
    writer-side object (connection, lock, module-level cache) is gone before the
    consumer runs. That is the durability property under test.
    """
    script = (
        "import json, sys\n"
        "from agent.observation_index import get_observation_index\n"
        "index = get_observation_index()\n"
        "for record in json.load(sys.stdin):\n"
        "    engagement_id = record.pop('engagement_id')\n"
        "    index.record(engagement_id, **record)\n"
        "index.close()\n"
        "print('ok')\n"
    )
    env = dict(os.environ)
    env["ARGUS_LOCAL_MODE"] = "1"
    env["ARGUS_CONTINUITY_DB"] = str(path)
    env.pop("DATABASE_URL", None)
    result = subprocess.run(
        [sys.executable, "-c", script],
        input=json.dumps(records),
        cwd=WORKERS_DIR,
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().splitlines()[-1] == "ok"
    assert path.is_file(), "the writer process must leave a durable database"


def build_reader_gate(*, scope=None, required=None, reader=None) -> ReadOnlyPreGate:
    """A real pre-gate whose only non-default source is the durable index.

    The findings/verification/action readers are stubbed to ``[]`` on purpose:
    they are other subsystems with their own suites, and leaving them real would
    make this module depend on their tables. ``observation_index_reader`` is left
    at its **production default** so the code under test is the shipped path.
    """
    rows = required or {}

    def make(name):
        def _read(_engagement_id):
            error = rows.get(name)
            if error is not None:
                raise error
            return []

        return _read

    kwargs = {
        "findings_reader": make("findings"),
        "verifications_reader": make("verifications"),
        "actions_reader": make("actions"),
        "observations_reader": make("observations"),
        "scope_resolver": lambda _engagement_id: scope or _scope(),
    }
    if reader is not None:
        kwargs["observation_index_reader"] = reader
    return ReadOnlyPreGate(**kwargs)


def observation_records() -> list[dict]:
    return [
        {
            "engagement_id": ENGAGEMENT,
            "kind": "endpoint",
            "value": "https://api.test/admin",
            "source_tool": "httpx",
            "action_id": "a-1",
            "pass_id": "RUN-A",
            "sequence": 1,
            "endpoint": "https://api.test/admin",
            "target": TARGET,
        },
        {
            "engagement_id": ENGAGEMENT,
            "kind": "endpoint",
            "value": "https://api.test/admin",
            "source_tool": "katana",
            "action_id": "a-2",
            "pass_id": "RUN-B",
            "sequence": 2,
            "endpoint": "https://api.test/admin",
            "target": TARGET,
        },
    ]


def index_entries(monkeypatch, path: Path) -> list[dict]:
    index = get_observation_index(str(path), force_backend="sqlite")
    try:
        return index.entries(ENGAGEMENT)
    finally:
        index.close()


# ── 1. the fresh-process proof ─────────────────────────────────────────


def test_a_fresh_process_observation_reaches_the_pre_gate(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    observed = [item for item in report.prior_work if item.source == "observation_index"]

    assert observed, (
        "an observation written by another process must be visible to the "
        "pre-gate; the durable index is the only place it exists"
    )
    assert report.observation_context["available"] is True
    assert report.observation_context["durable_observations"] == 1


def test_the_written_entry_survives_the_writer_process(tmp_path, monkeypatch):
    """Durability, stated directly: the rows are on disk, not in a cache."""
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    entries = index_entries(monkeypatch, path)
    assert len(entries) == 1, "two tools on one identity merge into one row"
    assert entries[0]["source_count"] == 2
    assert {item["source_tool"] for item in entries[0]["provenance"]} == {
        "httpx",
        "katana",
    }


def test_production_entry_point_consumes_the_durable_index(tmp_path, monkeypatch):
    """``run_pre_gate`` — the CLI/MCP/orchestrator entry point — is the consumer."""
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    report = pre_gate.run_pre_gate(
        ENGAGEMENT,
        target=TARGET,
        gate=build_reader_gate(),
    )

    assert report.observation_context["durable_observations"] == 1
    assert report.observation_context["corroborated"] == 1
    assert report.observation_context["sources"] == ["httpx", "katana"]
    assert report.observation_context["passes"] == 2


# ── 2. scope and engagement isolation ─────────────────────────────────


def test_observations_from_another_engagement_are_never_read(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(
        path,
        [
            *observation_records(),
            {
                "engagement_id": OTHER_ENGAGEMENT,
                "kind": "endpoint",
                "value": "https://api.test/other-engagement",
                "source_tool": "nuclei",
                "endpoint": "https://api.test/other-engagement",
                "target": TARGET,
            },
        ],
    )

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    endpoints = {item.endpoint for item in report.prior_work}
    assert "https://api.test/admin" in endpoints
    assert "https://api.test/other-engagement" not in endpoints
    assert report.observation_context["durable_observations"] == 1


def test_observations_for_an_unrelated_target_are_not_pulled_in(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(
        path,
        [
            *observation_records(),
            {
                "engagement_id": ENGAGEMENT,
                "kind": "endpoint",
                "value": f"https://{OTHER_TARGET}/leak",
                "source_tool": "httpx",
                "endpoint": f"https://{OTHER_TARGET}/leak",
                "target": OTHER_TARGET,
            },
        ],
    )

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    targets = {pre_gate.normalize_target(item.target) for item in report.prior_work}
    assert OTHER_TARGET not in targets
    assert report.observation_context["out_of_scope"] == 1
    assert report.observation_context["durable_observations"] == 1


# ── 3. degraded index: empty, missing, corrupted, malformed ────────────


def test_empty_index_is_empty_not_unavailable(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    index = get_observation_index(str(path), force_backend="sqlite")
    index.close()  # creates the table, writes no rows

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    status = next(s for s in report.sources if s.name == "observation_index")
    assert status.ok is True
    assert status.rows == 0
    assert report.observation_context == {
        "available": True,
        "durable_observations": 0,
        "corroborated": 0,
        "sources": [],
        "passes": 0,
        "out_of_scope": 0,
        "dropped": 0,
        "reason": "",
    }
    assert report.problems == []


def test_a_missing_index_is_unavailable_never_empty(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    assert not path.exists()

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    status = next(s for s in report.sources if s.name == "observation_index")
    assert status.ok is False
    assert str(path) in status.reason
    assert "unavailable, not empty" in status.reason
    assert report.observation_context["available"] is False
    assert str(path) in report.observation_context["reason"]
    # Optional enrichment: the required history is still complete.
    assert report.inspection_complete is True
    assert report.problems == []


def test_a_corrupted_index_is_reported_not_crashed(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    path.write_bytes(b"this is not a sqlite database" * 32)

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    status = next(s for s in report.sources if s.name == "observation_index")
    assert status.ok is False
    assert status.reason
    assert report.observation_context["available"] is False
    assert "corrupt" in report.observation_context["reason"].lower() or (
        "database" in report.observation_context["reason"].lower()
    )
    # A corrupted index cannot be read, so no observation context is invented.
    assert [i for i in report.prior_work if i.source == "observation_index"] == []


def test_malformed_and_stale_rows_are_skipped_without_crashing(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    index = get_observation_index(str(path), force_backend="sqlite")
    index.record(
        ENGAGEMENT,
        kind="endpoint",
        value="https://api.test/admin",
        source_tool="httpx",
        endpoint="https://api.test/admin",
        target=TARGET,
    )
    index.close()

    connection = sqlite3.connect(str(path))
    try:
        # Unparseable provenance.
        connection.execute(
            "INSERT INTO agent_observation_index VALUES "
            "(?, ?, ?, ?, '', '', '', '', '', '', ?, '2026-01-01', '2026-01-01')",
            (ENGAGEMENT, "bad-json", "endpoint", "https://api.test/x", "{not json"),
        )
        # No identity content at all.
        connection.execute(
            "INSERT INTO agent_observation_index VALUES "
            "(?, ?, '', '', '', '', '', '', '', '', '[]', '2026-01-01', '2026-01-01')",
            (ENGAGEMENT, "empty-identity"),
        )
        # Provenance that is a mapping, not a list of sources.
        connection.execute(
            "INSERT INTO agent_observation_index VALUES "
            "(?, ?, 'endpoint', 'https://api.test/y', '', '', '', '', '', '', "
            "'{\"source_tool\": \"nuclei\"}', '2026-01-01', '2026-01-01')",
            (ENGAGEMENT, "dict-provenance"),
        )
        # A usable row with a stale (empty) timestamp.
        connection.execute(
            "INSERT INTO agent_observation_index VALUES "
            "(?, ?, 'parameter', 'id', '', '', 'id', '', '', '', "
            "'[{\"source_tool\": \"ffuf\", \"pass_id\": \"RUN-Z\"}]', '', '')",
            (ENGAGEMENT, "stale-timestamps"),
        )
        connection.commit()
    finally:
        connection.close()

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    values = {item.endpoint or item.parameter for item in report.prior_work}
    assert "https://api.test/admin" in values
    assert "id" in values, "a stale timestamp must not hide a usable observation"
    assert "https://api.test/x" not in values
    assert "https://api.test/y" not in values
    assert report.observation_context["dropped"] == 3
    assert report.observation_context["available"] is True
    stale = next(item for item in report.prior_work if item.parameter == "id")
    assert stale.recorded_at == ""


# ── 4. provenance and identifiers survive ─────────────────────────────


def test_provenance_and_identity_are_preserved(tmp_path, monkeypatch):
    from agent.observation_index import observation_identity

    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    item = next(i for i in report.prior_work if i.source == "observation_index")
    expected = observation_identity(
        "endpoint",
        "https://api.test/admin",
        endpoint="https://api.test/admin",
        target=TARGET,
    )

    assert item.observation_id == expected.identity
    assert item.corroboration == 2
    assert item.tool == "httpx"
    assert item.completed is False
    assert item.verified is False
    assert item.proof_status == ""
    assert item.recorded_at, "the durable last_seen_at is the observation's time"
    assert item.first_seen_at, "the index's first_seen_at is preserved as well"


def test_repeated_reads_neither_mutate_nor_corrupt_the_index(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    before_rows = index_entries(monkeypatch, path)
    before_mtime = path.stat().st_mtime_ns
    gate = build_reader_gate()
    for _ in range(5):
        report = gate.run(ENGAGEMENT, target=TARGET)
        assert report.observation_context["durable_observations"] == 1

    assert index_entries(monkeypatch, path) == before_rows
    assert path.stat().st_mtime_ns == before_mtime, (
        "reading the index must not write to it"
    )


# ── 5. an observation is context, never a finding ─────────────────────


def test_a_read_observation_never_becomes_a_finding_or_duplicate(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    report = build_reader_gate().run(
        ENGAGEMENT,
        target=TARGET,
        proposed_steps=[
            {"tool": "httpx", "target": TARGET, "endpoint": "https://api.test/admin"}
        ],
    )

    item = next(i for i in report.prior_work if i.source == "observation_index")
    assert item.completed is False
    assert item.verified is False
    assert report.duplicates == [], (
        "an observation is not proof that work is finished; it must never "
        "suppress a legitimate retest"
    )
    decision = report.decisions[0]
    assert decision.duplicate is False
    assert decision.history_complete is True
    assert "not completed or verified" in decision.reason
    assert decision.existing is not None and decision.existing.kind == "observation"


def test_index_context_cannot_authorize_a_denied_engagement(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    report = build_reader_gate(scope=_scope(authorized=False)).run(
        ENGAGEMENT, target=TARGET
    )
    assert report.authorized is False
    assert report.authorization_reason
    assert report.observation_context["durable_observations"] == 1
    assert not hasattr(report, "authorize")


def test_a_secret_in_an_observation_value_is_not_reported(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(
        path,
        [
            {
                "engagement_id": ENGAGEMENT,
                "kind": "endpoint",
                "value": "https://user:s3cretpass@api.test/admin?token=TOPSECRET",
                "source_tool": "httpx",
                "endpoint": "https://user:s3cretpass@api.test/admin?token=TOPSECRET",
                "target": TARGET,
            }
        ],
    )

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    rendered = json.dumps(report.to_dict())
    assert "s3cretpass" not in rendered
    assert "TOPSECRET" not in rendered
    assert report.observation_context["durable_observations"] == 1


# ── 6. optional enrichment does not change P-I statuses ───────────────


def test_unavailable_index_keeps_the_evaluation_complete(tmp_path, monkeypatch):
    point_index_at(monkeypatch, _index_path(tmp_path))
    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    assert report.inspection_complete is True

    evaluation = PreGateEvaluation.from_result(ENGAGEMENT, report, target=TARGET)
    assert evaluation.status == PRE_GATE_EVALUATED
    assert evaluation.observation_context["available"] is False
    assert evaluation.observation_context["reason"]
    assert evaluation.degraded is False


def test_available_index_is_reported_on_a_clean_evaluation(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    evaluation = PreGateEvaluation.from_result(ENGAGEMENT, report, target=TARGET)
    assert evaluation.status == PRE_GATE_EVALUATED
    assert evaluation.observation_context["durable_observations"] == 1
    assert evaluation.observation_context["corroborated"] == 1


def test_pre_gate_statuses_for_required_sources_are_unchanged(tmp_path, monkeypatch):
    point_index_at(monkeypatch, _index_path(tmp_path))

    complete = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    assert PreGateEvaluation.from_result(ENGAGEMENT, complete).status == (
        PRE_GATE_EVALUATED
    )

    incomplete = build_reader_gate(
        required={"findings": pre_gate.StoreUnavailable("db down")}
    ).run(ENGAGEMENT, target=TARGET)
    assert complete.inspection_complete is True
    assert incomplete.inspection_complete is False
    evaluation = PreGateEvaluation.from_result(ENGAGEMENT, incomplete)
    assert evaluation.status == PRE_GATE_INCOMPLETE
    assert "findings" in evaluation.detail

    denied = build_reader_gate(scope=_scope(authorized=False)).run(
        ENGAGEMENT, target=TARGET
    )
    assert PreGateEvaluation.from_result(ENGAGEMENT, denied).status == PRE_GATE_DENIED


def test_observation_context_reaches_the_plan(tmp_path, monkeypatch):
    from orchestrator_pkg.planning.adaptive_planner import WorkflowPlan

    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    plan = WorkflowPlan(target_url=TARGET)
    plan.record_pre_gate(
        PreGateEvaluation.from_result(ENGAGEMENT, report, target=TARGET).to_dict()
    )

    record = plan.get_coverage_report()["pre_gate"]
    assert record["observation_context"]["durable_observations"] == 1
    assert record["observation_context"]["sources"] == ["httpx", "katana"]
    assert record["status"] == PRE_GATE_EVALUATED


# ── 7. the reader is read-only ────────────────────────────────────────


def test_reading_a_journal_only_database_creates_no_table(tmp_path, monkeypatch):
    path = point_index_at(monkeypatch, _index_path(tmp_path))
    connection = sqlite3.connect(str(path))
    try:
        connection.execute("CREATE TABLE some_unrelated_table (id INTEGER)")
        connection.commit()
        before = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        connection.close()

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    status = next(s for s in report.sources if s.name == "observation_index")
    assert status.ok is False, "a database without the index table is unreadable"

    connection = sqlite3.connect(str(path))
    try:
        after = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        connection.close()
    assert after == before, "the pre-gate must not create the index schema"
    assert "agent_observation_index" not in after


def test_the_default_reader_is_the_production_reader():
    gate = ReadOnlyPreGate(
        findings_reader=lambda _e: [],
        verifications_reader=lambda _e: [],
        actions_reader=lambda _e: [],
        scope_resolver=lambda _e: _scope(),
    )
    assert gate._observation_index_reader is pre_gate.default_observation_index_reader


# ── 8. the context is visible on the production surfaces ─────────────


def test_the_cli_prints_durable_observation_context(tmp_path, monkeypatch, capsys):
    from cli.cmd.lifecycle import _print_pre_gate

    path = point_index_at(monkeypatch, _index_path(tmp_path))
    write_from_a_fresh_process(path, observation_records())

    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    _print_pre_gate(report.to_dict())

    printed = capsys.readouterr().out
    assert "1 durable" in printed
    assert "httpx, katana" in printed
    assert "corroborated by 2+ sources" in printed


def test_the_cli_says_unavailable_instead_of_zero(tmp_path, monkeypatch, capsys):
    from cli.cmd.lifecycle import _print_pre_gate

    point_index_at(monkeypatch, _index_path(tmp_path))  # never created
    report = build_reader_gate().run(ENGAGEMENT, target=TARGET)
    _print_pre_gate(report.to_dict())

    printed = capsys.readouterr().out
    assert "durable context UNAVAILABLE" in printed
    assert "0 durable" not in printed
