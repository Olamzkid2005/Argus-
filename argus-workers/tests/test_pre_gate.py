"""Phase 7: the read-only pre-gate and duplicate-work check.

These tests protect the properties that make the pre-gate safe to run before an
operator approves an active phase:

* it cannot execute anything (no runner, dispatcher or engine is reachable);
* it writes nothing (every default reader uses a non-committing cursor);
* an unreadable source is reported, never treated as an empty one;
* duplicates are found by target/endpoint/method/tool and by the endpoint slot,
  but an unverified attempt never blocks a retest;
* it never authorizes: a denied scope stays denied even with zero duplicates,
  and prior work cannot flip the verdict;
* one engagement's prior work is never attributed to another.
"""

from __future__ import annotations

import inspect
import sqlite3

import pytest

from runtime import pre_gate
from runtime.pre_gate import (
    COMPLETED_FINDING_STATUSES,
    COMPLETED_PROOF_STATUSES,
    DuplicateWorkGate,
    PriorWorkItem,
    ProposedStep,
    ReadOnlyPreGate,
    normalize_endpoint,
    normalize_target,
    run_pre_gate,
    to_proposed_steps,
    work_key,
)

ENGAGEMENT = "ENG-pregate"


class Scope:
    def __init__(self, authorized=True, source="recorded_scope", error=""):
        self.authorized = authorized
        self.source = source
        self.error = error

    def reference(self):
        return {"policy": "allowlist", "targets": ["example.com"]}


def build_gate(
    *,
    findings=(),
    verifications=(),
    actions=(),
    observation_index=(),
    scope=None,
    reader_errors=None,
    gate_kwargs=None,
):
    errors = reader_errors or {}

    def reader(name, rows):
        def _read(engagement_id):
            if name in errors:
                raise errors[name]
            assert engagement_id == ENGAGEMENT
            return list(rows)

        return _read

    return ReadOnlyPreGate(
        findings_reader=reader("findings", findings),
        verifications_reader=reader("verifications", verifications),
        actions_reader=reader("actions", actions),
        # The durable observation index is optional enrichment with its own
        # suite (test_phase11_observation_reader.py). Pin it here so these
        # cases keep testing the required-source contract.
        observation_index_reader=reader("observation_index", observation_index),
        scope_resolver=lambda engagement_id: scope or Scope(),
        **(gate_kwargs or {}),
    )


# ── it cannot execute ───────────────────────────────────────────────────


def test_gate_holds_no_execution_dependency():
    gate = build_gate()
    for forbidden in ("dispatch", "tool_runner", "execute", "engine", "run_tool"):
        assert not hasattr(gate, forbidden), (
            f"pre-gate must not hold {forbidden!r}: it is a read-only pass"
        )


def test_pre_gate_module_has_no_execution_imports():
    import ast

    tree = ast.parse(inspect.getsource(pre_gate))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    forbidden = {
        name
        for name in imported
        if name.startswith(("runtime.execution_engine", "aee.backend", "celery_app"))
    }
    assert not forbidden, f"pre-gate must not import an execution path: {forbidden}"


def test_report_states_that_no_active_testing_happened():
    report = build_gate().run(ENGAGEMENT)
    payload = report.to_dict()
    assert payload["read_only"] is True
    assert payload["active_testing_performed"] is False
    assert report.read_only is True


def test_default_readers_do_not_commit(monkeypatch):
    """A reader that wrote would be a side effect; the cursor must not commit."""
    calls = []

    class Cursor:
        description = [("id",), ("status",)]

        def execute(self, sql, params):  # noqa: ARG002
            calls.append(("execute", sql.split()[0]))

        def fetchall(self):
            return []

    class CM:
        def __enter__(self):
            return Cursor()

        def __exit__(self, *exc):
            return False

    import database.connection as connection

    def fake_db_cursor(commit=True, org_id=None):  # noqa: ARG001
        calls.append(("commit", commit))
        return CM()

    monkeypatch.setattr(connection, "db_cursor", fake_db_cursor)
    monkeypatch.setattr(connection, "local_mode_active", lambda: False)

    pre_gate.default_findings_reader(ENGAGEMENT)
    pre_gate.default_verifications_reader(ENGAGEMENT)

    assert ("commit", False) in calls
    assert all(commit is False for kind, commit in calls if kind == "commit")


# ── sources ────────────────────────────────────────────────────────────


def test_unreadable_source_is_reported_not_silently_empty():
    gate = build_gate(reader_errors={"findings": pre_gate.StoreUnavailable("db down")})
    report = gate.run(ENGAGEMENT)
    assert report.prior_work == []
    unavailable = [source for source in report.sources if not source.ok]
    assert unavailable, "the failed source must appear in the report"
    assert "findings" in unavailable[0].name
    assert any("findings unavailable" in problem for problem in report.problems)


def test_arbitrary_reader_failure_is_also_reported():
    gate = build_gate(reader_errors={"verifications": RuntimeError("kaboom")})
    report = gate.run(ENGAGEMENT)
    assert any(
        "verification_results unavailable" in problem for problem in report.problems
    )


def test_empty_engagement_has_no_duplicates_and_no_problems():
    report = build_gate().run(ENGAGEMENT, target="example.com")
    assert report.duplicates == []
    assert report.problems == []
    assert all(source.ok for source in report.sources)
    assert report.observation_context["available"] is True
    assert report.observation_context["durable_observations"] == 0


# ── duplicate work ─────────────────────────────────────────────────────


def test_completed_action_makes_an_identical_step_duplicate():
    action = {
        "tool": "sqlmap",
        "payload": {"arguments": {"url": "https://example.com/item", "method": "POST"}},
    }
    report = build_gate(actions=[action]).run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[
            {
                "tool": "sqlmap",
                "arguments": {"url": "https://example.com/item", "method": "POST"},
            }
        ],
    )
    assert len(report.duplicates) == 1
    assert "continuity_journal" in report.duplicates[0].reason
    assert report.proposed_plan[0]["admitted"] is False


def test_verified_finding_covers_the_same_endpoint_slot():
    finding = {
        "id": "f-1",
        "status": "CONFIRMED",
        "endpoint": "https://example.com/login",
        "source_tool": "sqlmap",
        "evidence": {"artifact_refs": ["ev-1"], "parameter": "username"},
    }
    report = build_gate(findings=[finding]).run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[
            {
                "tool": "finding_verifier.sqli_differential",
                "arguments": {
                    "endpoint": "/login",
                    "method": "POST",
                    "parameter": "username",
                },
            }
        ],
    )
    assert len(report.duplicates) == 1
    assert report.duplicates[0].existing.finding_id == "f-1"
    assert "same endpoint, method and parameter" in report.duplicates[0].reason


def test_unverified_claim_does_not_block_a_retest():
    finding = {
        "id": "f-2",
        "status": "SUSPECTED",
        "endpoint": "https://example.com/login",
        "source_tool": "sqlmap",
        "evidence": {"artifact_refs": ["ev-1"], "parameter": "username"},
    }
    report = build_gate(findings=[finding]).run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[
            {
                "tool": "sqlmap",
                "arguments": {
                    "url": "https://example.com/login",
                    "method": "POST",
                    "parameter": "username",
                },
            }
        ],
    )
    assert report.duplicates == []
    assert report.proposed_plan[0]["admitted"] is True


def test_completed_verification_marks_equivalent_work_duplicate():
    verification = {
        "finding_id": "f-3",
        "target": "example.com",
        "verifier_id": "finding_verifier.sqli_differential",
        "proof_status": "reproduced",
        "evidence_refs": ["ev-9"],
        "evidence": {"endpoint": "/api/items", "method": "POST"},
    }
    report = build_gate(verifications=[verification]).run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[
            {
                "tool": "finding_verifier.sqli_differential",
                "arguments": {"endpoint": "/api/items", "method": "POST"},
            }
        ],
    )
    assert len(report.duplicates) == 1
    assert report.duplicates[0].existing.proof_status == "reproduced"


def test_duplicate_plan_entries_are_marked_not_dropped():
    action = {"tool": "nmap", "payload": {"arguments": {"target": "example.com"}}}
    report = build_gate(actions=[action]).run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[
            {"tool": "nmap", "arguments": {"target": "example.com"}},
            {"tool": "nuclei", "arguments": {"target": "example.com"}},
        ],
    )
    plan = report.proposed_plan
    assert [entry["tool"] for entry in plan] == ["nmap", "nuclei"]
    assert plan[0]["admitted"] is False
    assert plan[1]["admitted"] is True


def test_endpoint_only_history_is_attributed_to_the_engagement_target():
    """A path recorded as an endpoint must not become the target identity.

    Findings and journal actions often store only an endpoint. If the path is
    treated as the target, the duplicate key can never match a proposed step for
    the same engagement and a duplicate silently reads as new work.
    """
    finding = {
        "id": "f-path",
        "status": "CONFIRMED",
        "endpoint": "/login",
        "source_tool": "sqlmap",
        "evidence": {"artifact_refs": ["ev-1"], "parameter": "username"},
    }
    report = build_gate(findings=[finding]).run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[
            {
                "tool": "finding_verifier.sqli_differential",
                "arguments": {"endpoint": "/login", "parameter": "username"},
            }
        ],
    )
    assert len(report.duplicates) == 1
    assert report.duplicates[0].existing.target == "example.com"
    assert "example.com" in report.duplicates[0].existing.key


def test_evidence_backed_completion_is_required_for_findings():
    without_evidence = {
        "id": "f-4",
        "status": "CONFIRMED",
        "endpoint": "https://example.com/x",
        "source_tool": "sqlmap",
        "evidence": {},
    }
    items = pre_gate._finding_items([without_evidence])
    assert items[0].completed is False


# ── identity helpers ───────────────────────────────────────────────────


def test_target_normalisation_ignores_scheme_and_default_port():
    assert normalize_target("https://Example.com:443/a?b=1") == "example.com"
    assert normalize_target("example.com") == "example.com"
    assert normalize_target("http://example.com:8080") == "example.com:8080"


def test_endpoint_normalisation_is_path_only():
    assert normalize_endpoint("https://example.com/api/v1/?q=1") == "/api/v1"
    assert normalize_endpoint("/api/v1/") == "/api/v1"
    assert normalize_endpoint("") == ""


def test_work_key_is_stable_and_dimension_aware():
    first = work_key(
        tool="SQLMap", target="example.com", endpoint="/a", method="post"
    )
    second = work_key(
        tool="sqlmap", target="https://example.com/a", endpoint="/a", method="POST"
    )
    assert first == second
    assert work_key(tool="sqlmap", target="example.com", endpoint="/a", method="POST",
                    parameter="id") != first


def test_step_shapes_are_normalised_without_guessing_fields():
    steps = to_proposed_steps(
        [
            {"tool": "nmap", "arguments": {"target": "example.com"}},
            {"tool": "sqlmap", "arguments": {"url": "/a", "method": "POST",
                                             "parameter": "id"}},
            {"not_a_tool": True},
        ],
        default_target="example.com",
    )
    assert [step.tool for step in steps] == ["nmap", "sqlmap"]
    assert steps[1].method == "POST"
    assert steps[1].parameter == "id"
    assert steps[1].target == "example.com"


# ── authorization is not context ───────────────────────────────────────


def test_prior_work_never_authorizes_a_denied_engagement():
    action = {"tool": "nmap", "payload": {"arguments": {"target": "example.com"}}}
    report = build_gate(actions=[action], scope=Scope(authorized=False)).run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[{"tool": "nmap", "arguments": {"target": "example.com"}}],
    )
    assert report.authorized is False
    assert report.authorization_reason
    assert len(report.duplicates) == 1  # work knowledge is still reported


def test_scope_resolution_failure_denies_rather_than_allows():
    def broken(_engagement_id):
        raise RuntimeError("scope store unreachable")

    gate = ReadOnlyPreGate(
        findings_reader=lambda _e: [],
        verifications_reader=lambda _e: [],
        actions_reader=lambda _e: [],
        scope_resolver=broken,
    )
    report = gate.run(ENGAGEMENT)
    assert report.authorized is False
    assert "scope resolution failed" in report.authorization_reason


def test_gate_does_not_expose_an_authorization_shortcut():
    report = build_gate().run(ENGAGEMENT)
    assert not hasattr(report, "authorize")
    assert not hasattr(report, "approve")
    assert report.to_dict()["authorized"] is True


# ── isolation and concurrency ─────────────────────────────────────────


def test_each_engagement_reads_only_its_own_records():
    seen: list[str] = []

    def reader(engagement_id):
        seen.append(engagement_id)
        return []

    gate = ReadOnlyPreGate(
        findings_reader=reader,
        verifications_reader=reader,
        actions_reader=reader,
        observations_reader=reader,
        observation_index_reader=reader,
        scope_resolver=lambda _e: Scope(),
    )
    gate.run("ENG-a")
    gate.run("ENG-b")
    # One call per source and per run: findings, verification_results,
    # continuity_journal, continuity_observations and (Phase 11 / P-C) the
    # durable observation_index. Every one of them is engagement-scoped.
    assert seen == ["ENG-a"] * 5 + ["ENG-b"] * 5


def test_gate_is_safe_to_run_concurrently():
    from concurrent.futures import ThreadPoolExecutor

    action = {"tool": "nmap", "payload": {"arguments": {"target": "example.com"}}}
    gate = build_gate(actions=[action])

    def run_once(index):
        return gate.run(
            ENGAGEMENT,
            target="example.com",
            proposed_steps=[
                {"tool": "nmap", "arguments": {"target": f"example.com/{index}"}}
            ],
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        reports = list(pool.map(run_once, range(16)))

    assert len(reports) == 16
    assert all(report.to_dict()["read_only"] for report in reports)


def test_gate_requires_an_engagement_id():
    with pytest.raises(ValueError):
        build_gate().run("   ")


def test_gate_ignores_non_mapping_steps():
    report = build_gate().run(ENGAGEMENT, proposed_steps=["nmap -sV", None, 42])
    assert report.decisions == []


def test_report_digest_is_stable():
    report = build_gate().run(ENGAGEMENT, target="example.com")
    assert pre_gate.digest_report(report) == pre_gate.digest_report(report)
    other = build_gate(scope=Scope(authorized=False)).run(ENGAGEMENT)
    assert pre_gate.digest_report(report) != pre_gate.digest_report(other)


def test_module_level_wrapper_uses_the_supplied_gate():
    report = run_pre_gate(ENGAGEMENT, gate=build_gate())
    assert report.engagement_id == ENGAGEMENT


def test_completed_status_sets_are_the_documented_ones():
    assert frozenset({"reproduced"}) == COMPLETED_PROOF_STATUSES
    assert "CONFIRMED" in COMPLETED_FINDING_STATUSES


def test_gate_decision_requires_completed_items_for_the_slot_index():
    unverified = PriorWorkItem(
        key="other",
        kind="finding",
        target="example.com",
        endpoint="/a",
        method="POST",
        parameter="id",
        completed=False,
    )
    gate = DuplicateWorkGate([unverified])
    decision = gate.check(
        ProposedStep(
            tool="verifier",
            target="example.com",
            endpoint="/a",
            method="POST",
            parameter="id",
        )
    )
    assert decision.duplicate is False
    assert "no equivalent completed work" in decision.reason


# ── degraded modes: unavailable is not empty ───────────────────────────


def test_report_states_whether_the_inspection_was_complete():
    complete = build_gate().run(ENGAGEMENT)
    assert complete.inspection_complete is True
    assert complete.unavailable_sources == []
    assert complete.to_dict()["inspection_complete"] is True

    partial = build_gate(reader_errors={"findings": pre_gate.StoreUnavailable("db down")}).run(
        ENGAGEMENT
    )
    payload = partial.to_dict()
    assert payload["inspection_complete"] is False
    assert [entry["name"] for entry in payload["unavailable_sources"]] == ["findings"]
    assert payload["unavailable_sources"][0]["reason"] == "db down"


def test_missing_history_never_reads_as_proof_of_absence():
    gate = build_gate(
        reader_errors={"findings": pre_gate.StoreUnavailable("db down")}
    )
    report = gate.run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[{"tool": "nmap", "arguments": {"target": "example.com"}}],
    )
    decision = report.decisions[0]
    assert decision.duplicate is False
    assert decision.history_complete is False
    assert "not proof the work was never done" in decision.reason
    assert "findings: db down" in decision.reason
    assert report.proposed_plan[0]["history_complete"] is False


def test_complete_history_allows_a_plain_no_duplicate_verdict():
    report = build_gate().run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[{"tool": "nmap", "arguments": {"target": "example.com"}}],
    )
    decision = report.decisions[0]
    assert decision.history_complete is True
    assert "recorded history" in decision.reason
    assert "not proof" not in decision.reason


def test_a_found_duplicate_stays_a_duplicate_when_history_is_incomplete():
    action = {"tool": "nmap", "payload": {"arguments": {"target": "example.com"}}}
    report = build_gate(
        actions=[action],
        reader_errors={"verifications": pre_gate.StoreUnavailable("no table")},
    ).run(
        ENGAGEMENT,
        target="example.com",
        proposed_steps=[{"tool": "nmap", "arguments": {"target": "example.com"}}],
    )
    assert len(report.duplicates) == 1
    # Certainty about the match does not pretend the rest of the history was read.
    assert report.duplicates[0].history_complete is False
    assert report.inspection_complete is False


def _local_findings_db(path, rows):
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            """
            CREATE TABLE findings (
                id TEXT PRIMARY KEY,
                engagement_id TEXT NOT NULL,
                type TEXT DEFAULT '',
                title TEXT DEFAULT '',
                severity TEXT DEFAULT 'INFO',
                confidence REAL DEFAULT 0.5,
                endpoint TEXT DEFAULT '',
                evidence TEXT DEFAULT '{}',
                source_tool TEXT DEFAULT '',
                status TEXT DEFAULT 'UNVERIFIED',
                created_at TEXT
            )
            """
        )
        conn.executemany(
            """
            INSERT INTO findings
                (id, engagement_id, type, title, endpoint, evidence, source_tool,
                 status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()


def test_local_findings_reader_reads_the_existing_sqlite_schema(tmp_path):
    path = tmp_path / "assessments.db"
    _local_findings_db(
        path,
        [
            (
                "f-1",
                ENGAGEMENT,
                "sqli",
                "SQL injection",
                "https://example.com/login",
                '{"artifact_refs": ["ev-1"], "parameter": "user"}',
                "sqlmap",
                "CONFIRMED",
                "2026-01-01T00:00:00",
            ),
            ("f-2", "ENG-other", "xss", "other engagement", "/x", "{}", "dalfox",
             "CONFIRMED", "2026-01-01T00:00:00"),
        ],
    )
    rows = pre_gate.read_sqlite_findings(ENGAGEMENT, str(path))
    assert [row["id"] for row in rows] == ["f-1"]
    assert rows[0]["evidence"]["artifact_refs"] == ["ev-1"]
    items = pre_gate._finding_items(rows)
    assert items[0].completed is True


def test_local_findings_reader_refuses_to_guess(tmp_path):
    with pytest.raises(pre_gate.StoreUnavailable):
        pre_gate.read_sqlite_findings(ENGAGEMENT, str(tmp_path / "missing.db"))

    empty = tmp_path / "empty.db"
    sqlite3.connect(str(empty)).close()
    with pytest.raises(pre_gate.StoreUnavailable) as excinfo:
        pre_gate.read_sqlite_findings(ENGAGEMENT, str(empty))
    assert "findings table unavailable" in str(excinfo.value)


def test_local_findings_reader_does_not_write(tmp_path):
    path = tmp_path / "assessments.db"
    _local_findings_db(path, [])
    before = path.stat().st_size
    pre_gate.read_sqlite_findings(ENGAGEMENT, str(path))
    assert path.stat().st_size == before


def test_local_mode_routes_findings_to_sqlite(tmp_path, monkeypatch):
    path = tmp_path / "assessments.db"
    _local_findings_db(
        path,
        [("f-1", ENGAGEMENT, "sqli", "t", "/login", "{}", "sqlmap", "CONFIRMED", "now")],
    )
    import database.connection as connection

    monkeypatch.setattr(connection, "local_mode_active", lambda: True)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_LOCAL_DB", str(path))
    rows = pre_gate.default_findings_reader(ENGAGEMENT)
    assert [row["id"] for row in rows] == ["f-1"]


def test_local_mode_verification_history_is_explicitly_unavailable(
    monkeypatch, tmp_path
):
    import database.connection as connection

    monkeypatch.setattr(connection, "local_mode_active", lambda: True)
    for name in ("ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.setenv(name, str(tmp_path / "missing.db"))
    with pytest.raises(pre_gate.StoreUnavailable) as excinfo:
        pre_gate.default_verifications_reader(ENGAGEMENT)
    message = str(excinfo.value)
    assert "no verification_results table" in message
    assert "unavailable, not empty" in message


def test_local_mode_verification_history_is_read_from_sqlite(monkeypatch, tmp_path):
    import database.connection as connection

    path = tmp_path / "assessments.db"
    conn = sqlite3.connect(str(path))
    try:
        conn.execute(
            """CREATE TABLE verification_results (
                   engagement_id TEXT, finding_id TEXT, target TEXT,
                   contract_id TEXT, verifier_id TEXT, proof_status TEXT,
                   evidence_refs TEXT, completed INTEGER, created_at TEXT
               )"""
        )
        conn.execute(
            "INSERT INTO verification_results VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                ENGAGEMENT,
                "f-1",
                "https://example.com",
                "sql-injection-differential-response",
                "finding_verifier.sqli_differential",
                "reproduced",
                '["ev-1"]',
                1,
                "2026-12-01T00:00:00+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()
    monkeypatch.setattr(connection, "local_mode_active", lambda: True)
    for name in ("ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.setenv(name, str(path))
    rows = pre_gate.default_verifications_reader(ENGAGEMENT)
    assert len(rows) == 1
    assert rows[0]["finding_id"] == "f-1"
    assert rows[0]["evidence_refs"] == ["ev-1"]


def test_local_verification_history_uses_writer_default_path(monkeypatch, tmp_path):
    import database.connection as connection
    import database.sqlite_backend as sqlite_backend

    default = tmp_path / "default-assessments.db"
    monkeypatch.setattr(connection, "local_mode_active", lambda: True)
    for name in ("ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(sqlite_backend, "local_db_path", lambda: default)
    repo = sqlite_backend.SQLiteVerificationRepo(str(default))
    repo.close()
    assert pre_gate._local_verification_db_path() == str(default)
    assert pre_gate.default_verifications_reader(ENGAGEMENT) == []
