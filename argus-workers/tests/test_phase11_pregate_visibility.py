"""Phase 11 / P-I: a pre-gate evaluation failure must be visible, never an approval.

The Phase 7 duplicate-work pre-gate feeds the adaptive planner as *guidance*: it
cannot authorize, widen scope or delete a step. That part is tested by
``test_pre_gate.py``. What was missing is the other half of the contract — when
the evaluation itself fails (an unexpected exception, an unavailable source, a
result the caller cannot use), the plan said nothing and planning continued as
if the gate had found no duplicate work.

These tests pin the P-I behaviour on the real production path:

* an exception, an uncertain result and an unusable result each leave a
  structured record on the plan and an ``audit_log`` row;
* a denial stays a denial and a success stays a success — neither is relabelled;
* a failure never marks a step as admitted, authorized or retried, and a step an
  earlier pass excluded stays excluded;
* the recorded diagnostics carry no credential, token or query string;
* repeating the handling replaces the outcome instead of stacking misleading
  approval records.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from orchestrator_pkg.planning.adaptive_planner import (
    AdaptiveWorkflowPlanner,
    TestingPhase,
    WorkflowPlan,
)
from orchestrator_pkg.planning.phases._types import ToolTask
from runtime import pre_gate
from runtime.pre_gate import (
    PRE_GATE_DENIED,
    PRE_GATE_EVALUATED,
    PRE_GATE_FAILED,
    PRE_GATE_INCOMPLETE,
    ReadOnlyPreGate,
)

ENGAGEMENT = "eng-phase11-pi"
ENGAGEMENT_UUID = "11111111-2222-3333-4444-555555555555"
TARGET = "https://api.test"
AUDIT_INSERT = "INSERT INTO audit_log"


# ── helpers ────────────────────────────────────────────────────────────


def make_plan(*, admitted_task=False):
    """A two-step plan, optionally with a task an earlier pass already excluded."""
    first = ToolTask(
        tool_name="nuclei",
        args_template=["-u", "{target}"],
        admitted=not admitted_task,
        duplicate_reason="equivalent work already completed" if admitted_task else "",
    )
    second = ToolTask(tool_name="httpx", args_template=["-u", "{target}"])
    return WorkflowPlan(
        target_url=TARGET,
        summary="standard scan",
        phases=[
            TestingPhase(
                name="scanning",
                description="Active scanning",
                activation_reason="recon found web surface",
                tools=[first, second],
            )
        ],
        total_phases=1,
        activated_phases=1,
    )


def scope(authorized=True, error=""):
    return SimpleNamespace(
        authorized=authorized,
        error=error,
        source="recorded_scope",
        reference=lambda: {"policy": "allowlist", "targets": ["api.test"]},
    )


def build_gate(*, findings=(), actions=(), authorized=True, reader_errors=None):
    """A real ReadOnlyPreGate over in-memory readers."""
    errors = reader_errors or {}

    def reader(name, rows):
        def _read(_engagement_id):
            if name in errors:
                raise errors[name]
            return list(rows)

        return _read

    return ReadOnlyPreGate(
        findings_reader=reader("findings", findings),
        verifications_reader=reader("verifications", ()),
        actions_reader=reader("actions", actions),
        observations_reader=reader("observations", ()),
        scope_resolver=lambda _engagement_id: scope(authorized=authorized),
    )


class FakeSlog:
    """Records the level of every message the plan path emits."""

    def __init__(self):
        self.calls: list[tuple[str, str]] = []

    def info(self, message, *args, **_kwargs):
        self.calls.append(("info", message % args if args else message))

    def warning(self, message, *args, **_kwargs):
        self.calls.append(("warning", message % args if args else message))

    warn = warning

    def debug(self, message, *args, **_kwargs):
        self.calls.append(("debug", message % args if args else message))

    def levels(self):
        return [level for level, _message in self.calls]

    def text(self):
        return "\n".join(message for _level, message in self.calls)


class FakeCursor:
    """Collects the statements an audit write issues."""

    def __init__(self):
        self.statements: list[tuple[str, object]] = []

    def execute(self, sql, params=None):
        self.statements.append((sql, params))

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False

    def fetchall(self):
        return []

    def fetchone(self):
        return None


class FakeEngagementRepo:
    """The plan-inspection persistence path: engagement metadata."""

    def __init__(self):
        self.metadata: dict | None = None

    def find_by_id(self, _engagement_id):
        return {"metadata": self.metadata}

    def update_by_id(self, _engagement_id, payload):
        self.metadata = payload.get("metadata")
        return True


class RecordingAudit:
    """Install the audit sink the production writer uses, in memory."""

    def __init__(self, monkeypatch, *, local_mode=False):
        self.cursors: list[FakeCursor] = []
        import database.connection as connection

        outer = self

        class _CursorFactory:
            def __init__(self, commit=True, org_id=None):  # noqa: ARG002
                self.cursor = FakeCursor()
                outer.cursors.append(self.cursor)

            def __enter__(self):
                return self.cursor

            def __exit__(self, *_exc):
                return False

        monkeypatch.setenv("DATABASE_URL", "postgresql://argus:argus@localhost/test")
        monkeypatch.setattr(connection, "local_mode_active", lambda: local_mode)
        monkeypatch.setattr(connection, "db_cursor", _CursorFactory)

    @property
    def audit_rows(self):
        rows = []
        for cursor in self.cursors:
            for sql, params in cursor.statements:
                if AUDIT_INSERT in sql:
                    rows.append(params)
        return rows


@pytest.fixture
def make_orchestrator():
    """Build a real Orchestrator with its heavy collaborators patched out.

    Mirrors ``test_orchestrator_scope.py``: the class under test is the real one,
    so the pre-gate block that ``run_scan`` reaches is the production block.
    """
    patches = [
        "orchestrator_pkg.orchestrator.ToolRunner",
        "orchestrator_pkg.orchestrator.LLMClient",
        "orchestrator_pkg.orchestrator.get_mcp_server",
        "orchestrator_pkg.orchestrator.get_stream_manager",
        "orchestrator_pkg.orchestrator.TracingManager",
        "orchestrator_pkg.orchestrator.StructuredLogger",
        "orchestrator_pkg.orchestrator.ExecutionSpan",
        "orchestrator_pkg.orchestrator.Parser",
        "orchestrator_pkg.orchestrator.FindingNormalizer",
        "orchestrator_pkg.orchestrator.EngagementRepository",
        "orchestrator_pkg.orchestrator.FindingRepository",
        "orchestrator_pkg.orchestrator.RateLimitRepository",
        "orchestrator_pkg.orchestrator.emit_thinking",
        "orchestrator_pkg.custom_rules.CustomRulesService",
        "orchestrator_pkg.orchestrator.load_recon_context",
    ]

    def _getenv(key, default=None):  # noqa: ARG001
        if key == "DATABASE_URL":
            return "postgresql://argus:argus@localhost/test"
        return ""

    started = []
    for target in patches:
        patcher = patch(target)
        patcher.start()
        started.append(patcher)
    env_patcher = patch("os.getenv", side_effect=_getenv)
    env_patcher.start()
    started.append(env_patcher)

    def _make(engagement_id=ENGAGEMENT, trace_id="trace-pi"):
        from orchestrator_pkg.orchestrator import Orchestrator as _LiveOrchestrator

        return _LiveOrchestrator(engagement_id=engagement_id, trace_id=trace_id)

    yield _make

    for patcher in reversed(started):
        patcher.stop()


def _run_pre_gate(orch, plan, slog):
    """Call the production pre-gate stage that ``run_scan`` calls."""
    return orch._apply_pre_gate_context(plan, slog)


# ── the plan record ────────────────────────────────────────────────────


def test_plan_exposes_the_pre_gate_outcome_through_its_coverage_report():
    plan = make_plan()
    plan.record_pre_gate(
        {
            "status": PRE_GATE_FAILED,
            "operation": "run_pre_gate",
            "category": "unexpected_error",
            "detail": "reader blew up",
            "authorized": False,
        }
    )
    coverage = plan.get_coverage_report()
    assert coverage["pre_gate"]["status"] == PRE_GATE_FAILED
    assert coverage["pre_gate"]["category"] == "unexpected_error"
    assert coverage["degradations"], "a failed evaluation must appear as a degradation"
    assert coverage["degradations"][0]["status"] == PRE_GATE_FAILED


def test_a_successful_evaluation_is_not_reported_as_a_degradation():
    plan = make_plan()
    plan.record_pre_gate(
        {
            "status": PRE_GATE_EVALUATED,
            "operation": "run_pre_gate",
            "authorized": True,
            "detail": "",
        }
    )
    coverage = plan.get_coverage_report()
    assert coverage["pre_gate"]["status"] == PRE_GATE_EVALUATED
    assert coverage["degradations"] == []


def test_an_empty_plan_still_reports_its_pre_gate_slot():
    coverage = WorkflowPlan().get_coverage_report()
    assert "pre_gate" in coverage
    assert coverage["pre_gate"] is None
    assert coverage["degradations"] == []


def test_repeated_handling_replaces_the_outcome_instead_of_stacking_records():
    plan = make_plan()
    for _ in range(2):
        plan.record_pre_gate({"status": PRE_GATE_FAILED, "authorized": False})
    plan.record_pre_gate({"status": PRE_GATE_EVALUATED, "authorized": True})

    coverage = plan.get_coverage_report()
    assert coverage["pre_gate"]["status"] == PRE_GATE_EVALUATED
    assert coverage["pre_gate"]["attempts"] == 3
    assert coverage["degradations"] == [], (
        "a fresh success must not sit next to a stale failure entry"
    )


# ── the production pre-gate stage ──────────────────────────────────────


def test_pregate_exception_is_recorded_on_the_plan(make_orchestrator, monkeypatch):
    def boom(*_args, **_kwargs):
        raise RuntimeError("duplicate context store unreachable")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    orch = make_orchestrator()
    plan = make_plan()
    slog = FakeSlog()

    plan = _run_pre_gate(orch, plan, slog)

    record = plan.get_coverage_report()["pre_gate"]
    assert record["status"] == PRE_GATE_FAILED
    assert record["operation"] == "run_pre_gate"
    assert record["category"] == "unexpected_error"
    assert "duplicate context store unreachable" in record["detail"]
    assert record["engagement_id"] == ENGAGEMENT
    assert record["authorized"] is False
    assert "warning" in slog.levels(), "the degradation must not be debug-only"


def test_pregate_exception_writes_an_audit_row(make_orchestrator, monkeypatch):
    audit = RecordingAudit(monkeypatch)

    def boom(*_args, **_kwargs):
        raise RuntimeError("duplicate context store unreachable")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    orch = make_orchestrator(engagement_id=ENGAGEMENT_UUID)

    _run_pre_gate(orch, make_plan(), FakeSlog())

    rows = audit.audit_rows
    assert len(rows) == 1, f"expected one audit row, got {rows}"
    engagement_id, event_type, message, metadata = rows[0]
    assert engagement_id == ENGAGEMENT_UUID
    assert event_type == "pre_gate.evaluation_failed"
    assert "duplicate context store unreachable" in message
    payload = json.loads(metadata)
    assert payload["operation"] == "run_pre_gate"
    assert payload["category"] == "unexpected_error"
    assert payload["authorized"] is False


def test_pregate_exception_keeps_the_plan_fail_closed(make_orchestrator, monkeypatch):
    def boom(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    orch = make_orchestrator()
    plan = make_plan(admitted_task=True)
    before = [
        (task.admitted, task.duplicate_reason)
        for phase in plan.phases
        for task in phase.tools
    ]

    plan = _run_pre_gate(orch, plan, FakeSlog())

    after = [
        (task.admitted, task.duplicate_reason)
        for phase in plan.phases
        for task in phase.tools
    ]
    # An evaluation failure must not flip an excluded step back to admitted, and
    # it must not add any admission of its own.
    assert after == before
    assert plan.get_coverage_report()["pre_gate"]["authorized"] is False


def test_a_denial_stays_a_denial_and_is_not_a_failure(make_orchestrator, monkeypatch):
    audit = RecordingAudit(monkeypatch)
    denied = build_gate(authorized=False).run(ENGAGEMENT, target=TARGET)
    monkeypatch.setattr(pre_gate, "run_pre_gate", lambda *a, **k: denied)
    orch = make_orchestrator()
    slog = FakeSlog()

    plan = _run_pre_gate(orch, make_plan(), slog)

    record = plan.get_coverage_report()["pre_gate"]
    assert record["status"] == PRE_GATE_DENIED
    assert record["authorized"] is False
    assert record["category"] == ""
    assert "not authorized" in record["reason"]
    assert plan.get_coverage_report()["degradations"] == []
    assert audit.audit_rows == [], "a policy denial is not an evaluation failure"
    assert "warning" not in slog.levels()


def test_an_incomplete_report_is_recorded_as_uncertainty(
    make_orchestrator, monkeypatch
):
    audit = RecordingAudit(monkeypatch)
    partial = build_gate(
        reader_errors={"findings": pre_gate.StoreUnavailable("findings db down")}
    ).run(ENGAGEMENT, target=TARGET)
    assert partial.inspection_complete is False
    monkeypatch.setattr(pre_gate, "run_pre_gate", lambda *a, **k: partial)
    orch = make_orchestrator(engagement_id=ENGAGEMENT_UUID)

    plan = _run_pre_gate(orch, make_plan(), FakeSlog())

    record = plan.get_coverage_report()["pre_gate"]
    assert record["status"] == PRE_GATE_INCOMPLETE
    assert record["inspection_complete"] is False
    assert "findings" in record["detail"]
    assert plan.get_coverage_report()["degradations"]
    rows = audit.audit_rows
    assert len(rows) == 1
    assert rows[0][1] == "pre_gate.evaluation_incomplete"


def test_an_unusable_result_is_a_failure_not_a_success(make_orchestrator, monkeypatch):
    monkeypatch.setattr(pre_gate, "run_pre_gate", lambda *a, **k: None)
    orch = make_orchestrator()
    plan = make_plan()
    before = [task.admitted for phase in plan.phases for task in phase.tools]

    plan = _run_pre_gate(orch, plan, FakeSlog())

    record = plan.get_coverage_report()["pre_gate"]
    assert record["status"] == PRE_GATE_FAILED
    assert record["category"] == "unusable_result"
    assert record["authorized"] is False
    assert [task.admitted for phase in plan.phases for task in phase.tools] == before


def test_a_successful_evaluation_still_applies_duplicate_decisions(
    make_orchestrator, monkeypatch
):
    audit = RecordingAudit(monkeypatch)
    action = {
        "tool": "nuclei",
        "payload": {"arguments": {"target": TARGET}},
    }
    successful = build_gate(actions=[action]).run(
        ENGAGEMENT,
        target=TARGET,
        proposed_steps=[{"tool": "nuclei", "target": TARGET, "phase": "scanning"}],
    )
    monkeypatch.setattr(pre_gate, "run_pre_gate", lambda *a, **k: successful)
    orch = make_orchestrator()
    slog = FakeSlog()

    plan = _run_pre_gate(orch, make_plan(), slog)

    record = plan.get_coverage_report()["pre_gate"]
    assert record["status"] == PRE_GATE_EVALUATED
    assert record["authorized"] is True
    assert plan.get_coverage_report()["degradations"] == []
    assert plan.phases[0].tools[0].admitted is False, (
        "a working evaluation must keep annotating duplicate work"
    )
    assert audit.audit_rows == []
    assert "warning" not in slog.levels()


def test_secrets_are_not_recorded_in_the_diagnostics(make_orchestrator, monkeypatch):
    """The record must not become a second copy of the failed call's arguments."""
    audit = RecordingAudit(monkeypatch)
    secret = "S3kr3t-T0ken-value"
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"

    def boom(*_args, **_kwargs):
        raise RuntimeError(
            "call failed for "
            f"{TARGET}/api?access_token={secret}&x=1 "
            f"--password {secret} Authorization: Bearer {jwt}"
        )

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    orch = make_orchestrator(engagement_id=ENGAGEMENT_UUID)

    plan = _run_pre_gate(orch, make_plan(), FakeSlog())

    record = plan.get_coverage_report()["pre_gate"]
    rendered = json.dumps(record)
    assert secret not in rendered
    assert jwt not in rendered
    assert secret not in record["detail"]
    assert "access_token" not in rendered or secret not in rendered

    rows = audit.audit_rows
    assert rows, "the audit row must exist"
    serialized = json.dumps([rows[0][2], rows[0][3]])
    assert secret not in serialized
    assert jwt not in serialized


def test_repeated_failures_never_produce_an_approval_record(
    make_orchestrator, monkeypatch
):
    def boom(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    orch = make_orchestrator()
    plan = make_plan()
    slog = FakeSlog()

    for _ in range(3):
        plan = _run_pre_gate(orch, plan, slog)

    coverage = plan.get_coverage_report()
    assert coverage["pre_gate"]["attempts"] == 3
    assert len(coverage["degradations"]) == 1
    assert coverage["pre_gate"]["status"] == PRE_GATE_FAILED
    assert all(
        entry["status"] != PRE_GATE_EVALUATED for entry in coverage["degradations"]
    )


def test_run_scan_records_the_pregate_failure_on_the_adaptive_plan(
    make_orchestrator, monkeypatch
):
    """The wiring test: ``run_scan`` is what must record, not just the helper."""

    def boom(*_args, **_kwargs):
        raise RuntimeError("pre-gate exploded")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    orch = make_orchestrator()
    job = {
        "targets": [TARGET],
        "budget": {},
        "trace_id": "trace-pi",
        "agent_mode": True,
        "scan_mode": "standard",
        "aggressiveness": "moderate",
        "bug_bounty_mode": False,
        "auth_config": {},
        "dual_auth_config": None,
    }
    try:
        orch.run_scan(job)
    except Exception:  # noqa: BLE001 - the later phases need infrastructure
        pass

    assert orch._adaptive_plan is not None, "a pre-gate failure must not drop the plan"
    record = orch._adaptive_plan.get_coverage_report()["pre_gate"]
    assert record["status"] == PRE_GATE_FAILED
    assert record["category"] == "unexpected_error"


# ── the inspection paths ───────────────────────────────────────────────


def test_the_plan_outcome_is_persisted_to_engagement_metadata(
    make_orchestrator, monkeypatch
):
    def boom(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    orch = make_orchestrator()
    orch._adaptive_plan = make_plan()
    orch._adaptive_planner = AdaptiveWorkflowPlanner()
    orch._adaptive_plan = _run_pre_gate(orch, orch._adaptive_plan, FakeSlog())

    import cli._local_mode as local_mode

    repo = FakeEngagementRepo()
    local_mode._store_coverage_report(orch, repo, ENGAGEMENT)

    stored = repo.metadata["coverage_report"]
    assert stored["pre_gate"]["status"] == PRE_GATE_FAILED
    assert stored["degradations"]


def test_the_report_command_prints_the_pregate_degradation(capsys):
    from cli.cmd.report import _display_coverage_report

    _display_coverage_report(
        {
            "total_phases": 1,
            "activated": ["scanning"],
            "activated_count": 1,
            "skipped_count": 0,
            "coverage_pct": 1.0,
            "coverage_gaps": [],
            "pre_gate": {
                "status": PRE_GATE_FAILED,
                "category": "unexpected_error",
                "detail": "boom",
                "operation": "run_pre_gate",
            },
            "degradations": [
                {
                    "status": PRE_GATE_FAILED,
                    "category": "unexpected_error",
                    "detail": "boom",
                    "operation": "run_pre_gate",
                }
            ],
        }
    )
    printed = capsys.readouterr().out
    assert "pre-gate" in printed.lower()
    assert "unexpected_error" in printed


# ── the other entry points report the same record ──────────────────────


def test_mcp_pre_gate_failure_carries_the_structured_record(monkeypatch):
    from mcp_server import MCPServer

    def boom(*_args, **_kwargs):
        raise RuntimeError("store unreachable")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)
    server = MCPServer(tools_dir="/tmp/nonexistent_tools_dir_xyz")

    result = server.handle_engagement_pre_gate({"engagement_id": ENGAGEMENT})

    assert "pre-gate failed" in result["error"]
    assert result["active_testing_performed"] is False
    evaluation = result["evaluation"]
    assert evaluation["status"] == PRE_GATE_FAILED
    assert evaluation["operation"] == "mcp.engagement_pre_gate"
    assert evaluation["category"] == "unexpected_error"
    assert evaluation["authorized"] is False


def test_cli_pre_gate_failure_exits_non_zero_with_the_category(monkeypatch, capsys):
    import argparse

    from cli.cmd.lifecycle import _cmd_pre_gate

    def boom(*_args, **_kwargs):
        raise RuntimeError("store unreachable")

    monkeypatch.setattr(pre_gate, "run_pre_gate", boom)

    code = _cmd_pre_gate(argparse.Namespace(target=TARGET, step=[], json=False), ENGAGEMENT)

    printed = capsys.readouterr().out
    assert code == 2
    assert "pre-gate failed" in printed
    assert "unexpected_error" in printed
