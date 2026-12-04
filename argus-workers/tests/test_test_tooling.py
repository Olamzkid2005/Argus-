"""Regression tests for the test-suite tooling itself.

``scripts/run_test_groups.py`` and ``scripts/test_inventory.py`` decide what a
subsystem run selects and what the published inventory says, so they are tested
like production code: a broken selection here silently changes what developers
and CI believe they ran.

No subprocess is started: ``subprocess.call`` is replaced with a recorder, so
these tests assert on the exact argv that *would* run.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import run_test_groups  # noqa: E402 - path set above
import test_inventory  # noqa: E402 - path set above

from tests.grouping import (  # noqa: E402 - path set above
    GROUPS,
    bare_group_names_in,
    marker_for,
)

INVENTORY_DOC = REPO_ROOT / "docs" / "testing" / "test-inventory.md"
TIMING_BASELINE = REPO_ROOT / "docs" / "testing" / "timing-baseline.json"


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> list[dict]:
    """Record pytest invocations instead of running them."""
    calls: list[dict] = []

    def fake_call(command, cwd=None):
        calls.append({"command": list(command), "cwd": cwd})
        return 0

    monkeypatch.setattr(run_test_groups.subprocess, "call", fake_call)
    monkeypatch.setattr(run_test_groups, "backend_python", lambda: "PYTHON")
    return calls


def _expression(call: dict) -> str:
    command = call["command"]
    markers = [index for index, token in enumerate(command) if token == "-m"]
    # command[0] is the interpreter, so the first -m is the module flag.
    return command[markers[-1] + 1]


def test_unknown_group_is_rejected(recorded: list[dict], capsys) -> None:
    assert run_test_groups.main(["orchestrator", "bogus"]) == 2
    assert not recorded
    assert "unknown test group(s): bogus" in capsys.readouterr().err


def test_no_group_is_rejected(recorded: list[dict]) -> None:
    assert run_test_groups.main([]) == 2
    assert not recorded


def test_group_becomes_a_namespaced_marker(recorded: list[dict]) -> None:
    assert run_test_groups.main(["orchestrator"]) == 0
    assert _expression(recorded[0]) == "group_orchestrator"
    assert recorded[0]["cwd"] == run_test_groups.BACKEND


def test_make_style_goal_names_are_accepted(recorded: list[dict]) -> None:
    assert run_test_groups.main(["test-orchestrator"]) == 0
    assert _expression(recorded[0]) == "group_orchestrator"


def test_several_groups_run_as_one_invocation(recorded: list[dict]) -> None:
    assert run_test_groups.main(["swarm", "agent"]) == 0
    assert len(recorded) == 1
    assert _expression(recorded[0]) == "group_agent or group_swarm"


def test_caller_marker_can_only_narrow_the_selection(
    recorded: list[dict],
) -> None:
    """A caller -m must compose with the group, never replace it."""
    assert run_test_groups.main(["swarm", "-m", "not requires_db"]) == 0
    expression = _expression(recorded[0])
    assert "group_swarm" in expression
    assert expression == "(group_swarm) and (not requires_db)"
    assert recorded[0]["command"].count("-m") == 2  # module flag + marker flag


def test_double_dash_separator_forwards_pytest_flags(
    recorded: list[dict],
) -> None:
    """The documented ``--`` form must not swallow pytest flags as goals."""
    assert run_test_groups.main(["swarm", "--", "-q", "-x"]) == 0
    command = recorded[0]["command"]
    assert "-q" in command
    assert "-x" in command
    assert _expression(recorded[0]) == "group_swarm"


def test_exit_code_is_propagated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(run_test_groups.subprocess, "call", lambda *a, **k: 1)
    monkeypatch.setattr(run_test_groups, "backend_python", lambda: "PYTHON")
    assert run_test_groups.main(["swarm"]) == 1


def test_runner_keeps_no_state_between_runs() -> None:
    """The old PID-lock made a second run silently do nothing (issue F2)."""
    source = Path(run_test_groups.__file__).read_text(encoding="utf-8")
    assert "argus-test-groups" not in source
    assert not hasattr(run_test_groups, "already_running")
    assert not hasattr(run_test_groups, "make_identity")


def test_no_target_or_doc_references_the_removed_lock() -> None:
    stale = []
    for relative in ("Makefile", "scripts/run_test_groups.py"):
        text = (REPO_ROOT / relative).read_text(encoding="utf-8")
        if "argus-test-groups" in text:
            stale.append(relative)
    assert not stale, f"stale lock reference in: {stale}"


@pytest.mark.parametrize(
    "expression",
    ["orchestrator", "orchestrator and not slow", "not swarm", "group_agent or database"],
)
def test_bare_group_names_are_detected(expression: str) -> None:
    assert bare_group_names_in(expression)


@pytest.mark.parametrize(
    "expression",
    [
        "not requires_db and not requires_redis and not e2e and not docker",
        "e2e",
        "integration",
        "not slow",
        "group_orchestrator",
    ],
)
def test_prefixed_and_semantic_names_are_not_flagged(expression: str) -> None:
    assert bare_group_names_in(expression) == []


def test_group_marker_names_are_never_flagged() -> None:
    assert all(bare_group_names_in(marker_for(group)) == [] for group in GROUPS)


def test_published_inventory_is_current() -> None:
    """The committed inventory must match what the generator produces."""
    generated = test_inventory.render()
    assert INVENTORY_DOC.exists(), f"missing {INVENTORY_DOC}"
    assert INVENTORY_DOC.read_text(encoding="utf-8") == generated, (
        "docs/testing/test-inventory.md is stale: run "
        "python scripts/test_inventory.py --write-doc"
    )


def test_timing_baseline_records_measurements_not_gates() -> None:
    """The baseline stays a measurement: a seed, durations, no thresholds."""
    assert TIMING_BASELINE.exists(), (
        "missing docs/testing/timing-baseline.json: run "
        "python scripts/test_timing.py"
    )
    baseline = json.loads(TIMING_BASELINE.read_text(encoding="utf-8"))

    assert baseline["schema_version"] == 1
    assert baseline["marker"]
    assert "seed" in baseline, "the order must be reproducible from the baseline"
    assert isinstance(baseline["totals"]["seconds"], (int, float))
    assert baseline["groups"], "per-group timing is the point of the file"
    assert set(baseline["groups"]) <= set(GROUPS)

    for name, entry in baseline["groups"].items():
        assert {"tests", "seconds", "failed", "skipped", "slowest"} <= set(entry), name
        assert isinstance(entry["seconds"], (int, float)), name
        # Timing is recorded, never enforced: a wall-clock threshold on a
        # shared runner fails for reasons unrelated to the code under test.
        assert "threshold" not in entry, name
