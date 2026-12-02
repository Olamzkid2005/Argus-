"""Validate the subsystem test-group registry.

This module belongs to every group on purpose: whichever group a developer
runs, the registry is validated first. See ``tests/grouping.py`` and
``docs/testing/TESTING.md``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.grouping import GROUPS, classify

TESTS_ROOT = Path(__file__).resolve().parent


def _modules() -> list[Path]:
    return sorted(TESTS_ROOT.rglob("test_*.py"))


def test_every_test_module_is_classified() -> None:
    """A new test cannot silently fall outside every group."""
    unclassified = []
    for path in _modules():
        try:
            classify(path, TESTS_ROOT)
        except LookupError:
            unclassified.append(path.relative_to(TESTS_ROOT).as_posix())
    assert not unclassified, (
        "test modules are not assigned to any group: "
        + ", ".join(unclassified)
        + " — add a rule or an EXPLICIT_GROUPS entry in tests/grouping.py"
    )


def test_every_group_is_registered(pytestconfig: pytest.Config) -> None:
    """Each group must be a registered marker, so -m works under strict markers."""
    ini_markers = {
        line.split(":", 1)[0].strip()
        for line in pytestconfig.getini("markers")
        if ":" in line
    }
    missing = sorted(set(GROUPS) - ini_markers)
    assert not missing, f"groups missing from pyproject markers: {missing}"


def test_every_group_is_non_empty() -> None:
    counts = dict.fromkeys(GROUPS, 0)
    for path in _modules():
        for group in classify(path, TESTS_ROOT):
            counts[group] += 1
    empty = sorted(group for group, count in counts.items() if count == 0)
    assert not empty, f"groups with no tests: {empty}"


def test_no_group_is_the_whole_suite() -> None:
    """A group must select a subset; running it is never the full suite."""
    total = len(_modules())
    for group in GROUPS:
        selected = sum(
            1 for path in _modules() if group in classify(path, TESTS_ROOT)
        )
        assert 0 < selected < total, (
            f"group '{group}' selects {selected} of {total} modules; "
            "narrow its rules in tests/grouping.py"
        )


def test_this_module_runs_in_every_group() -> None:
    assert set(classify(__file__, TESTS_ROOT)) == set(GROUPS)
