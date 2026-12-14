"""Validate the subsystem test-group registry.

This module belongs to every group on purpose: whichever group a developer
runs, the registry is validated first. See ``tests/grouping.py`` and
``docs/testing/TESTING.md``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.grouping import GROUPS, SEMANTIC_MARKERS, classify, marker_for

TESTS_ROOT = Path(__file__).resolve().parent


def _modules() -> list[Path]:
    return sorted(TESTS_ROOT.rglob("test_*.py"))


def _classified() -> dict[str, tuple[str, ...]]:
    """Classify every module on disk, failing with one readable report.

    Raising here (rather than letting ``classify`` raise mid-test) means a new
    unclassified module produces one actionable message instead of a raw
    traceback from whichever assertion happened to touch it first.
    """
    classified: dict[str, tuple[str, ...]] = {}
    unclassified: list[str] = []
    for path in _modules():
        rel = path.relative_to(TESTS_ROOT).as_posix()
        try:
            classified[rel] = classify(path, TESTS_ROOT)
        except LookupError:
            unclassified.append(rel)
    assert not unclassified, (
        "test modules are not assigned to any group: "
        + ", ".join(unclassified)
        + " — add a rule or an EXPLICIT_GROUPS entry in tests/grouping.py"
    )
    return classified


def test_every_test_module_is_classified() -> None:
    """A new test cannot silently fall outside every group."""
    assert _classified()


def test_registered_markers_cover_every_group(pytestconfig: pytest.Config) -> None:
    """Each group must be a registered marker, so -m works under strict markers."""
    ini_markers = {
        line.split(":", 1)[0].strip()
        for line in pytestconfig.getini("markers")
        if ":" in line
    }
    missing = sorted({marker_for(group) for group in GROUPS} - ini_markers)
    assert not missing, f"groups missing from pyproject markers: {missing}"


def test_group_markers_do_not_reuse_semantic_marker_names(
    pytestconfig: pytest.Config,
) -> None:
    """Group markers must stay out of the ``integration``/``e2e`` namespace.

    Both names already mean something (CI runs
    ``pytest -m "... and not e2e"``); a group marker that reused them would
    silently change which tests CI runs.
    """
    ini_markers = {
        line.split(":", 1)[0].strip()
        for line in pytestconfig.getini("markers")
        if ":" in line
    }
    assert set(SEMANTIC_MARKERS) <= ini_markers
    assert not set(SEMANTIC_MARKERS) & {marker_for(group) for group in GROUPS}


def test_every_group_is_non_empty() -> None:
    counts = dict.fromkeys(GROUPS, 0)
    for groups in _classified().values():
        for group in groups:
            counts[group] += 1
    empty = sorted(group for group, count in counts.items() if count == 0)
    assert not empty, f"groups with no tests: {empty}"


def test_no_group_is_the_whole_suite() -> None:
    """A group must select a subset; running it is never the full suite."""
    classified = _classified()
    total = len(classified)
    for group in GROUPS:
        selected = sum(1 for groups in classified.values() if group in groups)
        assert 0 < selected < total, (
            f"group '{group}' selects {selected} of {total} modules; "
            "narrow its rules in tests/grouping.py"
        )


def test_this_module_runs_in_every_group() -> None:
    assert set(classify(__file__, TESTS_ROOT)) == set(GROUPS)


def test_browser_egress_boundary_is_pinned_to_security_and_workers() -> None:
    """The pre-V2 browser boundary suite cannot drift onto an import fallback.

    It exercises real proxies, the authority and the attestation lifecycle, so
    a developer running ``make test-security`` or ``make test-workers`` must
    get it. Pinned explicitly because the import fallback used to file it
    under ``agent`` alone.
    """
    groups = classify(TESTS_ROOT / "test_browser_egress_boundary.py", TESTS_ROOT)
    assert "security" in groups
    assert "workers" in groups
