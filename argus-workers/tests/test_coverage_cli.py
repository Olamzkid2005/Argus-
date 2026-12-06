"""The ``argus coverage`` contract: exit status and output format.

``--fail-on-gaps`` is an assessment gate, not a capability gate: an objective
Argus cannot test is a taxonomy limitation and must stay distinguishable from
an objective it could test but did not.
"""

from __future__ import annotations

from types import SimpleNamespace

from cli.cmd import coverage as coverage_cmd
from security_coverage.aggregation import (
    Aggregate,
    Counts,
    CoverageGaps,
    CoverageSummary,
)


def _args(**overrides) -> SimpleNamespace:
    values = {
        "registry": False,
        "engagement": "engagement-1",
        "target": "https://app.example.com",
        "target_kind": None,
        "run": None,
        "json": True,
        "markdown": False,
        "fail_on_gaps": True,
        "objective": None,
        "state": None,
        "reason": None,
        "recorded_by": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _summary(
    *,
    unsupported: int = 0,
    unassessed: tuple[str, ...] = (),
    insufficient: tuple[str, ...] = (),
) -> CoverageSummary:
    in_scope = 2
    supported = in_scope - unsupported
    counts = Counts(
        total=in_scope,
        applicable=in_scope,
        in_scope=in_scope,
        assessable=supported,
        capability_supported=supported,
        capability_unsupported=unsupported,
        completed=supported,
        evidence_backed=supported,
    )
    overall = Aggregate("overall", "overall", "all objectives", counts)
    gaps = CoverageGaps(
        unsupported_capability=("OBJ.UNSUPPORTED",) if unsupported else (),
        planned_capability=(),
        unknown_capability=(),
        unassessed=unassessed,
        insufficient_evidence=insufficient,
        blocked=(),
        failed=(),
        inconclusive=(),
        not_applicable=(),
        out_of_applicability=(),
        domain_ranking=(),
    )
    return CoverageSummary(
        taxonomy_versions=("1.0.0",),
        engagement_id="engagement-1",
        run_ids=(),
        target="https://app.example.com",
        target_kinds=("web",),
        overall=overall,
        domains=(),
        categories=(),
        gaps=gaps,
        dimensions={},
        limitations=(),
    )


class _StubService:
    def __init__(self, summary: CoverageSummary | None = None, snapshot: dict | None = None):
        self._summary = summary
        self._snapshot = snapshot

    def engagement_summary(self, *_args, **_kwargs):
        assert self._summary is not None
        return self._summary

    def capability_snapshot(self, _kinds=None):
        assert self._snapshot is not None
        return self._snapshot


def _install(monkeypatch, service: _StubService) -> None:
    monkeypatch.setattr(
        coverage_cmd.CoverageService,
        "load",
        classmethod(lambda _cls: service),
    )


class TestFailOnGaps:
    def test_an_unsupported_capability_alone_does_not_fail(self, monkeypatch, capsys):
        _install(monkeypatch, _StubService(_summary(unsupported=1)))

        assert coverage_cmd.cmd_coverage(_args()) == 0
        output = capsys.readouterr().out
        assert "No assessment gaps" in output
        assert "unsupported" in output.lower()
        assert "not counted as unassessed" in output

    def test_fully_assessed_objectives_pass_even_with_unsupported_goals(
        self, monkeypatch, capsys
    ):
        _install(monkeypatch, _StubService(_summary(unsupported=1)))

        assert coverage_cmd.cmd_coverage(_args()) == 0
        assert "Coverage gaps present" not in capsys.readouterr().out

    def test_an_assessable_unassessed_objective_fails(self, monkeypatch, capsys):
        _install(monkeypatch, _StubService(_summary(unassessed=("OBJ.UNASSESSED",))))

        assert coverage_cmd.cmd_coverage(_args()) == 1
        assert "1 assessable but unassessed" in capsys.readouterr().out

    def test_missing_evidence_fails(self, monkeypatch, capsys):
        _install(monkeypatch, _StubService(_summary(insufficient=("OBJ.NO_EVIDENCE",))))

        assert coverage_cmd.cmd_coverage(_args()) == 1
        assert "1 without sufficient evidence" in capsys.readouterr().out

    def test_a_gap_and_an_unsupported_capability_are_reported_separately(
        self, monkeypatch, capsys
    ):
        _install(
            monkeypatch,
            _StubService(
                _summary(unsupported=1, unassessed=("OBJ.UNASSESSED",))
            ),
        )

        assert coverage_cmd.cmd_coverage(_args()) == 1
        output = capsys.readouterr().out
        assert "1 assessable but unassessed" in output
        assert "capability limit, not missing coverage" in output


class TestRegistryOutput:
    def test_markdown_emits_markdown_not_json(self, monkeypatch, capsys):
        snapshot = {
            "taxonomy_version": "1.0.0",
            "mapping_version": "1.0.0",
            "tool_registry": {"tools": 3, "capabilities": 2},
            "target_kinds": None,
            "counts": {
                "supported": 1,
                "partial": 1,
                "unsupported": 0,
                "planned": 0,
                "unknown": 0,
            },
            "domains": {
                "WEB": {
                    "objectives": 2,
                    "supported": 1,
                    "partial": 1,
                    "unsupported": 0,
                    "planned": 0,
                    "unknown": 0,
                }
            },
        }
        _install(monkeypatch, _StubService(snapshot=snapshot))

        exit_code = coverage_cmd.cmd_coverage(
            _args(
                registry=True,
                engagement=None,
                markdown=True,
                json=False,
                fail_on_gaps=False,
            )
        )

        assert exit_code == 0
        output = capsys.readouterr().out
        assert output.startswith("# Argus capability coverage")
        assert "| Domain | Objectives |" in output
        assert not output.lstrip().startswith("{")

    def test_json_is_still_json(self, monkeypatch, capsys):
        snapshot = {
            "taxonomy_version": "1.0.0",
            "mapping_version": "1.0.0",
            "tool_registry": {"tools": 0, "capabilities": 0},
            "target_kinds": None,
            "counts": {},
            "domains": {},
        }
        _install(monkeypatch, _StubService(snapshot=snapshot))

        assert (
            coverage_cmd.cmd_coverage(
                _args(registry=True, engagement=None, json=True)
            )
            == 0
        )
        assert capsys.readouterr().out.lstrip().startswith("{")
