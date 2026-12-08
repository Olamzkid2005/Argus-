"""Phase 4 CLI: the analyst views must report what the record supports.

``argus surface``, ``argus triage``, ``argus chain`` and ``argus diff`` are
read-only views over findings that already exist. These tests hold the
boundaries that make them safe to trust:

* an unknown engagement is an error, not an empty report;
* a truncated read says it is truncated;
* ``diff`` never presents "not observed" as verified remediation;
* ``chain`` never presents a chain as proof of exploitability;
* a finding that cannot be scored is labelled with the reason, not dropped.
"""

from __future__ import annotations

import argparse
import json

import pytest

from cli.cmd.chain import cmd_chain
from cli.cmd.diff import cmd_diff
from cli.cmd.surface import cmd_surface
from cli.cmd.triage import cmd_triage, signal_quality_of


def _ns(**kwargs) -> argparse.Namespace:
    base = {
        "local": False,
        "db": None,
        "json": False,
        "limit": 5000,
        "min_severity": None,
        "min_confidence": 0.0,
        "top": 0,
        "paths": 10,
        "min_risk": 0.0,
    }
    base.update(kwargs)
    return argparse.Namespace(**base)


FINDINGS_ENG1 = [
    ("xss", "HIGH", "https://demo.test/login", {"parameter": "q", "payload": "<script>"}, "dalfox", 0.8),
    ("csrf", "MEDIUM", "https://demo.test/settings", {"parameter": "token"}, "nuclei", 0.7),
    ("sql_injection", "CRITICAL", "https://demo.test/search", {"parameter": "id"}, "sqlmap", 0.9),
    ("subdomain", "INFO", "https://api.demo.test", {}, "subfinder", 0.5),
]

FINDINGS_ENG2 = [
    ("xss", "HIGH", "https://demo.test/login", {"parameter": "q", "payload": "<script>"}, "dalfox", 0.8),
    ("ssrf", "HIGH", "https://demo.test/fetch", {"parameter": "url"}, "nuclei", 0.6),
]


@pytest.fixture()
def store(tmp_path):
    """A local assessment database with two engagements and their findings."""
    from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

    db_path = str(tmp_path / "assessments.db")
    eng_repo = SQLiteEngagementRepo(db_path)
    finding_repo = SQLiteFindingRepo(db_path)

    def _seed(rows):
        engagement = eng_repo.create(
            {
                "target_url": "https://demo.test",
                "org_id": "local",
                "status": "completed",
                "scan_type": "url",
            }
        )
        for finding_type, severity, endpoint, evidence, tool, confidence in rows:
            finding_repo.create_finding(
                engagement["id"], finding_type, severity, endpoint, evidence,
                confidence, tool,
            )
        return str(engagement["id"])

    ids = {"eng1": _seed(FINDINGS_ENG1), "eng2": _seed(FINDINGS_ENG2)}
    eng_repo.close()
    finding_repo.close()
    return db_path, ids


class TestSurface:
    def test_reports_hosts_endpoints_and_parameters(self, store, capsys):
        db_path, ids = store
        assert cmd_surface(_ns(engagement_id=ids["eng1"], db=db_path)) == 0
        out = capsys.readouterr().out
        assert "derived from stored findings" in out
        assert "https://api.demo.test" in out
        assert "Parameters : 3" in out

    def test_json_payload_keeps_its_basis_and_counts(self, store, capsys):
        db_path, ids = store
        assert cmd_surface(_ns(engagement_id=ids["eng1"], db=db_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["findings_considered"] == 4
        assert payload["findings_total"] == 4
        assert "not an exhaustive discovery claim" in payload["basis"]
        assert sorted(payload["hosts"]) == ["api.demo.test", "demo.test"]

    def test_min_severity_drops_low_findings_and_their_endpoints(self, store, capsys):
        db_path, ids = store
        assert (
            cmd_surface(
                _ns(engagement_id=ids["eng1"], db=db_path, json=True,
                    min_severity="HIGH")
            )
            == 0
        )
        payload = json.loads(capsys.readouterr().out)
        endpoints = {row["endpoint"] for row in payload["endpoints"]}
        assert "https://api.demo.test" not in endpoints
        assert payload["findings_considered"] == 2
        assert payload["excluded_by_filter"] == 2

    def test_min_severity_is_a_filter_not_a_truncation(self, store, capsys):
        db_path, ids = store
        assert cmd_surface(
            _ns(engagement_id=ids["eng1"], db=db_path, min_severity="HIGH")
        ) == 0
        out = capsys.readouterr().out
        assert "Filtered   : 2 finding(s)" in out
        assert "TRUNCATED" not in out

    def test_truncated_read_is_labelled(self, store, capsys):
        db_path, ids = store
        assert cmd_surface(_ns(engagement_id=ids["eng1"], db=db_path, limit=2)) == 0
        out = capsys.readouterr().out
        assert "TRUNCATED" in out
        assert "read 2 of 4" in out

    def test_unknown_engagement_is_an_error(self, store, capsys):
        db_path, _ = store
        assert cmd_surface(_ns(engagement_id="missing", db=db_path)) == 2
        assert "not found" in capsys.readouterr().out

    def test_a_non_positive_limit_is_refused(self, store, capsys):
        db_path, ids = store
        for bad in (0, -1):
            assert cmd_surface(_ns(engagement_id=ids["eng1"], db=db_path, limit=bad)) == 2
            assert "positive integer" in capsys.readouterr().out


class TestTriage:
    def test_orders_by_confidence_and_defaults_unset_inputs(self, store, capsys):
        db_path, ids = store
        assert cmd_triage(_ns(engagement_id=ids["eng1"], db=db_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        scores = [row["confidence"] for row in payload["findings"]]
        assert scores == sorted(scores, reverse=True)
        # SQLite stores these columns as NULL; the view must still rank them.
        assert all(row["confidence"] is not None for row in payload["findings"])
        assert all(row["score_inputs_defaulted"] for row in payload["findings"])
        assert payload["thresholds"] == {"high": 0.75, "medium": 0.5}

    def test_registry_signal_quality_is_published(self, store, capsys):
        db_path, ids = store
        assert cmd_triage(_ns(engagement_id=ids["eng1"], db=db_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        by_tool = {row["source_tool"]: row["signal_quality"] for row in payload["findings"]}
        assert by_tool["sqlmap"] == "confirmed"
        assert by_tool["subfinder"] == "candidate"

    def test_unknown_tool_is_reported_as_unknown(self):
        assert signal_quality_of("not-a-tool") == "unknown"
        assert signal_quality_of("") == "unknown"

    def test_top_limits_the_list_without_changing_scores(self, store, capsys):
        db_path, ids = store
        assert cmd_triage(_ns(engagement_id=ids["eng1"], db=db_path, json=True, top=2)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert len(payload["findings"]) == 2

    def test_a_non_positive_limit_is_refused(self, store, capsys):
        db_path, ids = store
        for bad in (0, -1):
            assert cmd_triage(_ns(engagement_id=ids["eng1"], db=db_path, limit=bad)) == 2
            assert "positive integer" in capsys.readouterr().out

    def test_a_scoring_failure_is_labelled_not_dropped(self, store, capsys, monkeypatch):
        import models.confidence_scorer as scorer_module

        class Boom:
            def score(self, *_args, **_kwargs):
                raise RuntimeError("model unavailable")

        monkeypatch.setattr(scorer_module, "ConfidenceScorer", Boom)
        db_path, ids = store
        assert cmd_triage(_ns(engagement_id=ids["eng1"], db=db_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert len(payload["findings"]) == 4
        assert all(row["tier"] == "unscored" for row in payload["findings"])
        assert "model unavailable" in payload["findings"][0]["score_error"]


class TestChain:
    def test_detects_a_known_chain_and_states_its_basis(self, store, capsys):
        db_path, ids = store
        assert cmd_chain(_ns(engagement_id=ids["eng1"], db=db_path, json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["findings"] == 4
        assert payload["findings_skipped"] == 0
        chain_ids = {chain["chain_id"] for chain in payload["chains"]}
        assert "chain_2" in chain_ids  # XSS + CSRF
        assert "hypothesis" in payload["basis"]
        risks = [path["risk_score"] for path in payload["paths"]]
        assert risks == sorted(risks, reverse=True)

    def test_min_risk_filters_paths(self, store, capsys):
        db_path, ids = store
        assert cmd_chain(_ns(engagement_id=ids["eng1"], db=db_path, json=True, min_risk=5.0)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert all(path["risk_score"] >= 5.0 for path in payload["paths"])

    def test_text_output_names_the_hypothesis_limit(self, store, capsys):
        db_path, ids = store
        assert cmd_chain(_ns(engagement_id=ids["eng1"], db=db_path)) == 0
        out = capsys.readouterr().out
        assert "not proof that either finding is exploitable" in out

    def test_a_non_positive_limit_is_refused(self, store, capsys):
        db_path, ids = store
        for bad in (0, -1):
            assert cmd_chain(_ns(engagement_id=ids["eng1"], db=db_path, limit=bad)) == 2
            assert "positive integer" in capsys.readouterr().out


class TestDiff:
    def test_categories_follow_the_existing_engine(self, store, capsys):
        db_path, ids = store
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=ids["eng2"], db=db_path)
        ) == 0
        out = capsys.readouterr().out
        assert "New               : 1" in out
        assert "NOT OBSERVED" in out and "no remediation was verified" in out

    def test_json_declares_the_fixed_semantics(self, store, capsys):
        db_path, ids = store
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=ids["eng2"],
                db=db_path, json=True)
        ) == 0
        payload = json.loads(capsys.readouterr().out)
        assert "absence of a sighting" in payload["category_semantics"]["fixed"]
        assert payload["diff"]["summary"]["new_count"] == 1

    def test_same_engagement_twice_is_refused(self, store, capsys):
        db_path, ids = store
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=ids["eng1"], db=db_path)
        ) == 2
        assert "same" in capsys.readouterr().out

    def test_a_load_failure_is_not_a_clean_diff(self, tmp_path, capsys):
        broken = tmp_path / "broken.db"
        broken.write_bytes(b"not a sqlite database" * 64)
        # Either exit 2 (the store could not be opened) or exit 1 (the engine
        # reported a load failure) is acceptable; what must never happen is a
        # zero exit with an empty, clean-looking diff.
        assert cmd_diff(
            _ns(previous_engagement="a", current_engagement="b", db=str(broken))
        ) in (1, 2)
        out = capsys.readouterr().out
        assert "could not be read" in out or "diff failed" in out or "could not read" in out
        assert "New               :" not in out

    def _seed_engagement(self, db_path, target, rows):
        """Create one engagement with rows and return its id."""
        from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

        eng_repo = SQLiteEngagementRepo(db_path)
        finding_repo = SQLiteFindingRepo(db_path)
        try:
            engagement = eng_repo.create(
                {"target_url": target, "org_id": "local", "status": "completed"}
            )
            for finding_type, severity, endpoint, evidence, tool, confidence in rows:
                finding_repo.create_finding(
                    engagement["id"], finding_type, severity, endpoint, evidence,
                    confidence, tool,
                )
            return str(engagement["id"])
        finally:
            eng_repo.close()
            finding_repo.close()

    def test_different_targets_are_refused(self, store, capsys):
        db_path, ids = store
        other = self._seed_engagement(
            db_path, "https://other.test", FINDINGS_ENG2
        )
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=other, db=db_path)
        ) == 2
        out = capsys.readouterr().out
        assert "different systems" in out
        assert "New               :" not in out

    def test_target_normalisation_ignores_case_path_and_default_port(self, store, capsys):
        db_path, ids = store
        same = self._seed_engagement(
            db_path, "https://DEMO.test/", FINDINGS_ENG2
        )
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=same, db=db_path)
        ) == 0
        assert "different systems" not in capsys.readouterr().out

    def test_an_engagement_without_a_target_is_refused(self, store, capsys):
        from database.sqlite_backend import SQLiteEngagementRepo

        db_path, ids = store
        eng_repo = SQLiteEngagementRepo(db_path)
        try:
            blank = eng_repo.create({"target_url": "", "org_id": "local"})
        finally:
            eng_repo.close()
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=str(blank["id"]),
                db=db_path)
        ) == 2
        assert "records no usable target" in capsys.readouterr().out

    def test_a_truncated_read_is_refused_not_reported(self, store, capsys, monkeypatch):
        import cli.cmd.diff as diff_module

        # The cap is checked at page boundaries: a small page plus a small cap
        # makes the first full page hit it.
        monkeypatch.setattr(diff_module, "DIFF_PAGE_SIZE", 2)
        monkeypatch.setattr(diff_module, "MAX_FINDINGS_FOR_DIFF", 2)
        db_path, ids = store
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=ids["eng2"], db=db_path)
        ) == 1
        out = capsys.readouterr().out
        assert "comparison is incomplete" in out
        assert "New               :" not in out

    def test_an_incomplete_first_read_is_not_hidden_by_a_complete_second(self, store, capsys, monkeypatch):
        """The original defect: the second load overwrote the first's counters."""
        import cli.cmd.diff as diff_module

        monkeypatch.setattr(diff_module, "DIFF_PAGE_SIZE", 2)
        monkeypatch.setattr(diff_module, "MAX_FINDINGS_FOR_DIFF", 2)
        db_path = store[0]
        prev = self._seed_engagement(db_path, "https://demo.test", FINDINGS_ENG1)
        curr = self._seed_engagement(db_path, "https://demo.test", FINDINGS_ENG2[:2])
        assert cmd_diff(
            _ns(previous_engagement=prev, current_engagement=curr, db=db_path)
        ) == 1
        out = capsys.readouterr().out
        assert "comparison is incomplete" in out
        assert prev in out

    def test_a_moving_page_total_is_reported_as_a_changed_dataset(self, tmp_path, monkeypatch):
        """A total that changes between pages means the read is not one dataset."""
        import cli.cmd.diff as diff_module
        import database.sqlite_backend as sqlite_backend

        pages = {
            0: ([{"type": "xss", "endpoint": "https://demo.test/a", "evidence": {}},
                 {"type": "csrf", "endpoint": "https://demo.test/b", "evidence": {}}], 4),
            2: ([{"type": "sqli", "endpoint": "https://demo.test/c", "evidence": {}},
                 {"type": "ssrf", "endpoint": "https://demo.test/d", "evidence": {}}], 5),
            4: ([], 5),
        }

        class FakeRepo:
            def __init__(self, _path):
                pass

            def get_findings_by_engagement(self, _engagement_id, limit=100, offset=0):
                page, reported = pages.get(offset, ([], reported_total))
                return list(page), reported

            def close(self):
                pass

        reported_total = 5
        monkeypatch.setattr(diff_module, "DIFF_PAGE_SIZE", 2)
        monkeypatch.setattr(sqlite_backend, "SQLiteFindingRepo", FakeRepo)
        engine = diff_module._local_engine(str(tmp_path / "fake.db"))
        engine._load_findings("ENG-MOVING")
        reason = engine.incomplete_reason()
        assert "changed while it was read" in reason
        assert "4" in reason and "5" in reason
        assert "ENG-MOVING" in reason

    def test_reaching_the_cap_exactly_is_a_complete_read(self, store, capsys, monkeypatch):
        import json

        import cli.cmd.diff as diff_module

        monkeypatch.setattr(diff_module, "DIFF_PAGE_SIZE", 2)
        monkeypatch.setattr(diff_module, "MAX_FINDINGS_FOR_DIFF", 2)
        db_path = store[0]
        prev = self._seed_engagement(db_path, "https://demo.test", FINDINGS_ENG1[:2])
        curr = self._seed_engagement(db_path, "https://demo.test", FINDINGS_ENG2[:2])
        assert cmd_diff(
            _ns(previous_engagement=prev, current_engagement=curr, db=db_path, json=True)
        ) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["diff"]["summary"]["total_previous"] == 2
        assert payload["diff"]["summary"]["total_current"] == 2

    def test_an_incomplete_second_read_is_not_hidden_by_a_complete_first(self, store, capsys, monkeypatch):
        import cli.cmd.diff as diff_module

        monkeypatch.setattr(diff_module, "DIFF_PAGE_SIZE", 2)
        monkeypatch.setattr(diff_module, "MAX_FINDINGS_FOR_DIFF", 2)
        db_path = store[0]
        prev = self._seed_engagement(db_path, "https://demo.test", FINDINGS_ENG2[:2])
        curr = self._seed_engagement(db_path, "https://demo.test", FINDINGS_ENG1)
        assert cmd_diff(
            _ns(previous_engagement=prev, current_engagement=curr, db=db_path)
        ) == 1
        out = capsys.readouterr().out
        assert "comparison is incomplete" in out
        assert curr in out or "engagement" in out

    def test_a_malformed_target_is_treated_as_unusable(self, store, capsys):
        from cli.cmd.diff import normalized_target

        assert normalized_target({"target_url": "https://demo.test:notaport/"}) is None
        assert normalized_target({"target_url": ""}) is None
        assert normalized_target({"target_url": "https://demo.test"}) == ("https", "demo.test", 443)

        db_path, ids = store
        bad = self._seed_engagement(db_path, "https://demo.test:notaport/", FINDINGS_ENG2)
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=bad, db=db_path)
        ) == 2
        assert "records no usable target" in capsys.readouterr().out

    def test_pagination_reads_every_finding(self, store, capsys, monkeypatch):
        import json

        import cli.cmd.diff as diff_module

        monkeypatch.setattr(diff_module, "DIFF_PAGE_SIZE", 1)
        db_path, ids = store
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement=ids["eng2"],
                db=db_path, json=True)
        ) == 0
        payload = json.loads(capsys.readouterr().out)
        # 4 previous findings, 2 current: the paged loader must see them all.
        assert payload["diff"]["summary"]["total_previous"] == 4
        assert payload["diff"]["summary"]["total_current"] == 2

    def test_unknown_engagement_is_not_an_empty_diff(self, store, capsys):
        db_path, ids = store
        assert cmd_diff(
            _ns(previous_engagement=ids["eng1"], current_engagement="missing", db=db_path)
        ) == 2
        out = capsys.readouterr().out
        assert "current engagement missing is not in" in out
        assert db_path in out

    def test_severity_changed_rows_print_the_finding_not_the_wrapper(self, store, capsys):
        from database.sqlite_backend import SQLiteEngagementRepo, SQLiteFindingRepo

        db_path, _ids = store
        eng_repo = SQLiteEngagementRepo(db_path)
        finding_repo = SQLiteFindingRepo(db_path)
        try:
            first = eng_repo.create(
                {"target_url": "https://demo.test", "org_id": "local", "status": "completed"}
            )
            second = eng_repo.create(
                {"target_url": "https://demo.test", "org_id": "local", "status": "completed"}
            )
            for engagement, severity in ((first, "HIGH"), (second, "CRITICAL")):
                finding_repo.create_finding(
                    engagement["id"], "xss", severity, "https://demo.test/login",
                    {"parameter": "q", "payload": "<script>"}, 0.8, "dalfox",
                )
            prev_id, curr_id = str(first["id"]), str(second["id"])
        finally:
            eng_repo.close()
            finding_repo.close()

        assert cmd_diff(
            _ns(previous_engagement=prev_id, current_engagement=curr_id, db=db_path)
        ) == 0
        out = capsys.readouterr().out
        assert "Severity changed  : 1" in out
        assert "https://demo.test/login" in out
        assert "HIGH -> CRITICAL" in out
