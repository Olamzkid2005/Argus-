"""Phase 4 CLI: authorization and memory commands must not overstate.

``argus scope`` reports what the existing authorizer decides — never its own
opinion. ``argus remember`` writes through the continuity journal so a note is
replayable, and it refuses to declare a finding or a verification, which are
the two claims only tools and verifier contracts may make. ``argus memory-gc``
inspects memory and refuses to invent a deletion policy that belongs to
Phase 3.
"""

from __future__ import annotations

import argparse
import json

import pytest

from cli.cmd.memory_gc import cmd_memory_gc
from cli.cmd.recon import cmd_recon
from cli.cmd.remember import cmd_remember
from cli.cmd.scope import cmd_scope
from cli.main import build_parser


def _ns(**kwargs) -> argparse.Namespace:
    base = {
        "local": False,
        "db": None,
        "json": False,
        "check": [],
        "engagement_id": "",
        "apply": False,
        "status": "active",
        "confidence": None,
        "evidence": [],
        "source_tool": "",
        "observation_kind": "",
        "text": "",
        "target": "",
        "dry_run": False,
        "aggressiveness": "moderate",
        "format": "text",
    }
    base.update(kwargs)
    return argparse.Namespace(**base)


@pytest.fixture()
def clean_scope_env(monkeypatch):
    """No database authority and no implicit allowlist unless a test sets one."""
    from tools.scope_validator import clear_process_scope

    clear_process_scope(None)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
    monkeypatch.delenv("ARGUS_SCOPE_MODE", raising=False)
    monkeypatch.delenv("ARGUS_ALLOWED_TARGETS", raising=False)
    yield
    clear_process_scope(None)


@pytest.fixture()
def continuity_db(tmp_path, monkeypatch):
    """A private continuity database, and no inherited process-wide handles.

    Local-mode commands set ``ARGUS_LOCAL_MODE`` in the process environment (the
    established CLI behaviour, since one command is one process). In a shared
    pytest process that is cross-test state, so it is captured here and put back
    afterwards: a leaked flag would make every later test resolve PostgreSQL as
    unavailable.
    """
    import os

    from agent import continuity_compactor, continuity_memory, continuity_repository

    previous_local_mode = os.environ.pop("ARGUS_LOCAL_MODE", None)
    path = str(tmp_path / "continuity.db")
    continuity_repository.reset_continuity_journal()
    continuity_memory.reset_memory_store()
    continuity_compactor.reset_snapshot_store()
    monkeypatch.delenv("DATABASE_URL", raising=False)
    try:
        yield path
    finally:
        continuity_repository.reset_continuity_journal()
        continuity_memory.reset_memory_store()
        continuity_compactor.reset_snapshot_store()
        if previous_local_mode is None:
            os.environ.pop("ARGUS_LOCAL_MODE", None)
        else:
            os.environ["ARGUS_LOCAL_MODE"] = previous_local_mode


class TestScope:
    def test_reports_the_environment_allowlist_and_authorizes(self, clean_scope_env, monkeypatch, capsys):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "demo.test")
        args = _ns(check=["https://demo.test/login"], json=True)
        assert cmd_scope(args) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["policy"] == "allowlist"
        # ``authorized`` is reserved for target decisions; the top-level status
        # only says an authority exists.
        assert payload["scope_authority_available"] is True
        assert "authorized" not in payload
        assert payload["read_only"] is True
        assert payload["targets"][0]["authorized"] is True
        # A target decision is not a run permit: the payload says which
        # question it answered and names the gate it did not evaluate.
        assert payload["authorization_scope"] == "target_scope"
        assert payload["dispatch_eligible"] is None
        assert "evaluate_execution_gate" in payload["dispatch_note"]

    def test_a_denied_target_exits_non_zero(self, clean_scope_env, monkeypatch, capsys):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "demo.test")
        assert cmd_scope(_ns(check=["https://evil.test/x"])) == 1
        out = capsys.readouterr().out
        assert "[OUT OF SCOPE]" in out

    def test_text_output_separates_target_scope_from_dispatch(self, clean_scope_env, monkeypatch, capsys):
        monkeypatch.setenv("ARGUS_SCOPE_MODE", "allowlist")
        monkeypatch.setenv("ARGUS_ALLOWED_TARGETS", "demo.test")
        assert cmd_scope(_ns(check=["https://demo.test/x"])) == 0
        out = capsys.readouterr().out
        assert "Authority  : available (an authorization source permits execution)" in out
        assert "Target auth: not evaluated" not in out
        assert "[IN SCOPE] https://demo.test/x" in out
        assert "Dispatch   : target-scope authorization only" in out
        assert "evaluate_execution_gate" in out

    def test_the_recorded_run_scope_is_historical_not_current(self, clean_scope_env, tmp_path, capsys):
        from database.sqlite_backend import SQLiteEngagementRepo

        db_path = str(tmp_path / "assessments.db")
        repo = SQLiteEngagementRepo(db_path)
        try:
            engagement = repo.create(
                {
                    "target_url": "https://demo.test",
                    "org_id": "local",
                    "status": "completed",
                    "metadata": {
                        "scope_config": {
                            "mode": "allowlist",
                            "allowed_targets": ["https://demo.test"],
                            "blocked_targets": [],
                        }
                    },
                }
            )
        finally:
            repo.close()

        assert cmd_scope(_ns(engagement_id=str(engagement["id"]), db=db_path, json=True)) in (0, 1)
        payload = json.loads(capsys.readouterr().out)
        # The run scope is visible for diagnostics...
        assert payload["run_scope"]["mode"] == "allowlist"
        assert payload["run_scope"]["allowed_targets"] == ["https://demo.test"]
        # ...but it is the historical record: this process did not publish it,
        # so the current resolution is still deny_all. A *published* run scope
        # would be an authority for the run that published it, which the note
        # states rather than claiming run scopes never authorize.
        assert payload["policy"] == "deny_all"
        assert payload["scope_authority_available"] is False
        assert "not re-published by this process" in payload["run_scope_note"]
        assert "is an authority for that execution" in payload["run_scope_note"]

    def test_a_published_process_scope_is_reported_and_used_by_check(self, clean_scope_env, tmp_path, capsys):
        from tools.scope_validator import clear_process_scope, set_process_scope

        set_process_scope("ENG-1", "allowlist", ["https://demo.test"], [])
        try:
            assert cmd_scope(
                _ns(
                    engagement_id="ENG-1",
                    db=str(tmp_path / "assessments.db"),
                    check=["https://demo.test/x", "https://evil.test/x"],
                    json=True,
                )
            ) == 1
            payload = json.loads(capsys.readouterr().out)
            # The work directory has no recorded authority, but a published run
            # scope is an authority `authorize_target` consults — so the status
            # says available and the checks agree with it.
            assert payload["policy"] == "deny_all"
            assert payload["scope_authority_available"] is True
            assert payload["published_run_scope"]["mode"] == "allowlist"
            assert [entry["authorized"] for entry in payload["targets"]] == [True, False]
        finally:
            clear_process_scope("ENG-1")

    def test_text_names_the_published_scope_as_the_authority(self, clean_scope_env, capsys):
        from tools.scope_validator import clear_process_scope, set_process_scope

        set_process_scope("ENG-1", "allowlist", ["https://demo.test"], [])
        try:
            assert cmd_scope(_ns(engagement_id="ENG-1")) == 0
            out = capsys.readouterr().out
            assert "Authority  : available (published run scope in this process)" in out
            assert "Published  : mode=allowlist allowed=1 blocked=0" in out
            assert "Target auth: not evaluated" in out
        finally:
            clear_process_scope("ENG-1")

    def test_deny_all_is_reported_as_denied(self, clean_scope_env, capsys):
        assert cmd_scope(_ns(json=True)) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["policy"] == "deny_all"
        assert payload["scope_authority_available"] is False
        assert payload["error"] == ""
        assert "historical record" in payload["run_scope_note"]
        assert "ExecutionScopeValidator" in payload["run_scope_note"]

    def test_an_unreadable_authority_is_not_an_empty_scope(self, clean_scope_env, monkeypatch, capsys):
        import tools.effective_scope as effective_scope

        monkeypatch.setattr(
            effective_scope,
            "resolve_effective_scope",
            lambda *_a, **_k: effective_scope.EffectiveScope(
                engagement_id="ENG-1",
                policy=effective_scope.POLICY_DENY_ALL,
                source=effective_scope.SOURCE_UNAVAILABLE,
                scope={"domains": [], "ipRanges": []},
                error="database unreachable",
            ),
        )
        assert cmd_scope(_ns(engagement_id="ENG-1")) == 2
        out = capsys.readouterr().out
        assert "UNAVAILABLE — database unreachable" in out

    def test_scope_never_dispatches(self, clean_scope_env, monkeypatch, capsys):
        """The check path asks the authorizer; it does not run a tool."""
        import tools.scope_validator as scope_validator

        seen = []
        original = scope_validator.authorize_target

        def _spy(*args, **kwargs):
            seen.append(args)
            return original(*args, **kwargs)

        monkeypatch.setattr(scope_validator, "authorize_target", _spy)
        assert cmd_scope(_ns(check=["https://demo.test/x"])) in (0, 1)
        assert len(seen) == 1
        capsys.readouterr()

    def test_local_flag_switches_the_resolver_to_local_mode(self, clean_scope_env, monkeypatch, capsys):
        import cli._local_mode as local_mode

        calls = []
        monkeypatch.setattr(
            local_mode, "_apply_local_mode",
            lambda local, db: calls.append((local, db)) or ":memory:",
        )
        assert cmd_scope(_ns(local=True)) in (0, 1)
        assert calls == [(True, None)]
        capsys.readouterr()


class TestRecon:
    def test_dry_run_creates_no_engagement(self, monkeypatch, capsys):
        import cli.cmd.recon as recon_module

        def _forbidden(*_args, **_kwargs):
            raise AssertionError("dry run must not create an engagement")

        monkeypatch.setattr(recon_module.local_mode, "_setup_local_mode", _forbidden)
        assert cmd_recon(_ns(target="example.com", dry_run=True)) == 0
        out = capsys.readouterr().out
        assert "no engagement created" in out
        assert "declaring 'recon':" in out
        assert "nmap" in out

    def test_runs_through_the_existing_orchestrator_entry_point(self, monkeypatch, tmp_path, capsys):
        import cli.cmd.recon as recon_module
        import orchestrator_pkg.orchestrator as orchestrator_module

        captured = {}

        class FakeOrchestrator:
            def __init__(self, engagement_id=None):
                captured["engagement_id"] = engagement_id
                self.engagement_repo = None
                self.finding_repo = None

            def run_recon(self, job):
                captured["job"] = job
                return {"phase": "recon", "status": "success", "findings_count": 2}

        class FakeEngagementRepo:
            def create(self, payload):
                return {"id": "local-eng-1"}

        monkeypatch.setattr(orchestrator_module, "Orchestrator", FakeOrchestrator)
        monkeypatch.setattr(
            recon_module.local_mode, "_setup_local_mode",
            lambda _path: (FakeEngagementRepo(), object()),
        )
        monkeypatch.setattr(
            recon_module.local_mode, "_apply_local_mode",
            lambda _local, _db: str(tmp_path / "assessments.db"),
        )
        assert cmd_recon(_ns(target="https://demo.test")) == 0
        job = captured["job"]
        assert job["type"] == "recon"
        assert job["target"] == "https://demo.test"
        assert job["scope"]["allowed_targets"] == ["https://demo.test"]
        assert captured["engagement_id"] == "local-eng-1"
        out = capsys.readouterr().out
        assert "local-eng-1" in out

    def test_a_failed_recon_exits_non_zero(self, monkeypatch, tmp_path, capsys):
        import cli.cmd.recon as recon_module
        import orchestrator_pkg.orchestrator as orchestrator_module

        class FakeOrchestrator:
            def __init__(self, engagement_id=None):
                pass

            def run_recon(self, _job):
                return {"phase": "recon", "status": "failed", "error": "no scope"}

        class FakeEngagementRepo:
            def create(self, _payload):
                return {"id": "local-eng-1"}

        monkeypatch.setattr(orchestrator_module, "Orchestrator", FakeOrchestrator)
        monkeypatch.setattr(
            recon_module.local_mode, "_setup_local_mode",
            lambda _path: (FakeEngagementRepo(), object()),
        )
        monkeypatch.setattr(
            recon_module.local_mode, "_apply_local_mode",
            lambda _local, _db: str(tmp_path / "assessments.db"),
        )
        assert cmd_recon(_ns(target="https://demo.test")) == 1
        assert "no scope" in capsys.readouterr().out


class TestRemember:
    def test_a_hypothesis_reaches_reconstructed_memory(self, continuity_db, capsys):
        from agent.continuity_memory import ContinuityMemory, get_memory_store
        from agent.continuity_repository import get_continuity_journal

        args = _ns(
            local=True, db=continuity_db, engagement_id="ENG-1",
            text="possible IDOR on /invoices", confidence=0.55,
            evidence=["finding:abc"],
        )
        assert cmd_remember(args) == 0
        assert "visible in reconstructed memory" in capsys.readouterr().out

        journal = get_continuity_journal(continuity_db)
        store = get_memory_store(continuity_db)
        memory = ContinuityMemory(journal, store).reconstruct("ENG-1").memory
        assert len(memory.active_hypotheses) == 1
        entry = memory.active_hypotheses[0]
        assert entry["hypothesis"] == "possible IDOR on /invoices"
        assert entry["confidence"] == 0.55
        assert entry["evidence"] == ["finding:abc"]
        journal.close()

    def test_a_rejected_hypothesis_is_filed_as_rejected(self, continuity_db, capsys):
        from agent.continuity_memory import ContinuityMemory, get_memory_store
        from agent.continuity_repository import get_continuity_journal

        args = _ns(
            local=True, db=continuity_db, engagement_id="ENG-1",
            text="admin panel is exposed", status="rejected",
        )
        assert cmd_remember(args) == 0
        capsys.readouterr()
        journal = get_continuity_journal(continuity_db)
        memory = ContinuityMemory(journal, get_memory_store(continuity_db)).reconstruct(
            "ENG-1"
        ).memory
        assert memory.active_hypotheses == []
        assert memory.rejected_hypotheses[0]["hypothesis"] == "admin panel is exposed"
        journal.close()

    def test_an_endpoint_observation_updates_the_discovered_surface(self, continuity_db, capsys):
        from agent.continuity_memory import ContinuityMemory, get_memory_store
        from agent.continuity_repository import get_continuity_journal

        args = _ns(
            local=True, db=continuity_db, engagement_id="ENG-1",
            text="https://demo.test/reset", observation_kind="endpoint",
            source_tool="katana",
        )
        assert cmd_remember(args) == 0
        capsys.readouterr()
        journal = get_continuity_journal(continuity_db)
        memory = ContinuityMemory(journal, get_memory_store(continuity_db)).reconstruct(
            "ENG-1"
        ).memory
        assert "https://demo.test/reset" in memory.discovered_endpoints
        journal.close()

    def test_findings_cannot_be_declared_from_the_cli(self, continuity_db, capsys):
        args = _ns(
            local=True, db=continuity_db, engagement_id="ENG-1",
            text="definitely SQL injection", observation_kind="finding",
        )
        assert cmd_remember(args) == 2
        out = capsys.readouterr().out
        assert "recorded by tools and verifier contracts" in out

    def test_confidence_out_of_range_is_refused(self, continuity_db, capsys):
        args = _ns(
            local=True, db=continuity_db, engagement_id="ENG-1",
            text="maybe", confidence=1.5,
        )
        assert cmd_remember(args) == 2
        assert "between 0 and 1" in capsys.readouterr().out

    def test_empty_text_is_refused(self, continuity_db, capsys):
        assert cmd_remember(_ns(local=True, db=continuity_db, engagement_id="ENG-1", text=" ")) == 2
        assert "text to remember is required" in capsys.readouterr().out

    def test_a_repeated_hypothesis_updates_instead_of_duplicating(self, continuity_db, capsys):
        from agent.continuity_memory import ContinuityMemory, get_memory_store
        from agent.continuity_repository import get_continuity_journal

        args = _ns(local=True, db=continuity_db, engagement_id="ENG-1", text="same idea")
        assert cmd_remember(args) == 0
        assert cmd_remember(args) == 0
        capsys.readouterr()
        journal = get_continuity_journal(continuity_db)
        memory = ContinuityMemory(journal, get_memory_store(continuity_db)).reconstruct(
            "ENG-1"
        ).memory
        assert len(memory.active_hypotheses) == 1
        journal.close()


class TestMemoryGc:
    def test_reports_state_and_plans_without_deleting(self, continuity_db, capsys):
        assert cmd_remember(
            _ns(local=True, db=continuity_db, engagement_id="ENG-1", text="a hypothesis")
        ) == 0
        capsys.readouterr()
        assert cmd_memory_gc(_ns(local=True, db=continuity_db, engagement_id=["ENG-1"])) == 0
        out = capsys.readouterr().out
        assert "Journal    : 1 event(s), last sequence 1" in out
        assert "Collectable: 0" in out
        assert "retention" in out.lower() or "journal" in out.lower()

    def test_json_states_the_report_is_read_only(self, continuity_db, capsys):
        assert cmd_memory_gc(
            _ns(local=True, db=continuity_db, engagement_id=["ENG-1"], json=True)
        ) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["read_only"] is True
        assert payload["apply"] is False
        assert payload["incomplete"] is False
        assert payload["engagements"][0]["candidates"] == []
        assert payload["engagements"][0]["journal_readable"] is True
        assert payload["engagements"][0]["empty"] is True
        assert payload["engagements"][0]["reconstruction_incomplete"] is False

    def test_apply_requires_explicit_confirmation(self, continuity_db, capsys):
        assert cmd_memory_gc(
            _ns(local=True, db=continuity_db, engagement_id=["ENG-1"], apply=True)
        ) == 2
        out = capsys.readouterr().out
        assert "--confirm" in out
        assert "never deleted" in out

    def test_confirmed_apply_prunes_only_superseded_snapshots(self, continuity_db, capsys):
        from tests.test_memory_cold_reader import ENGAGEMENT
        from tests.test_memory_retention import (
            journal_events,
            seed_snapshots,
            snapshots_in,
        )

        seed_snapshots(continuity_db, count=5)
        before = snapshots_in(continuity_db)
        events_before = journal_events(continuity_db)

        assert cmd_memory_gc(
            _ns(
                local=True,
                db=continuity_db,
                engagement_id=[ENGAGEMENT],
                apply=True,
                confirm=True,
            )
        ) == 0
        out = capsys.readouterr().out
        assert "Pruned" in out
        after = snapshots_in(continuity_db)
        assert len(after) < len(before)
        assert after[0] == before[0]
        assert journal_events(continuity_db) == events_before

    def test_unconfirmed_apply_never_reaches_the_retention_service(
        self, continuity_db, monkeypatch, capsys
    ):
        from agent.memory_retention import MemoryRetention

        def _boom(self, *_args, **_kwargs):
            raise AssertionError("unconfirmed --apply must not delete anything")

        monkeypatch.setattr(MemoryRetention, "apply", _boom)
        assert cmd_memory_gc(
            _ns(local=True, db=continuity_db, engagement_id=["ENG-1"], apply=True)
        ) == 2

    def test_an_engagement_requires_at_least_one_id(self, continuity_db, capsys):
        assert cmd_memory_gc(_ns(local=True, db=continuity_db, engagement_id=[])) == 2
        assert "at least one engagement id" in capsys.readouterr().out

    def test_an_empty_journal_is_empty_not_partial(self, continuity_db, capsys):
        # A brand-new engagement has no memory yet; that is empty, not a
        # partial inspection, and it must not look like a failed read.
        assert cmd_memory_gc(
            _ns(local=True, db=continuity_db, engagement_id=["ENG-EMPTY"])
        ) == 0
        out = capsys.readouterr().out
        assert "no events yet" in out
        assert "Inspection : empty — no memory recorded" in out
        assert "INCOMPLETE" not in out
        assert "UNAVAILABLE" not in out

    def test_an_unreadable_journal_exits_non_zero(self, continuity_db, monkeypatch, capsys):
        from cli.cmd import memory_gc as memory_gc_module

        class BrokenJournal:
            backend = "sqlite"

            def count(self, _engagement_id):
                raise RuntimeError("journal corrupt")

            def last_sequence(self, _engagement_id):
                raise RuntimeError("journal corrupt")

        class EmptyStore:
            def load(self, _engagement_id):
                return None

        class EmptySnapshots:
            def latest(self, _engagement_id):
                return None

        monkeypatch.setattr(
            memory_gc_module, "_stores",
            lambda _args: (BrokenJournal(), EmptyStore(), EmptySnapshots()),
        )
        assert cmd_memory_gc(
            _ns(local=True, db=continuity_db, engagement_id=["ENG-1"])
        ) == 1
        out = capsys.readouterr().out
        assert "UNAVAILABLE" in out
        assert "journal corrupt" in out

    def test_every_reported_memory_list_exists_on_the_memory_model(self):
        from agent.continuity_memory import EngagementMemory
        from cli.cmd.memory_gc import MEMORY_LISTS

        names = set(vars(EngagementMemory(engagement_id="ENG")).keys())
        missing = [name for name in MEMORY_LISTS if name not in names]
        assert missing == [], f"MEMORY_LISTS names that EngagementMemory lacks: {missing}"


class TestRegistration:
    def test_every_new_command_is_parsed_by_the_main_parser(self):
        parser = build_parser()
        cases = {
            "scope": ["scope"],
            "surface": ["surface", "ENG-1"],
            "recon": ["recon", "example.com"],
            "chain": ["chain", "ENG-1"],
            "diff": ["diff", "ENG-1", "ENG-2"],
            "triage": ["triage", "ENG-1"],
            "remember": ["remember", "ENG-1", "text"],
            "memory-gc": ["memory-gc", "ENG-1"],
        }
        for command, argv in cases.items():
            assert parser.parse_args(argv).command == command

    def test_read_bounds_reject_zero_and_negative_values(self):
        parser = build_parser()
        for command in ("surface", "chain", "triage"):
            for bad in ("0", "-1"):
                with pytest.raises(SystemExit):
                    parser.parse_args([command, "ENG-1", "--limit", bad])

    def test_remember_refuses_to_parse_a_finding_observation(self):
        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(
                ["remember", "ENG-1", "text", "--observation-kind", "finding"]
            )

    def test_documented_command_count_matches_the_dispatch_table(self):
        import importlib

        cli_main = importlib.import_module("cli.main")
        commands = set(cli_main.build_parser()._subparsers._group_actions[0].choices)
        # The CLI surface is documented in docs/cli.md and the Phase 4 tracker.
        assert len(commands) == 22
        assert {"scope", "surface", "recon", "chain", "diff", "triage",
                "remember", "memory-gc", "timeline", "spec"} <= commands
