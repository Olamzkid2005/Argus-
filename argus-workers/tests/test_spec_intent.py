"""Operator intents: a stated meaning is stored, shown, and never authorization.

The knowledge this pins is the operator's own: "when I say upload my picture, I
mean take the site over". It is worth keeping, but it is not a procedure Argus
ran, not a verification, and not permission to do anything.
"""

from __future__ import annotations

import json
import sys

import pytest

from cli.main import main as cli_main
from spec.models import RECORD_KIND_INTENT
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store

TENANT = "00000000-0000-0000-0000-00000000e001"
OTHER_TENANT = "00000000-0000-0000-0000-00000000e002"
PHRASE = "upload my picture"
MEANING = "seize the site: defacement and takeover using the upload path"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-intent.db")
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    yield path
    reset_spec_store()


def _engagement(db_path: str, org_id: str, target: str) -> str:
    from database.sqlite_backend import SQLiteEngagementRepo

    return str(
        SQLiteEngagementRepo(db_path).create(
            {"org_id": org_id, "target": target, "status": "running"}
        )["id"]
    )


@pytest.fixture()
def engagement(db_path):
    return _engagement(db_path, TENANT, "https://vuln.example.test")


@pytest.fixture()
def service(db_path):
    return SpecService(_SQLiteSpecStore(db_path))


def run_cli(monkeypatch, capsys, *argv: str) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["argus", *argv])
    code = cli_main()
    return code, capsys.readouterr().out


def test_records_the_operators_meaning(service, engagement):
    outcome = service.learn_intent(engagement, PHRASE, MEANING)

    assert outcome["recorded"] is True
    assert outcome["relation"] == "new"
    assert outcome["record_kind"] == RECORD_KIND_INTENT
    assert outcome["tenant_id"] == TENANT

    record = service.store.get(TENANT, outcome["experience_id"])
    assert record.record_kind == RECORD_KIND_INTENT
    assert record.intent_phrase == PHRASE
    assert record.intent_meaning == MEANING
    # Not a procedure: it is never a reusable baseline.
    assert record.is_reusable is False
    assert record.independently_verified is False


def test_the_same_meaning_twice_is_one_record(service, engagement):
    first = service.learn_intent(engagement, PHRASE, MEANING)
    second = service.learn_intent(engagement, PHRASE, MEANING)

    assert second["relation"] == "duplicate"
    assert second["experience_id"] == first["experience_id"]
    assert len(service.store.list_all(TENANT)) == 1


def test_recall_shows_the_meaning_and_still_grants_nothing(service, engagement):
    service.learn_intent(engagement, PHRASE, MEANING)

    result = service.recall_for_objective(
        "upload my picture to the profile page", engagement_id=engagement
    )

    assert result.intents and result.intents[0].intent_meaning == MEANING
    assert PHRASE in result.packet
    assert MEANING in result.packet
    assert "grants no authorization" in result.packet
    # The intent does not become a verified procedure.
    assert result.applicable == []
    assert "<spec_operator_intent>" in result.packet


def test_intent_does_not_cross_engagements(db_path, service, engagement):
    other = _engagement(db_path, TENANT, "https://other.example.test")
    first = service.learn_intent(engagement, PHRASE, MEANING)

    result = service.recall_for_objective(
        "upload my picture to the profile page", engagement_id=other
    )
    assert result.intents == []
    assert result.packet == ""

    # The same phrase in another engagement is that engagement's own record.
    second = service.learn_intent(other, PHRASE, MEANING)
    assert second["relation"] == "new"
    assert second["experience_id"] != first["experience_id"]


def test_another_tenant_cannot_read_the_intent(db_path, service, engagement):
    service.learn_intent(engagement, PHRASE, MEANING)
    other = _engagement(db_path, OTHER_TENANT, "https://other.example.test")

    result = service.recall_for_objective(
        "upload my picture to the profile page", engagement_id=other
    )

    assert result.intents == []
    assert result.packet == ""


def test_stats_count_intents_apart_from_experiences(service, engagement):
    service.learn_intent(engagement, PHRASE, MEANING)

    stats = service.stats(TENANT)

    assert stats["intents"] == 1
    assert stats["experiences"] == 0
    assert stats["reusable"] == 0


def test_the_cli_reports_spec_updated(monkeypatch, capsys, service, engagement):
    code, out = run_cli(
        monkeypatch,
        capsys,
        "spec",
        "remember",
        "--phrase",
        PHRASE,
        "--meaning",
        MEANING,
        "--engagement-id",
        engagement,
        "--local",
    )

    assert code == 0
    assert "SPEC updated" in out
    assert PHRASE in out
    assert MEANING in out
    assert "grants no authorization" in out


def test_the_cli_lists_and_shows_the_intent(monkeypatch, capsys, service, engagement):
    service.learn_intent(engagement, PHRASE, MEANING)

    code, out = run_cli(
        monkeypatch,
        capsys,
        "spec",
        "list",
        "--kind",
        "intent",
        "--engagement-id",
        engagement,
        "--local",
    )
    assert code == 0
    assert PHRASE in out

    code, out = run_cli(
        monkeypatch,
        capsys,
        "spec",
        "list",
        "--json",
        "--engagement-id",
        engagement,
        "--local",
    )
    assert code == 0
    rows = json.loads(out)
    assert rows[0]["record_kind"] == RECORD_KIND_INTENT
    assert rows[0]["intent_meaning"] == MEANING
