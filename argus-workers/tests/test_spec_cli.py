"""``argus spec`` CLI surface: list, show, stats and recall against a local store.

The commands are driven through ``cli.main.main`` with real argv, so the test
covers the parser wiring (subcommand dispatch, ``--json``, positive limits) and
not just the handler functions. Reads are tenant-scoped, so each command names a
real engagement whose tenant owns the seeded record.
"""

from __future__ import annotations

import json
import sys

import pytest

from cli.main import main as cli_main
from spec.learner import OutcomeSubmission
from spec.models import EnvironmentProfile
from spec.service import SpecService
from spec.store import _SQLiteSpecStore, reset_spec_store
from tests import spec_authority_support as support
from tools.verification.contracts import contracts

TENANT = "00000000-0000-0000-0000-00000000d001"


@pytest.fixture()
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "spec-cli.db")
    # The CLI builds its store from get_spec_store(), which in local mode reads
    # ARGUS_SPEC_DB; point it at this test's file.
    monkeypatch.setenv("ARGUS_SPEC_DB", path)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    yield path
    reset_spec_store()


@pytest.fixture(autouse=True)
def _authority(monkeypatch):
    """Serve test-registered verification rows; unknown ids fail closed."""
    support.install(monkeypatch)
    yield
    support.clear()


@pytest.fixture()
def engagement(db_path) -> str:
    from database.sqlite_backend import SQLiteEngagementRepo

    return str(
        SQLiteEngagementRepo(db_path).create(
            {"org_id": TENANT, "target": "https://cli.example.com", "status": "running"}
        )["id"]
    )


@pytest.fixture()
def seeded(db_path, engagement):
    store = _SQLiteSpecStore(db_path)
    service = SpecService(store)
    contract = contracts()[0]
    decision = support.learn(
        service,
        OutcomeSubmission(
            engagement_id=engagement,
            action_id="cli-1",
            category="misconfiguration",
            objective="exposed debug endpoint reveals stack traces",
            tool="httpx",
            tool_sequence=["httpx"],
            environment=EnvironmentProfile(platform="linux"),
            proof_status="reproduced",
            verification_contract_id=contract.contract_id,
            verification_contract_version=contract.version,
            verifier_id=contract.verifier_id,
            verifier_version=contract.verifier_version,
            verification_timestamp="2026-12-01T00:00:00+00:00",
            real_http=True,
            evidence_refs=["evidence/cli/proof.json"],
            verification_result="CONFIRMED",
            independently_verified=True,
        ),
        tenant_id=TENANT,
    )
    service.stop()
    return decision.record.experience_id


def run_cli(monkeypatch, capsys, *argv: str) -> tuple[int, str]:
    monkeypatch.setattr(sys, "argv", ["argus", *argv])
    code = cli_main()
    out = capsys.readouterr().out
    return code, out


def test_spec_list_and_json(monkeypatch, capsys, seeded, engagement):
    code, out = run_cli(
        monkeypatch, capsys, "spec", "list", "--engagement-id", engagement, "--local"
    )
    assert code == 0
    assert seeded in out

    code, out = run_cli(
        monkeypatch, capsys, "spec", "list", "--json", "--engagement-id", engagement, "--local"
    )
    assert code == 0
    rows = json.loads(out)
    assert rows and rows[0]["experience_id"] == seeded


def test_spec_show(monkeypatch, capsys, seeded, engagement):
    code, out = run_cli(
        monkeypatch, capsys, "spec", "show", seeded, "--engagement-id", engagement, "--local"
    )
    assert code == 0
    assert "Independently verified: yes" in out
    assert "evidence/cli/proof.json" in out

    code, out = run_cli(
        monkeypatch, capsys, "spec", "show", "missing", "--engagement-id", engagement, "--local"
    )
    assert code == 1


def test_spec_stats(monkeypatch, capsys, seeded, engagement):
    code, out = run_cli(
        monkeypatch, capsys, "spec", "stats", "--json", "--engagement-id", engagement, "--local"
    )
    assert code == 0
    stats = json.loads(out)
    assert stats["total"] == 1
    assert stats["reusable"] == 1


def test_spec_recall(monkeypatch, capsys, seeded, engagement):
    code, out = run_cli(
        monkeypatch,
        capsys,
        "spec", "recall", "exposed debug endpoint",
        "--category", "misconfiguration",
        "--engagement-id", engagement,
        "--local",
    )
    assert code == 0
    assert "<spec_recall>" in out


def test_reads_are_refused_without_a_tenant(monkeypatch, capsys, tmp_path):
    """No tenant context is an error, never a global read.

    An empty catalogue has no tenant to infer, and no engagement was named, so
    the command must refuse instead of listing everything.
    """
    monkeypatch.setenv("ARGUS_SPEC_DB", str(tmp_path / "empty.db"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    reset_spec_store()
    with pytest.raises(SystemExit):
        run_cli(monkeypatch, capsys, "spec", "list", "--local")
    reset_spec_store()


def test_spec_list_rejects_non_positive_limit(monkeypatch, capsys, seeded, engagement):
    with pytest.raises(SystemExit):
        run_cli(
            monkeypatch, capsys,
            "spec", "list", "--limit", "0", "--engagement-id", engagement, "--local",
        )
