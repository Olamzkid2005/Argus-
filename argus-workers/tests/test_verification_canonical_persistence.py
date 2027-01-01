"""Workstream 2 — one canonical verification persistence contract.

The CLI/MCP wrapper (`run_finding_verifier.py`) used to call the legacy
per-type verifiers directly, so its verdicts were never written to
``verification_results`` and could not be used as proof by SPEC or the
assessment store. Every entry point now goes through
``tools.finding_verifier.verify_finding`` (or shares its ``_finalize_outcome``
persistence path), and a persistence failure is surfaced instead of being
presented as durable proof.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tools.finding_verifier import verify_finding, verify_sqli
from tools.verification.proof_status import ProofStatus

WRAPPER_PATH = Path(__file__).resolve().parents[1] / "tools" / "scripts" / "run_finding_verifier.py"


def _load_wrapper():
    spec = importlib.util.spec_from_file_location("run_finding_verifier_test", WRAPPER_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _outcome(
    *,
    reproduced,
    completed=True,
    supported=True,
    blocked=False,
    inconclusive=False,
    contract_id="sql-injection-differential-response",
    reason="ok",
    error=None,
    blocked_reason="",
):
    return {
        "reproduced": reproduced,
        "supported": supported,
        "completed": completed,
        "blocked": blocked,
        "inconclusive": inconclusive,
        "reason": reason,
        "evidence": {"contract_id": contract_id, "real_http": True},
        "evidence_refs": [],
        "control_refs": ["control:same-request-benign-value"] if reproduced else [],
        "error": error,
        "blocked_reason": blocked_reason,
        "contract_id": contract_id,
        "contract_version": "1.0.0",
        "verifier_id": "finding_verifier.sqli_differential",
        "verifier_version": "1.0.0",
    }


@pytest.fixture
def local_store(tmp_path, monkeypatch):
    """An isolated SQLite store in local mode, with one owning engagement."""
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    db = tmp_path / "assessments.db"
    monkeypatch.setenv("ARGUS_SPEC_DB", str(db))
    monkeypatch.setenv("ARGUS_RUN_DB", str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    for legacy in ("ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB"):
        monkeypatch.delenv(legacy, raising=False)

    from tools.run_engagement import ensure_engagement

    ensure_engagement("ENG-canon-1", "https://app.example.test", org_id="tenant-a", db_path=db)
    ensure_engagement("ENG-canon-2", "https://other.example.test", org_id="tenant-b", db_path=db)
    return db


@pytest.fixture
def fake_evidence(monkeypatch):
    """Deterministic captured evidence without writing artifacts to disk."""
    monkeypatch.setattr(
        "tools.verification.evidence_collector.VerificationEvidenceCollector.collect",
        lambda self, finding, outcome: {
            "finding_id": str(finding.get("id") or ""),
            "artifacts": [{"path": "/tmp/verification-proof.json", "type": "response"}],
            "real_http": True,
        },
    )


def _repo():
    from database.repositories.verification_repository import VerificationRepository

    return VerificationRepository()


def _finding(finding_id="f-1"):
    return {
        "id": finding_id,
        "type": "sql-injection",
        "endpoint": "https://app.example.test/search?q=1",
        "evidence": {"payload": "' OR 1=1--"},
    }


@pytest.mark.asyncio
class TestDirectAndLegacyEntryPoints:
    async def test_verify_finding_persists_reproduced_result(self, local_store, fake_evidence, monkeypatch):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        result = await verify_finding(_finding(), engagement_id="ENG-canon-1")
        payload = result["verification"]
        assert payload["verified"] is True
        assert payload["persisted"] is True
        assert payload["verification_result_id"]
        assert payload["contract_id"] == "sql-injection-differential-response"

        row = _repo().load_by_id(payload["verification_result_id"])
        assert row is not None
        assert row["engagement_id"] == "ENG-canon-1"
        assert row["finding_id"] == "f-1"
        assert row["proof_status"] == ProofStatus.REPRODUCED.value
        assert row["reproduced"] in (True, 1)
        assert row["contract_id"] == payload["contract_id"]

        # The persisted row is bound to the engagement's authoritative tenant.
        from spec.tenancy import resolve_engagement_tenant

        assert resolve_engagement_tenant("ENG-canon-1") == "tenant-a"

    @pytest.mark.parametrize(
        "reproduced, inconclusive, completed, expected",
        [
            (False, False, True, ProofStatus.NOT_REPRODUCED.value),
            (None, True, False, ProofStatus.INCONCLUSIVE.value),
        ],
    )
    async def test_failed_and_inconclusive_outcomes_are_persisted(
        self,
        local_store,
        fake_evidence,
        monkeypatch,
        reproduced,
        inconclusive,
        completed,
        expected,
    ):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(
                reproduced=reproduced,
                inconclusive=inconclusive,
                completed=completed,
                reason="no reproduction",
            )

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        result = await verify_finding(_finding("f-fail"), engagement_id="ENG-canon-1")
        payload = result["verification"]
        assert payload["verified"] is False
        assert payload["proof_status"] == expected
        assert payload["persisted"] is True
        row = _repo().load_by_id(payload["verification_result_id"])
        assert row is not None
        assert row["proof_status"] == expected
        assert row["finding_id"] == "f-fail"

    async def test_legacy_wrapper_uses_the_persisting_path(self, local_store, fake_evidence, monkeypatch):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        payload = await verify_sqli(
            "https://app.example.test/search?q=1", "' OR 1=1--", engagement_id="ENG-canon-1"
        )
        assert payload["verified"] is True
        assert payload["persisted"] is True
        assert payload["verification_result_id"]
        row = _repo().load_by_id(payload["verification_result_id"])
        assert row is not None
        assert row["engagement_id"] == "ENG-canon-1"

    async def test_duplicate_retry_reuses_one_persisted_row(self, local_store, fake_evidence, monkeypatch):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        first = await verify_finding(_finding("f-dup"), engagement_id="ENG-canon-1")
        second = await verify_finding(_finding("f-dup"), engagement_id="ENG-canon-1")
        first_id = first["verification"]["verification_result_id"]
        second_id = second["verification"]["verification_result_id"]
        assert first_id and first_id == second_id
        rows = _repo().load_for_finding("ENG-canon-1", "f-dup")
        assert len(rows) == 1

    async def test_persisted_row_is_valid_proof_and_missing_row_is_not(
        self, local_store, fake_evidence, monkeypatch
    ):
        from spec.verification_authority import validate_record

        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        result = await verify_finding(_finding("f-proof"), engagement_id="ENG-canon-1")
        payload = result["verification"]
        row = _repo().load_by_id(payload["verification_result_id"])
        assert row is not None
        error = validate_record(
            row,
            engagement_id="ENG-canon-1",
            proof_status=payload["proof_status"],
            contract_id=payload["contract_id"],
            contract_version=payload["contract_version"],
            verifier_id=payload["verifier_id"],
            verifier_version=payload["verifier_version"],
            evidence_refs=payload["evidence_refs"],
            verification_timestamp=payload["verification_timestamp"],
        )
        assert error is None

        # Without a persisted row, the same payload cannot satisfy the authority.
        assert validate_record(
            {},
            engagement_id="ENG-canon-1",
            proof_status=payload["proof_status"],
            contract_id=payload["contract_id"],
            contract_version=payload["contract_version"],
            verifier_id=payload["verifier_id"],
            verifier_version=payload["verifier_version"],
            evidence_refs=payload["evidence_refs"],
            verification_timestamp=payload["verification_timestamp"],
        )

    async def test_engagement_isolation_keeps_results_under_their_engagement(
        self, local_store, fake_evidence, monkeypatch
    ):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)

        first = await verify_finding(_finding("f-shared"), engagement_id="ENG-canon-1")
        second = await verify_finding(_finding("f-shared"), engagement_id="ENG-canon-2")
        assert first["verification"]["verification_result_id"] != second["verification"]["verification_result_id"]
        assert _repo().load_for_finding("ENG-canon-1", "f-shared")[0]["engagement_id"] == "ENG-canon-1"
        assert _repo().load_for_finding("ENG-canon-2", "f-shared")[0]["engagement_id"] == "ENG-canon-2"

        from spec.tenancy import resolve_engagement_tenant

        assert resolve_engagement_tenant("ENG-canon-1") == "tenant-a"
        assert resolve_engagement_tenant("ENG-canon-2") == "tenant-b"


@pytest.mark.asyncio
class TestPersistenceFailureIsSurfaced:
    async def test_repository_failure_is_reported_not_treated_as_proof(
        self, local_store, fake_evidence, monkeypatch
    ):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        class BrokenRepo:
            def __init__(self, connection=None):
                pass

            def record(self, **kwargs):
                return None

            def close(self):
                pass

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        monkeypatch.setattr(
            "database.repositories.verification_repository.VerificationRepository",
            BrokenRepo,
        )

        result = await verify_finding(_finding("f-unpersisted"), engagement_id="ENG-canon-1")
        payload = result["verification"]
        assert payload["persisted"] is False
        assert payload["verification_result_id"] == ""
        assert payload.get("persistence_error")

    async def test_repository_exception_is_reported(
        self, local_store, fake_evidence, monkeypatch
    ):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        class RaisingRepo:
            def __init__(self, connection=None):
                pass

            def record(self, **kwargs):
                raise RuntimeError("database offline")

            def close(self):
                pass

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        monkeypatch.setattr(
            "database.repositories.verification_repository.VerificationRepository",
            RaisingRepo,
        )

        result = await verify_finding(_finding("f-raise"), engagement_id="ENG-canon-1")
        payload = result["verification"]
        assert payload["persisted"] is False
        assert "database offline" in payload.get("persistence_error", "")


@pytest.mark.asyncio
class TestCliWrapper:
    async def test_wrapper_persists_via_canonical_verifier(self, local_store, fake_evidence, monkeypatch):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        wrapper = _load_wrapper()

        result = await wrapper._run_verification(
            finding_type="sqli",
            target="https://app.example.test",
            endpoint="https://app.example.test/search?q=1",
            payload="' OR 1=1--",
            engagement_id="ENG-canon-1",
            finding_id="f-cli-1",
        )
        assert result["verified"] is True
        assert result["persisted"] is True
        assert result["verification_result_id"]
        assert result["contract_id"] == "sql-injection-differential-response"
        row = _repo().load_by_id(result["verification_result_id"])
        assert row is not None
        assert row["finding_id"] == "f-cli-1"
        assert row["engagement_id"] == "ENG-canon-1"

    async def test_wrapper_accepts_aliases_and_rejects_bad_requests(self, local_store):
        wrapper = _load_wrapper()
        assert wrapper._canonical_finding_type("open_redirect") == "open-redirect"
        assert wrapper._canonical_finding_type("sql_injection") == "sql-injection"
        assert wrapper._canonical_finding_type("cross-site-scripting") == "xss"
        # Aliases come from the shared catalogue, not a local table.
        assert wrapper._canonical_finding_type("lfi") == "lfi"
        assert wrapper._canonical_finding_type("local-file-inclusion") == "lfi"
        assert wrapper._canonical_finding_type("csrf_token") == "csrf"
        assert wrapper._canonical_finding_type("jwt") == "jwt"
        assert wrapper._canonical_finding_type("jwt-key-confusion") == "jwt-key-confusion"

        unknown = await wrapper._run_verification(
            finding_type="bogus", target="https://app.example.test", endpoint="", payload="", engagement_id="ENG-canon-1"
        )
        assert unknown["verified"] is None
        assert unknown["state"] == "execution_failed"
        assert unknown["persisted"] is False
        assert "No verifier" in unknown["reason"]

        bad_endpoint = await wrapper._run_verification(
            finding_type="sqli", target="ftp://app.example.test", endpoint="", payload="", engagement_id="ENG-canon-1"
        )
        assert bad_endpoint["verified"] is None
        assert bad_endpoint["state"] == "malformed"
        assert bad_endpoint["persisted"] is False
        assert "Invalid or missing HTTP(S) endpoint" in bad_endpoint["reason"]
        assert _repo().load_for_engagement("ENG-canon-1") == []

    def test_main_prints_structured_output_and_honors_exit_codes(
        self, local_store, fake_evidence, monkeypatch, capsys
    ):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "run_finding_verifier.py",
                "--target",
                "https://app.example.test",
                "--finding-type",
                "sqli",
                "--endpoint",
                "https://app.example.test/search?q=1",
                "--payload",
                "' OR 1=1--",
                "--engagement-id",
                "ENG-canon-1",
                "--finding-id",
                "f-cli-main",
            ],
        )
        wrapper = _load_wrapper()
        with pytest.raises(SystemExit) as exc:
            wrapper.main()
        assert exc.value.code == 0
        output = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert output["success"] is True
        assert output["persisted"] is True
        assert output["verification_result_id"]
        assert output["data"]["verified"] is True
        assert output["data"]["engagement_id"] == "ENG-canon-1"

        # A failed verification persists its row but exits non-zero.
        async def fake_failed(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=False, reason="no markers")

        monkeypatch.setattr("tools.finding_verifier._run", fake_failed)
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "run_finding_verifier.py",
                "--target",
                "https://app.example.test",
                "--finding-type",
                "sqli",
                "--engagement-id",
                "ENG-canon-1",
                "--finding-id",
                "f-cli-failed",
            ],
        )
        with pytest.raises(SystemExit) as failed_exit:
            wrapper.main()
        assert failed_exit.value.code == 1
        failed_output = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert failed_output["success"] is False
        assert failed_output["persisted"] is True
        assert failed_output["proof_status"] == ProofStatus.NOT_REPRODUCED.value
        assert _repo().load_by_id(failed_output["verification_result_id"])["proof_status"] == "not_reproduced"

    def test_persistence_failure_makes_the_wrapper_output_unsuccessful(
        self, local_store, fake_evidence, monkeypatch, capsys
    ):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        class BrokenRepo:
            def __init__(self, connection=None):
                pass

            def record(self, **kwargs):
                return None

            def close(self):
                pass

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        monkeypatch.setattr(
            "database.repositories.verification_repository.VerificationRepository",
            BrokenRepo,
        )
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "run_finding_verifier.py",
                "--target",
                "https://app.example.test",
                "--finding-type",
                "sqli",
                "--engagement-id",
                "ENG-canon-1",
                "--finding-id",
                "find-canon-1",
            ],
        )
        wrapper = _load_wrapper()
        with pytest.raises(SystemExit) as exc:
            wrapper.main()
        assert exc.value.code == 1
        output = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert output["success"] is False
        assert output["persisted"] is False
        assert output["authoritative"] is False
        assert output["persistence_error"]

    def test_unbound_reproduced_result_is_a_failed_diagnostic(self, local_store, fake_evidence, monkeypatch, capsys):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "run_finding_verifier.py",
                "--target",
                "https://app.example.test",
                "--finding-type",
                "sqli",
                "--endpoint",
                "https://app.example.test/search?q=1",
                "--payload",
                "' OR 1=1--",
            ],
        )
        wrapper = _load_wrapper()
        with pytest.raises(SystemExit) as exc:
            wrapper.main()
        assert exc.value.code == 1
        output = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
        assert output["state"] == "verified"
        assert output["verified"] is True
        assert output["persisted"] is False
        assert output["verification_result_id"] == ""
        assert output["authoritative"] is False
        assert output["diagnostic"] is True
        assert output["success"] is False
        assert _repo().load_for_engagement("ENG-canon-1") == []

    async def test_engagement_without_finding_id_does_not_persist(self, local_store, fake_evidence, monkeypatch):
        async def fake_run(finding, endpoint, engagement_id, allowed_targets=None):
            return _outcome(reproduced=True)

        monkeypatch.setattr("tools.finding_verifier._run", fake_run)
        wrapper = _load_wrapper()
        result = await wrapper._run_verification(
            finding_type="sqli",
            target="https://app.example.test",
            endpoint="https://app.example.test/search?q=1",
            payload="' OR 1=1--",
            engagement_id="ENG-canon-1",
            finding_id="",
        )
        assert result["verified"] is True
        assert result["persisted"] is False
        assert result["verification_result_id"] == ""
        assert _repo().load_for_engagement("ENG-canon-1") == []

    def test_script_runs_standalone_for_an_unsupported_request(self, local_store, tmp_path):
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(tmp_path),
            "ARGUS_LOCAL_MODE": "1",
            "ARGUS_SPEC_DB": str(local_store),
            "ARGUS_RUN_DB": str(local_store),
            "ARGUS_DATA_DIR": str(tmp_path / "data"),
            "ARGUS_VERIFICATION_TEST_ENV": "1",
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(WRAPPER_PATH),
                "--target",
                "https://app.example.test",
                "--finding-type",
                "bogus",
                "--engagement-id",
                "ENG-canon-1",
            ],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        assert proc.returncode == 1, proc.stderr[-1000:]
        output = json.loads(proc.stdout.strip().splitlines()[-1])
        assert output["success"] is False
        assert output["verified"] is None
        assert output["state"] == "execution_failed"
        assert output["persisted"] is False
        assert "No verifier" in output["reason"]
