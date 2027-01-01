"""W1.4 trust-chain proof on a controlled fixture target.

Exit condition of Stage 1: one authenticated two-identity assessment preserves
every execution, finding, and proof under one engagement, and a browser proof
appears in the Python verification store. Fail-closed cases are tested too: an
unbound call, an out-of-scope call, and a missing proof.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest
import requests

WORKERS = Path(__file__).resolve().parent.parent
if str(WORKERS) not in sys.path:
    sys.path.insert(0, str(WORKERS))

from agent.auth_context import AuthContext  # noqa: E402
from agent.auth_sessions import (  # noqa: E402
    clear_engagement_sessions,
    get_engagement_sessions,
    persist_auth_context,
)
from agent.tools.login_tool import run_login  # noqa: E402
from tests.tool_verification_support import fixture_url  # noqa: E402
from tools.scope_validator import (  # noqa: E402
    authorize_target,
    clear_process_scope,
    set_process_scope,
)
from tools.verification.browser_submission import (  # noqa: E402
    persist_browser_proof,
)


@pytest.fixture(autouse=True)
def _clean_chain_state(monkeypatch, tmp_path):
    from agent import auth_env

    db = tmp_path / "assessments.db"
    for name in ("ARGUS_SPEC_DB", "ARGUS_CONTINUITY_DB", "ARGUS_LOCAL_DB", "ARGUS_RUN_DB"):
        monkeypatch.setenv(name, str(db))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_ALLOW_INTERNAL_TARGETS", "1")
    monkeypatch.delenv("ARGUS_ALLOW_UNSCOPED", raising=False)
    auth_env.clear()
    clear_engagement_sessions()
    clear_process_scope()
    yield
    auth_env.clear()
    clear_engagement_sessions()
    clear_process_scope()


def _login_two_identities(target: str, engagement_id: str) -> dict[str, AuthContext]:
    """Log in as Alice and Bob; persist each under its own identity."""
    identities: dict[str, AuthContext] = {}
    for email, password in (
        ("alice@test.com", "alice-pw-123"),
        ("bob@test.com", "bob-pw-123"),
    ):
        session = requests.Session()
        result, ctx = run_login(
            target=target,
            http_session=session,
            email=email,
            password=password,
        )
        assert ctx is not None and ctx.is_authenticated(), result
        persist_auth_context(engagement_id, ctx, identity=email)
        identities[email] = ctx
    return identities


def _run_launcher_captured(target: str, engagement_id: str, creds: dict[str, str], capsys):
    import tools.run_agent_tool as runner

    original = sys.argv
    sys.argv = [
        "run_agent_tool.py",
        "web_scanner",
        "--target",
        target,
        "--engagement-id",
        engagement_id,
        "--extra",
        json.dumps({"email": creds["email"], "password": creds["password"]}),
    ]
    try:
        with pytest.raises(SystemExit) as exit_info:
            runner.main()
    finally:
        sys.argv = original
    assert exit_info.value.code == 0
    out = capsys.readouterr().out
    return json.loads(out[out.index("{") :])


def _findings_for(engagement_id: str) -> list[dict]:
    from tools import run_engagement

    conn = sqlite3.connect(str(run_engagement.default_db_path()))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT * FROM findings WHERE engagement_id = ?", (engagement_id,)
        ).fetchall()
    finally:
        conn.close()
    return [dict(row) for row in rows]


def _bola_contract():
    from tools.verification.contracts import contract_by_id

    contract = contract_by_id("bola-object-access")
    assert contract is not None
    return contract


def _proof_payload(contract, engagement_id: str, finding_id: str, target: str) -> dict:
    return {
        "engagement_id": engagement_id,
        "finding_id": finding_id,
        "finding_type": "bola",
        "target": f"{target}/api/data/1",
        "contract_id": contract.contract_id,
        "contract_version": contract.version,
        "verifier_id": contract.verifier_id,
        "verifier_version": contract.verifier_version,
        "verifier": contract.verifier_id,
        "proof_status": "reproduced",
        "passed": True,
        "real_http": True,
        "summary": "accessor received the owner's object",
        "verified_at": "2026-01-01T00:00:00+00:00",
        "identity": [
            {"role": "owner", "username": "bob"},
            {"role": "accessor", "username": "alice"},
        ],
        "evidence": {
            "evidence_refs": ["evidence/bola/owner-object.json"],
            "control_refs": ["second-identity:owner denied"],
            "artifacts": [
                {"path": "evidence/bola/owner-object.json", "type": "response"}
            ],
        },
    }


def test_two_identities_scan_findings_and_evidence_share_one_engagement(capsys, monkeypatch):
    """Two identities authenticate and one scoped scan lands in one engagement."""
    from tools import run_engagement

    target = fixture_url("trust-chain")
    engagement_id = run_engagement.create_engagement(target)

    identities = _login_two_identities(target, engagement_id)
    alice, bob = identities["alice@test.com"], identities["bob@test.com"]
    assert alice.cookie_string != bob.cookie_string
    assert alice.is_authenticated() and bob.is_authenticated()

    store = get_engagement_sessions(engagement_id)
    assert store.identities(engagement_id) == ["alice@test.com", "bob@test.com"]

    # A scoped scan: the engagement scope authorizes exactly the fixture origin.
    set_process_scope(engagement_id, "allowlist", [target])
    payload = _run_launcher_captured(
        target,
        engagement_id,
        {"email": "alice@test.com", "password": "alice-pw-123"},
        capsys,
    )
    assert payload["success"] is True
    attachment = payload["engagement_attachment"]
    assert attachment is not None
    evidence_file = Path(attachment["evidence_file"])
    assert evidence_file.is_file()
    stored_evidence = json.loads(evidence_file.read_text(encoding="utf-8"))
    assert stored_evidence["engagement_id"] == engagement_id
    assert hashlib.sha256(evidence_file.read_bytes()).hexdigest()

    findings = _findings_for(engagement_id)
    assert findings, "the scan must persist its findings under the engagement"
    bola = [row for row in findings if row["type"] == "BOLA"]
    assert bola, [row["type"] for row in findings]
    evidence = json.loads(bola[0]["evidence"])
    assert evidence["evidence_file"] == str(evidence_file)
    assert "bob" in evidence["object_owner"]
    assert "alice" in evidence["own_identity"]

    # Fail-closed: an out-of-scope target is refused for this engagement.
    outside = authorize_target("https://out-of-scope.invalid/api/data/1", engagement_id)
    assert outside.authorized is False


def test_missing_proof_never_creates_a_verified_claim():
    """A bare passed:true without contract/identity/evidence is refused."""
    contract = _bola_contract()
    payload = _proof_payload(contract, "ENG-chain", "finding-1", "https://example.com")
    payload["passed"] = True
    payload["identity"] = []
    payload["evidence"] = {"evidence_refs": [], "control_refs": [], "artifacts": []}

    result = persist_browser_proof(payload)

    assert result["persisted"] is False
    assert result["verification_result_id"] == ""


def test_unbound_scan_is_refused_before_running(monkeypatch, capsys):
    from tools import run_agent_tool as runner

    monkeypatch.delenv("ARGUS_ENGAGEMENT_ID", raising=False)
    original = sys.argv
    sys.argv = [
        "run_agent_tool.py",
        "web_scanner",
        "--target",
        "https://example.test",
    ]
    try:
        with pytest.raises(SystemExit) as exit_info:
            runner.main()
    finally:
        sys.argv = original
    assert exit_info.value.code == 2
    captured = capsys.readouterr()
    assert "without an engagement id" in captured.err


@pytest.fixture(scope="module")
def pg_database(pg_dsn):
    from database.migrations.runner import run_migrations
    from tests.continuity_support import active_dsn

    with active_dsn(pg_dsn):
        run_migrations()
        yield pg_dsn


def test_browser_proof_reaches_python_verification_store_for_the_finding(
    pg_database, capsys, monkeypatch
):
    """A browser proof for the persisted finding writes one verification row."""
    from database.repositories.verification_repository import VerificationRepository
    from security_coverage.engine import (
        CoverageEvidence,
        FindingRecord,
        VerificationRecord,
    )
    from tests.security_coverage_support import service
    from tools import run_engagement

    target = fixture_url("trust-chain")
    engagement_id = run_engagement.create_engagement(target)
    _login_two_identities(target, engagement_id)
    set_process_scope(engagement_id, "allowlist", [target])
    _run_launcher_captured(
        target,
        engagement_id,
        {"email": "alice@test.com", "password": "alice-pw-123"},
        capsys,
    )
    bola = [row for row in _findings_for(engagement_id) if row["type"] == "BOLA"]
    assert bola
    finding_id = bola[0]["id"]

    # The verification ledger is Postgres-backed; leave local mode for it.
    monkeypatch.delenv("ARGUS_LOCAL_MODE", raising=False)
    monkeypatch.setenv("DATABASE_URL", pg_database)

    contract = _bola_contract()
    result = persist_browser_proof(
        _proof_payload(contract, engagement_id, finding_id, target),
        repo=VerificationRepository(),
    )
    assert result["persisted"] is True
    assert result["verification_result_id"]

    stored = VerificationRepository().latest_for_finding(engagement_id, finding_id)
    assert stored is not None
    assert stored["proof_status"] == "reproduced"
    assert stored["contract_id"] == contract.contract_id
    assert stored["verifier_id"] == contract.verifier_id
    assert stored["evidence_refs"] == ["evidence/bola/owner-object.json"]

    # Coverage reports only the verified item as verified.
    evidence = CoverageEvidence(
        engagement_id=engagement_id,
        target=target,
        target_kinds=("web",),
        findings=(
            FindingRecord(
                id=finding_id,
                finding_type="BOLA",
                source_tool="web_scanner",
                endpoint=f"{target}/api/data/1",
                evidence_present=True,
            ),
        ),
        verifications=(
            VerificationRecord(
                finding_id=finding_id,
                contract_id=contract.contract_id,
                contract_version=contract.version,
                proof_status="reproduced",
                evidence_refs=("evidence/bola/owner-object.json",),
            ),
        ),
    )
    coverage = service().evaluate(evidence)
    verified = [record for record in coverage.records if record.verified]
    assert len(verified) == 1
    assert verified[0].objective_id == "API.AUTHZ.BROKEN_OBJECT_LEVEL_AUTHORIZATION"
