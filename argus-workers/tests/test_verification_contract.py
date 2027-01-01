"""D1 + D2 regression: the verification contract and its input.

D1 — a verifier's verdict must survive normalisation, persistence and a reload.
At baseline the verification agent emitted only ``verification_status``, so the
row was written as ``PENDING`` and the proof was lost.

D2 — the verification agent verifies the findings it is handed. At baseline
nothing populated ``ctx._verification_input`` outside tests, so every production
invocation returned ``SUCCESS_EMPTY``. These tests cover the validated payload,
the real worker subprocess, and the orchestrator dispatch.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import uuid

import pytest

from orchestrator_pkg.persistence.finding_persistence_service import (
    FindingPersistenceService,
)
from tool_core.base import ToolContext
from tools.run_agent_tool import (
    MAX_VERIFICATION_FINDINGS,
    _normalize_verification_input,
)
from tools.verification.contracts import contract_by_id
from tools.verification.finding_promoter import promote_finding
from tools.verification.finding_status import ALLOWED_STATUSES, canonical_finding_status
from tools.verification.proof_status import evidence_with_proof
from tools.verification_agent import VerificationAgent


def _db_available() -> bool:
    url = os.getenv("DATABASE_URL", os.getenv("TEST_DATABASE_URL"))
    if not url:
        return False
    try:
        import psycopg2

        psycopg2.connect(url, connect_timeout=3)
        return True
    except Exception:
        return False


DB_AVAILABLE = _db_available()

SQLI_CONTRACT = contract_by_id("sql-injection-differential-response")


@pytest.fixture(autouse=True)
def _persisted_promotions(request, monkeypatch):
    from tests import spec_authority_support as support

    support.install(monkeypatch)
    support.wrap_promote_finding(monkeypatch, request.module)
    yield
    support.clear()

FINDING = {
    "id": "f-1",
    "type": "XSS",
    "severity": "HIGH",
    "endpoint": "http://lab.local/search?q=1",
    "evidence": {"payload": "<script>alert(1)</script>"},
}


# ── D1: the status contract ──────────────────────────────────────────────


def test_promotion_requires_a_reproduction_with_captured_proof():
    confirmed = promote_finding(
        dict(FINDING),
        0.95,
        True,
        evidence_refs=["evidence/f-1.png"],
        contract=SQLI_CONTRACT,
        real_http=True,
    )
    assert confirmed["status"] == "CONFIRMED"

    no_refs = promote_finding(dict(FINDING), 0.95, True, evidence_refs=[])
    assert no_refs["status"] != "CONFIRMED"

    not_reproduced = promote_finding(dict(FINDING), 0.95, False)
    assert not_reproduced["status"] != "CONFIRMED"

    unsupported = promote_finding(dict(FINDING), 0.95, True, supported=False)
    assert unsupported["status"] != "CONFIRMED"

    # A reproduction with no real-HTTP attestation is not a target
    # interaction, so it cannot confirm either.
    mocked = promote_finding(
        dict(FINDING),
        0.95,
        True,
        evidence_refs=["evidence/f-1.png"],
        contract=SQLI_CONTRACT,
    )
    assert mocked["status"] != "CONFIRMED"


def test_status_vocabulary_is_canonical():
    assert canonical_finding_status("confirmed") == "CONFIRMED"
    assert canonical_finding_status(" Verified ") == "VERIFIED"
    assert canonical_finding_status("exploited") == "PENDING"
    assert canonical_finding_status(None) == "PENDING"
    assert {"PENDING", "CONFIRMED", "VERIFIED", "REJECTED"} == ALLOWED_STATUSES


def test_verification_agent_carries_status_and_proof_into_the_finding():
    ctx = ToolContext(target="http://lab.local", engagement_id="eng-d1")
    ctx.goal_node_id = "goal-1"
    ctx._verification_input = [dict(FINDING)]
    result = VerificationAgent().execute(ctx)

    verified = [f for f in result.findings if f["type"] != "VERIFICATION_SUMMARY"]
    assert len(verified) == 1
    finding = verified[0]
    assert finding["id"] == "f-1"
    # The regression: this key was absent, so persistence wrote PENDING.
    assert "status" in finding
    assert finding["status"] in ALLOWED_STATUSES
    assert finding["status"] == finding["verification_status"]
    assert finding["goal_node_id"] == "goal-1"
    assert "proof_status" in finding["evidence"]


def test_verification_agent_keeps_the_producer_source_tool():
    ctx = ToolContext(target="http://lab.local", engagement_id="eng-d1")
    ctx._verification_input = [{**FINDING, "source_tool": "nuclei"}]
    result = VerificationAgent().execute(ctx)

    verified = [f for f in result.findings if f["type"] != "VERIFICATION_SUMMARY"]
    assert len(verified) == 1
    assert verified[0]["source_tool"] == "nuclei"


def test_persistence_canonicalises_a_verifier_verdict():
    svc = FindingPersistenceService("eng-d1", finding_repo=None)
    proof = {
        "real_http": True,
        "verification_contract_id": SQLI_CONTRACT.contract_id,
        "verification_contract_version": SQLI_CONTRACT.version,
        "verifier_id": SQLI_CONTRACT.verifier_id,
        "verifier_version": SQLI_CONTRACT.verifier_version,
        "verification_timestamp": "2026-12-03T00:00:00+00:00",
    }
    lowered = {
        "type": "XSS",
        "severity": "HIGH",
        "endpoint": "http://lab.local/x",
        "status": "confirmed",
        "verification_status": "confirmed",
        "source_tool": "verification_agent",
        "evidence": {
            "verification_status": "CONFIRMED",
            "artifacts": [{"path": "e.png"}],
            **proof,
        },
    }
    processed = svc._preprocess([lowered])[0]
    assert processed["status"] == "CONFIRMED"
    assert processed["verification_status"] == "CONFIRMED"

    # Canonicalisation is not authorization: the same lowercase verdict
    # without real-HTTP provenance does not bypass the gate.
    unproven = {**lowered, "endpoint": "http://lab.local/z", "evidence": {
        "verification_status": "CONFIRMED",
        "artifacts": [{"path": "e.png"}],
    }}
    assert svc._preprocess([unproven])[0]["status"] == "PENDING"

    unknown = {
        "type": "XSS",
        "severity": "HIGH",
        "endpoint": "http://lab.local/y",
        "verification_status": "scanner-says-yes",
        "evidence": {},
    }
    processed_unknown = svc._preprocess([unknown])[0]
    assert processed_unknown["status"] == "PENDING"


def test_preprocess_keeps_proof_evidence_for_the_graph_gate():
    promoted = promote_finding(
        dict(FINDING),
        0.95,
        True,
        evidence_refs=["evidence/f-1.png"],
        contract=SQLI_CONTRACT,
        real_http=True,
    )
    finding = {
        "type": promoted["type"],
        "severity": promoted["severity"],
        "endpoint": promoted["endpoint"],
        "verification_status": promoted["status"],
        "evidence": evidence_with_proof(promoted, base={}),
    }
    svc = FindingPersistenceService("eng-d1", finding_repo=None)
    processed = svc._preprocess([finding])[0]
    assert processed["status"] == "CONFIRMED"
    assert processed["evidence"]["proof_status"] == "reproduced"
    assert processed["evidence"]["proof_evidence_refs"] == ["evidence/f-1.png"]


# ── D1: persistence refuses an unproven proof claim ──────────────────────


@pytest.mark.skipif(not DB_AVAILABLE, reason="DATABASE_URL not reachable")
class TestStatusSurvivesPersistence:
    @pytest.fixture(autouse=True)
    def _engagement(self):
        from database.connection import db_cursor

        self.engagement_id = str(uuid.uuid4())
        with db_cursor() as cursor:
            cursor.execute(
                "INSERT INTO engagements (id, target, target_url, status) "
                "VALUES (%s, %s, %s, 'running')",
                (self.engagement_id, "http://lab.local", "http://lab.local"),
            )
        yield
        with db_cursor() as cursor:
            cursor.execute("DELETE FROM findings WHERE engagement_id = %s", (self.engagement_id,))
            cursor.execute("DELETE FROM engagements WHERE id = %s", (self.engagement_id,))

    def _repo(self):
        from database.repositories.finding_repository import FindingRepository

        return FindingRepository()

    def _status(self, finding_id):
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute("SELECT status, evidence FROM findings WHERE id = %s", (finding_id,))
            return cursor.fetchone()

    def test_confirmed_without_provenance_is_stored_as_pending(self):
        repo = self._repo()
        finding_id = repo.create_finding(
            engagement_id=self.engagement_id,
            finding_type="XSS",
            severity="HIGH",
            endpoint="http://lab.local/unproven",
            evidence={"payload": "x"},
            confidence=0.9,
            source_tool="scanner",
            status="CONFIRMED",
        )
        status, _evidence = self._status(finding_id)
        assert status == "PENDING"

    def test_confirmed_with_provenance_survives_a_reload(self):
        repo = self._repo()
        promoted = promote_finding(
            dict(FINDING),
            0.95,
            True,
            evidence_refs=["evidence/f-1.png"],
            contract=SQLI_CONTRACT,
            real_http=True,
        )
        evidence = evidence_with_proof(promoted, base={})
        finding_id = repo.create_finding(
            engagement_id=self.engagement_id,
            finding_type="XSS",
            severity="HIGH",
            endpoint="http://lab.local/proven",
            evidence=evidence,
            confidence=0.95,
            source_tool="verification_agent",
            status="CONFIRMED",
        )
        status, stored = self._status(finding_id)
        assert status == "CONFIRMED"
        assert stored["proof_status"] == "reproduced"
        assert stored["proof_evidence_refs"] == ["evidence/f-1.png"]

        reloaded = repo.find_by_id(finding_id)
        assert reloaded["status"] == "CONFIRMED"

    def test_batch_path_applies_the_same_guard(self):
        repo = self._repo()
        repo.batch_create_or_update_findings(
            self.engagement_id,
            [
                {
                    "type": "SQLI",
                    "severity": "HIGH",
                    "endpoint": "http://lab.local/batch-unproven",
                    "evidence": {},
                    "confidence": 0.9,
                    "source_tool": "sqlmap",
                    "status": "VERIFIED",
                }
            ],
        )
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                "SELECT status FROM findings WHERE engagement_id = %s AND endpoint = %s",
                (self.engagement_id, "http://lab.local/batch-unproven"),
            )
            assert cursor.fetchone()[0] == "PENDING"


# ── D2: the verification input contract ──────────────────────────────────


def test_normalize_accepts_and_filters_findings():
    out = _normalize_verification_input([{**FINDING, "untrusted": "dropme"}])
    assert len(out) == 1
    assert "untrusted" not in out[0]
    assert out[0]["type"] == "XSS" and out[0]["endpoint"]


@pytest.mark.parametrize(
    "payload",
    [
        {"not": "a list"},
        [{"endpoint": "http://x"}],  # no type
        [{"type": "XSS", "severity": "HIGH"}],  # no endpoint
        [{"type": "XSS", "endpoint": "http://x"}],  # no severity
        ["not-an-object"],
    ],
)
def test_normalize_rejects_malformed_input(payload):
    with pytest.raises(ValueError):
        _normalize_verification_input(payload)


def test_normalize_rejects_oversized_input():
    with pytest.raises(ValueError):
        _normalize_verification_input([dict(FINDING) for _ in range(MAX_VERIFICATION_FINDINGS + 1)])


def _run_worker(*args: str) -> dict:
    proc = subprocess.run(
        [sys.executable, "tools/run_agent_tool.py", *args],
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_real_worker_subprocess_verifies_the_supplied_findings():
    out = _run_worker(
        "verification_agent",
        "--target",
        "http://lab.local",
        "--engagement-id",
        "eng-d2-subprocess",
        "--findings",
        json.dumps([FINDING]),
    )
    verified = [f for f in out["findings"] if f["type"] != "VERIFICATION_SUMMARY"]
    assert len(verified) == 1
    finding = verified[0]
    assert finding["type"] == "XSS"
    assert finding["id"] == "f-1"
    assert finding["status"] in ALLOWED_STATUSES
    assert finding["endpoint"] == FINDING["endpoint"]


def test_real_worker_subprocess_handles_empty_and_invalid_input_explicitly():
    empty = _run_worker(
        "verification_agent",
        "--target",
        "http://lab.local",
        "--engagement-id",
        "eng-d2-empty",
        "--findings",
        "[]",
    )
    assert empty["findings_count"] == 0

    invalid = _run_worker(
        "verification_agent",
        "--target",
        "http://lab.local",
        "--engagement-id",
        "eng-d2-invalid",
        "--findings",
        json.dumps({"not": "a list"}),
    )
    assert invalid["findings_count"] == 0


def test_orchestrator_dispatches_the_selected_findings_and_merges_verdicts():
    from orchestrator_pkg.orchestrator import Orchestrator

    captured: dict = {}

    agent_findings = [
        {
            "id": "f-1",
            "type": "XSS",
            "severity": "HIGH",
            "endpoint": FINDING["endpoint"],
            "status": "CONFIRMED",
            "verification_status": "CONFIRMED",
            "evidence": {"proof_status": "reproduced", "proof_evidence_refs": ["e.png"]},
        }
    ]

    class FakeMCP:
        def call_tool(self, name, _arguments=None, **_kwargs):
            captured["tool"] = name
            return {"success": True, "data": {"findings": agent_findings}}

    import tools.finding_verifier as fv

    async def fake_verify(finding, engagement_id=""):
        return {"id": finding.get("id"), "verification": {"verified": True}}

    original = fv.verify_finding
    originals = dict(getattr(fv, "VERIFIERS", {}))
    fv.verify_finding = fake_verify
    fv.VERIFIERS.setdefault("xss", lambda *a, **k: None)

    o = Orchestrator.__new__(Orchestrator)
    o.engagement_id = "eng-d2"
    o._timeout_reference = 0
    o.findings = None
    calls: dict = {}

    def fake_mcp_run(tool, arguments=None, cache_mode=None):
        calls["tool"] = tool
        calls["arguments"] = arguments or {}
        return {"success": True, "data": {"findings": agent_findings}}

    o.mcp_run = fake_mcp_run
    try:
        findings = [
            {
                "id": "f-1",
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": FINDING["endpoint"],
                "status": "PENDING",
                "evidence": {},
            }
        ]
        result = o.run_verification({"findings": findings, "threshold": 3, "target": "http://lab.local"})
    finally:
        fv.verify_finding = original
        fv.VERIFIERS.clear()
        fv.VERIFIERS.update(originals)

    assert calls["tool"] == "verification_agent"
    extra = json.loads(calls["arguments"]["extra"])
    assert [f["id"] for f in extra["findings"]] == ["f-1"]
    assert calls["arguments"]["target"] == "http://lab.local"
    # The verdict landed on the finding still held by the caller.
    assert findings[0]["status"] == "CONFIRMED"
    assert findings[0]["evidence"]["proof_status"] == "reproduced"
    assert result["promoted_findings"][0]["status"] == "CONFIRMED"
