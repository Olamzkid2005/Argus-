"""D8 regression: a verification verdict must outlive the process.

`run_scan` saved its findings *before* verification ran, and the verification
agent's verdict lived only on the in-memory dicts. A confirmation therefore
vanished with the worker, and the graph save hook never saw it. The verdict is
now persisted through the same upsert as the scan (idempotent, sticky
CONFIRMED), and a failure is reported instead of swallowed.
"""

from __future__ import annotations

import os
import uuid

import pytest

from orchestrator_pkg.orchestrator import Orchestrator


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

ENDPOINT = "http://lab.local/item?id=1"


def _finding(**overrides):
    finding = {
        "id": "f-1",
        "type": "XSS",
        "severity": "HIGH",
        "endpoint": ENDPOINT,
        "confidence": 0.6,
        "source_tool": "nuclei",
        "status": "PENDING",
        "evidence": {"payload": "<script>alert(1)</script>"},
    }
    finding.update(overrides)
    return finding


def _promoted(goal_node_id: str = ""):
    return {
        "id": "f-1",
        "type": "XSS",
        "severity": "HIGH",
        "endpoint": ENDPOINT,
        "confidence": 0.9,
        "source_tool": "verification_agent",
        "status": "CONFIRMED",
        "verification_status": "CONFIRMED",
        "evidence": {
            "proof_status": "reproduced",
            "proof_evidence_refs": ["evidence/f-1.png"],
            # P6: the verdict the pipeline persists names the versioned contract
            # and verifier that actually ran, so a merged scanner row can carry
            # it without the scanner's own source_tool being trusted.
            "verification_contract_id": "sql-injection-differential-response",
            "verification_contract_version": "1.0.0",
            "verifier_id": "finding_verifier.sqli_differential",
            "verifier_version": "1.0.0",
            "verification_timestamp": "2026-12-03T00:00:00+00:00",
            # The engine attested a real target interaction.
            "real_http": True,
            **({"goal_node_id": goal_node_id} if goal_node_id else {}),
        },
        **({"goal_node_id": goal_node_id} if goal_node_id else {}),
    }


def _orchestrator(finding_repo, engagement_id="eng-d8"):
    o = Orchestrator.__new__(Orchestrator)
    o.engagement_id = engagement_id
    o.finding_repo = finding_repo
    o.bug_bounty_mode = False
    o._timeout_reference = 0
    o.mcp_run = lambda tool, arguments=None, cache_mode=None: {
        "success": True,
        "data": {"findings": [_promoted()]},
    }
    return o


@pytest.fixture(autouse=True)
def _verified_http_phase(monkeypatch):
    """Keep the HTTP verifier phase deterministic and offline.

    Uses monkeypatch so the real verifier and registry are restored exactly;
    assigning the module attribute directly leaked ``verify_finding = None``
    into later tests in the same session.
    """
    import tools.finding_verifier as fv

    async def fake_verify(finding, engagement_id=""):
        return {"id": finding.get("id"), "verification": {"verified": True}}

    monkeypatch.setattr(fv, "verify_finding", fake_verify)
    monkeypatch.setitem(fv.VERIFIERS, "xss", lambda *a, **k: None)


def test_the_verdict_is_persisted_against_the_original_finding():
    saved: list[dict] = []

    class Repo:
        pass

    o = _orchestrator(Repo())
    o._save_findings = lambda findings: saved.extend(findings) or 0

    findings = [_finding()]
    result = o.run_verification({"findings": findings, "threshold": 3, "target": "http://lab.local"})

    assert result["persistence_failures"] == 0
    assert saved, "the promoted verdict was not persisted"
    assert saved[0]["status"] == "CONFIRMED"
    # The verdict is applied to the scanner's row, so the upsert matches it.
    assert saved[0]["source_tool"] == "nuclei"
    assert saved[0]["evidence"]["proof_status"] == "reproduced"


def test_a_persistence_failure_is_reported():
    o = _orchestrator(object())
    o._save_findings = lambda findings: 1

    result = o.run_verification(
        {"findings": [_finding()], "threshold": 3, "target": "http://lab.local"}
    )
    assert result["persistence_failures"] == 1


@pytest.mark.skipif(not DB_AVAILABLE, reason="DATABASE_URL not reachable")
class TestVerificationSurvivesReload:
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

    def _row(self):
        from database.connection import db_cursor

        with db_cursor() as cursor:
            cursor.execute(
                "SELECT id, status, evidence FROM findings "
                "WHERE engagement_id = %s AND endpoint = %s AND type = %s",
                (self.engagement_id, ENDPOINT, "XSS"),
            )
            return cursor.fetchall()

    def test_confirmed_verdict_survives_reload_and_can_prove_a_goal(self):
        from database.dispatcher_graph import DispatcherGraph
        from database.graph_repository import ExplorationGraphRepository

        repo = self._repo()
        original_id = repo.create_finding(
            engagement_id=self.engagement_id,
            finding_type="XSS",
            severity="HIGH",
            endpoint=ENDPOINT,
            evidence={"payload": "x"},
            confidence=0.6,
            source_tool="nuclei",
            status="PENDING",
        )

        graph = DispatcherGraph(ExplorationGraphRepository())
        goal = graph.create_node(
            self.engagement_id, "goal", payload={"objective": "confirm xss"}, state="open"
        )

        o = _orchestrator(repo, engagement_id=self.engagement_id)
        o.mcp_run = lambda tool, arguments=None, cache_mode=None: {
            "success": True,
            "data": {"findings": [_promoted(goal_node_id=str(goal["id"]))]},
        }
        findings = [
            {
                "id": original_id,
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": ENDPOINT,
                "confidence": 0.6,
                "source_tool": "nuclei",
                "status": "PENDING",
                "evidence": {"payload": "x"},
            }
        ]
        result = o.run_verification(
            {"findings": findings, "threshold": 3, "target": "http://lab.local"}
        )
        assert result["persistence_failures"] == 0

        rows = self._row()
        assert len(rows) == 1, "the verdict created a detached duplicate row"
        stored_id, status, evidence = rows[0]
        assert status == "CONFIRMED"
        assert evidence["proof_status"] == "reproduced"

        reloaded = repo.find_by_id(stored_id)
        assert reloaded["status"] == "CONFIRMED"

        # The proof is usable by the authoritative goal gate.
        proven = graph.prove_goal_from_findings(
            self.engagement_id, str(goal["id"]), [stored_id]
        )
        assert proven["goal"]["state"] == "concluded"

    def test_repeated_verification_is_idempotent(self):
        repo = self._repo()
        original_id = repo.create_finding(
            engagement_id=self.engagement_id,
            finding_type="XSS",
            severity="HIGH",
            endpoint=ENDPOINT,
            evidence={"payload": "x"},
            confidence=0.6,
            source_tool="nuclei",
            status="PENDING",
        )
        findings = [
            {
                "id": original_id,
                "type": "XSS",
                "severity": "HIGH",
                "endpoint": ENDPOINT,
                "confidence": 0.6,
                "source_tool": "nuclei",
                "status": "PENDING",
                "evidence": {"payload": "x"},
            }
        ]
        o = _orchestrator(repo, engagement_id=self.engagement_id)
        o.run_verification({"findings": findings, "threshold": 3, "target": "http://lab.local"})
        o.run_verification({"findings": findings, "threshold": 3, "target": "http://lab.local"})

        rows = self._row()
        assert len(rows) == 1
        assert rows[0][1] == "CONFIRMED"
