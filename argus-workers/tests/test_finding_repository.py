"""Tests for database.repositories.finding_repository — Category: class"""

import json

from database.repositories.finding_repository import (
    FindingCapExceededError,
    FindingRepository,
    _merge_stored_threat_intel,
)


class TestFindingCapExceededError:
    """Tests for the FindingCapExceededError class."""

    def test_instantiation(self):
        """Class requires constructor args."""
        instance = FindingCapExceededError()
        assert instance is not None

    def test_str_repr(self):
        """String and repr work on instantiated object."""
        instance = FindingCapExceededError()
        assert isinstance(str(instance), str)
        assert isinstance(repr(instance), str)


class _FakeCursor:
    """A cursor that only answers the locked threat-intel read."""

    def __init__(self, row):
        self.row = row
        self.executed: list[tuple[str, tuple]] = []

    def execute(self, query, params=()):
        self.executed.append((query, params))

    def fetchone(self):
        return self.row


def _enriched(epss_score: float = 0.97) -> dict:
    from detection.cve import merge_intel

    return merge_intel(
        {"type": "KNOWN_VULNERABILITY", "evidence": {"cve_id": "CVE-2021-44228"}},
        "CVE-2021-44228",
        {
            "applicability": "confirmed_version_match",
            "cvss": {
                "version": "3.1",
                "score": 10.0,
                "severity": "CRITICAL",
                "vector": "AV:N",
            },
            "epss": {
                "score": epss_score,
                "percentile": 0.99,
                "date": "2026-12-01",
            },
            "cisa_kev": {"listed": True},
        },
        retrieved_at="2026-12-01T00:00:00+00:00",
    )["evidence"]


def _merge(cursor, evidence: dict) -> dict:
    return _merge_stored_threat_intel(
        cursor,
        engagement_id="eng-1",
        endpoint="https://app.example/",
        finding_type="KNOWN_VULNERABILITY",
        source_tool="vulnerability_knowledge_engine",
        evidence=evidence,
    )


class TestMergeStoredThreatIntel:
    """The locked Postgres read keeps intelligence across scan re-emits."""

    def test_reemission_without_intel_keeps_the_stored_block(self):
        stored = _enriched()["threat_intel"]
        cursor = _FakeCursor({"evidence": {"threat_intel": stored}})

        merged = _merge(cursor, {"cve_id": "CVE-2021-44228", "tag": "re-emitted"})

        assert merged["tag"] == "re-emitted"
        assert merged["threat_intel"] == stored
        assert "FOR UPDATE" in cursor.executed[0][0]

    def test_changed_refresh_keeps_the_earlier_retrieval(self):
        stored = _enriched()["threat_intel"]
        cursor = _FakeCursor({"evidence": json.dumps({"threat_intel": stored})})

        merged = _merge(
            cursor, _enriched(epss_score=0.5)
        )

        block = merged["threat_intel"]
        assert block["retrieval_count"] == 2
        assert block["first_retrieved_at"] == "2026-12-01T00:00:00+00:00"
        assert block["retrievals"][0]["epss"]["score"] == 0.97
        assert block["latest"]["epss"]["score"] == 0.5

    def test_missing_stored_row_returns_the_incoming_evidence(self):
        evidence = _enriched()
        cursor = _FakeCursor(None)

        assert _merge(cursor, evidence) is evidence

    def test_stored_block_without_intel_is_not_invented(self):
        evidence = {"cve_id": "CVE-2021-44228", "tag": "new"}
        cursor = _FakeCursor({"evidence": {"other": "kept"}})

        assert _merge(cursor, evidence) is evidence


class TestFindingRepository:
    """Tests for the FindingRepository class."""

    def test_instantiation(self):
        """Default instantiation succeeds."""
        instance = FindingRepository()
        assert instance is not None

    def test_str_repr(self):
        """String and repr work on instantiated object."""
        instance = FindingRepository()
        assert isinstance(str(instance), str)
        assert isinstance(repr(instance), str)
