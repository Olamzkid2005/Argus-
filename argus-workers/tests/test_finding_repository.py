"""Tests for database.repositories.finding_repository — Category: class"""

import json
import uuid

import pytest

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
        # The advisory lock comes first so concurrent first inserts serialise,
        # then the row lock for the update case.
        assert "pg_advisory_xact_lock" in cursor.executed[0][0]
        assert "FOR UPDATE" in cursor.executed[1][0]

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


@pytest.fixture(scope="module")
def _postgres_database(pg_dsn):
    from database.migrations.runner import run_migrations
    from tests.continuity_support import active_dsn

    with active_dsn(pg_dsn):
        run_migrations()
        yield pg_dsn


def _postgres_engagement(dsn: str) -> str:
    import psycopg2

    engagement_id = str(uuid.uuid4())
    with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
        cursor.execute(
            """
            INSERT INTO engagements (id, target, target_url, status, scan_type, created_by)
            VALUES (%s, %s, %s, 'created', 'url', 'test')
            """,
            (engagement_id, "https://batch.example/", "https://batch.example/"),
        )
        conn.commit()
    return engagement_id


def _postgres_finding(evidence: dict, *, endpoint: str = "https://batch.example/cve") -> dict:
    return {
        "type": "KNOWN_VULNERABILITY",
        "severity": "HIGH",
        "endpoint": endpoint,
        "evidence": evidence,
        "confidence": 0.8,
        "source_tool": "vulnerability_knowledge_engine",
    }


def _stored_evidence(dsn: str, engagement_id: str) -> dict:
    import psycopg2

    with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
        cursor.execute(
            "SELECT evidence FROM findings WHERE engagement_id = %s",
            (engagement_id,),
        )
        row = cursor.fetchone()
    assert row is not None
    return row[0] if isinstance(row[0], dict) else json.loads(row[0])


@pytest.mark.requires_db
class TestPostgresThreatIntelBatch:
    """The real SQL upsert preserves one CVE's intel independently."""

    def test_batch_upsert_keeps_threat_intel_across_reemission_and_refresh(
        self, _postgres_database
    ):
        from detection.cve import merge_intel

        dsn = _postgres_database
        engagement_id = _postgres_engagement(dsn)
        repo = FindingRepository()
        vuln = {
            "applicability": "confirmed_version_match",
            "cvss": {
                "version": "3.1",
                "score": 10.0,
                "severity": "CRITICAL",
                "vector": "AV:N",
            },
            "epss": {"score": 0.97, "percentile": 0.99, "date": "2026-12-01"},
            "cisa_kev": {"listed": True, "date_added": "2021-12-10"},
        }
        base = {"cve_id": "CVE-2021-44228"}
        initial = merge_intel(
            base,
            "CVE-2021-44228",
            vuln,
            retrieved_at="2026-12-01T00:00:00+00:00",
        )

        inserted, updated = repo.batch_create_or_update_findings(
            engagement_id, [_postgres_finding(initial["evidence"])]
        )
        assert (inserted, updated) == (1, 0)

        # Re-emission without intelligence must not erase the stored block.
        inserted, updated = repo.batch_create_or_update_findings(
            engagement_id, [_postgres_finding({"cve_id": "CVE-2021-44228"})]
        )
        assert (inserted, updated) == (0, 1)
        first = _stored_evidence(dsn, engagement_id)["threat_intel"]
        assert first["retrieval_count"] == 1
        assert first["latest"]["epss"]["score"] == 0.97

        # A changed refresh appends one retrieval and preserves the first.
        refreshed = merge_intel(
            _postgres_finding({"cve_id": "CVE-2021-44228"}),
            "CVE-2021-44228",
            {**vuln, "epss": {"score": 0.5, "percentile": 0.6, "date": "2026-12-05"}},
            retrieved_at="2026-12-05T00:00:00+00:00",
        )
        inserted, updated = repo.batch_create_or_update_findings(
            engagement_id, [_postgres_finding(refreshed["evidence"])]
        )
        assert (inserted, updated) == (0, 1)
        stored = _stored_evidence(dsn, engagement_id)["threat_intel"]
        assert stored["retrieval_count"] == 2
        assert stored["first_retrieved_at"] == "2026-12-01T00:00:00+00:00"
        assert stored["retrievals"][0]["epss"]["score"] == 0.97
        assert stored["latest"]["epss"]["score"] == 0.5

    def test_concurrent_first_inserts_keep_both_intel_records(
        self, _postgres_database
    ):
        """A row that does not exist yet cannot be locked with FOR UPDATE.

        Two writers racing the *first* insert of one finding must not drop one
        another's intelligence: the advisory lock serialises the read-merge-write
        before either upsert runs.
        """
        import threading
        from concurrent.futures import ThreadPoolExecutor

        from detection.cve import merge_intel

        dsn = _postgres_database
        engagement_id = _postgres_engagement(dsn)
        vulns = {
            "CVE-2021-44228": {
                "applicability": "confirmed_version_match",
                "epss": {"score": 0.97, "percentile": 0.99, "date": "2026-12-01"},
            },
            "CVE-2021-45046": {
                "applicability": "likely_applicable",
                "epss": {"score": 0.42, "percentile": 0.60, "date": "2026-12-02"},
            },
        }
        barrier = threading.Barrier(2, timeout=15)

        def write(cve: str, retrieved_at: str) -> str:
            evidence = merge_intel(
                {"cve_id": cve}, cve, vulns[cve], retrieved_at=retrieved_at
            )["evidence"]
            barrier.wait()
            FindingRepository().batch_create_or_update_findings(
                engagement_id, [_postgres_finding(evidence)]
            )
            return cve

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(write, "CVE-2021-44228", "2026-12-01T00:00:00+00:00"),
                pool.submit(write, "CVE-2021-45046", "2026-12-02T00:00:00+00:00"),
            ]
            assert sorted(future.result(timeout=30) for future in futures) == [
                "CVE-2021-44228",
                "CVE-2021-45046",
            ]

        stored = _stored_evidence(dsn, engagement_id)["threat_intel"]
        assert set(stored["cves"]) == {"CVE-2021-44228", "CVE-2021-45046"}
        assert stored["cves"]["CVE-2021-44228"]["latest"]["epss"]["score"] == 0.97
        assert stored["cves"]["CVE-2021-45046"]["latest"]["epss"]["score"] == 0.42
