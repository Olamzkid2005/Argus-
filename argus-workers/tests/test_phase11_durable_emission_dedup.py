"""Phase 11 / P-C G2: durable finding-emission de-duplication.

``orchestrator_pkg.scan`` used to decide whether to emit a finding with a
module-level ``dict[str, set[str]]``. A worker that exited and was replaced
started with an empty set, so the same scoped finding was emitted again. These
tests pin the replacement contract:

* the gate is durable: a second **process** that opens the same SQLite store
  suppresses the finding the first process emitted;
* the claim is atomic: simultaneous processes produce exactly one emitter;
* the identity is scoped by engagement, target and the existing canonical
  finding fingerprint, so distinct findings stay discoverable;
* a suppressed duplicate still enriches the observation index's provenance;
* a claim that never reached emission is recoverable, while an unavailable
  store fails open (emit) rather than silently dropping a unique finding;
* the P-C G1 reader sees the same rows before and after a claim.

The two-process tests run the real production gate
(``orchestrator_pkg.scan._durable_emission``) in separate interpreters with a
shared database file. A same-object write-then-read would not prove durability.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from agent.observation_index import (
    EMISSION_CLAIM_LEASE_SECONDS,
    EMISSION_CLAIMS_TABLE,
    EmissionClaim,
    ObservationIndex,
    _PostgresIndex,
    get_observation_index,
    normalize_emission_target,
    reset_observation_index,
)
from orchestrator_pkg.scan import (
    _claim_emission,
    _durable_emission,
    _emission_target,
    _finding_fingerprint,
    _finish_emission,
    _release_emission,
)

WORKERS_DIR = Path(__file__).resolve().parent.parent
ENGAGEMENT = "ENG-g2-durable"
OTHER_ENGAGEMENT = "ENG-g2-durable-other"
TARGET = "https://api.test"
OTHER_TARGET = "https://other.test"

FINDING = {
    "type": "sqli",
    "endpoint": "https://api.test/item",
    "method": "GET",
    "parameter": "id",
    "payload": "' OR 1=1",
    "title": "SQL injection in id",
    "source_tool": "sqlmap",
}

#: The production gate, in a process of its own. The block is where a caller
#: would call ``emit_finding_rt`` and append to the scan's findings list; the
#: gate itself decides whether that block runs.
GATE_SCRIPT = """
import json, os, sys
from orchestrator_pkg.scan import _durable_emission

request = json.load(sys.stdin)
emitted = False
with _durable_emission(
    request["engagement_id"],
    request["finding"],
    request["tool"],
    target=request.get("target", ""),
    lease_seconds=request.get("lease_seconds"),
) as should_emit:
    if should_emit:
        emitted = True
print(json.dumps({"emitted": emitted, "pid": os.getpid()}))
"""

#: Claim and exit without marking the claim emitted: a crash between the
#: durable claim and the actual emission.
CLAIM_ONLY_SCRIPT = """
import json, sys
from orchestrator_pkg.scan import _claim_emission

request = json.load(sys.stdin)
claim = _claim_emission(
    request["engagement_id"], request["finding"], request["tool"],
    target=request.get("target", ""),
)
print(json.dumps({"granted": claim is not None and claim.granted,
                  "pointer": claim.fingerprint if claim else ""}))
"""

#: A fresh reader process, so the entries are not served from a writer cache.
READER_SCRIPT = """
import json, sys
from agent.observation_index import get_observation_index

engagement_id = json.load(sys.stdin)
index = get_observation_index()
print(json.dumps(index.entries(engagement_id)))
index.close()
"""


@pytest.fixture
def store(tmp_path, monkeypatch):
    """Point every process in this test at one durable SQLite database."""
    path = tmp_path / "claims" / "emissions.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", str(path))
    monkeypatch.delenv("DATABASE_URL", raising=False)
    reset_observation_index()
    try:
        yield path
    finally:
        reset_observation_index()


def _child_env(path: Path) -> dict[str, str]:
    env = dict(os.environ)
    env["ARGUS_LOCAL_MODE"] = "1"
    env["ARGUS_CONTINUITY_DB"] = str(path)
    env["PYTHONPATH"] = str(WORKERS_DIR)
    env.pop("DATABASE_URL", None)
    return env


def _run_script(path: Path, script: str, payload: dict) -> dict:
    result = subprocess.run(
        [sys.executable, "-c", script],
        input=json.dumps(payload),
        cwd=WORKERS_DIR,
        capture_output=True,
        text=True,
        timeout=180,
        env=_child_env(path),
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


def _run_gate(
    path: Path,
    *,
    engagement_id: str = ENGAGEMENT,
    finding: dict | None = None,
    tool: str = "sqlmap",
    target: str = TARGET,
    lease_seconds: int | None = None,
) -> dict:
    # The normalizer stamps the tool that produced the finding; mirror that so
    # provenance records the corroborating tool, not the fixture's default.
    resolved_finding = {**(finding or FINDING), "source_tool": tool}
    return _run_script(
        path,
        GATE_SCRIPT,
        {
            "engagement_id": engagement_id,
            "finding": resolved_finding,
            "tool": tool,
            "target": target,
            "lease_seconds": lease_seconds,
        },
    )


def _claim_rows(path: Path) -> list[tuple]:
    connection = sqlite3.connect(str(path))
    try:
        return connection.execute(
            f"SELECT engagement_id, target, fingerprint, status "
            f"FROM {EMISSION_CLAIMS_TABLE} ORDER BY target, fingerprint"
        ).fetchall()
    finally:
        connection.close()


def _claim_status(path: Path) -> list[str]:
    return [row[3] for row in _claim_rows(path)]


def _read_entries(path: Path, engagement_id: str = ENGAGEMENT) -> list[dict]:
    return _run_script(path, READER_SCRIPT, engagement_id)


# ---------------------------------------------------------------------------
# 1. A restarted worker must not emit the finding again
# ---------------------------------------------------------------------------


def test_second_process_suppresses_finding_emitted_by_the_first(store):
    first = _run_gate(store, tool="sqlmap")
    second = _run_gate(store, tool="nuclei")

    assert first["emitted"] is True
    assert second["emitted"] is False
    assert first["pid"] != second["pid"], "the gate must be exercised in two processes"
    rows = _claim_rows(store)
    assert len(rows) == 1
    assert rows[0][0] == ENGAGEMENT
    assert rows[0][1] == TARGET
    assert rows[0][2] == _finding_fingerprint(FINDING)
    assert rows[0][3] == "emitted"


def test_a_fresh_process_reads_the_claim_not_an_in_memory_cache(store):
    """A new reader process sees one emitted claim and no process-local state."""
    _run_gate(store)
    # This process has never constructed an index before the reader starts.
    entries = _read_entries(store)
    assert len(entries) == 1
    assert entries[0]["identity"]
    assert _claim_status(store) == ["emitted"]


# ---------------------------------------------------------------------------
# 2. Suppression keeps the corroborating observation
# ---------------------------------------------------------------------------


def test_suppressed_duplicate_enriches_provenance_without_a_new_finding(store):
    assert _run_gate(store, tool="sqlmap")["emitted"] is True
    assert _run_gate(store, tool="nuclei")["emitted"] is False

    entries = _read_entries(store)
    assert len(entries) == 1, "a corroborating tool must not create a second finding"
    entry = entries[0]
    assert entry["kind"] == "finding"
    assert entry["finding_type"] == "sqli"
    assert entry["endpoint"] == "https://api.test/item"
    assert entry["target"] == TARGET
    assert entry["source_count"] == 2
    assert {item["source_tool"] for item in entry["provenance"]} == {
        "sqlmap",
        "nuclei",
    }
    assert entry["first_seen_at"]
    assert entry["last_seen_at"] >= entry["first_seen_at"]
    # Observation provenance is not a proof or completion status.
    assert entry.get("proof_status", "") == ""
    assert entry.get("completed") in (None, False)
    assert entry.get("verified") in (None, False)
    assert entry.get("status") is None
    # The second process's pass is recorded, not merged away.
    assert len({item["pass_id"] for item in entry["provenance"]}) == 2


def test_suppressed_duplicate_is_not_a_second_claim(store):
    _run_gate(store, tool="sqlmap")
    _run_gate(store, tool="nuclei")
    assert len(_claim_rows(store)) == 1


# ---------------------------------------------------------------------------
# 3. The identity is scoped: distinct findings stay discoverable
# ---------------------------------------------------------------------------


def test_distinct_finding_on_the_same_target_is_not_suppressed(store):
    assert _run_gate(store)["emitted"] is True
    other = {**FINDING, "parameter": "redirect"}
    assert _run_gate(store, finding=other, tool="nuclei")["emitted"] is True
    assert len(_claim_rows(store)) == 2


def test_same_fingerprint_on_a_different_target_is_not_suppressed(store):
    assert _run_gate(store, target=TARGET)["emitted"] is True
    assert _run_gate(store, target=OTHER_TARGET)["emitted"] is True
    rows = _claim_rows(store)
    assert {row[1] for row in rows} == {TARGET, OTHER_TARGET}
    assert len(rows) == 2


def test_same_fingerprint_in_another_engagement_is_not_suppressed(store):
    assert _run_gate(store, engagement_id=ENGAGEMENT)["emitted"] is True
    assert _run_gate(store, engagement_id=OTHER_ENGAGEMENT)["emitted"] is True
    rows = _claim_rows(store)
    assert {row[0] for row in rows} == {ENGAGEMENT, OTHER_ENGAGEMENT}
    assert len(rows) == 2


def test_materially_different_evidence_is_not_suppressed(store):
    first = FINDING
    second = {**FINDING, "payload": "../../etc/passwd"}
    assert _finding_fingerprint(first) != _finding_fingerprint(second)
    assert _run_gate(store, finding=first)["emitted"] is True
    assert _run_gate(store, finding=second, tool="nuclei")["emitted"] is True
    assert len(_claim_rows(store)) == 2


def test_evidence_nested_payload_difference_is_not_suppressed(store):
    """Parsers often carry the payload in evidence; it must scope both stores."""
    base = {key: value for key, value in FINDING.items() if key != "payload"}
    first = {**base, "evidence": {"payload": "' OR 1=1"}}
    second = {**base, "evidence": {"payload": "../../etc/passwd"}}
    assert _finding_fingerprint(first) != _finding_fingerprint(second)
    assert _run_gate(store, finding=first, tool="sqlmap")["emitted"] is True
    assert _run_gate(store, finding=second, tool="nuclei")["emitted"] is True
    assert len(_claim_rows(store)) == 2
    assert len(_read_entries(store)) == 2, (
        "materially different evidence must stay two observations"
    )


# ---------------------------------------------------------------------------
# 4. Concurrent workers: exactly one claim wins
# ---------------------------------------------------------------------------


def test_concurrent_processes_produce_exactly_one_emission(store):
    payload = {
        "engagement_id": ENGAGEMENT,
        "finding": {**FINDING, "source_tool": "nuclei"},
        "tool": "nuclei",
        "target": TARGET,
        "lease_seconds": None,
    }
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", GATE_SCRIPT],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=WORKERS_DIR,
            env=_child_env(store),
        )
        for _ in range(8)
    ]
    results = []
    for process in processes:
        stdout, stderr = process.communicate(json.dumps(payload), timeout=180)
        assert process.returncode == 0, stderr
        results.append(json.loads(stdout.strip().splitlines()[-1]))

    assert sum(result["emitted"] for result in results) == 1
    assert _claim_status(store) == ["emitted"]
    assert len(_claim_rows(store)) == 1


# ---------------------------------------------------------------------------
# 5. Failure and crash behaviour
# ---------------------------------------------------------------------------


def test_unavailable_store_emits_and_reports_degradation(store, monkeypatch, caplog):
    import agent.observation_index as index_module

    def _unavailable(*args, **kwargs):
        raise RuntimeError("claim store unavailable")

    monkeypatch.setattr(index_module, "get_observation_index", _unavailable)
    with caplog.at_level("WARNING"):
        with _durable_emission(ENGAGEMENT, FINDING, "sqlmap", target=TARGET) as emit:
            assert emit is True, "an unavailable gate must not drop a unique finding"
    assert "durable emission dedup unavailable" in caplog.text.lower()

    # The store was never written, so it must not contain a false claim.
    if store.exists():
        assert _claim_rows(store) == []


def test_incomplete_claim_is_recovered_after_its_lease(store):
    claimed = _run_script(
        store,
        CLAIM_ONLY_SCRIPT,
        {
            "engagement_id": ENGAGEMENT,
            "finding": FINDING,
            "tool": "sqlmap",
            "target": TARGET,
        },
    )
    assert claimed["granted"] is True
    assert _claim_status(store) == ["pending"], "the crash left a pending claim"

    # Before the lease expires another worker must not double-emit.
    assert _run_gate(store, tool="nuclei")["emitted"] is False

    # After the lease, the pending claim is stale and the worker may deliver it.
    assert _run_gate(store, tool="nuclei", lease_seconds=-1)["emitted"] is True
    assert _claim_status(store) == ["emitted"]


def test_failed_emission_releases_the_claim_immediately(store):
    with pytest.raises(RuntimeError, match="emission failed"):
        with _durable_emission(ENGAGEMENT, FINDING, "sqlmap", target=TARGET) as emit:
            assert emit is True
            raise RuntimeError("emission failed")

    assert _claim_rows(store) == []
    with _durable_emission(ENGAGEMENT, FINDING, "nuclei", target=TARGET) as emit:
        assert emit is True, "a released claim must be claimable again"
    assert _claim_status(store) == ["emitted"]


def test_claim_lease_is_bounded_and_applied_by_default(store):
    assert EMISSION_CLAIM_LEASE_SECONDS > 0
    claim = _claim_emission(ENGAGEMENT, FINDING, "sqlmap", target=TARGET)
    assert isinstance(claim, EmissionClaim)
    assert claim.durable is True
    assert claim.granted is True
    # A fresh claim is not stale: the default lease protects concurrent workers.
    assert _run_gate(store, tool="nuclei")["emitted"] is False


# ---------------------------------------------------------------------------
# 6. P-C G1 compatibility
# ---------------------------------------------------------------------------


def test_claims_do_not_change_observation_index_read_contract(store):
    _run_gate(store)
    index = get_observation_index(str(store), force_backend="sqlite")
    try:
        entries = index.entries(ENGAGEMENT)
    finally:
        index.close()
    assert len(entries) == 1
    assert set(entries[0]) >= {
        "engagement_id",
        "identity",
        "kind",
        "value",
        "provenance",
        "source_count",
        "first_seen_at",
        "last_seen_at",
    }


# ---------------------------------------------------------------------------
# 7. Identity normalization and degradation branches
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("", ""),
        ("API.TEST/", "api.test"),
        ("https://User:pass@API.TEST:443/item?token=x#frag", "https://api.test"),
        ("http://api.test:8080/path", "http://api.test:8080"),
        ("https:///no-host", "https:///no-host"),
        ("http://[::1]:8080/x", "http://[::1]:8080"),
        ("https://api.test:not-a-port", "https://api.test"),
    ],
)
def test_emission_target_normalization(raw, expected):
    assert normalize_emission_target(raw) == expected


def test_emission_claim_serializes_its_decision():
    claim = EmissionClaim(
        engagement_id=ENGAGEMENT,
        target=TARGET,
        fingerprint="fp",
        granted=True,
    )
    assert claim.to_dict() == {
        "engagement_id": ENGAGEMENT,
        "target": TARGET,
        "fingerprint": "fp",
        "granted": True,
        "durable": True,
        "reason": "",
    }


def test_emission_target_prefers_explicit_and_derives_endpoint_origin():
    assert _emission_target({"endpoint": "https://api.test/item"}) == (
        "https://api.test"
    )
    assert _emission_target({"endpoint": "/relative"}) == ""
    assert _emission_target({"endpoint": "/relative"}, OTHER_TARGET) == OTHER_TARGET
    assert _emission_target(
        {"endpoint": "https://ignored.test/x", "target": TARGET}
    ) == TARGET


def test_claim_requires_engagement_and_fingerprint(tmp_path):
    index = get_observation_index(str(tmp_path / "validate.db"), force_backend="sqlite")
    try:
        with pytest.raises(ValueError, match="engagement"):
            index.claim_emission("", fingerprint="fp")
        with pytest.raises(ValueError, match="fingerprint"):
            index.claim_emission(ENGAGEMENT, fingerprint="")
    finally:
        index.close()


def test_claim_methods_refuse_a_read_only_index(tmp_path):
    path = tmp_path / "read-only.db"
    writer = get_observation_index(str(path), force_backend="sqlite")
    writer.close()
    reader = get_observation_index(
        str(path), force_backend="sqlite", read_only=True
    )
    claim = EmissionClaim(ENGAGEMENT, TARGET, "fp", token="token")
    try:
        with pytest.raises(RuntimeError, match="read-only"):
            reader.claim_emission(ENGAGEMENT, fingerprint="fp")
        with pytest.raises(RuntimeError, match="read-only"):
            reader.mark_emission_emitted(claim)
        with pytest.raises(RuntimeError, match="read-only"):
            reader.release_emission(claim)
    finally:
        reader.close()


def test_claim_failure_still_records_provenance(monkeypatch):
    """A missing claim table must not stop the observation projection."""
    recorded = {}

    class _ClaimsUnavailable:
        def claim_emission(self, *args, **kwargs):
            raise RuntimeError("claim table missing")

        def record(self, engagement_id, **kwargs):
            recorded.update(kwargs)

    monkeypatch.setattr(
        "agent.observation_index.get_observation_index",
        lambda: _ClaimsUnavailable(),
    )
    claim = _claim_emission(ENGAGEMENT, FINDING, "sqlmap", target=TARGET)
    assert claim.granted is True
    assert claim.durable is False
    assert recorded["endpoint"] == FINDING["endpoint"]
    assert recorded["detail"] == "emitted finding"


def test_provenance_failure_does_not_override_a_granted_claim(monkeypatch):
    granted = EmissionClaim(
        ENGAGEMENT, TARGET, "fp", token="token", granted=True
    )

    class _ObservationUnavailable:
        def claim_emission(self, *args, **kwargs):
            return granted

        def record(self, *args, **kwargs):
            raise RuntimeError("observation table broken")

    monkeypatch.setattr(
        "agent.observation_index.get_observation_index",
        lambda: _ObservationUnavailable(),
    )
    assert _claim_emission(ENGAGEMENT, FINDING, "sqlmap") is granted


def test_finish_emission_warns_when_the_claim_was_lost(monkeypatch, caplog):
    claim = EmissionClaim(ENGAGEMENT, TARGET, "fp", token="token", granted=True)

    class _ClaimLost:
        def mark_emission_emitted(self, _claim):
            return False

    monkeypatch.setattr(
        "agent.observation_index.get_observation_index", lambda: _ClaimLost()
    )
    with caplog.at_level("WARNING"):
        _finish_emission(claim)
    assert "was not marked emitted" in caplog.text


def test_finish_emission_warns_when_the_store_raises(monkeypatch, caplog):
    claim = EmissionClaim(ENGAGEMENT, TARGET, "fp", token="token", granted=True)

    class _StoreDown:
        def mark_emission_emitted(self, _claim):
            raise RuntimeError("db down")

    monkeypatch.setattr(
        "agent.observation_index.get_observation_index", lambda: _StoreDown()
    )
    with caplog.at_level("WARNING"):
        _finish_emission(claim)
    assert "could not mark durable emission" in caplog.text.lower()


def test_release_emission_warns_when_the_store_raises(monkeypatch, caplog):
    claim = EmissionClaim(ENGAGEMENT, TARGET, "fp", token="token", granted=True)

    class _StoreDown:
        def release_emission(self, _claim):
            raise RuntimeError("db down")

    monkeypatch.setattr(
        "agent.observation_index.get_observation_index", lambda: _StoreDown()
    )
    with caplog.at_level("WARNING"):
        _release_emission(claim)
    assert "could not release durable emission" in caplog.text.lower()


# ---------------------------------------------------------------------------
# 8. PostgreSQL: the same contract, using row locks and one UPSERT
# ---------------------------------------------------------------------------


@pytest.mark.requires_db
def test_postgres_claims_are_atomic_and_recoverable(pg_dsn):
    pytest.importorskip("psycopg2")
    from database.migrations.runner import run_migrations
    from tests.continuity_support import active_dsn

    run_migrations(pg_dsn)
    reset_observation_index()
    try:
        with active_dsn(pg_dsn):
            index = ObservationIndex(_PostgresIndex())
            first = index.claim_emission(
                "ENG-g2-pg", fingerprint="fp-shared", target=TARGET
            )
            duplicate = index.claim_emission(
                "ENG-g2-pg", fingerprint="fp-shared", target=TARGET
            )
            assert first.granted is True
            assert duplicate.granted is False
            assert duplicate.reason == "claim in flight"

            assert index.mark_emission_emitted(first) is True
            emitted = index.claim_emission(
                "ENG-g2-pg", fingerprint="fp-shared", target=TARGET
            )
            assert emitted.granted is False
            assert emitted.reason == "already emitted"

            def _claim_concurrently(_index: int) -> EmissionClaim:
                return index.claim_emission(
                    "ENG-g2-pg", fingerprint="fp-concurrent", target=TARGET
                )

            with ThreadPoolExecutor(max_workers=8) as pool:
                concurrent = list(pool.map(_claim_concurrently, range(8)))
            assert sum(result.granted for result in concurrent) == 1
            winner = next(result for result in concurrent if result.granted)
            index.release_emission(winner)

            pending = index.claim_emission(
                "ENG-g2-pg", fingerprint="fp-pending", target=TARGET
            )
            assert pending.granted is True
            in_flight = index.claim_emission(
                "ENG-g2-pg", fingerprint="fp-pending", target=TARGET
            )
            assert in_flight.granted is False
            recovered = index.claim_emission(
                "ENG-g2-pg",
                fingerprint="fp-pending",
                target=TARGET,
                lease_seconds=-1,
            )
            assert recovered.granted is True
            assert index.release_emission(recovered) is True
            reclaimed = index.claim_emission(
                "ENG-g2-pg", fingerprint="fp-pending", target=TARGET
            )
            assert reclaimed.granted is True
            index.release_emission(reclaimed)
    finally:
        reset_observation_index()
        import psycopg2

        try:
            with psycopg2.connect(pg_dsn, connect_timeout=5) as conn:
                with conn.cursor() as cursor:
                    cursor.execute(
                        "DELETE FROM agent_finding_emission_claims "
                        "WHERE engagement_id = %s",
                        ("ENG-g2-pg",),
                    )
                conn.commit()
        except Exception:  # pragma: no cover - cleanup must not mask a result
            pass
