"""PostgreSQL runtime tests for the collaboration store.

Uses the shared ``pg_dsn`` fixture (a disposable migrated PostgreSQL database)
and skips automatically when no PostgreSQL server is available.
"""

from __future__ import annotations

import threading
import uuid

import pytest

from agent.collaboration.authority import DelegationAuthority, DelegationDenied
from agent.collaboration.store import PostgresCollaborationStore

pytestmark = pytest.mark.requires_db

_TABLES = (
    "collab_events",
    "collab_discoveries",
    "collab_messages",
    "collab_agents",
)


def _cleanup(dsn: str, engagement_id: str) -> None:
    import psycopg2

    try:
        conn = psycopg2.connect(dsn, connect_timeout=5)
    except Exception:
        return
    try:
        with conn.cursor() as cursor:
            for table in _TABLES:
                cursor.execute(
                    f"DELETE FROM {table} WHERE engagement_id = %s", (engagement_id,)
                )
        conn.commit()
    finally:
        conn.close()


def test_postgres_collaboration_store_full_workflow(pg_dsn):
    engagement_id = f"ENG-collab-pg-{uuid.uuid4().hex[:12]}"
    store = PostgresCollaborationStore(pg_dsn)
    auth = DelegationAuthority(store=store, journal=None)
    try:
        root = auth.create_root(
            engagement_id,
            role="Authority Coordinator",
            objective="coordinate pg engagement",
            session_id="session-pg",
            tool_authorization=["httpx", "nmap"],
        )
        assert root["depth"] == 0
        child = auth.delegate(root["id"], objective="pg child work", reason="need help")
        # Inherited tools are stored explicitly and cannot escalate.
        assert child["tool_authorization"] == ["httpx", "nmap"]
        with pytest.raises(DelegationDenied) as excinfo:
            auth.delegate(
                child["id"],
                objective="pg escalation",
                reason="x",
                tool_authorization=["sqlmap"],
            )
        assert excinfo.value.reason == "tool_escape"

        discovery = auth.publish_discovery(
            child["id"],
            "endpoint",
            "/pg/endpoint",
            evidence_refs=["ev-pg-1"],
        )
        rows = auth.query_discoveries(root["id"], query="pg")
        assert rows and rows[0]["id"] == discovery["id"]
        assert rows[0]["evidence_refs"] == ["ev-pg-1"]

        message = auth.send_message(
            child["id"], root["id"], "STATUS_UPDATE", payload={"progress": 50}
        )
        inbox = auth.list_messages(root["id"])
        assert [row["id"] for row in inbox] == [message["id"]]
        pending = auth.read_messages(root["id"])
        assert pending[0]["status"] in ("queued", "delivered")
        auth.acknowledge_messages(root["id"], [message["id"]])
        assert auth.read_messages(root["id"]) == []

        # A fresh store over the same database sees the same durable state.
        reopened = DelegationAuthority(
            store=PostgresCollaborationStore(pg_dsn), journal=None
        )
        assert reopened.get_agent(child["id"])["objective"] == "pg child work"
        assert reopened.query_discoveries(root["id"])[0]["summary"] == "/pg/endpoint"

        # Concurrent delegation requests cannot exceed the per-parent limit.
        race_root = auth.create_root(
            engagement_id,
            role="Authority Coordinator",
            objective="pg race root",
            tool_authorization=["*"],
        )
        results: list[tuple[str, str]] = []
        lock = threading.Lock()
        barrier = threading.Barrier(8)

        def worker(index: int) -> None:
            authority = DelegationAuthority(
                store=PostgresCollaborationStore(pg_dsn), journal=None
            )
            barrier.wait()
            try:
                created = authority.delegate(
                    race_root["id"],
                    objective=f"pg concurrent task {index}",
                    reason="race test",
                )
                with lock:
                    results.append(("ok", created["id"]))
            except DelegationDenied as exc:
                with lock:
                    results.append(("denied", exc.reason))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        successes = [item for item in results if item[0] == "ok"]
        denials = [item for item in results if item[0] == "denied"]
        assert len(successes) == 5, results
        assert len(denials) == 3
        assert len(auth.list_children(race_root["id"])) == 5
    finally:
        store.close()
        _cleanup(pg_dsn, engagement_id)
