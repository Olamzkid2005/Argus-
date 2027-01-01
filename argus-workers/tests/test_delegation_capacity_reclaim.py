"""R1 — terminal children must release delegation capacity.

These tests exercise the real settlement path: the Python DelegationAuthority
counts direct children in ``CollaborationStore.count_children``. Cancelled,
completed and failed children are terminal and must not occupy a slot.

The concurrent test drives 25 racing cancel+spawn attempts through the real
SQLite store to prove the cap cannot be overshot.
"""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from agent.collaboration.authority import DelegationAuthority, DelegationDenied
from agent.collaboration.config import DelegationConfig
from agent.collaboration.store import CollaborationStore


def _authority(tmp_path: Path, max_children: int, name: str = "collab.db") -> DelegationAuthority:
    config = DelegationConfig(max_depth=4, max_direct_children=max_children)
    return DelegationAuthority(
        store=CollaborationStore(tmp_path / name),
        config_loader=lambda: config,
        journal=None,
    )


def _root(auth: DelegationAuthority) -> dict:
    return auth.create_root(
        "ENG-R1",
        role="Coordinator",
        objective="Root",
        session_id="session-root",
        scope=["*.target.test"],
        target="https://app.target.test",
    )


def _active_children(auth: DelegationAuthority, parent_id: str) -> list[dict]:
    return [
        child
        for child in auth.list_children(parent_id)
        if child["status"] not in {"completed", "failed", "cancelled"}
    ]


def test_spawn_to_cap_then_refuse(tmp_path):
    auth = _authority(tmp_path, max_children=2)
    root = _root(auth)
    for i in range(2):
        auth.delegate(root["id"], objective=f"task {i}", reason="fill")
    with pytest.raises(DelegationDenied) as excinfo:
        auth.delegate(root["id"], objective="one too many", reason="over cap")
    assert excinfo.value.reason == "max_children"
    assert excinfo.value.args[0].count("direct children") == 1


def test_cancel_one_child_frees_one_slot(tmp_path):
    auth = _authority(tmp_path, max_children=2)
    root = _root(auth)
    first = auth.delegate(root["id"], objective="task 0", reason="fill")
    auth.delegate(root["id"], objective="task 1", reason="fill")

    cancelled = auth.cancel_agent(first["id"], reason="operator cancel")
    assert first["id"] in cancelled
    assert auth.get_agent(first["id"])["status"] == "cancelled"

    fresh = auth.delegate(root["id"], objective="task 2", reason="after cancel")
    assert fresh["status"] == "created"
    assert len(_active_children(auth, root["id"])) == 2


def test_cancel_all_children_restores_full_capacity(tmp_path):
    auth = _authority(tmp_path, max_children=2)
    root = _root(auth)
    children = [
        auth.delegate(root["id"], objective=f"task {i}", reason="fill") for i in range(2)
    ]
    for child in children:
        auth.cancel_agent(child["id"])
    assert _active_children(auth, root["id"]) == []

    for i in range(2):
        auth.delegate(root["id"], objective=f"fresh {i}", reason="after full cancel")
    assert len(_active_children(auth, root["id"])) == 2


def test_completed_and_failed_children_free_slots(tmp_path):
    auth = _authority(tmp_path, max_children=2)
    root = _root(auth)
    completed = auth.delegate(root["id"], objective="task 0", reason="fill")
    failed = auth.delegate(root["id"], objective="task 1", reason="fill")
    auth.complete_agent(completed["id"], result={"summary": "done"})
    auth.fail_agent(failed["id"], "boom")

    fresh = auth.delegate(root["id"], objective="task 2", reason="after terminal states")
    assert fresh["status"] == "created"


def test_concurrent_cancel_and_spawn_never_overshoots_cap(tmp_path):
    cap = 1
    auth = _authority(tmp_path, max_children=cap, name="race.db")
    root = _root(auth)
    occupying = auth.delegate(root["id"], objective="occupant", reason="fill")

    attempts = 25
    barrier = threading.Barrier(attempts)
    outcomes: list[str] = []
    lock = threading.Lock()

    def racer(index: int) -> None:
        barrier.wait()
        try:
            auth.cancel_agent(occupying["id"], reason=f"race {index}")
        except Exception:  # noqa: BLE001 - cancel is best effort in the race
            pass
        try:
            auth.delegate(root["id"], objective=f"racer {index}", reason="race")
            outcome = "spawned"
        except DelegationDenied as exc:
            outcome = exc.reason or "denied"
        except Exception as exc:  # noqa: BLE001
            outcome = f"error:{type(exc).__name__}"
        with lock:
            outcomes.append(outcome)

    threads = [threading.Thread(target=racer, args=(i,)) for i in range(attempts)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert not any(outcome.startswith("error:") for outcome in outcomes), outcomes
    assert outcomes.count("spawned") <= cap
    active = _active_children(auth, root["id"])
    assert len(active) <= cap, active
