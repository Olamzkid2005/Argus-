"""The two contracts reconstruction must never violate (stage 3 gates F3/F4).

F3 — a finding's identity is its canonical id, and only the verification
contract may confirm it. Two different vulnerabilities that share a title and an
endpoint must stay two entries, and a journal event that merely says
`verified: true` must not become a confirmed finding: the journal is a recovery
mechanism, not a proof authority.

F4 — an execution has three outcomes, not two. `success: null` and a missing
`success` both mean unknown; neither may be stored or summarised as a clean
result, and an unknown outcome must not be filed as a failed approach either.
Action lifecycle events must carry the action id that pairs a start with its
completion.
"""

from __future__ import annotations

import pytest

from agent.continuity_memory import (
    ContinuityMemory,
    get_memory_store,
    reset_memory_store,
)
from agent.continuity_repository import (
    AGENT_STARTED,
    OBSERVATION_RECORDED,
    TOOL_COMPLETED,
    TOOL_STARTED,
    SQLiteContinuityJournal,
)

ENGAGEMENT = "ENG-1"


@pytest.fixture()
def journal(tmp_path):
    store = SQLiteContinuityJournal(str(tmp_path / "continuity.db"))
    yield store
    store.close()


@pytest.fixture()
def memory_store(tmp_path):
    store = get_memory_store(str(tmp_path / "memory.db"), force_backend="sqlite")
    yield store
    reset_memory_store()


def reconstruct(journal, memory_store):
    return ContinuityMemory(journal, memory_store).reconstruct(ENGAGEMENT).memory


def finding_event(journal, *, action_id="a-1", **payload):
    journal.append(
        ENGAGEMENT,
        OBSERVATION_RECORDED,
        action_id=action_id,
        tool="nuclei",
        payload={"kind": "finding", "value": "Broken access control", **payload},
    )


# ── F3: identity ─────────────────────────────────────────────────────────


def test_same_title_and_endpoint_with_different_ids_stay_two_findings(journal, memory_store):
    """Two vulnerabilities can share a title and an endpoint.

    The old key `(title, endpoint)` merged them, so a report about one could
    carry the other's proof.
    """
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    finding_event(journal, finding_id="f-1", endpoint="/api/users", parameter="id")
    finding_event(journal, finding_id="f-2", endpoint="/api/users", parameter="role")

    memory = reconstruct(journal, memory_store)

    assert len(memory.findings) == 2
    assert {item["finding_id"] for item in memory.findings} == {"f-1", "f-2"}


def test_the_same_id_reported_twice_is_one_finding(journal, memory_store):
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    finding_event(journal, finding_id="f-1", endpoint="/api/users")
    finding_event(journal, finding_id="f-1", endpoint="/api/users", severity="critical")

    memory = reconstruct(journal, memory_store)

    assert len(memory.findings) == 1
    assert memory.findings[0]["reports"] == 2


def test_an_unidentified_finding_is_not_merged_with_a_different_type(journal, memory_store):
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    finding_event(journal, endpoint="/api/users", type="bola", parameter="id")
    finding_event(journal, endpoint="/api/users", type="xss", parameter="q")

    memory = reconstruct(journal, memory_store)

    assert len(memory.findings) == 2


# ── F3: confirmation comes from the verification contract ───────────────


def test_verified_true_alone_never_confirms_a_finding(journal, memory_store):
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    finding_event(journal, finding_id="f-1", verified=True)

    memory = reconstruct(journal, memory_store)

    assert memory.findings[0]["confirmed"] is False
    assert memory.confirmed_findings == []


def test_a_full_verification_contract_confirms_a_finding(journal, memory_store):
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    finding_event(
        journal,
        finding_id="f-1",
        verification_status="CONFIRMED",
        proof_status="REPRODUCED",
        verifier="finding_verifier",
        evidence_refs=["evidence/xss.png"],
    )

    memory = reconstruct(journal, memory_store)

    finding = memory.findings[0]
    assert finding["confirmed"] is True
    assert finding["proof_status"] == "REPRODUCED"
    assert finding["verifier"] == "finding_verifier"
    assert finding["evidence_refs"] == ["evidence/xss.png"]


def test_confirmed_status_without_reproduction_is_not_confirmation(journal, memory_store):
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    finding_event(
        journal,
        finding_id="f-1",
        verification_status="CONFIRMED",
        proof_status="SUSPECTED",
        verifier="finding_verifier",
    )

    memory = reconstruct(journal, memory_store)

    assert memory.findings[0]["confirmed"] is False


def test_confirmation_without_a_named_verifier_is_not_confirmation(journal, memory_store):
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    finding_event(
        journal,
        finding_id="f-1",
        verification_status="CONFIRMED",
        proof_status="REPRODUCED",
    )

    memory = reconstruct(journal, memory_store)

    assert memory.findings[0]["confirmed"] is False


def test_a_later_unconfirmed_report_cannot_clear_a_confirmation(journal, memory_store):
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    finding_event(
        journal,
        finding_id="f-1",
        verification_status="CONFIRMED",
        proof_status="REPRODUCED",
        verifier="finding_verifier",
    )
    finding_event(journal, finding_id="f-1", verified=False)

    memory = reconstruct(journal, memory_store)

    assert memory.findings[0]["confirmed"] is True


# ── F4: tri-state outcome ───────────────────────────────────────────────


def complete(journal, payload):
    journal.append(ENGAGEMENT, AGENT_STARTED, payload={"objective": "assess"})
    journal.append(ENGAGEMENT, TOOL_STARTED, action_id="a-1", tool="nuclei")
    journal.append(
        ENGAGEMENT, TOOL_COMPLETED, action_id="a-1", tool="nuclei", payload=payload
    )


def test_a_null_outcome_is_unknown_not_failure(journal, memory_store):
    complete(journal, {"success": None})

    memory = reconstruct(journal, memory_store)
    action = memory.completed_actions[0]

    assert action["success"] is None
    assert action["success_recorded"] is False
    # Unknown is not a failed approach either: Argus does not know what happened.
    assert memory.failed_approaches == []


def test_a_missing_outcome_is_unknown_not_success(journal, memory_store):
    complete(journal, {"summary": "no result"})

    memory = reconstruct(journal, memory_store)
    action = memory.completed_actions[0]

    # Unknown, exactly like an explicit null — and certainly not True.
    assert action["success"] is None
    assert action["success_recorded"] is False
    assert memory.failed_approaches == []


def test_a_recorded_success_is_success(journal, memory_store):
    complete(journal, {"success": True})

    memory = reconstruct(journal, memory_store)

    assert memory.completed_actions[0]["success"] is True
    assert memory.completed_actions[0]["success_recorded"] is True
    assert memory.failed_approaches == []


def test_a_recorded_failure_is_failure(journal, memory_store):
    complete(journal, {"success": False, "summary": "connection refused"})

    memory = reconstruct(journal, memory_store)

    assert memory.completed_actions[0]["success"] is False
    assert memory.completed_actions[0]["success_recorded"] is True
    assert memory.failed_approaches[0]["tool"] == "nuclei"


def test_a_completion_still_resolves_its_started_action(journal, memory_store):
    complete(journal, {"success": None})

    memory = reconstruct(journal, memory_store)

    assert memory.incomplete_actions == []


# ── F4: action identity is mandatory ───────────────────────────────────


@pytest.mark.parametrize(
    "event_type,payload",
    [
        (TOOL_STARTED, {}),
        (TOOL_COMPLETED, {"success": True}),
        (OBSERVATION_RECORDED, {"kind": "endpoint", "value": "/api"}),
    ],
)
def test_action_events_without_an_action_id_are_rejected(journal, event_type, payload):
    """A start and its completion have different sequences.

    Without a shared action id they cannot be paired, so an interrupted
    execution looks both unfinished and complete at the same time.
    """
    with pytest.raises(ValueError, match="action_id"):
        journal.append(ENGAGEMENT, event_type, tool="nuclei", payload=payload)


def test_action_events_with_an_action_id_are_accepted(journal):
    journal.append(ENGAGEMENT, TOOL_STARTED, action_id="a-1", tool="nuclei")
    journal.append(
        ENGAGEMENT, TOOL_COMPLETED, action_id="a-1", tool="nuclei", payload={"success": True}
    )

    assert journal.count(ENGAGEMENT) == 2
