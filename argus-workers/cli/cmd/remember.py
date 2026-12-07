"""``argus remember`` — record an operator hypothesis or observation.

Phase 4. Memory writes currently happen inside the agent loop; an operator had
no supported way to add a note to an engagement's working memory.

The write goes through the existing journal (``ContinuityJournal.append`` →
reducer → ``EngagementMemory``), not into a store directly, so a recorded note
is replayed during recovery exactly like an agent-written one and cannot be
lost by a later reconstruction.

Two hard boundaries, both inherited rather than invented here:

* **Findings are not declarable from the CLI.** ``observation_recorded`` with
  ``kind=finding`` is refused. A finding is recorded by a tool and confirmed by
  a verification contract; a text argument is neither.
* **Verification is not declarable from the CLI.** The reducer confirms a
  finding only on a CONFIRMED status, a REPRODUCED proof status and a named
  verifier, which are supplied by the verifier that ran the proof. Accepting
  them as flags would add a second, weaker proof authority, so this command has
  no such flags and offers no way to set them.

A hypothesis is recorded as a hypothesis (active or rejected) with optional
confidence and evidence references. Evidence references are pointers for a
human to follow; they are not a proof and the output never treats them as one.
"""

from __future__ import annotations

import argparse
import json
import uuid

OBSERVATION_KINDS = ("endpoint", "parameter", "auth", "failure")


def _journal_and_store(args: argparse.Namespace):
    """Return ``(journal, store)`` matching this command's backend.

    In local mode the continuity stores resolve to their own default
    (``ARGUS_CONTINUITY_DB`` or the local assessment database); an explicit
    ``--db`` overrides it. The assessments path is deliberately not reused
    here, because the journal and the assessment rows are separate stores.
    """
    from agent.continuity_memory import get_memory_store
    from agent.continuity_repository import get_continuity_journal

    if getattr(args, "local", False):
        import cli._local_mode as local_mode

        local_mode._apply_local_mode(True, getattr(args, "db", None))
        db_path = getattr(args, "db", None)
        return get_continuity_journal(db_path), get_memory_store(db_path)
    return get_continuity_journal(), get_memory_store()


def _stored_entry(memory, *, text: str, observation_kind: str) -> dict:
    """The entry as the reconstructed memory now holds it."""
    if observation_kind:
        for entry in getattr(memory, "observations", []):
            if str(entry.get("value", "")) == text:
                return dict(entry)
        return {}
    for entry in list(getattr(memory, "active_hypotheses", [])) + list(
        getattr(memory, "rejected_hypotheses", [])
    ):
        if str(entry.get("hypothesis", "")) == text:
            return dict(entry)
    return {}


def cmd_remember(args: argparse.Namespace) -> int:
    """Append one hypothesis/observation event and confirm it reached memory."""
    from agent.continuity_memory import ContinuityMemory
    from agent.continuity_repository import (
        HYPOTHESIS_RECORDED,
        OBSERVATION_RECORDED,
    )

    engagement_id = str(getattr(args, "engagement_id", "") or "")
    text = str(getattr(args, "text", "") or "").strip()
    if not engagement_id:
        print("error: an engagement id is required")
        return 2
    if not text:
        print("error: the text to remember is required")
        return 2

    observation_kind = str(getattr(args, "observation_kind", "") or "").lower()
    if observation_kind and observation_kind not in OBSERVATION_KINDS:
        print(
            "error: --observation-kind must be one of "
            f"{', '.join(OBSERVATION_KINDS)}; findings and verification are "
            "recorded by tools and verifier contracts, not from the CLI"
        )
        return 2

    status = str(getattr(args, "status", "active") or "active").lower()
    if status not in ("active", "rejected"):
        print("error: --status must be 'active' or 'rejected'")
        return 2

    confidence = getattr(args, "confidence", None)
    if confidence is not None:
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            print("error: --confidence must be a number between 0 and 1")
            return 2
        if not 0.0 <= confidence <= 1.0:
            print("error: --confidence must be between 0 and 1")
            return 2

    source_tool = str(getattr(args, "source_tool", "") or "") or "cli"
    evidence = [str(ref) for ref in (getattr(args, "evidence", None) or []) if str(ref)]

    try:
        journal, store = _journal_and_store(args)
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: could not open the continuity journal: {exc}")
        return 2

    if observation_kind:
        event_type = OBSERVATION_RECORDED
        payload = {
            "kind": observation_kind,
            "value": text,
            "source_tool": source_tool,
        }
        action_id = f"cli-remember-{uuid.uuid4()}"
    else:
        event_type = HYPOTHESIS_RECORDED
        payload = {
            "hypothesis": text,
            "status": status,
            "evidence": evidence,
        }
        if confidence is not None:
            payload["confidence"] = confidence
        action_id = ""

    try:
        event = journal.append(
            engagement_id,
            event_type,
            phase="cli",
            tool=source_tool,
            action_id=action_id,
            payload=payload,
        )
    except Exception as exc:  # noqa: BLE001 — reported, not hidden
        print(f"error: the journal refused the entry: {exc}")
        return 1

    result: dict = {
        "engagement_id": engagement_id,
        "recorded": True,
        "event_type": event_type,
        "sequence": event.sequence,
        "backend": getattr(journal, "backend", "unknown"),
        "text": text,
        "kind": observation_kind or "hypothesis",
        "status": status if not observation_kind else "",
        "confidence": confidence,
        "evidence": evidence,
        "source_tool": source_tool,
        "confirmed": False,
    }

    # Confirm the entry survives reconstruction instead of trusting the append.
    try:
        reconstruction = ContinuityMemory(journal, store).reconstruct(engagement_id)
        entry = _stored_entry(
            reconstruction.memory, text=text, observation_kind=observation_kind
        )
        result["in_memory"] = bool(entry)
        result["entry"] = entry
        result["reconstruction_incomplete"] = bool(reconstruction.incomplete)
        result["reconstruction_problems"] = list(reconstruction.problems)
    except Exception as exc:  # noqa: BLE001 — the append already succeeded
        result["in_memory"] = False
        result["reconstruction_error"] = str(exc)

    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, default=str))
    else:
        print(f"Engagement : {engagement_id}")
        print(f"Recorded   : yes ({event_type} #{event.sequence}, {result['backend']})")
        print(f"Kind       : {result['kind']}")
        if not observation_kind:
            print(f"Status     : {status}")
            if confidence is not None:
                print(f"Confidence : {confidence:.2f}")
            print(f"Evidence   : {len(evidence)} reference(s)"
                  + ("" if evidence else " — a hypothesis, not a proof"))
        if result.get("reconstruction_error"):
            print(
                "Memory     : the entry is journaled but could not be re-read: "
                f"{result['reconstruction_error']}"
            )
        elif result.get("in_memory"):
            print("Memory     : visible in reconstructed memory")
        else:
            print("Memory     : journaled, but not present after reconstruction")
        if result.get("reconstruction_incomplete"):
            print("WARNING    : reconstruction reported an incomplete view:")
            for problem in result.get("reconstruction_problems") or []:
                print(f"  ! {problem}")
    return 0 if result.get("in_memory", True) else 1
