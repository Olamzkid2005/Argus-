"""Execution-scope boundaries for context assembly.

Phase 7, part C: context belongs to the scope that produced it.

The journal is already scoped per engagement, but "the store is scoped" is not
the same claim as "this packet is about the engagement the caller asked for".
Every reconstruction travels through several layers (MCP handler → session →
compactor → memory store), and a bug in any one of them can hand a packet to the
wrong task without raising anything. This module makes the association explicit
and checkable at the point where a packet is rendered or reused, and it is
deliberately small: it holds identifiers and refuses mismatches.

Three rules:

* **A boundary names the scope it belongs to.** Engagement, logical execution
  (continuity), worker session and (optionally) task. Anything narrower is the
  caller's business.
* **A mismatch fails loudly.** :class:`ContextBoundaryError` is raised rather
  than returning an empty or "best effort" packet, because an empty packet looks
  like a fresh engagement and would let a resumed run repeat work.
* **A boundary is never an authorization.** It carries identifiers only. The
  rights to execute continue to come from the deterministic scope/policy checks;
  nothing here can widen scope, skip approval or re-authorize a target.
"""

from __future__ import annotations

from dataclasses import dataclass


class ContextBoundaryError(RuntimeError):
    """Context was about to be used outside the scope it belongs to."""

    def __init__(self, field: str, expected: str, actual: str) -> None:
        super().__init__(
            f"context boundary violation on {field}: expected {expected!r}, "
            f"got {actual!r}; refusing to mix execution scopes"
        )
        self.field = field
        self.expected = expected
        self.actual = actual


@dataclass(frozen=True)
class ContextBoundary:
    """Identifiers of the one execution scope a packet belongs to."""

    engagement_id: str
    continuity_id: str = ""
    session_id: str = ""
    task_id: str = ""

    def _check(self, field: str, expected: str, actual: str) -> None:
        if not expected or not actual:
            # A missing identifier on either side is not proof of a mismatch;
            # the journal's own checks cover incomplete identities.
            return
        if expected != actual:
            raise ContextBoundaryError(field, expected, actual)

    def check_engagement(self, engagement_id: str) -> None:
        self._check("engagement_id", self.engagement_id, engagement_id)

    def check_continuity(self, continuity_id: str) -> None:
        self._check("continuity_id", self.continuity_id, continuity_id)

    def check_session(self, session_id: str) -> None:
        self._check("session_id", self.session_id, session_id)

    def check_task(self, task_id: str) -> None:
        self._check("task_id", self.task_id, task_id)

    def to_dict(self) -> dict:
        return {
            "engagement_id": self.engagement_id,
            "continuity_id": self.continuity_id,
            "session_id": self.session_id,
            "task_id": self.task_id,
        }
