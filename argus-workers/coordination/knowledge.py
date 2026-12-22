"""Dual-graph bridge for shared discoveries.

Argus keeps two distinct intelligence structures and the coordination layer must
not become a second graph database:

* the **asset / infrastructure graph** (``graph_assets`` + observations) — updated
  through ``DispatcherGraph`` / ``DualGraphActivator``;
* the **investigation graph** (``graph_nodes`` / ``graph_node_edges``) — updated
  through the same service when a discovery is a hypothesis or investigation
  angle.

The coordination store only records the note + its provenance + a ``graph_ref``
returned by the existing service. Graph writes are delegated through a duck-typed
*port* (defaulting to the orchestrator's ``DualGraphActivator``), so this module
never imports the dispatcher-owned graph write surface and C-18 stays intact.
When no graph service is available (e.g. local SQLite mode without Postgres) the
note is still published and graph integration is simply skipped.
"""

from __future__ import annotations

import logging
from typing import Any

from coordination.models import KnowledgeType, NoteType

logger = logging.getLogger(__name__)

_ASSET_KNOWLEDGE = {
    KnowledgeType.ASSET.value: "app",
    KnowledgeType.SERVICE.value: "service",
    KnowledgeType.ENDPOINT.value: "endpoint",
    KnowledgeType.TECHNOLOGY.value: "service",
    KnowledgeType.AUTH_MECHANISM.value: "endpoint",
    KnowledgeType.AUTHORIZATION.value: "endpoint",
    KnowledgeType.RESTRICTION.value: "service",
}


class KnowledgeBridge:
    """Forwards shared discoveries to the existing dual-graph services."""

    def __init__(self, graph_port: Any | None = None) -> None:
        self.graph_port = graph_port

    @property
    def available(self) -> bool:
        return self.graph_port is not None

    def publish(self, note: dict[str, Any]) -> str:
        """Update the appropriate graph for a published note; return a graph ref.

        Returns an empty string when the port is unavailable or the note carries
        nothing for either graph; failures are logged and never block the note.
        """
        if self.graph_port is None:
            return ""
        note_type = str(note.get("note_type") or "")
        knowledge_type = str(note.get("knowledge_type") or "")
        target = str(note.get("target") or "").strip()
        evidence_refs = list(note.get("evidence_refs") or [])
        evidence_ref = evidence_refs[0] if evidence_refs else ""
        source = f"agent:{note.get('author_agent_id')}"
        try:
            asset_type = _ASSET_KNOWLEDGE.get(knowledge_type)
            if note_type in (
                NoteType.DISCOVERY.value,
                NoteType.OBSERVATION.value,
                NoteType.RELATIONSHIP.value,
            ) and asset_type and target:
                recorder = getattr(self.graph_port, "record_recon_asset", None)
                if recorder is not None:
                    result = recorder(
                        asset_type,
                        target,
                        source=source,
                        evidence_ref=evidence_ref,
                    )
                    return _graph_ref(result, note, "asset")
            if note_type == NoteType.HYPOTHESIS.value or knowledge_type == KnowledgeType.HYPOTHESIS.value:
                recorder = getattr(self.graph_port, "record_hypothesis", None)
                if recorder is not None:
                    result = recorder(
                        str(note.get("note_id") or ""),
                        str(note.get("content") or note.get("title") or ""),
                        evidence_refs=tuple(evidence_refs),
                    )
                    return _graph_ref(result, note, "investigation")
            if note_type == NoteType.RECOMMENDATION.value and knowledge_type == KnowledgeType.NEXT_STEP.value:
                linker = getattr(self.graph_port, "link_evidence_to_entity", None)
                if linker is not None and evidence_ref:
                    # Investigation-angle discovery: record as a planner hint.
                    rec = getattr(self.graph_port, "record_hypothesis", None)
                    if rec is not None:
                        result = rec(
                            str(note.get("note_id") or ""),
                            str(note.get("content") or note.get("title") or ""),
                            evidence_refs=tuple(evidence_refs),
                        )
                        return _graph_ref(result, note, "investigation")
        except Exception as exc:  # noqa: BLE001 - graph failure never loses the note
            logger.debug("graph bridge skipped note %s: %s", note.get("note_id"), exc)
        return ""

    def link_finding(self, note: dict[str, Any]) -> str:
        """Optionally link an existing finding record to the investigation graph."""
        if self.graph_port is None:
            return ""
        finding_ids = list(note.get("finding_ids") or [])
        recorder = getattr(self.graph_port, "record_finding", None)
        if not finding_ids or recorder is None:
            return ""
        refs: list[str] = []
        for finding_id in finding_ids:
            try:
                result = recorder(
                    str(finding_id),
                    str(note.get("title") or "finding"),
                    evidence_refs=tuple(note.get("evidence_refs") or ()),
                    asset_key=str(note.get("target") or "") or None,
                )
                ref = _graph_ref(result, note, "finding")
                if ref:
                    refs.append(ref)
            except Exception:  # noqa: BLE001
                continue
        return ",".join(refs)


def _graph_ref(result: Any, note: dict[str, Any], kind: str) -> str:
    if isinstance(result, str) and result:
        return result
    if isinstance(result, dict):
        for key in ("node_id", "anchor_id", "asset_id", "id"):
            if result.get(key):
                return f"graph:{kind}:{result[key]}"
    return f"graph:{kind}:note:{note.get('note_id') or ''}"


def default_graph_port(engagement_id: str) -> Any | None:
    """Best-effort real DualGraphActivator (orchestrator-owned, Postgres only)."""
    try:
        from orchestrator_pkg.planning.engagement_intelligence import (
            EngagementIntelligenceRuntime,
        )
        from orchestrator_pkg.planning.spec_graph_activation import DualGraphActivator

        graph = EngagementIntelligenceRuntime._default_graph()
        if graph is None:
            return None
        return DualGraphActivator(graph, engagement_id)
    except Exception as exc:  # noqa: BLE001 - optional dependency / local mode
        logger.debug("dual graph port unavailable for %s: %s", engagement_id, exc)
        return None


__all__ = ["KnowledgeBridge", "default_graph_port"]
