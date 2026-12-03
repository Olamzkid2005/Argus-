"""Database-backed shared engagement intelligence: read model (P4).

This module is the dispatcher-owned *reader*. It answers one question for the
dispatcher: "what does this engagement already know, bounded and classified?" —
and it answers it against the canonical stores that already exist:

* ``graph_assets`` / ``graph_asset_observations`` — canonical assets and the raw
  observations behind them, including authentication posture and technology
  fingerprints recorded as asset metadata by the submission path;
* ``graph_nodes`` / ``graph_node_edges`` — facts and concluded objectives;
* ``findings`` — with ``EvidenceStatus.VERIFIED`` granted only when the row is in
  a proven status *and* its evidence passes the same verifier-provenance rule
  the graph goal proof enforces (``database.verification_provenance``);
* ``hypotheses`` — unverified and rejected hypotheses;
* ``engagement_intelligence_directions`` — attempted directions and their
  execution outcome (never a proof of absence);
* ``graph_traces`` — prior tool traces, always ``UNTRUSTED``.

Nothing here is a second knowledge store and nothing here writes. The result is
one immutable :class:`~agent.delegation.intelligence_context.IntelligencePacket`
that the dispatcher puts in a job payload; specialists receive that packet and
no repository, connection, claim token or write capability.

Scope and tenant are resolved once, before any query, and every statement is
engagement-scoped. A missing engagement, a missing owning tenant or an
ownership mismatch fails closed instead of widening a read.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from agent.delegation.intelligence_context import (
    EvidenceStatus,
    IntelligenceItem,
    IntelligencePacket,
    KnowledgeKind,
    PacketBounds,
    sanitize_value,
    section_cap,
)
from database.graph_identity import ASSET_TYPES
from database.verification_provenance import (
    PROVEN_STATUSES,
    verifier_provenance_error,
)

logger = logging.getLogger(__name__)


class ScopeViolation(RuntimeError):
    """Retrieval was refused because the engagement's authority is unknown."""


@dataclass(frozen=True)
class EngagementAuthority:
    """The resolved ownership facts for one engagement (dispatcher-internal).

    Deliberately not part of the agent-facing packet: a specialist needs the
    intelligence, not the tenant authority behind it.
    """

    engagement_id: str
    tenant_id: str
    authorized_scope: dict | str | None


def _cursor(commit: bool = False):
    from database.connection import get_db

    return get_db().connection(commit=commit)


def _iso(value: Any) -> str:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.isoformat()
    return str(value or "")


def resolve_authority(
    engagement_id: str, *, require_tenant: bool = True
) -> EngagementAuthority:
    """Resolve the engagement's tenant and authorized scope.

    Retrieval requires a tenant: with no owner there is no boundary to enforce,
    so :class:`ScopeViolation` is raised and no row is returned. Persistence may
    resolve without one (``require_tenant=False``) so that a legacy engagement
    can still record engagement-scoped findings, while creating no shared
    canonical asset it cannot prove ownership of.
    """
    if not engagement_id:
        raise ScopeViolation("engagement_id is required for intelligence retrieval")
    from psycopg2.extras import RealDictCursor

    with _cursor() as conn:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        try:
            cursor.execute(
                "SELECT id, org_id, authorized_scope FROM engagements WHERE id = %s",
                (engagement_id,),
            )
            row = cursor.fetchone()
        finally:
            cursor.close()
    if row is None:
        raise ScopeViolation(f"engagement {engagement_id} does not exist")
    org_id = row.get("org_id")
    if org_id is None and require_tenant:
        # No owning tenant means there is no boundary to enforce; reading anyway
        # would make every tenant's rows visible to this engagement.
        raise ScopeViolation(
            f"engagement {engagement_id} has no owning tenant; shared intelligence "
            "retrieval is refused"
        )
    return EngagementAuthority(
        engagement_id=str(row["id"]),
        tenant_id=str(org_id) if org_id is not None else "",
        authorized_scope=row.get("authorized_scope"),
    )


def _rows(sql: str, values: tuple[Any, ...]) -> list[dict[str, Any]]:
    from psycopg2.extras import RealDictCursor

    with _cursor() as conn:
        cursor = conn.cursor(cursor_factory=RealDictCursor)
        try:
            cursor.execute(sql, values)
            return [dict(row) for row in cursor.fetchall()]
        finally:
            cursor.close()


class SharedIntelligenceReader:
    """Build one bounded, classified, immutable packet for an engagement."""

    def __init__(
        self,
        engagement_id: str,
        *,
        bounds: PacketBounds | None = None,
        authority: EngagementAuthority | None = None,
    ) -> None:
        self._engagement_id = str(engagement_id)
        self._bounds = bounds or PacketBounds()
        resolved = authority or resolve_authority(self._engagement_id)
        if not resolved.tenant_id:
            raise ScopeViolation(
                f"engagement {self._engagement_id} has no owning tenant; "
                "shared intelligence retrieval is refused"
            )
        self._authority = resolved

    @property
    def authority(self) -> EngagementAuthority:
        return self._authority

    # ----- packet ---------------------------------------------------------

    def packet_for_intent(
        self,
        intent_node_id: str | None = None,
        *,
        bounds: PacketBounds | None = None,
    ) -> IntelligencePacket:
        """Assemble the packet for one intent (or the engagement when None)."""
        effective = bounds or self._bounds
        tenant = self._authority.tenant_id
        engagement = self._engagement_id

        assets, ownership_rejections = self._assets(tenant, effective)
        items: list[IntelligenceItem] = list(assets)
        items.extend(self._observations(tenant, effective))
        items.extend(self._auth_intelligence(tenant, effective))
        items.extend(self._findings(effective))
        items.extend(self._hypotheses(effective))
        items.extend(self._objectives(effective))
        items.extend(self._directions(effective))
        items.extend(self._traces(effective))

        # Per-section caps with a deterministic priority order, so the packet
        # stays bounded as the engagement grows instead of growing with it.
        omitted: dict[str, int] = {}
        kept: list[IntelligenceItem] = []
        used: dict[str, int] = {}
        priority = {
            str(EvidenceStatus.VERIFIED): 0,
            str(EvidenceStatus.OBSERVED): 1,
            str(EvidenceStatus.UNVERIFIED_HYPOTHESIS): 2,
            str(EvidenceStatus.REJECTED_HYPOTHESIS): 3,
            str(EvidenceStatus.UNTRUSTED): 4,
        }
        for item in sorted(
            items, key=lambda entry: (priority.get(entry.evidence_status, 9),)
        ):
            cap = section_cap(item.kind, effective)
            if used.get(item.kind, 0) >= cap:
                omitted[item.kind] = omitted.get(item.kind, 0) + 1
                continue
            used[item.kind] = used.get(item.kind, 0) + 1
            kept.append(item)

        return IntelligencePacket.build(
            engagement_id=engagement,
            intent_node_id=str(intent_node_id or ""),
            items=kept,
            omitted=omitted,
            ownership_rejections=ownership_rejections,
            bounds=effective,
            generated_at=datetime.now(UTC).isoformat(),
        )

    # ----- sections -------------------------------------------------------

    def _assets(
        self, tenant: str, bounds: PacketBounds
    ) -> tuple[list[IntelligenceItem], int]:
        rows = _rows(
            """
            SELECT canonical_key, asset_type, display_value, parent_relationship,
                   first_seen_at, last_seen_at,
                   (SELECT COUNT(*) FROM graph_asset_observations o
                     WHERE o.asset_id = a.id AND o.accepted) AS observation_count
            FROM graph_assets a
            WHERE a.scope_id = %s
              AND (a.tenant_id IS NULL OR a.tenant_id = %s)
            ORDER BY a.last_seen_at DESC
            LIMIT %s
            """,
            (
                self._engagement_id,
                tenant,
                bounds.max_items_per_section + 1,
            ),
        )
        rejected = _rows(
            """
            SELECT COUNT(*) AS n FROM graph_assets
            WHERE scope_id = %s AND tenant_id IS NOT NULL AND tenant_id <> %s
            """,
            (self._engagement_id, tenant),
        )
        rejections = int(rejected[0]["n"]) if rejected else 0
        if rejections:
            logger.warning(
                "shared intelligence: %d asset(s) in scope %s belong to another "
                "tenant and were withheld",
                rejections,
                self._engagement_id,
            )
        items = [
            self._item(
                KnowledgeKind.ASSET,
                row["canonical_key"],
                {
                    "canonical_key": row["canonical_key"],
                    "asset_type": row["asset_type"],
                    "display_value": row["display_value"],
                    "parent_relationship": row["parent_relationship"],
                    "observation_count": int(row["observation_count"] or 0),
                    "first_seen_at": _iso(row["first_seen_at"]),
                    "last_seen_at": _iso(row["last_seen_at"]),
                },
                source_id=f"graph_assets:{row['asset_type']}:{row['canonical_key']}",
                provenance="graph_assets",
                observed_at=_iso(row["last_seen_at"]),
                max_chars=bounds.max_value_chars,
            )
            for row in rows
        ]
        return items, rejections

    def _observations(
        self, tenant: str, bounds: PacketBounds
    ) -> list[IntelligenceItem]:
        rows = _rows(
            """
            SELECT o.observed_value, o.asset_type, o.source, o.confidence,
                   o.observation_count, o.parser_version, o.last_observed_at,
                   a.canonical_key
            FROM graph_asset_observations o
            JOIN graph_assets a ON a.id = o.asset_id
            WHERE o.scope_id = %s AND o.accepted
              AND (o.tenant_id IS NULL OR o.tenant_id = %s)
            ORDER BY o.last_observed_at DESC
            LIMIT %s
            """,
            (
                self._engagement_id,
                tenant,
                bounds.max_items_per_section + 1,
            ),
        )
        return [
            self._item(
                KnowledgeKind.OBSERVATION,
                str(row["observed_value"]),
                {
                    "observed_value": row["observed_value"],
                    "asset_type": row["asset_type"],
                    "asset_key": row["canonical_key"],
                    "source": row["source"],
                    "confidence": row["confidence"],
                    "observation_count": int(row["observation_count"] or 1),
                    "parser_version": row["parser_version"],
                },
                source_id=f"graph_asset_observations:{row['asset_type']}:{row['source']}",
                provenance="graph_asset_observations",
                observed_at=_iso(row["last_observed_at"]),
                max_chars=bounds.max_value_chars,
            )
            for row in rows
        ]

    def _auth_intelligence(
        self, tenant: str, bounds: PacketBounds
    ) -> list[IntelligenceItem]:
        """Authentication posture and identity references recorded on assets.

        Metadata only: the submission path rejects credential material before it
        is written, and this read applies the per-kind allowlist again so a
        legacy row cannot leak a field the contract never allowed.
        """
        rows = _rows(
            """
            SELECT canonical_key, metadata, last_seen_at
            FROM graph_assets
            WHERE scope_id = %s
              AND (tenant_id IS NULL OR tenant_id = %s)
              AND (metadata ? 'auth_context' OR metadata ? 'tech'
                   OR metadata ? 'identities')
            ORDER BY last_seen_at DESC
            LIMIT %s
            """,
            (
                self._engagement_id,
                tenant,
                bounds.max_items_per_section + 1,
            ),
        )
        items: list[IntelligenceItem] = []
        for row in rows:
            metadata = row.get("metadata") or {}
            asset_key = str(row["canonical_key"])
            auth = metadata.get("auth_context") or {}
            if auth:
                items.append(
                    self._item(
                        KnowledgeKind.AUTH_POSTURE,
                        f"auth@{asset_key}",
                        {**auth, "asset_key": asset_key},
                        source_id=f"graph_assets:auth:{asset_key}",
                        provenance="graph_assets.metadata.auth_context",
                        observed_at=_iso(row["last_seen_at"]),
                        max_chars=bounds.max_value_chars,
                    )
                )
            for category, value in (metadata.get("tech") or {}).items():
                if str(value) in ASSET_TYPES:  # never a real fingerprint value
                    continue
                items.append(
                    self._item(
                        KnowledgeKind.TECH_FINGERPRINT,
                        f"{category}@{asset_key}",
                        {"category": category, "value": value, "source": "asset_metadata"},
                        source_id=f"graph_assets:tech:{asset_key}:{category}",
                        provenance="graph_assets.metadata.tech",
                        observed_at=_iso(row["last_seen_at"]),
                        max_chars=bounds.max_value_chars,
                    )
                )
            for reference, identity in (metadata.get("identities") or {}).items():
                if not isinstance(identity, dict):
                    continue
                items.append(
                    self._item(
                        KnowledgeKind.IDENTITY_REF,
                        f"identity@{asset_key}:{reference}",
                        {
                            "role": identity.get("role"),
                            "reference_id": reference,
                            "asset_key": asset_key,
                            "auth_reference": identity.get("auth_reference"),
                        },
                        source_id=f"graph_assets:identities:{asset_key}:{reference}",
                        provenance="graph_assets.metadata.identities",
                        observed_at=_iso(row["last_seen_at"]),
                        max_chars=bounds.max_value_chars,
                    )
                )
        return items

    def _findings(self, bounds: PacketBounds) -> list[IntelligenceItem]:
        rows = _rows(
            """
            SELECT id, type, title, severity, endpoint, status, evidence,
                   source_tool, confidence, created_at
            FROM findings
            WHERE engagement_id = %s
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (self._engagement_id, bounds.max_items_per_section + 1),
        )
        items: list[IntelligenceItem] = []
        for row in rows:
            status = str(row["status"] or "").upper()
            evidence = row.get("evidence") or {}
            provenance_error = verifier_provenance_error(
                evidence, source_tool=row.get("source_tool")
            )
            verified = status in PROVEN_STATUSES and provenance_error is None
            items.append(
                self._item(
                    KnowledgeKind.FINDING,
                    str(row["title"] or row["type"] or "finding")[:120],
                    {
                        "type": row["type"],
                        "title": row["title"],
                        "severity": row["severity"],
                        "endpoint": row["endpoint"],
                        "status": status,
                        "proof_status": (evidence or {}).get("proof_status"),
                        "confidence": row["confidence"],
                        "source_tool": row["source_tool"],
                    },
                    evidence_status=(
                        EvidenceStatus.VERIFIED if verified else EvidenceStatus.OBSERVED
                    ),
                    source_id=f"findings:{row['id']}",
                    provenance=(
                        "findings.status+verifier_provenance"
                        if verified
                        else f"findings.status={status or 'unknown'}"
                    ),
                    observed_at=_iso(row["created_at"]),
                    max_chars=bounds.max_value_chars,
                )
            )
        return items

    def _hypotheses(self, bounds: PacketBounds) -> list[IntelligenceItem]:
        rows = _rows(
            """
            SELECT id, description, status, confidence, root_cause_key, updated_at
            FROM hypotheses
            WHERE engagement_id = %s
            ORDER BY updated_at DESC
            LIMIT %s
            """,
            (self._engagement_id, bounds.max_items_per_section + 1),
        )
        items: list[IntelligenceItem] = []
        for row in rows:
            status = str(row["status"] or "").upper()
            rejected = status == "REJECTED"
            items.append(
                self._item(
                    KnowledgeKind.HYPOTHESIS,
                    str(row["description"] or "hypothesis")[:120],
                    {
                        "description": row["description"],
                        "status": status,
                        "confidence": row["confidence"],
                        "root_cause_key": row["root_cause_key"],
                    },
                    evidence_status=(
                        EvidenceStatus.REJECTED_HYPOTHESIS
                        if rejected
                        else EvidenceStatus.UNVERIFIED_HYPOTHESIS
                    ),
                    source_id=f"hypotheses:{row['id']}",
                    # A CONFIRMED hypothesis is a supported hypothesis, never a
                    # reproduction: it stays in the unverified section.
                    provenance=f"hypotheses.status={status or 'unknown'}",
                    observed_at=_iso(row["updated_at"]),
                    max_chars=bounds.max_value_chars,
                )
            )
        return items

    def _objectives(self, bounds: PacketBounds) -> list[IntelligenceItem]:
        rows = _rows(
            """
            SELECT n.id, n.payload, n.updated_at,
                   f.payload AS fact_payload
            FROM graph_nodes n
            LEFT JOIN graph_node_edges e
              ON e.source_node_id = n.id AND e.edge_type = 'yields'
             AND e.engagement_id = n.engagement_id
            LEFT JOIN graph_nodes f ON f.id = e.target_node_id
            WHERE n.engagement_id = %s AND n.kind = 'intent' AND n.state = 'concluded'
            ORDER BY n.updated_at DESC
            LIMIT %s
            """,
            (self._engagement_id, bounds.max_items_per_section + 1),
        )
        items: list[IntelligenceItem] = []
        for row in rows:
            payload = row.get("payload") or {}
            fact_payload = row.get("fact_payload") or {}
            items.append(
                self._item(
                    KnowledgeKind.OBJECTIVE,
                    str(payload.get("objective") or "objective")[:120],
                    {
                        "objective": payload.get("objective"),
                        "state": "concluded",
                        "summary": (fact_payload or {}).get("summary"),
                    },
                    source_id=f"graph_nodes:{row['id']}",
                    provenance="graph_nodes.intent.concluded",
                    observed_at=_iso(row["updated_at"]),
                    max_chars=bounds.max_value_chars,
                )
            )
        return items

    def _directions(self, bounds: PacketBounds) -> list[IntelligenceItem]:
        rows = _rows(
            """
            SELECT id, objective, tool, outcome, reason, source_specialist,
                   subtask_id, evidence_refs, created_at
            FROM engagement_intelligence_directions
            WHERE engagement_id = %s
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (self._engagement_id, bounds.max_items_per_section + 1),
        )
        return [
            IntelligenceItem(
                kind=KnowledgeKind.DIRECTION,
                evidence_status=EvidenceStatus.OBSERVED,
                source_id=f"directions:{row['id']}",
                label=str(row["objective"] or "attempt")[:120],
                value=sanitize_value(
                    KnowledgeKind.DIRECTION,
                    {
                        "objective": row["objective"],
                        "tool": row["tool"],
                        "reason": row["reason"],
                        "source_specialist": row["source_specialist"],
                    },
                    max_chars=bounds.max_value_chars,
                )[0],
                evidence_refs=tuple(str(ref) for ref in (row["evidence_refs"] or ())),
                provenance="engagement_intelligence_directions",
                outcome=str(row["outcome"]),
                observed_at=_iso(row["created_at"]),
            )
            for row in rows
        ]

    def _traces(self, bounds: PacketBounds) -> list[IntelligenceItem]:
        rows = _rows(
            """
            SELECT id, tool, worker_id, summary, created_at
            FROM graph_traces
            WHERE engagement_id = %s
            ORDER BY created_at DESC
            LIMIT %s
            """,
            (self._engagement_id, section_cap(KnowledgeKind.TRACE, bounds)),
        )
        return [
            self._item(
                KnowledgeKind.TRACE,
                str(row["tool"] or "trace"),
                {
                    "tool": row["tool"],
                    "worker_id": row["worker_id"],
                    "summary": row["summary"],
                },
                evidence_status=EvidenceStatus.UNTRUSTED,
                source_id=f"graph_traces:{row['id']}",
                provenance="graph_traces",
                observed_at=_iso(row["created_at"]),
                max_chars=bounds.max_value_chars,
            )
            for row in rows
        ]

    # ----- helpers --------------------------------------------------------

    @staticmethod
    def _item(
        kind: str,
        label: str,
        value: dict[str, Any],
        *,
        source_id: str,
        provenance: str,
        observed_at: str = "",
        evidence_status: str = EvidenceStatus.OBSERVED,
        max_chars: int = 240,
    ) -> IntelligenceItem:
        clean, _report = sanitize_value(kind, value, max_chars=max_chars)
        return IntelligenceItem(
            kind=kind,
            evidence_status=evidence_status,
            source_id=source_id,
            label=label,
            value=clean,
            provenance=provenance,
            observed_at=observed_at,
        )


__all__ = [
    "EngagementAuthority",
    "ScopeViolation",
    "SharedIntelligenceReader",
    "resolve_authority",
]
