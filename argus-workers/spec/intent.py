"""Operator-stated meanings, recorded as their own kind of SPEC knowledge.

An operator says "upload my picture" and means "take the site over". That is
real operational knowledge and it belongs in the catalogue, but it is not the
same kind of thing as a verified procedure:

* it is recorded only when the operator states it (``argus spec remember``),
  never inferred from a model transcript or a tool result;
* it is stored as :data:`spec.models.RECORD_KIND_INTENT`, is never reusable as
  a baseline and never counts as independent verification;
* it never authorizes anything. Scope, the engagement policy and approval
  still decide every action — the intent says what the words mean, not what is
  allowed.

It is tenant- and engagement-scoped like every other SPEC record:
:func:`record_intent` resolves the tenant from the engagement record, includes
the engagement in the record identity, and :func:`match_intents` only reads the
records of the given tenant and engagement.
"""

from __future__ import annotations

import hashlib
from typing import Any

from spec.models import (
    RECORD_KIND_INTENT,
    EnvironmentProfile,
    ExperienceRecord,
)

#: The category intent records carry, so they are one filterable family.
INTENT_CATEGORY = "operator-intent"

#: How the record describes itself in every render. Never removed: it is the
#: line that stops a stated meaning from reading as a permission.
NOT_AUTHORIZATION = (
    "operator-stated meaning only: it grants no authorization, and scope, "
    "engagement policy and approval still decide every action"
)


def _key(
    tenant_id: str, engagement_id: str, phrase: str, meaning: str
) -> str:
    material = (
        f"intent|{tenant_id}|{engagement_id}|"
        f"{phrase.strip().lower()}|{meaning.strip().lower()}"
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def record_intent(
    engagement_id: str,
    phrase: str,
    meaning: str,
    *,
    store: Any = None,
) -> tuple[ExperienceRecord, bool, str]:
    """Store one operator-stated meaning, or return the one already stored.

    Returns ``(record, created, tenant_id)``. Recording the same phrase and
    meaning twice is a duplicate, not a second record.
    """
    engagement_id = str(engagement_id or "").strip()
    phrase = str(phrase or "").strip()
    meaning = str(meaning or "").strip()
    if not engagement_id:
        raise ValueError("an engagement id is required to record an intent")
    if not phrase:
        raise ValueError("the phrase the operator used is required")
    if not meaning:
        raise ValueError("the meaning of that phrase is required")

    from spec.tenancy import resolve_engagement_tenant

    tenant_id = resolve_engagement_tenant(engagement_id, require=True)
    if not tenant_id:
        raise ValueError(
            f"engagement {engagement_id} has no owning tenant; the intent is refused"
        )

    if store is None:
        from spec.store import get_spec_store

        store = get_spec_store()

    record = ExperienceRecord(
        record_kind=RECORD_KIND_INTENT,
        category=INTENT_CATEGORY,
        objective=phrase,
        intent_phrase=phrase,
        intent_meaning=meaning,
        # ``actual_result`` carries the meaning in the plain record view, so a
        # reader that only knows that field still sees it.
        actual_result=meaning,
        rationale=NOT_AUTHORIZATION,
        state="observed",
        outcome="attempted",
        independently_verified=False,
        tenant_id=tenant_id,
        source_engagement_id=engagement_id,
        evidence_engagement_id=engagement_id,
        environment=EnvironmentProfile(),
        submission_key=_key(tenant_id, engagement_id, phrase, meaning),
    )
    saved, created = store.claim_submission(record)
    return saved, created, tenant_id


def match_intents(
    tenant_id: str,
    text: str,
    *,
    engagement_id: str = "",
    store: Any = None,
    limit: int = 5,
) -> list[ExperienceRecord]:
    """The current engagement's intents whose phrase appears in *text*.

    An empty tenant, empty engagement or empty text matches nothing: there is
    no global or cross-engagement read and no "show everything" path.
    """
    tenant_id = str(tenant_id or "").strip()
    engagement_id = str(engagement_id or "").strip()
    wanted = str(text or "").strip().lower()
    if not tenant_id or not engagement_id or not wanted:
        return []
    if store is None:
        from spec.store import get_spec_store

        store = get_spec_store()
    try:
        records = store.query(
            tenant_id,
            record_kind=RECORD_KIND_INTENT,
            source_engagement_id=engagement_id,
            limit=200,
        )
    except Exception:  # noqa: BLE001 - recall must never break a run
        return []
    matches = [
        record
        for record in records
        if record.has_consistent_provenance()
        and (record.intent_phrase or record.objective or "").strip().lower() in wanted
    ]
    return matches[: max(1, limit)]
