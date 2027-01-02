"""Observation-driven hypothesis generation.

Turns structured runtime observations into falsifiable security hypotheses
without requiring a scanner finding. Observed facts are kept separate from
interpretation: an HTTP 403 is an observed response, and an HTTP 200 is also
just an observed response. A hypothesis names the behavior suspected, the
explanation proposed, the evidence that would support or refute it and the
uncertainty that remains.

The optional LLM proposer can suggest hypotheses, but every proposal is
validated against the real engagement observations before it is persisted.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

HYPOTHESIS_STATUSES = (
    "PROPOSED",
    "ACTIVE",
    "SUPPORTED",
    "REFUTED",
    "INCONCLUSIVE",
    "SUPERSEDED",
)
_SUPPORTIVE_STATUSES = frozenset({"SUPPORTED", "REFUTED", "INCONCLUSIVE"})


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _digest(*parts: Any) -> str:
    encoded = json.dumps(parts, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:24]


def _string_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if item is not None and str(item).strip()]
    return [str(value)] if str(value).strip() else []


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(str(item).strip() for item in values if str(item).strip()))


def _normalize_text(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def observation_to_dict(observation: Any) -> dict[str, Any] | None:
    """Accept an Observation dataclass or mapping; reject invalid records."""
    if isinstance(observation, Mapping):
        raw = dict(observation)
    elif hasattr(observation, "to_dict") and callable(observation.to_dict):
        try:
            raw = dict(observation.to_dict())
        except Exception:
            return None
    else:
        raw = {
            key: getattr(observation, key)
            for key in (
                "engagement_id",
                "kind",
                "value",
                "observation_id",
                "subject",
                "target",
                "status_code",
                "facts",
                "evidence_ref",
                "source_tool",
                "action_id",
                "observed_at",
            )
            if hasattr(observation, key)
        }
    observation_id = str(raw.get("observation_id") or raw.get("id") or "").strip()
    engagement_id = str(raw.get("engagement_id") or "").strip()
    kind = str(raw.get("kind") or "").strip()
    value = str(raw.get("value") or "").strip()
    facts = raw.get("facts")
    if not isinstance(facts, Mapping):
        facts = {}
    if not value:
        # Repository observation rows persist structured fields rather than a
        # separate value column; reconstruct a stable descriptive value.
        parts = [kind]
        subject = str(raw.get("subject") or "").strip()
        target = str(raw.get("target") or "").strip()
        if subject:
            parts.append(subject)
        elif target:
            parts.append(target)
        status = raw.get("status_code")
        if isinstance(status, int) and not isinstance(status, bool):
            parts.append(f"HTTP {status}")
        value = " ".join(part for part in parts if part).strip()
    if not observation_id or not engagement_id or not kind or not value:
        return None
    status_code = raw.get("status_code")
    if not isinstance(status_code, int) or isinstance(status_code, bool):
        nested = facts.get("status_code")
        status_code = nested if isinstance(nested, int) and not isinstance(nested, bool) else None
    evidence_ref = str(
        raw.get("evidence_ref") or f"observation:{observation_id}"
    ).strip()
    return {
        "observation_id": observation_id,
        "engagement_id": engagement_id,
        "kind": kind,
        "value": value,
        "subject": str(raw.get("subject") or value),
        "target": str(raw.get("target") or facts.get("endpoint") or ""),
        "status_code": status_code,
        "facts": dict(facts),
        "evidence_ref": evidence_ref,
        "source_tool": str(raw.get("source_tool") or ""),
        "action_id": str(raw.get("action_id") or ""),
        "observed_at": str(raw.get("observed_at") or _now_iso()),
        "identity": str(
            facts.get("identity") or facts.get("principal") or facts.get("actor") or ""
        ),
    }


def normalize_observations(
    observations: Iterable[Any], engagement_id: str
) -> list[dict[str, Any]]:
    """Return unique, in-scope, evidence-bearing observations."""
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in observations:
        record = observation_to_dict(item)
        if record is None:
            continue
        if record["engagement_id"] != str(engagement_id):
            continue
        if not record["evidence_ref"] or record["observation_id"] in seen:
            continue
        seen.add(record["observation_id"])
        normalized.append(record)
    return normalized


@dataclass
class HypothesisDraft:
    statement: str
    security_question: str
    suspected_behavior: str
    explanation: str
    target_entities: tuple[str, ...] = ()
    source_observation_ids: tuple[str, ...] = ()
    supporting_evidence_refs: tuple[str, ...] = ()
    supporting_criteria: tuple[str, ...] = ()
    disconfirming_criteria: tuple[str, ...] = ()
    uncertainty: str = ""
    confidence: float = 0.5
    family: str = "observation_anomaly"
    created_by: str = "deterministic"
    reason_refs: tuple[str, ...] = ()

    def canonical_key(self, engagement_id: str, evidence_signature: str = "") -> str:
        # The question + target + family identify the investigation. New
        # evidence for the same question merges into the existing hypothesis
        # instead of creating a duplicate; evidence references are still
        # validated and stored on the record.
        return "hypothesis:" + _digest(
            str(engagement_id),
            _normalize_text(self.security_question),
            tuple(sorted(_normalize_text(item) for item in self.target_entities)),
            self.family,
        )


def _evidence_signature(observations: Sequence[Mapping[str, Any]]) -> str:
    pairs = sorted(
        (
            str(item.get("observation_id") or ""),
            str(item.get("kind") or ""),
            str(item.get("status_code") if item.get("status_code") is not None else ""),
        )
        for item in observations
    )
    return _digest(pairs)


def _target_for(obs: Mapping[str, Any]) -> str:
    target = str(obs.get("target") or "").strip()
    if target:
        return target
    facts = obs.get("facts") or {}
    endpoint = str(facts.get("endpoint") or facts.get("resource") or "").strip()
    return endpoint or str(obs.get("subject") or "").strip()


def _identity_for(obs: Mapping[str, Any]) -> str:
    return str(obs.get("identity") or "").strip()


def _status(obs: Mapping[str, Any]) -> int | None:
    value = obs.get("status_code")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    facts = obs.get("facts") or {}
    nested = facts.get("status_code")
    if isinstance(nested, int) and not isinstance(nested, bool):
        return nested
    return None


def _endpoint_path(target: str) -> str:
    if not target:
        return ""
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(target)
    except ValueError:
        return target
    return parsed.path or target


def _is_allowed(obs: Mapping[str, Any]) -> bool | None:
    facts = obs.get("facts") or {}
    for key in ("allowed", "authorized", "accessible"):
        value = facts.get(key)
        if isinstance(value, bool):
            return value
    denied = facts.get("denied")
    if isinstance(denied, bool):
        return not denied
    status = _status(obs)
    if status is not None:
        return status < 400
    return None


def deterministic_hypotheses(
    observations: Sequence[Mapping[str, Any]],
    engagement_id: str,
    *,
    context: Mapping[str, Any] | None = None,
) -> list[HypothesisDraft]:
    """Rule-based observation analysis producing security implications."""
    ctx = dict(context or {})
    drafts: list[HypothesisDraft] = []
    http = [
        obs
        for obs in observations
        if obs["kind"] in {"http_response", "authorization"}
    ]
    if http:
        drafts.extend(_authorization_differentials(http, engagement_id, ctx))
        drafts.extend(_server_error_hypotheses(http))
    drafts.extend(_state_transition_hypotheses(observations))
    drafts.extend(_cross_endpoint_hypotheses(observations, ctx))
    drafts.extend(_parameter_anomaly_hypotheses(http))
    drafts.extend(_blocker_hypotheses(observations))
    return _dedupe_drafts(drafts)


def _dedupe_drafts(drafts: Iterable[HypothesisDraft]) -> list[HypothesisDraft]:
    result: list[HypothesisDraft] = []
    by_key: dict[tuple[str, str, tuple[str, ...]], HypothesisDraft] = {}
    for draft in drafts:
        key = (
            _normalize_text(draft.security_question),
            draft.family,
            tuple(sorted(_normalize_text(item) for item in draft.target_entities)),
        )
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = draft
            result.append(draft)
            continue
        # New evidence for the same investigation merges into the existing
        # hypothesis; dropping it would hide observations that support or
        # refute the same question.
        existing.source_observation_ids = tuple(
            _unique([*existing.source_observation_ids, *draft.source_observation_ids])
        )
        existing.supporting_evidence_refs = tuple(
            _unique([*existing.supporting_evidence_refs, *draft.supporting_evidence_refs])
        )
        existing.supporting_criteria = tuple(
            _unique([*existing.supporting_criteria, *draft.supporting_criteria])
        )
        existing.disconfirming_criteria = tuple(
            _unique([*existing.disconfirming_criteria, *draft.disconfirming_criteria])
        )
        existing.reason_refs = tuple(
            _unique([*existing.reason_refs, *draft.reason_refs])
        )
        existing.confidence = max(existing.confidence, draft.confidence)
        if not existing.uncertainty and draft.uncertainty:
            existing.uncertainty = draft.uncertainty
    return result


def _authorization_differentials(
    observations: Sequence[Mapping[str, Any]],
    engagement_id: str,
    context: Mapping[str, Any],
) -> list[HypothesisDraft]:
    drafts: list[HypothesisDraft] = []
    ctx = dict(context or {})
    by_subject: dict[str, list[Mapping[str, Any]]] = {}
    for obs in observations:
        subject = str(obs.get("subject") or "").strip()
        target = _target_for(obs)
        key = subject or _endpoint_path(target) or target
        if not key:
            continue
        by_subject.setdefault(key, []).append(obs)
    configured_identities = {
        str(item) for item in (context.get("identities") or []) if str(item).strip()
    }
    for subject, group in sorted(by_subject.items()):
        identities = {
            _identity_for(obs)
            for obs in group
            if _identity_for(obs)
        }
        statuses = {_status(obs) for obs in group if _status(obs) is not None}
        allowed_by_identity: dict[str, bool] = {}
        for obs in group:
            identity = _identity_for(obs)
            allowed = _is_allowed(obs)
            if identity and allowed is not None:
                allowed_by_identity.setdefault(identity, allowed)
        # 1. Explicit owner / resource observation by one identity and a
        #    successful access by another identity.
        owners = {
            str((obs.get("facts") or {}).get("owner") or "").strip()
            for obs in group
            if str((obs.get("facts") or {}).get("owner") or "").strip()
        }
        owner = (ctx.get("owner_identity") or (sorted(owners)[0] if owners else "") or "").strip()
        cross_identity_success = [
            identity
            for identity, allowed in allowed_by_identity.items()
            if allowed and owner and identity != owner
        ]
        if cross_identity_success:
            actor = sorted(cross_identity_success)[0]
            source = [obs for obs in group if _identity_for(obs) in {actor, owner}]
            drafts.append(
                HypothesisDraft(
                    family="authorization_boundary",
                    statement=(
                        f"{actor} may be able to access a resource belonging to {owner} "
                        f"at {subject}."
                    ),
                    security_question=(
                        f"Can identity {actor} access the resource owned by {owner} at {subject}?"
                    ),
                    suspected_behavior="cross-user resource access without an ownership check",
                    explanation=(
                        f"An HTTP response for {actor} reported access to a resource whose "
                        f"ownership indicator identifies {owner}; this is an interpretation "
                        "of the observed response, not a confirmed vulnerability."
                    ),
                    target_entities=tuple(
                        _unique(
                            [
                                subject,
                                *[_target_for(obs) for obs in source],
                                "resource:" + (ctx.get("resource") or subject),
                                f"identity:{actor}",
                                f"identity:{owner}",
                            ]
                        )
                    ),
                    source_observation_ids=tuple(
                        obs["observation_id"] for obs in source
                    ),
                    supporting_evidence_refs=tuple(
                        obs["evidence_ref"] for obs in source
                    ),
                    supporting_criteria=(
                        f"the resource at {subject} returns {owner}'s data to {actor}",
                        "an authorized owner control succeeds while an unauthenticated control is denied",
                    ),
                    disconfirming_criteria=(
                        f"the same denial or redirection is returned to {actor} as to an unauthorized control",
                        f"the response does not contain {owner}'s resource data",
                    ),
                    uncertainty=(
                        "Response structure and ownership indicators must be verified with a "
                        "control identity; an HTTP 200 alone does not prove unauthorized access."
                    ),
                    confidence=0.62,
                )
            )
        # 2. Two explicit identities get different authorization outcomes for
        #    the same subject, without a recorded owner.
        positive = sorted(identity for identity, ok in allowed_by_identity.items() if ok)
        negative = sorted(identity for identity, ok in allowed_by_identity.items() if not ok)
        if positive and negative and not cross_identity_success:
            actor = negative[0]
            allowed_actor = positive[0]
            source = [
                obs
                for obs in group
                if _identity_for(obs) in {actor, allowed_actor}
            ]
            drafts.append(
                HypothesisDraft(
                    family="role_or_identity_boundary",
                    statement=(
                        f"Identity {actor} receives a different authorization outcome than "
                        f"{allowed_actor} at {subject}."
                    ),
                    security_question=(
                        f"Does the authorization boundary at {subject} correctly distinguish "
                        f"{actor} from {allowed_actor}?"
                    ),
                    suspected_behavior=(
                        "differential authorization behavior between two identities"
                    ),
                    explanation=(
                        f"{allowed_actor} received an allowed response while {actor} was denied "
                        f"at {subject}. The difference is observed behavior; whether it is "
                        "intended must be compared against the configured roles and ownership."
                    ),
                    target_entities=tuple(
                        _unique(
                            [
                                subject,
                                *[_target_for(obs) for obs in source],
                                f"identity:{actor}",
                                f"identity:{allowed_actor}",
                            ]
                        )
                    ),
                    source_observation_ids=tuple(obs["observation_id"] for obs in source),
                    supporting_evidence_refs=tuple(obs["evidence_ref"] for obs in source),
                    supporting_criteria=(
                        f"{actor} can invoke the restricted operation at {subject}",
                        "the restricted identity's role is lower than the allowed identity's role",
                    ),
                    disconfirming_criteria=(
                        "the differential is fully explained by documented role permissions",
                        f"{actor} is legitimately authorized for the same operation",
                    ),
                    uncertainty=(
                        "Role definitions and resource ownership are not yet established; "
                        "the difference alone is not proof of a broken boundary."
                    ),
                    confidence=0.55,
                )
            )
        # 3. A successful unauthenticated response on a protected-looking
        #    endpoint, or an explicit unauthenticated request returning 2xx.
        anonymous = [
            obs
            for obs in group
            if not _identity_for(obs)
            and (
                str((obs.get("facts") or {}).get("auth_state") or "").lower()
                in {"unauthenticated", "anonymous", "none"}
                or (obs.get("facts") or {}).get("unauthenticated") is True
            )
            and (_is_allowed(obs) is True)
        ]
        if anonymous:
            source = anonymous
            drafts.append(
                HypothesisDraft(
                    family="authentication_boundary",
                    statement=(
                        f"An unauthenticated client may reach protected behavior at {subject}."
                    ),
                    security_question=(
                        f"Can the resource at {subject} be accessed without authentication?"
                    ),
                    suspected_behavior="missing authentication boundary",
                    explanation=(
                        f"An unauthenticated request returned a successful HTTP response at "
                        f"{subject}. This is an observation that merits verification, not a "
                        "finding."
                    ),
                    target_entities=tuple(
                        _unique([subject, *[_target_for(obs) for obs in source]])
                    ),
                    source_observation_ids=tuple(obs["observation_id"] for obs in source),
                    supporting_evidence_refs=tuple(obs["evidence_ref"] for obs in source),
                    supporting_criteria=(
                        f"an unauthenticated request to {subject} returns protected resource data",
                        "an authenticated owner control confirms the resource is normally protected",
                    ),
                    disconfirming_criteria=(
                        "the endpoint is documented as public",
                        "an unauthenticated control returns the same public content and no protected data",
                    ),
                    uncertainty="The endpoint's intended authentication requirement is unknown.",
                    confidence=0.5,
                )
            )
        # 4. Parameters accepted/rejected unexpectedly for a sensitive operation.
        if (
            configured_identities
            and statuses
            and 200 in statuses
            and len(identities) == 1
            and any(
                key in _normalize_text(subject)
                for key in ("admin", "internal", "transfer", "delete", "user", "account", "role")
            )
        ):
            actor = next(iter(identities))
            source = list(group)
            drafts.append(
                HypothesisDraft(
                    family="role_boundary",
                    statement=(
                        f"Sensitive behavior at {subject} returned HTTP 200 for identity {actor}."
                    ),
                    security_question=(
                        f"Can the configured identity {actor} invoke the restricted operation at {subject}?"
                    ),
                    suspected_behavior="restricted operation accepted for a lower-privilege identity",
                    explanation=(
                        f"Identity {actor} received a successful response at {subject}. "
                        "The endpoint name suggests a restricted operation, so the role "
                        "boundary needs a control comparison."
                    ),
                    target_entities=(subject, _target_for(group[0]), f"identity:{actor}"),
                    source_observation_ids=tuple(obs["observation_id"] for obs in source),
                    supporting_evidence_refs=tuple(obs["evidence_ref"] for obs in source),
                    supporting_criteria=(
                        f"{actor}'s role should be denied the operation at {subject}",
                        "a privileged control identity is allowed the same operation",
                    ),
                    disconfirming_criteria=(
                        f"{actor} is legitimately assigned the privileged role",
                        "the operation performs no restricted state change",
                    ),
                    uncertainty="The actor's role and the endpoint's intended authorization are not yet verified.",
                    confidence=0.45,
                )
            )
    return drafts


def _server_error_hypotheses(
    observations: Sequence[Mapping[str, Any]],
) -> list[HypothesisDraft]:
    drafts: list[HypothesisDraft] = []
    for obs in observations:
        status = _status(obs)
        if status is None or status < 500:
            continue
        facts = obs.get("facts") or {}
        subject = str(obs.get("subject") or obs.get("value") or "endpoint")
        target = _target_for(obs)
        parameter = str(facts.get("parameter") or "").strip()
        drafts.append(
            HypothesisDraft(
                family="input_handling_anomaly",
                statement=(
                    f"Input handling at {subject} may be unsafe because the request "
                    f"produced HTTP {status}."
                ),
                security_question=(
                    f"Does the anomalous input{(' to parameter ' + parameter) if parameter else ''} "
                    f"at {subject} trigger unsafe error handling rather than a benign validation error?"
                ),
                suspected_behavior="unexpected server error on user-controlled input",
                explanation=(
                    f"The observed response was HTTP {status} for {subject}. A server error is "
                    "an observation; it does not by itself establish an injection or crash vulnerability."
                ),
                target_entities=tuple(_unique([subject, target, parameter and f"parameter:{parameter}"]))
                if parameter
                else tuple(_unique([subject, target])),
                source_observation_ids=(obs["observation_id"],),
                supporting_evidence_refs=(obs["evidence_ref"],),
                supporting_criteria=(
                    "the server error reproduces only with the anomalous input, not a benign control",
                    "the error body exposes stack, database or internal behavior",
                ),
                disconfirming_criteria=(
                    "a benign input produces the same server error",
                    "the error response is a generic validation error with no sensitive detail",
                ),
                uncertainty="A 5xx response can be caused by many non-security faults.",
                confidence=0.4,
            )
        )
    return drafts


def _state_transition_hypotheses(
    observations: Sequence[Mapping[str, Any]],
) -> list[HypothesisDraft]:
    drafts: list[HypothesisDraft] = []
    for obs in observations:
        if obs["kind"] != "state_transition":
            continue
        facts = obs.get("facts") or {}
        before = facts.get("state_before")
        after = facts.get("state_after")
        transition = str(facts.get("transition") or obs.get("value") or "").strip()
        resource = str(
            facts.get("resource") or obs.get("subject") or _target_for(obs)
        ).strip()
        prereq_met = facts.get("prerequisite_met")
        skipped = facts.get("skipped_prerequisite") is True or prereq_met is False
        if not skipped:
            text = _normalize_text(f"{transition} {before} {after} {obs.get('value')}")
            skipped = any(
                marker in text
                for marker in ("skip", "without prerequisite", "bypass", "direct", "premature")
            )
        changed = before != after and after not in (None, "")
        if skipped or (changed and facts.get("allowed") is True):
            security_question = (
                f"Can the state transition {transition or 'protected transition'} on "
                f"{resource} be reached without its required prerequisite state?"
            )
            drafts.append(
                HypothesisDraft(
                    family="workflow_state",
                    statement=(
                        f"The workflow transition at {resource or obs.get('subject')} may not "
                        "enforce its prerequisite state."
                    ),
                    security_question=security_question,
                    suspected_behavior="state transition reached without its prerequisite",
                    explanation=(
                        f"Observed state change {before!r} -> {after!r} for {transition!r} at "
                        f"{resource!r}. The transition was observed; whether the prerequisite "
                        "was actually unmet must be verified."
                    ),
                    target_entities=tuple(
                        _unique([resource, _target_for(obs), f"transition:{transition}"])
                    ),
                    source_observation_ids=(obs["observation_id"],),
                    supporting_evidence_refs=(obs["evidence_ref"],),
                    supporting_criteria=(
                        f"the transition changes state from {before!r} to {after!r} while the prerequisite is unmet",
                        "a control request with the prerequisite satisfied behaves differently",
                    ),
                    disconfirming_criteria=(
                        "the prerequisite was actually satisfied before the transition",
                        "the transition is permitted by the documented workflow",
                    ),
                    uncertainty="The intended workflow rules are not yet established.",
                    confidence=0.58,
                )
            )
    return drafts


def _cross_endpoint_hypotheses(
    observations: Sequence[Mapping[str, Any]],
    context: Mapping[str, Any],
) -> list[HypothesisDraft]:
    drafts: list[HypothesisDraft] = []
    resource_endpoints: dict[str, list[Mapping[str, Any]]] = {}
    for obs in observations:
        facts = obs.get("facts") or {}
        resource = str(
            facts.get("resource")
            or facts.get("resource_id")
            or facts.get("created_resource")
            or ""
        ).strip()
        if resource:
            resource_endpoints.setdefault(resource, []).append(obs)
    for resource, group in sorted(resource_endpoints.items()):
        endpoints = _unique(
            _target_for(obs) or str(obs.get("subject") or "") for obs in group
        )
        if len(endpoints) < 2:
            continue
        creators = [
            obs
            for obs in group
            if str((obs.get("facts") or {}).get("operation") or "").lower()
            in {"create", "creates", "write", "registration", "register"}
            or (obs.get("facts") or {}).get("created_resource")
        ]
        referencers = [
            obs
            for obs in group
            if str((obs.get("facts") or {}).get("operation") or "").lower()
            in {"reference", "references", "trigger", "use", "access", "read", "update", "delete"}
            or (obs.get("facts") or {}).get("referenced_resource")
        ]
        if creators and referencers:
            source = _unique(
                obs["observation_id"] for obs in (creators + referencers)
            )
            evidence = _unique(obs["evidence_ref"] for obs in (creators + referencers))
            creator_ep = _target_for(creators[0])
            consumer_ep = _target_for(referencers[0])
            drafts.append(
                HypothesisDraft(
                    family="cross_endpoint",
                    statement=(
                        f"Two endpoints may compose into an unauthorized workflow around "
                        f"resource {resource}."
                    ),
                    security_question=(
                        f"Can operations at {creator_ep or 'the creating endpoint'} and "
                        f"{consumer_ep or 'the referencing endpoint'} be combined into an "
                        f"unauthorized workflow on resource {resource}?"
                    ),
                    suspected_behavior="cross-endpoint workflow composition violation",
                    explanation=(
                        f"Endpoint {creator_ep or 'A'} created or wrote resource {resource} and "
                        f"endpoint {consumer_ep or 'B'} referenced it. Each operation may be "
                        "legitimate alone; their relationship is an investigation opportunity."
                    ),
                    target_entities=tuple(
                        _unique(
                            [
                                resource,
                                creator_ep,
                                consumer_ep,
                                *endpoints,
                            ]
                        )
                    ),
                    source_observation_ids=tuple(source),
                    supporting_evidence_refs=tuple(evidence),
                    supporting_criteria=(
                        f"a resource created through {creator_ep} can be acted on through {consumer_ep} by a different identity",
                        "the combined sequence changes sensitive state without authorization",
                    ),
                    disconfirming_criteria=(
                        "the referencing endpoint enforces ownership and authorization for the creating identity",
                        "the resource is not security-relevant or the combined operation is documented",
                    ),
                    uncertainty=(
                        "Graph connectivity is not exploitability; the composed operations must "
                        "be executed and verified through authorized controls."
                    ),
                    confidence=0.54,
                )
            )
    # Explicit relationship observations that mention a create/reference pair.
    relationships = [obs for obs in observations if obs["kind"] == "relationship"]
    for obs in relationships:
        facts = obs.get("facts") or {}
        rel_type = str(facts.get("relationship_type") or "").upper()
        if rel_type not in {"REFERENCES", "CREATES", "OWNS", "CAN_ACCESS"}:
            continue
    return drafts


def _parameter_anomaly_hypotheses(
    observations: Sequence[Mapping[str, Any]],
) -> list[HypothesisDraft]:
    drafts: list[HypothesisDraft] = []
    for obs in observations:
        facts = obs.get("facts") or {}
        parameter = str(facts.get("parameter") or "").strip()
        if not parameter:
            continue
        accepted = facts.get("accepted")
        rejected = facts.get("rejected")
        expected_rejection = facts.get("expected") == "rejected" or facts.get("unexpected") is True
        if accepted is True and (expected_rejection or rejected is False):
            subject = str(obs.get("subject") or obs.get("value") or "endpoint")
            drafts.append(
                HypothesisDraft(
                    family="parameter_validation",
                    statement=(
                        f"Parameter {parameter} may be accepted where input validation should reject it."
                    ),
                    security_question=(
                        f"Does {subject} improperly accept parameter {parameter} that should be rejected?"
                    ),
                    suspected_behavior="unexpected parameter acceptance",
                    explanation=(
                        f"The response recorded parameter {parameter} as accepted at {subject} "
                        "where a rejection was expected. This is observed behavior that needs a "
                        "control comparison."
                    ),
                    target_entities=tuple(
                        _unique([subject, _target_for(obs), f"parameter:{parameter}"])
                    ),
                    source_observation_ids=(obs["observation_id"],),
                    supporting_evidence_refs=(obs["evidence_ref"],),
                    supporting_criteria=(
                        f"the anomalous value of {parameter} is accepted and produces an observable effect",
                        "a benign control value behaves differently",
                    ),
                    disconfirming_criteria=(
                        "the parameter value is accepted by documented design",
                        "the control and anomalous values behave identically",
                    ),
                    uncertainty="The intended parameter validation rules are unknown.",
                    confidence=0.45,
                )
            )
    return drafts


def _blocker_hypotheses(
    observations: Sequence[Mapping[str, Any]],
) -> list[HypothesisDraft]:
    drafts: list[HypothesisDraft] = []
    for obs in observations:
        if obs["kind"] != "failure":
            continue
        facts = obs.get("facts") or {}
        blocker = str(
            facts.get("blocker")
            or facts.get("missing_prerequisite")
            or facts.get("required_prerequisite")
            or ""
        ).strip()
        if not blocker:
            continue
        drafts.append(
            HypothesisDraft(
                family="investigation_blocker",
                statement=(
                    f"Investigation execution failed because prerequisite {blocker} may be missing."
                ),
                security_question=(
                    f"Is the failed execution blocked by missing prerequisite {blocker} "
                    "rather than by the absence of the behavior?"
                ),
                suspected_behavior="investigation blocker caused by a missing prerequisite",
                explanation=(
                    f"A tool failure observation named {blocker!r} as a blocker. Resolving the "
                    "prerequisite is required before a security question can be answered."
                ),
                target_entities=tuple(_unique([_target_for(obs), f"prerequisite:{blocker}"])),
                source_observation_ids=(obs["observation_id"],),
                supporting_evidence_refs=(obs["evidence_ref"],),
                supporting_criteria=(
                    f"establishing {blocker} allows the blocked investigation step to execute",
                ),
                disconfirming_criteria=(
                    "the step fails with the same outcome after the prerequisite is established",
                ),
                uncertainty="A tool failure can be transient and may not be caused by the named blocker.",
                confidence=0.35,
            )
        )
    return drafts


def validate_hypothesis_evidence(
    hypothesis: Mapping[str, Any],
    observations: Sequence[Mapping[str, Any]],
    engagement_id: str,
) -> list[str]:
    """Validate evidence references and engagement scope of one hypothesis."""
    errors: list[str] = []
    if str(hypothesis.get("engagement_id") or "") != str(engagement_id):
        errors.append("engagement scope mismatch")
    statement = str(
        hypothesis.get("statement") or hypothesis.get("description") or ""
    ).strip()
    if not statement:
        errors.append("hypothesis statement is required")
    source_ids = _string_list(
        hypothesis.get("source_observation_ids")
        or hypothesis.get("observation_ids")
    )
    if not source_ids:
        errors.append("at least one source observation is required")
    by_id = {obs["observation_id"]: obs for obs in observations}
    for observation_id in source_ids:
        obs = by_id.get(observation_id)
        if obs is None:
            errors.append(f"observation {observation_id!r} not found in engagement")
            continue
        if not str(obs.get("evidence_ref") or "").strip():
            errors.append(f"observation {observation_id!r} has no evidence reference")
    for field in ("supporting_criteria", "disconfirming_criteria"):
        if not _string_list(hypothesis.get(field)):
            errors.append(f"{field} must state evidence that would test the hypothesis")
    return errors


def validate_llm_draft(
    raw: Mapping[str, Any],
    observations: Sequence[Mapping[str, Any]],
    engagement_id: str,
) -> HypothesisDraft | None:
    if not isinstance(raw, Mapping):
        return None
    statement = str(raw.get("statement") or raw.get("description") or "").strip()
    explanation = str(raw.get("explanation") or "").strip()
    security_question = str(raw.get("security_question") or "").strip()
    if not statement or not explanation or not security_question:
        return None
    source_ids = _string_list(
        raw.get("source_observation_ids") or raw.get("observation_ids")
    )
    if not source_ids:
        return None
    supporting = _string_list(raw.get("supporting_criteria"))
    disconfirming = _string_list(raw.get("disconfirming_criteria"))
    if not supporting or not disconfirming:
        return None
    request = {
        "engagement_id": engagement_id,
        "statement": statement,
        "source_observation_ids": source_ids,
        "supporting_criteria": supporting,
        "disconfirming_criteria": disconfirming,
    }
    if validate_hypothesis_evidence(request, observations, engagement_id):
        return None
    by_id = {obs["observation_id"]: obs for obs in observations}
    source = [by_id[item] for item in source_ids]
    try:
        confidence = float(raw.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))
    return HypothesisDraft(
        family=str(raw.get("family") or "llm_proposed"),
        statement=statement,
        security_question=security_question,
        suspected_behavior=str(raw.get("suspected_behavior") or "").strip(),
        explanation=explanation,
        target_entities=tuple(
            _unique(
                _string_list(raw.get("target_entities"))
                or [_target_for(obs) for obs in source]
            )
        ),
        source_observation_ids=tuple(source_ids),
        supporting_evidence_refs=tuple(obs["evidence_ref"] for obs in source),
        supporting_criteria=tuple(supporting),
        disconfirming_criteria=tuple(disconfirming),
        uncertainty=str(raw.get("uncertainty") or "LLM-proposed hypothesis requiring evidence validation."),
        confidence=confidence,
        created_by="llm_validated",
    )


def hypothesis_to_record(
    draft: HypothesisDraft,
    engagement_id: str,
    observations: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    source_obs = [
        obs for obs in observations if obs["observation_id"] in set(draft.source_observation_ids)
    ]
    evidence_sig = _evidence_signature(source_obs)
    canonical_key = draft.canonical_key(engagement_id, evidence_sig)
    hypothesis_ref = "hyp:" + _digest(engagement_id, canonical_key)
    # The canonical hypotheses table declares a UUID primary key. Keep the
    # readable reference separate so it is never sent to a UUID column.
    hypothesis_id = str(
        uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"argus:hypothesis:{engagement_id}:{canonical_key}",
        )
    )
    now = _now_iso()
    return {
        "hypothesis_id": hypothesis_id,
        "hypothesis_ref": hypothesis_ref,
        "id": hypothesis_id,
        "engagement_id": engagement_id,
        "statement": draft.statement,
        "description": draft.statement,
        "suspected_behavior": draft.suspected_behavior,
        "explanation": draft.explanation,
        "security_question": draft.security_question,
        "target_entities": list(draft.target_entities),
        "source_observation_ids": list(draft.source_observation_ids),
        "supporting_observation_ids": [],
        "refuting_observation_ids": [],
        "supporting_evidence_refs": list(draft.supporting_evidence_refs),
        "refuting_evidence_refs": [],
        "supporting_criteria": list(draft.supporting_criteria),
        "disconfirming_criteria": list(draft.disconfirming_criteria),
        "uncertainty": draft.uncertainty,
        "objective_ids": [],
        "confidence": float(draft.confidence),
        "status": "PROPOSED",
        "canonical_key": canonical_key,
        "created_by": draft.created_by,
        "created_at": now,
        "updated_at": now,
        # Legacy fields for compatibility with existing hypothesis consumers.
        "root_cause_key": None,
        "source_finding_id": None,
        "verification_steps": [],
        "finding_ids": [],
        "supporting_finding_ids": [],
        "refuting_finding_ids": [],
        "suggested_tools": [],
        "family": draft.family,
    }


def apply_hypothesis_update(
    hypothesis: Mapping[str, Any],
    *,
    supporting_observation_ids: Sequence[str] = (),
    refuting_observation_ids: Sequence[str] = (),
    supporting_evidence_refs: Sequence[str] = (),
    refuting_evidence_refs: Sequence[str] = (),
    status: str | None = None,
    confidence: float | None = None,
    explanation: str = "",
) -> dict[str, Any]:
    """Return an updated copy; supporting and refuting evidence stay separate."""
    updated = dict(hypothesis)
    if supporting_observation_ids:
        updated["supporting_observation_ids"] = _unique(
            [*_string_list(updated.get("supporting_observation_ids")), *supporting_observation_ids]
        )
    if refuting_observation_ids:
        updated["refuting_observation_ids"] = _unique(
            [*_string_list(updated.get("refuting_observation_ids")), *refuting_observation_ids]
        )
    if supporting_evidence_refs:
        updated["supporting_evidence_refs"] = _unique(
            [*_string_list(updated.get("supporting_evidence_refs")), *supporting_evidence_refs]
        )
    if refuting_evidence_refs:
        updated["refuting_evidence_refs"] = _unique(
            [*_string_list(updated.get("refuting_evidence_refs")), *refuting_evidence_refs]
        )
    if status:
        status_value = str(status).upper()
        if status_value not in HYPOTHESIS_STATUSES:
            raise ValueError(f"invalid hypothesis status {status!r}")
        updated["status"] = status_value
    if confidence is not None:
        value = float(confidence)
        updated["confidence"] = max(0.0, min(1.0, value))
    if explanation:
        updated["explanation"] = explanation
    updated["updated_at"] = _now_iso()
    return updated


def derive_hypothesis_status(
    supporting_count: int, refuting_count: int, *, inconclusive: bool = False
) -> str:
    if refuting_count > supporting_count and refuting_count > 0:
        return "REFUTED"
    if supporting_count > 0 and supporting_count >= refuting_count:
        return "SUPPORTED" if refuting_count == 0 else "ACTIVE"
    if inconclusive:
        return "INCONCLUSIVE"
    return "ACTIVE"


def generate_hypotheses_from_observations(
    observations: Iterable[Any],
    engagement_id: str,
    *,
    context: Mapping[str, Any] | None = None,
    llm_proposer: Callable[[Mapping[str, Any]], Any] | None = None,
) -> list[dict[str, Any]]:
    """Full observation -> normalized -> analysis -> hypothesis pipeline."""
    normalized = normalize_observations(observations, engagement_id)
    if not normalized:
        return []
    drafts = deterministic_hypotheses(normalized, engagement_id, context=context)
    if llm_proposer is not None:
        from investigation_intelligence.context_safety import project_llm_request

        try:
            proposed = llm_proposer(
                project_llm_request(
                    {
                        "engagement_id": engagement_id,
                        "observations": [dict(item) for item in normalized],
                        "context": dict(context or {}),
                    }
                )
            )
        except Exception:
            proposed = None
        if isinstance(proposed, Mapping):
            proposed = proposed.get("hypotheses") or proposed.get("items") or []
        if isinstance(proposed, (list, tuple)):
            for raw in proposed[:10]:
                if not isinstance(raw, Mapping):
                    continue
                draft = validate_llm_draft(raw, normalized, engagement_id)
                if draft is not None:
                    drafts.append(draft)
    records: list[dict[str, Any]] = []
    for draft in drafts:
        record = hypothesis_to_record(draft, engagement_id, normalized)
        errors = validate_hypothesis_evidence(record, normalized, engagement_id)
        if errors:
            continue
        records.append(record)
    return records


__all__ = [
    "HYPOTHESIS_STATUSES",
    "HypothesisDraft",
    "apply_hypothesis_update",
    "derive_hypothesis_status",
    "deterministic_hypotheses",
    "generate_hypotheses_from_observations",
    "hypothesis_to_record",
    "normalize_observations",
    "observation_to_dict",
    "validate_hypothesis_evidence",
    "validate_llm_draft",
]
