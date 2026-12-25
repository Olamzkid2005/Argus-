"""Evidence-correlated hypothesis and objective evaluation.

An HTTP status code alone never decides a security conclusion. The evaluator
correlates each observation to the tested target/resource and identity, then
requires an explicit comparison:

* owner control succeeds on the same resource,
* the tested non-owner identity receives an allowed response that exposes the
  owner's protected resource (or performs an unauthorized state change),
* an anonymous boundary violation requires a protected-resource control.

Owner success alone, a denial from an unrelated request, or both identities
denied are not proof of a vulnerability. They stay INCONCLUSIVE.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit

_ANONYMOUS = {"", "anonymous", "unauthenticated", "none", "guest"}
_ALLOW_MARKERS = ("access", "invoke", "boundary", "bola", "idor", "owner", "resource", "role")
_STATE_MARKERS = ("state transition", "workflow", "combined", "state change")


def _path(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        try:
            return urlsplit(text).path or "/"
        except ValueError:
            return text
    if text.startswith("/"):
        return text.split("?", 1)[0]
    return text


def _norm_identity(value: Any) -> str:
    return str(value or "").strip().lower()


def _facts(obs: Mapping[str, Any]) -> dict[str, Any]:
    facts = obs.get("facts")
    return dict(facts) if isinstance(facts, Mapping) else {}


def _identity(obs: Mapping[str, Any]) -> str:
    facts = _facts(obs)
    return _norm_identity(
        facts.get("identity") or facts.get("principal") or facts.get("actor") or obs.get("identity")
    )


def _allowed(obs: Mapping[str, Any]) -> bool | None:
    facts = _facts(obs)
    for key in ("allowed", "authorized", "accessible"):
        if isinstance(facts.get(key), bool):
            return bool(facts[key])
    if isinstance(facts.get("denied"), bool):
        return not bool(facts["denied"])
    status = obs.get("status_code")
    if isinstance(status, int) and not isinstance(status, bool):
        if status >= 500:
            return None
        return status < 400
    return None


def _endpoint(obs: Mapping[str, Any]) -> str:
    facts = _facts(obs)
    return str(
        obs.get("target")
        or facts.get("endpoint")
        or facts.get("url")
        or obs.get("subject")
        or ""
    )


def _correlated(obs: Mapping[str, Any], targets: Sequence[str], resource: str) -> bool:
    obs_path = _path(_endpoint(obs))
    obs_resource = str(
        _facts(obs).get("resource")
        or _facts(obs).get("resource_id")
        or _facts(obs).get("created_resource")
        or ""
    ).strip()
    if resource and obs_resource and obs_resource == resource:
        return True
    path_targets = [_path(item) for item in targets if _path(item)]
    if obs_path and path_targets and any(
        obs_path == item or obs_path.startswith(item.rstrip("/") + "/")
        for item in path_targets
        if item
    ):
        return True
    if obs_resource and any(
        str(item).removeprefix("resource:") == obs_resource for item in targets
    ):
        return True
    if not targets and not resource:
        return True
    return False


def _exposes_protected(
    obs: Mapping[str, Any], *, owner: str, resource: str, allow_state_change: bool = False
) -> bool:
    facts = _facts(obs)
    if _allowed(obs) is not True:
        return False
    obs_owner = _norm_identity(facts.get("owner") or facts.get("resource_owner"))
    if owner and obs_owner and obs_owner == _norm_identity(owner):
        return True
    obs_resource = str(
        facts.get("resource") or facts.get("resource_id") or facts.get("created_resource") or ""
    ).strip()
    if resource and obs_resource and obs_resource == resource:
        return True
    for key in ("owner_data_exposed", "protected_data_exposed", "unauthorized_state_change"):
        if facts.get(key) is True:
            return True
    if allow_state_change and (
        facts.get("state_changed") is True or facts.get("state_after") not in (None, "")
        or obs.get("kind") == "state_transition"
    ):
        return True
    return False


def _base() -> dict[str, Any]:
    return {
        "supporting_observation_ids": [],
        "refuting_observation_ids": [],
        "supporting_evidence_refs": [],
        "refuting_evidence_refs": [],
    }


def _ids(observations: Sequence[Mapping[str, Any]]) -> tuple[list[str], list[str]]:
    ids = [str(obs.get("observation_id") or "") for obs in observations]
    refs = [str(obs.get("evidence_ref") or "") for obs in observations]
    return [item for item in ids if item], [item for item in refs if item]


def _result(
    status: str,
    reason: str,
    confidence: float,
    support: Sequence[Mapping[str, Any]] = (),
    refute: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    support_ids, support_refs = _ids(support)
    refute_ids, refute_refs = _ids(refute)
    return {
        **_base(),
        "status": status,
        "reason": reason,
        "confidence": confidence,
        "supporting_observation_ids": support_ids,
        "supporting_evidence_refs": support_refs,
        "refuting_observation_ids": refute_ids,
        "refuting_evidence_refs": refute_refs,
    }


def assess_evidence(
    *,
    question: str,
    observations: Sequence[Mapping[str, Any]],
    targets: Sequence[str] = (),
    owner: str = "",
    actor: str = "",
    resource: str = "",
    context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    context = dict(context or {})
    http = [
        obs
        for obs in observations
        if obs.get("kind") in {"http_response", "authorization", "state_transition"}
        and isinstance(obs, Mapping)
    ]
    if not http:
        return _result("INCONCLUSIVE", "no structured HTTP observation for the tested target", 0.3)
    lowered = str(question or "").lower()
    correlated = [obs for obs in http if _correlated(obs, targets, resource)]
    if not correlated:
        return _result(
            "INCONCLUSIVE",
            "observed responses do not belong to the objective's target or resource",
            0.35,
        )
    # Server-error hypotheses are about the response of the correlated target.
    if any(marker in lowered for marker in ("server error", "unsafe error", "http 5")):
        server = [
            obs
            for obs in correlated
            if isinstance(obs.get("status_code"), int) and obs["status_code"] >= 500
        ]
        if server:
            return _result(
                "SUPPORTED",
                f"observed server error HTTP {max(obs['status_code'] for obs in server)} on the tested target",
                0.65,
                support=server,
            )
        codes = [
            obs["status_code"]
            for obs in correlated
            if isinstance(obs.get("status_code"), int)
        ]
        if codes:
            return _result(
                "REFUTED",
                f"observed HTTP {codes[-1]} rather than a server error on the tested target",
                0.4,
                refute=correlated,
            )
        return _result("INCONCLUSIVE", "no HTTP status observed", 0.3)

    obs_owner = _norm_identity(owner) or _norm_identity(context.get("owner_identity"))
    obs_actor = _norm_identity(actor)
    # If no owner was supplied, learn it from the observations' owner facts.
    if not obs_owner:
        owners = [_norm_identity(_facts(o).get("owner")) for o in correlated]
        owners = [item for item in owners if item]
        if owners:
            obs_owner = owners[0]
    anonymous_observations = [
        obs for obs in correlated if _identity(obs) in _ANONYMOUS
    ]
    owner_observations = [
        obs for obs in correlated if obs_owner and _identity(obs) == obs_owner
    ]
    non_owner = [
        obs
        for obs in correlated
        if _identity(obs) not in _ANONYMOUS and _identity(obs) != obs_owner
    ]
    if obs_actor:
        actor_observations = [
            obs for obs in non_owner if _identity(obs) == obs_actor
        ]
    else:
        actor_observations = non_owner
        actor_values = list(dict.fromkeys(_identity(obs) for obs in actor_observations))
        if len(actor_values) > 1:
            return _result(
                "INCONCLUSIVE",
                "multiple non-owner identities observed without an explicit tested actor",
                0.3,
            )
        if actor_values:
            obs_actor = actor_values[0]

    is_anonymous_hypothesis = any(
        marker in lowered
        for marker in ("anonymous", "without authentication", "unauthenticated")
    )
    is_state_hypothesis = any(marker in lowered for marker in _STATE_MARKERS)
    is_access_hypothesis = any(marker in lowered for marker in _ALLOW_MARKERS) or is_anonymous_hypothesis

    if is_anonymous_hypothesis:
        owner_allowed = [
            obs for obs in owner_observations if _allowed(obs) is True
        ]
        anon_allowed = [
            obs
            for obs in anonymous_observations
            if _allowed(obs) is True
            and _exposes_protected(obs, owner=obs_owner, resource=resource)
        ]
        anon_denied = [
            obs for obs in anonymous_observations if _allowed(obs) is False
        ]
        if anon_allowed and owner_allowed:
            return _result(
                "SUPPORTED",
                "anonymous request reached the protected resource that the owner control accessed",
                0.65,
                support=anon_allowed + owner_allowed[:1],
            )
        if anon_denied and owner_allowed:
            return _result(
                "REFUTED",
                "anonymous request was denied while the owner control accessed the same protected resource",
                0.72,
                refute=anon_denied,
            )
        if anon_denied and not owner_allowed:
            return _result(
                "INCONCLUSIVE",
                "anonymous denial alone does not establish the boundary; no owner control on the protected resource",
                0.35,
                refute=anon_denied,
            )
        if anon_allowed and not owner_allowed:
            return _result(
                "INCONCLUSIVE",
                "anonymous success observed without an owner control or protected-resource evidence",
                0.4,
                support=anon_allowed,
            )
        return _result(
            "INCONCLUSIVE",
            "anonymous response does not establish protected-resource access",
            0.35,
        )

    if is_state_hypothesis:
        changed = [
            obs
            for obs in correlated
            if _allowed(obs) is True
            and _exposes_protected(
                obs, owner=obs_owner, resource=resource, allow_state_change=True
            )
        ]
        denied = [obs for obs in correlated if _allowed(obs) is False]
        if changed:
            return _result(
                "SUPPORTED",
                "observed an allowed state change on the correlated target/resource",
                0.65,
                support=changed,
            )
        if denied and not changed:
            return _result(
                "INCONCLUSIVE",
                "observed denial without an owner control; denial alone does not prove the boundary",
                0.35,
                refute=denied,
            )
        return _result(
            "INCONCLUSIVE",
            "successful response without an observed state change",
            0.4,
        )

    if is_access_hypothesis or owner_observations or actor_observations:
        owner_allowed = [obs for obs in owner_observations if _allowed(obs) is True]
        actor_allowed = [obs for obs in actor_observations if _allowed(obs) is True]
        actor_denied = [obs for obs in actor_observations if _allowed(obs) is False]
        owner_denied = [obs for obs in owner_observations if _allowed(obs) is False]
        exposed = [
            obs
            for obs in actor_allowed
            if _exposes_protected(obs, owner=obs_owner, resource=resource)
        ]
        if (owner_allowed and owner_denied) or (actor_allowed and actor_denied):
            return _result(
                "INCONCLUSIVE",
                "contradictory allowed and denied observations were recorded for the same identity",
                0.3,
                support=actor_allowed + owner_allowed,
                refute=actor_denied + owner_denied,
            )
        if owner_allowed and exposed:
            return _result(
                "SUPPORTED",
                f"non-owner identity {obs_actor or 'actor'} accessed the protected resource "
                f"that the owner control {obs_owner or 'owner'} accessed on the same target",
                0.66,
                support=exposed + owner_allowed[:1],
            )
        if owner_allowed and actor_denied:
            return _result(
                "REFUTED",
                f"non-owner identity {obs_actor or 'actor'} was denied while the owner control "
                "accessed the same target/resource",
                0.72,
                refute=actor_denied,
            )
        if actor_allowed and not owner_allowed:
            return _result(
                "INCONCLUSIVE",
                "non-owner success observed without an owner control; impact verification is required",
                0.45,
                support=actor_allowed,
            )
        if actor_allowed and owner_allowed and not exposed:
            return _result(
                "INCONCLUSIVE",
                "successful non-owner response does not show exposure of the owner's protected resource",
                0.4,
                support=actor_allowed,
            )
        if owner_denied and actor_denied:
            return _result(
                "INCONCLUSIVE",
                "both owner and non-owner were denied; this is not proof that the authorization boundary works",
                0.35,
                refute=owner_denied + actor_denied,
            )
        if owner_allowed and actor_observations and not actor_allowed and not actor_denied:
            return _result(
                "INCONCLUSIVE",
                "non-owner response did not establish an authorization decision",
                0.35,
            )
        if owner_allowed and not actor_observations:
            return _result(
                "INCONCLUSIVE",
                "owner control observed; non-owner comparison on the same target is still required",
                0.35,
                support=owner_allowed,
            )
        if actor_denied and not owner_allowed:
            return _result(
                "INCONCLUSIVE",
                "denial from a request without an owner control on the same target is not refutation",
                0.35,
                refute=actor_denied,
            )
        return _result(
            "INCONCLUSIVE",
            "observations do not establish an authorization boundary violation",
            0.35,
        )

    return _result(
        "INCONCLUSIVE",
        "observations recorded but the hypothesis needs a more specific test",
        0.35,
    )


__all__ = ["assess_evidence"]
