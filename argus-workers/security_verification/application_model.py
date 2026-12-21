"""Evidence-backed application behaviour model.

A list of discovered endpoints is not an application behaviour model. This
module reconstructs what the application *does*: who the actors are, which
resources exist, which operations act on them, which authorization contexts
are required, and which operations depend on earlier operations or state
transitions.

Design constraints:

* One persisted JSON document per engagement (``application-model.json``),
  beside the existing object map. It is not a second graph engine: the
  infrastructure graph (asset graph) stays authoritative for assets, and this
  document references endpoints by URL and canonical key so the two can be
  joined without duplicating either.
* Every relationship carries provenance: source, evidence refs, endpoint,
  actor, resource, confidence (``observed`` or ``inferred``), validation state
  and the last time it was observed. Inferred relationships are never shown as
  confirmed facts.
* Endpoint classification is evidence-driven: a timeout or a 5xx never
  invalidates an endpoint, while an observed 404/410 does, and that
  invalidation asks the planner to revisit the model.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_VERSION = 1
APPLICATION_MODEL_FILENAME = "application-model.json"

CONFIDENCE_LEVELS = ("observed", "inferred")
VALIDATION_STATES = ("confirmed", "unconfirmed", "invalidated")

#: HTTP classification vocabulary shared with the target governor
#: (``runtime.rate_limiter``). A transient classification never invalidates an
#: endpoint; only an authoritative not-found does.
TRANSIENT_CLASSIFICATIONS = frozenset(
    {"rate_limited", "server_error", "timeout", "backpressure"}
)
AUTH_CLASSIFICATIONS = frozenset({"auth_failure"})
NOT_FOUND_CLASSIFICATIONS = frozenset({"not_found", "invalid_endpoint"})

_ACTION_BY_METHOD = {
    "GET": "read",
    "HEAD": "read",
    "OPTIONS": "read",
    "POST": "create",
    "PUT": "update",
    "PATCH": "update",
    "DELETE": "delete",
}
_ACTION_PATH_HINTS = (
    ("approve", "approve"),
    ("reject", "reject"),
    ("decline", "reject"),
    ("transfer", "transfer"),
    ("purchase", "purchase"),
    ("checkout", "purchase"),
    ("pay", "purchase"),
    ("cancel", "cancel"),
    ("complete", "complete"),
    ("fund", "transfer"),
    ("verify", "verify"),
    ("confirm", "confirm"),
    ("login", "authenticate"),
    ("logout", "logout"),
    ("register", "register"),
    ("forgot-password", "reset"),
    ("reset", "reset"),
)
_NON_RESOURCE_SEGMENTS = frozenset(
    {
        "api",
        "v1",
        "v2",
        "v3",
        "v0",
        "rest",
        "graphql",
        "gql",
        "static",
        "assets",
        "public",
        "health",
        "status",
        "docs",
        "swagger",
        "openapi",
        "me",
        "self",
    }
)
_ID_SEGMENT_RE = re.compile(r"^(?:\d+|[0-9a-f]{8,}|[A-Z]{1,4}-[A-Za-z0-9]{4,}|[A-Za-z]+_[A-Za-z0-9]{4,})$")
_PARAM_SEGMENT_RE = re.compile(r"^(?:\{[^}]+\}|<[^>]+>|:[A-Za-z_][A-Za-z0-9_]*)$")
_SECRET_FIELD_RE = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|authorization|cookie|api[_-]?key|session|"
    r"^pin$|pin[_-]?code|cvv|cvc|card[_-]?number|card[_-]?no|pan|ssn|otp)"
)
_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|is_admin|role|admin|limit|balance|"
    r"amount|owner|user_id|account|card|cvv|pin|funding)"
)
_AUTH_PATH_HINTS = (
    "/login",
    "/signin",
    "/session",
    "/token",
    "/auth",
    "/register",
    "/signup",
    "/me",
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


def engagement_dir(engagement_id: str) -> Path:
    from tools import run_engagement

    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in engagement_id)
    return run_engagement.data_dir() / "engagements" / safe


def application_model_path(engagement_id: str) -> Path:
    return engagement_dir(engagement_id) / APPLICATION_MODEL_FILENAME


@dataclass
class Provenance:
    source: str
    endpoint: str = ""
    method: str = ""
    actor: str = ""
    resource: str = ""
    evidence_refs: list[str] = field(default_factory=list)
    confidence: str = "inferred"
    validation: str = "unconfirmed"
    observed_at: str = field(default_factory=_now_iso)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Provenance:
        confidence = str(data.get("confidence") or "inferred")
        validation = str(data.get("validation") or "unconfirmed")
        return cls(
            source=str(data.get("source") or ""),
            endpoint=str(data.get("endpoint") or ""),
            method=str(data.get("method") or ""),
            actor=str(data.get("actor") or ""),
            resource=str(data.get("resource") or ""),
            evidence_refs=[str(ref) for ref in data.get("evidence_refs") or ()],
            confidence=confidence if confidence in CONFIDENCE_LEVELS else "inferred",
            validation=(
                validation if validation in VALIDATION_STATES else "unconfirmed"
            ),
            observed_at=str(data.get("observed_at") or _now_iso()),
            note=str(data.get("note") or ""),
        )


@dataclass
class Actor:
    id: str
    kind: str = "authenticated"
    auth_context: str = ""
    roles: list[str] = field(default_factory=list)
    provenance: list[Provenance] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "auth_context": self.auth_context,
            "roles": sorted(set(self.roles)),
            "provenance": [item.to_dict() for item in self.provenance],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Actor:
        return cls(
            id=str(data.get("id") or ""),
            kind=str(data.get("kind") or "authenticated"),
            auth_context=str(data.get("auth_context") or ""),
            roles=[str(role) for role in data.get("roles") or ()],
            provenance=[
                Provenance.from_dict(item)
                for item in data.get("provenance") or ()
                if isinstance(item, dict)
            ],
        )


@dataclass
class Resource:
    kind: str
    identifier_field: str = ""
    owner_field: str = ""
    fields: list[str] = field(default_factory=list)
    sensitive_fields: list[str] = field(default_factory=list)
    endpoints: list[str] = field(default_factory=list)
    provenance: list[Provenance] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "identifier_field": self.identifier_field,
            "owner_field": self.owner_field,
            "fields": sorted(set(self.fields))[:80],
            "sensitive_fields": sorted(set(self.sensitive_fields))[:40],
            "endpoints": sorted(set(self.endpoints))[:40],
            "provenance": [item.to_dict() for item in self.provenance],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Resource:
        return cls(
            kind=str(data.get("kind") or "object"),
            identifier_field=str(data.get("identifier_field") or ""),
            owner_field=str(data.get("owner_field") or ""),
            fields=[str(item) for item in data.get("fields") or ()],
            sensitive_fields=[str(item) for item in data.get("sensitive_fields") or ()],
            endpoints=[str(item) for item in data.get("endpoints") or ()],
            provenance=[
                Provenance.from_dict(item)
                for item in data.get("provenance") or ()
                if isinstance(item, dict)
            ],
        )


@dataclass
class Operation:
    id: str
    resource_kind: str
    action: str
    method: str
    path: str
    endpoint: str = ""
    requires_auth: bool | None = None
    actors: list[str] = field(default_factory=list)
    preconditions: list[str] = field(default_factory=list)
    produces: list[str] = field(default_factory=list)
    state_field: str = ""
    state_values: list[str] = field(default_factory=list)
    request_fields: list[str] = field(default_factory=list)
    response_fields: list[str] = field(default_factory=list)
    #: Observed non-secret request sample values for this operation (bounded).
    #: Generated flows reuse them instead of inventing field values.
    request_sample: dict[str, Any] = field(default_factory=dict)
    provenance: list[Provenance] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "resource_kind": self.resource_kind,
            "action": self.action,
            "method": self.method,
            "path": self.path,
            "endpoint": self.endpoint,
            "requires_auth": self.requires_auth,
            "actors": sorted(set(self.actors)),
            "preconditions": sorted(set(self.preconditions)),
            "produces": sorted(set(self.produces)),
            "state_field": self.state_field,
            "state_values": sorted(set(self.state_values)),
            "request_fields": sorted(set(self.request_fields))[:60],
            "response_fields": sorted(set(self.response_fields))[:60],
            "request_sample": dict(self.request_sample),
            "provenance": [item.to_dict() for item in self.provenance],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Operation:
        return cls(
            id=str(data.get("id") or ""),
            resource_kind=str(data.get("resource_kind") or "object"),
            action=str(data.get("action") or "read"),
            method=str(data.get("method") or "GET").upper(),
            path=str(data.get("path") or ""),
            endpoint=str(data.get("endpoint") or ""),
            requires_auth=data.get("requires_auth")
            if isinstance(data.get("requires_auth"), bool)
            else None,
            actors=[str(item) for item in data.get("actors") or ()],
            preconditions=[str(item) for item in data.get("preconditions") or ()],
            produces=[str(item) for item in data.get("produces") or ()],
            state_field=str(data.get("state_field") or ""),
            state_values=[str(item) for item in data.get("state_values") or ()],
            request_fields=[str(item) for item in data.get("request_fields") or ()],
            response_fields=[str(item) for item in data.get("response_fields") or ()],
            request_sample=dict(data.get("request_sample") or {})
            if isinstance(data.get("request_sample"), dict)
            else {},
            provenance=[
                Provenance.from_dict(item)
                for item in data.get("provenance") or ()
                if isinstance(item, dict)
            ],
        )


@dataclass
class Dependency:
    source_operation: str
    target_operation: str
    kind: str  # produces | precondition | state_transition
    description: str = ""
    provenance: list[Provenance] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_operation": self.source_operation,
            "target_operation": self.target_operation,
            "kind": self.kind,
            "description": self.description,
            "provenance": [item.to_dict() for item in self.provenance],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Dependency:
        return cls(
            source_operation=str(data.get("source_operation") or ""),
            target_operation=str(data.get("target_operation") or ""),
            kind=str(data.get("kind") or "produces"),
            description=str(data.get("description") or ""),
            provenance=[
                Provenance.from_dict(item)
                for item in data.get("provenance") or ()
                if isinstance(item, dict)
            ],
        )


@dataclass
class EndpointState:
    endpoint: str
    method: str = ""
    valid: bool = True
    classification: str = ""
    status_code: int | None = None
    observations: int = 0
    last_observed_at: str = field(default_factory=_now_iso)
    evidence_refs: list[str] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EndpointState:
        return cls(
            endpoint=str(data.get("endpoint") or ""),
            method=str(data.get("method") or "").upper(),
            valid=bool(data.get("valid", True)),
            classification=str(data.get("classification") or ""),
            status_code=data.get("status_code")
            if isinstance(data.get("status_code"), int)
            else None,
            observations=int(data.get("observations") or 0),
            last_observed_at=str(data.get("last_observed_at") or _now_iso()),
            evidence_refs=[str(ref) for ref in data.get("evidence_refs") or ()],
            note=str(data.get("note") or ""),
        )


def _segments(path: str) -> list[str]:
    return [segment for segment in urlsplit(path).path.split("/") if segment]


def _is_id_segment(segment: str) -> bool:
    return bool(_ID_SEGMENT_RE.match(segment) or _PARAM_SEGMENT_RE.match(segment))


def _resource_and_path(path: str) -> tuple[str, str]:
    """Return ``(normalised_path, resource_kind)`` for an observed route.

    Identifier-looking segments are normalised to ``{id}`` so two requests for
    two different objects are the same operation, and the resource kind is the
    last non-identifier segment.
    """
    segments = _segments(path)
    normalised: list[str] = []
    resource = ""
    for index, segment in enumerate(segments):
        is_id = _is_id_segment(segment) and index > 0
        if is_id:
            normalised.append("{id}")
            continue
        normalised.append(segment)
        lowered = segment.lower()
        if lowered not in _NON_RESOURCE_SEGMENTS and not any(
            hint == lowered for hint, _ in _ACTION_PATH_HINTS
        ):
            resource = lowered
    if not resource:
        resource = (segments[-1].lower() if segments else "root")
    return "/" + "/".join(normalised), resource


def _action_for(method: str, path: str) -> str:
    lowered = path.lower()
    for hint, action in _ACTION_PATH_HINTS:
        if hint in lowered:
            # A POST /api/transfer still creates a transfer, but a path hint
            # names the business action the application performs.
            return action
    return _ACTION_BY_METHOD.get(method.upper(), "read")


def _path_requires_auth(path: str) -> bool | None:
    lowered = path.lower()
    if any(hint in lowered for hint in _AUTH_PATH_HINTS):
        public_hint = any(
            token in lowered
            for token in ("login", "signin", "register", "signup", "token", "forgot")
        )
        return not public_hint
    return None


class ApplicationModel:
    """Engagement-owned, evidence-backed model of application behaviour."""

    def __init__(
        self,
        engagement_id: str,
        target: str = "",
        *,
        actors: dict[str, Actor] | None = None,
        resources: dict[str, Resource] | None = None,
        operations: dict[str, Operation] | None = None,
        dependencies: list[Dependency] | None = None,
        endpoint_states: dict[str, EndpointState] | None = None,
        sources: list[str] | None = None,
    ) -> None:
        self.engagement_id = str(engagement_id or "")
        self.target = str(target or "")
        self.schema_version = SCHEMA_VERSION
        self.updated_at = _now_iso()
        self.actors: dict[str, Actor] = dict(actors or {})
        self.resources: dict[str, Resource] = dict(resources or {})
        self.operations: dict[str, Operation] = dict(operations or {})
        self.dependencies: list[Dependency] = list(dependencies or [])
        self.endpoint_states: dict[str, EndpointState] = dict(endpoint_states or {})
        self.sources: list[str] = sorted(set(sources or []))
        #: Set when an observation invalidates part of the model. The planner
        #: reads this to decide whether to revisit the investigation.
        self.replan_required = False
        self.replan_reason = ""
        self.replan_targets: list[str] = []

    # ── recording with provenance ─────────────────────────────────────────

    @staticmethod
    def _merge_provenance(
        existing: list[Provenance], addition: Provenance
    ) -> list[Provenance]:
        key = (
            addition.source,
            addition.endpoint,
            addition.method,
            addition.actor,
            addition.confidence,
            addition.validation,
        )
        merged = [
            item
            for item in existing
            if (item.source, item.endpoint, item.method, item.actor, item.confidence, item.validation)
            != key
        ]
        merged.append(addition)
        return merged[-12:]

    def record_actor(
        self,
        actor_id: str,
        *,
        kind: str = "authenticated",
        auth_context: str = "",
        roles: list[str] | None = None,
        provenance: Provenance | None = None,
    ) -> Actor:
        actor_id = str(actor_id or "").strip()
        if not actor_id:
            raise ValueError("actor_id is required")
        actor = self.actors.get(actor_id)
        if actor is None:
            actor = Actor(id=actor_id, kind=kind, auth_context=auth_context)
            self.actors[actor_id] = actor
        if kind:
            actor.kind = kind
        if auth_context:
            actor.auth_context = auth_context
        for role in roles or ():
            role_text = str(role or "").strip()
            if role_text and role_text not in actor.roles:
                actor.roles.append(role_text)
        if provenance is not None:
            actor.provenance = self._merge_provenance(actor.provenance, provenance)
        self.updated_at = _now_iso()
        return actor

    def record_resource(
        self,
        kind: str,
        *,
        identifier_field: str = "",
        owner_field: str = "",
        fields: list[str] | None = None,
        endpoints: list[str] | None = None,
        provenance: Provenance | None = None,
    ) -> Resource:
        kind = str(kind or "").strip().lower()
        if not kind:
            raise ValueError("resource kind is required")
        resource = self.resources.get(kind)
        if resource is None:
            resource = Resource(kind=kind)
            self.resources[kind] = resource
        if identifier_field and not resource.identifier_field:
            resource.identifier_field = identifier_field
        if owner_field:
            resource.owner_field = owner_field
        for name in fields or ():
            text = str(name or "").strip()
            if not text:
                continue
            if text not in resource.fields:
                resource.fields.append(text)
            if _SENSITIVE_FIELD_RE.search(text) and text not in resource.sensitive_fields:
                resource.sensitive_fields.append(text)
        for endpoint in endpoints or ():
            text = str(endpoint or "").strip()
            if text and text not in resource.endpoints:
                resource.endpoints.append(text[:40])
        if provenance is not None:
            resource.provenance = self._merge_provenance(resource.provenance, provenance)
        self.updated_at = _now_iso()
        return resource

    def record_operation(
        self,
        *,
        method: str,
        path: str,
        action: str | None = None,
        resource_kind: str | None = None,
        endpoint: str = "",
        requires_auth: bool | None = None,
        actor: str = "",
        preconditions: list[str] | None = None,
        produces: list[str] | None = None,
        state_field: str = "",
        state_values: list[str] | None = None,
        request_fields: list[str] | None = None,
        response_fields: list[str] | None = None,
        request_sample: dict[str, Any] | None = None,
        provenance: Provenance | None = None,
    ) -> Operation:
        method = str(method or "GET").upper()
        normalised_path, derived_kind = _resource_and_path(path)
        key = f"{method} {normalised_path}"
        operation = self.operations.get(key)
        if operation is None:
            operation = Operation(
                id=key,
                resource_kind=(resource_kind or derived_kind or "object").lower(),
                action=action or _action_for(method, normalised_path),
                method=method,
                path=normalised_path,
                endpoint=endpoint or f"{self.target}{normalised_path}",
            )
            self.operations[key] = operation
        if resource_kind:
            operation.resource_kind = resource_kind.lower()
        if action:
            operation.action = action
        if endpoint:
            operation.endpoint = endpoint
        if requires_auth is not None:
            operation.requires_auth = requires_auth
        elif operation.requires_auth is None:
            operation.requires_auth = _path_requires_auth(normalised_path)
        if actor and actor not in operation.actors:
            operation.actors.append(actor)
        for item in preconditions or ():
            if item not in operation.preconditions:
                operation.preconditions.append(item)
        for item in produces or ():
            if item not in operation.produces:
                operation.produces.append(item)
        if state_field:
            operation.state_field = state_field
        for value in state_values or ():
            if value not in operation.state_values:
                operation.state_values.append(value)
        for name in request_fields or ():
            text = str(name or "").strip()
            if text and text not in operation.request_fields:
                operation.request_fields.append(text)
        for name in response_fields or ():
            text = str(name or "").strip()
            if text and text not in operation.response_fields:
                operation.response_fields.append(text)
        if request_sample:
            # Never persist secrets from an observed request body: the sample
            # is used only to build faithful flow requests.
            for key, value in list(request_sample.items())[:40]:
                name = str(key)
                if _SECRET_FIELD_RE.search(name):
                    continue
                if isinstance(value, (str, int, float, bool)) or value is None:
                    operation.request_sample[name] = value
        if provenance is not None:
            operation.provenance = self._merge_provenance(operation.provenance, provenance)
        self.updated_at = _now_iso()
        return operation

    def record_dependency(
        self,
        source_operation: str,
        target_operation: str,
        *,
        kind: str = "produces",
        description: str = "",
        provenance: Provenance | None = None,
    ) -> Dependency:
        for existing in self.dependencies:
            if (
                existing.source_operation == source_operation
                and existing.target_operation == target_operation
                and existing.kind == kind
            ):
                if provenance is not None:
                    existing.provenance = self._merge_provenance(
                        existing.provenance, provenance
                    )
                if description:
                    existing.description = description
                return existing
        dependency = Dependency(
            source_operation=str(source_operation),
            target_operation=str(target_operation),
            kind=str(kind),
            description=str(description),
            provenance=[provenance] if provenance is not None else [],
        )
        self.dependencies.append(dependency)
        self.updated_at = _now_iso()
        return dependency

    def record_endpoint_state(
        self,
        endpoint: str,
        method: str,
        *,
        classification: str,
        status_code: int | None = None,
        evidence_refs: list[str] | tuple[str, ...] = (),
        note: str = "",
    ) -> EndpointState:
        endpoint = str(endpoint or "").strip()
        if not endpoint:
            raise ValueError("endpoint is required")
        method = str(method or "").upper()
        key = f"{method} {endpoint}"
        state = self.endpoint_states.get(key)
        if state is None:
            state = EndpointState(endpoint=endpoint, method=method)
            self.endpoint_states[key] = state
        state.classification = classification
        state.status_code = status_code
        state.observations += 1
        state.last_observed_at = _now_iso()
        for ref in evidence_refs or ():
            text = str(ref or "").strip()
            if text and text not in state.evidence_refs:
                state.evidence_refs.append(text[:20])
        if note:
            state.note = note
        self.updated_at = _now_iso()
        return state

    # ── derivation from existing evidence ─────────────────────────────────

    def derive_from_recon(self, recon: dict[str, Any] | None) -> ApplicationModel:
        """Learn operations and actors from reconnaissance output."""
        if not isinstance(recon, dict):
            return self
        self.sources.append("recon")
        if not self.target:
            self.target = str(recon.get("target_url") or "")
        endpoint_lists: list[tuple[str, list[str]]] = [
            ("recon.live_endpoints", list(recon.get("live_endpoints") or ())),
            ("recon.api_endpoints", list(recon.get("api_endpoints") or ())),
            ("recon.auth_endpoints", list(recon.get("auth_endpoints") or ())),
            ("recon.crawled_paths", list(recon.get("crawled_paths") or ())),
            ("recon.parameter_bearing_urls", list(recon.get("parameter_bearing_urls") or ())),
        ]
        for source, endpoints in endpoint_lists:
            for raw in endpoints[:80]:
                endpoint = str(raw or "").strip()
                if not endpoint:
                    continue
                path = urlsplit(endpoint).path if "://" in endpoint else endpoint
                if not path.startswith("/"):
                    path = "/" + path
                resource_path, resource_kind = _resource_and_path(path)
                action = _action_for("GET", resource_path)
                provenance = Provenance(
                    source=source,
                    endpoint=endpoint[:300],
                    method="GET",
                    resource=resource_kind,
                    confidence="inferred",
                    validation="unconfirmed",
                    note="discovered by reconnaissance; the HTTP behaviour was not observed",
                )
                self.record_resource(
                    resource_kind,
                    fields=_segments(resource_path),
                    endpoints=[endpoint[:300]],
                    provenance=provenance,
                )
                self.record_operation(
                    method="GET",
                    path=resource_path,
                    action=action,
                    resource_kind=resource_kind,
                    endpoint=endpoint[:300],
                    produces=[f"{resource_kind}"],
                    provenance=provenance,
                )
        # Recon facts that describe authentication surface add actor contexts.
        if recon.get("has_login_page") is True or list(recon.get("auth_endpoints") or ()):
            self.record_actor(
                "anonymous",
                kind="anonymous",
                roles=[],
                provenance=Provenance(
                    source="recon",
                    confidence="observed",
                    validation="unconfirmed",
                    note="unauthenticated context exists for the target",
                ),
            )
            self.record_actor(
                "authenticated",
                kind="authenticated",
                roles=[],
                provenance=Provenance(
                    source="recon",
                    confidence="inferred",
                    validation="unconfirmed",
                    note="authentication surface discovered by reconnaissance",
                ),
            )
        return self

    def derive_from_openapi(
        self, spec: dict[str, Any] | None, *, source_url: str = ""
    ) -> ApplicationModel:
        """Learn declared operations from an observed OpenAPI document.

        OpenAPI paths are application declarations, not runtime observations:
        provenance is recorded as inferred/unconfirmed until a verifier or the
        transport classifier observes the endpoint's HTTP behaviour.
        """
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            return self
        self.sources.append("openapi")
        base = str(source_url or self.target or "").rstrip("/")
        for raw_path, methods in list(spec["paths"].items())[:200]:
            if not isinstance(raw_path, str) or not isinstance(methods, dict):
                continue
            if not raw_path.startswith("/"):
                raw_path = "/" + raw_path
            normalized, kind = _resource_and_path(raw_path)
            endpoint = f"{base}{raw_path}" if base else raw_path
            for method_name, operation in methods.items():
                method = str(method_name or "").upper()
                if method not in _ACTION_BY_METHOD:
                    continue
                operation = operation if isinstance(operation, dict) else {}
                request_fields: list[str] = []
                response_fields: list[str] = []
                for parameter in operation.get("parameters") or ():
                    if isinstance(parameter, dict) and parameter.get("name"):
                        request_fields.append(str(parameter["name"]))
                body = ((operation.get("requestBody") or {}).get("content") or {})
                if isinstance(body, dict):
                    for media in body.values():
                        schema = (media or {}).get("schema") if isinstance(media, dict) else None
                        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                            request_fields.extend(str(key) for key in schema["properties"])
                responses = operation.get("responses") or {}
                if isinstance(responses, dict):
                    for code in ("200", "201", 200, 201):
                        response = responses.get(code)
                        if not isinstance(response, dict):
                            continue
                        content = (response.get("content") or {}).get("application/json") or {}
                        schema = content.get("schema") if isinstance(content, dict) else None
                        if isinstance(schema, dict) and isinstance(schema.get("properties"), dict):
                            response_fields.extend(str(key) for key in schema["properties"])
                provenance = Provenance(
                    source="openapi",
                    endpoint=endpoint[:300],
                    method=method,
                    resource=kind,
                    confidence="inferred",
                    validation="unconfirmed",
                    note=(
                        "declared in an observed OpenAPI document; runtime behaviour "
                        "has not been observed yet"
                    ),
                )
                self.record_resource(
                    kind,
                    fields=request_fields + response_fields,
                    endpoints=[endpoint[:300]],
                    provenance=provenance,
                )
                self.record_operation(
                    method=method,
                    path=normalized,
                    action=str(operation.get("operationId") or _action_for(method, normalized))[:80],
                    resource_kind=kind,
                    endpoint=endpoint[:300],
                    requires_auth=_path_requires_auth(raw_path),
                    request_fields=list(dict.fromkeys(request_fields)),
                    response_fields=list(dict.fromkeys(response_fields)),
                    produces=[kind],
                    provenance=provenance,
                )
        if any(
            _path_requires_auth(path) is True
            for path in (spec.get("paths") or {})
            if isinstance(path, str)
        ):
            self.record_actor(
                "anonymous",
                kind="anonymous",
                roles=[],
                provenance=Provenance(
                    source="openapi",
                    confidence="inferred",
                    validation="unconfirmed",
                    note="authentication endpoints are declared in the OpenAPI document",
                ),
            )
        return self

    def derive_from_object_map(self, raw_map: Any) -> ApplicationModel:
        """Learn resources, owners and operations from the engagement object map."""
        if raw_map is None:
            return self
        objects = raw_map
        if not isinstance(raw_map, dict) and hasattr(raw_map, "objects"):
            objects = raw_map.objects
        if isinstance(objects, dict):
            objects = objects.get("objects") or ()
        if not isinstance(objects, (list, tuple)):
            return self
        self.sources.append("object_map")
        for item in objects:
            data = item if isinstance(item, dict) else getattr(item, "__dict__", {})
            endpoint = str(data.get("endpoint") or "")
            method = str(data.get("method") or "GET").upper()
            object_type = str(data.get("object_type") or "object").lower()
            if not endpoint:
                continue
            path = urlsplit(endpoint).path if "://" in endpoint else endpoint
            resource_path, resource_kind = _resource_and_path(path)
            owner_field = ""
            owner = str(data.get("owner") or "")
            role = str(data.get("role") or "")
            response_fields = [str(f) for f in data.get("response_fields") or ()]
            sensitive_fields = [str(f) for f in data.get("sensitive_fields") or ()]
            other_access = data.get("other_identity_access") or {}
            if isinstance(other_access, dict):
                owner_field = str(other_access.get("owner_field") or "")
            provenance = Provenance(
                source="object_map",
                endpoint=endpoint[:300],
                method=method,
                actor=owner or role,
                resource=object_type or resource_kind,
                evidence_refs=[
                    str(data.get("owner_response_ref") or "object_map:owner_response")
                ],
                confidence="observed" if data.get("owner_response") else "inferred",
                validation="confirmed"
                if data.get("owner_response") and isinstance(other_access, dict) and other_access
                else "unconfirmed",
                note="object map records an owner response and an other-identity observation",
            )
            self.record_resource(
                object_type or resource_kind,
                identifier_field=str(data.get("object_id_field") or ""),
                owner_field=owner_field,
                fields=response_fields + sensitive_fields,
                endpoints=[endpoint[:300]],
                provenance=provenance,
            )
            self.record_operation(
                method=method,
                path=resource_path,
                resource_kind=object_type or resource_kind,
                endpoint=endpoint[:300],
                requires_auth=True if owner else None,
                actor=owner or role,
                response_fields=response_fields,
                provenance=provenance,
            )
            if owner:
                self.record_actor(
                    owner,
                    kind="authenticated",
                    roles=[role] if role else [],
                    provenance=provenance,
                )
        return self

    def derive_from_findings(self, findings: list[dict[str, Any]] | None) -> ApplicationModel:
        """Use already-recorded findings as evidence without promoting them."""
        for finding in findings or ():
            if not isinstance(finding, dict):
                continue
            endpoint = str(
                finding.get("endpoint") or finding.get("url") or finding.get("target") or ""
            )
            if not endpoint or not endpoint.startswith("http"):
                continue
            method = str(finding.get("method") or "GET").upper()
            path = urlsplit(endpoint).path
            resource_path, resource_kind = _resource_and_path(path)
            provenance = Provenance(
                source="finding",
                endpoint=endpoint[:300],
                method=method,
                resource=resource_kind,
                evidence_refs=[
                    str(ref)
                    for ref in (finding.get("evidence_refs") or ())
                    if str(ref).strip()
                ][:5],
                confidence="observed",
                validation="unconfirmed",
                note=str(finding.get("title") or "")[:160],
            )
            self.record_resource(
                resource_kind, endpoints=[endpoint[:300]], provenance=provenance
            )
            self.record_operation(
                method=method,
                path=resource_path,
                resource_kind=resource_kind,
                endpoint=endpoint[:300],
                response_fields=[
                    str(key) for key in (finding.get("evidence") or {}) if isinstance(finding.get("evidence"), dict)
                ],
                provenance=provenance,
            )
        if findings:
            self.sources.append("findings")
        return self

    # ── transport observations ────────────────────────────────────────────

    def update_from_http_classification(
        self,
        endpoint: str,
        method: str,
        *,
        classification: str,
        status_code: int | None = None,
        retry_after: float | None = None,
        evidence_refs: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Apply one observed HTTP classification to the model.

        Returns a small record describing what changed. Transient conditions
        (429, 5xx, timeout) never invalidate an endpoint or delete an
        operation; they are recorded on the endpoint state only. An observed
        not-found invalidates the endpoint and marks the model for replanning.
        """
        classification = str(classification or "").strip().lower()
        method = str(method or "GET").upper()
        state = self.record_endpoint_state(
            endpoint,
            method,
            classification=classification,
            status_code=status_code,
            evidence_refs=list(evidence_refs or ()),
            note=(
                f"retry-after {retry_after}s" if retry_after is not None else ""
            ),
        )
        outcome: dict[str, Any] = {
            "endpoint": endpoint,
            "method": method,
            "classification": classification,
            "status_code": status_code,
            "changed": [],
            "invalidated": False,
            "replan_required": False,
        }
        path = urlsplit(endpoint).path if "://" in endpoint else endpoint
        resource_path, resource_kind = _resource_and_path(path)
        operation_key = f"{method} {resource_path}"
        operation = self.operations.get(operation_key)

        if classification in NOT_FOUND_CLASSIFICATIONS or status_code in (404, 410):
            # An explicit 404/410 invalidates on its first observation. A
            # classification without a status code is weaker evidence and
            # needs a second observation before it invalidates anything.
            confirmed = status_code in (404, 410) or state.observations >= 2
            if confirmed:
                state.valid = False
                state.note = "observed not-found; endpoint invalidated"
                outcome["invalidated"] = True
            if operation is not None and confirmed:
                provenance = Provenance(
                    source="http_classification",
                    endpoint=endpoint[:300],
                    method=method,
                    resource=resource_kind,
                    evidence_refs=[str(ref) for ref in evidence_refs][:5],
                    confidence="observed",
                    validation="invalidated",
                    note=f"HTTP {status_code or 'not-found'} observed",
                )
                operation.provenance = self._merge_provenance(
                    operation.provenance, provenance
                )
                outcome["changed"].append("operation_marked_invalidated")
            if confirmed:
                self.replan_required = True
                self.replan_reason = (
                    f"endpoint {endpoint} classified {classification or status_code}; "
                    "revisit the application model for alternative routes or dependencies"
                )
                if endpoint not in self.replan_targets:
                    self.replan_targets.append(endpoint)
                outcome["replan_required"] = True
        elif classification in AUTH_CLASSIFICATIONS or status_code in (401, 403):
            if operation is not None:
                if operation.requires_auth is not True:
                    operation.requires_auth = True
                    outcome["changed"].append("requires_auth_set")
                provenance = Provenance(
                    source="http_classification",
                    endpoint=endpoint[:300],
                    method=method,
                    resource=resource_kind,
                    evidence_refs=[str(ref) for ref in evidence_refs][:5],
                    confidence="observed",
                    validation="confirmed",
                    note=f"HTTP {status_code or classification} observed: an actor context is required",
                )
                operation.provenance = self._merge_provenance(
                    operation.provenance, provenance
                )
        elif classification in TRANSIENT_CLASSIFICATIONS:
            # Explicitly not an invalidation. The endpoint stays valid and the
            # planner is told the observation was transient.
            state.valid = True
            state.note = (
                f"transient condition {classification or status_code}; endpoint not invalidated"
            )
            outcome["changed"].append("transient_recorded")
        elif classification == "success" or (status_code is not None and 200 <= status_code < 300):
            state.valid = True
            if operation is not None:
                provenance = Provenance(
                    source="http_classification",
                    endpoint=endpoint[:300],
                    method=method,
                    resource=resource_kind,
                    evidence_refs=[str(ref) for ref in evidence_refs][:5],
                    confidence="observed",
                    validation="confirmed",
                    note=f"HTTP {status_code or 200} observed",
                )
                operation.provenance = self._merge_provenance(
                    operation.provenance, provenance
                )
                outcome["changed"].append("operation_confirmed")
        self.updated_at = _now_iso()
        return outcome

    # ── consumption ───────────────────────────────────────────────────────

    def declared_dependencies(self) -> list[Dependency]:
        """Derive workflow dependencies from observed operations.

        A create operation and a later operation on the same resource are
        linked: the create produces the resource identifier the later
        operation needs. An action that requires a prior state (approve,
        complete, cancel, reject) depends on the operation that created it and
        on any transition that produces the required state. These are recorded
        as ``inferred`` dependencies with explicit provenance — never as
        confirmed facts.
        """
        created: dict[str, Operation] = {}
        for operation in self.operations.values():
            if operation.action == "create":
                created.setdefault(operation.resource_kind, operation)
        for operation in self.operations.values():
            if operation.action in ("create",):
                continue
            source = created.get(operation.resource_kind)
            if source is None:
                continue
            provenance = Provenance(
                source="inferred_dependency",
                endpoint=operation.endpoint,
                method=operation.method,
                resource=operation.resource_kind,
                evidence_refs=list(
                    operation.provenance[-1].evidence_refs
                    if operation.provenance
                    else []
                )[:3],
                confidence="inferred",
                validation="unconfirmed",
                note=(
                    f"{operation.action} on {operation.resource_kind} is assumed to "
                    f"require a {operation.resource_kind} created by {source.id}"
                ),
            )
            self.record_dependency(
                source.id,
                operation.id,
                kind="produces",
                description=(
                    f"{source.id} produces the {operation.resource_kind} that "
                    f"{operation.id} operates on"
                ),
                provenance=provenance,
            )
            if operation.action in ("approve", "reject", "complete", "cancel", "confirm"):
                operation.preconditions.append(f"{operation.resource_kind}.exists")
                self.record_dependency(
                    source.id,
                    operation.id,
                    kind="precondition",
                    description=(
                        f"{operation.id} requires an existing {operation.resource_kind}"
                    ),
                    provenance=provenance,
                )
        return list(self.dependencies)

    def planner_summary(self, *, limit: int = 20) -> dict[str, Any]:
        """Bounded, provenance-aware summary for planner prompts and records."""
        return {
            "engagement_id": self.engagement_id,
            "target": self.target,
            "actors": [
                {
                    "id": actor.id,
                    "kind": actor.kind,
                    "roles": actor.roles[:6],
                    "evidence": len(actor.provenance),
                }
                for actor in list(self.actors.values())[:limit]
            ],
            "resources": [
                {
                    "kind": resource.kind,
                    "owner_field": resource.owner_field,
                    "sensitive_fields": resource.sensitive_fields[:8],
                    "endpoints": resource.endpoints[:4],
                    "evidence": len(resource.provenance),
                }
                for resource in list(self.resources.values())[:limit]
            ],
            "operations": [
                {
                    "id": operation.id,
                    "resource": operation.resource_kind,
                    "action": operation.action,
                    "requires_auth": operation.requires_auth,
                    "actors": operation.actors[:4],
                    "preconditions": operation.preconditions[:4],
                    "produces": operation.produces[:4],
                    "confidence": (
                        operation.provenance[-1].confidence
                        if operation.provenance
                        else "unconfirmed"
                    ),
                    "validation": (
                        operation.provenance[-1].validation
                        if operation.provenance
                        else "unconfirmed"
                    ),
                    "evidence": sum(
                        len(item.evidence_refs) for item in operation.provenance
                    ),
                }
                for operation in list(self.operations.values())[:limit]
            ],
            "dependencies": [
                {
                    "source": dependency.source_operation,
                    "target": dependency.target_operation,
                    "kind": dependency.kind,
                    "description": dependency.description[:200],
                    "confidence": (
                        dependency.provenance[-1].confidence
                        if dependency.provenance
                        else "inferred"
                    ),
                }
                for dependency in self.dependencies[:limit]
            ],
            "replan_required": self.replan_required,
            "replan_reason": self.replan_reason,
            "sources": self.sources,
            "counts": {
                "actors": len(self.actors),
                "resources": len(self.resources),
                "operations": len(self.operations),
                "dependencies": len(self.dependencies),
                "invalidated_endpoints": sum(
                    1 for state in self.endpoint_states.values() if not state.valid
                ),
            },
        }

    def to_graph_projection(self) -> dict[str, Any]:
        """Project the application model for the existing graph systems.

        Infrastructure stays in the asset graph: the model emits observations
        that can be handed to :class:`database.graph_ingest.GraphIngestor`
        instead of writing graph rows itself. Behaviour nodes (actors,
        resources, operations) carry provenance so a graph consumer can tell
        an observed relationship from an inferred one.
        """
        observations: list[dict[str, Any]] = []
        seen: set[str] = set()
        for operation in self.operations.values():
            endpoint = operation.endpoint
            if not endpoint.startswith("http") or endpoint in seen:
                continue
            seen.add(endpoint)
            observations.append(
                {
                    "asset_type": "endpoint",
                    "observed_value": endpoint,
                    "source": "application_model",
                    "confidence": 1.0
                    if any(
                        item.confidence == "observed" for item in operation.provenance
                    )
                    else 0.4,
                }
            )
        return {
            "engagement_id": self.engagement_id,
            "infrastructure_observations": observations,
            "application": {
                "nodes": [
                    {"type": "actor", "id": actor.id, "kind": actor.kind}
                    for actor in self.actors.values()
                ]
                + [
                    {"type": "resource", "id": resource.kind}
                    for resource in self.resources.values()
                ]
                + [
                    {
                        "type": "operation",
                        "id": operation.id,
                        "resource": operation.resource_kind,
                        "action": operation.action,
                    }
                    for operation in self.operations.values()
                ],
                "edges": [
                    {
                        "from": dependency.source_operation,
                        "to": dependency.target_operation,
                        "type": dependency.kind,
                        "confidence": (
                            dependency.provenance[-1].confidence
                            if dependency.provenance
                            else "inferred"
                        ),
                    }
                    for dependency in self.dependencies
                ],
            },
        }

    # ── persistence ───────────────────────────────────────────────────────

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "engagement_id": self.engagement_id,
            "target": self.target,
            "updated_at": self.updated_at,
            "sources": sorted(set(self.sources)),
            "replan_required": self.replan_required,
            "replan_reason": self.replan_reason,
            "replan_targets": list(self.replan_targets),
            "actors": {key: actor.to_dict() for key, actor in self.actors.items()},
            "resources": {
                key: resource.to_dict() for key, resource in self.resources.items()
            },
            "operations": {
                key: operation.to_dict() for key, operation in self.operations.items()
            },
            "dependencies": [item.to_dict() for item in self.dependencies],
            "endpoint_states": {
                key: state.to_dict() for key, state in self.endpoint_states.items()
            },
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ApplicationModel:
        model = cls(
            engagement_id=str(data.get("engagement_id") or ""),
            target=str(data.get("target") or ""),
            actors={
                str(key): Actor.from_dict(value)
                for key, value in (data.get("actors") or {}).items()
                if isinstance(value, dict)
            },
            resources={
                str(key): Resource.from_dict(value)
                for key, value in (data.get("resources") or {}).items()
                if isinstance(value, dict)
            },
            operations={
                str(key): Operation.from_dict(value)
                for key, value in (data.get("operations") or {}).items()
                if isinstance(value, dict)
            },
            dependencies=[
                Dependency.from_dict(item)
                for item in data.get("dependencies") or ()
                if isinstance(item, dict)
            ],
            endpoint_states={
                str(key): EndpointState.from_dict(value)
                for key, value in (data.get("endpoint_states") or {}).items()
                if isinstance(value, dict)
            },
            sources=[str(item) for item in data.get("sources") or ()],
        )
        model.updated_at = str(data.get("updated_at") or model.updated_at)
        model.replan_required = bool(data.get("replan_required", False))
        model.replan_reason = str(data.get("replan_reason") or "")
        model.replan_targets = [str(item) for item in data.get("replan_targets") or ()]
        return model

    def save(self, path: Path | None = None) -> Path:
        target = Path(path) if path is not None else application_model_path(self.engagement_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.to_dict(), indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        return target

    @classmethod
    def load(
        cls, engagement_id: str, *, path: Path | None = None
    ) -> ApplicationModel | None:
        target = Path(path) if path is not None else application_model_path(engagement_id)
        if not target.exists():
            return None
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(data, dict):
            return None
        return cls.from_dict(data)


def build_application_model(
    engagement_id: str,
    target: str,
    *,
    recon: dict[str, Any] | None = None,
    object_map: Any = None,
    findings: list[dict[str, Any]] | None = None,
) -> ApplicationModel:
    """Build or update the engagement model from the evidence available."""
    model = ApplicationModel.load(engagement_id) or ApplicationModel(
        engagement_id, target
    )
    if target and not model.target:
        model.target = target
    model.derive_from_recon(recon)
    model.derive_from_object_map(object_map)
    model.derive_from_findings(findings)
    model.declared_dependencies()
    return model
