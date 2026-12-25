"""Structured, engagement-keyed observations from tool executions.

Stage 5.1. Before this module an agent session kept observations as free text
(`AgentSession.observations`), so the next decision could not tell a discovered
endpoint from a finding title, and nothing survived the phase that produced it:
recon found ``/api/users/1`` in one phase and the next phase started from prose.
Each observation here is a typed record — endpoint, parameter, auth, finding or
failure — keyed by ``engagement_id`` so later phases and later decisions see the
same facts, and deduplicated by ``(kind, value)`` so repeated scans do not
inflate the prompt.

Secrets are never recorded: extraction reads endpoint/parameter/finding data and
deliberately ignores credential-looking values.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

OBSERVATION_KINDS = (
    "endpoint",
    "parameter",
    "auth",
    "finding",
    "failure",
    "http_response",
    "authorization",
    "state_transition",
    "identity",
    "relationship",
)

#: Kinds that carry structured, evidence-backed runtime observations. These
#: feed the observation -> hypothesis -> objective pipeline without requiring a
#: scanner finding.
STRUCTURED_OBSERVATION_KINDS = (
    "http_response",
    "authorization",
    "state_transition",
    "identity",
    "relationship",
)

#: Keys whose values must never become an observation.
_SECRET_KEY_MARKERS = (
    "password",
    "passwd",
    "pwd",
    "token",
    "authorization",
    "cookie",
    "secret",
    "api_key",
    "apikey",
    "csrf",
    "credential",
)

#: Argument/result keys that name the engagement target rather than a finding.
_TARGET_KEYS = ("target", "url", "endpoint", "host", "hostname", "domain", "base_url")

_URL_RE = re.compile(r"https?://[^\s\"'<>),\]]+")


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _is_secret_key(key: str) -> bool:
    lowered = key.lower().replace("-", "_")
    return any(marker in lowered for marker in _SECRET_KEY_MARKERS)


def _observation_id(engagement_id: str, kind: str, subject: str, target: str, facts: dict[str, Any]) -> str:
    payload = json.dumps(
        {
            "engagement_id": str(engagement_id),
            "kind": str(kind),
            "subject": str(subject),
            "target": str(target),
            "facts": facts,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return "obs:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


def _clean_url(value: str) -> str:
    """Strip query/fragment and trailing punctuation from an observation URL.

    Query strings are where tools usually echo tokens, signed parameters and
    session ids. Parameter names are extracted separately before this runs; the
    persisted endpoint identity never includes the values.
    """
    cleaned = value.rstrip(".,;:)]}>")
    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return cleaned.split("?", 1)[0].split("#", 1)[0]
    if parsed.scheme in ("http", "https"):
        # Drop embedded credentials as well as query/fragment. An endpoint
        # observation is a location, never a place to persist a bearer token.
        netloc = parsed.netloc.rsplit("@", 1)[-1]
        return urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
    return cleaned.split("?", 1)[0].split("#", 1)[0]


@dataclass(frozen=True)
class Observation:
    """One structured fact observed during an engagement."""

    engagement_id: str
    kind: str
    value: str
    source_tool: str = ""
    action_id: str = ""
    detail: str = ""
    observed_at: str = field(default_factory=_now)
    #: Every source that reported this observation. A duplicate adds an entry;
    #: it never replaces the first source or its evidence.
    sources: tuple[dict[str, str], ...] = ()
    #: Deterministic identity for evidence references. Computed from the
    #: engagement, kind, subject, target and structured facts so the same
    #: observed fact maps to the same objective/hypothesis evidence link.
    observation_id: str = ""
    #: What the observation is about (endpoint, resource, identity, ...).
    subject: str = ""
    #: The target URL/host the observation came from.
    target: str = ""
    #: HTTP status code when the observation is an HTTP response.
    status_code: int | None = None
    #: Observed fact attributes. Never contains credentials or headers.
    facts: dict[str, Any] = field(default_factory=dict)
    evidence_ref: str = ""

    def __post_init__(self) -> None:
        facts = dict(self.facts or {})
        if self.status_code is not None and "status_code" not in facts:
            facts["status_code"] = self.status_code
        object.__setattr__(self, "facts", facts)
        if not self.evidence_ref:
            object.__setattr__(self, "evidence_ref", f"observation:{self.observation_id or self.value}")
        if not self.observation_id:
            object.__setattr__(
                self,
                "observation_id",
                _observation_id(
                    self.engagement_id,
                    self.kind,
                    self.subject or self.value,
                    self.target,
                    facts,
                ),
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EngagementObservationStore:
    """Thread-safe observation store keyed by engagement and observation kind."""

    def __init__(self) -> None:
        self._by_engagement: dict[str, dict[str, list[Observation]]] = {}
        self._lock = threading.Lock()

    def record(self, observation: Observation) -> bool:
        """Store one observation; returns False for a duplicate or invalid one."""
        if not observation.engagement_id or not observation.value:
            return False
        if observation.kind not in OBSERVATION_KINDS:
            raise ValueError(f"Unknown observation kind: {observation.kind}")
        # The store is a persistence boundary too, not only the extractor: a
        # direct caller must not be able to persist a credential in an endpoint
        # query string. Parameter names are extracted before this point.
        if observation.kind == "endpoint":
            observation = replace(
                observation, value=_clean_url(observation.value)
            )
        if observation.facts:
            clean_facts = {
                key: value
                for key, value in observation.facts.items()
                if isinstance(key, str) and not _is_secret_key(key)
            }
            if clean_facts != observation.facts:
                observation = replace(observation, facts=clean_facts)
        with self._lock:
            kinds = self._by_engagement.setdefault(observation.engagement_id, {})
            bucket = kinds.setdefault(observation.kind, [])
            source = {
                "source_tool": observation.source_tool,
                "action_id": observation.action_id,
                "observed_at": observation.observed_at,
            }
            for index, existing in enumerate(bucket):
                same_fact = existing.value == observation.value and (
                    not observation.subject
                    or existing.subject == observation.subject
                ) and (
                    not observation.status_code
                    or existing.status_code == observation.status_code
                )
                if not same_fact:
                    continue
                sources = tuple(existing.sources)
                key = (source["source_tool"], source["action_id"])
                if not any(
                    (item.get("source_tool"), item.get("action_id")) == key
                    for item in sources
                ):
                    sources = (*sources, source)
                bucket[index] = replace(
                    existing,
                    sources=sources or (source,),
                    detail=existing.detail or observation.detail,
                )
                return False
            bucket.append(
                replace(observation, sources=(source,))
            )
            return True

    def record_many(self, observations: Iterable[Observation]) -> int:
        return sum(1 for observation in observations if self.record(observation))

    def records(
        self,
        engagement_id: str,
        kinds: Iterable[str] | None = None,
    ) -> list[Observation]:
        with self._lock:
            kinds_map = self._by_engagement.get(engagement_id, {})
            wanted = list(kinds) if kinds is not None else list(OBSERVATION_KINDS)
            collected: list[Observation] = []
            for kind in wanted:
                collected.extend(kinds_map.get(kind, []))
            return list(collected)

    def values(self, engagement_id: str, kind: str) -> list[str]:
        return [observation.value for observation in self.records(engagement_id, [kind])]

    def prompt_section(self, engagement_id: str, limit: int = 40) -> str:
        """Render the engagement's observations for a selection prompt."""
        records = self.records(engagement_id)
        if not records:
            return "No structured observations have been recorded for this engagement yet."
        lines: list[str] = []
        for kind in OBSERVATION_KINDS:
            of_kind = [r for r in records if r.kind == kind]
            if not of_kind:
                continue
            lines.append(f"{kind.upper()} ({len(of_kind)}):")
            for observation in of_kind[-limit:]:
                source = f" [{observation.source_tool}]" if observation.source_tool else ""
                lines.append(f"- {observation.value}{source}")
        return "\n".join(lines)

    def clear(self, engagement_id: str) -> None:
        with self._lock:
            self._by_engagement.pop(engagement_id, None)


def _iter_strings(value: Any, depth: int = 0) -> Iterable[str]:
    """Yield endpoint-looking strings and named parameters from nested data."""
    if depth > 4:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, nested in value.items():
            if isinstance(key, str) and not _is_secret_key(key):
                yield key
            yield from _iter_strings(nested, depth + 1)
    elif isinstance(value, (list, tuple, set)):
        for nested in value:
            yield from _iter_strings(nested, depth + 1)


def _extract_endpoints(argument_targets: list[str], result: Any, summary: str) -> list[str]:
    endpoints: list[str] = []
    for target in argument_targets:
        if target.startswith(("http://", "https://")):
            endpoints.append(_clean_url(target))
    seen: set[str] = set(endpoints)

    def add(url: str) -> None:
        cleaned = _clean_url(url)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            endpoints.append(cleaned)

    for text in list(_iter_strings(result)) + [summary or ""]:
        for match in _URL_RE.findall(text):
            add(match)
    return endpoints


def _extract_parameters(result: Any, arguments: dict) -> list[str]:
    parameters: list[str] = []
    seen: set[str] = set()

    def add(name: str) -> None:
        candidate = str(name).strip()
        if candidate and candidate not in seen:
            seen.add(candidate)
            parameters.append(candidate)

    # Query parameter names come from the raw URLs, before _clean_url strips the
    # query values from endpoint observations. Arguments are included so a
    # target's own ``?q=1`` still yields the parameter even when the tool
    # returns no URL strings.
    raw_urls: list[str] = []
    for key in _TARGET_KEYS:
        value = arguments.get(key) if isinstance(arguments, dict) else None
        if isinstance(value, str) and value.startswith(("http://", "https://")):
            raw_urls.append(value)
    for text in list(_iter_strings(result)) + [""]:
        raw_urls.extend(_URL_RE.findall(text))
    for raw in raw_urls:
        try:
            for key, _value in parse_qsl(
                urlsplit(raw.rstrip(".,;:)]}>")).query, keep_blank_values=True
            ):
                add(key)
        except Exception:  # pragma: no cover - malformed URL
            continue

    for key in ("parameter", "parameters", "injectable_parameters", "params"):
        nested = arguments.get(key) if isinstance(arguments, dict) else None
        if isinstance(nested, str):
            add(nested)
        elif isinstance(nested, (list, tuple, set)):
            for item in nested:
                add(item)
    if isinstance(result, dict):
        for key in ("parameter", "parameters", "injectable_parameters"):
            nested = result.get(key)
            if isinstance(nested, str):
                add(nested)
            elif isinstance(nested, (list, tuple, set)):
                for item in nested:
                    add(item)
    return parameters


def public_identity_label(value: Any) -> str:
    """Normalize an explicit identity label without inspecting its contents."""
    return value.strip() if isinstance(value, str) else ""


def _identity_from(arguments: dict) -> str:
    for key in ("email", "username", "user", "identity", "role"):
        value = arguments.get(key) if isinstance(arguments, dict) else None
        if isinstance(value, str) and value.strip() and not _is_secret_key(key):
            return value.strip()
    return ""


def identity_from(arguments: dict) -> str:
    """Public provenance helper: return a non-secret identity label, if any."""
    return _identity_from(arguments)


def _auth_tool(tool: str) -> bool:
    lowered = tool.lower()
    return any(marker in lowered for marker in ("login", "register", "signup", "auth"))


def _findings_from(result: Any) -> list[str]:
    titles: list[str] = []
    if isinstance(result, dict):
        findings = result.get("findings")
        if isinstance(findings, list):
            for finding in findings:
                if isinstance(finding, dict):
                    title = finding.get("title") or finding.get("name") or finding.get("type")
                    if isinstance(title, str) and title:
                        titles.append(title)
                elif isinstance(finding, str):
                    titles.append(finding)
    return titles


def extract_observations(
    engagement_id: str,
    tool: str,
    arguments: dict | None = None,
    *,
    success: bool = True,
    summary: str = "",
    result: Any = None,
    action_id: str = "",
) -> list[Observation]:
    """Turn one tool execution into structured observations.

    Endpoints come from what the tool was pointed at and what it returned;
    parameters come from the discovered endpoints' query strings and from
    explicitly reported parameter fields; auth comes from a successful
    login/register tool (identity only, never credentials); findings from the
    result's ``findings`` list; a failed tool produces a failure observation.
    """
    arguments = arguments if isinstance(arguments, dict) else {}
    observations: list[Observation] = []

    targets = [
        value
        for key, value in arguments.items()
        if key in _TARGET_KEYS and isinstance(value, str) and value
    ]
    endpoints = _extract_endpoints(targets, result, summary)
    for endpoint in endpoints:
        observations.append(
            Observation(
                engagement_id=engagement_id,
                kind="endpoint",
                value=endpoint,
                source_tool=tool,
                action_id=action_id,
                detail="observed endpoint",
            )
        )
    for parameter in _extract_parameters(result, arguments):
        observations.append(
            Observation(
                engagement_id=engagement_id,
                kind="parameter",
                value=parameter,
                source_tool=tool,
                action_id=action_id,
                detail="observed parameter",
            )
        )

    if success and _auth_tool(tool):
        identity = _identity_from(arguments)
        observations.append(
            Observation(
                engagement_id=engagement_id,
                kind="auth",
                value=identity or "session established",
                source_tool=tool,
                action_id=action_id,
                detail="authentication established",
            )
        )

    for title in _findings_from(result):
        observations.append(
            Observation(
                engagement_id=engagement_id,
                kind="finding",
                value=title,
                source_tool=tool,
                action_id=action_id,
                detail="finding reported",
            )
        )

    if not success:
        failure = (summary or getattr(result, "get", lambda *_: "")("error", "") or tool).strip()
        observations.append(
            Observation(
                engagement_id=engagement_id,
                kind="failure",
                value=f"{tool}: {failure[:200]}" if failure and failure != tool else f"{tool} failed",
                source_tool=tool,
                action_id=action_id,
                detail="tool failure",
            )
        )
    return observations


def _sanitize_facts(value: Any, *, depth: int = 0) -> Any:
    """Keep observation facts JSON-safe and free of credential-like fields."""
    if depth > 3:
        return None
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:300]
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for key, nested in value.items():
            if not isinstance(key, str) or _is_secret_key(key):
                continue
            safe = _sanitize_facts(nested, depth=depth + 1)
            if safe is not None:
                cleaned[key] = safe
        return cleaned
    if isinstance(value, (list, tuple, set)):
        items = []
        for nested in list(value)[:25]:
            safe = _sanitize_facts(nested, depth=depth + 1)
            if safe is not None:
                items.append(safe)
        return items
    return str(value)[:300]


def _payload_from_result(result: Any, summary: str = "") -> dict[str, Any]:
    """Extract a structured payload from a tool result without trusting text."""
    if isinstance(result, Mapping):
        return dict(result)
    structured = getattr(result, "structured_output", None)
    if isinstance(structured, Mapping):
        return dict(structured)
    observed = getattr(result, "observations", None)
    if isinstance(observed, (list, tuple)) and observed:
        return {"observations": [dict(item) for item in observed if isinstance(item, Mapping)]}
    for candidate in (getattr(result, "output", None), summary):
        if not isinstance(candidate, str):
            continue
        text = candidate.strip()
        if not text or not text.startswith(("{", "[")):
            continue
        try:
            decoded = json.loads(text)
        except (TypeError, ValueError):
            continue
        if isinstance(decoded, Mapping):
            return dict(decoded)
        if isinstance(decoded, list):
            return {"observations": [dict(item) for item in decoded if isinstance(item, Mapping)]}
    return {}


def _status_from_payload(payload: Mapping[str, Any]) -> int | None:
    for source in (payload, payload.get("response"), payload.get("http")):
        if not isinstance(source, Mapping):
            continue
        for key in ("status_code", "http_status", "status"):
            value = source.get(key)
            if isinstance(value, int) and not isinstance(value, bool):
                return value
            if isinstance(value, str) and value.strip().isdigit():
                return int(value.strip())
    return None


def _endpoint_from_payload(payload: Mapping[str, Any], arguments: dict[str, Any]) -> str:
    candidates: list[str] = []
    for source in (payload, arguments):
        for key in _TARGET_KEYS:
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                candidates.append(value.strip())
    endpoint = candidates[0] if candidates else ""
    for candidate in candidates:
        if candidate.startswith(("http://", "https://")):
            endpoint = candidate
            break
    return _clean_url(endpoint) if endpoint else ""


def _observation_subject(
    method: str, endpoint: str, payload: Mapping[str, Any], kind: str
) -> str:
    for key in ("subject", "resource", "resource_id", "endpoint"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            if key == "resource" and method:
                return f"{method} {value.strip()}"
            return value.strip()
    path = ""
    if endpoint.startswith(("http://", "https://")):
        try:
            path = urlsplit(endpoint).path or "/"
        except ValueError:
            path = ""
    if method and endpoint:
        return f"{method} {path or endpoint}"
    return endpoint or kind


def identity_from_payload(payload: Mapping[str, Any], arguments: dict[str, Any]) -> str:
    """Return the explicit identity label carried by an observation payload."""
    for source in (payload, arguments):
        for key in ("identity", "principal", "actor", "email", "username", "user", "role"):
            value = source.get(key)
            if isinstance(value, str) and value.strip() and not _is_secret_key(key):
                return value.strip()
        nested = source.get("session")
        if isinstance(nested, Mapping):
            label = identity_from_payload(nested, {})
            if label:
                return label
    return ""


def extract_structured_observations(
    engagement_id: str,
    tool: str,
    arguments: dict | None = None,
    *,
    success: bool = True,
    summary: str = "",
    result: Any = None,
    action_id: str = "",
    identity: str = "",
) -> list[Observation]:
    """Normalize a tool execution into evidence-backed structured observations.

    Existing endpoint/parameter/finding/failure observations remain the base.
    Structured HTTP/authorization/identity/state/relationship observations are
    added only from explicit fields in the tool's structured payload. Nothing
    here interprets the response: an HTTP 200 is recorded as HTTP 200, not as
    unauthorized access.
    """
    arguments = arguments if isinstance(arguments, dict) else {}
    observations = extract_observations(
        engagement_id,
        tool,
        arguments,
        success=success,
        summary=summary,
        result=result,
        action_id=action_id,
    )
    payload = _payload_from_result(result, summary)
    if not payload:
        return observations
    endpoint = _endpoint_from_payload(payload, arguments)
    method = str(
        payload.get("method") or arguments.get("method") or "GET"
    ).upper()
    actor = identity or identity_from_payload(payload, arguments)
    seen_ids = {obs.observation_id for obs in observations}

    def add_observation(
        kind: str,
        value: str,
        *,
        subject: str = "",
        target: str = "",
        status_code: int | None = None,
        facts: Mapping[str, Any] | None = None,
        evidence_ref: str = "",
        detail: str = "",
    ) -> None:
        safe_facts = _sanitize_facts(dict(facts or {}))
        if not isinstance(safe_facts, dict):
            safe_facts = {}
        if actor and "identity" not in safe_facts:
            safe_facts["identity"] = actor
        if status_code is not None and "status_code" not in safe_facts:
            safe_facts["status_code"] = status_code
        observation = Observation(
            engagement_id=engagement_id,
            kind=kind,
            value=value,
            source_tool=tool,
            action_id=action_id,
            detail=detail or kind,
            subject=subject,
            target=target or endpoint,
            status_code=status_code,
            facts=safe_facts,
            evidence_ref=evidence_ref,
        )
        if observation.observation_id not in seen_ids:
            seen_ids.add(observation.observation_id)
            observations.append(observation)

    # Explicit observation list from a tool/engine that already normalized its
    # output. Invalid kinds are refused rather than silently stored.
    explicit = payload.get("observations")
    if isinstance(explicit, (list, tuple)):
        for item in explicit[:50]:
            if not isinstance(item, Mapping):
                continue
            kind = str(item.get("kind") or "")
            if kind not in OBSERVATION_KINDS:
                continue
            item_facts = item.get("facts")
            facts = dict(item_facts) if isinstance(item_facts, Mapping) else {}
            for key in (
                "method",
                "path",
                "owner",
                "resource",
                "resource_id",
                "role",
                "allowed",
                "denied",
                "auth_state",
                "state_before",
                "state_after",
                "relationship_type",
                "source",
                "target",
                "parameter",
                "accepted",
                "body_keys",
                "status",
            ):
                if key in item and key not in facts:
                    facts[key] = item.get(key)
            status_code = item.get("status_code")
            if not isinstance(status_code, int) or isinstance(status_code, bool):
                status_code = _status_from_payload(item)
            add_observation(
                kind,
                str(item.get("value") or item.get("summary") or kind),
                subject=str(item.get("subject") or ""),
                target=str(item.get("target") or item.get("endpoint") or ""),
                status_code=status_code,
                facts=facts,
                evidence_ref=str(item.get("evidence_ref") or ""),
            )

    response_payload = payload.get("response")
    response_facts: dict[str, Any] = {}
    if isinstance(response_payload, Mapping):
        response_facts.update(response_payload)
    http_payload = payload.get("http")
    if isinstance(http_payload, Mapping):
        response_facts.update(http_payload)
    for key in (
        "owner",
        "owner_indicator",
        "resource",
        "resource_id",
        "created_resource",
        "referenced_resource",
        "role",
        "allowed",
        "denied",
        "authorized",
        "accessible",
        "state_before",
        "state_after",
        "transition",
        "parameter",
        "accepted",
        "rejected",
        "content_type",
        "body_keys",
        "response_keys",
        "same_as_baseline",
        "unexpected",
    ):
        if key in payload and key not in response_facts:
            response_facts[key] = payload.get(key)
    status_code = _status_from_payload(payload)
    has_http_evidence = status_code is not None or bool(response_facts)
    if has_http_evidence:
        value = f"{method} {endpoint or 'target'}"
        if status_code is not None:
            value += f" -> HTTP {status_code}"
        facts = dict(response_facts)
        if endpoint:
            facts.setdefault("endpoint", endpoint)
        facts.setdefault("method", method)
        add_observation(
            "http_response",
            value,
            subject=_observation_subject(method, endpoint, {**payload, **response_facts}, "http_response"),
            status_code=status_code,
            facts=facts,
            detail="observed HTTP response facts",
        )
        # Authorization behavior is separate from the raw response fact.
        if (
            status_code in (401, 403)
            or any(
                key in payload or key in response_facts
                for key in ("allowed", "denied", "authorized", "accessible", "authorization")
            )
        ):
            allowed = payload.get("allowed", response_facts.get("allowed"))
            denied = payload.get("denied", response_facts.get("denied"))
            if allowed is None and denied is None and status_code is not None:
                allowed = status_code < 400
                denied = status_code in (401, 403)
            auth_value = ", ".join(
                part
                for part in (
                    "allowed" if allowed is True else ("denied" if denied is True else ""),
                    f"HTTP {status_code}" if status_code is not None else "",
                    actor,
                )
                if part
            ) or "authorization observed"
            add_observation(
                "authorization",
                auth_value,
                subject=_observation_subject(method, endpoint, payload, "authorization"),
                status_code=status_code,
                facts={
                    **response_facts,
                    "allowed": allowed,
                    "denied": denied,
                    "method": method,
                    "endpoint": endpoint,
                },
                detail="observed authorization behavior",
            )

    if actor and not explicit:
        add_observation(
            "identity",
            actor,
            subject=actor,
            facts={"role": payload.get("role") or "", "endpoint": endpoint},
            detail="explicit identity context",
        )

    state_before = payload.get("state_before")
    state_after = payload.get("state_after")
    if state_before is not None or state_after is not None:
        transition = str(payload.get("transition") or "transition")
        add_observation(
            "state_transition",
            f"{transition}: {state_before} -> {state_after}",
            subject=str(payload.get("resource") or endpoint or transition),
            facts={
                "state_before": state_before,
                "state_after": state_after,
                "transition": transition,
                "resource": payload.get("resource") or "",
                "endpoint": endpoint,
            },
            detail="observed state transition",
        )

    relationships: list[Mapping[str, Any]] = []
    raw_rel = payload.get("relationship")
    if isinstance(raw_rel, Mapping):
        relationships.append(raw_rel)
    raw_rels = payload.get("relationships")
    if isinstance(raw_rels, (list, tuple)):
        relationships.extend(item for item in raw_rels if isinstance(item, Mapping))
    for rel in relationships[:20]:
        source = str(rel.get("source") or rel.get("source_node") or "").strip()
        target = str(rel.get("target") or rel.get("target_node") or "").strip()
        rel_type = str(
            rel.get("relationship_type") or rel.get("type") or ""
        ).strip().upper()
        if not source or not target or not rel_type:
            continue
        add_observation(
            "relationship",
            f"{source} -[{rel_type}]-> {target}",
            subject=f"{source}->{target}",
            facts={
                "source": source,
                "target": target,
                "relationship_type": rel_type,
                "confidence": rel.get("confidence", 0.6),
                "state": rel.get("state", "OBSERVED"),
                "origin": tool,
                **{
                    key: value
                    for key, value in rel.items()
                    if key
                    in {
                        "owner",
                        "resource",
                        "operation",
                        "endpoint",
                        "identity",
                    }
                },
            },
            detail="observed relationship",
        )
    return observations


#: Process-wide store used by the MCP server; tests pass their own instance.
_default_store = EngagementObservationStore()


def get_observation_store() -> EngagementObservationStore:
    return _default_store
