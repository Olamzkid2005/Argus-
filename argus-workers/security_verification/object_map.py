"""Engagement-owned object map shared by Python and TypeScript consumers (W2.2).

One persisted JSON document per engagement records discovered objects:
endpoint, HTTP method, object type, object ID, authoritative owner, owner role,
owner-response evidence and the other-identity access result. Discovery reads
OpenAPI documents, the authenticated crawl surface and observed responses, and
is bounded by an explicit request cap.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from security_verification.common import (
    build_guard,
    evidence_digest,
    json_body,
    request,
    response_snapshot,
)

SCHEMA_VERSION = 1
OBJECT_MAP_FILENAME = "object-map.json"
_ID_SEGMENT_RE = re.compile(r"/(\d+)(?=/|$|\?)")
_OPENAPI_PATHS = ("/openapi.json", "/swagger.json", "/api/openapi.json", "/api-docs")
_IDENTITY_PATHS = ("/api/me", "/api/profile", "/api/user", "/api/auth/me", "/api/v1/me")
_OWNER_FIELDS = frozenset(
    {
        "owner",
        "owner_id",
        "ownerId",
        "user_id",
        "userId",
        "username",
        "email",
        "customer_id",
        "account_number",
        "accountNumber",
    }
)


def engagement_dir(engagement_id: str) -> Path:
    from tools import run_engagement

    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in engagement_id)
    return run_engagement.data_dir() / "engagements" / safe


def object_map_path(engagement_id: str) -> Path:
    return engagement_dir(engagement_id) / OBJECT_MAP_FILENAME


@dataclass
class MappedObject:
    endpoint: str
    method: str
    object_type: str
    object_id: str
    owner: str
    role: str
    owner_response: dict[str, Any] = field(default_factory=dict)
    other_identity_access: dict[str, Any] = field(default_factory=dict)
    response_fields: list[str] = field(default_factory=list)
    sensitive_fields: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MappedObject:
        return cls(
            endpoint=str(data.get("endpoint") or ""),
            method=str(data.get("method") or "GET").upper(),
            object_type=str(data.get("object_type") or "object"),
            object_id=str(data.get("object_id") or ""),
            owner=str(data.get("owner") or ""),
            role=str(data.get("role") or ""),
            owner_response=dict(data.get("owner_response") or {}),
            other_identity_access=dict(data.get("other_identity_access") or {}),
            response_fields=list(data.get("response_fields") or []),
            sensitive_fields=list(data.get("sensitive_fields") or []),
        )


@dataclass
class ObjectMap:
    engagement_id: str
    target: str
    generated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    schema_version: int = SCHEMA_VERSION
    objects: list[MappedObject] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    request_count: int = 0
    max_requests: int = 36
    truncated: bool = False

    def add(self, item: MappedObject) -> None:
        key = (item.endpoint, item.method, item.object_type, item.object_id)
        self.objects = [
            existing
            for existing in self.objects
            if (existing.endpoint, existing.method, existing.object_type, existing.object_id)
            != key
        ]
        self.objects.append(item)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "engagement_id": self.engagement_id,
            "target": self.target,
            "generated_at": self.generated_at,
            "sources": sorted(set(self.sources)),
            "request_count": self.request_count,
            "max_requests": self.max_requests,
            "truncated": self.truncated,
            "objects": [item.to_dict() for item in self.objects],
        }

    @property
    def digest(self) -> str:
        return evidence_digest(self.to_dict())


def save_object_map(object_map: ObjectMap, *, path: Path | None = None) -> Path:
    destination = path or object_map_path(object_map.engagement_id)
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_suffix(".tmp")
    tmp.write_text(
        json.dumps(object_map.to_dict(), indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
    tmp.replace(destination)
    return destination


def load_object_map(
    engagement_id: str, *, path: Path | None = None
) -> ObjectMap | None:
    source = path or object_map_path(engagement_id)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        return None
    if str(data.get("engagement_id") or "") != engagement_id:
        return None
    return ObjectMap(
        engagement_id=engagement_id,
        target=str(data.get("target") or ""),
        generated_at=str(data.get("generated_at") or ""),
        schema_version=SCHEMA_VERSION,
        objects=[MappedObject.from_dict(o) for o in data.get("objects", []) if isinstance(o, dict)],
        sources=list(data.get("sources") or []),
        request_count=int(data.get("request_count") or 0),
        max_requests=int(data.get("max_requests") or 36),
        truncated=bool(data.get("truncated")),
    )


def _owner_values(payload: Any, depth: int = 0) -> set[str]:
    found: set[str] = set()
    if depth > 4:
        return found
    if isinstance(payload, dict):
        for key, value in payload.items():
            if key in _OWNER_FIELDS and isinstance(value, (str, int)):
                found.add(str(value).lower())
            elif isinstance(value, (dict, list)):
                found |= _owner_values(value, depth + 1)
    elif isinstance(payload, list):
        for item in payload[:5]:
            found |= _owner_values(item, depth + 1)
    return found


def _object_type(path: str) -> str:
    parts = [p for p in path.split("?")[0].split("/") if p and not p.startswith("{") and not p.isdigit()]
    if not parts:
        return "object"
    noun = parts[-1]
    if noun.endswith("ies"):
        noun = noun[:-3] + "y"
    elif noun.endswith("s"):
        noun = noun[:-1]
    return noun.replace("-", "_").replace("_", "-")


def _identity_values(
    client, guard, base: str, headers: dict[str, str], role: str, counter: list[int], cap: int
) -> set[str]:
    values: set[str] = {role.lower()}
    for path in _IDENTITY_PATHS:
        if counter[0] >= cap:
            break
        counter[0] += 1
        try:
            resp = request(guard, "GET", base + path, session=client, headers=headers, timeout=6)
        except Exception:  # noqa: BLE001
            continue
        if resp.status_code != 200:
            continue
        data = json_body(resp)
        if data is not None:
            values |= _owner_values(data)
            if _owner_values(data):
                break
    return values


def _candidate_endpoints(
    client,
    guard,
    base: str,
    headers: dict[str, str],
    counter: list[int],
    cap: int,
    extra_endpoints: list[tuple[str, str]] | None,
) -> tuple[list[tuple[str, str]], list[str]]:
    candidates: list[tuple[str, str]] = []
    sources: list[str] = []
    for method, template in extra_endpoints or []:
        candidates.append((method.upper(), template))
        sources.append("explicit")
    for path in _OPENAPI_PATHS:
        if counter[0] >= cap:
            break
        counter[0] += 1
        try:
            resp = request(guard, "GET", base + path, session=client, headers=headers, timeout=6)
        except Exception:  # noqa: BLE001
            continue
        if resp.status_code != 200:
            continue
        spec = json_body(resp)
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            continue
        sources.append(f"openapi:{path}")
        for route in list(spec["paths"])[:30]:
            if isinstance(route, str) and route.startswith("/"):
                candidates.append(("GET", route))
    # Observed-link crawl on the root page.
    if counter[0] < cap:
        counter[0] += 1
        try:
            root = request(guard, "GET", base + "/", session=client, headers=headers, timeout=6)
            if root.status_code == 200:
                for href in re.findall(r'href=["\']([^"\']+)["\']', root.text or ""):
                    if re.search(r"/\d+(?:/|$|\?)", href):
                        candidates.append(("GET", href))
        except Exception:  # noqa: BLE001
            pass
    # Common object-shaped templates cover APIs that expose no spec/crawl links.
    common = (
        "/api/data/{id}",
        "/api/users/{id}",
        "/api/accounts/{id}",
        "/api/orders/{id}",
        "/api/transactions/{id}",
        "/api/cards/{id}",
        "/api/payments/{id}",
        "/api/invoices/{id}",
        "/api/documents/{id}",
    )
    candidates.extend(("GET", template) for template in common)
    return candidates, sources


def discover_object_map(
    engagement_id: str,
    target: str,
    identities: dict[str, dict[str, str]],
    *,
    client=None,
    guard=None,
    max_requests: int = 36,
    ids: tuple[int, ...] = (1, 2, 3),
    extra_endpoints: list[tuple[str, str]] | None = None,
    persist: bool = True,
) -> ObjectMap:
    """Discover and persist an engagement's object map within a request cap."""
    import requests

    client = client or requests.Session()
    guard = guard or build_guard(engagement_id=engagement_id, allowed_targets=[target])
    base = target.rstrip("/")
    cap = max(1, int(max_requests))
    counter = [0]
    identity_values: dict[str, set[str]] = {}
    for role, headers in identities.items():
        identity_values[role] = _identity_values(
            client, guard, base, headers, role, counter, cap
        )
    candidates, sources = _candidate_endpoints(
        client, guard, base, next(iter(identities.values()), {}), counter, cap, extra_endpoints
    )
    result = ObjectMap(
        engagement_id=engagement_id, target=base, sources=sources, max_requests=cap
    )
    seen_urls: set[str] = set()
    for method, template in candidates:
        if counter[0] >= cap:
            result.truncated = True
            break
        if not template:
            continue
        endpoint_list = [template]
        if "{" in template or re.search(r"/(?:data|users|accounts|orders|transactions|cards|payments|invoices|documents)/?$", template):
            if "{" in template:
                for object_id in ids:
                    endpoint_list.append(template.replace("{id}", str(object_id)).replace("{username}", str(object_id)))
            else:
                for object_id in ids:
                    endpoint_list.append(f"{template.rstrip('/')}/{object_id}")
            endpoint_list = endpoint_list[1:] if "{" in template else [
                template.rstrip("/") + f"/{object_id}" for object_id in ids
            ]
        for candidate in endpoint_list:
            if counter[0] >= cap:
                result.truncated = True
                break
            url = candidate if candidate.startswith("http") else base + candidate
            if url in seen_urls or "{" in url:
                continue
            seen_urls.add(url)
            for role, headers in identities.items():
                if counter[0] >= cap:
                    result.truncated = True
                    break
                counter[0] += 1
                try:
                    resp = request(guard, method, url, session=client, headers=headers, timeout=6)
                except Exception:  # noqa: BLE001
                    continue
                if resp.status_code != 200:
                    continue
                payload = json_body(resp)
                if payload is None:
                    continue
                owners = _owner_values(payload)
                if not owners:
                    continue
                matched_owner = next(
                    (value for value in owners if value in identity_values.get(role, set())),
                    "",
                )
                if not matched_owner:
                    # The caller is not the authoritative owner of this object;
                    # another role's pass records it with its real owner.
                    continue
                fields_map = payload if isinstance(payload, dict) else {}
                path = candidate.split("?")[0]
                object_id_match = _ID_SEGMENT_RE.search(path)
                object_id = (
                    object_id_match.group(1)
                    if object_id_match
                    else str(fields_map.get("id", fields_map.get("object_id", "")))
                )
                sensitive = sorted(
                    k
                    for k in fields_map
                    if str(k).lower() in {
                        "password",
                        "password_hash",
                        "ssn",
                        "role",
                        "is_admin",
                        "internal_notes",
                        "credit_limit",
                        "card_limit",
                        "balance",
                        "funding_limit",
                        "exchange_rate",
                        "secret",
                    }
                )
                mapped = MappedObject(
                    endpoint=url,
                    method=method,
                    object_type=_object_type(path),
                    object_id=object_id,
                    owner=matched_owner,
                    role=role,
                    owner_response=response_snapshot(resp, max_chars=400),
                    response_fields=sorted(str(k) for k in fields_map)[:30],
                    sensitive_fields=sensitive,
                )
                # Probe the object as every other identity.
                for other_role, other_headers in identities.items():
                    if other_role == role or counter[0] >= cap:
                        continue
                    counter[0] += 1
                    try:
                        other_resp = request(
                            guard, "GET", url, session=client, headers=other_headers, timeout=6
                        )
                    except Exception:  # noqa: BLE001
                        continue
                    other_payload = json_body(other_resp)
                    other_owners = _owner_values(other_payload) if other_payload is not None else set()
                    mapped.other_identity_access = {
                        "role": other_role,
                        "status_code": other_resp.status_code,
                        "received_owner_data": bool(
                            other_resp.status_code == 200
                            and other_payload is not None
                            and (owners & other_owners or owners & _owner_values(other_payload))
                            and any(value in owners for value in _owner_values(other_payload))
                        ),
                        "response": response_snapshot(other_resp, max_chars=300),
                    }
                result.add(mapped)
    result.request_count = counter[0]
    if persist:
        save_object_map(result)
    else:
        # Still expose the safe deterministic digest for callers that do not persist.
        _ = result.digest
    return result
