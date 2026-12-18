"""Route extraction and source-to-runtime correlation (W5.2).

Extracts routes, methods, object types and authorization boundaries from source
and links source findings to live findings with combined provenance: file,
line, commit, route, method, object type and live finding id. Correlated items
are emitted once, never as a source item plus a duplicate live item; unmatched
items remain clearly source-only or live-only.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SOURCE_EXTENSIONS = (".py", ".js", ".ts", ".php", ".rb", ".go", ".java")
_PY_ROUTE_RE = re.compile(
    r"@\w+(?:\.\w+)*\.(get|post|put|patch|delete|route)\(\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_JS_ROUTE_RE = re.compile(
    r"\b(?:app|router|server|api)\.(get|post|put|patch|delete)\(\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_PARAM_RE = re.compile(r"<(?:\w+:)?\w+>|\{\w+\}|:\w+")


def _git_commit(repo_root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:  # noqa: BLE001
        pass
    return ""


def normalize_route(route: str) -> str:
    path = route.split("?", 1)[0]
    normalized = _PARAM_RE.sub("{id}", path)
    if len(normalized) > 1:
        normalized = normalized.rstrip("/")
    return normalized or "/"


def object_type_for_route(route: str) -> str:
    parts = [p for p in normalize_route(route).split("/") if p and p != "{id}"]
    if not parts:
        return "object"
    noun = parts[-1].lower()
    if noun.endswith("ies"):
        return noun[:-3] + "y"
    if noun.endswith("s"):
        return noun[:-1]
    return noun


def _line_methods(decorator_line: str, route: str) -> list[str]:
    found = _PY_ROUTE_RE.search(decorator_line)
    if found and found.group(1).lower() != "route":
        return [found.group(1).upper()]
    methods_match = re.search(r"methods\s*=\s*\[([^\]]+)\]", decorator_line, re.IGNORECASE)
    if methods_match:
        methods = re.findall(r"[\"']([A-Za-z]+)[\"']", methods_match.group(1))
        if methods:
            return [m.upper() for m in methods]
    return ["GET"]


def extract_routes(repo_root: str | Path) -> list[dict[str, Any]]:
    root = Path(repo_root)
    routes: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SOURCE_EXTENSIONS:
            continue
        if any(part.startswith(".") for part in path.relative_to(root).parts):
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for index, line in enumerate(lines):
            match = _PY_ROUTE_RE.search(line) or _JS_ROUTE_RE.search(line)
            if not match:
                continue
            method = match.group(1).upper()
            raw_route = match.group(2)
            if method == "ROUTE":
                methods = _line_methods(line, raw_route)
            else:
                methods = [method]
            snippet = "\n".join(lines[index : min(len(lines), index + 18)])
            has_auth = bool(
                re.search(
                    r"(?i)(login_required|require_admin|current_user|session\[|authorize|owner|"
                    r"permission|depends\(|X-User|authenticate)",
                    snippet,
                )
            )
            for http_method in methods:
                route = normalize_route(raw_route)
                routes.append(
                    {
                        "file": str(path.relative_to(root)),
                        "line": index + 1,
                        "route": route,
                        "raw_route": raw_route,
                        "method": http_method,
                        "object_type": object_type_for_route(raw_route),
                        "has_parameter": bool(_PARAM_RE.search(raw_route)),
                        "has_auth_check": has_auth,
                        "snippet": snippet[:400],
                    }
                )
    return routes


def _route_matches(template: str, path: str) -> bool:
    pattern = re.escape(template).replace(r"\{id\}", r"[^/]+")
    return bool(re.fullmatch(pattern, path.rstrip("/") or "/"))


def _nearest_source_route(
    routes: list[dict[str, Any]], finding: dict[str, Any]
) -> dict[str, Any] | None:
    file_rel = str(finding.get("file") or (finding.get("evidence") or {}).get("file") or "")
    line = finding.get("line") or (finding.get("evidence") or {}).get("line") or 0
    try:
        line_int = int(line)
    except (TypeError, ValueError):
        line_int = 0
    candidates = [r for r in routes if r["file"] == file_rel and r["line"] <= line_int] if file_rel else []
    if candidates:
        return max(candidates, key=lambda r: r["line"])
    explicit_route = finding.get("route") or (finding.get("evidence") or {}).get("route")
    if explicit_route:
        template = normalize_route(str(explicit_route))
        for route in routes:
            if route["route"] == template:
                return route
    return None


def _object_map_entries(object_map: Any) -> list[dict[str, Any]]:
    if object_map is None:
        return []
    if hasattr(object_map, "objects"):
        entries = object_map.objects
    elif isinstance(object_map, dict):
        entries = object_map.get("objects") or []
    else:
        return []
    mapped: list[dict[str, Any]] = []
    for entry in entries:
        if hasattr(entry, "to_dict"):
            data = entry.to_dict()
        elif isinstance(entry, dict):
            data = entry
        else:
            continue
        path = urlsplit(str(data.get("endpoint") or "")).path or str(data.get("endpoint") or "")
        mapped.append(
            {
                "endpoint": str(data.get("endpoint") or ""),
                "path": path,
                "method": str(data.get("method") or "GET").upper(),
                "object_type": str(data.get("object_type") or "object"),
                "object_id": str(data.get("object_id") or ""),
                "owner": str(data.get("owner") or ""),
                "role": str(data.get("role") or ""),
                "received_owner_data": bool(
                    (data.get("other_identity_access") or {}).get("received_owner_data")
                ),
            }
        )
    return mapped


def _match_object_map(
    object_map_entries: list[dict[str, Any]], route: str, method: str, path: str = ""
) -> dict[str, Any] | None:
    candidate_paths = [path] if path else []
    for entry in object_map_entries:
        entry_method = entry["method"]
        if entry_method != method:
            continue
        entry_path = entry["path"]
        if (
            route
            and _route_matches(route, entry_path)
            and (not candidate_paths or any(_route_matches(route, p) for p in candidate_paths))
        ):
            return entry
        if candidate_paths and any(_route_matches(route, p) for p in candidate_paths):
            # Match normalized parameter shapes (e.g. /api/payments/42).
            normalized_entry = normalize_route(entry_path)
            normalized_source = normalize_route(route)
            if normalized_entry == normalized_source:
                return entry
    return None


def correlate_findings(
    repo_root: str | Path,
    source_findings: list[dict[str, Any]],
    live_findings: list[dict[str, Any]],
    *,
    commit: str = "",
    object_map: Any = None,
) -> dict[str, Any]:
    """Link source findings and live findings with combined provenance."""
    root = Path(repo_root)
    routes = extract_routes(root)
    resolved_commit = commit or _git_commit(root)
    object_map_entries = _object_map_entries(object_map)
    items: list[dict[str, Any]] = []
    matched_live_indexes: set[int] = set()
    seen_correlated: set[tuple[str, str, str, str]] = set()

    for source in source_findings:
        route_info = _nearest_source_route(routes, source)
        evidence_in = source.get("evidence") or {}
        file_rel = str(source.get("file") or evidence_in.get("file") or (route_info or {}).get("file") or "")
        line = source.get("line") or evidence_in.get("line") or (route_info or {}).get("line") or 0
        route = str(
            source.get("route")
            or evidence_in.get("route")
            or (route_info or {}).get("route")
            or ""
        )
        method = str(source.get("method") or (route_info or {}).get("method") or "GET").upper()
        object_type = str(
            source.get("object_type")
            or (route_info or {}).get("object_type")
            or object_type_for_route(route or "/")
        )
        snippet = str(source.get("snippet") or (route_info or {}).get("snippet") or "")
        snippet_sha = (
            str(source.get("snippet_sha256") or evidence_in.get("snippet_sha256"))
            or (hashlib.sha256(snippet.encode()).hexdigest() if snippet else "")
        )
        live_match: tuple[int, dict[str, Any]] | None = None
        for index, live in enumerate(live_findings):
            endpoint = str(live.get("endpoint") or live.get("url") or "")
            live_path = urlsplit(endpoint).path or endpoint
            live_method = str(live.get("method") or "GET").upper()
            if route and method == live_method and _route_matches(route, live_path):
                live_match = (index, live)
                break
        runtime_object = _match_object_map(object_map_entries, route, method)
        if runtime_object is None and live_match is not None:
            endpoint = str(live_match[1].get("endpoint") or live_match[1].get("url") or "")
            live_path = urlsplit(endpoint).path or endpoint
            runtime_object = _match_object_map(object_map_entries, route, method, live_path)
            if runtime_object is not None:
                object_type = runtime_object["object_type"] or object_type
        base_provenance = {
            "file": file_rel,
            "line": int(line or 0),
            "commit": resolved_commit,
            "route": route,
            "method": method,
            "object_type": object_type,
            "runtime_endpoint": runtime_object["endpoint"] if runtime_object else "",
            "runtime_object_id": runtime_object["object_id"] if runtime_object else "",
            "runtime_owner": runtime_object["owner"] if runtime_object else "",
        }
        if live_match is not None:
            index, live = live_match
            matched_live_indexes.add(index)
            live_id = str(live.get("id") or live.get("live_finding_id") or "")
            dedupe_key = (file_rel, route, method, live_id)
            if dedupe_key in seen_correlated:
                continue
            seen_correlated.add(dedupe_key)
            items.append(
                {
                    "correlation_status": "correlated",
                    "sources": ["source", "live"],
                    "provenance": {**base_provenance, "live_finding_id": live_id},
                    "file": file_rel,
                    "line": int(line or 0),
                    "commit": resolved_commit,
                    "route": route,
                    "method": method,
                    "object_type": object_type,
                    "live_finding_id": live_id,
                    "runtime_object": runtime_object,
                    "snippet_sha256": snippet_sha,
                    "source_evidence": {
                        "type": source.get("type", ""),
                        "message": source.get("message", ""),
                        "file": file_rel,
                        "line": int(line or 0),
                        "snippet": snippet[:300],
                    },
                    "live_evidence": {
                        "id": live_id,
                        "type": live.get("type", ""),
                        "endpoint": live.get("endpoint", ""),
                        "method": live.get("method", "GET"),
                        "response": live.get("response") or live.get("evidence") or {},
                    },
                }
            )
        else:
            items.append(
                {
                    "correlation_status": "source_only",
                    "sources": ["source"],
                    "provenance": {**base_provenance, "live_finding_id": None},
                    "file": file_rel,
                    "line": int(line or 0),
                    "commit": resolved_commit,
                    "route": route,
                    "method": method,
                    "object_type": object_type,
                    "live_finding_id": None,
                    "runtime_object": runtime_object,
                    "snippet_sha256": snippet_sha,
                    "source_evidence": {
                        "type": source.get("type", ""),
                        "message": source.get("message", ""),
                        "file": file_rel,
                        "line": int(line or 0),
                        "snippet": snippet[:300],
                    },
                }
            )

    for index, live in enumerate(live_findings):
        if index in matched_live_indexes:
            continue
        endpoint = str(live.get("endpoint") or live.get("url") or "")
        live_path = urlsplit(endpoint).path or endpoint
        live_method = str(live.get("method") or "GET").upper()
        live_route = normalize_route(live_path)
        runtime_object = _match_object_map(object_map_entries, live_route, live_method, live_path)
        items.append(
            {
                "correlation_status": "live_only",
                "sources": ["live"],
                "runtime_object": runtime_object,
                "provenance": {
                    "file": "",
                    "line": 0,
                    "commit": resolved_commit,
                    "route": live_route,
                    "method": live_method,
                    "object_type": (
                        runtime_object["object_type"]
                        if runtime_object
                        else object_type_for_route(live_path)
                    ),
                    "runtime_endpoint": runtime_object["endpoint"] if runtime_object else "",
                    "runtime_object_id": runtime_object["object_id"] if runtime_object else "",
                    "runtime_owner": runtime_object["owner"] if runtime_object else "",
                    "live_finding_id": str(live.get("id") or ""),
                },
                "live_finding_id": str(live.get("id") or ""),
                "live_evidence": {
                    "id": str(live.get("id") or ""),
                    "type": live.get("type", ""),
                    "endpoint": endpoint,
                    "method": live.get("method", "GET"),
                    "response": live.get("response") or live.get("evidence") or {},
                },
            }
        )
    return {
        "items": items,
        "correlated_count": sum(1 for i in items if i["correlation_status"] == "correlated"),
        "source_only_count": sum(1 for i in items if i["correlation_status"] == "source_only"),
        "live_only_count": sum(1 for i in items if i["correlation_status"] == "live_only"),
        "object_map_matches": sum(1 for i in items if i.get("runtime_object")),
        "routes": routes,
    }
