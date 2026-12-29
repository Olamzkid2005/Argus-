"""Capability discovery, skill activation and governed tool selection receipts.

Skills come from the existing imported skill library index and are loaded
on demand with hash verification. Tools come from the existing Phase 8 YAML
registry and are filtered through the existing engagement policy resolver.
Nothing here executes a tool: execution stays in the existing governed path,
which records a completion receipt through ``record_tool_execution``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from supervision.store import (
    StoreUnavailable,
    dump_json,
    emit_event,
    list_of_strings,
    load_json,
    new_id,
    now_iso,
    redact_text,
    store_for,
)

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_INDEX_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9.+#_-]*")
_STOP = {
    "the", "a", "an", "is", "are", "to", "of", "and", "or", "for", "in", "on",
    "with", "that", "may", "might", "could", "should", "be", "by", "from",
    "this", "it", "as", "at", "can", "will", "using", "use", "find", "capture",
    "check", "test", "tests", "testing", "flag", "flags", "target", "exploit",
}


def clear_skill_cache() -> None:
    _INDEX_CACHE.clear()


def library_root() -> Path | None:
    override = (os.getenv("ARGUS_SKILL_LIBRARY") or "").strip()
    candidates: list[Path] = []
    if override:
        candidates.append(Path(override).resolve())
    candidates.append(
        _PROJECT_ROOT / "Argus-Tui" / "packages" / "opencode" / "skills" / "library"
    )
    for candidate in candidates:
        if (candidate / "argus-index.json").is_file():
            return candidate
    return None


def load_skill_index() -> dict[str, Any] | None:
    root = library_root()
    if root is None:
        return None
    index_path = root / "argus-index.json"
    try:
        mtime = index_path.stat().st_mtime
    except OSError:
        return None
    key = str(root)
    cached = _INDEX_CACHE.get(key)
    if cached and cached[0] == mtime:
        return cached[1]
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("skills"), list):
        return None
    _INDEX_CACHE[key] = (mtime, data)
    return data


def _skill_records() -> list[dict[str, Any]]:
    index = load_skill_index() or {}
    return [item for item in index.get("skills") or [] if isinstance(item, dict)]


def _skill_by_id(skill_id: str) -> dict[str, Any] | None:
    wanted = str(skill_id or "").strip()
    if not wanted:
        return None
    for record in _skill_records():
        if str(record.get("id") or "") == wanted:
            return record
    return None


def _tokens(value: Any) -> set[str]:
    words = {token for token in _TOKEN_RE.findall(str(value or "").lower()) if len(token) > 1}
    return words - _STOP


def _domain_hints(domain: str) -> set[str]:
    return {
        "authentication": {"jwt", "auth", "authentication", "token", "session", "login", "oauth", "bypass"},
        "access_control": {"bola", "idor", "access", "authorization", "privilege", "object", "tenant"},
        "webhook": {"webhook", "signature", "hmac", "callback", "integration"},
        "api_discovery": {"api", "route", "endpoint", "swagger", "openapi", "graphql", "docs"},
        "business_logic": {"business", "logic", "workflow", "state", "export", "payment", "order", "race"},
        "web": {"web", "http", "xss", "sqli", "ssrf", "injection", "security"},
    }.get(str(domain or "").lower(), set())


DEFAULT_SKILL_ROLE = "authority-coordinator"

#: Role-to-skill-phase policy. Mirrors src/argus/skills/policy.ts. `None` means
#: every library phase (the root coordinator). Roles absent from this map
#: (code-refactor, build, plan, explore, general, ...) do not receive security
#: library skills; they keep the filesystem skill mechanism only.
ROLE_SKILL_PHASES: dict[str, tuple[str, ...] | None] = {
    "authority-coordinator": None,
    "recon": ("recon", "api_discovery", "auth_detection"),
    "vuln-scan": ("vuln_scan", "ai_testing", "api_discovery", "auth_detection"),
    "attacker": (
        "vuln_scan",
        "post_exploitation",
        "exploit",
        "ai_testing",
        "api_discovery",
        "auth_detection",
    ),
    "verifier": ("verification", "vuln_scan"),
    "reporter": ("reporting",),
}

ROLE_PRIMARY_PHASE: dict[str, str] = {
    "authority-coordinator": "recon",
    "recon": "recon",
    "vuln-scan": "vuln_scan",
    "attacker": "vuln_scan",
    "verifier": "verification",
    "reporter": "reporting",
}


def normalize_skill_role(role: str | None) -> str:
    return str(role or "").strip().lower() or DEFAULT_SKILL_ROLE


def skill_policy_for_role(role: str | None) -> dict[str, Any]:
    normalized = normalize_skill_role(role)
    if normalized not in ROLE_SKILL_PHASES:
        return {
            "role": normalized,
            "library": False,
            "phases": [],
            "preferred_phase": "",
            "reason": (
                f"role {normalized} does not receive Argus security library skills; "
                "only filesystem skills are available"
            ),
        }
    phases = ROLE_SKILL_PHASES[normalized]
    return {
        "role": normalized,
        "library": True,
        "phases": None if phases is None else list(phases),
        "preferred_phase": ROLE_PRIMARY_PHASE.get(normalized, "recon"),
        "reason": (
            f"role {normalized} may use any Argus library skill phase"
            if phases is None
            else f"role {normalized} may use Argus library skills for phases: {', '.join(phases)}"
        ),
    }


def role_allows_skill_record(role: str | None, record: dict[str, Any]) -> bool:
    policy = skill_policy_for_role(role)
    if not policy["library"]:
        return False
    phases = policy["phases"]
    if phases is None:
        return True
    record_phases = [str(item) for item in record.get("phases") or [] if str(item).strip()]
    return any(phase in phases for phase in record_phases)


def role_skill_denied_reason(role: str | None, record: dict[str, Any]) -> str:
    policy = skill_policy_for_role(role)
    if not policy["library"]:
        return str(policy["reason"])
    allowed = policy["phases"] if policy["phases"] is not None else ["all"]
    record_phases = [str(item) for item in record.get("phases") or [] if str(item).strip()]
    return (
        f"skill {record.get('id') or 'unknown'} declares phases "
        f"[{', '.join(record_phases) or 'none'}], which are outside role "
        f"{policy['role']} permitted skill phases [{', '.join(allowed)}]"
    )


def search_skills(
    query: str,
    *,
    domain: str = "",
    exclude_ids: set[str] | None = None,
    limit: int = 3,
    min_score: int = 3,
    role: str = "",
) -> dict[str, Any]:
    """Deterministically rank existing skill metadata against evidence context.

    When *role* is supplied the role skill policy gates selection. Roles that
    do not use the security library get no skills; eligible roles only receive
    skills whose declared phases intersect the role's phases. Relevant
    candidates rejected by role policy are reported in ``excluded`` with the
    reason so the caller can explain why no skill was selected.
    """
    records = _skill_records()
    if not records:
        return {
            "available": False,
            "reason": "skill library unavailable",
            "selected": [],
            "skipped": [],
            "excluded": [],
            "role": "",
        }
    # An omitted role uses the default coordinator policy instead of skipping
    # enforcement, so role gating always applies.
    policy = skill_policy_for_role(role)
    base_response: dict[str, Any] = {
        "available": True,
        "library": str(library_root() or ""),
        "library_version": str((load_skill_index() or {}).get("libraryVersion") or ""),
        "query": query,
        "domain": domain,
        "role": policy["role"] if policy else "",
    }
    if policy is not None and not policy["library"]:
        return {
            **base_response,
            "role_eligible": False,
            "reason": policy["reason"],
            "selected": [],
            "skipped": [],
            "excluded": [],
            "considered": 0,
        }
    tokens = _tokens(query) | _domain_hints(domain)
    if not tokens:
        return {
            "available": False,
            "reason": "no skill selection context",
            "selected": [],
            "skipped": [],
            "excluded": [],
            "role": policy["role"] if policy else "",
            "role_eligible": True if policy else True,
            "considered": 0,
        }
    all_ids = {str(record.get("id") or "") for record in records}
    excluded = set(exclude_ids or set())
    selected: list[dict[str, Any]] = []
    role_excluded: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    scored: list[tuple[int, dict[str, Any], list[str]]] = []
    for record in records:
        skill_id = str(record.get("id") or "")
        if skill_id in excluded:
            continue
        missing = [
            dep
            for dep in record.get("requiresSkills") or []
            if str(dep) not in all_ids
        ]
        if missing:
            skipped.append(
                {"id": skill_id, "reason": f"requires unavailable skill(s): {', '.join(missing)}"}
            )
            continue
        keywords = {str(item).lower() for item in record.get("keywords") or []}
        triggers = {str(item).lower() for item in record.get("triggers") or []}
        technologies = {str(item).lower() for item in record.get("technologies") or []}
        concepts = {str(item).lower() for item in record.get("concepts") or []}
        related = {str(item).lower() for item in record.get("relatedCapabilities") or []}
        phrases = " ".join(
            str(record.get(key) or "")
            for key in ("id", "name", "description", "category", "cluster")
        ).lower()
        matched: list[str] = []
        score = 0
        for token in tokens:
            if token in keywords or token in triggers or token in phrases:
                matched.append(token)
                score += 2
            elif token in technologies or token in concepts or token in related:
                matched.append(token)
                score += 2
            elif any(token in keyword or keyword in token for keyword in keywords if len(keyword) >= 4):
                matched.append(token)
                score += 1
        if score <= 0:
            continue
        if policy is not None and policy["preferred_phase"]:
            record_phases = {str(item) for item in record.get("phases") or []}
            if policy["preferred_phase"] in record_phases:
                score += 2
        tier_bonus = {"elite": 2, "strong": 1, "usable": 0}.get(str(record.get("tier") or ""), 0)
        score += tier_bonus
        scored.append((score, record, sorted(set(matched))))
    scored.sort(
        key=lambda item: (
            -item[0],
            -int(item[1].get("score") or 0),
            str(item[1].get("id") or ""),
        )
    )
    for score, record, matched in scored:
        if score < min_score:
            continue
        if policy is not None and not role_allows_skill_record(policy["role"], record):
            if len(role_excluded) < 10:
                role_excluded.append(
                    {
                        "id": str(record.get("id") or ""),
                        "name": str(record.get("name") or ""),
                        "score": score,
                        "reason": role_skill_denied_reason(policy["role"], record),
                    }
                )
            continue
        selected.append(
            {
                "id": str(record.get("id") or ""),
                "name": str(record.get("name") or ""),
                "category": str(record.get("category") or ""),
                "description": str(record.get("description") or "")[:500],
                "score": score,
                "matched": matched[:8],
                "reason": f"matched {', '.join(matched[:5])}; score {score}",
                "tier": str(record.get("tier") or ""),
                "related_capabilities": list(record.get("relatedCapabilities") or []),
                "technologies": list(record.get("technologies") or []),
                "concepts": list(record.get("concepts") or []),
            }
        )
        if len(selected) >= max(1, int(limit)):
            break
    return {
        **base_response,
        "role_eligible": True,
        "selected": selected,
        "skipped": skipped[:20],
        "excluded": role_excluded,
        "considered": len(scored),
    }


def _resolve_skill_path(root: Path, record: dict[str, Any], relative: str) -> Path:
    skill_dir = (root / str(record.get("id") or "")).resolve()
    path = (skill_dir / str(relative or "SKILL.md")).resolve()
    root_resolved = root.resolve()
    if root_resolved not in path.parents and path != root_resolved:
        raise ValueError("skill document path escapes the library root")
    return path


def load_skill_document(record: dict[str, Any], *, max_bytes: int = 6000) -> dict[str, Any]:
    """Hash-verified, bounded load of one skill document."""
    root = library_root()
    if root is None:
        return {"loaded": False, "reason": "skill library unavailable"}
    try:
        upstream_path = _resolve_skill_path(root, record, str(record.get("entry") or "SKILL.md"))
        upstream = upstream_path.read_bytes()
        upstream_hash = hashlib.sha256(upstream).hexdigest()
        expected = str(record.get("contentHash") or "").strip()
        if expected and upstream_hash != expected:
            return {
                "loaded": False,
                "reason": (
                    f"document hash {upstream_hash[:12]} does not match recorded "
                    f"{expected[:12]}"
                ),
            }
        body_bytes = upstream
        correction = record.get("correction")
        if isinstance(correction, dict):
            correction_path = _resolve_skill_path(
                root, record, str(correction.get("path") or "")
            )
            correction_bytes = correction_path.read_bytes()
            correction_hash = hashlib.sha256(correction_bytes).hexdigest()
            if str(correction.get("sha256") or "") not in {"", correction_hash}:
                return {"loaded": False, "reason": "correction document hash mismatch"}
            if correction.get("mode") == "replace":
                body_bytes = correction_bytes
            else:
                body_bytes = upstream + b"\n\n--- ARGUS CORRECTION ---\n\n" + correction_bytes
        truncated = len(body_bytes) > max_bytes
        body = body_bytes[:max_bytes].decode("utf-8", errors="replace")
        if truncated:
            body += f"\n\n[TRUNCATED: original document is {len(body_bytes)} bytes]"
    except Exception as exc:  # noqa: BLE001 - missing documents are reported
        return {"loaded": False, "reason": str(exc)[:200]}
    return {
        "loaded": True,
        "body": body,
        "truncated": truncated,
        "bytes": len(upstream),
        "path": str(upstream_path),
        "content_hash": expected or upstream_hash,
        "library_version": str((load_skill_index() or {}).get("libraryVersion") or ""),
        "procedures": extract_procedures(body),
    }


def extract_procedures(body: str, *, limit: int = 8) -> list[str]:
    """Extract bounded actionable lines/headings from a skill document."""
    lines: list[str] = []
    seen: set[str] = set()
    for raw in str(body or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("```"):
            continue
        cleaned = re.sub(r"^#{1,6}\s+", "", line)
        cleaned = re.sub(r"^(?:[-*+]|\d+[.)])\s+", "", cleaned).strip()
        if len(cleaned) < 8 or len(cleaned) > 240:
            continue
        if cleaned.lower() in seen:
            continue
        if raw.lstrip().startswith("#") or re.match(r"^(?:[-*+]|\d+[.)])\s+", raw.lstrip()):
            seen.add(cleaned.lower())
            lines.append(cleaned)
        if len(lines) >= limit:
            break
    return lines


def _default_available(name: str) -> bool:
    try:
        from security_coverage.capabilities import default_availability

        value = default_availability(name)
        return bool(value) if value is not None else False
    except Exception:
        return False


def permitted_tools_for_engagement(engagement_id: str) -> tuple[list[str] | None, dict[str, Any]]:
    """Return policy-permitted tool names, reusing the policy authority.

    ``None`` means no policy document is recorded (``deny_all`` in the policy
    module's terms, where the scope authority decides). An invalid or
    unavailable policy returns an empty list: fail closed.
    """
    try:
        from runtime.engagement_policy import resolve_engagement_policy

        resolved = resolve_engagement_policy(str(engagement_id or ""))
    except Exception as exc:  # noqa: BLE001 - authority failure denies
        return [], {"source": "unavailable", "error": str(exc)[:200]}
    if resolved.invalid or resolved.unavailable:
        return [], {"source": resolved.source, "error": resolved.error, "fail_closed": True}
    try:
        from security_coverage.capabilities import load_tool_registry

        registry = load_tool_registry()
    except Exception:
        return [], {"source": resolved.source, "error": "tool registry unavailable"}
    if resolved.source == "deny_all":
        return None, {"source": resolved.source, "fingerprint": resolved.fingerprint}
    allowed: list[str] = []
    for name in registry.tools:
        decision = resolved.policy.check_tool(name)
        if decision.allowed:
            allowed.append(name)
    return allowed, {
        "source": resolved.source,
        "fingerprint": resolved.fingerprint,
        "policy": resolved.policy.to_dict()
        if hasattr(resolved.policy, "to_dict")
        else {},
    }


def tool_catalog(
    *,
    permitted_tools: list[str] | None = None,
    availability_fn: Callable[[str], bool] | None = None,
) -> dict[str, Any]:
    """Build the capability-indexed tool catalog from the existing registry."""
    try:
        from security_coverage.capabilities import load_tool_registry

        registry = load_tool_registry()
    except Exception as exc:  # noqa: BLE001
        return {"available": False, "reason": str(exc)[:200], "tools": [], "capabilities": {}}
    allowed = set(permitted_tools) if permitted_tools is not None else None
    checker = availability_fn or _default_available
    tools: list[dict[str, Any]] = []
    by_capability: dict[str, list[str]] = {}
    for name, tool in sorted(registry.tools.items()):
        permitted = allowed is None or name in allowed
        try:
            available = bool(checker(name))
        except Exception:
            available = False
        reason = ""
        if not available:
            try:
                reason = str(registry.unavailability_reason(name) or "tool not available")
            except Exception:
                reason = "tool not available"
        row = {
            "name": name,
            "description": tool.description[:300],
            "capabilities": list(tool.capabilities),
            "risk_level": tool.risk_level,
            "registered": bool(tool.registered),
            "available": available,
            "permitted": permitted,
            "unavailable_reason": reason,
        }
        tools.append(row)
        if available and permitted:
            for capability in tool.capabilities:
                by_capability.setdefault(capability, []).append(name)
    return {
        "available": True,
        "tools": tools,
        "capabilities": {key: sorted(value) for key, value in sorted(by_capability.items())},
        "available_tool_count": sum(1 for row in tools if row["available"]),
        "permitted_tool_count": sum(1 for row in tools if row["permitted"]),
    }


def select_tools_for_task(
    requirement: str,
    *,
    capabilities: list[str] | None = None,
    permitted_tools: list[str] | None = None,
    failed_tools: list[str] | None = None,
    availability_fn: Callable[[str], bool] | None = None,
    limit: int = 3,
) -> dict[str, Any]:
    """Select available, permitted tools by declared capability."""
    catalog = tool_catalog(permitted_tools=permitted_tools, availability_fn=availability_fn)
    if not catalog.get("available"):
        return {
            "selected": [],
            "missing_dependencies": [catalog.get("reason", "tool registry unavailable")],
            "unavailable": [],
            "policy_denied": [],
            "available": False,
        }
    wanted = {str(item).lower() for item in (capabilities or []) if str(item).strip()}
    requirement_tokens = _tokens(requirement)
    failed = {str(item) for item in (failed_tools or []) if str(item).strip()}
    scored: list[tuple[int, dict[str, Any], list[str]]] = []
    unavailable: list[dict[str, str]] = []
    policy_denied: list[dict[str, str]] = []
    for row in catalog["tools"]:
        declared = {str(item).lower() for item in row["capabilities"]}
        matches = sorted(declared & wanted)
        token_matches = sorted(declared & requirement_tokens)
        if wanted:
            if not matches:
                continue
        elif not token_matches:
            continue
        if row["name"] in failed:
            continue
        if not row["permitted"]:
            policy_denied.append({"tool": row["name"], "reason": "denied by engagement policy"})
            continue
        if not row["available"]:
            unavailable.append(
                {
                    "tool": row["name"],
                    "reason": row["unavailable_reason"] or "tool not available",
                }
            )
            continue
        matched = matches or token_matches
        score = len(matched) * 10 + (2 if row.get("registered") else 0)
        if row.get("risk_level") in {"low", "info"}:
            score += 1
        scored.append((score, row, matched))
    scored.sort(key=lambda item: (-item[0], str(item[1]["name"])))
    selected = [
        {
            "tool": row["name"],
            "reason": (
                f"declares capability {', '.join(matched)}"
                if wanted
                else f"matches requirement {', '.join(matched)}"
            ),
            "capabilities": matched,
            "risk_level": row["risk_level"],
            "available": True,
            "permitted": True,
            "prerequisites": [],
            "missing_dependencies": [],
        }
        for _score, row, matched in scored[: max(1, int(limit))]
    ]
    missing = [f"{item['tool']}: {item['reason']}" for item in unavailable[:5]]
    if not selected and policy_denied:
        missing.append(
            f"no policy-permitted tool for capabilities {', '.join(sorted(wanted)) or requirement}"
        )
    elif not selected and not unavailable:
        missing.append(
            f"no tool declares required capabilities {', '.join(sorted(wanted)) or requirement}"
        )
    return {
        "selected": selected,
        "missing_dependencies": missing,
        "unavailable": unavailable[:10],
        "policy_denied": policy_denied[:10],
        "available": True,
        "requirement": requirement,
    }


def _skill_receipt(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    item = dict(row)
    for key in ("prerequisites", "mapped_tools", "missing_dependencies", "evidence_refs"):
        item[key] = load_json(item.get(key), [])
    item["loaded"] = bool(item.get("loaded"))
    item["executed"] = bool(item.get("executed"))
    return item


def find_loaded_skill_receipt(
    engagement_id: str,
    skill_id: str,
    *,
    task_id: str = "",
    phase: str = "",
    domain: str = "",
    db_path: Any = None,
) -> dict[str, Any] | None:
    store = store_for(db_path, create=True)
    with store.tx() as db:
        clauses = ["engagement_id = ?", "skill_id = ?", "loaded = 1", "task_id = ?"]
        params: list[Any] = [engagement_id, skill_id, task_id]
        if phase:
            clauses.append("phase = ?")
            params.append(phase)
        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        row = db.one(
            "SELECT * FROM skill_invocations WHERE " + " AND ".join(clauses)
            + " ORDER BY created_at DESC LIMIT 1",
            params,
        )
        return _skill_receipt(row)


def activate_skill(
    engagement_id: str,
    skill_id: str,
    *,
    task_id: str = "",
    reason: str = "",
    phase: str = "recon",
    domain: str = "",
    objective_id: str = "",
    hypothesis_id: str = "",
    role: str = "",
    permitted_tools: list[str] | None = None,
    availability_fn: Callable[[str], bool] | None = None,
    dedupe: bool = True,
    db_path: Any = None,
) -> dict[str, Any]:
    """Load one existing skill and record a selection and load receipt.

    The receipt starts with ``executed=False``. It becomes executed only when
    the governed tool path records an actual execution of a mapped tool.
    Role policy, when supplied, is enforced before any receipt or event is
    written so an ineligible role cannot activate a library skill.
    """
    engagement_id = str(engagement_id or "").strip()
    skill_id = str(skill_id or "").strip()
    if not engagement_id or not skill_id:
        return {"loaded": False, "reason": "engagement_id and skill_id are required"}
    role_value = str(role or "").strip()
    # An omitted role uses the default coordinator policy instead of skipping
    # enforcement, so role gating always applies.
    policy = skill_policy_for_role(role_value)
    if policy is not None and not policy["library"]:
        return {
            "loaded": False,
            "role": policy["role"],
            "role_eligible": False,
            "skill_id": skill_id,
            "skill_name": "",
            "reason": policy["reason"],
            "receipt_id": "",
        }
    record = _skill_by_id(skill_id)
    if policy is not None and record is not None and not role_allows_skill_record(role_value, record):
        return {
            "loaded": False,
            "role": policy["role"],
            "role_eligible": True,
            "skill_id": skill_id,
            "skill_name": str(record.get("name") or skill_id),
            "reason": role_skill_denied_reason(role_value, record),
            "receipt_id": "",
        }
    if dedupe:
        existing = find_loaded_skill_receipt(
            engagement_id, skill_id, task_id=task_id, phase=phase, domain=domain, db_path=db_path
        )
        if existing:
            return {**existing, "reused": True}

    store = store_for(db_path, create=True)
    now = now_iso()
    receipt_id = new_id("skill")
    if record is None:
        with store.tx() as db:
            emit_event(
                db,
                engagement_id,
                "skill.selected",
                task_id=task_id,
                payload={"skill_id": skill_id, "reason": reason, "loaded": False},
            )
        return {
            "loaded": False,
            "receipt_id": receipt_id,
            "reason": "skill not in library",
            **({"role": policy["role"], "role_eligible": True} if policy is not None else {}),
        }

    skill_name = str(record.get("name") or skill_id)
    requires_skills = list_of_strings(record.get("requiresSkills") or [])
    capabilities = list_of_strings(record.get("relatedCapabilities") or [])
    with store.tx() as db:
        emit_event(
            db,
            engagement_id,
            "skill.selected",
            task_id=task_id,
            payload={
                "skill_id": skill_id,
                "skill_name": skill_name,
                "reason": reason,
                "phase": phase,
                "domain": domain,
            },
        )

    document = load_skill_document(record)
    mapped: list[dict[str, Any]] = []
    missing: list[str] = []
    if document.get("loaded"):
        if capabilities:
            selection = select_tools_for_task(
                f"skill {skill_id}: {reason}",
                capabilities=capabilities,
                permitted_tools=permitted_tools,
                availability_fn=availability_fn,
                limit=5,
            )
            mapped = selection["selected"]
            missing.extend(selection["missing_dependencies"])
            if not mapped and not selection["missing_dependencies"]:
                missing.append(
                    f"no available tool for skill capabilities: {', '.join(capabilities)}"
                )
        else:
            missing.append("skill declares no related capabilities; tool mapping unavailable")
            selection = {"selected": [], "missing_dependencies": []}
    else:
        missing.append(str(document.get("reason") or "skill document could not be loaded"))

    loaded = bool(document.get("loaded"))
    instructions_excerpt = redact_text(
        "\n".join(document.get("procedures") or [])[:1500]
        if loaded
        else "",
        limit=1500,
    )
    row = {
        "id": receipt_id,
        "engagement_id": engagement_id,
        "task_id": str(task_id or ""),
        "skill_id": skill_id,
        "skill_name": skill_name,
        "library_version": str(document.get("library_version") or ""),
        "content_hash": str(document.get("content_hash") or record.get("contentHash") or ""),
        "reason": str(reason or "")[:1000],
        "phase": str(phase or ""),
        "domain": str(domain or ""),
        "prerequisites": dump_json(requires_skills),
        "mapped_tools": dump_json([item["tool"] for item in mapped]),
        "missing_dependencies": dump_json(missing),
        "loaded": 1 if loaded else 0,
        "executed": 0,
        "tool": "",
        "objective_id": str(objective_id or ""),
        "hypothesis_id": str(hypothesis_id or ""),
        "outcome": "loaded" if loaded else "load_failed",
        "evidence_refs": dump_json([]),
        "instructions_excerpt": instructions_excerpt,
        "created_at": now,
        "updated_at": now,
    }
    with store.tx() as db:
        db.insert("skill_invocations", row)
        if loaded:
            emit_event(
                db,
                engagement_id,
                "skill.loaded",
                task_id=task_id,
                payload={
                    "receipt_id": receipt_id,
                    "skill_id": skill_id,
                    "mapped_tools": [item["tool"] for item in mapped],
                    "missing_dependencies": missing,
                    "procedures": (document.get("procedures") or [])[:5],
                },
            )
    return {
        **_skill_receipt(row),
        **({"role": policy["role"], "role_eligible": True} if policy is not None else {}),
        "receipt_id": receipt_id,
        "skill_name": skill_name,
        "procedures": document.get("procedures") or [],
        "instructions": document.get("body") or "",
        "procedures_excerpt": instructions_excerpt,
        "tool_selection": selection if loaded else {"selected": [], "missing_dependencies": missing},
        "reused": False,
    }


def select_skill_for_investigation(
    engagement_id: str,
    objective: str,
    target: str,
    *,
    phase: str = "recon",
    domain: str = "",
    evidence: list[Any] | None = None,
    hypotheses: list[Any] | None = None,
    failed_methodologies: list[str] | None = None,
    exclude_used: bool = False,
    task_id: str = "",
    objective_id: str = "",
    hypothesis_id: str = "",
    permitted_tools: list[str] | None = None,
    availability_fn: Callable[[str], bool] | None = None,
    role: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Select and activate an existing skill for the current context.

    When *role* is supplied, role policy gates both selection (search_skills)
    and the activation result. An ineligible role receives no skill and an
    explicit reason instead of a generic empty result.
    """
    # An omitted role uses the default coordinator policy instead of skipping
    # enforcement, so role gating always applies.
    policy = skill_policy_for_role(role)
    if policy is not None and not policy["library"]:
        return {
            "loaded": False,
            "role": policy["role"],
            "role_eligible": False,
            "skill_id": "",
            "skill_name": "",
            "reason": policy["reason"],
            "selection_reason": "",
            "mapped_tools": [],
            "missing_dependencies": [],
            "procedures": [],
            "instructions_excerpt": "",
            "candidates_considered": [],
            "excluded_candidates": [],
            "search": {
                "available": True,
                "role": policy["role"],
                "role_eligible": False,
                "selected": [],
                "excluded": [],
            },
        }
    evidence_text: list[str] = []
    for item in evidence or []:
        if isinstance(item, dict):
            evidence_text.append(
                " ".join(
                    str(item.get(key) or "")
                    for key in ("title", "type", "description", "endpoint", "kind")
                )
            )
        else:
            evidence_text.append(str(item))
    hypothesis_text = [
        str(item.get("description") or "")
        if isinstance(item, dict)
        else str(item)
        for item in hypotheses or []
    ]
    query = " ".join(
        [
            str(objective or ""),
            str(target or ""),
            str(domain or ""),
            *evidence_text[:10],
            *hypothesis_text[:10],
            *(str(item) for item in failed_methodologies or []),
        ]
    )
    exclude: set[str] = set()
    if exclude_used:
        store = store_for(db_path, create=False)
        try:
            with store.tx() as db:
                rows = db.execute(
                    "SELECT DISTINCT skill_id FROM skill_invocations "
                    "WHERE engagement_id = ? AND loaded = 1",
                    (engagement_id,),
                )
                exclude = {str(row["skill_id"]) for row in rows}
        except StoreUnavailable:
            exclude = set()
        except Exception:
            exclude = set()
    result = search_skills(query, domain=domain, exclude_ids=exclude, limit=8, role=policy["role"] if policy else "")
    candidates = result.get("selected") or []
    if not candidates and exclude:
        result = search_skills(query, domain=domain, limit=8, role=policy["role"] if policy else "")
        candidates = result.get("selected") or []
    if not candidates:
        excluded_candidates = list(result.get("excluded") or [])[:10]
        reason = "no applicable skill found"
        if policy is not None:
            if excluded_candidates:
                reason = (
                    f"no applicable skill allowed for role {policy['role']}; "
                    f"{len(excluded_candidates)} relevant candidate(s) excluded by role policy"
                )
            elif not result.get("available"):
                reason = f"no applicable skill found for role {policy['role']}: {result.get('reason') or 'unavailable'}"
            else:
                reason = f"no applicable skill found for role {policy['role']}"
        return {
            "loaded": False,
            "role": policy["role"] if policy else "",
            "role_eligible": True if policy else None,
            "skill_id": "",
            "skill_name": "",
            "reason": reason,
            "search": result,
            "excluded_candidates": excluded_candidates,
            "mapped_tools": [],
            "missing_dependencies": [],
        }
    # Prefer the highest-ranked skill that declares related capabilities, so a
    # selected skill can map to governed tools instead of loading without any
    # operational path. If none declares capabilities, keep the best match.
    chosen = next(
        (item for item in candidates if item.get("related_capabilities")),
        candidates[0],
    )
    activation = activate_skill(
        engagement_id,
        chosen["id"],
        task_id=task_id,
        reason=chosen.get("reason", ""),
        phase=phase,
        domain=domain,
        objective_id=objective_id,
        hypothesis_id=hypothesis_id,
        role=policy["role"] if policy else "",
        permitted_tools=permitted_tools,
        availability_fn=availability_fn,
        db_path=db_path,
    )
    ordered_candidates = [chosen, *(item for item in candidates if item.get("id") != chosen.get("id"))]
    return {
        **activation,
        "selection_reason": chosen.get("reason", ""),
        "score": chosen.get("score", 0),
        "role": policy["role"] if policy else "",
        "role_eligible": True if policy else None,
        "excluded_candidates": list(result.get("excluded") or [])[:10],
        "candidates_considered": ordered_candidates[:3],
        "search": {key: result.get(key) for key in ("available", "library", "library_version")},
    }


def complete_skill_invocation(
    engagement_id: str,
    receipt_id: str,
    *,
    tool: str,
    outcome: str,
    evidence_ref: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Mark a loaded skill executed only after its mapped tool actually ran."""
    engagement_id = str(engagement_id or "").strip()
    store = store_for(db_path, create=True)
    with store.tx() as db:
        row = db.one(
            "SELECT * FROM skill_invocations WHERE id = ? AND engagement_id = ?",
            (receipt_id, engagement_id),
        )
        receipt = _skill_receipt(row)
        if receipt is None:
            raise ValueError(f"skill receipt not found: {receipt_id}")
        if not receipt["loaded"]:
            raise ValueError("skill cannot be marked executed because it was not loaded")
        if tool not in set(receipt.get("mapped_tools") or []):
            raise ValueError(
                f"tool {tool!r} is not a mapped available tool for skill {receipt['skill_id']!r}"
            )
        refs = list_of_strings([*receipt.get("evidence_refs", []), evidence_ref])
        db.update(
            "skill_invocations",
            {
                "executed": 1,
                "tool": tool,
                "outcome": str(outcome or "executed")[:1000],
                "evidence_refs": dump_json(refs),
                "updated_at": now_iso(),
            },
            "id = ?",
            (receipt_id,),
        )
        return _skill_receipt(
            db.one("SELECT * FROM skill_invocations WHERE id = ?", (receipt_id,))
        ) or receipt


def record_tool_selection(
    engagement_id: str,
    tool: str,
    *,
    reason: str,
    task_id: str = "",
    objective_id: str = "",
    hypothesis_id: str = "",
    prerequisites: list[str] | None = None,
    permitted: bool = True,
    missing_dependencies: list[str] | None = None,
    db_path: Any = None,
) -> dict[str, Any]:
    engagement_id = str(engagement_id or "").strip()
    tool = str(tool or "").strip()
    if not engagement_id or not tool:
        return {"recorded": False, "reason": "engagement_id and tool are required"}
    row = {
        "id": new_id("tool"),
        "engagement_id": engagement_id,
        "task_id": str(task_id or ""),
        "tool": tool,
        "reason": str(reason or "")[:1000],
        "objective_id": str(objective_id or ""),
        "hypothesis_id": str(hypothesis_id or ""),
        "prerequisites": dump_json(list_of_strings(prerequisites or [])),
        "missing_dependencies": dump_json(list_of_strings(missing_dependencies or [])),
        "selected": 1 if permitted else 0,
        "permitted": 1 if permitted else 0,
        "started": 0,
        "outcome": "selected" if permitted else "denied_by_policy",
        "outcome_class": "",
        "evidence_refs": dump_json([]),
        "result_influenced": 0,
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    store = store_for(db_path, create=True)
    with store.tx() as db:
        db.insert("tool_invocations", row)
        if permitted:
            emit_event(
                db,
                engagement_id,
                "tool.selected",
                task_id=task_id,
                payload={
                    "receipt_id": row["id"],
                    "tool": tool,
                    "reason": reason,
                    "objective_id": objective_id,
                    "hypothesis_id": hypothesis_id,
                },
            )
    return row


def record_tool_execution(
    engagement_id: str,
    tool: str,
    *,
    outcome: str = "completed",
    outcome_class: str = "",
    evidence_refs: list[str] | None = None,
    task_id: str = "",
    started: bool = True,
    result_influenced: bool = True,
    reason: str = "recorded by governed execution",
    objective_id: str = "",
    hypothesis_id: str = "",
    db_path: Any = None,
) -> dict[str, Any]:
    """Record an actual tool execution and complete matching skill receipts."""
    engagement_id = str(engagement_id or "").strip()
    tool = str(tool or "").strip()
    if not engagement_id or not tool:
        return {"recorded": False, "reason": "engagement_id and tool are required"}
    refs = list_of_strings(evidence_refs or [])
    store = store_for(db_path, create=True)
    with store.tx() as db:
        selected = db.one(
            "SELECT * FROM tool_invocations WHERE engagement_id = ? AND tool = ? "
            "AND task_id = ? AND selected = 1 AND started = 0 "
            "ORDER BY created_at DESC LIMIT 1",
            (engagement_id, tool, str(task_id or "")),
        )
        now = now_iso()
        if selected is not None:
            existing_refs = list_of_strings(load_json(selected.get("evidence_refs"), []))
            db.update(
                "tool_invocations",
                {
                    "started": 1 if started else 0,
                    "outcome": str(outcome or "completed")[:1000],
                    "outcome_class": str(outcome_class or "")[:100],
                    "evidence_refs": dump_json(list_of_strings([*existing_refs, *refs])),
                    "result_influenced": 1 if result_influenced else 0,
                    "updated_at": now,
                },
                "id = ?",
                (selected["id"],),
            )
            receipt_id = selected["id"]
        else:
            receipt_id = new_id("tool")
            db.insert(
                "tool_invocations",
                {
                    "id": receipt_id,
                    "engagement_id": engagement_id,
                    "task_id": str(task_id or ""),
                    "tool": tool,
                    "reason": str(reason or "")[:1000],
                    "objective_id": str(objective_id or ""),
                    "hypothesis_id": str(hypothesis_id or ""),
                    "prerequisites": dump_json([]),
                    "missing_dependencies": dump_json([]),
                    "selected": 0,
                    "permitted": 1,
                    "started": 1 if started else 0,
                    "outcome": str(outcome or "completed")[:1000],
                    "outcome_class": str(outcome_class or "")[:100],
                    "evidence_refs": dump_json(refs),
                    "result_influenced": 1 if result_influenced else 0,
                    "created_at": now,
                    "updated_at": now,
                },
            )
        emit_event(
            db,
            engagement_id,
            "tool.execution.completed",
            task_id=task_id,
            payload={
                "receipt_id": receipt_id,
                "tool": tool,
                "outcome": outcome,
                "outcome_class": outcome_class,
                "evidence_refs": refs[:10],
                "result_influenced": bool(result_influenced),
            },
            evidence_ref=(refs[0] if refs else ""),
        )
        # Complete loaded skill receipts whose mapped tools include this tool.
        skill_rows = db.execute(
            "SELECT * FROM skill_invocations WHERE engagement_id = ? AND loaded = 1",
            (engagement_id,),
        )
        for skill_row in skill_rows:
            receipt = _skill_receipt(skill_row)
            if not receipt or tool not in set(receipt.get("mapped_tools") or []):
                continue
            existing_skill_refs = list_of_strings(receipt.get("evidence_refs", []))
            db.update(
                "skill_invocations",
                {
                    "executed": 1,
                    "tool": tool,
                    "outcome": str(outcome or "executed")[:1000],
                    "evidence_refs": dump_json(list_of_strings([*existing_skill_refs, *refs])),
                    "updated_at": now,
                },
                "id = ?",
                (receipt["id"],),
            )
        updated = db.one("SELECT * FROM tool_invocations WHERE id = ?", (receipt_id,))
        return updated or {"id": receipt_id}


def list_skill_invocations(engagement_id: str, *, db_path: Any = None) -> list[dict[str, Any]]:
    if not str(engagement_id or "").strip():
        return []
    try:
        store = store_for(db_path, create=False, read_only=True)
    except Exception:
        return []
    with store.tx() as db:
        rows = db.execute(
            "SELECT * FROM skill_invocations WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )
        return [item for item in (_skill_receipt(row) for row in rows) if item]


def list_tool_invocations(engagement_id: str, *, db_path: Any = None) -> list[dict[str, Any]]:
    if not str(engagement_id or "").strip():
        return []
    try:
        store = store_for(db_path, create=False, read_only=True)
    except Exception:
        return []
    with store.tx() as db:
        rows = db.execute(
            "SELECT * FROM tool_invocations WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        )
        out = []
        for row in rows:
            item = dict(row)
            for key in ("prerequisites", "missing_dependencies", "evidence_refs"):
                item[key] = load_json(item.get(key), [])
            for key in ("selected", "permitted", "started", "result_influenced"):
                item[key] = bool(item.get(key))
            out.append(item)
        return out


def spec_recall_for_engagement(
    engagement_id: str,
    *,
    objective: str,
    target: str = "",
    ctf: bool = False,
    db_path: Any = None,
) -> dict[str, Any]:
    """Reuse the existing brief SPEC recall path (no second recall engine)."""
    try:
        from tools.run_intel_brief import _spec_recall_block

        return _spec_recall_block(
            engagement_id,
            objective=objective,
            target=target,
            ctf=ctf,
            db_path=Path(db_path) if db_path else None,
        )
    except Exception as exc:  # noqa: BLE001 - recall is advisory
        return {
            "available": False,
            "reason": str(exc)[:200],
            "applicable_count": 0,
            "candidates": [],
            "packet": "",
            "intents": [],
        }


def discover_capabilities(
    engagement_id: str,
    objective: str,
    target: str,
    *,
    phase: str = "recon",
    domain: str = "",
    db_path: Any = None,
    permitted_tools: list[str] | None = None,
    availability_fn: Callable[[str], bool] | None = None,
    spec_block: dict[str, Any] | None = None,
    skills_block: dict[str, Any] | None = None,
    role: str = "",
) -> dict[str, Any]:
    """Build the engagement capability map from existing stores and registries."""
    policy_meta: dict[str, Any] = {}
    if permitted_tools is None:
        permitted_tools, policy_meta = permitted_tools_for_engagement(engagement_id)
    catalog = tool_catalog(
        permitted_tools=permitted_tools, availability_fn=availability_fn
    )
    state: dict[str, Any] = {}
    try:
        from supervision.objectives import canonical_engagement_state

        state = canonical_engagement_state(engagement_id, db_path=db_path)
    except Exception:
        state = {}
    findings = state.get("findings") or []
    hypotheses = [
        item for item in state.get("active_hypotheses") or [] if isinstance(item, dict)
    ]
    rejected = state.get("rejected_hypotheses") or []
    objectives = state.get("objectives") or []
    skills = skills_block or search_skills(
        " ".join(
            [
                str(objective or ""),
                str(target or ""),
                str(domain or ""),
                *(str(item.get("description") or "") for item in hypotheses[:8]),
                *(str(item.get("title") or item.get("type") or "") for item in findings[:8]),
            ]
        ),
        domain=domain,
        limit=3,
        role=role,
    )
    spec = spec_block if spec_block is not None else spec_recall_for_engagement(
        engagement_id,
        objective=str(objective or domain or "security assessment"),
        target=target,
        ctf=bool(state.get("ctf", {}).get("flags")),
        db_path=db_path,
    )
    auth_contexts = sorted(
        {
            str(item.get("endpoint") or "")
            for item in state.get("negative_results") or []
            if str(item.get("auth_state") or "").strip()
        }
    )
    return {
        "available": bool(catalog.get("available")),
        "engagement_id": engagement_id,
        "objective": str(objective or ""),
        "target": target,
        "phase": phase,
        "domain": domain,
        "application_model": {
            "findings_count": len(findings),
            "verified_findings": sum(1 for item in findings if item.get("has_proof")),
            "hypotheses_count": len(hypotheses),
            "rejected_hypotheses_count": len(rejected),
            "objectives_count": len(objectives),
            "endpoints": sorted(
                {
                    str(item.get("endpoint") or "")
                    for item in findings
                    if str(item.get("endpoint") or "").strip()
                }
            )[:30],
            "auth_contexts": auth_contexts[:20],
        },
        "available_tools": [
            {"name": row["name"], "capabilities": row["capabilities"]}
            for row in catalog.get("tools", [])
            if row.get("available") and row.get("permitted")
        ],
        "unavailable_tools": [
            {
                "name": row["name"],
                "reason": row.get("unavailable_reason") or "unavailable",
            }
            for row in catalog.get("tools", [])
            if not row.get("available")
        ][:30],
        "policy_denied_tools": [
            {"name": row["name"], "reason": "denied by engagement policy"}
            for row in catalog.get("tools", [])
            if not row.get("permitted")
        ][:30],
        "capabilities": catalog.get("capabilities", {}),
        "relevant_skills": skills.get("selected", []),
        "skill_selection": {
            "role": skills.get("role", ""),
            "role_eligible": skills.get("role_eligible"),
            "reason": skills.get("reason", ""),
            "excluded": list(skills.get("excluded") or [])[:10],
        },
        "spec_recall": spec,
        "policy": policy_meta,
        "authorization": {"grants_execution": False},
    }


def record_negative_spec_check(
    engagement_id: str,
    *,
    objective: str,
    hypothesis_id: str = "",
    evidence_fingerprint: str,
    reason: str,
    db_path: Any = None,
) -> dict[str, Any]:
    """Store a diagnostic-only negative marker; never write a verified fact.

    The existing SPEC learner keeps verified and diagnostic records apart. This
    function only records a negative result in the supervision provenance table
    and never mutates an existing verified SPEC experience.
    """
    from supervision.objectives import record_negative_result

    return record_negative_result(
        engagement_id,
        hypothesis_id=hypothesis_id,
        test_performed=str(objective or ""),
        reason=reason,
        evidence_fingerprint=evidence_fingerprint,
        db_path=db_path,
    )
