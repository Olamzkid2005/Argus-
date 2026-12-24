"""Report rendering for access-control boundary investigations.

The report is built from the structured state produced by the existing Blitz
investigation path (``agent.access_control.BoundaryInvestigator``). It never
upgrades a hypothesis to a confirmed vulnerability: only a test whose stored
outcome is ``vulnerability_verified`` (authoritative reproduced proof) is
reported as verified.
"""

from __future__ import annotations

from typing import Any

_VERIFIED = "vulnerability_verified"
_POSSIBLE = {"possible_weakness_identified", "weakness_reproduced"}


def _result_from_tests(tests: list[dict[str, Any]]) -> dict[str, Any]:
    outcomes = [str(test.get("verification_outcome") or "") for test in tests]
    if _VERIFIED in outcomes:
        return {
            "status": "vulnerability_verified",
            "explanation": (
                "A vulnerability was verified with authoritative reproduced evidence."
            ),
        }
    if any(outcome in _POSSIBLE for outcome in outcomes):
        return {
            "status": "possible_weakness_unverified",
            "explanation": (
                "A possible weakness was observed but not independently verified; "
                "it is not reported as a confirmed bypass."
            ),
    }
    if outcomes and all(
        outcome == "vulnerability_rejected" for outcome in outcomes
    ):
        return {
            "status": "rejected",
            "explanation": "The tested hypotheses were rejected by evidence.",
        }
    if outcomes:
        return {
            "status": "inconclusive",
            "explanation": (
                "The available evidence does not establish a vulnerability or a "
                "verified control."
            ),
        }
    return {
        "status": "inconclusive",
        "explanation": "No hypothesis test has been executed yet.",
    }


def _observation_evidence(observation: dict[str, Any]) -> dict[str, Any]:
    return {
        "engagement_id": observation.get("engagement_id", ""),
        "observation_id": observation.get("observation_id", ""),
        "target": observation.get("target", ""),
        "resource": observation.get("resource", ""),
        "timestamp": observation.get("timestamp", ""),
        "tool": observation.get("tool", ""),
        "request": {
            "method": observation.get("method", "GET"),
            "url": observation.get("resource", ""),
            "headers": dict(observation.get("request_headers") or {}),
            "body": observation.get("request_body", ""),
        },
        "response": {
            "status": observation.get("status", 0),
            "headers": dict(observation.get("response_headers") or {}),
            "body": observation.get("response_body", ""),
        },
        "status": observation.get("status", 0),
        "headers": dict(observation.get("response_headers") or {}),
        "auth_error_codes": list(observation.get("auth_error_codes") or []),
        "required_headers": list(observation.get("required_headers") or []),
        "tls": observation.get("tls", {}),
        "redirects": list(observation.get("redirects") or []),
        "execution_policy_decision": observation.get("policy_decision", ""),
        "observed_result": str(observation.get("response_body", ""))[:800],
        "expected_result": observation.get("expected_result", ""),
        "verification_outcome": observation.get("verification_outcome", ""),
        "supporting_evidence_refs": list(
            observation.get("supporting_evidence_refs") or []
        ),
        "classification": observation.get("classification", ""),
        "classification_basis": observation.get("classification_basis", ""),
        "classification_confidence": observation.get("classification_confidence", ""),
        "alternatives": list(observation.get("alternatives") or []),
        "uncertainty": list(observation.get("uncertainty") or []),
    }


def build_access_control_report(payload: Any) -> dict[str, Any]:
    """Build report-ready access-control sections from a snapshot or synthesis.

    Accepts either a Blitz ``result.access_control`` snapshot (with
    ``boundaries`` plus hypotheses/tests/decisions), a synthesis block that
    already carries ``report_sections``, or an already-built report. Idempotent.
    """
    if not isinstance(payload, dict):
        return {"boundary_count": 0, "boundaries": []}
    if isinstance(payload.get("boundaries"), list) and payload["boundaries"] and all(
        isinstance(item, dict) and "boundary_discovered" in item
        for item in payload["boundaries"]
    ):
        return {
            "boundary_count": len(payload["boundaries"]),
            "boundaries": [dict(item) for item in payload["boundaries"]],
        }
    sections = payload.get("report_sections")
    if isinstance(sections, list) and sections:
        return {
            "boundary_count": len(sections),
            "boundaries": [dict(item) for item in sections if isinstance(item, dict)],
        }
    raw_boundaries = [
        item for item in payload.get("boundaries") or [] if isinstance(item, dict)
    ]
    raw_hypotheses = [
        item for item in payload.get("hypotheses") or [] if isinstance(item, dict)
    ]
    raw_tests = [item for item in payload.get("tests") or [] if isinstance(item, dict)]
    raw_blocked = [
        item for item in payload.get("blocked_attempts") or [] if isinstance(item, dict)
    ]
    built: list[dict[str, Any]] = []
    for boundary in raw_boundaries:
        boundary_id = str(boundary.get("boundary_id") or "")
        hypotheses = [
            dict(item)
            for item in raw_hypotheses
            if str(item.get("boundary_id") or "") == boundary_id
        ]
        tests = [
            dict(item)
            for item in raw_tests
            if str(item.get("boundary_id") or "") == boundary_id
        ]
        observations = [
            item
            for item in boundary.get("observations") or []
            if isinstance(item, dict)
        ]
        built.append(
            {
                "boundary_id": boundary_id,
                "boundary_discovered": {
                    "resource": boundary.get("resource", ""),
                    "service": boundary.get("service", ""),
                    "resources": list(boundary.get("resources") or []),
                    "mechanism": boundary.get("mechanism", ""),
                    "required_headers": list(boundary.get("required_headers") or []),
                    "classifications": list(boundary.get("classifications") or [])[-5:],
                },
                "security_model": dict(boundary.get("security_model") or {}),
                "identity_model": dict(boundary.get("identity") or {}),
                "hypotheses_investigated": hypotheses,
                "tests_performed": tests,
                "evidence": [_observation_evidence(item) for item in observations[-20:]],
                "adaptive_decisions": [
                    dict(item) for item in boundary.get("decisions") or []
                ][-20:],
                "result": _result_from_tests(tests),
                "remaining_questions": list(
                    (boundary.get("security_model") or {}).get(
                        "unresolved_questions"
                    )
                    or []
                ),
                "blocked_attempts": [
                    dict(item)
                    for item in raw_blocked
                    if str(item.get("boundary_id") or "") == boundary_id
                ][-10:],
            }
        )
    return {"boundary_count": len(built), "boundaries": built}


def render_access_control_report(payload: Any) -> str:
    """Concise text rendering of every investigated access-control boundary."""
    report = build_access_control_report(payload)
    boundaries = report.get("boundaries") or []
    if not boundaries:
        return "No access-control boundary was investigated."
    lines: list[str] = []
    for section in boundaries:
        discovered = section.get("boundary_discovered") or {}
        lines.append(
            f"Access-control boundary {section.get('boundary_id', '')}: "
            f"{discovered.get('service', '')} — {discovered.get('mechanism', '')}"
        )
        lines.append(
            "  Resource(s): " + ", ".join(discovered.get("resources") or [])
        )
        model = section.get("security_model") or {}
        stages = model.get("stages") or {}
        lines.append(
            "  Security model: "
            + "; ".join(
                f"{stage}={entry.get('state', 'unknown')}"
                for stage, entry in stages.items()
                if isinstance(entry, dict) and entry.get("state") != "unknown"
            )
        )
        facts = model.get("confirmed_facts") or []
        if facts:
            lines.append("  Confirmed facts:")
            for fact in facts[:6]:
                lines.append(f"    - {fact.get('fact', '')}")
        hypotheses = section.get("hypotheses_investigated") or []
        lines.append("  Hypotheses investigated:")
        for hypothesis in hypotheses[:8]:
            lines.append(
                f"    - [{hypothesis.get('status', '')}] "
                f"{hypothesis.get('description', '')}"
            )
        tests = section.get("tests_performed") or []
        lines.append("  Tests performed:")
        for test in tests[:10]:
            lines.append(
                f"    - {test.get('tool_used') or test.get('tool', '')} "
                f"{test.get('method', 'GET')} {test.get('resource', '')}: "
                f"{test.get('verification_outcome', '')}"
                f" (policy: {test.get('execution_policy_decision', '')})"
            )
        lines.append("  Evidence:")
        for evidence in (section.get("evidence") or [])[:6]:
            lines.append(
                f"    - {evidence.get('observation_id', '')}: "
                f"HTTP {evidence.get('status', 0)} "
                f"{evidence.get('classification', '')}"
                f" ({evidence.get('classification_basis', '')})"
            )
        decisions = section.get("adaptive_decisions") or []
        if decisions:
            lines.append("  Adaptive decisions:")
            for decision in decisions[:6]:
                lines.append(
                    f"    - {decision.get('action', '')}: "
                    f"{decision.get('reason', '')}"
                )
        result = section.get("result") or {}
        lines.append(
            f"  Result: {result.get('status', 'inconclusive')} — "
            f"{result.get('explanation', '')}"
        )
        questions = section.get("remaining_questions") or []
        if questions:
            lines.append("  Remaining questions:")
            for question in questions[:8]:
                lines.append(f"    - {question}")
    return "\n".join(lines)


__all__ = [
    "build_access_control_report",
    "render_access_control_report",
]
