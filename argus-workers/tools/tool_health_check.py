#!/usr/bin/env python3
"""Five-level health check for tools used in the VulnBank gap programme.

The levels are deliberately separate:

0. definition is absent from the registry (or browser verifier catalogue),
1. definition is registered,
2. dependencies declared for the tool are installed,
3. invocation succeeded (exit code 0),
4. a finding or an explicit clean result was produced,
5. evidence was persisted under an engagement and matches the record.

A registered definition is not availability. A zero exit code is not a result.
A result is not persisted evidence. The checker never uses the network and
never executes a tool by itself. Levels 3-5 are assessed only when an execution
record is supplied with ``--results``.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import shutil
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_WORKERS_DIR = Path(__file__).resolve().parent.parent
if str(_WORKERS_DIR) not in sys.path:
    sys.path.insert(0, str(_WORKERS_DIR))

_PROJECT_ROOT = _WORKERS_DIR.parent

LEVEL_LABELS = {
    0: "Not registered",
    1: "Definition registered",
    2: "Dependencies installed",
    3: "Invocation succeeded",
    4: "Result produced",
    5: "Evidence persisted",
}

REGISTRY_TOOLS = (
    "ai-surface",
    "bucket_upload",
    "phpcs",
    "dual_auth_scanner",
    "playwright-bola",
    "graphql",
    "ai_vuln_scanner",
)

RUNTIME_PYTHON_MODULES = {
    "playwright-bola": ("playwright",),
    "ai_vuln_scanner": ("requests",),
}

BROWSER_VERIFIERS = (
    {
        "name": "browser-verifier:bola",
        "files": ("verifiers/bola.ts",),
        "categories": ("bola",),
    },
    {
        "name": "browser-verifier:xss",
        "files": ("verifiers/xss.ts", "verifiers/xss-plan.ts", "verifiers/xss-probe.ts"),
        "categories": ("xss_reflected", "xss_stored"),
    },
    {
        "name": "browser-verifier:ssrf",
        "files": ("verifiers/ssrf.ts",),
        "categories": ("ssrf",),
    },
    {
        "name": "browser-verifier:lfi",
        "files": ("verifiers/lfi.ts",),
        "categories": ("lfi",),
    },
    {
        "name": "browser-verifier:jwt",
        "files": ("verifiers/jwt.ts",),
        "categories": ("jwt",),
    },
    {
        "name": "browser-verifier:secrets",
        "files": ("verifiers/secrets.ts",),
        "categories": ("secrets",),
    },
    {
        "name": "browser-verifier:privilege-escalation",
        "files": ("verifiers/priv-esc.ts",),
        "categories": ("privilege_escalation",),
    },
)


def _module_available(module_name: str) -> bool:
    """Whether *module_name* is an installed importable dependency.

    A test process can leave a stub entry in ``sys.modules`` with no
    ``__spec__``; ``importlib.util.find_spec`` raises ``ValueError`` for that
    entry instead of returning ``None``. A stub is not an installed package,
    so it counts as unavailable rather than crashing the health check.
    """
    if module_name in sys.modules:
        module = sys.modules[module_name]
        if module is None or getattr(module, "__spec__", None) is None:
            return False
    try:
        return importlib.util.find_spec(module_name) is not None
    except (ImportError, ValueError):
        return False


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _has_structured_result(result: Any) -> tuple[bool, str]:
    """True only for an explicit finding list or an explicit clean result."""
    if not isinstance(result, dict):
        return False, "invocation succeeded but no structured result was recorded"
    findings = result.get("findings")
    if isinstance(findings, list) and findings:
        return True, f"{len(findings)} finding(s)"
    if result.get("clean") is True and str(result.get("target") or "").strip():
        return True, "explicit clean result"
    if result.get("status") in {"finding", "clean", "findings", "no_findings"}:
        return True, f"status={result['status']}"
    return False, "invocation succeeded but produced no finding or explicit clean result"


def _check_persisted_evidence(
    invocation: dict[str, Any], tool_name: str
) -> tuple[bool, str, str | None]:
    evidence_file = invocation.get("evidence_file") or invocation.get("evidence_path")
    engagement_id = str(invocation.get("engagement_id") or "").strip()
    if not str(evidence_file or "").strip():
        return False, "no evidence_file recorded", None
    if not engagement_id:
        return False, "no engagement_id recorded for the evidence", None

    path = Path(str(evidence_file))
    if not path.is_file():
        return False, f"evidence file does not exist: {path}", None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"evidence file is not readable JSON: {exc}", None
    if not isinstance(data, dict):
        return False, "evidence file is not a JSON object", None
    if str(data.get("engagement_id") or "").strip() != engagement_id:
        return False, "evidence file engagement_id does not match the execution record", None
    recorded_tool = str(data.get("tool") or "").strip()
    if recorded_tool != tool_name:
        return False, (
            f"evidence file tool {recorded_tool!r} does not match {tool_name!r}"
        ), None
    try:
        digest = _sha256_file(path)
    except OSError as exc:
        return False, f"could not hash evidence file: {exc}", None
    return True, "evidence persisted", digest


def assess_tool(
    tool_name: str,
    *,
    registered: bool,
    definition_problem: str | None = None,
    dependency_problem: str | None = None,
    invocation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assess one tool from level 0 to level 5 using supplied facts only."""
    result: dict[str, Any] = {
        "tool": tool_name,
        "level": 0,
        "level_label": LEVEL_LABELS[0],
        "next_requirement": "definition registered",
        "detail": definition_problem or "",
        "evidence_sha256": None,
    }

    if not registered:
        if definition_problem:
            result["next_requirement"] = f"definition registered ({definition_problem})"
        return result

    result["level"] = 1
    result["level_label"] = LEVEL_LABELS[1]
    result["next_requirement"] = "dependencies installed"
    if dependency_problem:
        result["next_requirement"] = f"dependencies installed ({dependency_problem})"
        return result

    result["level"] = 2
    result["level_label"] = LEVEL_LABELS[2]
    result["next_requirement"] = (
        "invocation not attempted (no authorized target or execution record supplied)"
    )
    if invocation is None:
        return result

    if not isinstance(invocation, dict):
        result["next_requirement"] = "invocation succeeded (execution record is not an object)"
        return result

    exit_code = invocation.get("exit_code")
    if exit_code != 0:
        result["next_requirement"] = (
            f"invocation succeeded (exit code {exit_code!r}"
            f"{': ' + str(invocation.get('error')) if invocation.get('error') else ''})"
        )
        return result

    result["level"] = 3
    result["level_label"] = LEVEL_LABELS[3]
    result["next_requirement"] = "finding or clean result produced"
    has_result, result_detail = _has_structured_result(invocation.get("result"))
    if not has_result:
        result["next_requirement"] = f"finding or clean result produced ({result_detail})"
        return result

    result["level"] = 4
    result["level_label"] = LEVEL_LABELS[4]
    result["next_requirement"] = "evidence persisted"
    has_evidence, evidence_detail, digest = _check_persisted_evidence(invocation, tool_name)
    if not has_evidence:
        result["next_requirement"] = f"evidence persisted ({evidence_detail})"
        return result

    result["level"] = 5
    result["level_label"] = LEVEL_LABELS[5]
    result["next_requirement"] = "none"
    result["detail"] = f"{result_detail}; {evidence_detail}"
    result["evidence_sha256"] = digest
    return result


def _load_contract_categories(contracts_path: Path) -> set[str]:
    data = json.loads(contracts_path.read_text(encoding="utf-8"))
    return {
        str(contract.get("category"))
        for contract in data.get("contracts", [])
        if contract.get("category")
    }


def _browser_root() -> Path:
    return _PROJECT_ROOT / "Argus-Tui" / "packages" / "opencode" / "src" / "argus" / "browser"


def _browser_dependency_problem() -> str | None:
    if shutil.which("bun") is None:
        return "bun executable not found on PATH"
    candidates = (
        _PROJECT_ROOT / "Argus-Tui" / "node_modules" / "playwright" / "package.json",
        _PROJECT_ROOT / "node_modules" / "playwright" / "package.json",
    )
    if not any(path.is_file() for path in candidates):
        return "playwright package not installed (checked Argus-Tui/node_modules and node_modules)"
    return None


def check_registry_tool(
    tool_name: str, invocation: dict[str, Any] | None = None
) -> dict[str, Any]:
    from tool_definitions import TOOLS, is_tool_available, tool_unavailability_reason

    if tool_name not in TOOLS:
        return assess_tool(
            tool_name,
            registered=False,
            definition_problem=f"not in tool_definitions.TOOLS (is_tool_available={is_tool_available(tool_name)})",
        )

    dependency_problem = tool_unavailability_reason(tool_name)
    if dependency_problem is None:
        for module_name in RUNTIME_PYTHON_MODULES.get(tool_name, ()):
            if not _module_available(module_name):
                dependency_problem = f"python module {module_name!r} is not installed"
                break
    return assess_tool(
        tool_name,
        registered=True,
        dependency_problem=dependency_problem,
        invocation=invocation,
    )


def check_browser_verifier(
    spec: dict[str, Any],
    contract_categories: set[str],
    invocation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    browser_root = _browser_root()
    missing_files = [
        relative
        for relative in spec["files"]
        if not (browser_root / relative).is_file()
    ]
    missing_categories = [
        category
        for category in spec["categories"]
        if category not in contract_categories
    ]
    problems = []
    if missing_files:
        problems.append("missing verifier source: " + ", ".join(missing_files))
    if missing_categories:
        problems.append("missing contract category: " + ", ".join(missing_categories))
    if problems:
        return assess_tool(
            spec["name"],
            registered=False,
            definition_problem="; ".join(problems),
        )
    return assess_tool(
        spec["name"],
        registered=True,
        dependency_problem=_browser_dependency_problem(),
        invocation=invocation,
    )


def _load_records(path: str | None) -> dict[str, dict[str, Any]]:
    if not path:
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("tools"), dict):
        data = data["tools"]
    if isinstance(data, dict):
        return {
            str(name): record
            for name, record in data.items()
            if isinstance(record, dict)
        }
    if isinstance(data, list):
        records: dict[str, dict[str, Any]] = {}
        for record in data:
            if isinstance(record, dict) and record.get("tool"):
                records[str(record["tool"])] = record
        return records
    raise ValueError("health results must be a JSON object or list")


def check_all(records: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    records = records or {}
    contracts_path = _PROJECT_ROOT / "contracts" / "verification_contracts.json"
    contract_categories = _load_contract_categories(contracts_path)
    results = [
        check_registry_tool(name, records.get(name))
        for name in REGISTRY_TOOLS
    ]
    results.extend(
        check_browser_verifier(spec, contract_categories, records.get(spec["name"]))
        for spec in BROWSER_VERIFIERS
    )
    return results


def render_report(
    results: list[dict[str, Any]],
    *,
    generated_at: str | None = None,
    command: str | None = None,
) -> str:
    stamp = generated_at or datetime.now(UTC).isoformat()
    level_counts = Counter(result["level"] for result in results)
    lines = [
        "# Tool health check — VulnBank gap programme",
        "",
        f"- Generated: {stamp}",
        "- Scope: tools for Stages 1–5 and the browser verifiers.",
        f"- Command: `{command or 'python3 argus-workers/tools/tool_health_check.py'}`",
        "",
        "Levels: 0 not registered, 1 definition registered, 2 dependencies installed,",
        "3 invocation succeeded, 4 finding or clean result produced, 5 evidence persisted.",
        "A registered definition is not availability. Exit code 0 is not evidence.",
        "Levels 3–5 require an execution record; no network calls are made by this check.",
        "",
        "## Summary",
        "",
    ]
    for level in range(6):
        lines.append(f"- Level {level} ({LEVEL_LABELS[level]}): {level_counts.get(level, 0)}")
    lines.extend(
        [
            "",
            "## Results",
            "",
            "| Tool | Level | Level name | Missing prerequisite or failure | Notes |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for result in results:
        notes = result.get("detail") or ""
        if result.get("evidence_sha256"):
            notes = f"{notes}; sha256={result['evidence_sha256']}"
        next_requirement = str(result.get("next_requirement") or "").replace("|", "\\|")
        notes = notes.replace("|", "\\|")
        lines.append(
            f"| `{result['tool']}` | {result['level']} | {result['level_label']} | "
            f"{next_requirement} | {notes} |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results", help="JSON execution records for levels 3–5")
    parser.add_argument("--output", help="Write the Markdown report to this path")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of Markdown")
    args = parser.parse_args(argv)

    records = _load_records(args.results)
    results = check_all(records)
    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        report = render_report(results)
        if args.output:
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(report, encoding="utf-8")
        print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
