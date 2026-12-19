"""Authorized source target mode, honest coverage and engagement-bound scans (W5.1)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from security_verification.static_proofs import (
    ARITHMETIC_RE,
    CLIENT_INPUT_RE,
    CURRENCY_RE,
    PROMPT_ASSIGN_RE,
    PROMPT_SECRET_RE,
    SECRET_LITERAL_RE,
    SQL_DYNAMIC_RE,
    SQL_EXEC_RE,
    SQL_KEYWORD_RE,
    SUPPORTED_EXTENSIONS,
)


class SourceNotAuthorized(PermissionError):
    """The requested local source path is not authorized for this engagement."""


def _engagement_dir(engagement_id: str) -> Path:
    from tools import run_engagement

    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in engagement_id)
    return run_engagement.data_dir() / "engagements" / safe


def source_policy_path(engagement_id: str) -> Path:
    return _engagement_dir(engagement_id) / "source-policy.json"


def load_source_policy(engagement_id: str) -> dict[str, Any]:
    try:
        data = json.loads(source_policy_path(engagement_id).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def authorize_source_path(
    engagement_id: str,
    path: str | Path,
    *,
    allowed_roots: list[str | Path] | None = None,
    approved_by: str = "",
) -> Path:
    """Authorize an explicit local repository path/checkout for an engagement."""
    candidate = Path(str(path).replace("local://", "", 1)).expanduser().resolve()
    roots: list[Path] = []
    if allowed_roots is not None:
        roots = [Path(root).expanduser().resolve() for root in allowed_roots]
    else:
        env_roots = [item for item in os.environ.get("ARGUS_SOURCE_ROOTS", "").split(os.pathsep) if item.strip()]
        policy = load_source_policy(engagement_id)
        file_roots = [str(item) for item in policy.get("authorized_roots", []) if item]
        roots = [Path(root).expanduser().resolve() for root in env_roots + file_roots]
    if roots and any(candidate == root or candidate.is_relative_to(root) for root in roots):
        return candidate
    if not roots and approved_by:
        # No roots configured: an explicit recorded approval authorizes the path.
        record = load_source_policy(engagement_id)
        approvals = list(record.get("approvals", []))
        approvals.append(
            {
                "path": str(candidate),
                "approved_by": approved_by,
                "approved_at": datetime.now(UTC).isoformat(),
            }
        )
        record["approvals"] = approvals
        path_obj = source_policy_path(engagement_id)
        path_obj.parent.mkdir(parents=True, exist_ok=True)
        path_obj.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return candidate
    raise SourceNotAuthorized(
        "source repository path is not inside the engagement's authorized source roots"
    )


def _git_commit(path: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except Exception:  # noqa: BLE001
        pass
    return ""


def _detect_languages(root: Path) -> list[str]:
    found: set[str] = set()
    for path in root.rglob("*"):
        if not path.is_file() or any(part.startswith(".") and part != ".env" for part in path.relative_to(root).parts):
            continue
        language = SUPPORTED_EXTENSIONS.get(path.suffix.lower())
        if language:
            found.add(language)
    return sorted(found)


def source_state(
    engagement_id: str,
    *,
    target: str = "",
    repo_path: str | Path | None = None,
    allowed_roots: list[str | Path] | None = None,
    approved_by: str = "",
) -> dict[str, Any]:
    """Return the honest state of an engagement's source target."""
    base = {"engagement_id": engagement_id, "target": target, "checkout": None}
    if not repo_path:
        return {
            **base,
            "state": "not_assessable",
            "reason": "URL-only engagement has no authorized source target; source tools must not run",
            "source_tools_allowed": False,
            "languages": [],
        }
    try:
        candidate = authorize_source_path(
            engagement_id, repo_path, allowed_roots=allowed_roots, approved_by=approved_by
        )
    except SourceNotAuthorized as exc:
        return {
            **base,
            "state": "blocked",
            "reason": str(exc),
            "source_tools_allowed": False,
            "languages": [],
        }
    if not candidate.exists():
        return {
            **base,
            "state": "not_assessable",
            "reason": "authorized source repository path does not exist",
            "source_tools_allowed": False,
            "languages": [],
        }
    if not candidate.is_dir():
        return {
            **base,
            "state": "not_assessable",
            "reason": "authorized source target is not a directory checkout",
            "source_tools_allowed": False,
            "languages": [],
        }
    languages = _detect_languages(candidate)
    if not languages:
        return {
            **base,
            "state": "unsupported",
            "reason": "no files in a supported source language were found",
            "source_tools_allowed": False,
            "checkout": str(candidate),
            "languages": [],
        }
    return {
        **base,
        "state": "authorized",
        "reason": "authorized repository path accepted",
        "source_tools_allowed": True,
        "checkout": str(candidate),
        "commit": _git_commit(candidate),
        "languages": languages,
    }


def source_coverage_states(
    engagement_id: str,
    *,
    target: str = "",
    repo_path: str | Path | None = None,
    allowed_roots: list[str | Path] | None = None,
    incomplete_reason: str = "",
) -> dict[str, Any]:
    """Mark every code objective honest for this engagement's source state."""
    import yaml

    taxonomy_path = (
        Path(__file__).resolve().parent.parent
        / "security_coverage"
        / "definitions"
        / "taxonomy.yaml"
    )
    taxonomy = yaml.safe_load(taxonomy_path.read_text(encoding="utf-8"))
    state = source_state(
        engagement_id, target=target, repo_path=repo_path, allowed_roots=allowed_roots
    )
    objectives: dict[str, dict[str, str]] = {}
    if state["state"] != "authorized":
        status = "unsupported" if state["state"] == "unsupported" else "not_assessable"
        for domain in taxonomy.get("domains", []):
            for category in domain.get("categories", []):
                for objective in category.get("objectives", []):
                    if "code" in objective.get("applies_to", []):
                        objectives[str(objective["id"])] = {
                            "coverage_status": status,
                            "reason": state["reason"],
                        }
    else:
        for domain in taxonomy.get("domains", []):
            for category in domain.get("categories", []):
                for objective in category.get("objectives", []):
                    if "code" not in objective.get("applies_to", []):
                        continue
                    if incomplete_reason:
                        objectives[str(objective["id"])] = {
                            "coverage_status": "not_assessable",
                            "reason": incomplete_reason,
                        }
                    else:
                        objectives[str(objective["id"])] = {
                            "coverage_status": "assessable",
                            "reason": "authorized source checkout available",
                        }
    return {"source_state": state, "objectives": objectives}


def _static_source_findings(root: Path) -> list[dict[str, Any]]:
    """Built-in source checks that produce engagement-bound findings."""
    findings: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        rel = str(path.relative_to(root))
        if any(part.startswith(".") and part != ".env" for part in Path(rel).parts):
            continue
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for index, line in enumerate(lines):
            window = "\n".join(lines[max(0, index - 3) : min(len(lines), index + 4)])
            line_no = index + 1
            if SECRET_LITERAL_RE.search(line) and not re.search(r"(?i)(getenv|environ|process\.env)", line):
                findings.append(
                    {
                        "type": "EXPOSED_SECRET",
                        "severity": "HIGH",
                        "endpoint": f"file://{rel}:{line_no}",
                        "title": "Hardcoded secret literal in source",
                        "confidence": 0.8,
                        "evidence": {"file": rel, "line": line_no, "check": "hardcoded_secret"},
                    }
                )
            if SQL_KEYWORD_RE.search(window) and SQL_EXEC_RE.search(window) and SQL_DYNAMIC_RE.search(window):
                findings.append(
                    {
                        "type": "SQL_INJECTION",
                        "severity": "HIGH",
                        "endpoint": f"file://{rel}:{line_no}",
                        "title": "Dynamic SQL query construction in source",
                        "confidence": 0.8,
                        "evidence": {"file": rel, "line": line_no, "check": "code_sqli"},
                    }
                )
            if CLIENT_INPUT_RE.search(window) and CURRENCY_RE.search(window) and ARITHMETIC_RE.search(window):
                findings.append(
                    {
                        "type": "CLIENT_CONTROLLED_CURRENCY",
                        "severity": "HIGH",
                        "endpoint": f"file://{rel}:{line_no}",
                        "title": "Client-controlled currency or rate used in calculation",
                        "confidence": 0.8,
                        "evidence": {"file": rel, "line": line_no, "check": "client_currency"},
                    }
                )
            if PROMPT_ASSIGN_RE.search(window) and PROMPT_SECRET_RE.search(window):
                findings.append(
                    {
                        "type": "AI_PROMPT_CONFIG_EXPOSURE",
                        "severity": "MEDIUM",
                        "endpoint": f"file://{rel}:{line_no}",
                        "title": "AI prompt/configuration exposes a secret",
                        "confidence": 0.8,
                        "evidence": {"file": rel, "line": line_no, "check": "ai_prompt_config"},
                    }
                )
    # Deduplicate identical (check, file, line) entries.
    seen: set[tuple[str, str, int]] = set()
    unique: list[dict[str, Any]] = []
    for finding in findings:
        key = (
            str(finding["evidence"].get("check")),
            str(finding["evidence"].get("file")),
            int(finding["evidence"].get("line", 0)),
        )
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


_SEMGREP_SEVERITY = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}


def _semgrep_configs(root: Path) -> list[str]:
    rules_root = Path(__file__).resolve().parent.parent / "semgrep_rules"
    configs: list[str] = []
    for subdir in ("secrets", "injection", "auth"):
        candidate = rules_root / subdir
        if candidate.is_dir():
            configs.append(str(candidate))
    if not configs and (rules_root / "rules.yaml").is_file():
        configs.append(str(rules_root / "rules.yaml"))
    return configs


def _parse_semgrep_findings(stdout: str, root: Path) -> list[dict[str, Any]]:
    try:
        payload = json.loads(stdout or "{}")
    except (json.JSONDecodeError, TypeError):
        return []
    findings: list[dict[str, Any]] = []
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "semgrep")
        raw_path = str(item.get("path") or "")
        try:
            rel = str(Path(raw_path).resolve().relative_to(root.resolve()))
        except (ValueError, OSError):
            rel = raw_path
        start = item.get("start") or {}
        line = int(start.get("line") or 0) if isinstance(start, dict) else 0
        extra = item.get("extra") or {}
        severity = _SEMGREP_SEVERITY.get(
            str(extra.get("severity") or "").upper(), str(extra.get("severity") or "MEDIUM").upper()
        )
        if severity not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            severity = "MEDIUM"
        snippet = str(extra.get("lines") or "") if isinstance(extra, dict) else ""
        rule_slug = re.sub(r"[^A-Za-z0-9]+", "_", check_id).strip("_").upper()
        findings.append(
            {
                "type": f"SEMGREP_{rule_slug}"[:80],
                "severity": severity,
                "endpoint": f"file://{rel}:{line}",
                "title": str((extra.get("message") if isinstance(extra, dict) else "") or f"Semgrep rule {check_id}"),
                "confidence": 0.75,
                "requires_verification": True,
                "evidence": {
                    "file": rel,
                    "line": line,
                    "check": "semgrep",
                    "rule_id": check_id,
                    "message": str((extra.get("message") if isinstance(extra, dict) else "") or ""),
                    "snippet": snippet[:500],
                },
            }
        )
    return findings


def run_source_scan(
    engagement_id: str,
    *,
    target: str = "",
    repo_path: str | Path | None = None,
    allowed_roots: list[str | Path] | None = None,
    approved_by: str = "",
    attach: bool = True,
    live_findings: list[dict[str, Any]] | None = None,
    object_map: Any = None,
) -> dict[str, Any]:
    """Run source checks for an engagement with honest not-assessable results."""
    state = source_state(
        engagement_id,
        target=target,
        repo_path=repo_path,
        allowed_roots=allowed_roots,
        approved_by=approved_by,
    )
    if state["state"] != "authorized":
        coverage_status = "unsupported" if state["state"] == "unsupported" else "not_assessable"
        return {
            "state": state["state"],
            "coverage_status": coverage_status,
            "reason": state["reason"],
            "executed": False,
            "source_tools_run": [],
            "findings": [],
            "coverage": source_coverage_states(
                engagement_id, target=target, repo_path=repo_path, allowed_roots=allowed_roots
            ),
        }
    root = Path(state["checkout"])
    findings = _static_source_findings(root)
    tools_run = ["static_source_checks"]
    semgrep_available = bool(shutil.which("semgrep"))
    incomplete_reason = ""
    if semgrep_available:
        # Semgrep is a local-path tool: run it through the normal ToolRunner
        # policy/scope/egress gate against only the authorized checkout, with
        # local rule configs (no registry network fetch).
        configs = _semgrep_configs(root)
        command = ["--quiet"]
        for config in configs:
            command.extend(["--config", config])
        command.append(str(root))
        try:
            from cache import CacheMode
            from tools.tool_runner import ToolRunner

            runner = ToolRunner(engagement_id=engagement_id or None)
            # Keep the worker venv's PYTHONPATH out of the semgrep child: on
            # hosts where semgrep is installed under a different Python, the
            # mixed site-packages breaks its protobuf import.
            result = runner.run(
                "semgrep",
                command,
                timeout=180,
                cache_mode=CacheMode.NO_CACHE,
                env_overlay={"PYTHONPATH": ""},
            )
            tools_run.append("semgrep")
            status_value = getattr(result.status, "value", str(result.status))
            if result.exit_code in (0, 1) and status_value == "success":
                semgrep_findings = _parse_semgrep_findings(result.stdout, root)
                existing = {
                    (
                        str((f.get("evidence") or {}).get("file")),
                        int((f.get("evidence") or {}).get("line") or 0),
                        str(f.get("type")),
                    )
                    for f in findings
                }
                for finding in semgrep_findings:
                    key = (
                        str((finding.get("evidence") or {}).get("file")),
                        int((finding.get("evidence") or {}).get("line") or 0),
                        str(finding.get("type")),
                    )
                    if key not in existing:
                        existing.add(key)
                        findings.append(finding)
                if isinstance(result.stdout, str):
                    try:
                        parsed_payload = json.loads(result.stdout)
                        if parsed_payload.get("errors"):
                            tools_run.append("semgrep_incomplete")
                            incomplete_reason = "semgrep reported scan errors; SAST coverage is partial"
                    except (json.JSONDecodeError, TypeError, AttributeError):
                        tools_run.append("semgrep_incomplete")
                        incomplete_reason = "semgrep output could not be fully parsed"
            else:
                tools_run.append("semgrep_incomplete")
                incomplete_reason = (
                    f"semgrep was refused or failed ({status_value}, exit {result.exit_code}); "
                    "SAST coverage is partial"
                )
        except Exception as exc:  # noqa: BLE001
            tools_run.append("semgrep_failed")
            incomplete_reason = f"semgrep could not run ({type(exc).__name__}); SAST coverage is partial"
    if not semgrep_available:
        incomplete_reason = "semgrep is unavailable; SAST coverage is partial"
    # Correlate BEFORE persisting so the attached findings and evidence file
    # carry route provenance; previously correlation ran after attach_run and
    # the persisted rows lacked it.
    correlation: dict[str, Any] = {}
    correlation_file = ""
    try:
        from security_verification.object_map import load_object_map
        from security_verification.route_correlation import correlate_findings

        runtime_map = object_map
        if runtime_map is None and engagement_id:
            runtime_map = load_object_map(engagement_id)
        correlation = correlate_findings(
            root,
            findings,
            list(live_findings or []),
            commit=str(state.get("commit") or ""),
            object_map=runtime_map,
        )
        if engagement_id:
            directory = _engagement_dir(engagement_id) / "correlations"
            directory.mkdir(parents=True, exist_ok=True)
            artifact = directory / (
                f"route-correlation-{datetime.now(UTC).strftime('%Y%m%dT%H%M%S%fZ')}.json"
            )
            artifact.write_text(
                json.dumps(correlation, indent=2, sort_keys=True, default=str) + "\n",
                encoding="utf-8",
            )
            correlation_file = str(artifact)
        # Attach route provenance to the matching source findings so consumers
        # that persist finding evidence/source_context keep the correlation.
        by_finding: dict[tuple[str, int], list[dict[str, Any]]] = {}
        for item in correlation.get("items") or []:
            if item.get("correlation_status") not in {"correlated", "source_only"}:
                continue
            key = (str(item.get("file") or ""), int(item.get("line") or 0))
            by_finding.setdefault(key, []).append(item)
        for finding in findings:
            evidence = finding.get("evidence")
            if not isinstance(evidence, dict):
                continue
            key = (str(evidence.get("file") or ""), int(evidence.get("line") or 0))
            matches = by_finding.get(key)
            if not matches:
                continue
            match = matches[0]
            evidence["route_correlation"] = {
                "correlation_status": match.get("correlation_status"),
                "provenance": match.get("provenance"),
                "live_finding_id": match.get("live_finding_id"),
                "runtime_object": match.get("runtime_object"),
                "snippet_sha256": match.get("snippet_sha256"),
            }
    except Exception as exc:  # noqa: BLE001
        correlation = {"error": f"route correlation failed: {type(exc).__name__}"}

    attachment = None
    if attach and target:
        from tools import run_engagement

        attachment = run_engagement.attach_run(
            engagement_id,
            "source_scan",
            target,
            findings,
        )

    return {
        "state": "authorized",
        "coverage_status": "findings_bound" if findings else "completed",
        "executed": True,
        "source_tools_run": tools_run,
        "semgrep_available": semgrep_available,
        "incomplete_reason": incomplete_reason,
        "checkout": str(root),
        "commit": state.get("commit", ""),
        "languages": state.get("languages", []),
        "findings": findings,
        "attachment": attachment,
        "correlation": correlation,
        "correlation_file": correlation_file,
        "coverage": source_coverage_states(
            engagement_id,
            target=target,
            repo_path=repo_path,
            allowed_roots=allowed_roots,
            incomplete_reason=incomplete_reason,
        ),
    }
