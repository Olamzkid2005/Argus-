"""Static proof contracts backed by exact file/line/commit evidence (W5.3)."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from security_verification.common import Verdict, evidence_digest

SUPPORTED_EXTENSIONS = {
    ".py": "python",
    ".js": "javascript",
    ".ts": "typescript",
    ".php": "php",
    ".go": "go",
    ".java": "java",
    ".rb": "ruby",
    ".env": "dotenv",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
}
ENV_LOOKUP_RE = re.compile(
    r"(?i)(os\.environ|os\.getenv|getenv\(|process\.env|ENV\[|System\.getenv|getenv\()"
)
SECRET_LITERAL_RE = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passwd|private[_-]?key|card[_-]?number)\s*[:=]\s*[\"'][A-Za-z0-9+/_\-\.]{8,}[\"']"
)
KNOWN_SECRET_PREFIX_RE = re.compile(r"\b(AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{20,})\b")
CARD_LITERAL_RE = re.compile(r"[\"']\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}[\"']")
CREDENTIAL_ASSIGN_RE = re.compile(
    r"(?i)(password|passwd|pwd|pin|secret|card_number|credit_card)\s*[:=]\s*[\"'][^\"']{3,}[\"']"
)
SQL_KEYWORD_RE = re.compile(r"(?is)\b(select|insert|update|delete)\b.*\b(from|into|set|where)\b")
SQL_EXEC_RE = re.compile(r"(?i)(execute|executemany|cursor\.execute|\.query\(|db\.query|raw\()")
SQL_DYNAMIC_RE = re.compile(
    r"(?is)(f[\"'][^\"']*(?:select|insert|update|delete)|"
    r"\.format\s*\(|%\s*\(|%\s*[A-Za-z_]|"
    r"[\"']\s*\+\s*[A-Za-z_]|[A-Za-z_]\s*\+\s*[\"']\s*(?:from|where|and|or)|\$\{)"
)
CLIENT_INPUT_RE = re.compile(
    r"(?i)(request\.(args|form|json|values|GET|POST)|request\.get_json|req\.(body|query|params))"
)
CURRENCY_RE = re.compile(r"(?i)(currency|exchange[_-]?rate|rate|amount|balance)")
ARITHMETIC_RE = re.compile(r"[*+/\-]\s*(?:float|int|Decimal)?\s*\(?[A-Za-z0-9_.\[\]\"']+")
PROMPT_ASSIGN_RE = re.compile(
    r"(?i)(system[_-]?prompt|prompt[_-]?template|ai[_-]?config|llm[_-]?config|assistant[_-]?config)"
)
PROMPT_SECRET_RE = re.compile(r"(?i)(canary|secret|api[_-]?key|password|token|db_url|database_url|sk-)")


def _git_commit(repo_root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except Exception:  # noqa: BLE001
        pass
    return ""


def _authorized(repo_root: Path, allowed_roots: list[str | Path] | None) -> tuple[bool, str]:
    roots = allowed_roots
    if roots is None:
        raw = os.environ.get("ARGUS_SOURCE_ROOTS", "")
        roots = [item for item in raw.split(os.pathsep) if item.strip()]
    if roots:
        resolved = repo_root.resolve()
        for root in roots:
            try:
                if resolved.is_relative_to(Path(root).resolve()):
                    return True, str(Path(root).resolve())
            except OSError:
                continue
        return False, "repository root is outside the authorized source roots"
    return True, str(repo_root.resolve())


def _prepare(
    finding: dict[str, Any],
    repo_root: str | Path,
    *,
    commit: str,
    allowed_roots: list[str | Path] | None,
) -> tuple[dict[str, Any] | None, Verdict | None]:
    root = Path(repo_root)
    if not root.is_dir():
        return None, Verdict(
            supported=False,
            completed=True,
            reproduced=None,
            reason="source is unavailable: repository root does not exist",
            evidence={"repo_root": str(root)},
        )
    authorized, authorized_root = _authorized(root, allowed_roots)
    if not authorized:
        return None, Verdict(
            supported=False,
            completed=True,
            blocked=True,
            reproduced=None,
            reason=authorized_root,
            evidence={"repo_root": str(root)},
        )
    evidence_in = finding.get("evidence") or {}
    file_rel = str(finding.get("file") or evidence_in.get("file") or "").strip()
    line_raw = finding.get("line") or evidence_in.get("line")
    try:
        line = int(line_raw)
    except (TypeError, ValueError):
        line = 0
    if not file_rel or line <= 0:
        return None, Verdict(
            supported=False,
            completed=True,
            reproduced=None,
            reason="source proof requires an exact file and line",
            evidence={"file": file_rel, "line": line_raw},
        )
    candidate = (root / file_rel).resolve()
    try:
        if not candidate.is_relative_to(root.resolve()):
            raise ValueError("outside root")
    except Exception:
        return None, Verdict(
            supported=False,
            completed=True,
            reproduced=None,
            reason="cited file escapes the authorized repository root",
            evidence={"file": file_rel},
        )
    if not candidate.is_file():
        return None, Verdict(
            supported=False,
            completed=True,
            reproduced=None,
            reason="source is unavailable: cited file does not exist",
            evidence={"file": file_rel, "line": line},
        )
    language = SUPPORTED_EXTENSIONS.get(candidate.suffix.lower())
    if not language:
        return None, Verdict(
            supported=False,
            completed=True,
            reproduced=None,
            reason=f"unsupported source language for {candidate.suffix or 'extensionless file'}",
            evidence={"file": file_rel},
        )
    resolved_commit = commit or _git_commit(root)
    if not resolved_commit:
        return None, Verdict(
            supported=False,
            completed=True,
            reproduced=None,
            reason="source proof requires a commit identifier",
            evidence={"file": file_rel, "line": line},
        )
    lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
    if line > len(lines):
        return None, Verdict(
            supported=False,
            completed=True,
            reproduced=None,
            reason=f"line {line} is beyond the file length",
            evidence={"file": file_rel, "line": line},
        )
    start = max(0, line - 4)
    end = min(len(lines), line + 4)
    window = "\n".join(lines[start:end])
    snippet = lines[line - 1]
    return {
        "root": root,
        "file_rel": str(candidate.relative_to(root.resolve())),
        "line": line,
        "commit": resolved_commit,
        "language": language,
        "snippet": snippet,
        "snippet_sha256": hashlib.sha256(snippet.encode("utf-8")).hexdigest(),
        "window": window,
        "authorized_root": authorized_root,
    }, None


def _proof_verdict(
    finding_type: str,
    prepared: dict[str, Any],
    *,
    matched: bool,
    reason_true: str,
    reason_false: str,
    controls: list[str],
    extra: dict[str, Any] | None = None,
) -> Verdict:
    evidence = {
        "file": prepared["file_rel"],
        "line": prepared["line"],
        "commit": prepared["commit"],
        "language": prepared["language"],
        "snippet": prepared["snippet"],
        "snippet_sha256": prepared["snippet_sha256"],
        "authorized_root": prepared["authorized_root"],
        "controls": controls,
    }
    if extra:
        evidence.update(extra)
    ref = evidence_digest(evidence)
    if matched:
        finding = {
            "type": finding_type,
            "title": reason_true,
            "severity": "HIGH",
            "endpoint": prepared["file_rel"],
            "confidence": 0.9,
            "evidence": evidence,
            "evidence_ref": ref,
        }
        return Verdict(
            reproduced=True,
            completed=True,
            reason=reason_true,
            evidence=evidence,
            evidence_refs=[ref],
            control_refs=controls,
            findings=[finding],
        )
    return Verdict(
        reproduced=False,
        completed=True,
        reason=reason_false,
        evidence=evidence,
        control_refs=controls,
    )


def _target_line(finding: dict[str, Any], prepared: dict[str, Any]) -> str:
    """Line(s) to inspect: the cited line plus the surrounding window."""
    return prepared["window"]


def verify_plaintext_credential_storage(
    finding: dict[str, Any], repo_root: str | Path, *, commit: str = "", allowed_roots=None
) -> Verdict:
    prepared, error = _prepare(finding, repo_root, commit=commit, allowed_roots=allowed_roots)
    if error:
        return error
    window = _target_line(finding, prepared)
    literal = bool(
        CREDENTIAL_ASSIGN_RE.search(window) or SECRET_LITERAL_RE.search(window) or CARD_LITERAL_RE.search(window)
    )
    env_sourced = bool(ENV_LOOKUP_RE.search(window))
    matched = literal and not env_sourced
    return _proof_verdict(
        "PLAINTEXT_CREDENTIAL_STORAGE",
        prepared,
        matched=matched,
        reason_true="Plaintext credential or card storage literal found at the cited source line",
        reason_false="No plaintext credential literal at the cited location (environment/parameterized control)",
        controls=["parameterized-control", "authorized-root"],
    )


def verify_code_sqli(
    finding: dict[str, Any], repo_root: str | Path, *, commit: str = "", allowed_roots=None
) -> Verdict:
    prepared, error = _prepare(finding, repo_root, commit=commit, allowed_roots=allowed_roots)
    if error:
        return error
    window = _target_line(finding, prepared)
    has_sql = bool(SQL_KEYWORD_RE.search(window))
    executed = bool(SQL_EXEC_RE.search(window))
    dynamic = bool(SQL_DYNAMIC_RE.search(window))
    parameterized = bool(re.search(r"(?i)(execute\s*\([^,]+,\s*[\(\[]|WHERE[^\"']*\?\s*[\"']\s*,)", window))
    matched = has_sql and executed and dynamic and not parameterized
    return _proof_verdict(
        "SQL_INJECTION",
        prepared,
        matched=matched,
        reason_true="SQL query is built from dynamic input and executed at the cited source line",
        reason_false="No dynamic string-built SQL execution at the cited location (parameterized control)",
        controls=["parameterized-control", "authorized-root"],
    )


def verify_hardcoded_secret(
    finding: dict[str, Any], repo_root: str | Path, *, commit: str = "", allowed_roots=None
) -> Verdict:
    prepared, error = _prepare(finding, repo_root, commit=commit, allowed_roots=allowed_roots)
    if error:
        return error
    window = _target_line(finding, prepared)
    literal = bool(SECRET_LITERAL_RE.search(window) or KNOWN_SECRET_PREFIX_RE.search(window))
    env_sourced = bool(ENV_LOOKUP_RE.search(window))
    matched = literal and not env_sourced
    return _proof_verdict(
        "EXPOSED_SECRET",
        prepared,
        matched=matched,
        reason_true="Hardcoded secret literal found at the cited source line",
        reason_false="No hardcoded secret literal at the cited location (environment control)",
        controls=["env-control", "authorized-root"],
        extra={"secret_redacted": True},
    )


def verify_client_controlled_currency(
    finding: dict[str, Any], repo_root: str | Path, *, commit: str = "", allowed_roots=None
) -> Verdict:
    prepared, error = _prepare(finding, repo_root, commit=commit, allowed_roots=allowed_roots)
    if error:
        return error
    window = _target_line(finding, prepared)
    client_input = bool(CLIENT_INPUT_RE.search(window))
    currency = bool(CURRENCY_RE.search(window))
    arithmetic = bool(ARITHMETIC_RE.search(window))
    server_table = bool(re.search(r"(?i)(rates\s*=\s*\{|Currency\.(USD|EUR)|currencies\s*=|RATE_TABLE)", window))
    matched = client_input and currency and arithmetic and not server_table
    return _proof_verdict(
        "CLIENT_CONTROLLED_CURRENCY",
        prepared,
        matched=matched,
        reason_true="Client-controlled currency/rate reaches a calculation at the cited source line",
        reason_false="No client-controlled currency/rate arithmetic at the cited location (server-side control)",
        controls=["server-side-control", "authorized-root"],
    )


def verify_ai_prompt_config_exposure(
    finding: dict[str, Any], repo_root: str | Path, *, commit: str = "", allowed_roots=None
) -> Verdict:
    prepared, error = _prepare(finding, repo_root, commit=commit, allowed_roots=allowed_roots)
    if error:
        return error
    window = _target_line(finding, prepared)
    prompt_config = bool(PROMPT_ASSIGN_RE.search(window))
    secret = bool(PROMPT_SECRET_RE.search(window) or SECRET_LITERAL_RE.search(window) or KNOWN_SECRET_PREFIX_RE.search(window))
    matched = prompt_config and secret
    return _proof_verdict(
        "AI_PROMPT_CONFIG_EXPOSURE",
        prepared,
        matched=matched,
        reason_true="AI prompt or provider configuration at the cited line exposes a secret",
        reason_false="No secret-bearing AI prompt/configuration at the cited location (no-secret control)",
        controls=["no-secret-control", "authorized-root"],
    )
