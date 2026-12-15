"""Checkpoint integrity, versioning and validation (P1.3).

Both SQLite and PostgreSQL checkpoint tables store a schema version and a
SHA-256 checksum of the canonical JSON payload. A reader validates every
candidate instead of trusting the newest row blindly, so a corrupted or
incomplete newer write can never replace the last-known-good checkpoint.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

CHECKPOINT_SCHEMA_VERSION = 2
SUPPORTED_CHECKPOINT_VERSIONS = frozenset({1, 2})

EVIDENCE_REFERENCE_KEYS = frozenset(
    {
        "evidence_refs",
        "proof_evidence_refs",
        "control_refs",
        "evidence_references",
    }
)


class CheckpointError(RuntimeError):
    """Base class for explicit checkpoint failures."""


class CheckpointSerializationError(CheckpointError):
    """The checkpoint payload could not be serialized."""


class CheckpointPersistenceError(CheckpointError):
    """The checkpoint could not be persisted; nothing was committed."""


class CheckpointIntegrityError(CheckpointError):
    """No valid checkpoint could be restored."""

    def __init__(self, message: str, *, state: str = "corrupted"):
        super().__init__(message)
        self.state = state


class CheckpointState(StrEnum):
    VALID = "valid"
    MISSING = "missing"
    CORRUPTED = "corrupted"
    INCOMPLETE = "incomplete"
    VERSION_INCOMPATIBLE = "version_incompatible"
    EVIDENCE_UNAVAILABLE = "evidence_unavailable"


@dataclass
class CheckpointValidation:
    state: CheckpointState
    checkpoint: dict[str, Any] | None = None
    error: str = ""
    skipped: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return self.state == CheckpointState.VALID


@dataclass
class CheckpointLoadResult:
    state: CheckpointState
    checkpoint: dict[str, Any] | None = None
    error: str = ""
    skipped: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return self.state == CheckpointState.VALID


def canonical_json(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def compute_checksum(data: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(data).encode("utf-8")).hexdigest()


def serialize_checkpoint(data: Any) -> tuple[str, str]:
    """Return canonical JSON text and checksum, or raise explicitly."""
    if not isinstance(data, dict):
        raise CheckpointSerializationError(
            f"checkpoint data must be an object, got {type(data).__name__}"
        )
    try:
        text = canonical_json(data)
    except (TypeError, ValueError) as exc:
        raise CheckpointSerializationError(
            f"checkpoint data is not JSON serializable: {exc}"
        ) from exc
    checksum = "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()
    return text, checksum


def parse_checkpoint_data(raw: Any) -> tuple[dict[str, Any] | None, str]:
    """Parse a stored payload; return ``(data, error)``."""
    if isinstance(raw, dict):
        return raw, ""
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            return None, f"checkpoint payload is not valid UTF-8: {exc}"
    if isinstance(raw, str):
        if not raw.strip():
            return None, "checkpoint payload is empty or truncated"
        try:
            parsed = json.loads(raw)
        except (TypeError, ValueError) as exc:
            return None, f"checkpoint payload is not valid JSON: {exc}"
        if not isinstance(parsed, dict):
            return None, "checkpoint payload is not an object"
        return parsed, ""
    return None, f"checkpoint payload has unsupported type {type(raw).__name__}"


def validate_checkpoint_payload(
    *,
    engagement_id: Any,
    phase: Any,
    data: Any,
    schema_version: Any = 1,
    checksum: Any = "",
    evidence_checker: Callable[[list[str]], list[str] | bool] | None = None,
    checkpoint_id: Any = None,
    created_at: Any = None,
    extra: dict[str, Any] | None = None,
) -> CheckpointValidation:
    """Classify one checkpoint row before restoration."""
    if not str(engagement_id or "").strip() or not str(phase or "").strip():
        return CheckpointValidation(
            CheckpointState.INCOMPLETE,
            error="checkpoint is missing its engagement identity or phase",
        )
    parsed, parse_error = parse_checkpoint_data(data)
    if parsed is None:
        return CheckpointValidation(
            CheckpointState.INCOMPLETE,
            error=parse_error or "checkpoint payload is incomplete",
        )

    try:
        version = int(schema_version if schema_version is not None else 1)
    except (TypeError, ValueError):
        return CheckpointValidation(
            CheckpointState.VERSION_INCOMPATIBLE,
            error=f"checkpoint schema version {schema_version!r} is not an integer",
        )
    if version not in SUPPORTED_CHECKPOINT_VERSIONS:
        return CheckpointValidation(
            CheckpointState.VERSION_INCOMPATIBLE,
            error=(
                f"checkpoint schema version {version} is not supported "
                f"(supported: {sorted(SUPPORTED_CHECKPOINT_VERSIONS)})"
            ),
        )

    stored_checksum = str(checksum or "")
    if version >= 2:
        if not stored_checksum:
            return CheckpointValidation(
                CheckpointState.INCOMPLETE,
                error="checkpoint is incomplete: checksum is missing",
            )
        actual = compute_checksum(parsed)
        if stored_checksum != actual:
            return CheckpointValidation(
                CheckpointState.CORRUPTED,
                error=(
                    "checkpoint integrity check failed: payload checksum "
                    f"{actual} does not match stored {stored_checksum}"
                ),
            )

    if evidence_checker is not None:
        refs = collect_evidence_references(parsed)
        try:
            missing = evidence_checker(refs)
        except Exception as exc:  # noqa: BLE001 - unverifiable evidence denies
            return CheckpointValidation(
                CheckpointState.EVIDENCE_UNAVAILABLE,
                error=f"checkpoint evidence could not be validated: {exc}",
            )
        if missing is True or (isinstance(missing, list) and missing):
            detail = ", ".join(str(item) for item in missing) if isinstance(missing, list) else "unavailable"
            return CheckpointValidation(
                CheckpointState.EVIDENCE_UNAVAILABLE,
                error=f"checkpoint references unavailable evidence: {detail}",
            )

    checkpoint = {
        "id": checkpoint_id,
        "engagement_id": engagement_id,
        "phase": phase,
        "data": parsed,
        "created_at": created_at,
        "schema_version": version,
        "checksum": stored_checksum,
    }
    if extra:
        checkpoint.update(extra)
    return CheckpointValidation(CheckpointState.VALID, checkpoint=checkpoint)


def collect_evidence_references(data: Any, *, _seen: set[str] | None = None) -> list[str]:
    """Collect evidence-like references from a checkpoint payload."""
    seen = _seen if _seen is not None else set()
    refs: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            if key == "artifacts" and isinstance(value, list):
                refs.extend(_artifact_refs(value))
            elif key in EVIDENCE_REFERENCE_KEYS:
                refs.extend(_string_refs(value))
            elif isinstance(value, dict):
                for nested in collect_evidence_references(value, _seen=seen):
                    if nested not in refs:
                        refs.append(nested)
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, (dict, list)):
                        for nested in collect_evidence_references(item, _seen=seen):
                            if nested not in refs:
                                refs.append(nested)
    elif isinstance(data, list):
        for item in data:
            for nested in collect_evidence_references(item, _seen=seen):
                if nested not in refs:
                    refs.append(nested)
    for ref in refs:
        seen.add(ref)
    return list(dict.fromkeys(refs))


def _string_refs(value: Any) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        out: list[str] = []
        for item in value:
            out.extend(_string_refs(item))
        return out
    if isinstance(value, dict):
        path = value.get("path") or value.get("ref")
        return [str(path)] if path not in (None, "") else []
    if value in (None, ""):
        return []
    return [str(value)]


def _artifact_refs(items: Iterable[Any]) -> list[str]:
    refs: list[str] = []
    for item in items:
        if isinstance(item, dict):
            path = item.get("path") or item.get("ref")
            if path not in (None, ""):
                refs.append(str(path))
        elif item not in (None, ""):
            refs.append(str(item))
    return refs


def filesystem_evidence_checker(base_dir: str | Path) -> Callable[[list[str]], list[str]]:
    """Return a checker that reports missing local evidence references."""
    root = Path(base_dir)

    def _check(refs: list[str]) -> list[str]:
        missing: list[str] = []
        for ref in refs:
            if not ref or ref.startswith(("http://", "https://", "sha256:")):
                continue
            candidate = Path(ref)
            path = candidate if candidate.is_absolute() else root / candidate
            if not path.exists():
                missing.append(ref)
        return missing

    return _check


def default_evidence_checker() -> Callable[[list[str]], list[str]]:
    """Return the evidence checker used by recovery paths.

    Relative references resolve against ``ARGUS_EVIDENCE_DIR`` when set,
    otherwise the process working directory. Absolute artifact paths are
    checked directly.
    """
    base = os.getenv("ARGUS_EVIDENCE_DIR", "").strip() or os.getcwd()
    return filesystem_evidence_checker(base)
