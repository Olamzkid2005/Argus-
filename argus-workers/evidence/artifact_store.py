"""Canonical evidence package writer for the Python worker runtime.

Mirrors the TypeScript ``ArtifactStore`` layout and manifest format:

    <base_dir>/<engagement_id>/artifacts/<package_id>/manifest.json
    <base_dir>/<engagement_id>/artifacts/<package_id>/<artifact path>

Every package carries per-artifact SHA-256 hashes, chain-of-custody fields
(``operator``, ``source_tool``, ``phase``, ``target_url``,
``parent_finding_id``), ``previous_package_hash`` and a ``package_hash``
covering the manifest and every artifact hash. New evidence must be written
through :meth:`ArtifactStore.create_package`; bare evidence directories are
legacy and read-side verification reports them as UNVERIFIABLE.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import stat
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

HASH_ALGORITHM_PLAIN = "sha256"
HASH_ALGORITHM_HMAC = "hmac-sha256"
MIN_SIGNING_KEY_BYTES = 16
KEY_ID_LENGTH = 16
_EVIDENCE_HMAC_KEY_ENV = "ARGUS_EVIDENCE_HMAC_KEY"


def _validate_id(value: str, label: str) -> str:
    import re

    text = str(value or "")
    if not re.fullmatch(r"[\w-]+", text):
        raise ValueError(f"Invalid {label}: {value}")
    return text


def _operator() -> str:
    configured = (os.getenv("ARGUS_OPERATOR") or "").strip()
    if configured:
        return configured
    try:
        return getpass.getuser() or "unknown"
    except Exception:
        return "unknown"


def _decode_key_material(raw: str) -> bytes:
    trimmed = str(raw or "").strip()
    if trimmed.startswith("hex:"):
        body = trimmed[4:]
        if not body or len(body) % 2 != 0:
            raise ValueError("ARGUS_EVIDENCE_HMAC_KEY hex: value is not even-length hex")
        return bytes.fromhex(body)
    if trimmed.startswith("utf8:"):
        return trimmed[5:].encode("utf-8")
    if trimmed.startswith("0x") or trimmed.startswith("0X"):
        body = trimmed[2:]
        if not body or len(body) % 2 != 0:
            raise ValueError("ARGUS_EVIDENCE_HMAC_KEY 0x value is not even-length hex")
        return bytes.fromhex(body)
    if len(trimmed) == 64:
        try:
            return bytes.fromhex(trimmed)
        except ValueError:
            pass
    return trimmed.encode("utf-8")


def _resolve_signing_key() -> tuple[bytes, str] | None:
    configured = (os.getenv(_EVIDENCE_HMAC_KEY_ENV) or "").strip()
    if not configured:
        return None
    key = _decode_key_material(configured)
    if len(key) < MIN_SIGNING_KEY_BYTES:
        raise ValueError(
            f"{_EVIDENCE_HMAC_KEY_ENV} must decode to at least {MIN_SIGNING_KEY_BYTES} bytes"
        )
    key_id = hashlib.sha256(key).hexdigest()[:KEY_ID_LENGTH]
    return key, key_id


def compute_package_hash(
    manifest: dict[str, Any],
    artifacts: list[dict[str, Any]],
    key: bytes | None = None,
) -> str:
    """Match the TypeScript computePackageHash byte for byte."""
    keys = sorted(set(dict(manifest)) | {"package_hash"})
    sorted_manifest: dict[str, Any] = {}
    for name in keys:
        value = manifest.get(name)
        sorted_manifest[name] = "" if value is None else value
    sorted_manifest["package_hash"] = ""
    manifest_str = json.dumps(sorted_manifest, indent=2, ensure_ascii=False) + "".join(
        str(artifact.get("hash", "")) for artifact in artifacts
    )
    if key:
        return hmac.new(key, manifest_str.encode("utf-8"), hashlib.sha256).hexdigest()
    return hashlib.sha256(manifest_str.encode("utf-8")).hexdigest()


def previous_package_hash(
    base_dir: Path, engagement_id: str, package_id: str
) -> str | None:
    artifacts_dir = base_dir / engagement_id / "artifacts"
    if not artifacts_dir.is_dir():
        return None
    links: list[tuple[str, str, str]] = []
    for entry in artifacts_dir.iterdir():
        if not entry.is_dir() or entry.name == package_id:
            continue
        manifest_path = entry / "manifest.json"
        if not manifest_path.is_file():
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(manifest, dict):
            continue
        package_hash = manifest.get("package_hash")
        if not isinstance(package_hash, str) or not package_hash:
            continue
        links.append(
            (
                str(manifest.get("created_at") or ""),
                str(manifest.get("package_id") or entry.name),
                package_hash,
            )
        )
    if not links:
        return None
    links.sort(key=lambda item: (item[0], item[1]))
    return links[-1][2]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class PackageVerification:
    status: str
    package_id: str
    reason: str = ""
    errors: tuple[str, ...] = ()
    manifest: dict[str, Any] | None = None


class ArtifactStore:
    """Filesystem-backed evidence package store (TS ArtifactStore parity)."""

    def __init__(self, base_dir: Path | str):
        self.base_dir = Path(base_dir)

    def package_dir(self, engagement_id: str, package_id: str) -> Path:
        return self.base_dir / _validate_id(engagement_id, "engagement_id") / "artifacts" / _validate_id(package_id, "package_id")

    def create_package(
        self,
        engagement_id: str,
        package_id: str,
        artifacts: list[dict[str, Any]],
        custody: dict[str, Any] | None = None,
        *,
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Write artifact files and manifest.json, returning the manifest.

        Each item in *artifacts* is ``{"path": relative_path, "content": bytes,
        "type": artifact_type}``. Paths are relative to the package directory;
        the resulting ``path`` in the manifest is the same relative path, as
        expected by both TypeScript and Python verifiers.
        """
        engagement_id = _validate_id(engagement_id, "engagement_id")
        package_id = _validate_id(package_id, "package_id")
        custody = custody or {}
        options = options or {}
        pkg_dir = self.package_dir(engagement_id, package_id)
        pkg_dir.mkdir(parents=True, exist_ok=True)

        entries: list[dict[str, Any]] = []
        for artifact in artifacts:
            relative = str(artifact.get("path") or "").strip().replace("\\", "/")
            if not relative or relative.startswith("/") or ".." in Path(relative).parts:
                raise ValueError(f"Invalid artifact path: {relative!r}")
            content = artifact.get("content")
            if not isinstance(content, (bytes, bytearray)):
                raise TypeError("artifact content must be bytes")
            raw = bytes(content)
            target = pkg_dir / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_name(f".{target.name}.tmp")
            tmp.write_bytes(raw)
            tmp.replace(target)
            try:
                os.chmod(target, stat.S_IRUSR | stat.S_IWUSR)
            except OSError:
                pass
            entries.append(
                {
                    "path": relative,
                    "hash": _sha256_bytes(raw),
                    "type": str(artifact.get("type") or "log"),
                    "size_bytes": len(raw),
                }
            )

        previous = previous_package_hash(self.base_dir, engagement_id, package_id)
        key: bytes | None = None
        key_id: str | None = None
        if options.get("signingKey") is None:
            resolved = _resolve_signing_key()
            if resolved:
                key, key_id = resolved
        elif isinstance(options.get("signingKey"), (bytes, bytearray)):
            key = bytes(options["signingKey"])
            key_id = hashlib.sha256(key).hexdigest()[:KEY_ID_LENGTH]

        manifest: dict[str, Any] = {
            "package_id": package_id,
            "engagement_id": engagement_id,
            "created_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "artifacts": entries,
            "package_hash": "",
            "hash_algorithm": HASH_ALGORITHM_HMAC if key else HASH_ALGORITHM_PLAIN,
            "operator": str(custody.get("operator") or _operator()),
        }
        if key and key_id:
            manifest["signing_key_id"] = key_id
        if custody.get("source_tool"):
            manifest["source_tool"] = str(custody["source_tool"])
        if custody.get("phase"):
            manifest["phase"] = str(custody["phase"])
        if custody.get("target_url"):
            manifest["target_url"] = str(custody["target_url"])
        if custody.get("parent_finding_id"):
            manifest["parent_finding_id"] = str(custody["parent_finding_id"])
        if previous:
            manifest["previous_package_hash"] = previous
        manifest["package_hash"] = compute_package_hash(manifest, entries, key)

        manifest_path = pkg_dir / "manifest.json"
        tmp_path = pkg_dir / ".manifest.json.tmp"
        tmp_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        try:
            os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        tmp_path.replace(manifest_path)
        return manifest

    def verify_package(self, engagement_id: str, package_id: str) -> PackageVerification:
        """Verify a package locally; legacy bare dirs are UNVERIFIABLE."""
        try:
            pkg_dir = self.package_dir(engagement_id, package_id)
        except ValueError as exc:
            return PackageVerification("UNVERIFIABLE", package_id, reason=str(exc))
        manifest_path = pkg_dir / "manifest.json"
        if not manifest_path.is_file():
            if pkg_dir.is_dir() and any(pkg_dir.iterdir()):
                return PackageVerification(
                    "UNVERIFIABLE",
                    package_id,
                    reason="Legacy bare evidence package has no manifest.json; contents cannot be verified",
                )
            legacy_dir = self.base_dir.parent / "evidence" / engagement_id
            if legacy_dir.is_dir():
                return PackageVerification(
                    "UNVERIFIABLE",
                    package_id,
                    reason="Legacy evidence directory has no package manifest; contents cannot be verified",
                )
            return PackageVerification("UNVERIFIABLE", package_id, reason="Manifest file not found")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return PackageVerification("UNVERIFIABLE", package_id, reason=f"Corrupt manifest JSON: {exc}")
        if not isinstance(manifest, dict):
            return PackageVerification("UNVERIFIABLE", package_id, reason="Manifest is not an object")
        artifacts = manifest.get("artifacts")
        if not isinstance(artifacts, list):
            return PackageVerification("FAILED", package_id, reason="Manifest has no artifact list", manifest=manifest)
        errors: list[str] = []
        for artifact in artifacts:
            if not isinstance(artifact, dict):
                errors.append("Invalid artifact entry")
                continue
            relative = str(artifact.get("path") or "")
            if not relative or relative.startswith("/") or ".." in Path(relative).parts:
                errors.append(f"Invalid artifact path: {relative} — path traversal blocked")
                continue
            target = pkg_dir / relative
            if not target.is_file():
                errors.append(f"Artifact missing: {relative}")
                continue
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            if actual != artifact.get("hash"):
                errors.append(f"Hash mismatch for {relative}")
        algorithm = manifest.get("hash_algorithm", HASH_ALGORITHM_PLAIN)
        key: bytes | None = None
        if algorithm == HASH_ALGORITHM_HMAC:
            try:
                resolved = _resolve_signing_key()
            except ValueError as exc:
                resolved = None
                errors.append(str(exc))
            if resolved:
                key = resolved[0]
            else:
                errors.append("Package is signed but no valid signing key is available")
        elif algorithm != HASH_ALGORITHM_PLAIN:
            errors.append(f"Unsupported hash_algorithm: {algorithm}")
        computed = compute_package_hash(manifest, artifacts, key)
        if computed != manifest.get("package_hash"):
            errors.append("Package hash does not match computed hash")
        # Walk previous_package_hash chain.
        cursor = manifest.get("previous_package_hash")
        seen = {str(manifest.get("package_hash") or "")}
        depth = 0
        while isinstance(cursor, str) and cursor and depth < 1000:
            if cursor in seen:
                errors.append("previous_package_hash chain contains a cycle")
                break
            seen.add(cursor)
            found = None
            artifacts_dir = self.base_dir / engagement_id / "artifacts"
            if artifacts_dir.is_dir():
                for entry in sorted(artifacts_dir.iterdir()):
                    if not entry.is_dir() or entry.name == package_id:
                        continue
                    candidate_path = entry / "manifest.json"
                    if not candidate_path.is_file():
                        continue
                    try:
                        candidate = json.loads(candidate_path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    if isinstance(candidate, dict) and candidate.get("package_hash") == cursor:
                        found = (entry.name, candidate)
                        break
            if not found:
                errors.append(f"previous_package_hash {cursor[:12]}… does not match any package manifest in this engagement")
                break
            pred_id, pred_manifest = found
            pred_report = self.verify_package(engagement_id, pred_id)
            if pred_report.status != "VERIFIED":
                errors.append(f"Previous package {pred_id} failed verification: {pred_report.reason or '; '.join(pred_report.errors)}")
                break
            cursor = pred_manifest.get("previous_package_hash")
            depth += 1
        if errors:
            return PackageVerification("FAILED", package_id, reason="; ".join(errors), errors=tuple(errors), manifest=manifest)
        return PackageVerification("VERIFIED", package_id, manifest=manifest)
