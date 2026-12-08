"""Durable artifact persistence for AEE tasks.

This extends the existing :class:`tool_core.storage.ArtifactStorage` rather
than starting a second artifact database. Artifacts live beside finding
artifacts under the same root, in a task-scoped layout:

    <base>/engagements/<engagement>/tasks/<task>/
        manifest.json
        scripts/script_v1.py, hashes.json
        executions/execution_001_<id>.json
        logs/execution_001.log
        evidence/

Scripts are persisted byte-for-byte (provenance and replay require the exact
executed version). Execution output and metadata are redacted before writing.
Persistence is verified by re-reading and re-hashing files; a bundle that
cannot be verified is quarantined read-only with a TTL instead of being
reported as durable.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from source_map.urls import redact_text_urls, redact_urls_in, url_without_query
from tool_core.storage import ArtifactStorage

from .contracts import (
    ArtifactManifest,
    ExecutionResult,
    PersistenceError,
    ScriptRequest,
    require_identifier,
)

_MAX_PERSISTED_OUTPUT_BYTES = 1024 * 1024
_MAX_LOG_BYTES = 512 * 1024
_DEFAULT_QUARANTINE_TTL_SECONDS = 7 * 24 * 3600


def _redact(text: str) -> str:
    try:
        from utils.logging_utils import redact_string

        return redact_string(text)
    except Exception:  # noqa: BLE001 - redaction must never block persistence
        return text


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_bytes(data)
        os.chmod(tmp, mode)
        tmp.replace(path)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def _json_bytes(document: dict[str, Any]) -> bytes:
    return json.dumps(document, indent=2, sort_keys=True, default=str).encode("utf-8")


class TaskArtifactStore(ArtifactStorage):
    """ArtifactStorage with a task-scoped tree, manifests and quarantine."""

    def __init__(
        self,
        base_dir: str = "~/.argus/artifacts",
        *,
        quarantine_ttl_seconds: int = _DEFAULT_QUARANTINE_TTL_SECONDS,
    ):
        super().__init__(base_dir)
        # Resolve once: macOS exposes /var through a /private/var symlink, and
        # an unresolved base makes every later relative_to() fail even though
        # the file is really inside the root.
        self.base_dir = self.base_dir.resolve()
        self.quarantine_dir = self.base_dir / "quarantine"
        self.quarantine_ttl_seconds = max(60, int(quarantine_ttl_seconds))
        self._lock = threading.RLock()

    # ----- layout -----

    def _task_root(self, engagement_id: str, task_id: str) -> Path:
        require_identifier(engagement_id, "engagement_id")
        require_identifier(task_id, "task_id")
        root = (
            self.base_dir
            / "engagements"
            / engagement_id
            / "tasks"
            / task_id
        ).resolve()
        if not root.is_relative_to(self.base_dir.resolve()):
            raise PersistenceError("task artifact path escapes the artifact root")
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        return root

    def task_dir(self, engagement_id: str, task_id: str) -> Path:
        return self._task_root(engagement_id, task_id)

    # ----- scripts -----

    def store_script(
        self,
        engagement_id: str,
        task_id: str,
        script: ScriptRequest,
    ) -> dict[str, Any]:
        """Persist the exact bytes of one executed script version."""
        root = self._task_root(engagement_id, task_id)
        scripts_dir = root / "scripts"
        scripts_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        filename = f"script_v{script.version}.py"
        path = scripts_dir / filename
        data = script.content.encode("utf-8")
        digest = _sha256(data)
        with self._lock:
            if path.exists():
                existing = _sha256(path.read_bytes())
                if existing != digest:
                    raise PersistenceError(
                        f"script version {script.version} already exists with "
                        "different content"
                    )
            else:
                _atomic_write(path, data)

            hashes_path = scripts_dir / "hashes.json"
            document = {}
            if hashes_path.exists():
                try:
                    document = json.loads(hashes_path.read_text("utf-8"))
                except (ValueError, OSError):
                    document = {}
            entries = document.setdefault("scripts", {})
            entries[filename] = {
                "sha256": digest,
                "script_id": script.script_id,
                "version": script.version,
                "agent_id": script.agent_id,
                "purpose": script.purpose,
                "runtime": script.runtime,
                "persisted_at": time.time(),
            }
            _atomic_write(hashes_path, _json_bytes(document))

        relative = path.relative_to(self.base_dir).as_posix()
        return {
            "script_id": script.script_id,
            "version": script.version,
            "filename": filename,
            "path": relative,
            "sha256": digest,
            "size": len(data),
            "agent_id": script.agent_id,
            "purpose": script.purpose,
        }

    def script_hashes(self, engagement_id: str, task_id: str) -> dict[str, str]:
        hashes_path = self._task_root(engagement_id, task_id) / "scripts" / "hashes.json"
        if not hashes_path.exists():
            return {}
        try:
            document = json.loads(hashes_path.read_text("utf-8"))
        except (ValueError, OSError):
            return {}
        return {
            name: str(entry.get("sha256", ""))
            for name, entry in (document.get("scripts") or {}).items()
        }

    def execution_count(self, engagement_id: str, task_id: str) -> int:
        """How many execution records this task already has."""
        directory = self._task_root(engagement_id, task_id) / "executions"
        if not directory.is_dir():
            return 0
        return len(list(directory.glob("execution_*.json")))

    def latest_version(self, engagement_id: str, task_id: str) -> int:
        hashes_path = self._task_root(engagement_id, task_id) / "scripts" / "hashes.json"
        if not hashes_path.exists():
            return 0
        try:
            document = json.loads(hashes_path.read_text("utf-8"))
        except (ValueError, OSError):
            return 0
        versions = [
            int(entry.get("version", 0))
            for entry in (document.get("scripts") or {}).values()
        ]
        return max(versions, default=0)

    # ----- executions -----

    def store_execution(
        self,
        engagement_id: str,
        task_id: str,
        result: ExecutionResult,
        *,
        sequence: int,
        script_filename: str,
    ) -> dict[str, Any]:
        """Persist redacted execution metadata, output and a human log."""
        root = self._task_root(engagement_id, task_id)
        executions_dir = root / "executions"
        logs_dir = root / "logs"
        executions_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        logs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        stdout = result.stdout
        stderr = result.stderr
        truncated = result.stdout_truncated or result.stderr_truncated
        if len(stdout.encode("utf-8")) > _MAX_PERSISTED_OUTPUT_BYTES:
            stdout = stdout.encode("utf-8")[:_MAX_PERSISTED_OUTPUT_BYTES].decode(
                "utf-8", errors="ignore"
            )
            truncated = True
        if len(stderr.encode("utf-8")) > _MAX_PERSISTED_OUTPUT_BYTES:
            stderr = stderr.encode("utf-8")[:_MAX_PERSISTED_OUTPUT_BYTES].decode(
                "utf-8", errors="ignore"
            )
            truncated = True

        document = {
            "execution_id": result.execution_id,
            "script_id": result.script_id,
            "script_version": result.script_version,
            "script_filename": script_filename,
            "exit_code": result.exit_code,
            "status": result.status.value,
            "stdout": _redact(stdout),
            "stderr": _redact(stderr),
            "duration_ms": result.duration_ms,
            "resource_usage": result.resource_usage,
            "errors": [_redact(item) for item in result.errors],
            "artifact_refs": result.artifact_refs,
            "stdout_truncated": result.stdout_truncated,
            "stderr_truncated": result.stderr_truncated,
            "persisted_output_truncated": truncated,
            "started_at": result.started_at,
            "finished_at": result.finished_at,
            "backend": result.backend,
            "isolation": result.isolation,
            "sequence": sequence,
        }
        filename = f"execution_{sequence:03d}_{result.execution_id}.json"
        path = executions_dir / filename
        _atomic_write(path, _json_bytes(document))

        log_name = f"execution_{sequence:03d}.log"
        log_path = logs_dir / log_name
        log_body = (
            f"# execution {result.execution_id} status={result.status.value} "
            f"exit={result.exit_code} duration_ms={result.duration_ms}\n"
            f"# stdout_truncated={result.stdout_truncated} "
            f"stderr_truncated={result.stderr_truncated}\n"
            "## stdout\n"
            f"{stdout}\n## stderr\n{stderr}\n"
        )
        encoded = _redact(log_body).encode("utf-8")
        log_truncated = len(encoded) > _MAX_LOG_BYTES
        if log_truncated:
            encoded = encoded[:_MAX_LOG_BYTES] + b"\n[log truncated by AEE]\n"
        _atomic_write(log_path, encoded)

        return {
            "execution_id": result.execution_id,
            "path": path.relative_to(self.base_dir).as_posix(),
            "log_path": log_path.relative_to(self.base_dir).as_posix(),
            "sha256": _sha256(_json_bytes(document)),
            "truncated": truncated or log_truncated,
        }

    # ----- source maps -----

    def store_source_map_bundle(
        self,
        engagement_id: str,
        task_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Persist one bundle/map/source extraction under the engagement tree.

        The layout is ``source_maps/<run_id>/{bundle.js,bundle.js.map,
        sources/**,manifest.json}``. Only paths produced by the extractor's
        safe-path normaliser are accepted; a path that escapes the run root is
        a persistence failure, never a skipped file.
        """
        root = self._task_root(engagement_id, task_id)
        run_id = str(payload.get("run_id") or f"run-{uuid.uuid4().hex[:12]}")
        require_identifier(run_id, "run_id")
        run_root = (root / "source_maps" / run_id).resolve()
        if not run_root.is_relative_to(root.resolve()):
            raise PersistenceError("source-map run path escapes the task root")
        run_root.mkdir(parents=True, exist_ok=True, mode=0o700)

        refs: list[dict[str, Any]] = []
        artifacts: dict[str, dict[str, Any]] = {}

        def _write(relative: str, data: bytes, kind: str) -> dict[str, Any]:
            relative_path = Path(relative)
            if (
                relative_path.is_absolute()
                or ".." in relative_path.parts
                or not relative_path.parts
            ):
                raise PersistenceError(f"unsafe source-map artifact path: {relative!r}")
            path = (run_root / relative_path).resolve()
            if not path.is_relative_to(run_root):
                raise PersistenceError(f"source-map artifact escapes the run root: {relative!r}")
            _atomic_write(path, data)
            digest = _sha256(data)
            entry = {
                "path": path.relative_to(self.base_dir).as_posix(),
                "sha256": digest,
                "bytes": len(data),
                "kind": kind,
            }
            refs.append(entry)
            return entry

        bundle = payload.get("bundle_bytes")
        if isinstance(bundle, (bytes, bytearray)) and bundle:
            artifacts["bundle"] = _write("bundle.js", bytes(bundle), "bundle")
        source_map = payload.get("map_bytes")
        if isinstance(source_map, (bytes, bytearray)) and source_map:
            artifacts["map"] = _write("bundle.js.map", bytes(source_map), "source_map")

        stored_sources: list[dict[str, Any]] = []
        seen_manifest_paths: set[str] = set()
        for source in payload.get("sources") or []:
            if not isinstance(source, dict):
                raise PersistenceError("source-map source entry is not an object")
            relative = str(source.get("path") or "")
            content = source.get("content")
            if not relative or not isinstance(content, str):
                raise PersistenceError("source-map source entry is missing path or content")
            if relative in seen_manifest_paths:
                raise PersistenceError(f"duplicate source path in bundle: {relative}")
            seen_manifest_paths.add(relative)
            encoded = content.encode("utf-8")
            expected = str(source.get("sha256") or _sha256(encoded))
            if expected != _sha256(encoded):
                raise PersistenceError(f"source hash mismatch for {relative}")
            entry = _write(f"sources/{relative}", encoded, "source")
            stored_sources.append(
                {
                    **entry,
                    "declared_path": url_without_query(
                        str(source.get("declared_path", ""))
                    ),
                    "map_url": url_without_query(str(source.get("map_url", ""))),
                    "bundle_url": url_without_query(str(source.get("bundle_url", ""))),
                    "duplicate_of": source.get("duplicate_of", ""),
                }
            )

        manifest = {
            "engagement_id": engagement_id,
            "task_id": task_id,
            "run_id": run_id,
            "target": url_without_query(str(payload.get("target", ""))),
            "bundle_url": url_without_query(str(payload.get("bundle_url", ""))),
            "map_url": url_without_query(str(payload.get("map_url", ""))),
            "status": payload.get("status", ""),
            "reason": redact_text_urls(str(payload.get("reason", ""))),
            "retrieval": redact_urls_in(payload.get("retrieval", {})),
            "source_count": len(stored_sources),
            "sources": stored_sources,
            "observations": redact_urls_in(payload.get("observations", [])),
            "artifacts": artifacts,
            "created_at": time.time(),
        }
        manifest_path = run_root / "manifest.json"
        manifest_bytes = _json_bytes(manifest)
        _atomic_write(manifest_path, manifest_bytes)

        return {
            "run_id": run_id,
            "manifest": {
                "path": manifest_path.relative_to(self.base_dir).as_posix(),
                "sha256": _sha256(manifest_bytes),
                "bytes": len(manifest_bytes),
            },
            "artifacts": refs,
            "source_count": len(stored_sources),
        }

    def verify_source_map_bundle(
        self,
        engagement_id: str,
        task_id: str,
        run_id: str,
        *,
        expected_manifest_sha256: str = "",
    ) -> list[str]:
        """Re-read a persisted source-map run and report hash mismatches.

        ``expected_manifest_sha256`` is the digest returned when the run was
        stored. Without it, an attacker who can edit the manifest could remove an
        artifact entry and still pass the per-file checks. Callers that persist a
        run should always pass it; when supplied, a changed manifest is refused
        before its entries are trusted.
        """
        require_identifier(run_id, "run_id")
        manifest_path = self._task_root(engagement_id, task_id) / "source_maps" / run_id / "manifest.json"
        if not manifest_path.is_file():
            return [f"missing source-map manifest: {run_id}"]
        try:
            manifest_bytes = manifest_path.read_bytes()
        except OSError as exc:
            return [f"unreadable source-map manifest {run_id}: {exc}"]
        if expected_manifest_sha256:
            actual_manifest = _sha256(manifest_bytes)
            if actual_manifest != expected_manifest_sha256:
                return [
                    f"source-map manifest hash mismatch: {run_id} "
                    f"(expected {expected_manifest_sha256}, got {actual_manifest})"
                ]
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            return [f"unreadable source-map manifest {run_id}: {exc}"]
        problems: list[str] = []
        entries: list[dict[str, Any]] = list((manifest.get("artifacts") or {}).values())
        entries.extend(manifest.get("sources") or [])
        for entry in entries:
            relative = str(entry.get("path") or "")
            expected = str(entry.get("sha256") or "")
            if not expected:
                problems.append(
                    f"source-map artifact has no recorded hash: {relative or '<empty>'}"
                )
                continue
            path = (self.base_dir / relative).resolve()
            if not path.is_relative_to(self.base_dir.resolve()):
                problems.append(f"path escapes artifact root: {relative}")
                continue
            if not path.is_file():
                problems.append(f"missing source-map artifact: {relative}")
                continue
            actual = _sha256(path.read_bytes())
            if actual != expected:
                problems.append(f"source-map hash mismatch: {relative}")
        return problems

    # ----- manifest -----

    def store_manifest(self, manifest: ArtifactManifest) -> dict[str, Any]:
        root = self._task_root(manifest.engagement_id, manifest.task_id)
        path = root / "manifest.json"
        _atomic_write(path, _json_bytes(manifest.to_dict()))
        return {
            "path": path.relative_to(self.base_dir).as_posix(),
            "sha256": _sha256(path.read_bytes()),
        }

    def load_manifest(
        self, engagement_id: str, task_id: str
    ) -> ArtifactManifest | None:
        path = self._task_root(engagement_id, task_id) / "manifest.json"
        if not path.exists():
            return None
        try:
            return ArtifactManifest.from_dict(json.loads(path.read_text("utf-8")))
        except (ValueError, OSError):
            return None

    def verify(self, manifest: ArtifactManifest) -> list[str]:
        """Re-read the bundle and report every missing or mismatched file."""
        problems: list[str] = []
        for ref in manifest.script_refs:
            relative = str(ref.get("path") or "")
            expected = str(ref.get("sha256") or "")
            path = (self.base_dir / relative).resolve()
            if not path.is_relative_to(self.base_dir.resolve()):
                problems.append(f"path escapes artifact root: {relative}")
                continue
            if not path.is_file():
                problems.append(f"missing script: {relative}")
                continue
            actual = _sha256(path.read_bytes())
            if expected and actual != expected:
                problems.append(f"script hash mismatch: {relative}")
        for ref in manifest.execution_refs:
            relative = str(ref.get("path") or "")
            path = (self.base_dir / relative).resolve()
            if not path.is_relative_to(self.base_dir.resolve()):
                problems.append(f"path escapes artifact root: {relative}")
                continue
            if not path.is_file():
                problems.append(f"missing execution: {relative}")
        for relative in manifest.hashes:
            path = (self.base_dir / relative).resolve()
            if not path.is_file():
                problems.append(f"missing artifact: {relative}")
                continue
            actual = _sha256(path.read_bytes())
            if manifest.hashes[relative] != actual:
                problems.append(f"hash mismatch: {relative}")
        return problems

    def list_artifacts(self, engagement_id: str, task_id: str) -> list[dict[str, Any]]:
        root = self._task_root(engagement_id, task_id)
        entries: list[dict[str, Any]] = []
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            entries.append(
                {
                    "path": path.relative_to(self.base_dir).as_posix(),
                    "size": path.stat().st_size,
                }
            )
        return entries

    # ----- retry -----

    def persist_with_retry(
        self,
        operation: Any,
        *,
        attempts: int = 3,
        base_delay_seconds: float = 0.05,
    ) -> Any:
        """Run *operation*, retrying transient persistence failures.

        Only ``OSError`` is retried: a contract error or a hash mismatch will
        not fix itself, and retrying it would hide a real defect.
        """
        last_error: Exception | None = None
        for attempt in range(max(1, attempts)):
            try:
                return operation()
            except OSError as exc:
                last_error = exc
                if attempt + 1 < attempts:
                    time.sleep(base_delay_seconds * (2**attempt))
        raise PersistenceError(f"artifact persistence failed: {last_error}")

    # ----- quarantine -----

    def quarantine(
        self,
        engagement_id: str,
        task_id: str,
        *,
        reason: str,
        session_id: str = "",
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Copy the task bundle to a read-only quarantine with a TTL."""
        source = self._task_root(engagement_id, task_id)
        stamp = int(time.time())
        qid = f"{stamp}-{uuid.uuid4().hex[:8]}"
        destination = (
            self.quarantine_dir / engagement_id / task_id / qid
        )
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            shutil.copytree(source, destination)
        except OSError as exc:
            raise PersistenceError(f"could not quarantine artifacts: {exc}") from exc

        ttl = self.quarantine_ttl_seconds if ttl_seconds is None else ttl_seconds
        marker = {
            "engagement_id": engagement_id,
            "task_id": task_id,
            "session_id": session_id,
            "reason": reason,
            "quarantined_at": stamp,
            "expires_at": stamp + max(60, int(ttl)),
            "executable": False,
        }
        _atomic_write(destination / "QUARANTINE.json", _json_bytes(marker), mode=0o400)
        self._make_read_only(destination)
        return {
            "quarantine_id": qid,
            "path": destination.relative_to(self.base_dir).as_posix(),
            "expires_at": marker["expires_at"],
            "reason": reason,
        }

    @staticmethod
    def _make_read_only(path: Path) -> None:
        for item in sorted(path.rglob("*"), reverse=True):
            try:
                os.chmod(item, 0o400 if item.is_file() else 0o500)
            except OSError:
                continue
        try:
            os.chmod(path, 0o500)
        except OSError:
            pass

    def is_quarantined(self, path: str | Path) -> bool:
        try:
            resolved = Path(path).resolve()
        except OSError:
            return False
        return (
            resolved.is_relative_to(self.quarantine_dir.resolve())
            and (resolved / "QUARANTINE.json").is_file()
        )

    def quarantine_entries(self) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        if not self.quarantine_dir.exists():
            return entries
        for marker in sorted(self.quarantine_dir.rglob("QUARANTINE.json")):
            try:
                data = json.loads(marker.read_text("utf-8"))
            except (ValueError, OSError):
                continue
            entries.append({**data, "path": str(marker.parent)})
        return entries

    def expire_quarantine(self, *, now: float | None = None) -> list[str]:
        """Remove expired entries; returns the paths that were removed."""
        current = time.time() if now is None else now
        removed: list[str] = []
        for entry in self.quarantine_entries():
            if float(entry.get("expires_at", 0)) > current:
                continue
            path = Path(str(entry["path"]))
            try:
                # Quarantine directories are read-only; restore write access
                # on the directory chain before removal.
                for item in sorted(path.rglob("*"), reverse=True):
                    if item.is_dir():
                        os.chmod(item, 0o700)
                os.chmod(path, 0o700)
                shutil.rmtree(path)
                removed.append(str(path))
            except OSError:
                continue
        return removed
