"""Evidence collector for verification results."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from pathlib import Path

_SAFE_COMPONENT = re.compile(r"[^A-Za-z0-9._-]+")


def _default_output_dir() -> Path:
    configured = os.getenv("ARGUS_EVIDENCE_DIR", "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path(tempfile.gettempdir()) / "argus_evidence"


class VerificationEvidenceCollector:
    """Collects and packages evidence from verification attempts."""

    def __init__(self, output_dir: str | None = None):
        base = output_dir if output_dir else _default_output_dir()
        self._output_dir = Path(base)
        self._output_dir.mkdir(parents=True, exist_ok=True)

    def collect(self, finding: dict, reproduction_result: dict) -> dict:
        """Collect evidence from a verification attempt.

        Each attempt gets its own artifact directory, so a later check for the
        same finding never overwrites an earlier attempt's files.

        Returns evidence package with hash, artifacts, and metadata.
        """
        finding_id = finding.get("id", "unknown")
        artifact_dir = self._new_artifact_dir(finding_id)
        artifacts = []

        evidence_data = reproduction_result.get("evidence", {})
        if evidence_data:
            artifact_path = self._write_artifact(
                artifact_dir,
                "evidence.json",
                json.dumps(evidence_data, indent=2, default=str),
            )
            artifacts.append(
                {
                    "path": str(artifact_path),
                    "type": "evidence_data",
                    "hash": self._hash_file(artifact_path),
                }
            )

        # P6: the request/response pair and its control are first-class evidence.
        # A triager must be able to audit both sides of the oracle, and the pair
        # is what a downstream promotion counts as proof.
        for key, filename, artifact_type in (
            ("request", "request.txt", "request"),
            ("control_request", "control_request.txt", "control"),
            ("redirect_chain", "redirect_chain.json", "control"),
        ):
            value = evidence_data.get(key)
            if not value:
                continue
            content = (
                json.dumps(value, indent=2, default=str)
                if not isinstance(value, str)
                else value
            )
            artifact_path = self._write_artifact(artifact_dir, filename, content)
            artifacts.append(
                {
                    "path": str(artifact_path),
                    "type": artifact_type,
                    "hash": self._hash_file(artifact_path),
                }
            )

        for key, filename, artifact_type in (
            ("response", "response.json", "response"),
            ("control_response", "control_response.json", "control"),
        ):
            value = evidence_data.get(key)
            if not value:
                continue
            artifact_path = self._write_artifact(
                artifact_dir,
                filename,
                json.dumps(value, indent=2, default=str),
            )
            artifacts.append(
                {
                    "path": str(artifact_path),
                    "type": artifact_type,
                    "hash": self._hash_file(artifact_path),
                }
            )

        # A blocked check and a failed check are not the same thing. Neither is
        # an error artifact: it records that no reproduction was established.
        if reproduction_result.get("error") and not reproduction_result.get("blocked"):
            artifact_path = self._write_artifact(
                artifact_dir,
                "error.txt",
                reproduction_result["error"],
            )
            artifacts.append(
                {
                    "path": str(artifact_path),
                    "type": "error_log",
                    "hash": self._hash_file(artifact_path),
                }
            )

        if reproduction_result.get("blocked_reason"):
            artifact_path = self._write_artifact(
                artifact_dir,
                "blocked.txt",
                str(reproduction_result["blocked_reason"]),
            )
            artifacts.append(
                {
                    "path": str(artifact_path),
                    "type": "blocked_log",
                    "hash": self._hash_file(artifact_path),
                }
            )

        evidence_hash = self._compute_evidence_hash(artifacts)

        return {
            "finding_id": finding_id,
            "reproduced": reproduction_result.get("reproduced", False),
            "proof_status": reproduction_result.get("proof_status", ""),
            "contract_id": reproduction_result.get("contract_id", ""),
            "contract_version": reproduction_result.get("contract_version", ""),
            "verifier_id": reproduction_result.get("verifier_id", ""),
            "verifier_version": reproduction_result.get("verifier_version", ""),
            "hash": evidence_hash,
            "artifacts": artifacts,
            "collected_at": time.time(),
            "collector": "verification_agent",
        }

    def _new_artifact_dir(self, finding_id: object) -> Path:
        root = self._output_dir.resolve()
        raw = str(finding_id if finding_id not in (None, "") else "unknown")
        safe = _SAFE_COMPONENT.sub("_", raw)[:48].strip("._-") or "unknown"
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        attempt_id = uuid.uuid4().hex[:12]
        artifact_dir = (root / f"{safe}-{digest}" / attempt_id).resolve()
        if root not in artifact_dir.parents:
            raise ValueError("evidence artifact directory escaped the output root")
        artifact_dir.mkdir(parents=True, exist_ok=True)
        return artifact_dir

    def _write_artifact(self, artifact_dir: Path, filename: str, content: str) -> Path:
        if Path(filename).name != filename or filename in (".", ".."):
            raise ValueError(f"invalid evidence artifact filename: {filename!r}")
        root = self._output_dir.resolve()
        path = (Path(artifact_dir) / filename).resolve()
        if root not in path.parents:
            raise ValueError("evidence artifact path escaped the output root")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def _hash_file(self, path: Path) -> str:
        h = hashlib.sha256()
        h.update(path.read_bytes())
        return h.hexdigest()[:16]

    def _compute_evidence_hash(self, artifacts: list[dict]) -> str:
        h = hashlib.sha256()
        for art in sorted(artifacts, key=lambda a: a.get("path", "")):
            h.update(art.get("hash", "").encode())
        return h.hexdigest()[:16]
