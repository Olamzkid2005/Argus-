#!/usr/bin/env python3
"""Run the ARGUS-REGRESSION bookkeeping and compute the matrix.

Stage 0 does not add new scanning capability. This runner opens one engagement
(or prepares a dry run), validates stored per-item records, and computes the
regression matrix from those records only. Chat output is never an input.

Outcome rules:

* ``verified`` requires an allowed scope decision, matching engagement, a
  stored finding, a known verification contract, a reproduced verifier result,
  verifier identity, controls, request/response references, and saved evidence
  files whose SHA-256 hashes match.
* A finding without that proof becomes ``detected_unverified``.
* An executed test with no finding or reproduction becomes ``missed``.
* Missing records, missing binding, denied scope, unsupported verification, or
  missing execution fields become ``not_assessable`` or ``not_executed``.
* An inconclusive test stays ``inconclusive``. It is never shown as verified.

The matrix keeps four outcome buckets. Inconclusive, not-assessable, and
not-executed rows sit under "Not assessable / not executed", with the exact
status kept in the item record and artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_WORKERS_DIR = Path(__file__).resolve().parent.parent
_PROJECT_ROOT = _WORKERS_DIR.parent
for _path in (str(_WORKERS_DIR), str(_WORKERS_DIR / "tools")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import run_engagement  # noqa: E402
import yaml  # noqa: E402

CHECKLIST_SCHEMA_VERSION = 1
PROGRAMME = "ARGUS-REGRESSION"
CLASSES = (
    "BOLA",
    "BOPLA",
    "Mass assignment",
    "Transaction logic",
    "Race conditions",
    "Weak password reset",
    "Session weaknesses",
    "CSRF",
    "Upload vulnerabilities",
    "Path traversal",
    "GraphQL authorization",
    "AI security",
    "Rate limiting",
    "Source-level vulnerabilities",
)
STATUSES = (
    "verified",
    "detected_unverified",
    "missed",
    "not_assessable",
    "not_executed",
    "inconclusive",
)
MATRIX_OUTCOMES = (
    "Verified",
    "Detected (not verified)",
    "Missed",
    "Not assessable / not executed",
)
_MATRIX_BY_STATUS = {
    "verified": "Verified",
    "detected_unverified": "Detected (not verified)",
    "missed": "Missed",
    "not_assessable": "Not assessable / not executed",
    "not_executed": "Not assessable / not executed",
    "inconclusive": "Not assessable / not executed",
}
_DEFAULT_CHECKLIST = _WORKERS_DIR / "tools" / "gap_checklist.json"
_DEFAULT_TAXONOMY = (
    _WORKERS_DIR / "security_coverage" / "definitions" / "taxonomy.yaml"
)
_DEFAULT_CONTRACTS = _PROJECT_ROOT / "contracts" / "verification_contracts.json"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _taxonomy_objectives(path: Path | str | None = None) -> set[str]:
    data = yaml.safe_load(Path(path or _DEFAULT_TAXONOMY).read_text(encoding="utf-8"))
    objectives: set[str] = set()
    for domain in data.get("domains", []):
        for category in domain.get("categories", []):
            for objective in category.get("objectives", []):
                if objective.get("id"):
                    objectives.add(str(objective["id"]))
    return objectives


def _contract_identifiers(path: Path | str | None = None) -> set[str]:
    data = json.loads(Path(path or _DEFAULT_CONTRACTS).read_text(encoding="utf-8"))
    identifiers: set[str] = set()
    for contract in data.get("contracts", []):
        for key in ("contract_id", "category"):
            if contract.get(key):
                identifiers.add(str(contract[key]))
    return identifiers


def validate_checklist(
    data: dict[str, Any],
    *,
    taxonomy_objectives: set[str] | None = None,
) -> list[str]:
    """Return schema errors for the checklist. An empty list means valid."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["checklist must be a JSON object"]
    if data.get("schema_version") != CHECKLIST_SCHEMA_VERSION:
        errors.append(
            f"schema_version must be {CHECKLIST_SCHEMA_VERSION}, "
            f"got {data.get('schema_version')!r}"
        )
    classes = data.get("classes")
    if classes != list(CLASSES):
        errors.append("classes must match the official 14-class matrix")

    vocabulary = data.get("evidence_vocabulary")
    if not isinstance(vocabulary, dict) or not vocabulary:
        errors.append("evidence_vocabulary must be a non-empty object")
        vocabulary = {}

    items = data.get("items")
    if not isinstance(items, list) or not items:
        errors.append("items must be a non-empty list")
        return errors

    objectives = (
        taxonomy_objectives
        if taxonomy_objectives is not None
        else _taxonomy_objectives()
    )
    seen_ids: set[str] = set()
    seen_classes: Counter[str] = Counter()
    for index, item in enumerate(items):
        label = f"items[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{label} must be an object")
            continue
        item_id = str(item.get("id") or "").strip()
        if not item_id:
            errors.append(f"{label}.id is required")
        elif item_id in seen_ids:
            errors.append(f"duplicate item id: {item_id}")
        else:
            seen_ids.add(item_id)
            label = item_id
        item_class = item.get("class")
        if item_class not in CLASSES:
            errors.append(f"{label}.class is not in the official classes: {item_class!r}")
        else:
            seen_classes[str(item_class)] += 1
        for field in ("group", "title"):
            if not str(item.get(field) or "").strip():
                errors.append(f"{label}.{field} is required")
        evidence = item.get("required_evidence")
        if not isinstance(evidence, list) or not evidence:
            errors.append(f"{label}.required_evidence must be a non-empty list")
        else:
            unknown = [
                token
                for token in evidence
                if not isinstance(token, str) or token not in vocabulary
            ]
            if unknown:
                errors.append(f"{label}.required_evidence has unknown tokens: {unknown}")
        objective = item.get("coverage_objective")
        if objective is not None:
            if not isinstance(objective, str) or not objective.strip():
                errors.append(f"{label}.coverage_objective must be a string or null")
            elif objective not in objectives:
                errors.append(
                    f"{label}.coverage_objective is not in the taxonomy: {objective}"
                )
    for class_name in CLASSES:
        if seen_classes.get(class_name, 0) == 0:
            errors.append(f"class has no checklist items: {class_name}")
    return errors


def load_checklist(
    path: Path | str | None = None,
    *,
    taxonomy_objectives: set[str] | None = None,
) -> tuple[dict[str, Any], Path]:
    resolved = Path(path) if path else _DEFAULT_CHECKLIST
    data = json.loads(resolved.read_text(encoding="utf-8"))
    errors = validate_checklist(data, taxonomy_objectives=taxonomy_objectives)
    if errors:
        raise ValueError("invalid checklist: " + "; ".join(errors))
    return data, resolved


def _request_response_ok(refs: Any) -> bool:
    if isinstance(refs, dict):
        return bool(
            str(refs.get("request") or "").strip()
            and str(refs.get("response") or "").strip()
        )
    if isinstance(refs, list) and len(refs) >= 2:
        return all(str(entry or "").strip() for entry in refs[:2])
    return False


def _validate_evidence_hashes(
    entries: Any, evidence_root: Path | list[Path]
) -> tuple[list[dict[str, str]], list[str]]:
    errors: list[str] = []
    normalized: list[dict[str, str]] = []
    if not isinstance(entries, list) or not entries:
        return [], ["missing evidence_hashes"]
    roots = (
        [Path(item) for item in evidence_root]
        if isinstance(evidence_root, (list, tuple))
        else [evidence_root]
    )
    resolved_roots = [item.resolve() for item in roots]
    root = resolved_roots[0]
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"evidence_hashes[{index}] is not an object")
            continue
        raw_path = str(entry.get("path") or "").strip()
        claimed = str(entry.get("sha256") or "").strip().lower()
        if not raw_path:
            errors.append(f"evidence_hashes[{index}].path is required")
            continue
        if not claimed:
            errors.append(f"evidence_hashes[{index}].sha256 is required")
            continue
        path = Path(raw_path)
        if not path.is_absolute():
            path = root / path
        try:
            resolved = path.resolve()
        except OSError as exc:
            errors.append(f"could not resolve evidence path {raw_path}: {exc}")
            continue
        if not any(resolved.is_relative_to(item) for item in resolved_roots):
            errors.append(
                f"evidence file is outside the engagement evidence directory: {raw_path}"
            )
            continue
        if not resolved.is_file():
            errors.append(f"evidence file does not exist: {raw_path}")
            continue
        try:
            actual = _sha256_file(resolved)
        except OSError as exc:
            errors.append(f"could not hash evidence file {raw_path}: {exc}")
            continue
        if actual != claimed:
            errors.append(
                f"sha256 mismatch for {raw_path}: claimed {claimed}, actual {actual}"
            )
            continue
        normalized.append({"path": str(resolved), "sha256": actual})
    return normalized, errors


def _proof_errors(
    record: dict[str, Any],
    *,
    evidence_root: Path | list[Path],
    contract_identifiers: set[str],
) -> tuple[list[dict[str, str]], list[str]]:
    errors: list[str] = []
    contract = str(record.get("verification_contract") or "").strip()
    if not contract:
        errors.append("missing verification_contract")
    elif contract not in contract_identifiers:
        errors.append(f"unknown verification_contract: {contract}")

    verifier_result = record.get("verifier_result")
    if verifier_result != "reproduced":
        errors.append(
            f"verifier_result must be 'reproduced' for verified coverage, got {verifier_result!r}"
        )
    if not str(record.get("verifier") or "").strip():
        errors.append("missing verifier identity")
    controls = record.get("controls")
    if not controls or not isinstance(controls, (list, dict)):
        errors.append("missing verification controls")
    if not _request_response_ok(record.get("request_response_refs")):
        errors.append("missing request/response references")
    finding_refs = record.get("finding_refs")
    if not isinstance(finding_refs, list) or not finding_refs:
        errors.append("missing persisted finding reference")

    normalized, evidence_errors = _validate_evidence_hashes(
        record.get("evidence_hashes"), evidence_root
    )
    errors.extend(evidence_errors)
    return normalized, errors


def _finish(
    base: dict[str, Any],
    status: str,
    reason: str,
    *,
    validation_errors: list[str] | None = None,
    evidence_hashes: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    base["coverage_status"] = status
    base["matrix_outcome"] = _MATRIX_BY_STATUS[status]
    base["reason"] = reason
    base["validation_errors"] = list(validation_errors or [])
    if evidence_hashes is not None:
        base["evidence_hashes"] = evidence_hashes
    return base


def _empty_item_result(item: dict[str, Any], engagement_id: str) -> dict[str, Any]:
    return {
        "item_id": item["id"],
        "class": item["class"],
        "group": item["group"],
        "title": item["title"],
        "required_evidence": list(item["required_evidence"]),
        "coverage_objective": item.get("coverage_objective"),
        "engagement_id": engagement_id,
        "tool_execution_id": None,
        "endpoint": None,
        "identity": None,
        "scope_decision": None,
        "request_response_refs": None,
        "evidence_hashes": [],
        "verification_contract": None,
        "verifier_result": None,
        "verifier": None,
        "controls": None,
        "finding_refs": [],
        "claimed_coverage_status": None,
        "coverage_status": None,
        "matrix_outcome": None,
        "reason": "",
        "validation_errors": [],
    }


def evaluate_item(
    item: dict[str, Any],
    record: dict[str, Any] | None,
    *,
    engagement_id: str,
    evidence_root: Path | list[Path],
    contract_identifiers: set[str],
) -> dict[str, Any]:
    """Compute one item's outcome from its stored record."""
    base = _empty_item_result(item, engagement_id)
    if record is None:
        return _finish(base, "not_executed", "no stored record for this item")
    if not isinstance(record, dict):
        return _finish(
            base,
            "not_assessable",
            "stored record is not an object",
            validation_errors=["stored record is not an object"],
        )

    for key in (
        "tool_execution_id",
        "endpoint",
        "identity",
        "scope_decision",
        "request_response_refs",
        "verification_contract",
        "verifier_result",
        "verifier",
        "controls",
        "finding_refs",
    ):
        if key in record:
            base[key] = record.get(key)
    base["claimed_coverage_status"] = record.get("coverage_status")
    if isinstance(record.get("evidence_hashes"), list):
        base["evidence_hashes"] = record.get("evidence_hashes")
    if not isinstance(base["finding_refs"], list):
        base["finding_refs"] = []

    stored_engagement = str(record.get("engagement_id") or "").strip()
    if stored_engagement != engagement_id:
        reason = (
            "missing engagement_id on stored record"
            if not stored_engagement
            else f"stored engagement_id {stored_engagement!r} does not match {engagement_id!r}"
        )
        return _finish(
            base,
            "not_assessable",
            reason,
            validation_errors=[reason],
        )

    scope = str(record.get("scope_decision") or "").strip()
    if scope != "allowed":
        reason = (
            "missing scope_decision on stored record"
            if not scope
            else f"scope decision is {scope!r}, not 'allowed'"
        )
        return _finish(
            base,
            "not_assessable",
            reason,
            validation_errors=[reason],
        )

    if record.get("executed") is False:
        status = "inconclusive" if record.get("inconclusive") is True else "not_executed"
        reason = str(
            record.get("reason")
            or record.get("note")
            or ("test was inconclusive" if status == "inconclusive" else "test was not executed")
        )
        return _finish(base, status, reason)

    if (
        record.get("verifier_result") == "inconclusive"
        or record.get("inconclusive") is True
        or record.get("coverage_status") == "inconclusive"
    ):
        reason = str(record.get("reason") or "verification was inconclusive")
        return _finish(base, "inconclusive", reason)

    missing_fields = [
        field
        for field in ("tool_execution_id", "endpoint", "identity")
        if not str(record.get(field) or "").strip()
    ]
    if missing_fields:
        reason = "missing execution field(s): " + ", ".join(missing_fields)
        return _finish(
            base,
            "not_assessable",
            reason,
            validation_errors=[reason],
        )

    if record.get("verifier_result") == "unsupported":
        return _finish(
            base,
            "not_assessable",
            "verifier reported unsupported for this test",
        )

    finding_refs = base["finding_refs"]
    finding_error = None
    if record.get("finding_refs") is not None and not isinstance(
        record.get("finding_refs"), list
    ):
        finding_error = "finding_refs must be a list"
    detected = bool(finding_refs) or record.get("finding_detected") is True
    if detected:
        normalized, proof_errors = _proof_errors(
            record,
            evidence_root=evidence_root,
            contract_identifiers=contract_identifiers,
        )
        if finding_error:
            proof_errors.append(finding_error)
        if not proof_errors:
            base["evidence_hashes"] = normalized
            return _finish(
                base,
                "verified",
                "verified proof is complete",
                evidence_hashes=normalized,
            )
        return _finish(
            base,
            "detected_unverified",
            "finding exists but proof is incomplete: " + "; ".join(proof_errors),
            validation_errors=proof_errors,
        )

    if record.get("verifier_result") == "reproduced":
        reason = (
            "verifier reported reproduced, but no persisted finding reference exists"
        )
        return _finish(
            base,
            "detected_unverified",
            reason,
            validation_errors=[reason],
        )

    reason = str(
        record.get("reason") or "test executed and did not detect or reproduce the known flaw"
    )
    return _finish(base, "missed", reason)


def _load_records_file(path: str | Path) -> list[dict[str, Any]]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get("records"), list):
        return data["records"]
    raise ValueError("records file must be a JSON list or an object with a 'records' list")


def _tool_health(records: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """Run the W0.2 five-level health check as part of every regression run.

    A registered-but-broken tool must never look like coverage, so each run
    records the exact health level of every tool in scope (W6.4). Failure to
    load the health module is recorded, not silently dropped.
    """
    try:
        from tools import tool_health_check as health
    except Exception as exc:  # noqa: BLE001 - recorded on the run
        return [
            {
                "tool": "tool_health_check",
                "level": 0,
                "level_label": health_label(0),
                "next_requirement": f"health check unavailable: {exc}",
                "detail": "the five-level health check could not be imported",
                "evidence_sha256": None,
            }
        ]
    return health.check_all(records or {})


def health_label(level: int) -> str:
    labels = {
        0: "Not registered",
        1: "Definition registered",
        2: "Dependencies installed",
        3: "Invocation succeeded",
        4: "Result produced",
        5: "Evidence persisted",
    }
    return labels.get(level, "Unknown")


def run_regression(
    target: str,
    *,
    checklist_path: Path | str | None = None,
    records: list[dict[str, Any]] | None = None,
    engagement_id: str | None = None,
    dry_run: bool = False,
    db_path: Path | None = None,
    data_dir: Path | None = None,
    matrix_path: Path | str | None = None,
    health_records: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate records and compute the matrix. Never sends network traffic."""
    target = str(target or "").strip()
    if not target:
        raise ValueError("target is required")
    checklist, resolved_checklist_path = load_checklist(checklist_path)
    contract_identifiers = _contract_identifiers()

    if dry_run:
        run_engagement_id = str(engagement_id or "DRY-RUN")
    else:
        run_engagement_id = run_engagement.ensure_engagement(
            str(engagement_id or ""), target, db_path=db_path
        )
    base_dir = Path(data_dir) if data_dir is not None else run_engagement.data_dir()
    root = base_dir / "evidence" / run_engagement_id
    # Evidence packages written through ArtifactStore live under the
    # engagement's artifacts directory, not the legacy evidence directory.
    artifacts_root = base_dir / "engagements" / run_engagement_id / "artifacts"
    evidence_roots = [root, artifacts_root]

    run_errors: list[str] = []
    by_item: dict[str, dict[str, Any]] = {}
    duplicate_ids: set[str] = set()
    known_ids = {item["id"] for item in checklist["items"]}
    for index, record in enumerate(records or []):
        if not isinstance(record, dict):
            run_errors.append(f"record[{index}] is not an object")
            continue
        item_id = str(record.get("item_id") or "").strip()
        if not item_id:
            run_errors.append(f"record[{index}] has no item_id")
            continue
        if item_id not in known_ids:
            run_errors.append(f"record[{index}] has unknown item_id {item_id!r}")
            continue
        if item_id in by_item:
            duplicate_ids.add(item_id)
            run_errors.append(f"duplicate records for item {item_id}")
            continue
        by_item[item_id] = record

    results = []
    for item in checklist["items"]:
        item_id = item["id"]
        if item_id in duplicate_ids:
            base = _empty_item_result(item, run_engagement_id)
            result = _finish(
                base,
                "not_assessable",
                "duplicate stored records for this item",
                validation_errors=["duplicate records for this item"],
            )
        else:
            result = evaluate_item(
                item,
                by_item.get(item_id),
                engagement_id=run_engagement_id,
                evidence_root=evidence_roots,
                contract_identifiers=contract_identifiers,
            )
        results.append(result)

    status_counts = Counter(result["coverage_status"] for result in results)
    matrix_counts = Counter(result["matrix_outcome"] for result in results)
    counts = {
        "coverage_status": {status: status_counts.get(status, 0) for status in STATUSES},
        "matrix": {
            outcome: matrix_counts.get(outcome, 0) for outcome in MATRIX_OUTCOMES
        },
    }
    generated_at = datetime.now(UTC)
    if not root.exists() and not dry_run and by_item:
        root.mkdir(parents=True, exist_ok=True)
    elif not root.exists():
        # Resolution of relative evidence paths still needs a root value.
        root = root.resolve()

    summary: dict[str, Any] = {
        "programme": PROGRAMME,
        "engagement_id": run_engagement_id,
        "target": target,
        "dry_run": dry_run,
        "generated_at": generated_at.isoformat(),
        "checklist": {
            "path": str(resolved_checklist_path),
            "schema_version": checklist["schema_version"],
            "sha256": _sha256_file(resolved_checklist_path),
        },
        "counts": counts,
        "items": results,
        "run_errors": run_errors,
        "tool_health": _tool_health(health_records),
        "artifact_path": None,
        "artifact_sha256": None,
        "matrix_path": None,
    }

    if not dry_run:
        root.mkdir(parents=True, exist_ok=True)
        artifact_path = root / (
            "regression-matrix-"
            f"{generated_at.strftime('%Y%m%dT%H%M%S%fZ')}.json"
        )
        payload = {
            key: summary[key]
            for key in (
                "programme",
                "engagement_id",
                "target",
                "dry_run",
                "generated_at",
                "checklist",
                "counts",
                "items",
                "run_errors",
                "tool_health",
            )
        }
        artifact_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        summary["artifact_path"] = str(artifact_path)
        summary["artifact_sha256"] = _sha256_file(artifact_path)

    if matrix_path:
        resolved_matrix = Path(matrix_path)
        resolved_matrix.parent.mkdir(parents=True, exist_ok=True)
        resolved_matrix.write_text(render_matrix(summary), encoding="utf-8")
        summary["matrix_path"] = str(resolved_matrix)

    return summary


def render_matrix(summary: dict[str, Any]) -> str:
    """Render the computed matrix in the same vocabulary as the initial matrix."""
    lines = [
        "# Regression Matrix",
        "",
        f"- Programme: `{summary['programme']}`",
        f"- Engagement: `{summary['engagement_id']}`",
        f"- Target: `{summary['target']}`",
        f"- Generated: {summary['generated_at']}",
    ]
    if summary.get("dry_run"):
        lines.append("- Mode: dry run (no engagement, evidence, or artifact written)")
    elif summary.get("artifact_path"):
        lines.append(
            f"- Stored record: `{summary['artifact_path']}` "
            f"(sha256 `{summary['artifact_sha256']}`)"
        )
    lines.extend(
        [
            "",
            "The matrix is computed from stored records only. A missing record is",
            "not a pass. A finding without complete proof is not verified.",
            "",
            "## Outcome vocabulary",
            "",
            "- **Verified** — a persisted finding has a reproduced verification result,",
            "  contract, verifier identity, controls, request/response references, and",
            "  saved evidence hashes that match.",
            "- **Detected (not verified)** — a persisted finding exists, but its proof is",
            "  incomplete or the verifier did not reproduce it.",
            "- **Missed** — the test executed with an allowed scope decision and did not",
            "  detect or reproduce the known flaw.",
            "- **Not assessable / not executed** — missing record, missing binding, denied",
            "  scope, unsupported verification, not-executed test, or inconclusive test.",
            "  The item detail keeps those exact statuses separate.",
            "",
            "## Summary",
            "",
            "| Outcome | Count |",
            "| --- | --- |",
        ]
    )
    for outcome in MATRIX_OUTCOMES:
        lines.append(f"| {outcome} | {summary['counts']['matrix'][outcome]} |")

    health = summary.get("tool_health") or []
    if health:
        lines.extend(
            [
                "",
                "## Tool health",
                "",
                "A registered definition is not availability, and an exit code is not",
                "evidence. A tool below level 4 cannot count as coverage in this run.",
                "",
                "| Tool | Level | Level name | Missing prerequisite or failure |",
                "| --- | --- | --- | --- |",
            ]
        )
        for entry in health:
            requirement = str(entry.get("next_requirement") or "").replace("|", "\\|")
            lines.append(
                f"| `{entry.get('tool')}` | {entry.get('level')} | "
                f"{entry.get('level_label')} | {requirement} |"
            )

    lines.extend(
        [
            "",
            "## Class summary",
            "",
            "| Class | Verified | Detected (not verified) | Missed | Not assessable / not executed |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for class_name in CLASSES:
        class_items = [
            item for item in summary["items"] if item.get("class") == class_name
        ]
        counts = Counter(item["matrix_outcome"] for item in class_items)
        lines.append(
            f"| {class_name} | {counts.get('Verified', 0)} | "
            f"{counts.get('Detected (not verified)', 0)} | "
            f"{counts.get('Missed', 0)} | "
            f"{counts.get('Not assessable / not executed', 0)} |"
        )

    lines.extend(
        [
            "",
            "## Items",
            "",
            "| Item | Class | Group | Outcome | Detail / reason | Required evidence | Coverage objective | Tool execution | Evidence hash | Contract / verifier result |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in summary["items"]:
        evidence = item.get("evidence_hashes") or []
        hash_text = ", ".join(
            str(entry.get("sha256", ""))[:12] + "…"
            for entry in evidence
            if isinstance(entry, dict) and entry.get("sha256")
        )
        contract_text = " / ".join(
            str(value)
            for value in (
                item.get("verification_contract"),
                item.get("verifier_result"),
            )
            if value
        )
        lines.append(
            "| {id} | {cls} | {group} | {outcome} | {reason} | {evidence} | {objective} | {execution} | {hash} | {contract} |".format(
                id=item["item_id"],
                cls=item["class"],
                group=item["group"],
                outcome=item["matrix_outcome"],
                reason=str(item.get("reason") or "").replace("|", "\\|"),
                evidence=", ".join(item.get("required_evidence") or []),
                objective=item.get("coverage_objective") or "—",
                execution=item.get("tool_execution_id") or "—",
                hash=hash_text or "—",
                contract=contract_text or "—",
            )
        )
    if summary.get("run_errors"):
        lines.extend(["", "## Run errors", ""])
        lines.extend(f"- {error}" for error in summary["run_errors"])
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Authorized lab target")
    parser.add_argument("--checklist", help="Path to gap checklist JSON")
    parser.add_argument("--records", help="Stored record JSON file")
    parser.add_argument("--engagement-id", help="Reuse this engagement id")
    parser.add_argument("--matrix", help="Write the computed Markdown matrix here")
    parser.add_argument("--dry-run", action="store_true", help="Validate only; no DB or artifact writes")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of Markdown")
    parser.add_argument(
        "--health-records",
        help="JSON execution records for the five-level tool health check",
    )
    args = parser.parse_args(argv)

    records = _load_records_file(args.records) if args.records else []
    health_records: dict[str, dict[str, Any]] = {}
    if args.health_records:
        from tools import tool_health_check as health

        health_records = health._load_records(args.health_records)
    summary = run_regression(
        args.target,
        checklist_path=args.checklist,
        records=records,
        engagement_id=args.engagement_id,
        dry_run=args.dry_run,
        matrix_path=args.matrix,
        health_records=health_records,
    )
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True, default=str))
    else:
        print(render_matrix(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
