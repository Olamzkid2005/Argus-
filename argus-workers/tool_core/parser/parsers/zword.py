"""Parser for the Zword analysis document (``tools/scripts/zword_shim.py``).

Zword does not report vulnerabilities, so nothing here may look like one. Each
row becomes a ``reverse_engineering_observation`` at the registry's CANDIDATE
confidence tier (2) with severity 0 (informational). That is deliberate: an
observation is a lead for REA to investigate with its existing angr/Ghidra/
radare2/emulation tools, and it needs those or the finding verifier to become a
finding. Keeping the confidence low here is what makes "do not promote
decompiler output into a confirmed vulnerability" a property of the pipeline
rather than a rule someone remembers to follow.

Without this parser the dispatcher's generic fallback would turn every string
in a decompilation into a "finding", which is exactly the noise this avoids.
"""

from __future__ import annotations

import json

from ..types import NormalizedFinding

#: Registry confidence tier for a decompiler observation ("candidate" = 2).
_OBSERVATION_CONFIDENCE = 2
#: Informational severity: an observation is not a vulnerability claim.
_OBSERVATION_SEVERITY = 0

#: Keys of an observation that belong in the finding's evidence payload.
#:
#: Everything an operator needs to re-read the answer is carried across: which
#: binary and which operation produced it, the addresses on both sides of a
#: diff, what changed, which functions reference a string, the class of a
#: change and the original instruction bytes. Dropping these left the finding
#: referencing an evidence record it could not be reconstituted from.
_EVIDENCE_KEYS = (
    "operation",
    "binary_sha256",
    "binary_name",
    # The subject of the observation: a function name, or the string literal a
    # reference row is about. A row without it cannot be looked up again.
    "name",
    "text",
    "address",
    "old_address",
    "new_address",
    # Cross-reference evidence: which call site, in which function, and the
    # instruction bytes that make the edge — without them a reference row says
    # "something references something" and cannot be re-checked.
    "from_function",
    "from_address",
    "to_function",
    "to_address",
    "instruction",
    "changes",
    "extent",
    "size",
    "named_by",
    "bytes",
    "via",
    "call_sites",
    "callers",
    "caller_sites",
    "section",
    "encoding",
    "byte_length",
    "references_total",
    "binary_id",
    "kind",
    "architecture",
    "entry",
    "chars",
    "partial",
    "status",
    "confidence",
    "detail",
    "handoff",
    "retryable",
)


def parse(output: str) -> list[NormalizedFinding]:
    """Turn one Zword shim document into candidate observations."""
    try:
        document = json.loads(output)
    except (json.JSONDecodeError, TypeError):
        return []
    if not isinstance(document, dict):
        return []
    # A failed run carries an error and at most a partial document; it must not
    # be reported as an observation.
    if document.get("success") is False:
        return []
    if document.get("tool") != "zword":
        return []

    observations = document.get("observations")
    if not isinstance(observations, list):
        return []

    provenance = document.get("provenance")
    provenance = provenance if isinstance(provenance, dict) else {}
    zword = provenance.get("zword") if isinstance(provenance.get("zword"), dict) else {}
    engagement_id = provenance.get("engagement_id")
    operation = str(document.get("operation") or provenance.get("operation") or "zword")
    artifact = document.get("artifact") if isinstance(document.get("artifact"), dict) else {}
    evidence_refs = provenance.get("evidence")
    evidence_refs = evidence_refs if isinstance(evidence_refs, list) else []

    findings: list[NormalizedFinding] = []
    for observation in observations:
        if not isinstance(observation, dict):
            continue
        title = str(observation.get("title") or "").strip()
        if not title:
            continue

        evidence: list[dict] = []
        payload = {key: observation[key] for key in _EVIDENCE_KEYS if observation.get(key) is not None}
        payload["type"] = observation.get("type") or operation
        if zword:
            payload["zword_version"] = zword.get("version")
            payload["zword_source_commit"] = zword.get("source_commit")
        if engagement_id:
            payload["engagement_id"] = engagement_id
        if artifact.get("sha256") and "binary_sha256" not in payload:
            payload["binary_sha256"] = artifact.get("sha256")
        evidence.append(payload)

        for ref in evidence_refs:
            if not isinstance(ref, dict) or not ref.get("path"):
                continue
            evidence.append(
                {
                    "type": str(ref.get("type") or "analysis_record"),
                    "path": str(ref.get("path")),
                    "sha256": str(ref.get("sha256") or ""),
                    "size_bytes": ref.get("size_bytes"),
                }
            )

        provenance_note = ""
        if payload.get("handoff"):
            tools = ", ".join(str(t) for t in (payload.get("handoff") or []))
            provenance_note = (
                f" Zword cannot answer this for the sample; hand it to the existing"
                f" REA tools ({tools})."
            )
        elif provenance.get("completed") is False:
            provenance_note = (
                " The run is not a completed analysis (status"
                f" {provenance.get('status') or observation.get('status')!r})."
            )

        description = (
            f"Zword {operation} on {artifact.get('name') or 'the sample'}"
            f" (sha256 {str(artifact.get('sha256') or '')[:16] or 'unknown'})"
            f" produced this candidate observation. It is not a confirmed finding:"
            f" verify it with the existing REA tools before reporting it."
            f"{provenance_note}"
        )

        findings.append(
            NormalizedFinding(
                title=title[:200],
                severity=_OBSERVATION_SEVERITY,
                confidence=_OBSERVATION_CONFIDENCE,
                description=description,
                tool="zword",
                evidence=evidence,
                subtype="reverse_engineering_observation",
            )
        )
    return findings
