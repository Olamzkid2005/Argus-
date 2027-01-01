#!/usr/bin/env python3
"""
CLI wrapper for the async finding_verifier module.

Called by the MCP server and the native tool runner when the
`finding_verifier` tool is invoked. The wrapper is an adapter over the one
canonical verification lifecycle (`tools.finding_verifier.verify_finding`):
it validates the request, runs the contract-driven reproduction and persists
the outcome through the same path as every other verifier entry point. It
never calls the legacy per-type wrappers directly, because those used to
return a verdict that was never saved to `verification_results`.

Every outcome — including a crash — prints a complete strict envelope (F-10).
The exit code is 0 only for a genuinely verified, durably persisted finding
verification and 1 otherwise.

Usage:
    python3 tools/scripts/run_finding_verifier.py \\
        --target https://example.com \\
        --finding-type xss \\
        --payload '<script>alert(1)</script>' \\
        --endpoint https://example.com/search \\
        --engagement-id eng-001 \\
        --finding-id f-001
"""

import argparse
import asyncio
import json
import os
import sys
import time
from urllib.parse import urlparse

# Ensure the parent directory is on the path so tools/ can be imported
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from tools.verification.contracts import resolve_contract  # noqa: E402
from tools.verification.proof_status import ProofStatus  # noqa: E402
from tools.verification.result_contract import build_result, failure_result  # noqa: E402

#: Legacy spelling kept for callers that still send it; the catalogue has no
#: such alias.
_LEGACY_ALIASES = {"cross-site-scripting": "xss"}


def _normalise_type(value: str) -> str:
    return (value or "").strip().lower().replace(" ", "-").replace("_", "-")


def _canonical_finding_type(raw: str) -> str:
    """Resolve *raw* through the shared contract catalogue.

    Returns a spelling that resolves back to the same contract, so every
    catalogue alias (lfi, jwt, csrf, and so on) is accepted without a local
    alias table.
    """
    text = str(raw or "").strip()
    if not text:
        return ""
    contract = resolve_contract(text, implementation="python")
    if contract is None:
        contract = resolve_contract(text, implementation="typescript")
    if contract is None:
        return _LEGACY_ALIASES.get(_normalise_type(text), "")
    for alias in (*contract.aliases, contract.category):
        spelling = _normalise_type(alias)
        if not spelling:
            continue
        if resolve_contract(spelling, implementation="python") == contract:
            return spelling
        if resolve_contract(spelling, implementation="typescript") == contract:
            return spelling
    return _normalise_type(text)


def _valid_http_endpoint(endpoint: str) -> bool:
    """Shape check only: a verification request must name an HTTP(S) endpoint."""
    parsed = urlparse(str(endpoint or "").strip())
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _failure_payload(reason: str, *, state: str = "execution_failed") -> dict:
    """Wrapper failure is not a negative verdict; it returns no proof claim."""
    return {
        "verified": None,
        "state": state,
        "confidence": "low",
        "reason": reason,
        "proof_status": ProofStatus.UNSUPPORTED.value,
        "completed": False,
        "blocked": False,
        "inconclusive": False,
        "persisted": False,
        "verification_result_id": "",
    }


async def _run_verification(
    finding_type: str,
    target: str,
    endpoint: str,
    payload: str,
    engagement_id: str,
    finding_id: str = "",
) -> dict:
    """Run one verification through the canonical lifecycle and return its verdict."""
    from tools.finding_verifier import verify_finding

    start = time.time()
    canonical = _canonical_finding_type(finding_type)
    if not canonical:
        return _failure_payload(f"No verifier for finding type: {finding_type}")
    destination = str(endpoint or target or "").strip()
    if not _valid_http_endpoint(destination):
        return _failure_payload(
            f"Invalid or missing HTTP(S) endpoint: {destination or '<empty>'}",
            state="malformed",
        )

    finding: dict = {
        "type": canonical,
        "endpoint": destination,
        "target": str(target or "").strip(),
        "engagement_id": str(engagement_id or "").strip(),
        "payload": payload,
        "evidence": {"payload": payload} if payload else {},
    }
    if finding_id:
        finding["id"] = finding_id

    # Only an engagement + finding identity can produce an authoritative,
    # persisted verification. Without both identities the call is a diagnostic
    # reproduction: it must not create a dangling verification row that a
    # completion gate or SPEC learner could mistake for proof.
    persist_engagement = (
        str(engagement_id or "").strip() if str(finding_id or "").strip() else ""
    )
    result = await verify_finding(
        finding, engagement_id=str(persist_engagement or "").strip()
    )
    verification = dict(result.get("verification") or {})
    verification.setdefault("endpoint", destination)
    verification["finding_type"] = canonical
    verification["engagement_id"] = str(engagement_id or "").strip()
    if finding_id:
        verification["finding_id"] = finding_id
    verification.setdefault("persisted", bool(verification.get("verification_result_id")))
    verification["duration_ms"] = int((time.time() - start) * 1000)
    return verification


def _envelope(args: argparse.Namespace, raw: dict) -> dict:
    verifier = str(raw.get("verifier") or f"finding_verifier:{args.finding_type}")
    identity_complete = bool(
        str(args.engagement_id or "").strip()
        and str(args.finding_id or "").strip()
    )
    result_id = str(raw.get("verification_result_id") or "").strip()
    persisted = bool(raw.get("persisted") or result_id)
    output = build_result(
        verified=raw.get("verified"),
        confidence=raw.get("confidence", "low"),
        reason=raw.get("reason", ""),
        duration_ms=raw.get("duration_ms", 0),
        data=raw,
        finding_id=args.finding_id,
        engagement_id=args.engagement_id,
        verifier=verifier,
        verifier_version=str(raw.get("verifier_version") or "1"),
        evidence_refs=raw.get("evidence_refs") or [],
        error=str(raw.get("error") or ""),
        state=(
            raw.get("state")
            or (
                "execution_failed"
                if raw.get("error") and raw.get("verified") is not True
                else None
            )
        ),
        persisted=persisted,
        verification_result_id=result_id,
        authoritative=bool(identity_complete and persisted and result_id),
        diagnostic=not identity_complete,
        proof_status=str(raw.get("proof_status") or ""),
    )
    if raw.get("persistence_error"):
        output["persistence_error"] = str(raw.get("persistence_error"))
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description="Run finding verification")
    parser.add_argument("--target", required=True, help="Target URL")
    parser.add_argument(
        "--finding-type",
        required=True,
        help="Finding type or contract alias resolved through the contract catalogue",
    )
    parser.add_argument("--payload", default="", help="Payload from original finding")
    parser.add_argument("--endpoint", default="", help="Specific endpoint URL")
    parser.add_argument(
        "--engagement-id",
        default="",
        help="Engagement ID that owns and authorizes the verification",
    )
    parser.add_argument(
        "--finding-id",
        default="",
        help="Finding ID this verification result is bound to",
    )
    args = parser.parse_args()

    # Normalize endpoint: if not provided, use target
    endpoint = args.endpoint or args.target

    try:
        raw = asyncio.run(
            _run_verification(
                finding_type=args.finding_type,
                target=args.target,
                endpoint=endpoint,
                payload=args.payload,
                engagement_id=args.engagement_id,
                finding_id=args.finding_id,
            )
        )
        output = _envelope(args, raw)
    except Exception as exc:  # noqa: BLE001 - every failure must produce JSON
        output = failure_result(
            f"{type(exc).__name__}: {exc}",
            finding_id=args.finding_id,
            engagement_id=args.engagement_id,
            verifier=f"finding_verifier:{args.finding_type}",
            verifier_version="1",
        )
        output["persisted"] = False
        output["verification_result_id"] = ""
        output["authoritative"] = False
        output["diagnostic"] = not bool(
            str(args.engagement_id or "").strip()
            and str(args.finding_id or "").strip()
        )
        output["success"] = False

    verified = output.get("verified") is True
    persisted = output.get("persisted") is True
    authoritative = output.get("authoritative") is True
    # Authoritative verification requires both identities and a durable
    # persisted verification row. A diagnostic reproduction without them is
    # labelled non-authoritative and can never exit successfully.
    output["success"] = bool(verified and authoritative and persisted)
    persistence_error = str(output.get("persistence_error") or "")
    if persistence_error:
        output["persistence_error"] = persistence_error
    elif verified and output.get("diagnostic") is not True and not persisted:
        output["persistence_error"] = "verification result was not persisted"
    print(json.dumps(output))
    sys.exit(0 if output.get("success") else 1)


if __name__ == "__main__":
    main()
