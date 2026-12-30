#!/usr/bin/env python3
"""
CLI wrapper for the async finding_verifier module.

Called by the MCP server when the `finding_verifier` tool is invoked.
Routes the request to the appropriate async verifier function and outputs a
strict, versioned JSON result envelope (F-10) for downstream consumption.

Every outcome — including a crash — prints a complete envelope.  The exit code
is 0 only for a genuinely verified finding and 1 otherwise.
"""

import argparse
import asyncio
import json
import os
import sys
import time

# Ensure the parent directory is on the path so tools/ can be imported
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from tools.verification.result_contract import build_result, failure_result


async def _run_verification(
    finding_type: str,
    target: str,
    endpoint: str,
    payload: str,
    engagement_id: str,
    finding_id: str = "",
) -> dict:
    """Run the appropriate finding verifier and return its raw result."""
    from tools.finding_verifier import verify_open_redirect, verify_sqli, verify_xss

    start = time.time()

    if finding_type in ("sqli", "sql-injection", "sql_injection"):
        result = await verify_sqli(endpoint, payload, engagement_id=engagement_id)
    elif finding_type in ("xss", "cross-site-scripting"):
        result = await verify_xss(endpoint, payload, engagement_id=engagement_id)
    elif finding_type in ("open_redirect", "open-redirect"):
        result = await verify_open_redirect(endpoint, engagement_id=engagement_id)
    else:
        result = {
            "verified": None,
            "confidence": "unknown",
            "reason": f"No verifier for finding type: {finding_type}",
            "inconclusive": True,
        }

    duration_ms = int((time.time() - start) * 1000)
    result = dict(result or {})
    result["duration_ms"] = duration_ms
    result["engagement_id"] = engagement_id
    result["finding_id"] = finding_id
    return result


def _envelope(args: argparse.Namespace, raw: dict) -> dict:
    verifier = str(raw.get("verifier") or f"finding_verifier:{args.finding_type}")
    return build_result(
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
            "execution_failed"
            if raw.get("error") and raw.get("verified") is not True
            else None
        ),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run finding verification")
    parser.add_argument("--target", required=True, help="Target URL")
    parser.add_argument("--finding-type", required=True, help="Finding type (sqli, xss, open_redirect)")
    parser.add_argument("--payload", default="", help="Payload from original finding")
    parser.add_argument("--endpoint", default="", help="Specific endpoint URL")
    parser.add_argument("--engagement-id", default="", help="Engagement ID")
    parser.add_argument("--finding-id", default="", help="Finding ID")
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

    print(json.dumps(output))
    sys.exit(0 if output.get("state") == "verified" else 1)


if __name__ == "__main__":
    main()
