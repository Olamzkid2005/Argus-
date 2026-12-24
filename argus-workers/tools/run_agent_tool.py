#!/usr/bin/env python3
"""
Run an agent-internal tool by name via subprocess interface.

Called by the MCP server when a tool with `command: run_agent_tool` is invoked.
Dynamically imports the tool class and calls execute() with the given arguments.

Usage:
    python3 tools/run_agent_tool.py <tool_name> --target <url> [--param value ...]
"""

import argparse
import importlib
import json
import logging
import os
import sys
import time

logger = logging.getLogger(__name__)

# Ensure the parent directory is on the path so tools/ can be imported
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


_RUNNER_SCRIPT = "argus-workers/tools/run_agent_tool.py"


def _registry_agent_tools() -> frozenset[str]:
    """Agent-internal tool names from the canonical declarative registry.

    A tool runs through this launcher when the registry (generated from
    ``tools/definitions/*.yaml``) invokes it via this script with the tool
    name as the next argument. Deriving the set here keeps this allowlist
    from drifting out of sync with the YAML source of truth.
    """
    from tool_definitions import TOOLS

    names: set[str] = set()
    for name, tool in TOOLS.items():
        args = list(getattr(tool, "default_args", None) or [])
        if _RUNNER_SCRIPT in args:
            idx = args.index(_RUNNER_SCRIPT)
            if idx + 1 < len(args) and args[idx + 1] == name:
                names.add(name)
    return frozenset(names)


#: Standalone fallback when the registry cannot be imported (e.g. the script
#: is copied outside the worker tree). Must mirror ``_registry_agent_tools()``
#: — ``test_static_allowlist_matches_registry`` enforces this in CI.
_STATIC_ALLOWED_TOOLS = frozenset({
    "ai_vuln_scanner",
    "assessment_orchestrator",
    "attack_path_generator",
    "attack_surface_mapper",
    "browser_security_operator",
    "cloud_metadata_probe",
    "engagement_analytics_engine",
    "evidence_intelligence_engine",
    "executive_report_generator",
    "finding_correlation_engine",
    "http_request",
    "infrastructure_security_analyzer",
    "login",
    "register",
    "secure_code_intelligence_engine",
    "threat_intelligence_aggregator",
    "verification_agent",
    "vulnerability_knowledge_engine",
    "web_scanner",
    "workflow_intelligence_engine",
})


def _load_allowed_tools() -> frozenset[str]:
    try:
        derived = _registry_agent_tools()
    except Exception as exc:  # registry unavailable — stay runnable
        logger.warning("registry unavailable (%s); using static tool allowlist", exc)
        return _STATIC_ALLOWED_TOOLS
    if not derived:
        logger.warning("registry yielded no agent tools; using static tool allowlist")
        return _STATIC_ALLOWED_TOOLS
    return derived


ALLOWED_TOOLS = _load_allowed_tools()


def resolve_tool_class(tool_name: str):
    """Dynamically import the tool module and find the AbstractTool subclass."""
    if tool_name not in ALLOWED_TOOLS:
        raise ValueError(
            f"Tool {tool_name!r} is not in the allowed tools list"
        )
    module = importlib.import_module(f"tools.{tool_name}")

    from tool_core.base import AbstractTool

    for attr_name in dir(module):
        attr = getattr(module, attr_name)
        if (
            isinstance(attr, type)
            and issubclass(attr, AbstractTool)
            and attr is not AbstractTool
        ):
            return attr

    raise ValueError(f"No AbstractTool subclass found in tools.{tool_name}")


MAX_VERIFICATION_FINDINGS = 50
MAX_VERIFICATION_INPUT_BYTES = 256 * 1024
_VERIFICATION_FIELDS = (
    "id",
    "type",
    "severity",
    "endpoint",
    "url",
    "confidence",
    "evidence",
    "verification",
    "verification_status",
    "proof_status",
    "proof_evidence_refs",
    "proof_control_refs",
    "goal_node_id",
    "proves_goal_ids",
    "source_tool",
)


def _normalize_verification_input(payload):
    """Validate the findings a verification run may inspect.

    Rejects anything that is not a bounded list of finding objects and keeps
    only the fields the verification pipeline reads. Raises ``ValueError`` with
    a reason instead of silently verifying nothing.
    """
    if not isinstance(payload, list):
        raise ValueError("findings must be a JSON array")
    if len(payload) > MAX_VERIFICATION_FINDINGS:
        raise ValueError(
            f"{len(payload)} findings exceed the {MAX_VERIFICATION_FINDINGS}-finding cap"
        )
    normalized = []
    for index, item in enumerate(payload):
        if not isinstance(item, dict):
            raise ValueError(f"finding {index} is not an object")
        # Findings from scanners often carry `title`/`category` instead of the
        # canonical `type`; map those before validating so the verifier does
        # not silently receive an empty list (it used to just log and verify
        # nothing).
        if not str(item.get("type") or "").strip():
            fallback = (
                item.get("category")
                or item.get("vulnerability_type")
                or item.get("subtype")
                or item.get("kind")
                or item.get("title")
            )
            if isinstance(fallback, str) and fallback.strip():
                item = {**item, "type": fallback.strip()}
        if not str(item.get("type") or "").strip():
            raise ValueError(f"finding {index} has no type")
        if not str(item.get("endpoint") or item.get("url") or "").strip():
            raise ValueError(f"finding {index} has no endpoint")
        if not str(item.get("severity") or "").strip():
            raise ValueError(f"finding {index} has no severity")
        normalized.append({key: item[key] for key in _VERIFICATION_FIELDS if key in item})
    if len(json.dumps(normalized)) > MAX_VERIFICATION_INPUT_BYTES:
        raise ValueError("findings payload is too large")
    return normalized


def _findings_already_attached(findings) -> bool:
    """True when the findings already point at an evidence file.

    Delegate tools run through ``delegate_shim.py``, which writes the evidence
    file and sets ``evidence_file`` on every finding before printing. Attaching
    such a run a second time would create a second evidence file for the same
    findings.
    """
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        evidence = finding.get("evidence")
        if isinstance(evidence, dict) and str(evidence.get("evidence_file") or "").strip():
            return True
    return False


def _attach_to_engagement(
    engagement_id,
    tool_name,
    target,
    findings,
    hypotheses=None,
    *,
    outcome_class=None,
    error=None,
):
    """Record this run and its findings under the engagement, if there is one.

    Native tool classes (``assessment_orchestrator``, ``verification_agent`` …)
    returned their findings to the caller and nothing else: no row in the
    engagement's store and no evidence file. When the caller supplied an
    engagement id, the same single writer the delegate shim uses is called here
    so the run is recorded once.

    Persistence failure must not turn a completed scan into a failed tool, so
    it is reported on stderr and in the output and the findings are still
    printed; it is never swallowed.
    """
    engagement_id = str(engagement_id or "").strip()
    if not engagement_id:
        return None
    if findings and _findings_already_attached(findings):
        return None
    try:
        from tools import run_engagement

        attached = run_engagement.attach_run(
            engagement_id,
            tool_name,
            target,
            findings or [],
            hypotheses=hypotheses,
            outcome_class=outcome_class,
            error=error,
        )
    except Exception as exc:  # noqa: BLE001 - the tool result is still valid
        print(
            f"run_agent_tool: could not attach the run to engagement "
            f"{engagement_id}: {exc}",
            file=sys.stderr,
        )
        logger.warning(
            "could not attach the run to engagement %s: %s", engagement_id, exc
        )
        return {"engagement_id": engagement_id, "error": str(exc)}
    print(
        f"run_agent_tool: attached {attached['findings']} finding(s) to "
        f"engagement {engagement_id} ({attached['evidence_file']})",
        file=sys.stderr,
    )
    return attached


def main():
    parser = argparse.ArgumentParser(description="Run an agent-internal tool")
    parser.add_argument("tool_name", help="Name of the tool to run")
    parser.add_argument("--target", required=True, help="Target URL or scope")
    parser.add_argument(
        "--engagement-id",
        default=os.environ.get("ARGUS_ENGAGEMENT_ID", ""),
        help="Engagement ID (default: ARGUS_ENGAGEMENT_ID)",
    )
    parser.add_argument(
        "--extra",
        default="{}",
        help='JSON-encoded extra parameters (e.g. \'{"tech_stack":["apache"]}\')',
    )
    parser.add_argument(
        "--goal-node-id",
        default="",
        help="Goal the claimed intent serves; stamped on every finding produced",
    )
    parser.add_argument(
        "--intent-node-id",
        default="",
        help="Intent this run works; stamped on every finding produced",
    )
    parser.add_argument(
        "--findings",
        default="",
        help=(
            "JSON array of findings to verify (or @path). The trusted caller "
            "supplies this from the engagement's own findings; it is data, "
            "never a tool choice."
        ),
    )
    parser.add_argument(
        "--method",
        default="",
        help="Optional HTTP method for the http_request probe",
    )
    parser.add_argument(
        "--headers",
        default="",
        help='Optional JSON object of request headers for the http_request probe',
    )
    parser.add_argument(
        "--body",
        default="",
        help="Optional request body for an approved http_request operation",
    )
    args = parser.parse_args()

    engagement_id = str(args.engagement_id or "").strip()
    if not engagement_id:
        message = (
            f"run_agent_tool: refusing to run '{args.tool_name}' without an engagement id. "
            "Start an assessment with /assess, /recon, or /blitz, or pass --engagement-id "
            "(or set ARGUS_ENGAGEMENT_ID)."
        )
        print(message, file=sys.stderr)
        print(
            json.dumps(
                {
                    "success": False,
                    "data": "",
                    "findings": [],
                    "findings_count": 0,
                    "engagement_attachment": None,
                    "error": message,
                }
            )
        )
        sys.exit(2)

    extra = json.loads(args.extra)
    for _flag_name in ("method", "headers", "body"):
        _flag_value = getattr(args, _flag_name, "")
        if _flag_value and _flag_name not in extra:
            extra[_flag_name] = _flag_value
    start = time.time()

    from tool_core.base import ToolContext

    # Attribution may arrive as a flag (the MCP server forwards it from the
    # intent package) or inside --extra. Flags win.
    goal_node_id = args.goal_node_id or str(extra.get("goal_node_id") or "")
    intent_node_id = args.intent_node_id or str(extra.get("intent_node_id") or "")

    # The scope is the engagement's authorization boundary, never the target
    # itself and never an LLM-supplied argument: ``extra`` is JSON the model
    # composes, so reading ``extra.scope`` here let the LLM self-authorize by
    # naming its own scope. Authorization comes only from the trusted
    # engagement context (the engagement record / published run scope the
    # ToolRunner consults) — this launcher carries none, so the context stays
    # unscoped and downstream guards fail closed (or fall back to
    # ARGUS_ALLOW_UNSCOPED / the published run scope) instead of trusting the
    # model. ``extra`` keys that resemble an authorization boundary are dropped
    # entirely, including the ``_<key>`` mirror below.
    ctx = ToolContext(
        target=args.target,
        engagement_id=engagement_id,
        goal_node_id=goal_node_id,
        intent_node_id=intent_node_id,
        tech_stack=extra.get("tech_stack", []),
        authorized_scope="",
        timeout=extra.get("timeout", 300),
        rate_limit=extra.get("rate_limit", 0),
        aggressiveness=extra.get("aggressiveness", "moderate"),
        emit_finding=None,
        trace_id=extra.get("trace_id", ""),
        dual_auth=None,
    )

    # Set extra context attributes that tools may expect (e.g. _correlation_input, _orchestrator_start_phase)
    # Authorization-boundary keys are never mirrored: a tool reading
    # ``ctx._scope`` would otherwise inherit the same self-authorization.
    _SCOPE_LIKE_KEYS = {
        "scope",
        "authorized_scope",
        "allowed_targets",
        "blocked_targets",
        "scope_mode",
        "authorization",
    }
    for key, value in extra.items():
        if key in _SCOPE_LIKE_KEYS:
            logger.warning("ignoring untrusted scope key %r from tool extra params", key)
            continue
        setattr(ctx, f"_{key}", value)

    # The checkout a repo scan used is runtime context, not an authorization
    # boundary: it lets a source finding be traced and its history read after
    # the scan process is gone. It is only honoured for a real directory.
    _repo_path = str(extra.get("repo_path") or "")
    if _repo_path and os.path.isdir(_repo_path):
        ctx._repo_path = _repo_path
    _history_mode = str(extra.get("history_mode") or "")
    if _history_mode:
        ctx._history_mode = _history_mode

    # The verification input contract (D2). ``tools/verification_agent.py``
    # verifies accumulated findings, so the invocation has to carry them: the
    # tool used to read ``ctx._verification_input`` and nothing ever set it,
    # which made every production run return SUCCESS_EMPTY.
    #
    # The payload is data supplied by the worker that owns the engagement (the
    # orchestrator's own findings, or an operator file). It is validated here —
    # a list of finding objects, bounded in count and size — and it can never
    # widen scope or choose a tool. Only shaped fields are forwarded.
    _raw_findings = args.findings or extra.get("findings") or ""
    if _raw_findings:
        try:
            if isinstance(_raw_findings, str):
                if _raw_findings.startswith("@"):
                    with open(_raw_findings[1:], encoding="utf-8") as _fh:
                        _raw_findings = _fh.read()
                _raw_findings = json.loads(_raw_findings)
            ctx._verification_input = _normalize_verification_input(_raw_findings)
        except (OSError, ValueError, TypeError) as exc:
            logger.warning("verification input rejected: %s", exc)
            ctx._verification_input = []

    tool_class = resolve_tool_class(args.tool_name)
    tool_instance = tool_class()
    try:
        result = tool_instance.execute(ctx)
    except Exception as exc:
        _attach_to_engagement(
            engagement_id,
            args.tool_name,
            args.target,
            [],
            outcome_class="EXECUTION_FAILED",
            error=str(exc),
        )
        raise
    duration_ms = int((time.time() - start) * 1000)

    # A production verification process must not be able to confirm through a
    # mocked client or an internal-target opt-in. Tests set the environment
    # variable; a real deployment never does, so anything else is refused here
    # even if a caller handed the tool a test client or an internal opt-in.
    from tools.verification.reproduction_engine import is_test_environment

    _test_env = is_test_environment()
    _injected_client = getattr(ctx, "_http_client", None) is not None
    _allow_internal = bool(getattr(ctx, "_allow_internal", False))
    if not _test_env and (_injected_client or _allow_internal):
        logger.error(
            "verification ran with %s outside a test environment; "
            "refusing to report any confirmation",
            "an injected HTTP client" if _injected_client else "internal targets enabled",
        )
        for finding in result.findings:
            evidence = finding.get("evidence")
            if isinstance(evidence, dict):
                evidence["real_http"] = False
            if str(finding.get("status") or "").upper() in ("CONFIRMED", "VERIFIED"):
                finding["status"] = "PENDING"
                finding["verification_status"] = "PENDING"
                finding["verification_reason"] = (
                    "verification did not use a real authorized client"
                )

    # Stamp the worker's goal on the findings, including those a tool built
    # without a FindingBuilder (the verifier's own promotion keeps an explicit
    # attribution and is therefore never overwritten).
    from tool_core.goal_attribution import stamp_goal_attribution

    stamp_goal_attribution(
        result.findings, goal_node_id=goal_node_id, intent_node_id=intent_node_id
    )

    outcome_override = None
    if not result.findings:
        status = getattr(result, "status", None)
        status_name = str(getattr(status, "name", "") or status or "").strip().upper()
        if status_name in {
            "NOT_INSTALLED",
            "IMPORT_ERROR",
            "SANDBOX_ERROR",
            "EXCEPTION",
            "TIMEOUT",
            "NONZERO_EXIT",
            "SCOPE_ERROR",
        }:
            outcome_override = "EXECUTION_FAILED"
        elif status_name == "SKIPPED":
            outcome_override = "INCONCLUSIVE"

    attachment = _attach_to_engagement(
        engagement_id,
        args.tool_name,
        args.target,
        result.findings,
        hypotheses=getattr(result, "hypotheses", None),
        outcome_class=outcome_override,
        error=(
            getattr(result, "error_message", None) or None
            if outcome_override == "EXECUTION_FAILED"
            else None
        ),
    )

    # ── Strict SPEC learning for verified free-form runs ──
    # Free-form tool calls never pass through the ReAct loop or the
    # deterministic phase executor, so a verified finding here had no path to
    # SPEC. The same stricter rule applies: only a canonical reproduced proof
    # attributed to this exact tool, with an authoritative tenant. A clean or
    # unverified tool run writes nothing.
    try:
        from spec.deterministic import (
            record_deterministic_step,
            submit_deterministic_outcome,
        )

        _objective = str(
            extra.get("objective")
            or extra.get("phase")
            or os.getenv("ARGUS_SPEC_OBJECTIVE")
            or ""
        ).strip()
        if not _objective:
            _objective = (
                "verification"
                if args.tool_name == "verification_agent"
                else str(args.tool_name or "assessment")
            )
        if result.findings:
            record_deterministic_step(
                engagement_id,
                _objective,
                args.tool_name,
                {"target": args.target},
                result.findings,
                str(result.output or ""),
            )
            submit_deterministic_outcome(
                engagement_id,
                _objective,
                args.tool_name,
                result.findings,
                str(result.output or ""),
                str(extra.get("capability") or "").strip(),
            )
    except Exception as exc:  # noqa: BLE001 - learning is off the critical path
        logger.debug("free-form SPEC learning failed: %s", exc)

    output = {
        "success": result.status.is_ok,
        "data": result.output,
        "findings": result.findings,
        "findings_count": result.findings_count,
        "goal_node_id": goal_node_id,
        "intent_node_id": intent_node_id,
        "signal_quality": getattr(result, "signal_quality", "PROBABLE"),
        "duration_ms": duration_ms,
        "engagement_attachment": attachment,
        "error": result.error_message or "",
    }
    print(json.dumps(output))
    sys.exit(0 if result.status.is_ok else 1)


if __name__ == "__main__":
    main()
