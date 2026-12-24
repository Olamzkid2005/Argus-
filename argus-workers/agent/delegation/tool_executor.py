"""Production subtask executor on Argus's real tool layer (plan §4.6).

A subtask carries optional tool routing (``tool`` + ``arguments`` on the
persisted row, validated by :mod:`agent.delegation.generator`). This module is
the executor that runs it for real:

* the call goes through :class:`tools.tool_runner.ToolRunner`, so scope,
  egress-policy and dangerous-payload checks apply exactly as they do for
  every other tool invocation;
* :class:`runtime.governance.Governance` enforces the budget gate before the
  process spawns;
* high-impact tools additionally require an approval record, default-deny.

Refusals (scope, egress, budget, approval) are returned as structured output
with action outcome ``"refused"`` so the denial is visible in the persisted
result instead of masquerading as a tool failure. Only dangerous payloads and
missing tooling fail closed by raising, because neither can produce a result
worth persisting.

Specialist delegation (plan §4.6) routes through :class:`PrimaryAgent` with a
bounded payload: the specialist receives facts, authorized targets and the
allowed tool set — never the delegation store — and its merged findings come
back with source provenance. Conflicting specialist findings are surfaced for
the verifier/correlation layer, never silently resolved here.

Test doubles stay test doubles: nothing in this module fabricates tool output.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Mapping
from typing import Any

from agent.delegation.models import DelegationError
from agent.delegation.primary import PrimaryAgent
from agent.delegation.registry import SpecialistRegistry
from exceptions import SecurityError
from supervision import contract as work_contract

logger = logging.getLogger(__name__)

#: Tools whose traffic is attack-shaped (active exploitation, brute force, or
#: broad network probing). They run only with an explicit approval record;
#: everything else needs no approval but still passes scope/egress/budget.
HIGH_IMPACT_TOOLS = frozenset(
    {
        "sqlmap",
        "nmap",
        "masscan",
        "nikto",
        "wpscan",
        "commix",
        "dalfox",
        "nuclei",
    }
)

#: Action outcomes recorded by this executor. ``refused`` is a terminal,
#: explainable denial — never a tool failure.
REFUSED = "refused"


def _is_refusal_status(status: Any) -> str | None:
    """Map a ToolRunner refusal status to its check name, else None."""
    name = str(status or "")
    if name == "scope_error":
        return "scope"
    return None


def _result_identity(request: Mapping[str, Any] | None, *, role: str = "") -> dict[str, str]:
    data = dict(request or {})
    work_item_id = str(
        data.get("work_item_id") or data.get("subtask_id") or ""
    ).strip()
    owner = str(data.get("owner_agent_id") or "").strip()
    if not owner:
        owner = f"specialist:{role}" if role else "delegation-worker"
    return {
        "engagement_id": str(data.get("engagement_id") or "").strip(),
        "objective_id": str(data.get("objective_id") or "").strip(),
        "work_item_id": work_item_id,
        "owner_agent_id": owner,
    }


def _contract_envelope(
    identity: Mapping[str, str],
    *,
    result_schema: str,
    contract_version: str,
    status: str,
    conclusion: str,
    summary: str,
    actions: list[dict[str, Any]] | None = None,
    blockers: list[dict[str, Any]] | None = None,
    findings: list[dict[str, Any]] | None = None,
    evidence_refs: list[str] | None = None,
    observations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a complete contract-shaped result from a real execution/refusal."""
    action_list = list(actions or [])
    refs = list(evidence_refs or [])
    for action in action_list:
        for ref in action.get("evidence_refs") or []:
            if str(ref) not in refs:
                refs.append(str(ref))
    payload = {
        "contract_version": contract_version or work_contract.CONTRACT_VERSION,
        "result_schema": result_schema or work_contract.WORK_RESULT_SCHEMA,
        **dict(identity),
        "status": status,
        "conclusion": conclusion,
        "summary": summary,
        "actions": action_list,
        "blockers": list(blockers or []),
        "findings": list(findings or []),
        "evidence_refs": refs,
        "observations": list(observations or []),
        "discoveries": [],
        "attempts": [],
        "proposed_next_actions": [],
    }
    try:
        return work_contract.validate_result(payload, context=dict(identity))
    except work_contract.ContractViolation as exc:
        raise DelegationError(
            "executor result violates the work contract: " + "; ".join(exc.errors)
        ) from exc


class ApprovalError(DelegationError):
    """A high-impact tool was requested without a valid approval record."""


#: A lone informational flag carries no target and changes nothing, so even
#: high-impact tools run it without an approval record (version/help probes).
INFORMATIONAL_ARGV = frozenset({"-version", "--version", "-h", "--help", "-v"})


def validate_approval(tool: str, arguments: Mapping[str, Any]) -> dict[str, Any] | None:
    """Return why *tool* must not run, or None when it is approved to proceed.

    Tools outside :data:`HIGH_IMPACT_TOOLS` need no approval record. A
    high-impact tool needs ``arguments["approval"]`` to be an object with a
    non-empty ``by`` field naming who approved the run; the record is echoed
    into the persisted result for audit. A lone informational flag
    (``-version``/``-h`` with no target) needs no approval.
    """
    if tool not in HIGH_IMPACT_TOOLS:
        return None
    argv = (arguments or {}).get("argv") or []
    if len(argv) == 1 and str(argv[0]).strip() in INFORMATIONAL_ARGV:
        return None
    approval = (arguments or {}).get("approval")
    if not isinstance(approval, Mapping) or not str(approval.get("by") or "").strip():
        return {
            "check": "approval",
            "reason": (
                f"tool {tool!r} is high-impact and needs an approval record "
                "(arguments.approval.by); refusing to run without one"
            ),
        }
    return None


def parse_eslint_json(stdout: str) -> list[dict[str, Any]]:
    """Extract findings from real ``eslint --format json`` output."""
    import json as _json

    try:
        documents = _json.loads(str(stdout or ""))
    except (ValueError, TypeError):
        return []
    if not isinstance(documents, list):
        return []
    findings: list[dict[str, Any]] = []
    for document in documents:
        if not isinstance(document, dict):
            continue
        file_path = str(document.get("filePath") or "")
        for message in document.get("messages") or []:
            if not isinstance(message, dict):
                continue
            rule = str(message.get("ruleId") or "lint")
            findings.append(
                {
                    "title": f"eslint:{rule}",
                    "severity": "MEDIUM"
                    if int(message.get("severity") or 1) == 1
                    else "HIGH",
                    "endpoint": file_path,
                    "evidence": {
                        "rule": rule,
                        "message": str(message.get("message") or ""),
                        "line": message.get("line"),
                        "column": message.get("column"),
                        "proof_evidence_refs": [f"eslint:{file_path}"],
                    },
                    "confidence": 0.9,
                    "source_tool": "eslint",
                }
            )
    return findings


def parse_semgrep_json(stdout: str) -> list[dict[str, Any]]:
    """Extract findings from real ``semgrep --json`` output."""
    import json as _json

    try:
        document = _json.loads(str(stdout or ""))
    except (ValueError, TypeError):
        return []
    results = (document or {}).get("results") if isinstance(document, dict) else []
    findings: list[dict[str, Any]] = []
    for item in results or []:
        if not isinstance(item, dict):
            continue
        check = str(item.get("check_id") or "semgrep")
        extra = item.get("extra") or {}
        findings.append(
            {
                "title": f"semgrep:{check.split('.')[-1]}",
                "severity": str(extra.get("severity") or "INFO").upper(),
                "endpoint": str(item.get("path") or ""),
                "evidence": {
                    "check_id": check,
                    "message": str(extra.get("message") or ""),
                    "lines": str(extra.get("lines") or ""),
                    "proof_evidence_refs": [f"semgrep:{item.get('path')}"],
                },
                "confidence": 0.9,
                "source_tool": "semgrep",
            }
        )
    return findings


def extract_tool_findings(
    tool: str, argv: list[str], stdout: str
) -> list[dict[str, Any]]:
    """Parse real tool stdout into finding objects (no fabrication).

    Only machine-readable outputs the tool itself emitted are parsed; anything
    else yields no findings rather than invented ones.
    """
    normalized = [str(part) for part in argv]
    if tool == "eslint" and "--format" in normalized:
        parsed = parse_eslint_json(stdout)
        if parsed:
            return parsed
    if tool == "semgrep" and "--json" in normalized:
        return parse_semgrep_json(stdout)
    # Shim-backed tools (eslint/bandit/... when the native binary is absent)
    # already emit the shared finding envelope as a JSON list. Parse that
    # envelope instead of treating a successful shim run as a clean empty scan.
    import json as _json

    try:
        data = _json.loads(str(stdout or ""))
    except (ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []
    findings = [
        dict(item)
        for item in data
        if isinstance(item, dict)
        and item.get("title")
        and item.get("severity")
    ]
    for item in findings:
        item.setdefault("source_tool", tool)
        item.setdefault("type", "SAST_FINDING")
    return findings


def _asset_observations_from_result(
    tool: str,
    argv: list[str],
    result: Any,
    *,
    source: str,
) -> list[dict[str, Any]]:
    """Structured discoveries a specialist genuinely made during this call.

    Only canonical asset identities leave here: the existing engagement
    observation extractor turns the tool's own targets and output into typed
    records, and only ``endpoint`` records can become graph assets. Nothing is
    inferred, and credentials never travel (the extractor ignores them).
    """
    from agent.engagement_observations import extract_observations

    discovered: list[dict[str, Any]] = []
    seen: set[str] = set()
    try:
        records = extract_observations(
            "",
            tool,
            {"argv": argv},
            success=str(getattr(result, "status", "")) in ("success", "success_empty"),
            summary=str(getattr(result, "stdout", "") or "")[:2000],
            result=getattr(result, "findings", None),
        )
    except Exception as exc:  # discovery is additive; never fail the tool call
        logger.warning("observation extraction failed for %s: %s", tool, exc)
        return discovered
    for record in records:
        if record.kind != "endpoint" or record.value in seen:
            continue
        seen.add(record.value)
        discovered.append(
            {
                "asset_type": "endpoint",
                "value": record.value,
                "source": source,
                "confidence": None,
            }
        )
        if len(discovered) >= 20:
            break
    return discovered


def _stdout_head(text: Any, *, limit: int = 500) -> str:
    lines = str(text or "").strip().splitlines()
    head = lines[0].strip() if lines else ""
    return head[:limit]


class ToolCallSpecialistRunner:
    """A specialist that executes one bounded real tool call (plan §4.6).

    The request payload is bounded by :class:`PrimaryAgent` (facts, authorized
    targets, allowed tools). This runner additionally confines itself to its
    own tool allowlist and to targets inside ``authorized_targets``; anything
    else is a structured refusal, never an exception, so the denial is merged
    into the Primary outcome like any other specialist result.
    """

    def __init__(
        self,
        role: str,
        tools: frozenset[str] | set[str],
        tool_runner_factory: Callable[[], Any],
    ) -> None:
        self._role = role
        self._tools = frozenset(tools)
        self._tool_runner_factory = tool_runner_factory

    def run(self, request: dict[str, Any]) -> dict[str, Any]:
        tool = str(request.get("tool") or "").strip()
        argv = [str(part) for part in (request.get("argv") or [])]
        target = str(request.get("target") or "").strip()
        allowed = set(request.get("allowed_tools") or [])
        authorized = set(request.get("authorized_targets") or [])
        identity = _result_identity(request, role=self._role)
        if tool not in self._tools or (allowed and tool not in allowed):
            summary = f"specialist {self._role}: tool {tool!r} not in allowed set"
            ref = f"specialist:{self._role}:refused:{tool or 'tool'}"
            return {
                **_contract_envelope(
                    identity,
                    result_schema=work_contract.SPECIALIST_RESULT_SCHEMA,
                    contract_version=work_contract.CONTRACT_VERSION,
                    status="blocked",
                    conclusion="none",
                    summary=summary,
                    actions=[
                        {
                            "action_id": f"{identity['work_item_id']}:refused",
                            "tool": tool or "unknown",
                            "outcome": "refused",
                            "evidence_refs": [ref],
                        }
                    ],
                    blockers=[
                        {
                            "code": "scope_denied",
                            "summary": summary,
                            "observed_evidence": summary,
                            "evidence_refs": [ref],
                            "unblock_condition": "Authorize the tool for this work item before dispatch.",
                        }
                    ],
                    evidence_refs=[ref],
                ),
                "source_agent": f"specialist:{self._role}",
            }
        if target and authorized and target not in authorized:
            summary = (
                f"specialist {self._role}: target {target!r} outside "
                "authorized targets"
            )
            ref = f"specialist:{self._role}:refused:target"
            return {
                **_contract_envelope(
                    identity,
                    result_schema=work_contract.SPECIALIST_RESULT_SCHEMA,
                    contract_version=work_contract.CONTRACT_VERSION,
                    status="blocked",
                    conclusion="none",
                    summary=summary,
                    actions=[
                        {
                            "action_id": f"{identity['work_item_id']}:refused",
                            "tool": tool or "unknown",
                            "outcome": "refused",
                            "evidence_refs": [ref],
                        }
                    ],
                    blockers=[
                        {
                            "code": "scope_denied",
                            "summary": summary,
                            "observed_evidence": summary,
                            "evidence_refs": [ref],
                            "unblock_condition": "Add the target to the authorized targets for this work item.",
                        }
                    ],
                    evidence_refs=[ref],
                ),
                "source_agent": f"specialist:{self._role}",
            }
        try:
            result = self._tool_runner_factory().run(tool, argv, timeout=120)
        except SecurityError as exc:
            raise DelegationError(f"specialist {self._role}: {exc}") from exc
        status = str(getattr(result, "status", "exception"))
        findings = list(getattr(result, "findings", None) or [])[:20]
        findings.extend(
            extract_tool_findings(tool, argv, str(getattr(result, "stdout", "") or ""))
        )
        findings = findings[:20]
        for finding in findings:
            if isinstance(finding, dict):
                finding.setdefault("source_agent", f"specialist:{self._role}")
        evidence_ref = f"specialist:{self._role}:{tool}"
        completed = status in ("success", "success_empty")
        action = {
            "action_id": f"{identity['work_item_id'] or self._role}:{tool}",
            "tool": tool,
            "canonical_arguments": {"argv": argv},
            "outcome": "completed" if completed else "failed",
            "evidence_refs": [evidence_ref],
            "result": {"status": status},
        }
        return {
            **_contract_envelope(
                identity,
                result_schema=work_contract.SPECIALIST_RESULT_SCHEMA,
                contract_version=work_contract.CONTRACT_VERSION,
                status="completed" if completed else "failed",
                conclusion=("finding" if findings else "no_finding") if completed else "none",
                summary=f"specialist {self._role}: {tool} -> {status}",
                actions=[action],
                findings=findings,
                evidence_refs=[evidence_ref],
                observations=_asset_observations_from_result(
                    tool, argv, result, source=f"specialist:{self._role}"
                ),
            ),
            "source_agent": f"specialist:{self._role}",
        }


def default_specialist_registry(
    tool_runner_factory: Callable[[], Any],
) -> SpecialistRegistry:
    """Production specialist registry: bounded real-tool specialists."""
    registry = SpecialistRegistry()
    registry.register(
        "static-analyzer",
        {"sast", "scan", "analyze"},
        ToolCallSpecialistRunner(
            "static-analyzer",
            {"semgrep", "bandit", "eslint"},
            tool_runner_factory,
        ),
        description="Bounded local static analysis (semgrep, bandit, eslint).",
    )
    return registry


class RealToolExecutor:
    """Run subtasks through the real tool/approval/budget layer.

    Implements the :class:`~agent.delegation.worker.SubtaskExecutor` protocol
    so it drops into :class:`~agent.delegation.integration.IntentTaskRunner`
    wherever a fake executor was wired before.
    """

    def __init__(
        self,
        *,
        tool_runner_factory: Callable[[], Any] | None = None,
        governance_factory: Callable[[str], Any] | None = None,
        specialist_registry: SpecialistRegistry | None = None,
        connection_string: str | None = None,
        default_timeout: int = 120,
    ) -> None:
        self._tool_runner_factory = tool_runner_factory
        self._governance_factory = governance_factory
        self._specialist_registry = specialist_registry
        self._connection_string = connection_string
        self._default_timeout = default_timeout

    # ----- construction helpers -----

    def _tool_runner(self, engagement_id: str) -> Any:
        if self._tool_runner_factory is not None:
            return self._tool_runner_factory()
        from tools.tool_runner import ToolRunner

        return ToolRunner(
            engagement_id=engagement_id or None,
            connection_string=self._connection_string,
        )

    def _governance(self, engagement_id: str) -> Any | None:
        if self._governance_factory is not None:
            return self._governance_factory(engagement_id)
        try:
            from runtime.governance import Governance

            return Governance(engagement_id)
        except Exception as exc:  # governance must never block tool execution
            logger.warning("governance unavailable for %s: %s", engagement_id, exc)
            return None

    def _registry(self) -> SpecialistRegistry:
        if self._specialist_registry is not None:
            return self._specialist_registry
        return default_specialist_registry(
            lambda: self._tool_runner_factory()
            if self._tool_runner_factory is not None
            else self._tool_runner("<unscoped>")
        )

    # ----- protocol -----

    def execute(self, request: dict[str, Any]) -> Any:
        subtask = request.get("subtask") or {}
        task = request.get("task") or {}
        engagement_id = str(task.get("engagement_id") or "")
        subtask_id = str(subtask.get("id") or "")
        ordinal = subtask.get("ordinal", 0)
        action_id = f"{subtask_id}:{ordinal}"
        tool = str(subtask.get("tool") or "").strip()
        arguments = dict(subtask.get("arguments") or {})
        facts = list(request.get("facts") or [])

        if not tool:
            raise DelegationError(
                f"subtask {subtask_id!r} names no tool: the production executor "
                "runs only subtasks with validated tool routing (fail closed)"
            )
        argv = arguments.get("argv", [])
        if not isinstance(argv, list) or not argv:
            raise DelegationError(
                f"subtask {subtask_id!r} tool {tool!r} has no argv: refusing "
                "to invent tool arguments (fail closed)"
            )

        specialist_spec = arguments.get("specialist")
        if specialist_spec is not None:
            return self._execute_specialist(
                request,
                action_id=action_id,
                tool=tool,
                arguments=arguments,
                specialist_spec=specialist_spec,
                facts=facts,
                engagement_id=engagement_id,
                intelligence=request.get("intelligence"),
            )

        result_context = {
            "engagement_id": engagement_id,
            "objective_id": str(
                subtask.get("objective_id") or task.get("objective_id") or ""
            ),
            "work_item_id": subtask_id,
            "owner_agent_id": str(
                subtask.get("owner_agent_id") or task.get("owner_agent_id") or ""
            ),
            "contract_version": str(
                subtask.get("contract_version")
                or task.get("contract_version")
                or work_contract.CONTRACT_VERSION
            ),
            "result_schema": str(
                subtask.get("result_schema")
                or task.get("result_schema")
                or work_contract.WORK_RESULT_SCHEMA
            ),
        }

        approval_refusal = validate_approval(tool, arguments)
        if approval_refusal is not None:
            return self._refused(
                action_id,
                tool,
                argv,
                approval_refusal,
                facts=facts,
                context=result_context,
            )

        governance = self._governance(engagement_id)
        if governance is not None:
            allowed, reason = governance.check(
                {"tool": tool, "arguments": argv, "cost_usd": 0.0}
            )
            if not allowed:
                return self._refused(
                    action_id,
                    tool,
                    argv,
                    {"check": "budget", "reason": f"budget gate refused: {reason}"},
                    facts=facts,
                    context=result_context,
                )

        try:
            from cache import CacheMode as _CacheMode

            _cache_mode = str(arguments.get("cache_mode", "NORMAL")).upper()
            try:
                cache_mode = _CacheMode[_cache_mode]
            except KeyError:
                cache_mode = _CacheMode.NORMAL
            result = self._tool_runner(engagement_id).run(
                tool,
                [str(part) for part in argv],
                timeout=int(arguments.get("timeout", self._default_timeout) or 0)
                or self._default_timeout,
                cache_mode=cache_mode,
            )
        except SecurityError as exc:
            raise DelegationError(f"tool call blocked (fail closed): {exc}") from exc

        status = str(getattr(result, "status", "exception"))
        error_type = str(getattr(result, "error_type", "") or "")
        if status == "scope_error" or (
            status == "skipped" and "egress" in error_type.lower()
        ):
            check = _is_refusal_status(status) or (
                "egress" if "egress" in error_type.lower() else "scope"
            )
            reason = str(
                getattr(result, "error_message", "") or getattr(result, "stderr", "")
            )
            return self._refused(
                action_id,
                tool,
                argv,
                {"check": check, "reason": reason},
                facts=facts,
                context=result_context,
            )

        outcome = "completed" if status in ("success", "success_empty") else "failed"
        findings = list(getattr(result, "findings", None) or [])[:20]
        findings.extend(
            extract_tool_findings(
                tool,
                [str(part) for part in argv],
                str(getattr(result, "stdout", "") or ""),
            )
        )
        findings = findings[:20]
        evidence = str(getattr(result, "stderr", "") or "") or str(
            getattr(result, "stdout", "") or ""
        )
        action = {
            "action_id": action_id,
            "tool": tool,
            "canonical_arguments": {"argv": [str(part) for part in argv]},
            "outcome": outcome,
            "result": {
                "status": status,
                "exit_code": getattr(result, "exit_code", None),
                "summary": _stdout_head(getattr(result, "stdout", "")),
                "stderr_tail": str(getattr(result, "stderr", "") or "")[-2000:],
            },
            "evidence_refs": [f"tool:{tool}:{action_id}"],
        }
        summary = f"{tool} -> {status}"
        head = _stdout_head(getattr(result, "stdout", ""))
        if head:
            summary = f"{summary}: {head}"
        if findings:
            for finding in findings:
                if isinstance(finding, dict):
                    finding.setdefault("source_tool", tool)
        output = _contract_envelope(
            {
                "engagement_id": result_context["engagement_id"],
                "objective_id": result_context["objective_id"],
                "work_item_id": result_context["work_item_id"],
                "owner_agent_id": result_context["owner_agent_id"],
            },
            result_schema=result_context["result_schema"],
            contract_version=result_context["contract_version"],
            status="completed" if outcome == "completed" else "failed",
            conclusion=(
                ("finding" if findings else "no_finding")
                if outcome == "completed"
                else "none"
            ),
            summary=summary,
            actions=[action],
            findings=findings,
            evidence_refs=[f"tool:{tool}:{action_id}"],
            observations=_asset_observations_from_result(
                tool, [str(part) for part in argv], result, source=f"tool:{tool}"
            ),
        )
        if evidence and outcome == "failed":
            output["evidence_refs"] = [f"tool:{tool}:{action_id}"]
        _ = facts
        return output

    # ----- specialists -----

    def _execute_specialist(
        self,
        request: dict[str, Any],
        *,
        action_id: str,
        tool: str,
        arguments: dict[str, Any],
        specialist_spec: Any,
        facts: list[Any],
        engagement_id: str,
        intelligence: Any | None = None,
    ) -> dict[str, Any]:
        subtask = request.get("subtask") or {}
        if isinstance(specialist_spec, str):
            capabilities = {specialist_spec}
        elif isinstance(specialist_spec, Mapping):
            capabilities = set(specialist_spec.get("capabilities") or [])
            if specialist_spec.get("role"):
                capabilities.add(str(specialist_spec["role"]))
        else:
            capabilities = set()
        if not capabilities:
            raise DelegationError(
                "specialist routing needs capabilities (fail closed): "
                f"got {specialist_spec!r}"
            )
        task = request.get("task") or {}
        agent = PrimaryAgent(self._registry())
        outcome = agent.handle(
            dict(subtask),
            capabilities=frozenset(str(cap) for cap in capabilities),
            facts=[dict(fact) for fact in facts if isinstance(fact, dict)],
            authorized_targets=[
                str(item) for item in (arguments.get("authorized_targets") or [])
            ],
            allowed_tools=[tool],
            engagement_id=engagement_id,
            objective_id=str(
                subtask.get("objective_id") or task.get("objective_id") or ""
            ),
            owner_agent_id=str(
                subtask.get("owner_agent_id") or task.get("owner_agent_id") or ""
            ),
            intelligence=intelligence,
            extra={
                "tool": tool,
                "argv": [str(part) for part in (arguments.get("argv") or [])],
                "target": str(arguments.get("target") or ""),
            },
        )
        merged = outcome.as_result()
        if not merged.get("actions") and merged.get("evidence_refs"):
            merged["actions"] = [
                {
                    "action_id": action_id,
                    "tool": tool,
                    "canonical_arguments": {"specialist": True},
                    "outcome": "completed",
                    "result": {"specialists": merged.get("specialists", [])},
                    "evidence_refs": merged.get("evidence_refs", []),
                }
            ]
        return merged

    # ----- refusals -----

    def _refused(
        self,
        action_id: str,
        tool: str,
        argv: list[Any],
        refusal: dict[str, Any],
        *,
        facts: list[Any] | None = None,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        reason = str(refusal.get("reason") or "refused by policy")
        logger.warning(
            "real tool executor refused %s %s: %s", tool, argv, reason[:200]
        )
        ctx = dict(context or {})
        check = str(refusal.get("check") or "policy")
        ref = f"refusal:{tool}:{action_id}"
        action = {
            "action_id": action_id,
            "tool": tool,
            "canonical_arguments": {"argv": [str(part) for part in argv]},
            "outcome": REFUSED,
            "result": {"check": check, "reason": reason},
            "evidence_refs": [ref],
        }
        blockers: list[dict[str, Any]] = []
        if check in ("scope", "egress"):
            blockers.append(
                {
                    "code": "scope_denied",
                    "summary": f"{check} denied {tool}: {reason[:500]}",
                    "observed_evidence": reason[:2000],
                    "evidence_refs": [ref],
                    "unblock_condition": (
                        "Authorize the target in engagement scope or remove it from the work item."
                    ),
                }
            )
        elif check == "approval":
            blockers.append(
                {
                    "code": "operator_input_required",
                    "summary": f"approval required for high-impact tool {tool}",
                    "observed_evidence": reason[:2000],
                    "evidence_refs": [ref],
                    "unblock_condition": (
                        "Provide arguments.approval from an operator for this tool call."
                    ),
                }
            )
        status = "blocked" if blockers else "failed"
        envelope = _contract_envelope(
            {
                "engagement_id": ctx.get("engagement_id", ""),
                "objective_id": ctx.get("objective_id", ""),
                "work_item_id": ctx.get("work_item_id", ""),
                "owner_agent_id": ctx.get("owner_agent_id", ""),
            },
            result_schema=ctx.get("result_schema") or work_contract.WORK_RESULT_SCHEMA,
            contract_version=ctx.get("contract_version")
            or work_contract.CONTRACT_VERSION,
            status=status,
            conclusion="none",
            summary=f"refused ({check}): {reason[:300]}",
            actions=[action],
            blockers=blockers,
            evidence_refs=[ref],
        )
        envelope["refusal"] = refusal
        return envelope


def tool_runner_factory(
    engagement_id: str, *, connection_string: str | None = None
) -> Any:
    """Build the engagement-scoped ToolRunner the production path uses."""
    from tools.tool_runner import ToolRunner

    return ToolRunner(
        engagement_id=engagement_id or None,
        connection_string=connection_string or os.getenv("DATABASE_URL"),
    )
