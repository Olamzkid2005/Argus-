"""Primary Agent and bounded specialist delegation (plan §4.6).

The Primary Agent handles one subtask. It may call specialists through a typed
interface, but it never receives the delegation store: specialists and the
Primary Agent return structured results, and only the delegation service
persists them. Conflicting specialist findings are surfaced for the
verifier/correlation layer instead of being silently resolved here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agent.delegation.intelligence_context import IntelligencePacket
from agent.delegation.models import DelegationError
from agent.delegation.registry import SpecialistRegistry
from supervision import contract as work_contract

#: Bounded context: the specialist receives at most this much of each input.
MAX_FACTS = 10
MAX_TARGETS = 25
MAX_TOOLS = 40


@dataclass(frozen=True)
class SpecialistRequest:
    """The complete, bounded payload a specialist is allowed to see."""

    role: str
    engagement_id: str
    subtask_id: str
    objective: str
    description: str
    dependencies: tuple[str, ...] = ()
    facts: tuple[dict[str, Any], ...] = ()
    authorized_targets: tuple[str, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    objective_id: str = ""
    work_item_id: str = ""
    owner_agent_id: str = ""
    acceptance_conditions: tuple[dict[str, Any], ...] = ()
    required_outcomes: tuple[dict[str, Any], ...] = ()
    contract_version: str = work_contract.CONTRACT_VERSION
    result_schema: str = work_contract.SPECIALIST_RESULT_SCHEMA
    #: Bounded, classified shared engagement intelligence (P4). It is data the
    #: specialist may read; it is not authority to write anything anywhere.
    intelligence: IntelligencePacket | None = None

    def as_payload(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "engagement_id": self.engagement_id,
            "subtask_id": self.subtask_id,
            "work_item_id": self.work_item_id or self.subtask_id,
            "objective_id": self.objective_id,
            "owner_agent_id": self.owner_agent_id,
            "objective": self.objective,
            "description": self.description,
            "dependencies": list(self.dependencies),
            "facts": [dict(fact) for fact in self.facts],
            "authorized_targets": list(self.authorized_targets),
            "allowed_tools": list(self.allowed_tools),
            "acceptance_conditions": [
                dict(item) if isinstance(item, dict) else {"type": str(item)}
                for item in self.acceptance_conditions
            ],
            "required_outcomes": [dict(item) for item in self.required_outcomes],
            "contract_version": self.contract_version,
            "result_schema": self.result_schema,
            "constraints": {
                "authorized_targets": list(self.authorized_targets),
                "allowed_tools": list(self.allowed_tools),
            },
            "intelligence": (
                self.intelligence.as_dict() if self.intelligence is not None else {}
            ),
            "intelligence_context": (
                self.intelligence.render() if self.intelligence is not None else ""
            ),
        }


@dataclass(frozen=True)
class SpecialistResult:
    """A specialist's structured output; it changes no task or graph state."""

    role: str
    status: str
    summary: str
    findings: tuple[dict[str, Any], ...] = ()
    evidence_refs: tuple[str, ...] = ()
    source_agent: str | None = None
    #: Structured discoveries (endpoints, authentication posture) a specialist
    #: proposes as shared intelligence. Never verification.
    observations: tuple[dict[str, Any], ...] = ()
    engagement_id: str = ""
    objective_id: str = ""
    work_item_id: str = ""
    owner_agent_id: str = ""
    contract_version: str = work_contract.CONTRACT_VERSION
    result_schema: str = work_contract.SPECIALIST_RESULT_SCHEMA
    conclusion: str = "none"
    actions: tuple[dict[str, Any], ...] = ()
    blockers: tuple[dict[str, Any], ...] = ()
    discoveries: tuple[dict[str, Any], ...] = ()
    attempts: tuple[dict[str, Any], ...] = ()
    proposed_next_actions: tuple[dict[str, Any], ...] = ()

    @classmethod
    def from_payload(
        cls,
        role: str,
        payload: Any,
        *,
        context: dict[str, Any] | None = None,
    ) -> SpecialistResult:
        if not isinstance(payload, dict):
            raise DelegationError(
                f"specialist {role!r} returned {type(payload).__name__}, not an object"
            )
        merged = dict(payload)
        ctx = dict(context or {})
        for key in ("engagement_id", "objective_id", "work_item_id", "owner_agent_id"):
            if not merged.get(key) and ctx.get(key):
                merged[key] = ctx[key]
        merged.setdefault("contract_version", work_contract.CONTRACT_VERSION)
        merged.setdefault("result_schema", work_contract.SPECIALIST_RESULT_SCHEMA)
        try:
            validated = work_contract.validate_result(merged, context=ctx)
        except work_contract.ContractViolation as exc:
            raise DelegationError(
                f"specialist {role!r} result violates the work contract: "
                + "; ".join(exc.errors)
            ) from exc
        observations = validated.get("observations") or []
        if not isinstance(observations, (list, tuple)) or any(
            not isinstance(item, dict) for item in observations
        ):
            raise DelegationError(
                f"specialist {role!r} observations must be a list of objects"
            )
        return cls(
            role=role,
            status=str(validated.get("status") or ""),
            summary=str(validated.get("summary") or "").strip(),
            findings=tuple(dict(finding) for finding in validated.get("findings") or []),
            evidence_refs=tuple(
                str(ref) for ref in validated.get("evidence_refs") or []
            ),
            source_agent=validated.get("source_agent") or role,
            observations=tuple(dict(item) for item in observations),
            engagement_id=str(validated.get("engagement_id") or ""),
            objective_id=str(validated.get("objective_id") or ""),
            work_item_id=str(validated.get("work_item_id") or ""),
            owner_agent_id=str(validated.get("owner_agent_id") or ""),
            contract_version=str(validated.get("contract_version") or ""),
            result_schema=str(validated.get("result_schema") or ""),
            conclusion=str(validated.get("conclusion") or "none"),
            actions=tuple(dict(item) for item in validated.get("actions") or []),
            blockers=tuple(dict(item) for item in validated.get("blockers") or []),
            discoveries=tuple(
                dict(item) for item in validated.get("discoveries") or []
            ),
            attempts=tuple(dict(item) for item in validated.get("attempts") or []),
            proposed_next_actions=tuple(
                dict(item) for item in validated.get("proposed_next_actions") or []
            ),
        )

    @property
    def failed(self) -> bool:
        return self.status.lower() in ("failed", "blocked")


@dataclass(frozen=True)
class PrimaryOutcome:
    summary: str
    specialist_results: tuple[SpecialistResult, ...] = ()
    merged_findings: tuple[dict[str, Any], ...] = ()
    observations: tuple[dict[str, Any], ...] = ()
    conflicts: tuple[dict[str, Any], ...] = ()
    provenance: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    engagement_id: str = ""
    objective_id: str = ""
    work_item_id: str = ""
    owner_agent_id: str = ""
    status: str = "completed"
    conclusion: str = "none"
    actions: tuple[dict[str, Any], ...] = ()
    blockers: tuple[dict[str, Any], ...] = ()
    discoveries: tuple[dict[str, Any], ...] = ()
    attempts: tuple[dict[str, Any], ...] = ()
    proposed_next_actions: tuple[dict[str, Any], ...] = ()

    def as_result(self) -> dict[str, Any]:
        """The structured payload the delegation service persists (not the agent)."""
        return {
            "contract_version": work_contract.CONTRACT_VERSION,
            "result_schema": work_contract.SPECIALIST_RESULT_SCHEMA,
            "engagement_id": self.engagement_id,
            "objective_id": self.objective_id,
            "work_item_id": self.work_item_id,
            "owner_agent_id": self.owner_agent_id,
            "status": self.status,
            "conclusion": self.conclusion,
            "summary": self.summary,
            "actions": [dict(action) for action in self.actions],
            "blockers": [dict(blocker) for blocker in self.blockers],
            "findings": [dict(finding) for finding in self.merged_findings],
            "observations": [dict(item) for item in self.observations],
            "discoveries": [dict(item) for item in self.discoveries],
            "attempts": [dict(item) for item in self.attempts],
            "proposed_next_actions": [
                dict(item) for item in self.proposed_next_actions
            ],
            "conflicts": [dict(conflict) for conflict in self.conflicts],
            "provenance": [dict(entry) for entry in self.provenance],
            "specialists": [result.role for result in self.specialist_results],
            "evidence_refs": sorted(
                {
                    ref
                    for result in self.specialist_results
                    for ref in result.evidence_refs
                }
            ),
        }


def _finding_key(finding: dict[str, Any]) -> tuple[str, str]:
    return (
        str(finding.get("asset") or finding.get("target") or finding.get("endpoint") or ""),
        str(finding.get("type") or finding.get("title") or ""),
    )


class PrimaryAgent:
    """Delegates one subtask to capability-matched specialists and merges results."""

    def __init__(
        self,
        registry: SpecialistRegistry,
        *,
        max_facts: int = MAX_FACTS,
        max_targets: int = MAX_TARGETS,
        max_tools: int = MAX_TOOLS,
    ) -> None:
        self._registry = registry
        self.max_facts = max_facts
        self.max_targets = max_targets
        self.max_tools = max_tools

    def handle(
        self,
        subtask: dict[str, Any],
        *,
        capabilities: frozenset[str] | set[str],
        facts: list[dict[str, Any]] | None = None,
        authorized_targets: list[str] | None = None,
        allowed_tools: list[str] | None = None,
        engagement_id: str = "",
        extra: dict[str, Any] | None = None,
        intelligence: IntelligencePacket | None = None,
        objective_id: str = "",
        owner_agent_id: str = "",
    ) -> PrimaryOutcome:
        if intelligence is not None and not isinstance(
            intelligence, IntelligencePacket
        ):
            try:
                intelligence = IntelligencePacket.from_dict(intelligence)
            except Exception as exc:  # fail closed on a malformed packet
                raise DelegationError(
                    f"shared intelligence packet is malformed: {exc}"
                ) from exc
        resolved_engagement = str(
            engagement_id or subtask.get("engagement_id") or ""
        ).strip()
        resolved_objective = str(
            objective_id or subtask.get("objective_id") or ""
        ).strip()
        resolved_owner = str(
            owner_agent_id or subtask.get("owner_agent_id") or ""
        ).strip()
        work_item_id = str(subtask.get("id") or "").strip()
        conditions = list(
            subtask.get("acceptance_conditions")
            or subtask.get("completion_conditions")
            or []
        )
        if not conditions and subtask.get("completion_condition"):
            conditions = [
                {"type": "completion_condition", "description": str(subtask["completion_condition"])}
            ]
        try:
            work_contract.validate_work_item(
                {
                    "work_item_id": work_item_id,
                    "engagement_id": resolved_engagement,
                    "objective_id": resolved_objective,
                    "owner_agent_id": resolved_owner,
                    "role": str(subtask.get("role") or "specialist"),
                    "task_type": str(subtask.get("task_type") or "specialist"),
                    "required_capabilities": sorted(str(cap) for cap in capabilities),
                    "targets": list(authorized_targets or []),
                    "status": "running",
                    "contract_version": str(
                        subtask.get("contract_version") or work_contract.CONTRACT_VERSION
                    ),
                    "result_schema": str(
                        subtask.get("result_schema")
                        or work_contract.SPECIALIST_RESULT_SCHEMA
                    ),
                    "acceptance_conditions": conditions,
                    "question": str(
                        subtask.get("title") or subtask.get("description") or ""
                    ),
                }
            )
        except work_contract.ContractViolation as exc:
            raise DelegationError(
                "specialist dispatch violates the work contract: "
                + "; ".join(exc.errors)
            ) from exc
        specialists = self._registry.specialists_for(capabilities)
        if not specialists:
            raise DelegationError(
                "no registered specialist covers capabilities "
                + ", ".join(sorted(capabilities))
            )

        results: list[SpecialistResult] = []
        for specialist in specialists:
            payload = SpecialistRequest(
                role=specialist.role,
                engagement_id=resolved_engagement,
                subtask_id=work_item_id,
                objective=str(subtask.get("title") or ""),
                description=str(subtask.get("description") or ""),
                dependencies=tuple(
                    str(dep) for dep in (subtask.get("depends_on") or [])
                ),
                facts=tuple((facts or [])[: self.max_facts]),
                authorized_targets=tuple(
                    (authorized_targets or [])[: self.max_targets]
                ),
                allowed_tools=tuple((allowed_tools or [])[: self.max_tools]),
                objective_id=resolved_objective,
                work_item_id=work_item_id,
                owner_agent_id=resolved_owner,
                acceptance_conditions=tuple(
                    dict(item) if isinstance(item, dict) else {"type": str(item)}
                    for item in conditions
                ),
                required_outcomes=tuple(
                    dict(item)
                    for item in (subtask.get("required_outcomes") or [])
                    if isinstance(item, dict)
                ),
                contract_version=work_contract.CONTRACT_VERSION,
                result_schema=work_contract.SPECIALIST_RESULT_SCHEMA,
                intelligence=intelligence,
            ).as_payload()
            # Caller-supplied routing (tool/argv/target) travels inside the
            # bounded payload; the request stays a plain JSON-serializable
            # object with no store, token or credential fields.
            if extra:
                payload.update(
                    {key: value for key, value in extra.items() if key not in payload}
                )
            results.append(
                SpecialistResult.from_payload(
                    specialist.role,
                    specialist.runner.run(payload),
                    context={
                        "engagement_id": resolved_engagement,
                        "objective_id": resolved_objective,
                        "work_item_id": work_item_id,
                        "owner_agent_id": resolved_owner,
                    },
                )
            )

        merged: list[dict[str, Any]] = []
        conflicts: list[dict[str, Any]] = []
        seen: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for result in results:
            for finding in result.findings:
                entry = dict(finding)
                entry["source_agent"] = result.source_agent or result.role
                merged.append(entry)
                seen.setdefault(_finding_key(entry), []).append(entry)

        for key, entries in seen.items():
            verdicts = {
                str(
                    entry.get("severity")
                    or entry.get("status")
                    or entry.get("conclusion")
                    or ""
                )
                for entry in entries
            }
            if len(verdicts) > 1:
                conflicts.append(
                    {
                        "asset": key[0],
                        "type": key[1],
                        "values": sorted(verdicts),
                        "resolution": "requires_verification",
                        "sources": [entry["source_agent"] for entry in entries],
                    }
                )

        provenance = tuple(
            {
                "role": result.role,
                "source_agent": result.source_agent or result.role,
                "status": result.status,
                "findings": len(result.findings),
                "evidence_refs": list(result.evidence_refs),
            }
            for result in results
        )
        observations: list[dict[str, Any]] = []
        seen_observations: set[tuple[str, str]] = set()
        for result in results:
            for observation in result.observations:
                entry = dict(observation)
                entry.setdefault("source", f"specialist:{result.role}")
                key = (
                    str(entry.get("asset_type") or ""),
                    str(entry.get("value") or ""),
                )
                if key in seen_observations or not key[1]:
                    continue
                seen_observations.add(key)
                observations.append(entry)

        actions = tuple(
            dict(action)
            for result in results
            for action in result.actions
        )
        blockers = tuple(
            dict(blocker)
            for result in results
            for blocker in result.blockers
        )
        discoveries = tuple(
            dict(item) for result in results for item in result.discoveries
        )
        attempts = tuple(
            dict(item) for result in results for item in result.attempts
        )
        next_actions = tuple(
            dict(item)
            for result in results
            for item in result.proposed_next_actions
        )
        if any(result.status == "failed" for result in results):
            overall_status = "failed"
        elif any(result.status == "blocked" for result in results):
            overall_status = "blocked"
        else:
            overall_status = "completed"
        if merged:
            conclusion = "finding"
        elif overall_status == "completed":
            conclusion = "no_finding"
        else:
            conclusion = "none"
        summary = " | ".join(result.summary for result in results)
        return PrimaryOutcome(
            summary=summary,
            specialist_results=tuple(results),
            merged_findings=tuple(merged),
            observations=tuple(observations),
            conflicts=tuple(conflicts),
            provenance=provenance,
            engagement_id=resolved_engagement,
            objective_id=resolved_objective,
            work_item_id=work_item_id,
            owner_agent_id=resolved_owner,
            status=overall_status,
            conclusion=conclusion,
            actions=actions,
            blockers=blockers,
            discoveries=discoveries,
            attempts=attempts,
            proposed_next_actions=next_actions,
        )
