"""Strict bootstrap/reason/explore result contracts (C-01…C-22).

Every worker result is parsed here before the dispatcher writes anything. The
parsers reject unknown keys, wrong primitive types, empty descriptions, missing
fields, invalid fact references and conflicting result forms. The singular
``intent`` alias is accepted only behind an explicit compatibility switch.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1
DEFAULT_MAX_INTENTS = 5


class ProtocolError(ValueError):
    """A protocol/contract violation; no durable state may change."""


class WorkerTransportError(ProtocolError):
    """The worker transport failed (broken channel, malformed/truncated reply)."""

    def __init__(
        self, message: str, *, stderr: str = "", exit_code: int | None = None
    ) -> None:
        super().__init__(message)
        self.stderr = stderr
        self.exit_code = exit_code


class WorkerCrashedError(WorkerTransportError):
    """The worker process exited before it could answer the request."""


class WorkerTimeoutError(TimeoutError):
    """The worker did not answer before the request timeout."""

    def __init__(self, message: str, *, stderr: str = "") -> None:
        super().__init__(message)
        self.stderr = stderr


class ResultRejected(ProtocolError):
    """The worker explicitly returned ``accepted=false``."""


class TodoContractProtocolError(ProtocolError):
    """A create delta failed the todo contract; carries audit-safe errors."""

    def __init__(
        self,
        message: str,
        *,
        errors: Iterable[Mapping[str, Any]] = (),
        todo_index: int | None = None,
    ) -> None:
        super().__init__(message)
        self.errors = tuple(dict(error) for error in errors)
        self.todo_index = todo_index


_ITEM_INDEX_PATTERN = re.compile(r"^items\[(\d+)\]")


@dataclass(frozen=True)
class BootstrapExecuteResult:
    fact_description: str
    complete_description: str


@dataclass(frozen=True)
class BootstrapConcludeResult:
    fact_description: str


SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"})

ANCHOR_COVERAGE_STATES = frozenset(
    {"pending", "covered", "incorporated", "excluded"}
)


@dataclass(frozen=True)
class ExploreFinding:
    """One unverified finding the delegation work produced (never verified)."""

    title: str
    severity: str
    endpoint: str
    evidence: dict[str, Any]
    confidence: float
    source_tool: str
    source_agent: str = ""


@dataclass(frozen=True)
class ExploreAnchor:
    """One asset the conclusion anchors the fact to."""

    asset: str
    asset_type: str
    role: str = "related"
    coverage_state: str = "covered"


@dataclass(frozen=True)
class ExploreTodo:
    """One planner-todo state change the conclusion requests."""

    action: str  # complete | create
    todo_id: str | None = None
    todo_type: str = "plan"
    payload: dict[str, Any] | None = None
    evidence_refs: tuple[Any, ...] = ()
    reason: str | None = None
    claim_token: str | None = None


@dataclass(frozen=True)
class ExploreObservation:
    """One asset/observation the delegation work proposes (never verification)."""

    asset_type: str
    value: str
    source: str
    confidence: float | None = None
    parser_version: str | None = None
    auth: dict[str, Any] = field(default_factory=dict)
    tech: dict[str, Any] = field(default_factory=dict)
    identities: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class ExploreResult:
    description: str
    findings: tuple[ExploreFinding, ...] = ()
    anchors: tuple[ExploreAnchor, ...] = ()
    todos: tuple[ExploreTodo, ...] = ()
    observations: tuple[ExploreObservation, ...] = ()


@dataclass(frozen=True)
class ReasonIntent:
    description: str
    from_fact_ids: tuple[str, ...] = ()
    target_asset_ids: tuple[str, ...] = ()
    goal_node_id: str | None = None
    priority: int = 0
    expected_yield: str = ""
    rationale: str = ""
    hypothesis_id: str | None = None
    depends_on_intent_ids: tuple[str, ...] = ()
    depends_on_todo_ids: tuple[str, ...] = ()
    evidence_refs: tuple[dict[str, str], ...] = ()


@dataclass(frozen=True)
class ReasonDecision:
    kind: str  # complete | intents | noop
    description: str | None = None
    from_fact_ids: tuple[str, ...] = ()
    intents: tuple[ReasonIntent, ...] = ()
    hypotheses: tuple[dict[str, Any], ...] = ()
    truncated: bool = False
    received_intent_count: int = 0
    no_new_work: bool = False
    rationale: str = ""
    planner_status: dict[str, Any] = field(default_factory=dict)


def _mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ProtocolError(f"{where} must be an object")
    return value


def _unknown(mapping: Mapping[str, Any], allowed: Iterable[str], where: str) -> None:
    extras = sorted(set(mapping) - set(allowed))
    if extras:
        raise ProtocolError(f"{where} has unknown field(s): {extras}")


def _text(mapping: Mapping[str, Any], key: str, where: str) -> str:
    if key not in mapping:
        raise ProtocolError(f"{where}.{key} is required")
    value = mapping[key]
    if not isinstance(value, str):
        raise ProtocolError(f"{where}.{key} must be a string")
    value = value.strip()
    if not value:
        raise ProtocolError(f"{where}.{key} must not be empty")
    return value


def _fact_ids(
    mapping: Mapping[str, Any],
    key: str,
    where: str,
    *,
    valid_fact_ids: set[str],
    goal_ids: set[str],
) -> tuple[str, ...]:
    if key not in mapping:
        raise ProtocolError(f"{where}.{key} is required")
    raw = mapping[key]
    if not isinstance(raw, (list, tuple)) or not raw:
        raise ProtocolError(f"{where}.{key} must be a non-empty array")
    ids: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ProtocolError(f"{where}.{key} entries must be non-empty strings")
        ids.append(item.strip())
    if len(set(ids)) != len(ids):
        raise ProtocolError(f"{where}.{key} must not repeat a fact id")
    goal_refs = [item for item in ids if item in goal_ids]
    if goal_refs:
        raise ProtocolError(
            f"{where}.{key} references goal ids, which are not fact sources: {goal_refs}"
        )
    unknown = [item for item in ids if item not in valid_fact_ids]
    if unknown:
        raise ProtocolError(f"{where}.{key} references unknown fact ids: {unknown}")
    return tuple(ids)


def _accepted(payload: Any, where: str) -> Mapping[str, Any]:
    result = _mapping(payload, where)
    # Optional operational metadata about the planner itself (never graph
    # state). It is validated as an object and ignored by the decision parser.
    _unknown(result, ("accepted", "data", "planner"), where)
    if "planner" in result and not isinstance(result["planner"], Mapping):
        raise ProtocolError(f"{where}.planner must be an object")
    if "accepted" not in result or not isinstance(result["accepted"], bool):
        raise ProtocolError(f"{where}.accepted must be a boolean")
    if not result["accepted"]:
        raise ResultRejected(f"{where} was rejected (accepted=false)")
    return _mapping(result.get("data"), f"{where}.data")


def parse_bootstrap_execute(payload: Any) -> BootstrapExecuteResult:
    data = _accepted(payload, "bootstrap execute")
    _unknown(data, ("fact", "complete"), "bootstrap execute.data")
    fact = _mapping(data.get("fact"), "bootstrap execute.data.fact")
    complete = _mapping(data.get("complete"), "bootstrap execute.data.complete")
    _unknown(fact, ("description",), "bootstrap execute.data.fact")
    _unknown(complete, ("description",), "bootstrap execute.data.complete")
    return BootstrapExecuteResult(
        fact_description=_text(fact, "description", "bootstrap execute.data.fact"),
        complete_description=_text(
            complete, "description", "bootstrap execute.data.complete"
        ),
    )


def parse_bootstrap_conclude(payload: Any) -> BootstrapConcludeResult:
    data = _accepted(payload, "bootstrap conclude")
    _unknown(data, ("fact",), "bootstrap conclude.data")
    fact = _mapping(data.get("fact"), "bootstrap conclude.data.fact")
    _unknown(fact, ("description",), "bootstrap conclude.data.fact")
    return BootstrapConcludeResult(
        fact_description=_text(fact, "description", "bootstrap conclude.data.fact")
    )


def parse_explore_result(payload: Any) -> ExploreResult:
    data = _accepted(payload, "explore")
    _unknown(
        data,
        ("description", "findings", "anchors", "todos", "observations"),
        "explore.data",
    )
    return ExploreResult(
        description=_text(data, "description", "explore.data"),
        findings=_explore_findings(data.get("findings", ()), "explore.data"),
        anchors=_explore_anchors(data.get("anchors", ()), "explore.data"),
        todos=_explore_todos(data.get("todos", ()), "explore.data"),
        observations=_explore_observations(
            data.get("observations", ()), "explore.data"
        ),
    )


def _explore_observations(raw: Any, where: str) -> tuple[ExploreObservation, ...]:
    """Parse the delegation work's proposed observations (not proof)."""
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ProtocolError(f"{where}.observations must be an array")
    observations: list[ExploreObservation] = []
    for index, item in enumerate(raw):
        item_where = f"{where}.observations[{index}]"
        entry = _mapping(item, item_where)
        _unknown(
            entry,
            ("asset_type", "value", "source", "confidence", "parser_version",
             "auth", "tech", "identities"),
            item_where,
        )
        auth = entry.get("auth") or {}
        tech = entry.get("tech") or {}
        identities = entry.get("identities") or ()
        for label, value in (("auth", auth), ("tech", tech)):
            if not isinstance(value, Mapping):
                raise ProtocolError(f"{item_where}.{label} must be an object")
        if not isinstance(identities, (list, tuple)):
            raise ProtocolError(f"{item_where}.identities must be an array")
        identity_entries: list[dict[str, Any]] = []
        for identity_index, identity in enumerate(identities):
            identity_where = f"{item_where}.identities[{identity_index}]"
            identity_entries.append(
                dict(_mapping(identity, identity_where))
            )
        confidence = entry.get("confidence")
        if confidence is not None:
            try:
                confidence = float(confidence)
            except (TypeError, ValueError) as exc:
                raise ProtocolError(
                    f"{item_where}.confidence must be a number"
                ) from exc
            if not 0.0 <= confidence <= 1.0:
                raise ProtocolError(
                    f"{item_where}.confidence must be between 0 and 1"
                )
        observations.append(
            ExploreObservation(
                asset_type=_text(entry, "asset_type", item_where),
                value=_text(entry, "value", item_where),
                source=_text(entry, "source", item_where),
                confidence=confidence,
                parser_version=(
                    str(entry["parser_version"])
                    if entry.get("parser_version")
                    else None
                ),
                auth=dict(auth),
                tech=dict(tech),
                identities=tuple(identity_entries),
            )
        )
    return tuple(observations)


def _explore_findings(raw: Any, where: str) -> tuple[ExploreFinding, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ProtocolError(f"{where}.findings must be an array")
    findings: list[ExploreFinding] = []
    for index, item in enumerate(raw):
        item_where = f"{where}.findings[{index}]"
        entry = _mapping(item, item_where)
        _unknown(
            entry,
            ("title", "severity", "endpoint", "evidence", "confidence",
             "source_tool", "source_agent"),
            item_where,
        )
        severity = _text(entry, "severity", item_where).upper()
        if severity not in SEVERITIES:
            raise ProtocolError(
                f"{item_where}.severity must be one of {sorted(SEVERITIES)}"
            )
        evidence = entry.get("evidence", {})
        if not isinstance(evidence, Mapping):
            raise ProtocolError(f"{item_where}.evidence must be an object")
        try:
            confidence = float(entry.get("confidence", 0.0) or 0.0)
        except (TypeError, ValueError) as exc:
            raise ProtocolError(
                f"{item_where}.confidence must be a number"
            ) from exc
        if not 0.0 <= confidence <= 1.0:
            raise ProtocolError(
                f"{item_where}.confidence must be between 0 and 1"
            )
        findings.append(
            ExploreFinding(
                title=_text(entry, "title", item_where),
                severity=severity,
                endpoint=_text(entry, "endpoint", item_where),
                evidence=dict(evidence),
                confidence=confidence,
                source_tool=_text(entry, "source_tool", item_where),
                source_agent=str(entry.get("source_agent") or ""),
            )
        )
    return tuple(findings)


def _explore_anchors(raw: Any, where: str) -> tuple[ExploreAnchor, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ProtocolError(f"{where}.anchors must be an array")
    anchors: list[ExploreAnchor] = []
    for index, item in enumerate(raw):
        item_where = f"{where}.anchors[{index}]"
        entry = _mapping(item, item_where)
        _unknown(entry, ("asset", "asset_type", "role", "coverage_state"), item_where)
        coverage = str(entry.get("coverage_state", "covered") or "covered").lower()
        if coverage not in ANCHOR_COVERAGE_STATES:
            raise ProtocolError(
                f"{item_where}.coverage_state must be one of "
                f"{sorted(ANCHOR_COVERAGE_STATES)}"
            )
        anchors.append(
            ExploreAnchor(
                asset=_text(entry, "asset", item_where),
                asset_type=_text(entry, "asset_type", item_where),
                role=str(entry.get("role") or "related"),
                coverage_state=coverage,
            )
        )
    return tuple(anchors)


def _todo_contract_enforced() -> bool:
    from orchestrator_pkg.planning.flags import todo_orchestration_enabled

    return todo_orchestration_enabled()


def _todo_error_entry_index(
    errors: Iterable[Any], create_entry_indexes: list[int]
) -> int | None:
    for error in errors:
        match = _ITEM_INDEX_PATTERN.match(getattr(error, "field", ""))
        if match:
            position = int(match.group(1))
            if 0 <= position < len(create_entry_indexes):
                return create_entry_indexes[position]
    return create_entry_indexes[0] if create_entry_indexes else None


def _evidence_ref_list(raw: Any, where: str) -> tuple[Any, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)) or isinstance(raw, str):
        raise ProtocolError(f"{where} must be an array")
    refs: list[Any] = []
    for index, ref in enumerate(raw):
        if isinstance(ref, str):
            text = ref.strip()
            if not text:
                raise ProtocolError(f"{where}[{index}] must not be empty")
            refs.append(text)
        elif isinstance(ref, Mapping) and ref:
            refs.append(dict(ref))
        else:
            raise ProtocolError(
                f"{where}[{index}] must be a non-empty string or object"
            )
    return tuple(refs)


def _explore_todos(raw: Any, where: str) -> tuple[ExploreTodo, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise ProtocolError(f"{where}.todos must be an array")
    enforced = _todo_contract_enforced()
    pending: list[dict[str, Any]] = []
    create_payloads: list[dict[str, Any]] = []
    create_entry_indexes: list[int] = []
    for index, item in enumerate(raw):
        item_where = f"{where}.todos[{index}]"
        entry = _mapping(item, item_where)
        _unknown(
            entry,
            (
                "action",
                "todo_id",
                "todo_type",
                "payload",
                "evidence_refs",
                "claim_token",
                "reason",
            ),
            item_where,
        )
        action = _text(entry, "action", item_where).lower()
        if action not in ("complete", "create"):
            raise ProtocolError(f"{item_where}.action must be complete or create")
        payload = entry.get("payload")
        if payload is not None and not isinstance(payload, Mapping):
            raise ProtocolError(f"{item_where}.payload must be an object")
        todo_type = str(entry.get("todo_type") or "plan")
        payload_dict = dict(payload) if payload is not None else None
        create_pos: int | None = None
        evidence_refs: tuple[Any, ...] = ()
        reason: str | None = None
        claim_token: str | None = None
        if action == "create":
            prepared = dict(payload_dict or {})
            if "todo_type" not in prepared:
                prepared["todo_type"] = todo_type
            create_pos = len(create_payloads)
            create_payloads.append(prepared)
            create_entry_indexes.append(index)
        else:
            raw_refs = (
                payload_dict.get("evidence_refs")
                if payload_dict is not None and "evidence_refs" in payload_dict
                else entry.get("evidence_refs")
            )
            if enforced:
                evidence_refs = _evidence_ref_list(
                    raw_refs, f"{item_where}.payload.evidence_refs"
                )
                if not evidence_refs:
                    raise TodoContractProtocolError(
                        f"{item_where} violates the todo contract: a complete "
                        "delta requires evidence_refs covering acceptance criteria",
                        errors=[
                            {
                                "field": f"{item_where}.payload.evidence_refs",
                                "code": "evidence_required",
                                "message": (
                                    "complete delta requires non-empty evidence_refs "
                                    "covering the todo's acceptance criteria"
                                ),
                            }
                        ],
                        todo_index=index,
                    )
            else:
                if isinstance(raw_refs, (list, tuple)):
                    evidence_refs = tuple(raw_refs)
            reason_raw = (
                payload_dict.get("reason")
                if payload_dict is not None and payload_dict.get("reason") is not None
                else entry.get("reason")
            )
            if reason_raw is not None:
                if not isinstance(reason_raw, str):
                    raise ProtocolError(f"{item_where}.reason must be a string")
                reason = reason_raw.strip() or None
            token_raw = (
                payload_dict.get("claim_token")
                if payload_dict is not None and payload_dict.get("claim_token") is not None
                else entry.get("claim_token")
            )
            if token_raw is not None:
                if not isinstance(token_raw, str) or not token_raw.strip():
                    raise ProtocolError(
                        f"{item_where}.claim_token must be a non-empty string"
                    )
                claim_token = token_raw.strip()
            if evidence_refs:
                if payload_dict is None:
                    payload_dict = {}
                payload_dict.setdefault("evidence_refs", list(evidence_refs))
                if reason and "reason" not in payload_dict:
                    payload_dict["reason"] = reason
                if claim_token and "claim_token" not in payload_dict:
                    payload_dict["claim_token"] = claim_token
        pending.append(
            {
                "action": action,
                "todo_id": str(entry.get("todo_id") or "") or None,
                "todo_type": todo_type,
                "payload": payload_dict,
                "create_pos": create_pos,
                "evidence_refs": evidence_refs,
                "reason": reason,
                "claim_token": claim_token,
            }
        )

    validated_items = None
    if create_payloads and enforced:
        from orchestrator_pkg.todo_orchestration.contracts import (
            StagePlanValidationError,
            StagePlanValidator,
        )

        try:
            validated_items = StagePlanValidator().validate_items(
                create_payloads,
                check_scope=False,
                check_duplicates=False,
            )
        except StagePlanValidationError as exc:
            todo_index = _todo_error_entry_index(exc.errors, create_entry_indexes)
            raise TodoContractProtocolError(
                f"{where} violates the todo contract: {exc}",
                errors=exc.as_dicts(),
                todo_index=todo_index,
            ) from exc

    todos: list[ExploreTodo] = []
    for entry in pending:
        todo_type = entry["todo_type"]
        payload_dict = entry["payload"]
        if entry["create_pos"] is not None and validated_items is not None:
            item = validated_items[entry["create_pos"]]
            todo_type = item.todo_type
            payload_dict = item.to_dict()
        todos.append(
            ExploreTodo(
                action=entry["action"],
                todo_id=entry["todo_id"],
                todo_type=todo_type,
                payload=payload_dict,
                evidence_refs=entry["evidence_refs"],
                reason=entry["reason"],
                claim_token=entry["claim_token"],
            )
        )
    return tuple(todos)


def _optional_id_array(
    mapping: Mapping[str, Any],
    key: str,
    where: str,
    allowed_ids: set[str] | None,
) -> tuple[str, ...]:
    if key not in mapping or mapping[key] is None:
        return ()
    raw = mapping[key]
    if not isinstance(raw, (list, tuple)):
        raise ProtocolError(f"{where}.{key} must be an array")
    ids: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ProtocolError(f"{where}.{key} entries must be non-empty strings")
        ids.append(item.strip())
    if len(set(ids)) != len(ids):
        raise ProtocolError(f"{where}.{key} must not repeat ids")
    if allowed_ids is not None:
        unknown = [item for item in ids if item not in allowed_ids]
        if unknown:
            raise ProtocolError(f"{where}.{key} references unknown ids: {unknown}")
    return tuple(ids)


def parse_reason_result(
    payload: Any,
    *,
    valid_fact_ids: Iterable[str],
    goal_ids: Iterable[str] = (),
    open_intent_count: int,
    max_intents: int = DEFAULT_MAX_INTENTS,
    allow_legacy_intent: bool = False,
    valid_asset_ids: Iterable[str] | None = None,
    valid_intent_ids: Iterable[str] | None = None,
    valid_todo_ids: Iterable[str] | None = None,
    valid_hypothesis_ids: Iterable[str] | None = None,
    valid_finding_ids: Iterable[str] | None = None,
    valid_observation_ids: Iterable[str] | None = None,
    valid_trace_ids: Iterable[str] | None = None,
) -> ReasonDecision:
    if max_intents < 1:
        raise ProtocolError("max_intents must be positive")
    facts = {str(item) for item in valid_fact_ids}
    goals = {str(item) for item in goal_ids}
    assets = (
        {str(item) for item in valid_asset_ids}
        if valid_asset_ids is not None
        else None
    )
    intents_allowed = (
        {str(item) for item in valid_intent_ids}
        if valid_intent_ids is not None
        else None
    )
    todos_allowed = (
        {str(item) for item in valid_todo_ids}
        if valid_todo_ids is not None
        else None
    )
    hypotheses_allowed = (
        {str(item) for item in valid_hypothesis_ids}
        if valid_hypothesis_ids is not None
        else None
    )
    evidence_allowed = {
        "fact": facts,
        "finding": {str(item) for item in (valid_finding_ids or ())},
        "hypothesis": {str(item) for item in (valid_hypothesis_ids or ())},
        "observation": {str(item) for item in (valid_observation_ids or ())},
        "trace": {str(item) for item in (valid_trace_ids or ())},
    }
    data = _accepted(payload, "reason")
    allowed = ["complete", "intents", "hypotheses", "no_new_work", "rationale"] + (
        ["intent"] if allow_legacy_intent else []
    )
    _unknown(data, allowed, "reason.data")

    has_complete = "complete" in data
    has_intents = "intents" in data or "intent" in data
    if has_complete and has_intents:
        raise ProtocolError("reason.data.complete and reason.data.intents cannot coexist")

    if "no_new_work" in data and not isinstance(data["no_new_work"], bool):
        raise ProtocolError("reason.data.no_new_work must be a boolean")
    if "rationale" in data and not isinstance(data["rationale"], str):
        raise ProtocolError("reason.data.rationale must be a string")
    explicit_noop = bool(data.get("no_new_work"))
    raw_hypotheses_any = data.get("hypotheses")
    has_any_hypotheses = (
        isinstance(raw_hypotheses_any, (list, tuple)) and len(raw_hypotheses_any) > 0
    )
    if explicit_noop and (has_complete or has_intents or has_any_hypotheses):
        raise ProtocolError(
            "reason.data.no_new_work cannot coexist with complete, intents or hypotheses"
        )
    if explicit_noop:
        return ReasonDecision(
            kind="noop",
            no_new_work=True,
            rationale=str(data.get("rationale") or "").strip(),
        )

    if has_complete:
        complete = _mapping(data["complete"], "reason.data.complete")
        _unknown(complete, ("description", "from"), "reason.data.complete")
        return ReasonDecision(
            kind="complete",
            description=_text(complete, "description", "reason.data.complete"),
            from_fact_ids=_fact_ids(
                complete,
                "from",
                "reason.data.complete",
                valid_fact_ids=facts,
                goal_ids=goals,
            ),
        )

    if has_intents:
        raw = data.get("intents")
        if "intents" not in data:
            logger.warning(
                "legacy singular 'intent' accepted; emit 'intents' instead"
            )
            raw = [data["intent"]]
        if not isinstance(raw, (list, tuple)) or not raw:
            raise ProtocolError("reason.data.intents must be a non-empty array")
        received = len(raw)
        truncated = received > max_intents
        intents: list[ReasonIntent] = []
        for index, item in enumerate(list(raw)[:max_intents]):
            where = f"reason.data.intents[{index}]"
            intent = _mapping(item, where)
            _unknown(
                intent,
                (
                    "description",
                    "from",
                    "target_asset_ids",
                    "goal_node_id",
                    "priority",
                    "expected_yield",
                    "rationale",
                    "hypothesis_id",
                    "depends_on_intent_ids",
                    "depends_on_todo_ids",
                    "evidence_refs",
                ),
                where,
            )
            targets = _optional_id_array(
                intent, "target_asset_ids", where, assets
            )
            goal_node_id = intent.get("goal_node_id")
            if goal_node_id is not None:
                goal_node_id = str(goal_node_id)
                if goal_node_id not in goals:
                    raise ProtocolError(
                        f"{where}.goal_node_id is not a goal of this engagement"
                    )
            hypothesis_id = intent.get("hypothesis_id")
            if hypothesis_id is not None:
                hypothesis_id = str(hypothesis_id)
                if (
                    hypotheses_allowed is not None
                    and hypothesis_id not in hypotheses_allowed
                ):
                    raise ProtocolError(
                        f"{where}.hypothesis_id is not a hypothesis of this engagement"
                    )
            priority = intent.get("priority", 0)
            if isinstance(priority, bool) or not isinstance(priority, int):
                raise ProtocolError(f"{where}.priority must be an integer")
            priority = max(0, min(100, priority))
            refs = intent.get("evidence_refs") or []
            if not isinstance(refs, (list, tuple)):
                raise ProtocolError(f"{where}.evidence_refs must be an array")
            evidence_refs: list[dict[str, str]] = []
            for ref_index, ref in enumerate(refs[:50]):
                ref_map = _mapping(ref, f"{where}.evidence_refs[{ref_index}]")
                kind = str(ref_map.get("kind") or "").lower()
                if kind not in evidence_allowed:
                    raise ProtocolError(
                        f"{where}.evidence_refs[{ref_index}].kind is invalid"
                    )
                ref_id = str(ref_map.get("id") or "")
                if (
                    valid_asset_ids is not None or valid_finding_ids is not None
                ) and ref_id not in evidence_allowed[kind]:
                    raise ProtocolError(
                        f"{where}.evidence_refs[{ref_index}] references "
                        f"unknown {kind} {ref_id}"
                    )
                evidence_refs.append({"kind": kind, "id": ref_id})
            intents.append(
                ReasonIntent(
                    description=_text(intent, "description", where),
                    from_fact_ids=_fact_ids(
                        intent,
                        "from",
                        where,
                        valid_fact_ids=facts,
                        goal_ids=goals,
                    ),
                    target_asset_ids=targets,
                    goal_node_id=goal_node_id,
                    priority=priority,
                    expected_yield=str(intent.get("expected_yield") or ""),
                    rationale=str(intent.get("rationale") or ""),
                    hypothesis_id=hypothesis_id,
                    depends_on_intent_ids=_optional_id_array(
                        intent,
                        "depends_on_intent_ids",
                        where,
                        intents_allowed,
                    ),
                    depends_on_todo_ids=_optional_id_array(
                        intent,
                        "depends_on_todo_ids",
                        where,
                        todos_allowed,
                    ),
                    evidence_refs=tuple(evidence_refs),
                )
            )
        raw_hypotheses = data.get("hypotheses") or []
        if not isinstance(raw_hypotheses, (list, tuple)):
            raise ProtocolError("reason.data.hypotheses must be an array")
        hypotheses: list[dict[str, Any]] = []
        for index, item in enumerate(raw_hypotheses[:20]):
            entry = _mapping(item, f"reason.data.hypotheses[{index}]")
            hypotheses.append(dict(entry))
        return ReasonDecision(
            kind="intents",
            intents=tuple(intents),
            hypotheses=tuple(hypotheses),
            truncated=truncated,
            received_intent_count=received,
        )

    raw_hypotheses = data.get("hypotheses")
    if isinstance(raw_hypotheses, (list, tuple)) and raw_hypotheses:
        hypotheses = [
            dict(_mapping(item, f"reason.data.hypotheses[{index}]"))
            for index, item in enumerate(raw_hypotheses[:20])
        ]
        return ReasonDecision(kind="intents", hypotheses=tuple(hypotheses))

    if open_intent_count < 1:
        raise ProtocolError(
            "empty reason result is invalid with no open intents; "
            "the planner must propose at least one intent"
        )
    return ReasonDecision(kind="noop")


def parse_worker_result(kind: str, payload: Any, **kwargs: Any):
    """Dispatch one worker payload to its contract parser."""
    if kind == "bootstrap":
        return parse_bootstrap_execute(payload)
    if kind == "bootstrap_conclude":
        return parse_bootstrap_conclude(payload)
    if kind == "explore" or kind == "explore_conclude":
        return parse_explore_result(payload)
    if kind == "reason":
        return parse_reason_result(payload, **kwargs)
    raise ProtocolError(f"unknown task type {kind!r}")
