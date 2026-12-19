"""M1 contract and validator tests for todo-driven orchestration (§3, §3.1, §10).

Pure unit tests: no database or network access. They cover the M1 test plan row
in ``docs/todo-driven-orchestration-plan.md``: required fields, generic-label
rejection, intent word/connective rules, dependency DAG, digest stability,
scope/phase/tool rejection, plus the ``ExploreTodo`` parser and store wiring.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from control_plane.contracts import (
    ExploreTodo,
    TodoContractProtocolError,
    parse_explore_result,
)
from control_plane.dispatcher import ControlPlaneDispatcher
from control_plane.store import PostgresControlPlaneStore
from orchestrator_pkg.todo_orchestration.contracts import (
    BANNED_BARE_LABELS,
    PURPOSE_CONNECTIVES,
    StagePlan,
    StagePlanItem,
    StagePlanValidationError,
    StagePlanValidator,
    ValidationContext,
    canonical_plan_digest,
    item_dedupe_key,
    registered_phases,
)


def _context(**overrides):
    data = {
        "authorized_scope": {
            "domains": ["example.com", "*.example.org"],
            "ipRanges": ["10.0.0.0/24"],
        },
        "allowed_targets": (),
        "completed_item_keys": (),
        "completed_objectives": (),
        "dedupe_keys": (),
        "allowed_tools": None,
    }
    data.update(overrides)
    return ValidationContext(**data)


CANONICAL_OBJECTIVE = "Probe /login for SQLi via the username field"
CANONICAL_INTENT = (
    "To test whether the single login form recon found "
    "(POST /login, username field) reflects database errors on a quote "
    "payload; this establishes input-validation failure and feeds the "
    "auth-bypass goal with a reproducible differential response."
)


def _item(**overrides):
    data = {
        "item_key": "probe-login-sqli",
        "todo_type": "scan",
        "stage": "scan",
        "phase": "input_validation",
        "objective": CANONICAL_OBJECTIVE,
        "intent": CANONICAL_INTENT,
        "targets": ["https://example.com/login"],
        "depends_on": [],
        "acceptance": [
            "error-based differential captured in evidence refs",
            "observation ingested on asset /login",
        ],
        "evidence_expected": ["request/response pair", "tool output ref"],
        "priority": 10,
        "estimated_cost": {"tool_calls": 3, "seconds": 60},
    }
    data.update(overrides)
    return data


def _explore_item(**overrides):
    data = {
        "item_key": "verify-order-api",
        "todo_type": "plan",
        "stage": "explore",
        "objective": "Verify the order API response handling on the target",
        "intent": (
            "To confirm whether the order API verify flow leaks another merchant's "
            "data because the conclusion note needs follow-up proof before reporting."
        ),
        "targets": ["https://shop.example.com/api/orders"],
        "acceptance": ["order API response evidence ingested for review"],
    }
    data.update(overrides)
    return data


def _plan(*items, summary="Confirm the login input validation with differential evidence."):
    return {"plan_summary": summary, "items": list(items)}


def _error_codes(exc: StagePlanValidationError) -> set[str]:
    return {error.code for error in exc.errors}


def _validate_item(item, **context_overrides):
    return StagePlanValidator().validate_item(
        item, snapshot=_context(**context_overrides)
    )


def _validate_plan(plan, **context_overrides):
    return StagePlanValidator().validate(plan, _context(**context_overrides))


@pytest.fixture(autouse=True)
def _todo_orchestration_on(monkeypatch):
    monkeypatch.setenv("ARGUS_TODO_ORCHESTRATION", "on")


# ---------------------------------------------------------------------------
# Canonical example and required fields
# ---------------------------------------------------------------------------


def test_canonical_example_is_accepted_and_digested():
    plan = _validate_plan(_plan(_item()))
    item = plan.items[0]
    assert item.item_key == "probe-login-sqli"
    assert item.objective == CANONICAL_OBJECTIVE
    assert item.intent == CANONICAL_INTENT
    assert item.acceptance == (
        "error-based differential captured in evidence refs",
        "observation ingested on asset /login",
    )
    assert len(plan.digest) == 64
    assert plan.digest == canonical_plan_digest(plan)
    assert plan.digest == hashlib.sha256(
        json.dumps(
            plan.canonical_dict()["items"],
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()


def test_stage_plan_item_and_plan_validated_classmethods():
    item = StagePlanItem.validated(_item())
    assert item.item_key == "probe-login-sqli"
    plan = StagePlan.validated(_plan(item), snapshot=_context())
    assert plan.items == (item,)
    assert StagePlan.from_mapping(_plan(_item()), snapshot=_context()).digest == plan.digest
    with pytest.raises(StagePlanValidationError):
        StagePlanItem.validated({})
    with pytest.raises(StagePlanValidationError):
        StagePlan.from_mapping({"items": []})
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlan.validated(_plan(_item()))
    assert "scope_unavailable" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlan.validated(
            _plan(_item(targets=["https://evil.test/login"])),
            validator=StagePlanValidator(context=_context()),
        )
    assert "out_of_scope" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlan.validated(
            _plan(_item()),
            snapshot=_context(completed_item_keys=("probe-login-sqli",)),
        )
    assert "duplicate_completed_item" in _error_codes(excinfo.value)


@pytest.mark.parametrize(
    "field",
    ["item_key", "todo_type", "stage", "objective", "intent", "targets", "acceptance"],
)
def test_required_item_fields_are_rejected_when_missing(field):
    item = _item()
    item.pop(field)
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_item(item)
    assert any(field in error.field for error in excinfo.value.errors)


def test_plan_summary_is_required_even_for_empty_plan():
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan({"items": []})
    assert "missing_plan_summary" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan({"plan_summary": "   ", "items": []})
    assert "missing_plan_summary" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError):
        StagePlanValidator().validate_item(["not", "an", "object"], snapshot=_context())


def test_unknown_plan_and_item_fields_are_rejected():
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanValidator().validate_item(
            _item(unexpected="value"), snapshot=_context()
        )
    assert "unknown_field" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan({"plan_summary": "x", "items": [], "extra": True})
    assert "unknown_field" in _error_codes(excinfo.value)


# ---------------------------------------------------------------------------
# item_key / todo_type / stage / phase
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "item_key",
    ["A-upper", "has space", "x", "-leading", "key.with.dot", "a" * 65],
)
def test_invalid_item_keys_are_rejected(item_key):
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(item_key=item_key))
    assert "invalid_item_key" in _error_codes(excinfo.value)


def test_duplicate_item_keys_are_rejected():
    second = _item(
        item_key="probe-login-sqli",
        objective="Probe /register for XSS via the display name field",
        intent=(
            "To test whether the registration form reflects unescaped input in the "
            "profile page because stored script execution feeds the XSS reporting goal."
        ),
    )
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(_plan(_item(), second))
    assert "duplicate_item_key" in _error_codes(excinfo.value)


def test_invalid_todo_type_and_stage_are_rejected():
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(todo_type="deploy"))
    assert "invalid_todo_type" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(stage="exploitation"))
    assert "invalid_stage" in _error_codes(excinfo.value)
    for todo_type in ["plan", "expand", "verify", "report", "reconcile", "scan", "analyze", "verify_finding", "replan"]:
        assert StagePlanItem.validated(_item(todo_type=todo_type)).todo_type == todo_type
    assert StagePlanItem.validated(_item(stage="explore", phase=None)).stage == "explore"


def test_registered_phases_and_replan_names_are_allowed():
    for phase_name in sorted(registered_phases())[:6]:
        item = StagePlanItem.validated(_item(phase=phase_name))
        assert item.phase == phase_name
    assert StagePlanItem.validated(
        _item(phase="auth_testing_replan_2")
    ).phase == "auth_testing_replan_2"
    for bad_phase in ["not_a_phase", "not_a_phase_replan_1", "auth_testing_replan_0", "auth_testing_replan_x"]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            StagePlanItem.validated(_item(phase=bad_phase))
        assert "invalid_phase" in _error_codes(excinfo.value)


def test_phase_must_match_stage_plan_context():
    recon_item = _item(stage="recon", phase=None)
    validator = StagePlanValidator(stage="recon")
    plan = validator.validate(_plan(recon_item), _context())
    assert plan.items[0].phase is None

    with pytest.raises(StagePlanValidationError) as excinfo:
        validator.validate(_plan(_item(stage="recon")), _context())
    assert "phase_not_allowed" in _error_codes(excinfo.value)

    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanValidator(stage="scan", phase="auth_testing").validate(
            _plan(_item(phase="api_scan")), _context()
        )
    assert "phase_mismatch" in _error_codes(excinfo.value)

    missing_phase = _item()
    missing_phase.pop("phase")
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanValidator(stage="scan", phase="input_validation").validate(
            _plan(missing_phase), _context()
        )
    assert "phase_mismatch" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanValidator(stage="scan").validate(
            _plan(_item(stage="analysis")), _context()
        )
    assert "stage_mismatch" in _error_codes(excinfo.value)


# ---------------------------------------------------------------------------
# Objective and intent rules (§3, §3.1)
# ---------------------------------------------------------------------------


def test_objective_is_normalized_bounded_and_has_no_trailing_period():
    normalized = StagePlanItem.validated(
        _item(objective="  Probe   /login for SQLi   via the username field  ")
    )
    assert normalized.objective == CANONICAL_OBJECTIVE
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(objective="Probe " + "x" * 200))
    assert "objective_too_long" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(objective=CANONICAL_OBJECTIVE + "."))
    assert "objective_trailing_period" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(objective="   "))
    assert "missing_objective" in _error_codes(excinfo.value)


def test_intent_requires_min_words_chars_and_purpose_connective():
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(intent="To test login."))
    codes = _error_codes(excinfo.value)
    assert "intent_too_few_words" in codes
    assert "intent_too_short" in codes

    no_connective = (
        "Login response behavior reveals database errors on the quote payload and "
        "feeds the auth bypass goal with reproducible differential response evidence"
    )
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(intent=no_connective))
    assert "intent_missing_connective" in _error_codes(excinfo.value)

    long_intent = "To test " + "word " * 250
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(intent=long_intent))
    assert "intent_too_long" in _error_codes(excinfo.value)


@pytest.mark.parametrize("connective", PURPOSE_CONNECTIVES)
def test_intent_accepts_each_purpose_connective(connective):
    intent = (
        f"Gather login differential evidence {connective} the login surface shows "
        "database error strings on a quote payload during testing."
    )
    item = StagePlanItem.validated(_item(intent=intent))
    assert connective in item.intent.lower()


def test_intent_cannot_copy_objective():
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(intent=CANONICAL_OBJECTIVE))
    assert "intent_copies_objective" in _error_codes(excinfo.value)

    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(
            _item(intent=CANONICAL_OBJECTIVE + " right now for evidence")
        )
    assert "intent_copies_objective" in _error_codes(excinfo.value)

    expanded = (
        CANONICAL_OBJECTIVE
        + " to test whether a quote payload reflects database errors in the response"
    )
    item = StagePlanItem.validated(_item(intent=expanded))
    assert item.intent == expanded


@pytest.mark.parametrize(
    "generic_label",
    ["auth login", "authentication", "test api", "scan target", "check cors", "login check"],
)
def test_generic_bare_labels_are_rejected_with_actionable_message(generic_label):
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(objective=generic_label))
    matching = [
        error for error in excinfo.value.errors if error.code == "generic_objective"
    ]
    assert matching, _error_codes(excinfo.value)
    message = matching[0].message.lower()
    assert "surface" in message
    assert "technique" in message


def test_all_explicit_banned_labels_are_rejected():
    for label in BANNED_BARE_LABELS:
        with pytest.raises(StagePlanValidationError) as excinfo:
            StagePlanItem.validated(_item(objective=label))
        assert "generic_objective" in _error_codes(excinfo.value), label


def test_concrete_objective_is_accepted():
    concrete = "Probe /api/orders?id= for IDOR with two merchant identities"
    item = StagePlanItem.validated(_item(objective=concrete))
    assert item.objective == concrete


# ---------------------------------------------------------------------------
# Targets and scope authority
# ---------------------------------------------------------------------------


def test_targets_must_be_a_non_empty_list_of_strings():
    for targets in [[], "https://example.com/login", [""], [1]]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            StagePlanItem.validated(_item(targets=targets))
        assert any(
            code in _error_codes(excinfo.value)
            for code in ("missing_targets", "invalid_targets", "invalid_target")
        )


def test_targets_resolve_against_authorized_scope():
    for target in [
        "https://example.com/login",
        "https://api.example.org/login",
        "http://10.0.0.5/admin",
    ]:
        item = _validate_item(_item(targets=[target]))
        assert item.targets == (target,)

    for target in [
        "https://deep.api.example.org/login",
        "https://example.org/login",
        "http://10.0.1.5/admin",
        "https://evil.test/",
    ]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            _validate_item(_item(targets=[target]))
        errors = [
            error for error in excinfo.value.errors if error.code == "out_of_scope"
        ]
        assert errors, _error_codes(excinfo.value)
        assert errors[0].extra["target"] == target
        assert "rejected targets are audited" in errors[0].message


def test_relative_targets_require_explicit_allowed_targets():
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_item(_item(targets=["/login"]))
    assert "out_of_scope" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_item(_item(targets=["username"]))
    assert "out_of_scope" in _error_codes(excinfo.value)

    item = _validate_item(
        _item(targets=["/login", "username"]),
        allowed_targets=("/login", "username"),
    )
    assert item.targets == ("/login", "username")


def test_allowed_target_url_prefix_and_missing_scope_fail_closed():
    item = _validate_item(
        _item(targets=["https://example.com/api/orders"]),
        authorized_scope=None,
        allowed_targets=("https://example.com/api",),
    )
    assert item.targets == ("https://example.com/api/orders",)

    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_item(
            _item(targets=["https://example.com/elsewhere"]),
            authorized_scope=None,
            allowed_targets=("https://example.com/api",),
        )
    assert "scope_unavailable" in _error_codes(excinfo.value)


def test_explicit_allowed_paths_reject_dot_segments_and_scheme_relative_targets():
    for target in [
        "https://example.com/api/../admin",
        "https://example.com/api/%2e%2e/admin",
        "https://example.com/api/..%2fadmin",
    ]:
        with pytest.raises(StagePlanValidationError):
            _validate_item(
                _item(targets=[target]),
                authorized_scope=None,
                allowed_targets=("https://example.com/api",),
            )
    with pytest.raises(StagePlanValidationError):
        _validate_item(
            _item(targets=["/api/../admin"]),
            authorized_scope=None,
            allowed_targets=("/api",),
        )
    with pytest.raises(StagePlanValidationError):
        _validate_item(
            _item(targets=["//evil.com/api/orders"]),
            authorized_scope=None,
            allowed_targets=("/",),
        )
    allowed = _validate_item(
        _item(targets=["https://example.com/api/orders", "/api/orders"]),
        authorized_scope=None,
        allowed_targets=("https://example.com/api", "/api"),
    )
    assert allowed.targets == ("https://example.com/api/orders", "/api/orders")


def test_empty_or_corrupt_scope_authority_fails_closed():
    for scope, expected_code in [
        ({}, "scope_unavailable"),
        ({"domains": [], "ipRanges": []}, "out_of_scope"),
        ("{not json", "scope_unavailable"),
        ({"unexpected": ["x"]}, "scope_unavailable"),
    ]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            _validate_item(_item(), authorized_scope=scope)
        assert expected_code in _error_codes(excinfo.value)


# ---------------------------------------------------------------------------
# Dependency DAG
# ---------------------------------------------------------------------------


def _second_item(**overrides):
    data = _item(
        item_key="probe-register-xss",
        objective="Probe /register for XSS via the display name field",
        intent=(
            "To test whether the registration form reflects unescaped input on the "
            "profile page because stored script execution feeds the XSS reporting goal."
        ),
    )
    data.update(overrides)
    return data


def test_dependency_forward_reference_and_dag_accepted():
    plan = _validate_plan(
        _plan(_item(depends_on=["probe-register-xss"]), _second_item())
    )
    assert plan.items[0].depends_on == ("probe-register-xss",)


def test_dependency_errors_are_precise():
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(_plan(_item(depends_on=["missing-key"])))
    assert "unknown_dependency" in _error_codes(excinfo.value)

    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(_plan(_item(depends_on=["probe-login-sqli"])))
    assert "self_dependency" in _error_codes(excinfo.value)

    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(_plan(_item(depends_on=["probe-register-xss", "probe-register-xss"]), _second_item()))
    assert "duplicate_dependency" in _error_codes(excinfo.value)

    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(_plan(_item(depends_on="probe-register-xss"), _second_item()))
    assert "invalid_depends_on" in _error_codes(excinfo.value)

    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(
            _plan(
                _item(depends_on=["probe-register-xss"]),
                _second_item(depends_on=["probe-login-sqli"]),
            )
        )
    assert "dependency_cycle" in _error_codes(excinfo.value)
    cycle_error = next(
        error
        for error in excinfo.value.errors
        if error.code == "dependency_cycle"
    )
    assert "->" in cycle_error.message


def test_three_item_dependency_cycle_is_rejected():
    third = _item(
        item_key="probe-search-sqli",
        objective="Probe /search for SQLi via the q query parameter",
        intent=(
            "To test whether the search endpoint reflects database errors on a quote "
            "payload because this confirms injectable input feeds the reporting goal."
        ),
    )
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(
            _plan(
                _item(depends_on=["probe-register-xss"]),
                _second_item(depends_on=["probe-search-sqli"]),
                third | {"depends_on": ["probe-login-sqli"]},
            )
        )
    assert "dependency_cycle" in _error_codes(excinfo.value)


# ---------------------------------------------------------------------------
# Acceptance, priority, cost, evidence
# ---------------------------------------------------------------------------


def test_acceptance_bounds_and_types():
    assert StagePlanItem.validated(_item(acceptance=["one criterion"])).acceptance == (
        "one criterion",
    )
    five = [f"criterion {index}" for index in range(5)]
    assert len(StagePlanItem.validated(_item(acceptance=five)).acceptance) == 5
    for acceptance, expected_code in [
        ([], "empty_acceptance"),
        ([f"c{index}" for index in range(6)], "too_many_acceptance_criteria"),
        ([""], "invalid_acceptance_criterion"),
        ([1], "invalid_acceptance_criterion"),
        ("one", "invalid_acceptance"),
    ]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            StagePlanItem.validated(_item(acceptance=acceptance))
        assert expected_code in _error_codes(excinfo.value)


def test_priority_and_estimated_cost_validation():
    assert StagePlanItem.validated(_item(priority=0)).priority == 0
    assert StagePlanItem.validated(_item(priority=100)).priority == 100
    default_item = _item()
    default_item.pop("priority")
    assert StagePlanItem.validated(default_item).priority == 0
    for priority in [-1, 101, True, 1.5, "5"]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            StagePlanItem.validated(_item(priority=priority))
        assert "invalid_priority" in _error_codes(excinfo.value)

    cost = {"tool_calls": 3, "seconds": 60}
    assert dict(StagePlanItem.validated(_item(estimated_cost=cost)).estimated_cost) == cost
    for cost_value in [
        {"tool_calls": -1},
        {"seconds": True},
        {"seconds": 1.5},
        {"requests": 2},
        "many",
    ]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            StagePlanItem.validated(_item(estimated_cost=cost_value))
        assert "invalid_estimated_cost" in _error_codes(excinfo.value)


def test_evidence_expected_normalization_and_validation():
    assert StagePlanItem.validated(_item(evidence_expected="tool output ref")).evidence_expected == (
        "tool output ref",
    )
    assert StagePlanItem.validated(_item(evidence_expected=["diff", "screenshot"])).evidence_expected == (
        "diff",
        "screenshot",
    )
    for bad in ["", [""], [1], 12]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            StagePlanItem.validated(_item(evidence_expected=bad))
        assert "invalid_evidence_expected" in _error_codes(excinfo.value)


# ---------------------------------------------------------------------------
# Canonical digest and duplicate suppression
# ---------------------------------------------------------------------------


def test_plan_digest_is_canonical_and_stable():
    first = _item()
    second = _second_item()
    reordered = dict(reversed(list(first.items())))
    minimal = {key: value for key, value in first.items() if key != "evidence_expected"}
    minimal["priority"] = 10
    minimal["evidence_expected"] = ["request/response pair", "tool output ref"]

    plan_one = _validate_plan(_plan(first, second))
    plan_two = _validate_plan(_plan(second, reordered))
    plan_three = _validate_plan(_plan(second, minimal))
    assert plan_one.digest == plan_two.digest
    assert plan_one.digest == plan_three.digest

    changed = _item(priority=20)
    assert _validate_plan(_plan(changed, second)).digest != plan_one.digest
    changed_intent = _item(intent=CANONICAL_INTENT + " Additional retest context.")
    assert _validate_plan(_plan(changed_intent, second)).digest != plan_one.digest

    swapped_targets = _item(
        targets=["https://example.com/login", "https://example.com/account"]
    )
    reordered_targets = _item(
        targets=["https://example.com/account", "https://example.com/login"]
    )
    assert item_dedupe_key(StagePlanItem.validated(swapped_targets)) == item_dedupe_key(
        StagePlanItem.validated(reordered_targets)
    )


def test_duplicate_suppression_against_completed_work_and_dedupe_keys():
    validated = StagePlanItem.validated(_item())
    for overrides, expected_code in [
        ({"completed_item_keys": (validated.item_key,)}, "duplicate_completed_item"),
        (
            {"completed_objectives": (f"  {CANONICAL_OBJECTIVE.upper()}  ",)},
            "duplicate_completed_work",
        ),
        ({"dedupe_keys": (item_dedupe_key(validated),)}, "duplicate_dedupe_key"),
    ]:
        with pytest.raises(StagePlanValidationError) as excinfo:
            _validate_item(_item(), **overrides)
        assert expected_code in _error_codes(excinfo.value)

    retest = _item(
        intent=(
            "To test whether the login form needs a retest because the previous SQLi "
            "probe recorded no differential response; this retry confirms whether "
            "database errors appear in the quote payload response."
        )
    )
    validated_retest = StagePlanItem.validated(retest)
    plan = _validate_plan(
        _plan(retest),
        completed_item_keys=(validated_retest.item_key,),
        completed_objectives=(CANONICAL_OBJECTIVE,),
        dedupe_keys=(item_dedupe_key(validated_retest),),
    )
    assert plan.items[0].item_key == validated_retest.item_key


def test_retest_marker_in_objective_alone_does_not_bypass_duplicates():
    retest_objective = "Retest /login for SQLi via the username field"
    retest = _item(objective=retest_objective)
    validated_retest = StagePlanItem.validated(retest)
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(
            _plan(retest), completed_item_keys=(validated_retest.item_key,)
        )
    assert "duplicate_completed_item" in _error_codes(excinfo.value)


def test_intra_plan_duplicate_objective_is_rejected():
    duplicate = _second_item(objective=CANONICAL_OBJECTIVE)
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(_plan(_item(), duplicate))
    assert "duplicate_objective" in _error_codes(excinfo.value)


# ---------------------------------------------------------------------------
# Item count bounds, tools, and multi-error feedback
# ---------------------------------------------------------------------------


def test_item_count_bounds_and_empty_plan_rationale():
    two_items = _validate_plan(_plan(_item(), _second_item()))
    assert len(two_items.items) == 2
    third = _item(
        item_key="probe-search-sqli",
        objective="Probe /search for SQLi via the q query parameter",
        intent=(
            "To test whether the search endpoint reflects database errors on a quote "
            "payload because this confirms injectable input feeds the reporting goal."
        ),
    )
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanValidator(max_items=2).validate(
            _plan(_item(), _second_item(), third), _context()
        )
    assert "too_many_items" in _error_codes(excinfo.value)

    empty_plan = _validate_plan(
        {"plan_summary": "No remaining open work: all recon checks are confirmed.", "items": []}
    )
    assert empty_plan.items == ()
    assert empty_plan.digest == hashlib.sha256(b"[]").hexdigest()


def test_tool_allowlist_rejects_tools_outside_phase_allowlist():
    allowed = _item(tools=["nuclei"])
    assert StagePlanItem.validated(allowed).tools == ("nuclei",)

    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(tools=["sqlmap"]))
    errors = [error for error in excinfo.value.errors if error.code == "disallowed_tool"]
    assert errors
    assert errors[0].extra["tools"] == ["sqlmap"]
    assert "nuclei" in errors[0].message

    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(phase="scan", tools=["nuclei"]))
    assert "disallowed_tool" in _error_codes(excinfo.value)

    top_level = _item(stage="recon", phase=None, tools=["nuclei"])
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(top_level)
    assert "tool_allowlist_missing" in _error_codes(excinfo.value)
    assert StagePlanItem.validated(top_level, validator=StagePlanValidator(allowed_tools=["nuclei"])).tools == (
        "nuclei",
    )
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_item(top_level, allowed_tools=("httpx",))
    assert "disallowed_tool" in _error_codes(excinfo.value)
    with pytest.raises(StagePlanValidationError) as excinfo:
        StagePlanItem.validated(_item(tools=123))
    assert "invalid_tools" in _error_codes(excinfo.value)


def test_allowed_phases_and_tool_limits_are_restrictive():
    restricted = StagePlanValidator(allowed_phases=["auth_testing"])
    with pytest.raises(StagePlanValidationError) as excinfo:
        restricted.validate_item(_item(), snapshot=_context())
    assert "invalid_phase" in _error_codes(excinfo.value)
    accepted = restricted.validate_item(_item(phase="auth_testing"), snapshot=_context())
    assert accepted.phase == "auth_testing"
    with pytest.raises(ValueError):
        StagePlanValidator(allowed_phases=["not_a_phase"])

    phase_validator = StagePlanValidator(phase="input_validation", allowed_tools=["nuclei"])
    with pytest.raises(StagePlanValidationError) as excinfo:
        phase_validator.validate_item(_item(tools=["dalfox"]), snapshot=_context())
    assert "disallowed_tool" in _error_codes(excinfo.value)
    assert (
        phase_validator.validate_item(_item(tools=["nuclei"]), snapshot=_context()).tools
        == ("nuclei",)
    )
    context_validator = StagePlanValidator(phase="input_validation")
    with pytest.raises(StagePlanValidationError) as excinfo:
        context_validator.validate_item(
            _item(tools=["dalfox"]), snapshot=_context(allowed_tools=("nuclei",))
        )
    assert "disallowed_tool" in _error_codes(excinfo.value)


def test_validator_collects_all_errors_for_retry_feedback():
    bad_intent = _item(
        item_key="bad-intent",
        objective="auth login",
        intent="login check",
    )
    bad_scope = _item(
        item_key="bad-scope",
        objective="Probe /admin for IDOR via the order id parameter",
        intent=(
            "To test whether /admin exposes other merchants' orders through the id "
            "parameter because unauthorized access must be confirmed with paired "
            "identity evidence."
        ),
        targets=["https://evil.test/"],
    )
    bad_dep = _item(
        item_key="bad-dep",
        objective="Probe /register for XSS via the display name field",
        intent=(
            "To test whether the registration form reflects unescaped input on the "
            "profile page because stored script execution feeds the XSS reporting goal."
        ),
        targets=["https://example.com/register"],
        depends_on=["missing-key"],
    )
    with pytest.raises(StagePlanValidationError) as excinfo:
        _validate_plan(_plan(bad_intent, bad_scope, bad_dep))
    codes = _error_codes(excinfo.value)
    assert {"generic_objective", "intent_too_few_words", "intent_missing_connective"} <= codes
    assert {"unknown_dependency", "out_of_scope"} <= codes
    assert json.dumps(excinfo.value.as_dicts())
    assert all(error.field for error in excinfo.value.errors)


# ---------------------------------------------------------------------------
# Control-plane ExploreTodo parser and store wiring
# ---------------------------------------------------------------------------


def _explore_payload(todo, description="concluded evidence"):
    return {
        "accepted": True,
        "data": {"description": description, "todos": [todo]},
    }


def test_explore_todo_create_delta_uses_todo_contract():
    payload = _explore_payload(
        {"action": "create", "todo_type": "plan", "payload": _explore_item()}
    )
    result = parse_explore_result(payload)
    todo = result.todos[0]
    assert todo.action == "create"
    assert todo.todo_type == "plan"
    assert todo.payload == StagePlanItem.validated(_explore_item()).to_dict()


def test_explore_todo_create_delta_rejects_generic_entry():
    bad_payload = _explore_item(
        objective="auth login", intent="login check", targets=["https://shop.example.com/login"]
    )
    payload = _explore_payload(
        {"action": "create", "todo_type": "plan", "payload": bad_payload}
    )
    with pytest.raises(TodoContractProtocolError) as excinfo:
        parse_explore_result(payload)
    message = str(excinfo.value)
    assert "violates the todo contract" in message
    assert "generic label" in message
    assert "surface" in message and "technique" in message
    assert excinfo.value.todo_index == 0
    assert any(error["code"] == "generic_objective" for error in excinfo.value.errors)


def _explore_variant(label, **overrides):
    data = _explore_item(
        item_key=f"verify-{label}",
        objective=f"Verify the order API {label} response handling on the target",
        intent=(
            f"To confirm whether the order API {label} flow leaks another merchant's "
            "data because the conclusion note needs follow-up proof before reporting."
        ),
    )
    data.update(overrides)
    return data


def test_explore_create_deltas_validate_batch_dependencies():
    ghost = _explore_item(depends_on=["ghost-key"])
    with pytest.raises(TodoContractProtocolError) as excinfo:
        parse_explore_result(
            _explore_payload(
                {"action": "create", "todo_type": "plan", "payload": ghost}
            )
        )
    assert any(error["code"] == "unknown_dependency" for error in excinfo.value.errors)
    assert excinfo.value.todo_index == 0

    cycle_payload = {
        "accepted": True,
        "data": {
            "description": "concluded evidence",
            "todos": [
                {
                    "action": "create",
                    "todo_type": "plan",
                    "payload": _explore_variant("alpha", depends_on=["verify-beta"]),
                },
                {
                    "action": "create",
                    "todo_type": "plan",
                    "payload": _explore_variant("beta", depends_on=["verify-alpha"]),
                },
            ],
        },
    }
    with pytest.raises(TodoContractProtocolError) as excinfo:
        parse_explore_result(cycle_payload)
    assert any(error["code"] == "dependency_cycle" for error in excinfo.value.errors)


def test_explore_todo_complete_action_requires_evidence_under_contract():
    payload = _explore_payload({"action": "complete", "todo_id": "todo-1"})
    with pytest.raises(TodoContractProtocolError) as excinfo:
        parse_explore_result(payload)
    assert any(
        error["code"] == "evidence_required"
        for error in excinfo.value.errors
    )
    assert excinfo.value.todo_index == 0

    with_evidence = _explore_payload(
        {
            "action": "complete",
            "todo_id": "todo-1",
            "payload": {"evidence_refs": ["fact:1"], "reason": "covered"},
        }
    )
    result = parse_explore_result(with_evidence)
    assert result.todos[0].action == "complete"
    assert result.todos[0].todo_id == "todo-1"
    assert result.todos[0].evidence_refs == ("fact:1",)
    assert result.todos[0].reason == "covered"


class _FakeGraph:
    def __init__(self):
        self.created = []
        self.rejections = []

    def create_todo(self, engagement_id, *, todo_type="plan", payload=None, dedupe_key=None, **_kwargs):
        entry = {
            "id": f"todo-{len(self.created) + 1}",
            "engagement_id": engagement_id,
            "todo_type": todo_type,
            "payload": payload,
            "dedupe_key": dedupe_key,
        }
        self.created.append(entry)
        return entry

    def record_write_rejection(self, engagement_id, operation, reason, *, detail=None):
        entry = {
            "engagement_id": engagement_id,
            "operation": operation,
            "reason": reason,
            "detail": detail,
        }
        self.rejections.append(entry)
        return entry


def _store_with_fake_graph(scope=None, *, allowed_targets=(), repository=None):
    graph = _FakeGraph()
    if repository is not None:
        graph.repository = repository
    store = PostgresControlPlaneStore(graph=graph)
    store._engagement_todo_scope = lambda _engagement_id: {
        "authorized_scope": scope,
        "allowed_targets": tuple(allowed_targets),
    }
    return store, graph


def test_store_conclusion_todo_validates_persists_canonical_payload_and_audits_rejections():
    scope = {"domains": ["shop.example.com"], "ipRanges": []}
    store, graph = _store_with_fake_graph(scope)
    warnings: list[str] = []
    applied = store._persist_conclusion_todos(
        "eng-1",
        [
            ExploreTodo(action="create", todo_type="plan", payload=_explore_item()),
            ExploreTodo(
                action="create",
                todo_type="plan",
                payload=_explore_item(
                    item_key="verify-evil",
                    objective="Probe auth login page for bypass with crafted credentials",
                    intent=(
                        "To confirm whether the login page accepts crafted credentials "
                        "because a bypass would expose merchant account data during review."
                    ),
                    targets=["https://evil.test/login"],
                ),
            ),
            ExploreTodo(
                action="create",
                todo_type="plan",
                payload=_explore_item(
                    item_key="verify-generic",
                    objective="auth login",
                    intent="login check",
                    targets=["https://shop.example.com/login"],
                ),
            ),
        ],
        warnings,
        task_id="task-1",
    )

    assert len(applied) == 1
    assert len(graph.created) == 1
    created = graph.created[0]
    assert created["todo_type"] == "plan"
    assert created["dedupe_key"] == "conclusion:task-1:0"
    assert created["payload"] == StagePlanItem.validated(_explore_item()).to_dict()

    assert len(graph.rejections) == 2
    assert all(row["operation"] == "create_todo" for row in graph.rejections)
    assert all(row["detail"]["task_id"] == "task-1" for row in graph.rejections)
    out_of_scope = graph.rejections[0]["detail"]["errors"]
    assert any(error["code"] == "out_of_scope" and error["target"] == "https://evil.test/login" for error in out_of_scope)
    generic = graph.rejections[1]["detail"]["errors"]
    assert any(error["code"] == "generic_objective" for error in generic)
    assert len(warnings) == 2


def test_store_rejects_batch_dependency_errors_and_audits_each_delta():
    scope = {"domains": ["shop.example.com"], "ipRanges": []}
    store, graph = _store_with_fake_graph(scope)
    warnings: list[str] = []
    applied = store._persist_conclusion_todos(
        "eng-1",
        [
            ExploreTodo(
                action="create",
                todo_type="plan",
                payload=_explore_variant("alpha", depends_on=["verify-beta"]),
            ),
            ExploreTodo(
                action="create",
                todo_type="plan",
                payload=_explore_variant("beta", depends_on=["verify-alpha"]),
            ),
        ],
        warnings,
        task_id="task-cycle",
    )
    assert applied == []
    assert graph.created == []
    assert len(graph.rejections) == 2
    assert all(
        any(error["code"] == "dependency_cycle" for error in row["detail"]["errors"])
        for row in graph.rejections
    )

    ghost_store, ghost_graph = _store_with_fake_graph(scope)
    ghost_warnings: list[str] = []
    ghost_applied = ghost_store._persist_conclusion_todos(
        "eng-1",
        [
            ExploreTodo(
                action="create",
                todo_type="plan",
                payload=_explore_variant("ghost", depends_on=["ghost-key"]),
            )
        ],
        ghost_warnings,
        task_id="task-ghost",
    )
    assert ghost_applied == []
    assert len(ghost_graph.rejections) == 1
    assert any(
        error["code"] == "unknown_dependency"
        for error in ghost_graph.rejections[0]["detail"]["errors"]
    )


def test_store_passes_allowed_targets_for_asset_and_relative_targets():
    store, graph = _store_with_fake_graph(None, allowed_targets=("/orders", "asset-1"))
    warnings: list[str] = []
    payload = _explore_item(targets=["/orders", "asset-1"])
    applied = store._persist_conclusion_todos(
        "eng-1",
        [ExploreTodo(action="create", todo_type="plan", payload=payload)],
        warnings,
        task_id="task-targets",
    )
    assert len(applied) == 1
    assert graph.created[0]["payload"]["targets"] == ["/orders", "asset-1"]


def test_engagement_todo_scope_builds_in_scope_asset_targets(monkeypatch):
    import control_plane.store as store_module

    class _Repository:
        def find_assets_for_scope(self, scope_id, *, limit=1000):
            return [
                {
                    "id": "asset-1",
                    "asset_type": "endpoint",
                    "canonical_key": "https://example.com/orders?id=7",
                },
                {
                    "id": "asset-evil",
                    "asset_type": "endpoint",
                    "canonical_key": "https://evil.test/x",
                },
            ]

    class _Cursor:
        def execute(self, sql, params=None):
            return None

        def fetchone(self):
            return {
                "target_url": "https://example.com/app",
                "authorized_scope": {
                    "domains": ["example.com"],
                    "ipRanges": [],
                },
            }

        def close(self):
            return None

    from contextlib import contextmanager

    @contextmanager
    def fake_cursor(commit=True):
        cursor = _Cursor()
        try:
            yield cursor
        finally:
            cursor.close()

    monkeypatch.setattr(store_module, "_cursor", fake_cursor)
    graph = _FakeGraph()
    graph.repository = _Repository()
    store = PostgresControlPlaneStore(graph=graph)
    snapshot = store._engagement_todo_scope("eng-1")
    allowed = snapshot["allowed_targets"]
    for expected in (
        "asset-1",
        "https://example.com/orders?id=7",
        "/orders",
        "id",
        "https://example.com/app",
        "/app",
    ):
        assert expected in allowed
    assert "asset-evil" not in allowed
    assert "/x" not in allowed


def test_todo_contract_wiring_is_gated_by_feature_flag(monkeypatch):
    monkeypatch.delenv("ARGUS_TODO_ORCHESTRATION", raising=False)
    legacy = {"note": "legacy todo"}
    payload = _explore_payload(
        {"action": "create", "todo_type": "plan", "payload": legacy}
    )
    result = parse_explore_result(payload)
    assert result.todos[0].payload == legacy

    store, graph = _store_with_fake_graph(None)
    warnings: list[str] = []
    applied = store._persist_conclusion_todos(
        "eng-1",
        [ExploreTodo(action="create", todo_type="plan", payload=legacy)],
        warnings,
        task_id="task-legacy",
    )
    assert len(applied) == 1
    assert graph.created[0]["payload"] == legacy
    assert graph.rejections == []

    monkeypatch.setenv("ARGUS_TODO_ORCHESTRATION", "on")
    with pytest.raises(TodoContractProtocolError):
        parse_explore_result(payload)


def test_dispatcher_audits_todo_contract_parser_rejection():
    class _AuditStore:
        def __init__(self):
            self.calls = []

        def record_todo_contract_rejection(
            self, engagement_id, *, task_id, reason, errors, todo_index=None
        ):
            self.calls.append(
                {
                    "engagement_id": engagement_id,
                    "task_id": task_id,
                    "reason": reason,
                    "errors": list(errors),
                    "todo_index": todo_index,
                }
            )

    store = _AuditStore()
    dispatcher = ControlPlaneDispatcher(store, runner=object())
    payload = _explore_payload(
        {
            "action": "create",
            "todo_type": "plan",
            "payload": _explore_item(objective="auth login", intent="login check"),
        }
    )
    with pytest.raises(TodoContractProtocolError):
        dispatcher._parse_explore_contract(
            payload, engagement_id="eng-1", task_id="task-1"
        )
    assert len(store.calls) == 1
    call = store.calls[0]
    assert call["engagement_id"] == "eng-1"
    assert call["task_id"] == "task-1"
    assert call["todo_index"] == 0
    assert any(error["code"] == "generic_objective" for error in call["errors"])
