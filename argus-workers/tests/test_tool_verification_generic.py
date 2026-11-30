"""Semantics of the Generated Tool Verification framework.

These tests pin the rules every tool's verification relies on:

* a result is only clean when it passed or was skipped for a stated reason,
* skipped is never reported as passed,
* a contract is only verified when every level is accounted for,
* the definition inventory matches the YAML files on disk.

Per-tool verification lives in ``test_all_tool_verification.py``; the login and
register scenarios live in their own modules.
"""

from __future__ import annotations

import pytest

from tests.test_generated_tool_verification import (
    GenericVerificationSteps,
    VerificationContract,
    VerificationLevel,
    VerificationResult,
    all_tools,
    get_tool,
)


class TestVerificationResult:
    def test_ok_result_is_clean(self):
        result = VerificationResult.ok(
            "login", "t", VerificationLevel.EXECUTION, foo="bar"
        )
        assert result.passed and result.clean and not result.skipped
        assert result.evidence == {"foo": "bar"}

    def test_failure_is_not_clean(self):
        result = VerificationResult.fail(
            "login", "t", VerificationLevel.EXECUTION, "boom"
        )
        assert not result.passed and not result.clean
        assert result.failure_reason == "boom"

    def test_skip_is_clean_but_not_passed(self):
        result = VerificationResult.skip(
            "login", "t", VerificationLevel.EXECUTION, "binary missing"
        )
        assert result.clean and not result.passed and result.skipped
        assert result.failure_reason == "binary missing"


class TestVerificationContract:
    def _contract(self, *results: VerificationResult) -> VerificationContract:
        contract = VerificationContract(tool_name="login")
        for result in results:
            contract.add(result)
        return contract

    def test_all_passed_requires_every_level(self):
        contract = self._contract(
            *[
                VerificationResult.ok("login", level.value, level)
                for level in VerificationLevel
            ]
        )
        assert contract.all_passed
        assert contract.verified
        assert not contract.failed

    def test_skip_blocks_all_passed_but_can_still_be_verified(self):
        results = [
            VerificationResult.ok("login", level.value, level)
            for level in VerificationLevel
        ]
        results[-1] = VerificationResult.skip(
            "login", results[-1].test_name, VerificationLevel.END_TO_END, "no engine"
        )
        contract = self._contract(*results)
        assert not contract.all_passed
        assert contract.verified
        assert contract.skipped == [results[-1]]

    def test_failure_breaks_verified(self):
        results = [
            VerificationResult.ok("login", level.value, level)
            for level in VerificationLevel
        ]
        results[0] = VerificationResult.fail(
            "login", "generation", VerificationLevel.GENERATION, "missing"
        )
        contract = self._contract(*results)
        assert not contract.verified
        assert contract.failed == [results[0]]

    def test_missing_level_is_not_verified(self):
        contract = self._contract(
            VerificationResult.ok("login", "g", VerificationLevel.GENERATION)
        )
        assert not contract.verified
        assert VerificationLevel.END_TO_END in contract.failed_levels


@pytest.mark.timeout(120)
class TestToolInventory:
    def test_every_definition_loads(self):
        tools = all_tools()
        assert len(tools) > 50
        assert all(tool.path.exists() for tool in tools.values())

    @pytest.mark.parametrize("tool_name", sorted(all_tools()))
    def test_generation_and_schema(self, tool_name: str):
        tool = get_tool(tool_name)
        assert tool is not None
        steps = GenericVerificationSteps(tool)
        generation = steps.generation_test()
        schema = steps.schema_test()
        assert generation.passed, generation.failure_reason
        assert schema.passed, schema.failure_reason

    @pytest.mark.parametrize("tool_name", sorted(all_tools()))
    def test_registration_is_discoverable(self, tool_name: str):
        tool = get_tool(tool_name)
        assert tool is not None
        result = GenericVerificationSteps(tool).registration_test()
        assert result.clean, result.failure_reason

    @pytest.mark.parametrize("tool_name", sorted(all_tools()))
    def test_execution_or_stated_skip(self, tool_name: str):
        """Every tool starts, or records precisely which engine is missing."""
        tool = get_tool(tool_name)
        assert tool is not None
        result = GenericVerificationSteps(tool).execution_test(timeout=30)
        assert result.clean, result.failure_reason
        if result.skipped:
            assert result.failure_reason
