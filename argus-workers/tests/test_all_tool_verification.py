"""Generated Tool Verification Suite — every tool definition.

Each tool is verified once per level (generation, registration, schema,
execution, integration, end-to-end). The generic levels come from the tool's
real definition and entrypoint; the capability levels come from the tool's
family verifier (login/register scenarios, live fixture runs, parser paths,
or agent-tool wiring).

A level that cannot run because an engine is not installed is reported as a
skip with the missing dependency, never as a pass.
"""

from __future__ import annotations

import pytest

from tests.test_generated_tool_verification import (
    VerificationLevel,
    VerificationSuite,
    all_tools,
)
from tests.tool_verification_specs import (
    TOOL_SPECS,
    build_verifier,
)

pytestmark = pytest.mark.timeout(180)

_CONTRACTS: dict[str, object] = {}


def contract_for(tool_name: str):
    """Run the full contract once per tool, then reuse it across level tests."""
    if tool_name not in _CONTRACTS:
        suite = VerificationSuite()
        _CONTRACTS[tool_name] = suite.verify_tool(
            tool_name,
            capability_verifier=build_verifier(TOOL_SPECS[tool_name]),
        )
    return _CONTRACTS[tool_name]


def _assert_level(tool_name: str, level: VerificationLevel) -> None:
    contract = contract_for(tool_name)
    results = contract.results_for(level)
    assert results, f"{tool_name}: no {level.value} result was produced"

    failures = [r for r in results if not r.clean]
    if failures:
        details = "; ".join(
            f"{r.test_name}: {r.failure_reason}" for r in failures
        )
        pytest.fail(f"{tool_name} failed {level.value}: {details}")

    passed = [r for r in results if r.passed]
    if not passed:
        reasons = "; ".join(r.failure_reason or "skipped" for r in results)
        pytest.skip(f"{tool_name} {level.value} not runnable here: {reasons}")


# ── Coverage of the registry ────────────────────────────────────────────


def test_every_definition_has_a_verifier_spec():
    """No tool definition may exist without a capability verifier spec."""
    definitions = set(all_tools())
    specs = set(TOOL_SPECS)
    assert definitions == specs, (
        f"missing specs: {sorted(definitions - specs)}; "
        f"stale specs: {sorted(specs - definitions)}"
    )


def test_every_family_has_a_verifier():
    """Each spec resolves to a verifier for its level methods."""
    from tests.test_generated_tool_verification import CapabilityVerifier

    for name, spec in TOOL_SPECS.items():
        verifier = build_verifier(spec)
        assert isinstance(verifier, CapabilityVerifier), name
        assert verifier.tool_name == name


# ── Per-tool verification ───────────────────────────────────────────────


@pytest.mark.parametrize("tool_name", sorted(TOOL_SPECS))
class TestEveryGeneratedTool:
    """One test per verification level for every tool definition."""

    def test_generation(self, tool_name: str):
        _assert_level(tool_name, VerificationLevel.GENERATION)

    def test_registration(self, tool_name: str):
        _assert_level(tool_name, VerificationLevel.REGISTRATION)

    def test_schema(self, tool_name: str):
        _assert_level(tool_name, VerificationLevel.SCHEMA)

    def test_execution(self, tool_name: str):
        _assert_level(tool_name, VerificationLevel.EXECUTION)

    def test_integration(self, tool_name: str):
        _assert_level(tool_name, VerificationLevel.INTEGRATION)

    def test_end_to_end(self, tool_name: str):
        _assert_level(tool_name, VerificationLevel.END_TO_END)

    def test_contract_is_accounted_for(self, tool_name: str):
        """Every level is either passed or skipped for a stated reason."""
        contract = contract_for(tool_name)
        assert contract.verified, contract.failed
