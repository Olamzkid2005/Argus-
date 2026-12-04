"""Tests for docs/llms.txt and ToolDefinition.heads_up_notes.

The document is generated from the registry, so these tests guard two things
that a generator alone cannot: that the checked-in file is not stale, and that
the warnings it prints are the ones the registry actually declares.
"""

import importlib.util
from pathlib import Path

import pytest

from tool_definitions import ALL_PHASES, TOOLS, SignalQuality, ToolDefinition

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "argus-workers" / "scripts" / "generate_llms_txt.py"
DOCUMENT = REPO_ROOT / "docs" / "llms.txt"


@pytest.fixture(scope="module")
def generator():
    spec = importlib.util.spec_from_file_location("generate_llms_txt", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def rendered(generator):
    return generator.render()


class TestCheckedInDocument:
    def test_document_exists(self):
        assert DOCUMENT.exists(), "docs/llms.txt is missing — run the generator"

    def test_checked_in_document_matches_the_registry(self, rendered):
        """A stale document is worse than none: it names tools that moved."""
        assert DOCUMENT.read_text(encoding="utf-8") == rendered, (
            "docs/llms.txt is out of date — run: "
            "python scripts/generate_llms_txt.py"
        )

    def test_render_is_deterministic(self, generator, rendered):
        assert generator.render() == rendered


class TestDispatchableTools:
    def test_every_dispatchable_tool_is_listed(self, rendered):
        missing = [
            name
            for name, tool in TOOLS.items()
            if tool.phases and f"#### `{name}`" not in rendered
        ]
        assert missing == []

    def test_no_dispatchable_tool_is_listed_twice(self, rendered):
        for tool in TOOLS.values():
            if not tool.phases:
                continue
            assert rendered.count(f"#### `{tool.name}`") == 1

    def test_each_tool_is_listed_under_one_of_its_phases(self, rendered):
        for tool in TOOLS.values():
            if not tool.phases:
                continue
            section = rendered.split(f"#### `{tool.name}`", 1)[1]
            body = section.split("####", 1)[0]
            assert "- run: `" in body
            assert any(phase in ALL_PHASES for phase in tool.phases)


class TestUndispatchableTools:
    def test_tools_without_a_phase_are_not_presented_as_runnable(self, rendered):
        dispatchable_section = rendered.split("## Not dispatchable", 1)[0]
        for tool in TOOLS.values():
            if tool.phases:
                continue
            assert f"#### `{tool.name}`" not in dispatchable_section

    def test_every_tool_without_a_phase_is_reported(self, rendered):
        tail = rendered.split("## Not dispatchable", 1)[1]
        for tool in TOOLS.values():
            if tool.phases:
                continue
            assert f"`{tool.name}`" in tail


class TestHeadsUpNotes:
    def test_authored_notes_come_first(self):
        tool = ToolDefinition(
            name="example",
            description="",
            signal_quality=SignalQuality.CONFIRMED,
            target_kind="path",
            heads_up=("read-only", "requires human approval"),
        )
        assert tool.heads_up_notes() == (
            "read-only",
            "requires human approval",
        )

    def test_required_env_becomes_a_credentials_warning(self):
        tool = ToolDefinition(
            name="example", description="", required_env=("PROVIDER_API_KEY",)
        )
        assert (
            "requires credentials in the environment: PROVIDER_API_KEY"
            in tool.heads_up_notes()
        )

    def test_candidate_signal_quality_becomes_an_unverified_warning(self):
        tool = ToolDefinition(
            name="example",
            description="",
            signal_quality=SignalQuality.CANDIDATE,
        )
        assert (
            "produces unverified observations that need investigation"
            in tool.heads_up_notes()
        )

    def test_confirmed_signal_quality_makes_no_unverified_claim(self):
        tool = ToolDefinition(
            name="example",
            description="",
            signal_quality=SignalQuality.CONFIRMED,
        )
        assert not any(
            "unverified" in note for note in tool.heads_up_notes()
        )

    def test_a_url_target_sends_network_traffic(self):
        assert "sends network traffic to the target" in ToolDefinition(
            name="example",
            description="",
            signal_quality=SignalQuality.CONFIRMED,
            target_kind="url",
        ).heads_up_notes()

    def test_an_unconstrained_target_hedges_the_traffic_warning(self):
        """`any` is unconstrained, not local, so the claim is `may`."""
        assert (
            ToolDefinition(
                name="example",
                description="",
                signal_quality=SignalQuality.CONFIRMED,
                target_kind="any",
            ).heads_up_notes()
            == ("may send network traffic to the target",)
        )

    def test_a_path_target_claims_no_traffic(self):
        assert (
            ToolDefinition(
                name="example",
                description="",
                signal_quality=SignalQuality.CONFIRMED,
                target_kind="path",
            ).heads_up_notes()
            == ()
        )

    def test_disabled_tool_reports_why(self):
        tool = ToolDefinition(
            name="example", description="", disabled_reason="requires root"
        )
        assert "not dispatchable: requires root" in tool.heads_up_notes()

    def test_notes_are_deduplicated(self):
        tool = ToolDefinition(
            name="example",
            description="",
            signal_quality=SignalQuality.CONFIRMED,
            target_kind="path",
            heads_up=("read-only", "read-only"),
        )
        assert tool.heads_up_notes() == ("read-only",)

    def test_the_default_signal_quality_is_declared_as_unverified(self):
        """The registry default is CANDIDATE, so the warning is not optional."""
        assert ToolDefinition(
            name="example", description="", target_kind="path"
        ).signal_quality == (SignalQuality.CANDIDATE)
        assert ToolDefinition(
            name="example", description="", target_kind="path"
        ).heads_up_notes() == (
            "produces unverified observations that need investigation",
        )

    def test_a_confirmed_local_tool_makes_no_warning_of_its_own(self):
        assert (
            ToolDefinition(
                name="example",
                description="",
                signal_quality=SignalQuality.CONFIRMED,
                target_kind="path",
            ).heads_up_notes()
            == ()
        )

    def test_every_dispatchable_tool_renders_its_declared_warnings(self, rendered):
        """A warning the registry declares must reach the discovery page."""
        for tool in TOOLS.values():
            if not tool.phases or not tool.heads_up_notes():
                continue
            section = rendered.split(f"#### `{tool.name}`", 1)[1]
            body = section.split("####", 1)[0]
            assert "- heads-up: " in body
            for note in tool.heads_up_notes():
                assert note in body
