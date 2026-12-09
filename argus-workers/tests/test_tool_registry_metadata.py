"""Phase 8: every generated tool spec carries declared metadata.

The metadata is descriptive only. These tests check it is *present and honest*
(``not_declared`` rather than a silent empty list), and that it never turns
into an execution grant.
"""

from __future__ import annotations

import re
from pathlib import Path

from tool_definitions import TOOLS, is_pipeline_step

ROOT = Path(__file__).resolve().parents[2]
SPECS = (
    ROOT
    / "Argus-Tui"
    / "packages"
    / "opencode"
    / "src"
    / "tool"
    / "argus-tools.specs.generated.ts"
)


def test_registry_metadata_marks_undeclared_values():
    tool = TOOLS["sqlmap"]
    metadata = tool.registry_metadata()
    assert metadata["input_schema"] == "derived:parameters"
    assert metadata["permissions"] == ["not_declared"]
    assert metadata["output_schema"] == ["not_declared"]
    assert metadata["side_effects"] == ["not_declared"]
    assert metadata["auth_requirements"] == ["not_declared"]
    assert metadata["prerequisites"] == ["not_declared"]
    assert metadata["enforcement"] == "descriptive_only"
    assert metadata["heads_up"]


def test_generated_specs_carry_metadata_for_every_tool():
    text = SPECS.read_text(encoding="utf-8")
    blocks = re.findall(
        r"export const \w+Spec: RegistryToolSpec = \{(.*?)\n\s*\}", text, re.S
    )
    executable = [
        t for t in TOOLS.values() if t.phases and not is_pipeline_step(t.name)
    ]
    assert len(blocks) == len(executable)
    for block in blocks:
        for field in (
            "headsUp:",
            "permissions:",
            "outputSchema:",
            "sideEffects:",
            "authRequirements:",
            "prerequisites:",
        ):
            assert field in block, field
        assert 'metadataEnforcement: "descriptive_only"' in block


def test_metadata_is_not_an_execution_grant():
    """Declared permissions must not be read as scope or policy approval."""
    tool = TOOLS["sqlmap"]
    metadata = tool.registry_metadata()
    assert metadata["enforcement"] == "descriptive_only"
    assert metadata["enforcement"] == "descriptive_only"
