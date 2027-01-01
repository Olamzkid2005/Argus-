"""R5 — the TS planning registry and Python execution registry must not diverge.

Exercises the bidirectional coverage check added to validate_tool_alignment.py:
a fake name on either side must make validation fail, and the current tree
must pass with the explicitly declared allowlist.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "validate_tool_alignment.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("validate_tool_alignment", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_fake_planning_name_fails():
    mod = _load_module()
    errors = mod.validate_registry_coverage({"real_tool"}, {"real_tool", "fake_planned"})
    assert any("PLANNING_WITHOUT_EXECUTION [fake_planned]" in e for e in errors)


def test_fake_runnable_name_fails():
    mod = _load_module()
    errors = mod.validate_registry_coverage({"real_tool", "fake_runnable"}, {"real_tool"})
    assert any("RUNNABLE_NOT_PLANNED [fake_runnable]" in e for e in errors)


def test_declared_allowlists_are_respected():
    mod = _load_module()
    errors = mod.validate_registry_coverage(
        {"runnable", "non_plannable_tool"},
        {"runnable", "virtual_tool"},
        non_plannable=frozenset({"non_plannable_tool"}),
        virtual=frozenset({"virtual_tool"}),
    )
    assert errors == []


def test_allowlist_is_smaller_than_the_eight_virtual_tools():
    mod = _load_module()
    assert len(mod.PURELY_VIRTUAL_PLANNING_TOOLS) < 8
    assert len(mod.NON_PLANNABLE_PYTHON_TOOLS) < 8
    assert isinstance(mod.NON_PLANNABLE_PYTHON_TOOLS, frozenset)


def test_current_tree_passes():
    mod = _load_module()
    assert mod.validate() == []
