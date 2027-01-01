"""R4 — documentation counts must match the source registries by ±0."""

from __future__ import annotations

import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_doc_claims.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("check_doc_claims", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _claims(mod, **overrides):
    base = {
        "yaml_tool_definitions": 88,
        "registry_tools": 96,
        "tui_planning_tools": 91,
        "cli_commands": 18,
        "tui_slash_commands": 25,
    }
    base.update(overrides)
    return base


def _readme(mod):
    return mod.DOC_README.read_text(encoding="utf-8")


def test_current_docs_match_registries():
    mod = _load_module()
    assert mod.check_claims(_readme(mod), mod.compute_claims()) == []


def test_one_off_tool_number_fails():
    mod = _load_module()
    fake = _claims(mod, yaml_tool_definitions=85)
    errors = mod.check_claims(_readme(mod), fake)
    assert any("YAML tool definitions" in e and "85" in e and "88" in e for e in errors)


def test_one_off_registered_count_fails():
    mod = _load_module()
    fake = _claims(mod, registry_tools=100)
    errors = mod.check_claims(_readme(mod), fake)
    assert any("registered tools" in e for e in errors)


def test_changed_doc_number_fails():
    mod = _load_module()
    text = _readme(mod).replace(
        "contains **88 YAML tool definitions**", "contains **85 YAML tool definitions**"
    )
    errors = mod.check_claims(text, mod.compute_claims())
    assert any("YAML tool definitions documented as 85" in e for e in errors)
