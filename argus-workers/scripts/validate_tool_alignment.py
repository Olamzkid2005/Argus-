"""
Tool Alignment Validation Script

Validates that overlapping fields between the Python execution YAMLs
(tools/definitions/*.yaml) and the TUI workflow YAML (tool-definitions.yaml)
remain consistent.

Architecture (ADR-006):
    The two YAML schemas model different domains:
    - Python YAML = Execution domain (command, args, parameters, timeout, risk_level)
    - TUI YAML   = Workflow domain (consumes, provides, scoring.confidence_score)

    They share only a few overlapping fields (name, capabilities, risk_level).
    Neither is "generated" from the other. This script validates only the
    fields that SHOULD agree across both schemas.

Usage:
    python scripts/validate_tool_alignment.py          # print warnings + errors
    python scripts/validate_tool_alignment.py --check  # exit 1 on errors (for CI)
"""

import argparse
import sys
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None  # type: ignore[assignment]


_SCRIPT_DIR = Path(__file__).resolve().parent.parent

PYTHON_DEFS_DIR = _SCRIPT_DIR / "tools" / "definitions"

#: Runnable Python tools that the TUI planner deliberately does not plan.
#: Each entry is reviewed; a name that stops being runnable must be removed.
NON_PLANNABLE_PYTHON_TOOLS: frozenset[str] = frozenset(
    {
        "ai_surface_detected",
        "coverage_report",
        "http_request",
        "list",
        "source_map_extractor",
    }
)

#: Purely-virtual TS planning tools with no runnable Python backing. Must stay
#: smaller than the eight virtual tools the Python registry carries inline.
PURELY_VIRTUAL_PLANNING_TOOLS: frozenset[str] = frozenset()
TUI_DEFS_PATH = (
    _SCRIPT_DIR
    / ".."
    / "Argus-Tui"
    / "packages"
    / "opencode"
    / "src"
    / "argus"
    / "workflows"
    / "tool-definitions.yaml"
)


def load_python_definitions() -> dict:
    """Load all Python execution YAML definitions from tools/definitions/.

    Returns:
        Dict mapping tool name -> parsed YAML data.
    """
    if yaml is None:
        print("ERROR: PyYAML is required. Run: pip install pyyaml")
        sys.exit(1)

    tools = {}
    defs_dir = PYTHON_DEFS_DIR
    if not defs_dir.exists():
        print(f"WARNING: Definitions directory not found: {defs_dir}")
        return tools

    for yaml_file in sorted(defs_dir.glob("*.yaml")):
        try:
            with open(yaml_file) as f:
                data = yaml.safe_load(f)
            if data and "name" in data:
                tools[data["name"]] = data
        except Exception as e:
            print(f"ERROR: Failed to parse {yaml_file}: {e}")

    return tools


def load_tui_definitions() -> dict:
    """Load the TUI workflow YAML definition.

    Returns:
        Dict mapping tool name -> parsed YAML data.
    """
    if yaml is None:
        print("ERROR: PyYAML is required. Run: pip install pyyaml")
        sys.exit(1)

    path = TUI_DEFS_PATH
    if not path.exists():
        print(f"WARNING: TUI definitions file not found: {path}")
        return {}

    with open(path) as f:
        data = yaml.safe_load(f)

    tools = {}
    for tool in data.get("tools", []):
        if "name" in tool:
            tools[tool["name"]] = tool
    return tools


def load_python_registry_names() -> set[str]:
    """Names in the runnable Python execution registry (tool_definitions.TOOLS)."""
    if str(_SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(_SCRIPT_DIR))
    try:
        from tool_definitions import TOOLS  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - fall back to the YAML names
        return set(load_python_definitions().keys())
    return set(TOOLS.keys())


def validate_registry_coverage(
    python_names: set[str],
    tui_names: set[str],
    *,
    non_plannable: frozenset[str] = NON_PLANNABLE_PYTHON_TOOLS,
    virtual: frozenset[str] = PURELY_VIRTUAL_PLANNING_TOOLS,
) -> list[str]:
    """Check both registries agree in both directions.

    - Every TS planning entry must map to a runnable Python registry entry,
      unless it is a declared purely-virtual tool.
    - Every runnable Python tool must be planned, unless it is explicitly
      declared non-plannable.
    """
    errors: list[str] = []
    unbacked = sorted(tui_names - python_names - virtual)
    for name in unbacked:
        errors.append(
            f"PLANNING_WITHOUT_EXECUTION [{name}]: TUI plans it but no runnable "
            "Python registry entry exists"
        )
    unplanned = sorted(python_names - tui_names - non_plannable)
    for name in unplanned:
        errors.append(
            f"RUNNABLE_NOT_PLANNED [{name}]: Python can run it but it is neither "
            "planned nor declared non-plannable"
        )
    for name in sorted(non_plannable & tui_names):
        errors.append(
            f"STALE_NON_PLANNABLE [{name}]: declared non-plannable but is planned"
        )
    for name in sorted(virtual & python_names):
        errors.append(
            f"STALE_VIRTUAL [{name}]: declared purely virtual but has a runnable entry"
        )
    return errors


def validate() -> list[str]:
    """Check consistency between Python execution YAMLs and TUI workflow YAML.

    Validates only fields that SHOULD agree:
    - Tool existence (tools present in both where expected)
    - Capability names match
    - Risk level classification is consistent

    Returns:
        List of error messages. Empty list means no issues found.
    """
    errors: list[str] = []
    python_tools = load_python_definitions()
    tui_tools = load_tui_definitions()

    if not python_tools:
        errors.append("No Python tool definitions found — cannot validate")
        return errors

    if not tui_tools:
        errors.append("No TUI tool definitions found — cannot validate")
        return errors

    python_names = set(python_tools.keys())
    tui_names = set(tui_tools.keys())
    common_names = python_names & tui_names

    if not common_names:
        errors.append("No overlapping tool names between Python and TUI definitions")
        return errors

    # Bidirectional registry coverage: planning <-> runnable execution.
    errors.extend(
        validate_registry_coverage(load_python_registry_names(), tui_names)
    )

    for name in sorted(common_names):
        py = python_tools[name]
        ts = tui_tools[name]

        # Validate capability names match (accept supersets — either side may have
        # additional capabilities the other doesn't).
        # Blocker: Some tools have different capability granularity between Python
        # (sast/sca/secret_detection) and TUI (vulnerability_scanning). Both are valid;
        # require at least one overlapping capability rather than exact set equality.
        py_caps = set(_normalize_capabilities(py.get("capabilities", [])))
        ts_caps = set(ts.get("capabilities", []))

        if py_caps != ts_caps and not py_caps & ts_caps:
            # Only flag as error if there is ZERO overlap (completely different domains)
            only_py = py_caps - ts_caps
            only_ts = ts_caps - py_caps
            if only_py:
                errors.append(
                    f"CAPABILITY_MISMATCH [{name}]: in Python YAML only: {sorted(only_py)}"
                )
            if only_ts:
                errors.append(
                    f"CAPABILITY_MISMATCH [{name}]: in TUI YAML only: {sorted(only_ts)}"
                )

        # Validate risk level classification consistency
        py_risky = _is_destructive(py)
        ts_risky = ts.get("destructive", False)
        if py_risky != ts_risky:
            errors.append(
                f"RISK_MISMATCH [{name}]: Python risk_level={py.get('risk_level', 'unknown')}, "
                f"TUI destructive={ts_risky}"
            )

    return errors


def _normalize_capabilities(caps: list) -> list[str]:
    """Normalize capability names from Python YAML (may use '-' or '_' variants)."""
    normalized = []
    for c in caps:
        if isinstance(c, str):
            normalized.append(c.lower().replace("-", "_"))
    return normalized


def _is_destructive(py_def: dict) -> bool:
    """Determine if a Python tool definition is considered destructive/risky."""
    risk = py_def.get("risk_level", "").lower()
    return risk in ("high", "critical")


def main():
    parser = argparse.ArgumentParser(description="Validate tool definition alignment")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit with code 1 if any errors found (for CI)",
    )
    args = parser.parse_args()

    errors = validate()

    if errors:
        print("Tool alignment validation FAILED:")
        for err in errors:
            print(f"  ❌ {err}")
        if args.check:
            sys.exit(1)
    else:
        print(
            "Tool alignment validation PASSED — overlapping fields and bidirectional "
          "registry coverage are consistent"
        )
        sys.exit(0)


if __name__ == "__main__":
    main()
