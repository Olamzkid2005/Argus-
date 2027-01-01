#!/usr/bin/env python3
"""Verify documentation counts against the source registries.

R4: documentation drifted from the registries (an old claim of 85 tools when
the tree had 88 YAML definitions / 96 registered tools, and a false claim that
``argus spec`` was not a top-level command). This script prints the command
list and tool counts computed from source, and in ``--check`` mode fails when
a number in ``docs/README.md`` disagrees with the registry by even one.

Usage:
    python scripts/check_doc_claims.py           # print source-of-truth counts
    python scripts/check_doc_claims.py --check   # exit 1 on doc drift (CI)
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

WORKERS_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = WORKERS_ROOT.parent
DOC_README = REPO_ROOT / "docs" / "README.md"
TUI_ROOT = REPO_ROOT / "Argus-Tui" / "packages" / "opencode" / "src" / "argus"

if str(WORKERS_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKERS_ROOT))


def _yaml_count() -> int:
    return len(list((WORKERS_ROOT / "tools" / "definitions").glob("*.yaml")))


def _registry_count() -> int:
    from tool_definitions import TOOLS  # type: ignore[import-not-found]

    return len(TOOLS)


def _tui_planning_count() -> int:
    import yaml

    data = yaml.safe_load(
        (TUI_ROOT / "workflows" / "tool-definitions.yaml").read_text(encoding="utf-8")
    )
    return len(data.get("tools", []))


def _cli_command_names() -> list[str]:
    text = (TUI_ROOT / "cli.ts").read_text(encoding="utf-8")
    match = re.search(
        r"export const ARGUS_CLI_COMMANDS = \[(.*?)\]\s*as const", text, re.DOTALL
    )
    if not match:
        raise ValueError("ARGUS_CLI_COMMANDS registry not found in cli.ts")
    return re.findall(r"(Argus\w+Command)", match.group(1))


def _tui_slash_names() -> list[str]:
    text = (TUI_ROOT / "tui-commands.ts").read_text(encoding="utf-8")
    return re.findall(r'^    name: "([^"]+)"', text, re.MULTILINE)


def compute_claims() -> dict[str, int]:
    return {
        "yaml_tool_definitions": _yaml_count(),
        "registry_tools": _registry_count(),
        "tui_planning_tools": _tui_planning_count(),
        "cli_commands": len(_cli_command_names()),
        "tui_slash_commands": len(_tui_slash_names()),
    }


#: (claim key, human label, regex whose first capture group is the doc number)
CLAIM_PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("yaml_tool_definitions", "YAML tool definitions", r"contains \*\*(\d+) YAML tool definitions\*\*"),
    ("registry_tools", "registered tools", r"exposes \*\*(\d+) entries\*\*"),
    ("tui_planning_tools", "TUI planning tools", r"planning registry with \*\*(\d+) tools\*\*"),
    ("cli_commands", "CLI commands", r"CLI registers \*\*(\d+) commands\*\*"),
    ("tui_slash_commands", "TUI slash commands", r"TUI exposes \*\*(\d+) slash commands\*\*"),
)


def check_claims(readme_text: str, claims: dict[str, int]) -> list[str]:
    errors: list[str] = []
    for key, label, pattern in CLAIM_PATTERNS:
        match = re.search(pattern, readme_text)
        if not match:
            errors.append(f"DOC_CLAIM_MISSING: could not find the {label} claim")
            continue
        documented = int(match.group(1))
        actual = claims[key]
        if documented != actual:
            errors.append(
                f"DOC_CLAIM_DRIFT: {label} documented as {documented} but registry has {actual}"
            )
    return errors


def main() -> None:
    parser = argparse.ArgumentParser(description="Check documentation counts against source registries")
    parser.add_argument("--check", action="store_true", help="Exit 1 when docs disagree with the registry")
    args = parser.parse_args()

    claims = compute_claims()
    print("Source-of-truth counts:")
    for key, value in claims.items():
        print(f"  {key}: {value}")
    print("CLI commands: " + ", ".join(_cli_command_names()))

    if not args.check:
        return
    readme = DOC_README.read_text(encoding="utf-8")
    errors = check_claims(readme, claims)
    if errors:
        print("Documentation claim check FAILED:")
        for error in errors:
            print(f"  - {error}")
        sys.exit(1)
    print("Documentation claim check PASSED — docs/README.md matches the registries.")


if __name__ == "__main__":
    main()
