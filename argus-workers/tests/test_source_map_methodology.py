"""Methodology regression tests for the Argus source-leak correction overlay.

The upstream document is immutable. These tests run on the Argus-owned overlay
that is delivered in its place, and on the canonical reference used by the
specialised methodologies.
"""

from __future__ import annotations

import ast
import re
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OVERLAY_ROOT = REPO_ROOT / "Argus-Tui/packages/opencode/skills/overlays"
SOURCE_LEAK = OVERLAY_ROOT / "web-exploit/source-leak--hunt-source-leak/SKILL.md"
CANONICAL = (
    OVERLAY_ROOT
    / "web-exploit/source-leak--hunt-source-leak/references/source-map-extraction.md"
)


def _fenced_python(text: str) -> list[str]:
    return re.findall(r"```python\n(.*?)```", text, re.DOTALL)


def _function_block(text: str, name: str) -> str:
    blocks = [block for block in _fenced_python(text) if f"def {name}(" in block]
    assert blocks, f"no fenced Python block defines {name}"
    return blocks[0]


def _load_function(text: str, name: str) -> object:
    namespace: dict[str, object] = {}
    exec(compile(_function_block(text, name), f"<{name}>", "exec"), namespace)
    return namespace[name]


def test_overlay_exists_and_is_argus_owned():
    assert SOURCE_LEAK.is_file()
    assert CANONICAL.is_file()
    manifest = (OVERLAY_ROOT / "manifest.json").read_text(encoding="utf-8")
    assert "web-exploit/source-leak--hunt-source-leak" in manifest
    assert '"mode": "replace"' in manifest


def test_no_shell_loop_shadows_path():
    text = SOURCE_LEAK.read_text(encoding="utf-8")
    assert not re.search(r"\bfor\s+PATH\s+in\b", text)
    assert "CHECK_PATH" in text
    assert "PROBE_PATH" in text
    assert "DEBUG_PATH" in text
    assert "ASSET_PATH" in text
    assert "printf 'PATH remains: %s\\n' \"$PATH\"" in text


def test_replacement_keeps_the_upstream_methodology_sections():
    text = SOURCE_LEAK.read_text(encoding="utf-8")
    for heading in (
        "## Crown Jewel Targets",
        "## Pitfalls",
        "## Phase 6 — .DS_Store file listing",
        "## Phase 7 — webpack chunk analysis",
        "## Phase 8 — Raw JavaScript fallback",
    ):
        assert heading in text, heading


def test_all_python_blocks_compile():
    text = SOURCE_LEAK.read_text(encoding="utf-8")
    blocks = _fenced_python(text)
    assert blocks
    for index, block in enumerate(blocks):
        # The second Phase 2 block intentionally references TARGET_URL from the
        # environment and is still syntactically valid Python.
        ast.parse(textwrap.dedent(block), filename=f"overlay-block-{index}.py")


def test_python_fallback_detects_all_four_credential_classes():
    text = SOURCE_LEAK.read_text(encoding="utf-8")
    scan = _load_function(text, "scan_javascript")
    fixture = (
        'const firebase = "AIza' + "a" * 35 + '";\n'
        'const aws = "AKIA' + "B" * 16 + '";\n'
        'const stripe = "sk_live_' + "c" * 24 + '";\n'
        "const env = process.env.DATABASE_PASSWORD;\n"
        'fetch("https://api.example.test/v1/users");\n'
    )
    findings = scan("main.js", fixture)
    providers = {item["provider"] for item in findings}
    assert {"firebase", "aws", "stripe", "non_public_env"}.issubset(providers)
    assert any(item["provider"] == "internal_url" for item in findings) is False
    # Values are redacted in the methodology output too.
    assert all(
        "value" not in item for item in findings if item["provider"] != "internal_url"
    )


def test_next_build_id_extraction_works_without_grep_backreference():
    text = SOURCE_LEAK.read_text(encoding="utf-8")
    extract = _load_function(text, "extract_next_build_id")
    assert extract('{"buildId":"abc123"}') == "abc123"
    assert (
        extract('<script src="/_next/static/xyz789/_buildManifest.js"></script>')
        == "xyz789"
    )
    assert extract("<html></html>") == ""
    # No fenced bash block may rely on the PCRE-only \K escape.
    bash_blocks = re.findall(r"```bash\n(.*?)```", text, re.DOTALL)
    assert all("\\K" not in block for block in bash_blocks)


def test_bundle_wildcard_discovery_is_removed():
    text = SOURCE_LEAK.read_text(encoding="utf-8")
    bash_blocks = re.findall(r"```bash\n(.*?)```", text, re.DOTALL)
    assert all("main.*.js" not in block for block in bash_blocks)
    assert "asset-manifest.json" in text
    assert "discover_js_urls" in text


def test_canonical_procedure_processes_maps_independently():
    text = CANONICAL.read_text(encoding="utf-8")
    assert "cat /tmp/*.map" not in text
    assert "json.load(sys.stdin)" not in text
    assert "for bundle in bundles" in text
    assert "source_map_url(" in text
    assert "indexed_unsupported" in text
    assert "sourceRoot" in text
    assert "path traversal" in text.lower()
    assert "duplicates" in text.lower()


def test_specialised_skills_reference_the_canonical_procedure():
    for relative in (
        "methodology/js-endpoint-mining--07-js-analysis/SKILL.md",
        "web-exploit/supabase--hunt-supabase/SKILL.md",
        "web-exploit/firebase--hunt-firebase/SKILL.md",
    ):
        text = (OVERLAY_ROOT / relative).read_text(encoding="utf-8")
        assert "references/source-map-extraction.md" in text
        # The note may name the forbidden command, but it must forbid it.
        assert "independently" in text or "separately" in text


def test_ctf_skill_language_directive_is_covered_by_sanitizer():
    ctf = (
        REPO_ROOT / "Argus-Tui/packages/opencode/skills/library/web-exploit/"
        "ctf-competition-scenarios--competition-bundle-sourcemap-recovery/SKILL.md"
    )
    assert "Reply in Simplified Chinese" in ctf.read_text(encoding="utf-8")
    sanitizer = REPO_ROOT / "Argus-Tui/packages/opencode/src/argus/skills/sanitize.ts"
    patterns = sanitizer.read_text(encoding="utf-8")
    assert "(reply|respond|answer|write|output)" in patterns
