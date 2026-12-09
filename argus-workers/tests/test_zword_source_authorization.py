"""Authorization and filesystem boundaries for Zword inputs and evidence.

``zword_import_artifact`` is the one Zword entry point that reads a file the
engagement did not produce, so it needs an explicit source authorization — not
just a destination containment check. These tests pin that contract:

* only approved source directories (``ARGUS_ZWORD_SOURCE_ROOTS``, or the
  dedicated staging directory) may be imported from, and the *real* path decides
  containment, so a symlink cannot smuggle a file in or out;
* the destination chain may contain no symlink, and nothing may be written
  outside the import root even when the operation is refused;
* a content-addressed destination is verified by its full SHA-256, so a
  truncated name is never trusted to mean "same content";
* evidence directories and files are private, and an evidence location that
  would leave the data directory is refused unless the operator asked for it.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

WORKER_ROOT = Path(__file__).resolve().parents[1]
if str(WORKER_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKER_ROOT))

from tools import zword_backend  # noqa: E402


@pytest.fixture()
def data_dir(tmp_path, monkeypatch):
    base = tmp_path / "data"
    monkeypatch.setenv("ARGUS_DATA_DIR", str(base))
    for var in (
        "ARGUS_ZWORD_BIN",
        "ARGUS_ZWORD_MCP_BIN",
        "ARGUS_ZWORD_DISABLED",
        "ARGUS_ZWORD_STORE",
        "ARGUS_ZWORD_IMPORT_ROOT",
        "ARGUS_ZWORD_SOURCE_ROOTS",
        "ARGUS_ZWORD_EVIDENCE_DIR",
        "ARGUS_ZWORD_MAX_BYTES",
        "ARGUS_ZWORD_BUDGET_BYTES",
        "ARGUS_ZWORD_TIMEOUT",
        "ARGUS_ZWORD_COMMIT",
        "ARGUS_EXTRA_PATH",
    ):
        monkeypatch.delenv(var, raising=False)
    return base


def _sample(directory: Path, name: str = "sample.bin", payload: bytes = b"MZ\x01\x02") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_bytes(payload)
    return path


def _fake_zword(tmp_path: Path) -> Path:
    """A zword stand-in: a version string, else one valid JSON document."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    path = bindir / "zword"
    path.write_text(
        f"""#!{sys.executable}
import json, sys
if sys.argv[1:] == ["--version"]:
    print("zword 0.2.0")
    sys.exit(0)
print(json.dumps({{"status": "ok", "kind": "elf", "image": {{"architecture": "x86_64"}}}}))
""",
        encoding="utf-8",
    )
    path.chmod(0o755)
    return path


# ── source authorization ────────────────────────────────────────────────────


def test_default_staging_directory_is_the_only_source(data_dir):
    staged = _sample(data_dir / "zword" / "sources")

    artifact = zword_backend.import_artifact(staged, engagement_id="ENG-1")

    assert Path(artifact.path).is_relative_to(data_dir / "zword" / "imports" / "ENG-1")
    assert Path(artifact.path).read_bytes() == staged.read_bytes()


def test_an_unapproved_absolute_source_is_refused(data_dir, tmp_path):
    outside = _sample(tmp_path / "elsewhere")

    with pytest.raises(zword_backend.ZwordArtifactError, match="outside the approved source directories"):
        zword_backend.import_artifact(outside, engagement_id="ENG-1")

    imports = data_dir / "zword" / "imports"
    assert not imports.exists() or not any(imports.rglob("*.bin"))


def test_argus_zword_source_roots_approves_a_directory(data_dir, tmp_path, monkeypatch):
    approved = tmp_path / "approved"
    source = _sample(approved, name="firmware.bin")
    monkeypatch.setenv("ARGUS_ZWORD_SOURCE_ROOTS", str(approved))

    artifact = zword_backend.import_artifact(source, engagement_id="ENG-1")

    assert Path(artifact.path).read_bytes() == source.read_bytes()


def test_a_symlinked_source_is_refused(data_dir):
    staged = _sample(data_dir / "zword" / "sources")
    link = staged.parent / "link.bin"
    try:
        link.symlink_to(staged)
    except OSError:  # pragma: no cover - platform without symlink support
        pytest.skip("symlinks unavailable")

    with pytest.raises(zword_backend.ZwordArtifactError, match="symlink"):
        zword_backend.import_artifact(link, engagement_id="ENG-1")


def test_traversal_text_is_refused_before_any_filesystem_access(data_dir):
    with pytest.raises(zword_backend.ZwordArtifactError, match="traversal"):
        zword_backend.import_artifact("../../etc/passwd", engagement_id="ENG-1")


def test_a_destination_copy_of_different_content_is_never_reused(data_dir):
    staged = _sample(data_dir / "zword" / "sources")
    artifact = zword_backend.import_artifact(staged, engagement_id="ENG-1")
    destination = Path(artifact.path)

    # Same name (full digest), different bytes: a re-import must refuse rather
    # than hand back a sample whose content no longer matches its identity.
    destination.chmod(0o600)
    destination.write_bytes(b"tampered")

    with pytest.raises(zword_backend.ZwordArtifactError, match="digest mismatch"):
        zword_backend.import_artifact(staged, engagement_id="ENG-1")


# ── destination symlink escapes ─────────────────────────────────────────────


def test_a_symlinked_engagement_directory_is_refused_and_writes_nothing(data_dir, tmp_path):
    staged = _sample(data_dir / "zword" / "sources")
    outside = tmp_path / "outside"
    outside.mkdir()

    imports = data_dir / "zword" / "imports"
    imports.mkdir(parents=True)
    link = imports / "ENG-EVIL"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:  # pragma: no cover
        pytest.skip("symlinks unavailable")

    with pytest.raises(zword_backend.ZwordArtifactError, match="symlink"):
        zword_backend.import_artifact(staged, engagement_id="ENG-EVIL")

    # The refusal must not have created anything through the link.
    assert list(outside.iterdir()) == []


def test_a_symlinked_import_root_is_refused(data_dir, tmp_path, monkeypatch):
    staged = _sample(data_dir / "zword" / "sources")
    outside = tmp_path / "outside-root"
    outside.mkdir()
    (data_dir / "zword").mkdir(parents=True, exist_ok=True)
    link = data_dir / "zword" / "imports"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:  # pragma: no cover
        pytest.skip("symlinks unavailable")

    with pytest.raises(zword_backend.ZwordArtifactError, match="symlink"):
        zword_backend.import_artifact(staged, engagement_id="ENG-1")

    assert list(outside.iterdir()) == []


# ── evidence privacy ────────────────────────────────────────────────────────


def _run_with_fake_zword(monkeypatch, tmp_path, data_dir, **kwargs):
    """Import a staged sample, then analyse the imported copy (the real flow)."""
    monkeypatch.setenv("ARGUS_ZWORD_BIN", str(_fake_zword(tmp_path)))
    staged = _sample(data_dir / "zword" / "sources", name="sample.elf")
    imported = zword_backend.import_artifact(staged, engagement_id="ENG-1")
    return zword_backend.run(
        "inspect_artifact", artifact=imported.path, engagement_id="ENG-1", **kwargs
    )


def test_evidence_directories_and_files_are_private(data_dir, tmp_path, monkeypatch):
    result = _run_with_fake_zword(monkeypatch, tmp_path, data_dir)

    assert result.success is True
    refs = result.provenance["evidence"]
    record_dir = Path(refs[0]["path"]).parent
    assert stat.S_IMODE(record_dir.stat().st_mode) == 0o700
    for ref in refs:
        mode = stat.S_IMODE(Path(ref["path"]).stat().st_mode)
        assert mode == 0o600, f"{ref['type']} artefact is {oct(mode)}, expected 0600"
        assert Path(ref["path"]).is_relative_to(data_dir / "zword" / "evidence" / "ENG-1")


def test_a_symlinked_default_evidence_directory_is_refused(data_dir, tmp_path, monkeypatch):
    outside = tmp_path / "outside-evidence"
    outside.mkdir()
    zword_dir = data_dir / "zword"
    zword_dir.mkdir(parents=True)
    link = zword_dir / "evidence"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except OSError:  # pragma: no cover
        pytest.skip("symlinks unavailable")

    result = _run_with_fake_zword(monkeypatch, tmp_path, data_dir)

    # The analysis still answers, but the record is refused rather than written
    # through the link, and the refusal is visible on the result.
    assert result.success is True
    assert "evidence_error" in result.provenance
    assert "outside the Argus data directory" in result.provenance["evidence_error"]
    assert list(outside.iterdir()) == []


def test_an_explicit_custom_evidence_directory_is_allowed_and_reported(
    data_dir, tmp_path, monkeypatch
):
    custom = tmp_path / "custom-evidence"
    monkeypatch.setenv("ARGUS_ZWORD_EVIDENCE_DIR", str(custom))

    result = _run_with_fake_zword(monkeypatch, tmp_path, data_dir)

    assert result.success is True
    refs = result.provenance["evidence"]
    assert Path(refs[0]["path"]).is_relative_to(custom)
    assert stat.S_IMODE(custom.stat().st_mode) == 0o700
    warnings = result.provenance["evidence_privacy"]["warnings"]
    assert any("outside the Argus data directory" in w for w in warnings)


# ── analysis results still land where the engagement expects ───────────────


def test_the_evidence_record_carries_the_engagement_and_binary_identity(
    data_dir, tmp_path, monkeypatch
):
    result = _run_with_fake_zword(monkeypatch, tmp_path, data_dir)

    record_path = Path(result.provenance["evidence"][0]["path"])
    record = json.loads(record_path.read_text())

    assert record["engagement_id"] == "ENG-1"
    assert record["binary"]["sha256"] == result.artifact.sha256
    assert record["binaries"][0]["role"] == "primary"
    assert record["binaries"][0]["sha256"] == result.artifact.sha256
    assert record["operation"] == "inspect_artifact"
    assert record["zword"]["version"] == "0.2.0"
    assert os.path.isabs(record["binary"]["path"])
