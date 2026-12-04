"""Regression tests for the cloud_enum wordlist shim."""

from __future__ import annotations

import subprocess
import sys
from types import SimpleNamespace

from tools.scripts import cloud_enum_shim


def test_shim_passes_the_installed_mutations_and_brute_options(monkeypatch, tmp_path):
    wordlist = tmp_path / "common.txt"
    wordlist.write_text("www\n", encoding="utf-8")
    captured: dict[str, object] = {}

    monkeypatch.setattr(cloud_enum_shim, "_WORDLIST", str(wordlist))
    monkeypatch.setattr(cloud_enum_shim.shutil, "which", lambda _name: "/fake/cloud_enum")
    monkeypatch.setattr(
        sys,
        "argv",
        ["cloud_enum_shim.py", "--target", "example.com"],
    )

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cloud_enum_shim.subprocess, "run", fake_run)

    assert cloud_enum_shim.main() == 0
    assert captured["cmd"] == [
        "/fake/cloud_enum",
        "-k",
        "example.com",
        "-qs",
        "-m",
        str(wordlist),
        "-b",
        str(wordlist),
    ]
    assert captured["kwargs"]["stdin"] is subprocess.DEVNULL
    assert captured["kwargs"]["check"] is False


def test_missing_repository_wordlist_fails_clearly_without_launching(
    monkeypatch, tmp_path, capsys
):
    missing = tmp_path / "missing-common.txt"
    launched = False

    monkeypatch.setattr(cloud_enum_shim, "_WORDLIST", str(missing))
    monkeypatch.setattr(cloud_enum_shim.shutil, "which", lambda _name: "/fake/cloud_enum")
    monkeypatch.setattr(
        sys,
        "argv",
        ["cloud_enum_shim.py", "--target", "example.com"],
    )

    def fake_run(_cmd, **_kwargs):
        nonlocal launched
        launched = True
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(cloud_enum_shim.subprocess, "run", fake_run)

    assert cloud_enum_shim.main() == 2
    assert launched is False
    stderr = capsys.readouterr().err
    assert "repository wordlist is missing" in stderr
    assert str(missing) in stderr
