"""F-23: the Python test suite runs against a temporary ARGUS_DATA_DIR.

Every default local store path must resolve under that directory, and any
subprocess a test starts must inherit it. Without this, a test reads or writes
the operator's ~/.argus state and the result depends on the developer machine.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from database.sqlite_backend import local_db_path
from tools.run_engagement import default_db_path
from utils.argus_paths import argus_data_dir


def test_session_uses_temporary_data_dir():
    configured = os.environ.get("ARGUS_DATA_DIR", "")
    assert configured, "conftest must set ARGUS_DATA_DIR for the session"
    data_dir = Path(configured).expanduser()
    assert data_dir.is_dir()
    assert data_dir != Path.home() / ".argus"
    assert argus_data_dir() == data_dir


def test_default_local_db_paths_resolve_under_temporary_data_dir(monkeypatch):
    for name in (
        "ARGUS_SPEC_DB",
        "ARGUS_CONTINUITY_DB",
        "ARGUS_LOCAL_DB",
        "ARGUS_RUN_DB",
    ):
        monkeypatch.delenv(name, raising=False)
    data_dir = argus_data_dir()

    assert Path(local_db_path()).is_relative_to(data_dir)
    assert default_db_path().is_relative_to(data_dir)


def test_subprocess_inherits_temporary_data_dir():
    expected = os.environ["ARGUS_DATA_DIR"]
    result = subprocess.run(
        [sys.executable, "-c", "import os; print(os.environ.get('ARGUS_DATA_DIR', ''))"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == expected
