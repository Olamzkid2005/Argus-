"""Test isolation for the worker's declared-binary search path.

The worker's real search path (``tools.tool_utils.get_augmented_path``)
deliberately appends host install locations — ``~/.local/bin``, the venv's
``bin``, Homebrew, ``/usr/bin`` — after the inherited ``PATH``. That is correct
at runtime, but it makes a test that means "zword is not installed" assert a
*host* fact: on a machine with a real ``~/.local/bin/zword`` the resolver
correctly finds it and the test fails (DEF-014).

:func:`isolate_tool_search_path` narrows the search path to the directories the
test controls (``PATH`` plus ``ARGUS_EXTRA_PATH``), so availability is a
property of the test rather than of the host. The resolution logic itself —
ordering, the native-binary-over-console-script preference and the env
overrides — is unchanged and still exercised.
"""

from __future__ import annotations

import os


def isolate_tool_search_path(monkeypatch) -> None:
    """Restrict declared-binary resolution to ``PATH`` + ``ARGUS_EXTRA_PATH``."""
    from tools import tool_utils

    def _isolated() -> str:
        parts = [
            part
            for part in os.environ.get("ARGUS_EXTRA_PATH", "").split(os.pathsep)
            if part
        ]
        parts.extend(
            part for part in os.environ.get("PATH", "").split(os.pathsep) if part
        )
        return os.pathsep.join(parts)

    monkeypatch.setattr(tool_utils, "get_augmented_path", _isolated)
