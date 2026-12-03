"""Child-process fixture: print the environment this process actually received.

Used by the MCP credential-isolation tests so they cover the boundary the tool
child crosses, not just a helper's return value. Local and inert: it prints
JSON to stdout and exits — no network, no arguments beyond an optional marker
path, and no real credentials (the tests supply throwaway values). When
``ARGUS_ENV_FIXTURE_MARKER`` names a file it appends to it, so a test can prove
that a refused invocation never spawned a child.
"""

from __future__ import annotations

import json
import os
import sys

_marker = os.environ.get("ARGUS_ENV_FIXTURE_MARKER")
if _marker:
    with open(_marker, "a", encoding="utf-8") as _handle:
        _handle.write("spawned\n")

print(json.dumps({"env": dict(os.environ), "argv": sys.argv[1:]}))
