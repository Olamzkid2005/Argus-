#!/usr/bin/env python3
"""shuffledns shim: make relative -r/-w paths absolute against the repo root.

The worker runs tools from a sandbox cwd, so the definition's relative
resolver/wordlist paths would not resolve. This rewrites them to absolute
paths before exec'ing shuffledns; everything else passes through untouched.

When the shuffledns engine is not installed, the shim reports that fact and
exits 127 (the shell's "command not found" code) instead of raising
FileNotFoundError: a missing engine is an environment condition, not a crash.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

ENGINE = "shuffledns"
#: POSIX "command not found"; the verification harness records this as an
#: environmental skip with the reason printed below.
ENGINE_MISSING_EXIT = 127


def main() -> int:
    if shutil.which(ENGINE) is None:
        print(
            f"shuffledns shim: engine '{ENGINE}' is not installed on PATH "
            "(install it with scripts/install_tools.py)",
            file=sys.stderr,
        )
        return ENGINE_MISSING_EXIT

    argv = sys.argv[1:]
    out: list[str] = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-r", "-w") and i + 1 < len(argv):
            val = argv[i + 1]
            if not os.path.isabs(val):
                val = os.path.join(ROOT, val)
            out += [a, val]
            i += 2
            continue
        out.append(a)
        i += 1
    return subprocess.call([ENGINE, *out])


if __name__ == "__main__":
    raise SystemExit(main())
