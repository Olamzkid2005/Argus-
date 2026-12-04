#!/usr/bin/env python3
"""shuffledns shim: make relative -r/-w paths absolute against the repo root.

The worker runs tools from a sandbox cwd, so the definition's relative
resolver/wordlist paths would not resolve. This rewrites them to absolute
paths before exec'ing shuffledns; everything else passes through untouched.
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def main() -> int:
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
    return subprocess.call(["shuffledns", *out])


if __name__ == "__main__":
    raise SystemExit(main())
