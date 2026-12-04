#!/usr/bin/env python3
"""Run cloud_enum with the repo wordlist it needs.

The pip ``cloud_enum`` package ships no data files: its built-in default
``enum_tools/fuzz.txt`` is absent, so a bare ``-k`` run exits with
"Cannot access mutations file". The worker and the TUI run from different
working directories, so a static relative wordlist only resolves for one of
them. This shim resolves the repo wordlist to an absolute path and invokes
cloud_enum with it, keeping the definition one-argument. A missing wordlist is
a hard, named failure: cloud_enum's built-in default is the same absent file,
so silently omitting the flags would only defer the error.

cloud_enum has no timing-safe JSON output; stdout is passed through unchanged.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

# tools/scripts/ -> argus-workers/ -> repo root
_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
_WORDLIST = os.path.join(_ROOT, "argus-workers", "wordlists", "common.txt")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    args = parser.parse_args()

    binary = shutil.which("cloud_enum") or "cloud_enum"
    if not os.path.isfile(_WORDLIST):
        sys.stderr.write(
            f"cloud_enum shim: repository wordlist is missing: {_WORDLIST}\n"
        )
        return 2
    cmd = [binary, "-k", args.target, "-qs", "-m", _WORDLIST, "-b", _WORDLIST]

    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, check=False)
    except FileNotFoundError:
        sys.stderr.write("cloud_enum is not installed on PATH\n")
        return 127
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
