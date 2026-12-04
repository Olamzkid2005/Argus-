#!/usr/bin/env python3
"""masscan shim.

masscan uses raw sockets and therefore needs root. Argus workers run
unprivileged, so a bare masscan invocation fails with "permission denied" on
every target. This shim:

1. Uses ``sudo -n masscan`` when passwordless sudo is available, otherwise
   plain ``masscan``.
2. If masscan still fails (no privilege / no interface), transparently falls
   back to ``naabu`` (TCP connect, no privileges) so the tool always returns
   usable port data instead of an error.

Output is the underlying tool's JSON (NDJSON), unchanged.
"""

from __future__ import annotations

import shutil
import subprocess
import sys


def _parse(argv: list[str]) -> tuple[str | None, str | None, str]:
    target = ports = None
    rate = "1000"
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--range", "-p", "--rate") and i + 1 < len(argv):
            val = argv[i + 1]
            if a == "--range":
                target = val
            elif a == "-p":
                ports = val
            else:
                rate = val
            i += 2
            continue
        i += 1
    return target, ports, rate


def _have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def main() -> int:
    target, ports, rate = _parse(sys.argv[1:])
    ports = ports or "80,443,8080,8443"
    if not target:
        print("masscan shim: a target is required", file=sys.stderr)
        return 2

    if not _have("masscan"):
        return _fallback(target, ports, "masscan not on PATH")

    sudo_ok = (
        _have("sudo")
        and subprocess.run(
            ["sudo", "-n", "true"], capture_output=True
        ).returncode
        == 0
    )
    cmd = (["sudo", "-n"] if sudo_ok else []) + [
        "masscan", target, "-p", ports, "--rate", rate, "--output-format", "json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    combined = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode == 0 and "{" in combined:
        sys.stdout.write(proc.stdout)
        return 0
    return _fallback(target, ports, combined.strip()[-200:])


def _fallback(target: str, ports: str, why: str) -> int:
    if not _have("naabu"):
        print(f"masscan shim: masscan failed ({why}); naabu unavailable",
              file=sys.stderr)
        return 1
    print(f"masscan shim: falling back to naabu ({why.splitlines()[-1] if why else ''})",
          file=sys.stderr)
    proc = subprocess.run(
        ["naabu", "-host", target, "-p", ports, "-json", "-silent"],
        capture_output=True, text=True,
    )
    sys.stdout.write(proc.stdout)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
