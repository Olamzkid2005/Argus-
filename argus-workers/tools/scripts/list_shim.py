#!/usr/bin/env python3
"""Directory listing shim backing the `list` tool."""

from __future__ import annotations

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", default=".")
    ns = ap.parse_args()
    path = os.path.expanduser(ns.path)
    if not os.path.isabs(path):
        path = os.path.join(ROOT, path)
    try:
        entries = sorted(os.listdir(path))
    except OSError as exc:
        print(f"cannot list {path}: {exc}", file=sys.stderr)
        return 1
    for name in entries:
        full = os.path.join(path, name)
        print(name + ("/" if os.path.isdir(full) else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
