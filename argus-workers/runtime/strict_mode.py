"""The single strict-egress decision for every Argus process.

Strict mode is an operator decision. It used to be resolved twice: the Python
workers read ``ARGUS_STRICT_EGRESS`` and then the ``STRICT_EGRESS`` feature
flag, while the TypeScript browser engine read only the environment variable.
A flag-enabled engagement was therefore strict for the workers and permissive
for the browser, which is exactly the disagreement that lets an unconfined
browser run inside a strict engagement.

This module owns the decision. The browser engine asks a Python process for it
instead of reimplementing the flag lookup, so there is one answer and the
TypeScript side cannot silently disagree.

Failure policy: an explicit, readable environment value wins. When the value is
unrecognized, or the feature-flag store cannot be read, the result is
``enabled: True`` with a reason. Refusing to assume permissiveness is the only
safe default for a mode that exists to prevent egress.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Mapping
from typing import Any

TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "off"})

ENV_VAR = "ARGUS_STRICT_EGRESS"
FLAG_NAME = "STRICT_EGRESS"

SOURCE_ENV = "environment"
SOURCE_FLAG = "feature_flag"
SOURCE_DEFAULT = "default"
SOURCE_UNREADABLE = "unreadable"


def resolve_strict_egress(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Resolve strict mode once, fail-closed when it cannot be established."""
    source_env = os.environ if env is None else env
    raw = source_env.get(ENV_VAR)
    if raw is not None:
        value = str(raw).strip().lower()
        if value in TRUE_VALUES:
            return {"enabled": True, "source": SOURCE_ENV, "reason": ""}
        if value in FALSE_VALUES:
            return {"enabled": False, "source": SOURCE_ENV, "reason": ""}
        if value:
            return {
                "enabled": True,
                "source": SOURCE_ENV,
                "reason": (
                    f"{ENV_VAR}={value!r} is not a recognized strict-egress "
                    "value; refusing to assume permissive"
                ),
            }
        # An empty value is treated as unset, which is how an unset variable
        # exported by a shell arrives; it is not an unreadable configuration.

    try:
        import feature_flags

        # The store exposes ``is_enabled``; the older spelling is accepted only
        # if a future/alternate implementation provides it.
        lookup = getattr(feature_flags, "is_enabled", None) or feature_flags.is_feature_enabled
        enabled = bool(lookup(FLAG_NAME))
    except Exception as exc:  # noqa: BLE001 - an unreadable flag is not "off"
        return {
            "enabled": True,
            "source": SOURCE_UNREADABLE,
            "reason": (
                "the strict-egress feature flag could not be read "
                f"({type(exc).__name__}); refusing to assume permissive"
            ),
        }
    return {
        "enabled": enabled,
        "source": SOURCE_FLAG if enabled else SOURCE_DEFAULT,
        "reason": "",
    }


def strict_egress_enabled(env: Mapping[str, str] | None = None) -> bool:
    return bool(resolve_strict_egress(env)["enabled"])


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Print the strict-egress decision for this process."
    )
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)
    decision = resolve_strict_egress()
    if args.json:
        print(json.dumps(decision, sort_keys=True))
    else:
        state = "enabled" if decision["enabled"] else "disabled"
        detail = f" ({decision['reason']})" if decision["reason"] else ""
        print(f"strict egress {state} via {decision['source']}{detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
