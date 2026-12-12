"""Argus CLI package."""

import sys
from pathlib import Path

# Ensure project root is on path (same as original cli.py)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

# Names are re-exported lazily. Importing them eagerly pulled ``cli.main`` into
# sys.modules before ``python -m cli.main`` ran it, which made runpy warn
# ("found in sys.modules after import of package 'cli'").
_LAZY_ATTRS = {
    "main": (".main", "main"),
    "build_parser": (".main", "build_parser"),
    "cmd_assess": (".cmd.assess", "cmd_assess"),
    "cmd_scan": (".cmd.scan", "cmd_scan"),
    "cmd_report": (".cmd.report", "cmd_report"),
    "cmd_list": (".cmd.list", "cmd_list"),
    "cmd_health": (".cmd.health", "cmd_health"),
    "cmd_resume": (".cmd.resume", "cmd_resume"),
    "cmd_trends": (".cmd.trends", "cmd_trends"),
    "cmd_verify": (".cmd.verify", "cmd_verify"),
    "cmd_init": (".cmd.init", "cmd_init"),
}

__all__ = list(_LAZY_ATTRS)


def __getattr__(name: str):
    try:
        module, _ = _LAZY_ATTRS[name]
    except KeyError:
        raise AttributeError(f"module 'cli' has no attribute {name!r}") from None
    from importlib import import_module

    loaded = import_module(module, __name__)
    # Importing a submodule sets it as an attribute of this package, which
    # would shadow the exported name (``cli.main`` is both the module and the
    # ``main`` function). Rebind every name the module provides.
    for other, (other_module, other_attr) in _LAZY_ATTRS.items():
        if other_module == module:
            globals()[other] = getattr(loaded, other_attr)
    return globals()[name]


def __dir__() -> list[str]:
    return sorted(__all__)
