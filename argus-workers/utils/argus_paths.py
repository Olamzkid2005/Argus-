"""Shared resolution of the Argus data root.

Every default store path (engagements, verification evidence, SPEC,
collaboration, rate state, artifacts) must resolve under ``ARGUS_DATA_DIR``
when it is set. That is what keeps test runs out of the operator's
``~/.argus`` state and lets a deployment relocate all state with one variable.
"""

from __future__ import annotations

import os
from pathlib import Path


def argus_data_dir() -> Path:
    """Return the Argus data root: ``ARGUS_DATA_DIR`` or ``~/.argus``."""
    configured = (os.environ.get("ARGUS_DATA_DIR") or "").strip()
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".argus"
