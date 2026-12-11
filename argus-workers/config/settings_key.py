"""Persistent key for encrypting user settings at rest.

``database/settings_repository.py`` encrypts settings values with Fernet. The
key used to be minted in memory whenever ``SETTINGS_ENCRYPTION_KEY`` was unset,
so every value written by one worker process became unreadable after the next
restart. This module resolves the key once and, when the environment does not
provide one, persists a generated key beside the worker's other state.

Resolution order:
  1. ``SETTINGS_ENCRYPTION_KEY`` environment variable (operator-managed)
  2. ``<data dir>/settings-encryption.key`` (created on first use)

The data directory is ``ARGUS_DATA_DIR`` or ``~/.argus``, the same root the
local assessment database, the tool cache and the TypeScript CLI use.

Failure policy:
  - A key file that exists but is unreadable, malformed or invalid is an error.
    It is never replaced: a replacement key would make every value encrypted
    under the old one undecryptable.
  - If no key can be persisted, callers fall back to an ephemeral key for the
    current process only (encryption still works, it just does not survive a
    restart) and the reason is logged.
"""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path

logger = logging.getLogger(__name__)

ENV_SETTINGS_KEY = "SETTINGS_ENCRYPTION_KEY"
KEY_FILE_NAME = "settings-encryption.key"
ENV_DATA_DIR = "ARGUS_DATA_DIR"


def data_dir() -> Path:
    """Argus's data root: ``ARGUS_DATA_DIR`` or ``~/.argus``."""
    configured = os.environ.get(ENV_DATA_DIR, "").strip()
    return Path(configured).expanduser() if configured else Path.home() / ".argus"


def key_path() -> Path:
    """Path of the persisted settings-encryption key."""
    return data_dir() / KEY_FILE_NAME


def _validate(key: str) -> bytes | None:
    """Return the key as bytes if it is a valid Fernet key, else None."""
    try:
        from cryptography.fernet import Fernet

        encoded = key.encode() if isinstance(key, str) else key
        Fernet(encoded)  # raises on a malformed key
        return encoded
    except Exception:
        return None


def _write_private(path: Path, key: str) -> str:
    """Create ``path`` with mode 0600 and return the key that ended up there.

    The key is written to a temporary file in the same directory and fsynced,
    then hard-linked into place. ``os.link`` fails with ``FileExistsError``
    instead of overwriting, so when several processes race on first use the
    first writer wins and the others read the winner's key. A plain rename
    would let each racer return its own key while only one survives on disk,
    silently making the losers' ciphertexts undecryptable.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(key + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(tmp_name, path)
        except FileExistsError:
            pass  # Another process won the race; its key is the one to use.
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
    return path.read_text(encoding="utf-8").strip()


def _read_key_file(path: Path) -> str | None:
    """Read and validate the persisted key.

    Returns None when the file does not exist. Raises RuntimeError when it
    exists but cannot be used: silently generating a new key at that point
    would orphan every setting encrypted with the old one.
    """
    if not path.exists():
        return None
    try:
        key = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise RuntimeError(
            f"Cannot read settings encryption key at {path}: {exc}. "
            "Fix the file's permissions, or restore it from backup. It will "
            "not be replaced automatically because doing so would make "
            "existing encrypted settings unreadable."
        ) from exc
    if not key or _validate(key) is None:
        raise RuntimeError(
            f"Settings encryption key at {path} is malformed. Restore it from "
            "backup or set SETTINGS_ENCRYPTION_KEY explicitly. It will not be "
            "replaced automatically because doing so would make existing "
            "encrypted settings unreadable."
        )
    return key


def resolve_settings_key() -> str | None:
    """Return a persistent settings-encryption key, or None if one is unavailable.

    See the module docstring for the resolution order and failure policy.
    """
    env_key = os.environ.get(ENV_SETTINGS_KEY)
    if env_key:
        if _validate(env_key) is None:
            logger.error(
                "%s is set but is not a valid Fernet key. Generate one with: "
                'python3 -c "from cryptography.fernet import Fernet; '
                'print(Fernet.generate_key().decode())"',
                ENV_SETTINGS_KEY,
            )
            return None
        return env_key

    path = key_path()
    try:
        existing = _read_key_file(path)
    except RuntimeError as exc:
        logger.error("%s", exc)
        return None

    if existing is not None:
        return existing

    try:
        from cryptography.fernet import Fernet

        generated = Fernet.generate_key().decode()
        persisted = _write_private(path, generated)
        logger.info("Generated a persistent settings encryption key at %s", path)
        return persisted
    except Exception as exc:
        logger.warning(
            "Could not persist a settings encryption key at %s: %s. Stored "
            "settings will not survive a restart until %s is set or the "
            "directory is writable.",
            path,
            exc,
            ENV_SETTINGS_KEY,
        )
        return None
