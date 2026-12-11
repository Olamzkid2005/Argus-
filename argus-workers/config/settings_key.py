"""Persistent key for encrypting user settings at rest.

``database/settings_repository.py`` encrypts settings values with Fernet. The
key used to be minted in memory whenever ``SETTINGS_ENCRYPTION_KEY`` was unset,
so every value written by one worker process became unreadable after the next
restart. This module resolves the key once and, when the environment does not
provide one, persists a generated key beside the worker's other state.

Resolution order (the same storage root as the TypeScript ``StoragePaths``):
  1. ``SETTINGS_ENCRYPTION_KEY`` environment variable (operator-managed)
  2. ``ARGUS_DATA_DIR`` environment variable
  3. ``storage.base_path`` in ``argus.config.yaml`` at the repository root
  4. ``~/.argus``
The key itself lives at ``<data dir>/settings-encryption.key``.

Failure policy:
  - A key file that exists but is unreadable, malformed or invalid is an error.
    It is never replaced: a replacement key would make every value encrypted
    under the old one undecryptable.
  - If no key can be persisted, ``resolve_settings_key`` returns None and the
    caller must refuse to encrypt or decrypt. There is deliberately no
    ephemeral fallback: a temporary key silently orphans data on restart.
  - The environment value wins over the key file at runtime (workers load
    ``.env`` without overriding real environment variables, so ``.env`` feeds
    the environment). Tooling must not silently pick a different winner:
    ``argus init`` aborts when sources disagree, and preflight reports an
    environment/key-file conflict as an error.
"""

from __future__ import annotations

import logging
import os
import stat
import tempfile
from pathlib import Path

logger = logging.getLogger(__name__)

ENV_SETTINGS_KEY = "SETTINGS_ENCRYPTION_KEY"
KEY_FILE_NAME = "settings-encryption.key"
ENV_DATA_DIR = "ARGUS_DATA_DIR"
CONFIG_FILE_NAME = "argus.config.yaml"


def _project_root() -> Path:
    """Repository root: the directory containing argus-workers/ and Argus-Tui/.

    Injected as a module-level function so tests can point config discovery at
    a temporary checkout.
    """
    return Path(__file__).resolve().parents[2]


def _config_base_path() -> str | None:
    """``storage.base_path`` from argus.config.yaml, mirroring StoragePaths."""
    try:
        import yaml

        config_path = _project_root() / CONFIG_FILE_NAME
        if not config_path.is_file():
            return None
        parsed = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        storage = parsed.get("storage") if isinstance(parsed, dict) else None
        if isinstance(storage, dict):
            base = storage.get("base_path")
            if isinstance(base, str) and base.strip():
                return base.strip()
    except Exception as exc:  # missing yaml module, unreadable file, bad syntax
        logger.debug("Could not read storage.base_path from %s: %s", CONFIG_FILE_NAME, exc)
    return None


def data_dir() -> Path:
    """Argus's data root, resolved like the TypeScript StoragePaths."""
    configured = os.environ.get(ENV_DATA_DIR, "").strip()
    if configured:
        return Path(configured).expanduser()
    config_base = _config_base_path()
    if config_base:
        return Path(config_base).expanduser()
    return Path.home() / ".argus"


def key_path() -> Path:
    """Path of the persisted settings-encryption key."""
    return data_dir() / KEY_FILE_NAME


def _validate(key: str) -> bool:
    """True when ``key`` is a valid Fernet key."""
    try:
        from cryptography.fernet import Fernet

        Fernet(key.encode() if isinstance(key, str) else key)
        return True
    except Exception:
        return False


def _open_no_follow(path: Path) -> int:
    """Open ``path`` read-only without following a symlink.

    O_NONBLOCK keeps a FIFO (or other non-regular file) planted at the key
    path from blocking the open forever; ``_check_file_security`` then
    rejects it as non-regular. Regular files ignore O_NONBLOCK.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    return os.open(str(path), flags)


def _check_file_security(fd: int, path: Path) -> None:
    """Reject unsafe key files and tighten lax permissions.

    Raises RuntimeError for a symlink (already rejected by O_NOFOLLOW), a
    non-regular file, or a file owned by another user. Group/other permissions
    are corrected to 0600 when possible and are a hard error when not.
    """
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"Settings encryption key at {path} is not a regular file.")
    if os.name != "posix":
        return
    if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
        raise RuntimeError(
            f"Settings encryption key at {path} is owned by uid {st.st_uid}, "
            f"not the current user ({os.geteuid()}). Refusing to use it."
        )
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        try:
            os.fchmod(fd, 0o600)
            logger.warning(
                "Tightened permissions on %s from %s to 0600", path, oct(mode)
            )
        except OSError as exc:
            raise RuntimeError(
                f"Settings encryption key at {path} is readable by other users "
                f"(mode {oct(mode)}) and could not be tightened to 0600: {exc}"
            ) from exc


def _check_directory_security(directory: Path) -> None:
    """Raise when the key directory is writable by other users.

    A group/other-writable directory lets another user replace the key file,
    which defeats the file's own 0600 mode, so this fails closed instead of
    warning.
    """
    if os.name != "posix":
        return
    try:
        mode = stat.S_IMODE(directory.stat().st_mode)
    except OSError:
        return
    if mode & 0o022:
        raise RuntimeError(
            f"Settings key directory {directory} is group/other-writable "
            f"(mode {oct(mode)}); another user could replace the key. "
            f"Fix it with: chmod go-w {directory}"
        )


def _read_key_file(path: Path) -> str | None:
    """Read and validate the persisted key.

    Returns None when the file does not exist. Raises RuntimeError when it
    exists but cannot be used: silently generating a new key at that point
    would orphan every setting encrypted with the old one.
    """
    try:
        fd = _open_no_follow(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        # ELOOP is a symlink; anything else is a permissions/IO problem.
        raise RuntimeError(
            f"Cannot safely open settings encryption key at {path}: {exc}. "
            "It must be a regular file owned by the current user. It will not "
            "be replaced automatically because doing so would make existing "
            "encrypted settings unreadable."
        ) from exc
    try:
        _check_file_security(fd, path)
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            fd = -1  # ownership transferred
            key = handle.read().strip()
    finally:
        if fd >= 0:
            os.close(fd)

    if not key or not _validate(key):
        raise RuntimeError(
            f"Settings encryption key at {path} is malformed. Restore it from "
            "backup or set SETTINGS_ENCRYPTION_KEY explicitly. It will not be "
            "replaced automatically because doing so would make existing "
            "encrypted settings unreadable."
        )
    return key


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
    _check_directory_security(path.parent)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):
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
    # Validate whichever file won through the hardened reader, so a replaced
    # or symlinked path cannot bypass the checks applied to the read path.
    winner = _read_key_file(path)
    if winner is None:
        raise RuntimeError(f"Settings encryption key at {path} disappeared after creation.")
    return winner


def load_persisted_settings_key() -> str | None:
    """Return the key stored on disk, without generating or modifying anything.

    Used by tooling (``argus init``) that must notice an existing key before
    deciding whether one is missing. Raises RuntimeError for an unusable file,
    exactly like the normal read path.
    """
    return _read_key_file(key_path())


def create_persisted_settings_key() -> str:
    """Generate a key and persist it, unless a valid one already exists.

    Used by ``argus init`` when no key source (environment, ``.env`` or key
    file) provides a key, so the value init writes to ``.env`` is exactly the
    value later worker processes resolve from disk. First writer wins: a
    racing process's key is returned instead of overwriting. Raises
    RuntimeError when an existing key file is unusable (never replaced) or
    when the new key cannot be persisted.
    """
    existing = _read_key_file(key_path())
    if existing is not None:
        return existing
    try:
        from cryptography.fernet import Fernet

        generated = Fernet.generate_key().decode()
        return _write_private(key_path(), generated)
    except Exception as exc:
        raise RuntimeError(
            f"Could not persist a new settings encryption key at {key_path()}: {exc}"
        ) from exc


def resolve_settings_key() -> str | None:
    """Return a persistent settings-encryption key, or None if one is unavailable.

    Callers must treat None as a hard failure: there is no ephemeral fallback.
    See the module docstring for the resolution order and failure policy.
    """
    env_key = os.environ.get(ENV_SETTINGS_KEY)
    if env_key:
        if not _validate(env_key):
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
        logger.error(
            "Could not persist a settings encryption key at %s: %s. Encrypted "
            "settings will be unavailable until %s is set or the directory is "
            "writable.",
            path,
            exc,
            ENV_SETTINGS_KEY,
        )
        return None
