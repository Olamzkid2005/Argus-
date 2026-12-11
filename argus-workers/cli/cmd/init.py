"""Init command for the Argus CLI."""

from __future__ import annotations

import argparse
import logging
import os
import tempfile
from pathlib import Path

logger = logging.getLogger("cli.cmd")

_KEY_NAMES = ("AUTH_CHECKPOINT_KEY", "SETTINGS_ENCRYPTION_KEY")


def _workers_root() -> Path:
    """The argus-workers directory (parent of cli/cmd)."""
    return Path(__file__).resolve().parents[2]


def _env_candidates() -> list[Path]:
    """Where the worker's .env may live, in priority order.

    The worker loads argus-workers/.env (load_dotenv searches upward from the
    worker modules), with the repository root .env as the outer fallback.
    """
    workers_root = _workers_root()
    return [workers_root / ".env", workers_root.parent / ".env"]


def _parse_env_value(raw: str) -> str:
    """Strip dotenv quoting (`KEY="value"` / `KEY='value'`) from a value."""
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1]
    return value


def _read_env_keys(env_file: Path | None) -> dict[str, str]:
    """Return the encryption keys already present in an .env file."""
    values: dict[str, str] = {}
    if env_file is None or not env_file.exists():
        return values
    try:
        for line in env_file.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            name, value = stripped.split("=", 1)
            name = name.strip().removeprefix("export ").strip()
            if name in _KEY_NAMES:
                value = _parse_env_value(value)
                if value:
                    values[name] = value
    except OSError as e:
        logger.warning("Could not read existing keys from %s: %s", env_file, e)
    return values


def _valid_fernet_key(value: str | None) -> bool:
    if not value:
        return False
    try:
        from cryptography.fernet import Fernet

        Fernet(value.encode())
        return True
    except Exception:
        return False


def _existing_key_sources(name: str, existing_env: Path | None) -> dict[str, str]:
    """Every valid value already in effect for ``name``, by source name.

    Raises RuntimeError when a source HAS a value that cannot be used. That is
    deliberate: generating a replacement would shadow (or overwrite) a key
    that existing encrypted data may depend on.
    """
    sources: dict[str, str] = {}
    file_key = _read_env_keys(existing_env).get(name)
    if _valid_fernet_key(file_key):
        sources[".env"] = file_key
    process_key = os.environ.get(name)
    if _valid_fernet_key(process_key):
        sources["environment"] = process_key

    persisted: str | None = None
    persisted_error: str | None = None
    if name == "SETTINGS_ENCRYPTION_KEY":
        try:
            from config.settings_key import load_persisted_settings_key

            persisted = load_persisted_settings_key()
        except RuntimeError as e:
            persisted_error = str(e)
        if persisted:
            sources["key file"] = persisted

    problems: list[str] = []
    if file_key and not _valid_fernet_key(file_key):
        problems.append(".env")
    if process_key and not _valid_fernet_key(process_key):
        problems.append("environment")
    if persisted_error:
        problems.append(f"key file ({persisted_error})")
    if problems:
        raise RuntimeError(
            f"{name} is present but unusable in: {', '.join(problems)}. "
            "Fix or remove it before running init: a replacement key would "
            "make data encrypted with the original unreadable."
        )
    return sources


def _reuse_or_generate_key(
    name: str, existing_env: Path | None, generated: list[str]
) -> str:
    """Return an existing valid key if any source has one, else a new key.

    Precedence for the *durable* choice is .env, then the process environment,
    then the persisted key file. The .env value wins because it is the durable
    source the worker loads: overwriting it with a different value would rotate
    the key for every later restart. Nothing is ever rotated here; conflicting
    sources are reported (by source name, never by value) for manual review.
    """
    from cryptography.fernet import Fernet

    sources = _existing_key_sources(name, existing_env)
    if sources:
        chosen_source = next(
            s for s in (".env", "environment", "key file") if s in sources
        )
        if len(set(sources.values())) > 1:
            print(
                f"  [WARN] Different {name} values exist in: "
                f"{', '.join(sources)}. Keeping the {chosen_source} value. "
                "The environment variable takes precedence at runtime; "
                "reconcile them manually if encrypted data is unreadable."
            )
        return sources[chosen_source]

    generated.append(name)
    return Fernet.generate_key().decode()


def _write_secret_file(path: Path, content: str) -> None:
    """Atomically write ``content`` to ``path`` with mode 0600.

    The file is created private from the start and renamed into place, so it is
    never briefly world-readable and never left half-written. Raises OSError if
    the result cannot be secured.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    if os.name == "posix":
        mode = path.stat().st_mode & 0o777
        if mode != 0o600:
            raise OSError(f"Could not secure {path}: mode is {oct(mode)}, expected 0o600")


def _run_preflight_report() -> tuple[str, bool, bool]:
    """Run preflight and return (rendered report, has_errors, has_warnings).

    Kept as one boundary so tests can replace it instead of relying on the
    local import inside cmd_init being patchable.
    """
    from runtime.preflight import display_preflight_report, run_preflight

    report = run_preflight()
    return display_preflight_report(report, verbose=True), report.has_errors(), report.has_warnings()


def cmd_init(args: argparse.Namespace) -> int:
    """Initialize Argus configuration: generate encryption keys and .env file.

    Checks for:
    1. Existing .env file (--force to update it)
    2. Reuses any existing valid encryption key (.env, environment or key file);
       generates only keys that exist nowhere
    3. Creates local SQLite database directory
    4. Runs preflight check to verify setup

    Key values are never printed: the terminal and its scrollback are not a
    secret store. A previously configured key is never rotated implicitly,
    because rotating it makes already-encrypted settings unreadable.

    Returns:
        0 on success, 1 on failure.
    """
    force = getattr(args, "force", False)
    exit_code = 0
    generated: list[str] = []

    # ── Determine .env path ──
    candidates = _env_candidates()
    existing_env = next((c for c in candidates if c.exists()), None)

    if existing_env and not force:
        print(f"  .env already exists at: {existing_env}")
        print("  Use --force to update it (existing file will be backed up).")
        exit_code = 1
    else:
        try:
            keys = {
                name: _reuse_or_generate_key(name, existing_env, generated)
                for name in _KEY_NAMES
            }
            from datetime import datetime

            if existing_env:
                # Keep every unrelated setting (DATABASE_URL, LLM_API_KEY, ...)
                # and only refresh the encryption-key lines.
                existing_lines = existing_env.read_text(encoding="utf-8").splitlines()
                filtered = [
                    line for line in existing_lines
                    if not line.strip().removeprefix("export ").startswith(
                        tuple(f"{name}=" for name in _KEY_NAMES)
                    )
                ]
                filtered.append("")
                filtered.append(f"# Updated by `argus init` on {datetime.now().isoformat()}")
                filtered.append("# -- Encryption Keys -------------------------------------------")
                filtered.extend(f"{name}={keys[name]}" for name in _KEY_NAMES)
                content = "\n".join(filtered) + "\n"
                target_env = existing_env
            else:
                target_env = candidates[0]
                header = (
                    "# Argus Environment Configuration (auto-generated by `argus init`)\n"
                    f"# Generated: {datetime.now().isoformat()}\n"
                    "# ---------------------------------------------------------------\n\n"
                    "# -- Encryption Keys -------------------------------------------\n"
                )
                content = header + "".join(f"{name}={keys[name]}\n" for name in _KEY_NAMES)

            # Backup first, atomically and private, so a failed write cannot
            # leave the original .env half-replaced.
            if existing_env:
                backup = existing_env.with_suffix(".env.bak")
                _write_secret_file(backup, existing_env.read_text(encoding="utf-8"))
                print(f"  Backed up existing .env to: {backup}")

            _write_secret_file(target_env, content)
            print(f"  Wrote config to: {target_env}")

            # Load the keys into the current process (never printed).
            for name in _KEY_NAMES:
                os.environ[name] = keys[name]

        except ImportError:
            logger.error("cryptography package not installed — cannot generate Fernet keys")
            print("Error: cryptography package is required. Install with: pip install cryptography")
            return 1
        except RuntimeError as e:
            logger.error("%s", e)
            print(f"Error: {e}")
            return 1
        except OSError as e:
            logger.error("Failed to write secret file: %s", e)
            print(f"Error: Could not securely write .env: {e}")
            return 1

    # ── Create local SQLite database directory ──
    db_dir = Path.home() / ".argus" / "assessments"
    try:
        db_dir.mkdir(parents=True, exist_ok=True)
        print(f"  Local database directory: {db_dir}")
    except OSError as e:
        logger.warning("Could not create database directory: %s", e)
        print(f"  Warning: Could not create {db_dir}: {e}")

    # ── Run preflight check ──
    print()
    try:
        rendered, has_errors, has_warnings = _run_preflight_report()
        print(rendered)
        if has_errors:
            print("  Some preflight checks failed. Review the issues above.")
            exit_code = 1
        elif has_warnings:
            print("  All checks passed with warnings. Review the issues above.")
        else:
            print("  All checks passed!")
    except ImportError as e:
        logger.debug("Preflight module not available: %s", e)
        print("  (Preflight check module not available — skipping)")
    except Exception as e:
        logger.warning("Preflight check failed: %s", e)
        print(f"  (Preflight check failed: {e})")

    # ── Summary ──
    print()
    if generated:
        print(f"  [OK] Generated and saved: {', '.join(generated)}")
        print("  [INFO] Restart any running workers to pick up the new keys.")
    if exit_code == 0:
        print("  [OK] Init complete.")
    else:
        print("  [WARN] Init completed with issues.")

    return exit_code
