"""Init command for the Argus CLI."""

from __future__ import annotations

import argparse
import logging
import os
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
            if name in _KEY_NAMES and value.strip():
                values[name] = value.strip()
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


def cmd_init(args: argparse.Namespace) -> int:
    """Initialize Argus configuration: generate encryption keys and .env file.

    Checks for:
    1. Existing .env file (--force to overwrite)
    2. Reuses existing valid encryption keys; generates only missing ones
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
            from cryptography.fernet import Fernet

            existing_keys = _read_env_keys(existing_env)
            keys: dict[str, str] = {}
            for name in _KEY_NAMES:
                current = existing_keys.get(name)
                if _valid_fernet_key(current):
                    keys[name] = current  # never rotate an existing valid key
                else:
                    keys[name] = Fernet.generate_key().decode()
                    generated.append(name)

        except ImportError:
            logger.error("cryptography package not installed — cannot generate Fernet keys")
            print("Error: cryptography package is required. Install with: pip install cryptography")
            return 1

        # ── Write .env ──
        target_env = existing_env if existing_env else candidates[0]

        # Backup existing file if overwriting
        if existing_env:
            backup = existing_env.with_suffix(".env.bak")
            import shutil
            shutil.copy2(existing_env, backup)
            print(f"  Backed up existing .env to: {backup}")

        try:
            from datetime import datetime

            if existing_env:
                # Read existing content, strip old key lines, add keys.
                # This preserves ALL other config (DATABASE_URL, LLM_API_KEY, etc.).
                existing_lines = existing_env.read_text(encoding="utf-8").splitlines()
                filtered = [
                    line for line in existing_lines
                    if not line.startswith(tuple(f"{name}=" for name in _KEY_NAMES))
                ]
                filtered.append("")
                filtered.append(f"# Updated by `argus init` on {datetime.now().isoformat()}")
                filtered.append("# -- Encryption Keys -------------------------------------------")
                for name in _KEY_NAMES:
                    filtered.append(f"{name}={keys[name]}")
                target_env.write_text("\n".join(filtered) + "\n", encoding="utf-8")
            else:
                # No existing .env — create a fresh one
                target_env.parent.mkdir(parents=True, exist_ok=True)
                with open(target_env, "w", encoding="utf-8") as f:
                    f.write("# Argus Environment Configuration (auto-generated by `argus init`)\n")
                    f.write(f"# Generated: {datetime.now().isoformat()}\n")
                    f.write("# ---------------------------------------------------------------\n\n")
                    f.write("# -- Encryption Keys -------------------------------------------\n")
                    for name in _KEY_NAMES:
                        f.write(f"{name}={keys[name]}\n")

            # The .env holds secrets; keep it private.
            try:
                os.chmod(target_env, 0o600)
            except OSError as e:
                logger.warning("Could not set 0600 on %s: %s", target_env, e)

            print(f"  Wrote config to: {target_env}")

            # Load the keys into the current process (never printed).
            for name in _KEY_NAMES:
                os.environ[name] = keys[name]

        except OSError as e:
            logger.error("Failed to write .env file: %s", e)
            print(f"Error: Could not write .env file: {e}")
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
        from runtime.preflight import display_preflight_report, run_preflight

        preflight = run_preflight()
        print(display_preflight_report(preflight, verbose=True))

        if preflight.has_errors():
            print("  Some preflight checks failed. Review the issues above.")
            exit_code = 1
        elif preflight.has_warnings():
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
