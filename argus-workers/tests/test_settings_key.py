"""Regression tests for persistent settings encryption keys.

Reproduces the original defect: without SETTINGS_ENCRYPTION_KEY a fresh
ephemeral key was minted per process, so a value encrypted before a restart
could not be decrypted afterwards.
"""

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

WORKERS_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def isolated_data_dir(tmp_path, monkeypatch):
    """Point the key file at a temporary directory and reset the key cache."""
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("SETTINGS_ENCRYPTION_KEY", raising=False)
    _reset_repository_key_cache()
    yield tmp_path
    _reset_repository_key_cache()


def _reset_repository_key_cache():
    """Clear the module-level key cache in database.settings_repository."""
    import database.settings_repository as repo

    repo._SETTINGS_ENCRYPTION_KEY = None


class TestFirstRunGeneration:
    def test_generates_and_persists_key(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        assert not key_path().exists()
        key = resolve_settings_key()

        assert key is not None
        assert key_path().exists()
        assert key_path().read_text(encoding="utf-8").strip() == key
        Fernet(key.encode())  # valid Fernet key

    def test_key_file_is_private(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        resolve_settings_key()
        mode = stat.S_IMODE(key_path().stat().st_mode)
        assert mode == 0o600, f"expected 0600, got {oct(mode)}"


class TestPersistenceAcrossRestarts:
    def test_same_key_on_second_resolution(self, isolated_data_dir):
        from config.settings_key import resolve_settings_key

        first = resolve_settings_key()
        second = resolve_settings_key()
        assert first == second

    def test_preserves_existing_valid_key(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        existing = Fernet.generate_key().decode()
        key_path().write_text(existing + "\n", encoding="utf-8")

        assert resolve_settings_key() == existing
        assert key_path().read_text(encoding="utf-8").strip() == existing

    def test_encrypt_before_restart_decrypt_after(self, isolated_data_dir):
        from config.settings_key import resolve_settings_key

        old_key = resolve_settings_key()
        ciphertext = Fernet(old_key.encode()).encrypt(b"sk-secret-api-key")

        # Simulate a process restart: no in-memory state survives.
        new_key = resolve_settings_key()

        assert new_key == old_key
        assert Fernet(new_key.encode()).decrypt(ciphertext) == b"sk-secret-api-key"

    def test_repository_decrypts_after_restart(self, isolated_data_dir):
        from database.settings_repository import _decrypt, _encrypt

        encrypted = _encrypt("sk-openrouter-secret")

        # Restart: drop the cached key and re-resolve from disk.
        _reset_repository_key_cache()

        assert _decrypt(encrypted) == "sk-openrouter-secret"


class TestEnvironmentOverride:
    def test_env_key_takes_precedence(self, isolated_data_dir, monkeypatch):
        from config.settings_key import key_path, resolve_settings_key

        env_key = Fernet.generate_key().decode()
        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", env_key)

        assert resolve_settings_key() == env_key
        assert not key_path().exists()

    def test_invalid_env_key_returns_none(self, isolated_data_dir, monkeypatch):
        from config.settings_key import resolve_settings_key

        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", "not-a-fernet-key")
        assert resolve_settings_key() is None


class TestCorruptedKey:
    def test_malformed_key_is_never_replaced(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        key_path().write_text("garbage\n", encoding="utf-8")

        assert resolve_settings_key() is None
        assert key_path().read_text(encoding="utf-8") == "garbage\n"

    def test_empty_key_file_is_never_replaced(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        key_path().write_text("\n", encoding="utf-8")

        assert resolve_settings_key() is None
        assert key_path().read_text(encoding="utf-8") == "\n"

    def test_repository_falls_back_to_ephemeral(self, isolated_data_dir):
        from config.settings_key import key_path
        from database.settings_repository import _decrypt, _encrypt

        key_path().write_text("garbage\n", encoding="utf-8")
        _reset_repository_key_cache()

        encrypted = _encrypt("value")
        assert encrypted != "value"
        assert _decrypt(encrypted) == "value"
        assert key_path().read_text(encoding="utf-8") == "garbage\n"


class TestStorageFailures:
    def test_unwritable_directory_returns_none(self, isolated_data_dir):
        from config.settings_key import resolve_settings_key

        isolated_data_dir.chmod(0o500)
        try:
            assert resolve_settings_key() is None
        finally:
            isolated_data_dir.chmod(0o700)

    def test_unreadable_key_file_returns_none(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        key_path().write_text(Fernet.generate_key().decode(), encoding="utf-8")
        key_path().chmod(0o000)
        try:
            assert resolve_settings_key() is None
        finally:
            key_path().chmod(0o600)


class TestConcurrentInitialization:
    def test_concurrent_processes_agree_on_one_key(self, isolated_data_dir):
        """Race several processes; every one must end up with the same key."""
        script = (
            "from config.settings_key import resolve_settings_key;"
            "print(resolve_settings_key())"
        )
        env = os.environ.copy()
        env.pop("SETTINGS_ENCRYPTION_KEY", None)
        env["ARGUS_DATA_DIR"] = str(isolated_data_dir)

        procs = [
            subprocess.Popen(
                [sys.executable, "-c", script],
                cwd=WORKERS_ROOT,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            for _ in range(6)
        ]
        outputs = [p.communicate() for p in procs]

        assert all(p.returncode == 0 for p in procs), outputs
        keys = {out.strip() for out, _err in outputs if out.strip() and out.strip() != "None"}
        assert len(keys) == 1
        assert keys == {(isolated_data_dir / "settings-encryption.key").read_text().strip()}


class TestCrossComponentConsistency:
    def test_repository_and_preflight_resolve_same_key(self, isolated_data_dir):
        from config.settings_key import resolve_settings_key
        from runtime.preflight import CheckSeverity, _check_settings_encryption_key

        key = resolve_settings_key()
        result = _check_settings_encryption_key()

        assert result.severity == CheckSeverity.OK
        assert str(isolated_data_dir / "settings-encryption.key") in result.message
        assert key is not None

    def test_key_never_logged(self, isolated_data_dir, caplog):
        import logging

        from config.settings_key import resolve_settings_key

        with caplog.at_level(logging.DEBUG):
            key = resolve_settings_key()

        assert key is not None
        assert key not in caplog.text
