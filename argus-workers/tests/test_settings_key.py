"""Regression tests for persistent settings encryption keys.

Reproduces the original defect: without SETTINGS_ENCRYPTION_KEY a fresh
ephemeral key was minted per process, so a value encrypted before a restart
could not be decrypted afterwards. Also covers the fail-closed policy: when no
persistent key is available, encryption is refused rather than silently
continuing under a temporary key or storing plaintext.
"""

import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

WORKERS_ROOT = Path(__file__).resolve().parent.parent


def _reset_repository_key_cache():
    """Clear the module-level key cache in database.settings_repository."""
    import database.settings_repository as repo

    repo._SETTINGS_ENCRYPTION_KEY = None


@pytest.fixture(autouse=True)
def isolated_data_dir(tmp_path, monkeypatch):
    """Point the key file at a temporary directory and reset the key cache."""
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("SETTINGS_ENCRYPTION_KEY", raising=False)
    _reset_repository_key_cache()
    yield tmp_path
    _reset_repository_key_cache()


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
        key_path().chmod(0o600)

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

    def test_genuine_process_restart(self, isolated_data_dir):
        """Encrypt in process A, exit, decrypt in a fresh process B."""
        encrypt_script = (
            "from database.settings_repository import _encrypt;"
            "print(_encrypt('sk-openrouter-secret'), end='')"
        )
        decrypt_script = (
            "import sys;"
            "from database.settings_repository import _decrypt;"
            "print(_decrypt(sys.stdin.read()), end='')"
        )
        env = os.environ.copy()
        env.pop("SETTINGS_ENCRYPTION_KEY", None)
        env["ARGUS_DATA_DIR"] = str(isolated_data_dir)

        proc_a = subprocess.run(
            [sys.executable, "-c", encrypt_script],
            cwd=WORKERS_ROOT, env=env, capture_output=True, text=True, check=True,
        )
        ciphertext = proc_a.stdout.strip()
        assert ciphertext and ciphertext != "sk-openrouter-secret"

        proc_b = subprocess.run(
            [sys.executable, "-c", decrypt_script],
            cwd=WORKERS_ROOT, env=env, input=ciphertext,
            capture_output=True, text=True, check=True,
        )
        assert proc_b.stdout.strip() == "sk-openrouter-secret"
        assert (isolated_data_dir / "settings-encryption.key").exists()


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


class TestCreatePersistedKey:
    def test_creates_and_returns_persisted_key(self, isolated_data_dir):
        from config.settings_key import create_persisted_settings_key, key_path

        created = create_persisted_settings_key()

        Fernet(created.encode())  # valid Fernet key
        assert key_path().read_text(encoding="utf-8").strip() == created
        assert (key_path().stat().st_mode & 0o777) == 0o600

    def test_existing_key_is_returned_not_replaced(self, isolated_data_dir):
        from config.settings_key import create_persisted_settings_key, key_path

        first = create_persisted_settings_key()
        second = create_persisted_settings_key()

        assert second == first
        assert key_path().read_text(encoding="utf-8").strip() == first

    def test_malformed_existing_key_raises_and_is_preserved(self, isolated_data_dir):
        from config.settings_key import create_persisted_settings_key, key_path

        key_path().write_text("garbage\n", encoding="utf-8")
        key_path().chmod(0o600)

        with pytest.raises(RuntimeError):
            create_persisted_settings_key()
        assert key_path().read_text(encoding="utf-8") == "garbage\n"


class TestConfigBasePath:
    def test_storage_base_path_used_without_env(self, tmp_path, monkeypatch):
        """storage.base_path in argus.config.yaml resolves the data dir like StoragePaths."""
        import config.settings_key as settings_key

        monkeypatch.delenv("ARGUS_DATA_DIR", raising=False)
        root = tmp_path / "repo"
        root.mkdir()
        (root / "argus.config.yaml").write_text(
            f"storage:\n  base_path: {tmp_path / 'custom-data'}\n", encoding="utf-8"
        )
        monkeypatch.setattr(settings_key, "_project_root", lambda: root)

        assert settings_key.data_dir() == tmp_path / "custom-data"

    def test_env_var_beats_config(self, tmp_path, monkeypatch):
        import config.settings_key as settings_key

        monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "env-data"))
        root = tmp_path / "repo"
        root.mkdir()
        (root / "argus.config.yaml").write_text(
            f"storage:\n  base_path: {tmp_path / 'config-data'}\n", encoding="utf-8"
        )
        monkeypatch.setattr(settings_key, "_project_root", lambda: root)

        assert settings_key.data_dir() == tmp_path / "env-data"


class TestCorruptedKey:
    def test_malformed_key_is_never_replaced(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        key_path().write_text("garbage\n", encoding="utf-8")
        key_path().chmod(0o600)

        assert resolve_settings_key() is None
        assert key_path().read_text(encoding="utf-8") == "garbage\n"

    def test_empty_key_file_is_never_replaced(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        key_path().write_text("\n", encoding="utf-8")
        key_path().chmod(0o600)

        assert resolve_settings_key() is None
        assert key_path().read_text(encoding="utf-8") == "\n"

    def test_repository_refuses_instead_of_ephemeral(self, isolated_data_dir):
        """The old defect's fallback is gone: no key means no encryption."""
        from config.settings_key import key_path
        from database.settings_repository import _encrypt

        key_path().write_text("garbage\n", encoding="utf-8")
        key_path().chmod(0o600)
        _reset_repository_key_cache()

        with pytest.raises(RuntimeError, match="No persistent settings encryption key"):
            _encrypt("value")
        assert key_path().read_text(encoding="utf-8") == "garbage\n"

    def test_decrypt_never_returns_ciphertext_as_plaintext(self, isolated_data_dir):
        """A Fernet token under a different key raises instead of leaking ciphertext."""
        from database.settings_repository import _decrypt

        wrong_key_token = Fernet(Fernet.generate_key()).encrypt(b"secret").decode()
        with pytest.raises(RuntimeError, match="could not be decrypted"):
            _decrypt(wrong_key_token)

    def test_legacy_plaintext_still_readable(self, isolated_data_dir):
        """Values written by the old plaintext fallback pass through unchanged."""
        from database.settings_repository import _decrypt

        assert _decrypt("sk-legacy-plaintext") == "sk-legacy-plaintext"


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


class TestKeyFileSecurity:
    def test_lax_permissions_are_tightened(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        existing = Fernet.generate_key().decode()
        key_path().write_text(existing + "\n", encoding="utf-8")
        key_path().chmod(0o644)

        assert resolve_settings_key() == existing
        assert stat.S_IMODE(key_path().stat().st_mode) == 0o600

    def test_symlink_is_rejected(self, isolated_data_dir, tmp_path):
        from config.settings_key import key_path, resolve_settings_key

        real = tmp_path / "elsewhere.key"
        real.write_text(Fernet.generate_key().decode(), encoding="utf-8")
        real.chmod(0o600)
        key_path().symlink_to(real)

        assert resolve_settings_key() is None
        assert key_path().is_symlink()

    def test_non_regular_file_is_rejected(self, isolated_data_dir):
        from config.settings_key import key_path, resolve_settings_key

        key_path().mkdir()  # a directory, not a file
        assert resolve_settings_key() is None

    def test_fifo_is_rejected_without_hanging(self, isolated_data_dir):
        """A FIFO at the key path must fail fast, not block on open."""
        import os

        from config.settings_key import key_path, resolve_settings_key

        os.mkfifo(key_path())
        assert resolve_settings_key() is None

    def test_group_writable_directory_fails_closed(self, isolated_data_dir):
        from config.settings_key import resolve_settings_key

        isolated_data_dir.chmod(0o770)
        try:
            assert resolve_settings_key() is None
            assert not (isolated_data_dir / "settings-encryption.key").exists()
        finally:
            isolated_data_dir.chmod(0o700)

    def test_race_loser_returns_validated_winner(self, isolated_data_dir):
        """After a creation race, the winner is re-read through the safe reader."""
        from config.settings_key import _write_private, key_path

        winner = Fernet.generate_key().decode()
        key_path().write_text(winner + "\n", encoding="utf-8")
        key_path().chmod(0o600)

        result = _write_private(key_path(), Fernet.generate_key().decode())

        assert result == winner
        assert key_path().read_text(encoding="utf-8").strip() == winner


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
