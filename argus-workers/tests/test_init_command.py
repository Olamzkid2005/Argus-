"""Tests for `argus init` encryption-key handling.

The command must never print key material, must never rotate an existing valid
key from any source (.env, environment, persisted key file) even with
--force, must secure its backup, and must write the .env the worker loads.
"""

import argparse

import pytest
from cryptography.fernet import Fernet

import cli.cmd.init as init_module


@pytest.fixture
def env_tree(tmp_path, monkeypatch):
    """Isolate .env discovery, the key file, process env and preflight."""
    workers_env = tmp_path / "argus-workers" / ".env"
    root_env = tmp_path / ".env"
    data_dir = tmp_path / "data"
    data_dir.mkdir()

    monkeypatch.setattr(init_module, "_env_candidates", lambda: [workers_env, root_env])
    # Extract the preflight boundary: cmd_init calls _run_preflight_report().
    monkeypatch.setattr(
        init_module,
        "_run_preflight_report",
        lambda: ("  (preflight stubbed)", False, False),
    )
    monkeypatch.setattr(init_module.Path, "home", classmethod(lambda cls: tmp_path / "home"))
    monkeypatch.setenv("ARGUS_DATA_DIR", str(data_dir))
    monkeypatch.delenv("SETTINGS_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("AUTH_CHECKPOINT_KEY", raising=False)
    return workers_env, root_env, data_dir


def _run(force: bool) -> int:
    return init_module.cmd_init(argparse.Namespace(force=force))


def _env_value(content: str, name: str) -> str:
    return next(
        line.split("=", 1)[1]
        for line in content.splitlines()
        if line.startswith(f"{name}=")
    )


def _write_persisted_key(data_dir, key: str) -> None:
    path = data_dir / "settings-encryption.key"
    path.write_text(key + "\n", encoding="utf-8")
    path.chmod(0o600)


class TestInitKeys:
    def test_force_preserves_existing_valid_keys(self, env_tree):
        workers_env, _root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        existing_settings = Fernet.generate_key().decode()
        existing_auth = Fernet.generate_key().decode()
        workers_env.write_text(
            "DATABASE_URL=postgresql://x\n"
            f"AUTH_CHECKPOINT_KEY={existing_auth}\n"
            f"SETTINGS_ENCRYPTION_KEY={existing_settings}\n",
            encoding="utf-8",
        )

        _run(force=True)

        content = workers_env.read_text(encoding="utf-8")
        assert _env_value(content, "SETTINGS_ENCRYPTION_KEY") == existing_settings
        assert _env_value(content, "AUTH_CHECKPOINT_KEY") == existing_auth
        assert "DATABASE_URL=postgresql://x" in content  # unrelated config preserved

    def test_first_run_generates_valid_keys_in_private_file(self, env_tree):
        workers_env, _root_env, _data = env_tree

        _run(force=False)

        content = workers_env.read_text(encoding="utf-8")
        Fernet(_env_value(content, "SETTINGS_ENCRYPTION_KEY").encode())
        Fernet(_env_value(content, "AUTH_CHECKPOINT_KEY").encode())
        assert (workers_env.stat().st_mode & 0o777) == 0o600

    def test_keys_never_printed(self, env_tree, capsys):
        workers_env, _root_env, _data = env_tree

        _run(force=False)

        content = workers_env.read_text(encoding="utf-8")
        settings_key = _env_value(content, "SETTINGS_ENCRYPTION_KEY")
        out = capsys.readouterr()
        assert settings_key not in out.out
        assert settings_key not in out.err

    def test_existing_env_without_force_is_not_rewritten(self, env_tree):
        workers_env, _root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        original = "SETTINGS_ENCRYPTION_KEY=keep-me\n"
        workers_env.write_text(original, encoding="utf-8")

        assert _run(force=False) == 1
        assert workers_env.read_text(encoding="utf-8") == original


class TestExistingKeyOutsideDotEnv:
    """argus init must reuse a key that is already in effect elsewhere."""

    def test_persisted_key_with_no_dotenv(self, env_tree):
        workers_env, _root_env, data_dir = env_tree
        persisted = Fernet.generate_key().decode()
        _write_persisted_key(data_dir, persisted)

        _run(force=False)

        assert _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY") == persisted

    def test_persisted_key_with_force(self, env_tree):
        workers_env, _root_env, data_dir = env_tree
        workers_env.parent.mkdir(parents=True)
        workers_env.write_text("DATABASE_URL=postgresql://x\n", encoding="utf-8")
        persisted = Fernet.generate_key().decode()
        _write_persisted_key(data_dir, persisted)

        _run(force=True)

        assert _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY") == persisted

    def test_environment_key_with_no_dotenv(self, env_tree, monkeypatch):
        workers_env, _root_env, _data = env_tree
        env_key = Fernet.generate_key().decode()
        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", env_key)

        _run(force=False)

        assert _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY") == env_key

    def test_environment_key_differs_from_dotenv(self, env_tree, monkeypatch, capsys):
        """Conflicting env/.env keys abort init: nothing written, nothing leaked.

        Regression test: init used to silently keep the .env value while the
        runtime resolved the environment value, so init reported/keyed one
        thing and the worker encrypted with another.
        """
        workers_env, _root_env, data_dir = env_tree
        workers_env.parent.mkdir(parents=True)
        file_key = Fernet.generate_key().decode()
        env_key = Fernet.generate_key().decode()
        original = f"SETTINGS_ENCRYPTION_KEY={file_key}\n"
        workers_env.write_text(original, encoding="utf-8")
        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", env_key)

        assert _run(force=True) == 1

        assert workers_env.read_text(encoding="utf-8") == original
        assert not workers_env.with_suffix(".env.bak").exists()
        assert not (data_dir / "settings-encryption.key").exists()
        out = capsys.readouterr()
        assert file_key not in out.out and file_key not in out.err
        assert env_key not in out.out and env_key not in out.err
        assert "Conflicting" in out.out

    def test_quoted_dotenv_value_is_reused(self, env_tree):
        workers_env, _root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        quoted = Fernet.generate_key().decode()
        workers_env.write_text(f'SETTINGS_ENCRYPTION_KEY="{quoted}"\n', encoding="utf-8")

        _run(force=True)

        assert _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY") == quoted


class TestConflictingKeySources:
    """Different valid keys in different sources must abort init, fail closed.

    Init must agree with the runtime resolver (environment, populated from
    .env without overriding real env vars, ahead of the key file) instead of
    silently selecting one source: choosing wrong orphans stored settings.
    """

    def test_environment_matches_dotenv(self, env_tree, monkeypatch):
        workers_env, _root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        key = Fernet.generate_key().decode()
        workers_env.write_text(f"SETTINGS_ENCRYPTION_KEY={key}\n", encoding="utf-8")
        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", key)

        assert _run(force=True) == 0
        assert _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY") == key

    def test_environment_differs_from_key_file(self, env_tree, monkeypatch, capsys):
        workers_env, _root_env, data_dir = env_tree
        persisted = Fernet.generate_key().decode()
        _write_persisted_key(data_dir, persisted)
        env_key = Fernet.generate_key().decode()
        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", env_key)

        assert _run(force=True) == 1

        assert not workers_env.exists()
        assert (data_dir / "settings-encryption.key").read_text(encoding="utf-8").strip() == persisted
        out = capsys.readouterr()
        assert persisted not in out.out and persisted not in out.err
        assert env_key not in out.out and env_key not in out.err

    def test_dotenv_differs_from_key_file(self, env_tree):
        workers_env, _root_env, data_dir = env_tree
        workers_env.parent.mkdir(parents=True)
        persisted = Fernet.generate_key().decode()
        _write_persisted_key(data_dir, persisted)
        file_key = Fernet.generate_key().decode()
        original = f"SETTINGS_ENCRYPTION_KEY={file_key}\n"
        workers_env.write_text(original, encoding="utf-8")

        assert _run(force=True) == 1
        assert workers_env.read_text(encoding="utf-8") == original
        assert (data_dir / "settings-encryption.key").read_text(encoding="utf-8").strip() == persisted

    def test_all_three_sources_agree(self, env_tree, monkeypatch):
        workers_env, _root_env, data_dir = env_tree
        workers_env.parent.mkdir(parents=True)
        key = Fernet.generate_key().decode()
        _write_persisted_key(data_dir, key)
        workers_env.write_text(f"SETTINGS_ENCRYPTION_KEY={key}\n", encoding="utf-8")
        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", key)

        assert _run(force=True) == 0
        assert _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY") == key

    def test_all_three_sources_disagree(self, env_tree, monkeypatch):
        workers_env, _root_env, data_dir = env_tree
        workers_env.parent.mkdir(parents=True)
        _write_persisted_key(data_dir, Fernet.generate_key().decode())
        workers_env.write_text(
            f"SETTINGS_ENCRYPTION_KEY={Fernet.generate_key().decode()}\n", encoding="utf-8"
        )
        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", Fernet.generate_key().decode())

        assert _run(force=True) == 1

    def test_force_does_not_bypass_conflict(self, env_tree, monkeypatch):
        workers_env, _root_env, data_dir = env_tree
        workers_env.parent.mkdir(parents=True)
        persisted = Fernet.generate_key().decode()
        _write_persisted_key(data_dir, persisted)
        original = f"SETTINGS_ENCRYPTION_KEY={Fernet.generate_key().decode()}\n"
        workers_env.write_text(original, encoding="utf-8")

        assert _run(force=True) == 1
        assert workers_env.read_text(encoding="utf-8") == original
        assert (data_dir / "settings-encryption.key").read_text(encoding="utf-8").strip() == persisted

    def test_root_dotenv_differs_from_workers_dotenv(self, env_tree):
        """Both .env files are sources (entry points load one or the other)."""
        workers_env, root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        workers_env.write_text(
            f"SETTINGS_ENCRYPTION_KEY={Fernet.generate_key().decode()}\n", encoding="utf-8"
        )
        root_env.write_text(
            f"SETTINGS_ENCRYPTION_KEY={Fernet.generate_key().decode()}\n", encoding="utf-8"
        )

        assert _run(force=True) == 1

    def test_key_only_in_root_dotenv_is_preserved(self, env_tree):
        """A key only in the root .env is in effect there and must be kept."""
        workers_env, root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        key = Fernet.generate_key().decode()
        workers_env.write_text("DATABASE_URL=postgresql://x\n", encoding="utf-8")
        root_env.write_text(f"SETTINGS_ENCRYPTION_KEY={key}\n", encoding="utf-8")

        assert _run(force=True) == 0
        assert _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY") == key

    def test_auth_key_environment_differs_from_dotenv(self, env_tree, monkeypatch):
        """The same fail-closed policy applies to AUTH_CHECKPOINT_KEY."""
        workers_env, _root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        file_key = Fernet.generate_key().decode()
        original = f"AUTH_CHECKPOINT_KEY={file_key}\n"
        workers_env.write_text(original, encoding="utf-8")
        monkeypatch.setenv("AUTH_CHECKPOINT_KEY", Fernet.generate_key().decode())

        assert _run(force=True) == 1
        assert workers_env.read_text(encoding="utf-8") == original

    def test_no_source_generates_persisted_key_matching_dotenv(self, env_tree, monkeypatch):
        """Fresh key is persisted AND written to .env, so every later
        resolution path (env, .env, key file) yields the same key."""
        workers_env, _root_env, data_dir = env_tree

        assert _run(force=False) == 0

        env_key = _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY")
        persisted = (data_dir / "settings-encryption.key").read_text(encoding="utf-8").strip()
        assert env_key == persisted
        # With the environment variable gone, runtime resolution still finds it.
        monkeypatch.delenv("SETTINGS_ENCRYPTION_KEY", raising=False)
        from config.settings_key import resolve_settings_key

        assert resolve_settings_key() == persisted

    def test_repeated_init_preserves_generated_key(self, env_tree, monkeypatch):
        workers_env, _root_env, data_dir = env_tree
        assert _run(force=False) == 0
        first = _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY")

        monkeypatch.delenv("SETTINGS_ENCRYPTION_KEY", raising=False)
        assert _run(force=True) == 0

        assert _env_value(workers_env.read_text(encoding="utf-8"), "SETTINGS_ENCRYPTION_KEY") == first
        assert (data_dir / "settings-encryption.key").read_text(encoding="utf-8").strip() == first


class TestUnusableExistingKey:
    """A present-but-unusable key must abort init, never be replaced."""

    def test_corrupt_persisted_key_aborts(self, env_tree):
        workers_env, _root_env, data_dir = env_tree
        (data_dir / "settings-encryption.key").write_text("garbage\n", encoding="utf-8")
        (data_dir / "settings-encryption.key").chmod(0o600)

        assert _run(force=False) == 1
        assert not workers_env.exists()
        assert (data_dir / "settings-encryption.key").read_text(encoding="utf-8") == "garbage\n"

    def test_invalid_environment_key_aborts(self, env_tree, monkeypatch):
        workers_env, _root_env, _data = env_tree
        monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", "not-a-fernet-key")

        assert _run(force=False) == 1
        assert not workers_env.exists()

    def test_invalid_dotenv_key_aborts_without_rewriting(self, env_tree):
        workers_env, _root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        original = "SETTINGS_ENCRYPTION_KEY=not-a-fernet-key\n"
        workers_env.write_text(original, encoding="utf-8")

        assert _run(force=True) == 1
        assert workers_env.read_text(encoding="utf-8") == original


class TestBackupSecurity:
    def test_backup_is_private(self, env_tree):
        workers_env, _root_env, _data = env_tree
        workers_env.parent.mkdir(parents=True)
        workers_env.write_text(
            f"SETTINGS_ENCRYPTION_KEY={Fernet.generate_key().decode()}\n", encoding="utf-8"
        )
        workers_env.chmod(0o644)

        _run(force=True)

        backup = workers_env.with_suffix(".env.bak")
        assert backup.exists()
        assert (backup.stat().st_mode & 0o777) == 0o600

    def test_unsecurable_env_fails_initialization(self, env_tree, monkeypatch):
        """If the written file does not end up 0600, init fails instead of continuing."""
        workers_env, _root_env, _data = env_tree

        class _LaxStat:
            st_mode = 0o644

        real_stat = init_module.Path.stat
        monkeypatch.setattr(
            init_module.Path,
            "stat",
            lambda self, *a, **k: _LaxStat() if self == workers_env else real_stat(self, *a, **k),
        )

        assert _run(force=False) == 1
