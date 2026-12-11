"""Tests for `argus init` encryption-key handling.

The command must never print key material, must never rotate an existing valid
key (even with --force), and must write the .env the worker actually loads.
"""

import argparse

import pytest
from cryptography.fernet import Fernet

import cli.cmd.init as init_module


@pytest.fixture
def env_tree(tmp_path, monkeypatch):
    """Redirect .env discovery into a temporary directory tree."""
    workers_env = tmp_path / "argus-workers" / ".env"
    root_env = tmp_path / ".env"
    monkeypatch.setattr(
        init_module, "_env_candidates", lambda: [workers_env, root_env]
    )
    # Avoid touching the real home directory or running heavy checks.
    monkeypatch.setattr(init_module, "run_preflight", None, raising=False)
    monkeypatch.setattr(
        init_module.Path,
        "home",
        classmethod(lambda cls: tmp_path / "home"),
    )
    return workers_env, root_env


def _run(force: bool) -> int:
    return init_module.cmd_init(argparse.Namespace(force=force))


def _env_value(content: str, name: str) -> str:
    return next(
        line.split("=", 1)[1]
        for line in content.splitlines()
        if line.startswith(f"{name}=")
    )


class TestInitKeys:
    def test_force_preserves_existing_valid_keys(self, env_tree):
        workers_env, _root_env = env_tree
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
        workers_env, _root_env = env_tree

        _run(force=False)

        content = workers_env.read_text(encoding="utf-8")
        Fernet(_env_value(content, "SETTINGS_ENCRYPTION_KEY").encode())
        Fernet(_env_value(content, "AUTH_CHECKPOINT_KEY").encode())
        assert (workers_env.stat().st_mode & 0o777) == 0o600

    def test_keys_never_printed(self, env_tree, capsys):
        workers_env, _root_env = env_tree

        _run(force=False)

        content = workers_env.read_text(encoding="utf-8")
        settings_key = _env_value(content, "SETTINGS_ENCRYPTION_KEY")
        out = capsys.readouterr()
        assert settings_key not in out.out
        assert settings_key not in out.err

    def test_existing_env_without_force_is_not_rewritten(self, env_tree):
        workers_env, _root_env = env_tree
        workers_env.parent.mkdir(parents=True)
        original = "SETTINGS_ENCRYPTION_KEY=keep-me\n"
        workers_env.write_text(original, encoding="utf-8")

        assert _run(force=False) == 1
        assert workers_env.read_text(encoding="utf-8") == original
