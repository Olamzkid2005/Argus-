"""Tests for agent.auth_checkpoint — Category: function"""

from contextlib import contextmanager

import pytest
from cryptography.fernet import Fernet

from agent.auth_checkpoint import (
    clear_auth_checkpoint,
    load_auth_checkpoint,
    load_auth_checkpoints,
    save_auth_checkpoint,
)
from agent.auth_context import AuthContext


class TestSaveAuthCheckpoint:
    """Tests for the save_auth_checkpoint function."""

    def test_basic_execution(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            save_auth_checkpoint()

    def test_returns_correct_type(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            save_auth_checkpoint()


class TestLoadAuthCheckpoint:
    """Tests for the load_auth_checkpoint function."""

    def test_basic_execution(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            load_auth_checkpoint()

    def test_returns_correct_type(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            load_auth_checkpoint()


class TestClearAuthCheckpoint:
    """Tests for the clear_auth_checkpoint function."""

    def test_basic_execution(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            clear_auth_checkpoint()

    def test_returns_correct_type(self):
        """Function requires arguments."""
        with pytest.raises(TypeError):
            clear_auth_checkpoint()


def _fake_checkpoint_db(monkeypatch):
    """An in-memory agent_decision_log for checkpoint identity tests."""
    rows: list[tuple[str, str]] = []

    class _Cursor:
        def __init__(self):
            self._result: list[str] = []

        def execute(self, sql, params):
            normalized = " ".join(sql.split()).upper()
            if normalized.startswith("INSERT INTO AGENT_DECISION_LOG"):
                engagement_id, action_id = params[0], params[1]
                if action_id == "auth_context":
                    rows.append((str(engagement_id), str(params[3])))
                self._result = []
                return
            if "SELECT ARGUMENTS" in normalized:
                engagement_id = str(params[0])
                matched = [blob for eng, blob in reversed(rows) if eng == engagement_id]
                if "LIMIT 1" in normalized:
                    matched = matched[:1]
                self._result = matched

        def fetchone(self):
            return (self._result[0],) if self._result else None

        def fetchall(self):
            return [(blob,) for blob in self._result]

    @contextmanager
    def _db_cursor():
        yield _Cursor()

    import database.connection as connection_module

    monkeypatch.setattr(connection_module, "db_cursor", _db_cursor)
    monkeypatch.setenv("AUTH_CHECKPOINT_KEY", Fernet.generate_key().decode())
    return rows


def _ctx(email: str, cookie: str) -> AuthContext:
    return AuthContext(
        cookie_string=cookie,
        authorization=f"Bearer {email}-token",
        email=email,
        password="pw",
    )


def test_checkpoints_are_identity_scoped_and_encrypted(monkeypatch):
    rows = _fake_checkpoint_db(monkeypatch)
    engagement = "eng-checkpoint"

    assert save_auth_checkpoint(engagement, _ctx("alice@example.com", "sid=alice"))
    assert save_auth_checkpoint(engagement, _ctx("bob@example.com", "sid=bob"))
    # Stored blobs are encrypted, never plaintext cookies.
    assert all("sid=alice" not in blob for _eng, blob in rows)

    alice = load_auth_checkpoint(engagement, identity="alice@example.com")
    bob = load_auth_checkpoint(engagement, identity="bob@example.com")
    assert alice is not None and alice.cookie_string == "sid=alice"
    assert bob is not None and bob.cookie_string == "sid=bob"
    assert load_auth_checkpoint(engagement, identity="carol@example.com") is None

    loaded = dict(load_auth_checkpoints(engagement))
    assert set(loaded) == {"alice@example.com", "bob@example.com"}
    assert loaded["alice@example.com"].cookie_string == "sid=alice"


def test_newest_checkpoint_wins_per_identity(monkeypatch):
    _fake_checkpoint_db(monkeypatch)
    engagement = "eng-latest"

    save_auth_checkpoint(engagement, _ctx("alice@example.com", "sid=old"))
    save_auth_checkpoint(engagement, _ctx("alice@example.com", "sid=new"))

    loaded = load_auth_checkpoints(engagement)
    assert len(loaded) == 1
    assert loaded[0][0] == "alice@example.com"
    assert loaded[0][1].cookie_string == "sid=new"
