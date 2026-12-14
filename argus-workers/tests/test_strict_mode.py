"""One strict-egress decision, fail-closed when it cannot be established."""

from __future__ import annotations

import json

import pytest

from runtime import strict_mode


@pytest.fixture(autouse=True)
def _fresh_feature_flag_cache():
    """The flag store caches for 60s; each test declares its own environment."""
    import feature_flags

    feature_flags.get_feature_flags()._cache.clear()
    yield
    feature_flags.get_feature_flags()._cache.clear()


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on", " On "])
def test_environment_true_values_enable_strict_mode(value):
    decision = strict_mode.resolve_strict_egress({"ARGUS_STRICT_EGRESS": value})
    assert decision["enabled"] is True
    assert decision["source"] == strict_mode.SOURCE_ENV


@pytest.mark.parametrize("value", ["0", "false", "FALSE", "no", "off"])
def test_environment_false_values_disable_strict_mode(value):
    decision = strict_mode.resolve_strict_egress({"ARGUS_STRICT_EGRESS": value})
    assert decision["enabled"] is False
    assert decision["source"] == strict_mode.SOURCE_ENV


@pytest.mark.parametrize("value", ["maybe", "2", "enabled", "-1"])
def test_unrecognized_configuration_fails_closed(value):
    decision = strict_mode.resolve_strict_egress({"ARGUS_STRICT_EGRESS": value})
    assert decision["enabled"] is True
    assert "refusing to assume permissive" in decision["reason"]


def test_empty_environment_value_is_treated_as_unset(monkeypatch):
    # The feature-flag store caches for 60s; pin its answer so this test is
    # about the empty-string rule, not about a neighbour's cached decision.
    monkeypatch.setattr("feature_flags.is_enabled", lambda _name: False)
    decision = strict_mode.resolve_strict_egress({"ARGUS_STRICT_EGRESS": "  "})
    assert decision["enabled"] is False
    assert decision["source"] == strict_mode.SOURCE_DEFAULT


def test_feature_flag_enables_strict_mode(monkeypatch):
    monkeypatch.setenv("ARGUS_FF_STRICT_EGRESS", "1")
    monkeypatch.delenv("ARGUS_STRICT_EGRESS", raising=False)
    decision = strict_mode.resolve_strict_egress({})
    assert decision["enabled"] is True
    assert decision["source"] == strict_mode.SOURCE_FLAG


def test_explicit_environment_value_wins_over_the_flag(monkeypatch):
    monkeypatch.setenv("ARGUS_FF_STRICT_EGRESS", "1")
    decision = strict_mode.resolve_strict_egress({"ARGUS_STRICT_EGRESS": "0"})
    assert decision["enabled"] is False
    assert decision["source"] == strict_mode.SOURCE_ENV


def test_unreadable_flag_store_fails_closed(monkeypatch):
    def broken(_name):
        raise RuntimeError("flag store unavailable")

    monkeypatch.setattr("feature_flags.is_enabled", broken)
    decision = strict_mode.resolve_strict_egress({})
    assert decision["enabled"] is True
    assert decision["source"] == strict_mode.SOURCE_UNREADABLE
    assert "flag" in decision["reason"]


def test_cli_emits_a_machine_readable_decision(monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_STRICT_EGRESS", "1")
    assert strict_mode.main(["--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload == {"enabled": True, "source": "environment", "reason": ""}


def test_egress_authority_uses_the_same_decision(monkeypatch):
    from runtime import egress_authority

    monkeypatch.setenv("ARGUS_FF_STRICT_EGRESS", "1")
    monkeypatch.delenv("ARGUS_STRICT_EGRESS", raising=False)
    assert egress_authority.strict_egress_enabled() is True
    monkeypatch.setenv("ARGUS_STRICT_EGRESS", "0")
    assert egress_authority.strict_egress_enabled() is False
