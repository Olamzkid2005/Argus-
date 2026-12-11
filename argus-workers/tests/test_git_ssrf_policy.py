"""GitSSRFConfig must honor the exact TypeScript policy forwarded by env."""

from config.constants import GitSSRFConfig


class _Manager:
    def __init__(self, policy="allowlist", hosts=None):
        self._values = {
            "security.git_host_policy": policy,
            "security.allowed_git_hosts": list(hosts or []),
        }

    def get(self, key, default=None):
        return self._values.get(key, default)


def _set_env(monkeypatch, name, value):
    if value is None:
        monkeypatch.delenv(name, raising=False)
    else:
        monkeypatch.setenv(name, value)


def test_forwarded_allowlist_with_no_custom_hosts_ignores_python_yaml_hosts(monkeypatch):
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", "allowlist")
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", "")
    config = GitSSRFConfig.from_config(
        _Manager(hosts=["yaml-only.example.com"])
    )
    assert "yaml-only.example.com" not in config.host_allowlist
    assert "github.com" in config.host_allowlist


def test_forwarded_allowlist_with_custom_hosts_uses_only_forwarded_hosts(monkeypatch):
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", "allowlist")
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", "forwarded.example.com")
    config = GitSSRFConfig.from_config(
        _Manager(hosts=["yaml-only.example.com"])
    )
    assert "forwarded.example.com" in config.host_allowlist
    assert "yaml-only.example.com" not in config.host_allowlist


def test_forwarded_allow_all_wins_over_python_yaml(monkeypatch):
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", "allow_all")
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", "forwarded.example.com")
    config = GitSSRFConfig.from_config(
        _Manager(policy="allowlist", hosts=["yaml-only.example.com"])
    )
    assert config.host_allowlist == ()


def test_unforwarded_policy_falls_back_to_python_yaml(monkeypatch):
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", None)
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", None)
    config = GitSSRFConfig.from_config(_Manager(hosts=["yaml.example.com"]))
    assert "yaml.example.com" in config.host_allowlist


def test_from_env_without_forwarding_preserves_curated_defaults(monkeypatch):
    """No forwarded policy: the legacy defaults-only construction."""
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", None)
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", None)
    config = GitSSRFConfig.from_env()
    assert "github.com" in config.host_allowlist
    assert "gitlab.com" in config.host_allowlist


def test_from_env_without_forwarding_merges_extra_hosts_into_defaults(monkeypatch):
    """Pre-forwarding behavior kept for direct env construction."""
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", None)
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", "legacy.example.com, other.example.com")
    config = GitSSRFConfig.from_env()
    assert "legacy.example.com" in config.host_allowlist
    assert "other.example.com" in config.host_allowlist
    assert "github.com" in config.host_allowlist


def test_from_env_blank_extra_hosts_without_forwarding_is_defaults_only(monkeypatch):
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", None)
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", "   ")
    config = GitSSRFConfig.from_env()
    assert config.host_allowlist == GitSSRFConfig().host_allowlist


def test_from_env_forwarded_allow_all_disables_the_allowlist(monkeypatch):
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", "allow_all")
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", "forwarded.example.com")
    assert GitSSRFConfig.from_env().host_allowlist == ()


def test_from_env_forwarded_allowlist_adds_hosts_to_curated_defaults(monkeypatch):
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", "allowlist")
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", "forwarded.example.com")
    config = GitSSRFConfig.from_env()
    assert "forwarded.example.com" in config.host_allowlist
    assert "github.com" in config.host_allowlist


def test_from_env_forwarded_empty_host_list_means_curated_defaults_only(monkeypatch):
    """Presence of the policy marker makes an empty list explicit, not absent."""
    _set_env(monkeypatch, "ARGUS_GIT_HOST_POLICY", "allowlist")
    _set_env(monkeypatch, "ARGUS_ALLOWED_GIT_HOSTS", "")
    config = GitSSRFConfig.from_env()
    assert config.host_allowlist == GitSSRFConfig().host_allowlist
