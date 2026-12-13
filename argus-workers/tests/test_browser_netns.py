"""Linux network-namespace backend: capability, launcher and probe shape.

A real namespace cannot be created on the macOS host this suite runs on, so
these are construction and classification tests. The Linux integration test
is skipped unless the suite actually runs on Linux; that skip is reported, not
counted as a pass.
"""

from __future__ import annotations

import json
import platform
import subprocess

import pytest

from runtime import browser_linux


def test_netns_is_not_claimed_on_a_non_linux_host():
    if platform.system() == "Linux":
        pytest.skip("the non-Linux refusal does not apply on Linux")
    assert browser_linux.netns_available() is False
    assert "Linux" in browser_linux.unavailable_reason()


def test_launcher_is_valid_python_and_forces_the_namespace():
    script = browser_linux.build_netns_launcher(
        browser_path="/opt/chrome",
        profile_dir="/tmp/argus/profile",
        identity_path="/tmp/argus/identity.json",
        injected_args=(
            "--proxy-server=http://127.0.0.1:{ARGUS_NETNS_PROXY_PORT}",
            "--proxy-bypass-list=<-loopback>",
            "--no-sandbox",
        ),
        unix_proxy_path="/tmp/argus/proxy.sock",
        supervisor_pid=1234,
        unshare_path="/usr/bin/unshare",
    )
    compile(script, "argus-netns-launcher", "exec")
    facts = browser_linux.launcher_argument_scan(script)
    assert facts["uses_unshare"] is True
    assert facts["has_placeholder"] is True
    assert facts["strips_outer_proxy"] is True
    assert facts["has_identity"] is True
    assert facts["has_watchdog"] is True
    assert facts["has_loopback_setup"] is True
    assert "/usr/bin/unshare" in script
    assert "/tmp/argus/proxy.sock" in script


def test_launcher_refuses_without_unshare(monkeypatch):
    monkeypatch.setattr(browser_linux, "unshare_executable", lambda: None)
    with pytest.raises(browser_linux.LinuxBoundaryUnavailable):
        browser_linux.build_netns_launcher(
            browser_path="/opt/chrome",
            profile_dir="/tmp/profile",
            identity_path="/tmp/identity.json",
            injected_args=("--proxy-server=http://127.0.0.1:{ARGUS_NETNS_PROXY_PORT}",),
            unix_proxy_path="/tmp/proxy.sock",
            supervisor_pid=1234,
        )


def test_probe_classifies_a_namespace_without_a_route(monkeypatch):
    payload = {
        "public": "unreachable:101",
        "metadata": "unreachable:101",
        "loopback": "denied:1",
    }

    def fake_run(*_args, **_kwargs):
        return subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(payload) + "\n", stderr=""
        )

    monkeypatch.setattr(browser_linux, "unshare_executable", lambda: "/usr/bin/unshare")
    monkeypatch.setattr(browser_linux.subprocess, "run", fake_run)
    result = browser_linux.probe_netns_denied(
        [("public", "1.1.1.1", 443, "tcp")]
    )
    assert result == payload
    assert all(
        value.startswith(("denied:", "unreachable:")) for value in result.values()
    )


def test_probe_refuses_an_allowed_result(monkeypatch):
    def fake_run(*_args, **_kwargs):
        return subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=json.dumps({"public": "allowed"}) + "\n",
            stderr="",
        )

    monkeypatch.setattr(browser_linux, "unshare_executable", lambda: "/usr/bin/unshare")
    monkeypatch.setattr(browser_linux.subprocess, "run", fake_run)
    result = browser_linux.probe_netns_denied([("public", "1.1.1.1", 443, "tcp")])
    assert result == {"public": "allowed"}
    assert not all(
        value.startswith(("denied:", "unreachable:")) for value in result.values()
    )


@pytest.mark.skipif(platform.system() != "Linux", reason="a real network namespace needs Linux")
def test_real_namespace_denies_direct_egress():
    if not browser_linux.netns_available():
        pytest.skip(browser_linux.unavailable_reason())
    result = browser_linux.probe_netns_denied(
        [("public", "1.1.1.1", 443, "tcp"), ("dns", "8.8.8.8", 53, "udp")]
    )
    assert result
    assert all(
        value.startswith(("denied:", "unreachable:")) for value in result.values()
    )
