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


def _clean_namespace():
    return {
        "interfaces": ["lo"],
        "ipv4_routes": [],
        "ipv6_routes": [],
        "routes_readable": True,
    }


def _payload(**results):
    payload = dict(results)
    payload[browser_linux.NAMESPACE_KEY] = _clean_namespace()
    return payload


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


def _install_fake_probe(monkeypatch, stdout):
    def fake_run(*_args, **_kwargs):
        return subprocess.CompletedProcess(
            args=[], returncode=0, stdout=stdout, stderr=""
        )

    monkeypatch.setattr(browser_linux, "unshare_executable", lambda: "/usr/bin/unshare")
    monkeypatch.setattr(browser_linux.subprocess, "run", fake_run)


def test_probe_classifies_a_namespace_without_a_route(monkeypatch):
    payload = _payload(
        public="unreachable:101",
        metadata="unreachable:101",
        loopback="denied:1",
    )
    _install_fake_probe(monkeypatch, json.dumps(payload) + "\n")
    result = browser_linux.probe_netns_denied(
        [
            ("public", "1.1.1.1", 443, "tcp"),
            ("metadata", "169.254.169.254", 80, "tcp"),
            ("loopback", "127.0.0.1", 9, "tcp"),
        ]
    )
    assert result["public"] == "unreachable:101"
    assert result["metadata"] == "unreachable:101"
    assert result["loopback"] == "denied:1"
    ok, reason = browser_linux.classify_probe_results(result)
    assert ok, reason
    assert browser_linux.probe_report_is_blocked(result) is True


def test_probe_refuses_an_allowed_result(monkeypatch):
    _install_fake_probe(
        monkeypatch, json.dumps(_payload(public="allowed")) + "\n"
    )
    result = browser_linux.probe_netns_denied([("public", "1.1.1.1", 443, "tcp")])
    assert result["public"] == "allowed"
    ok, reason = browser_linux.classify_probe_results(result)
    assert not ok
    assert "succeeded" in reason


@pytest.mark.parametrize(
    "value",
    [
        "inconclusive:111",  # ECONNREFUSED
        "inconclusive:110",  # ETIMEDOUT
        "inconclusive:none",
        "denied:22",
        "unreachable:111",
        "unreachable:110",
        "error:1",
        "allowed:1",
        "denied",
        "DENIED:1",
        "surprising:101",
    ],
)
def test_classify_rejects_inconclusive_and_unexpected_results(value):
    result = _payload(public=value)
    result[browser_linux.NAMESPACE_KEY] = json.dumps(_clean_namespace(), sort_keys=True)
    ok, reason = browser_linux.classify_probe_results(result)
    assert not ok, value
    assert reason


@pytest.mark.parametrize(
    "value", ["denied:1", "denied:13", "unreachable:101", "unreachable:113", "unreachable:99"]
)
def test_classify_accepts_only_evidence_errnos(value):
    result = _payload(public=value)
    result[browser_linux.NAMESPACE_KEY] = json.dumps(_clean_namespace(), sort_keys=True)
    ok, reason = browser_linux.classify_probe_results(result)
    assert ok, reason


def test_classify_requires_clean_namespace_facts():
    base = _payload(public="unreachable:101")
    base[browser_linux.NAMESPACE_KEY] = json.dumps(_clean_namespace(), sort_keys=True)

    def with_namespace(**changes):
        facts = _clean_namespace()
        facts.update(changes)
        result = dict(base)
        result[browser_linux.NAMESPACE_KEY] = json.dumps(facts, sort_keys=True)
        return result

    for result in (
        with_namespace(routes_readable=False),
        with_namespace(interfaces=["lo", "eth0"]),
        with_namespace(interfaces=[]),
        with_namespace(ipv4_routes=[{"iface": "eth0", "destination": "00000000", "flags": "0001"}]),
        with_namespace(ipv6_routes=[{"iface": "eth0", "destination": "00", "flags": "00"}]),
        {"public": "unreachable:101"},
    ):
        ok, reason = browser_linux.classify_probe_results(result)
        assert not ok, result
        assert reason


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json\n",
        json.dumps(["public"]) + "\n",
        json.dumps({"public": 7, browser_linux.NAMESPACE_KEY: _clean_namespace()}) + "\n",
        json.dumps({"public": "denied:1"}) + "\n",
        json.dumps(
            {
                "public": "denied:1",
                "extra": "denied:1",
                browser_linux.NAMESPACE_KEY: _clean_namespace(),
            }
        )
        + "\n",
        '{"public":"denied:1","public":"denied:1","__namespace__":'
        + json.dumps(_clean_namespace())
        + "}\n",
    ],
)
def test_parse_probe_output_rejects_malformed_reports(monkeypatch, raw):
    _install_fake_probe(monkeypatch, raw)
    with pytest.raises(browser_linux.ProbeReportError):
        browser_linux.probe_netns_denied([("public", "1.1.1.1", 443, "tcp")])


@pytest.mark.skipif(platform.system() != "Linux", reason="a real network namespace needs Linux")
def test_real_namespace_denies_direct_egress():
    if not browser_linux.netns_available():
        pytest.skip(browser_linux.unavailable_reason())
    targets = [
        ("public", "1.1.1.1", 443, "tcp"),
        ("dns", "8.8.8.8", 53, "udp"),
        ("public-v6", "2606:4700:4700::1111", 443, "tcp"),
    ]
    result = browser_linux.probe_netns_denied(targets)
    destinations = {
        name: value for name, value in result.items() if name != browser_linux.NAMESPACE_KEY
    }
    assert set(destinations) == {name for name, *_rest in targets}
    ok, reason = browser_linux.classify_probe_results(result)
    assert ok, reason
    assert browser_linux.probe_report_is_blocked(result) is True
