"""Orphan recovery: a killed supervisor must not leave its browser running.

The browser stays inside the OS egress boundary during these tests; the
assertion is process lifecycle, not network behavior. Each platform uses its
real launcher and a fake browser, so no Chromium install is required.
"""

from __future__ import annotations

import json
import os
import platform
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from runtime import browser_linux
from runtime.browser_egress import build_launch_wrapper, seatbelt_profile


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _wait_for_identity(path: Path, timeout: float = 20.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            time.sleep(0.1)
    raise AssertionError("the launcher never wrote its identity")


def _fake_browser(tmp_path: Path) -> Path:
    executable = tmp_path / "fake-chrome"
    executable.write_text("#!/bin/sh\nexec sleep 120\n", encoding="utf-8")
    executable.chmod(0o755)
    return executable


def _wait_dead(pid: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.05)
    return not _alive(pid)


def _assert_watchdog_recovers(
    launcher: subprocess.Popen[str],
    supervisor: subprocess.Popen[str],
    identity: Path,
) -> None:
    record = _wait_for_identity(identity)
    browser_pid = int(record["pid"])
    assert int(record["watchdog_pid"]) > 0
    assert _alive(browser_pid)
    # A live supervisor must not be treated as a crash.
    time.sleep(0.8)
    assert _alive(browser_pid)

    os.kill(supervisor.pid, signal.SIGKILL)
    supervisor.wait(timeout=5)
    assert not _alive(supervisor.pid)

    # The watchdog observes the supervisor loss and kills the browser group.
    assert launcher.wait(timeout=15) is not None
    assert not _alive(browser_pid)


@pytest.mark.skipif(
    platform.system() != "Darwin", reason="the Seatbelt launcher needs macOS"
)
def test_watchdog_kills_the_browser_when_the_supervisor_is_sigkilled(tmp_path):
    supervisor = subprocess.Popen(  # noqa: S603 - fixed argv, test process
        [sys.executable, "-c", "import time; time.sleep(120)"]
    )
    launcher = None
    try:
        fake_browser = _fake_browser(tmp_path)
        profile = tmp_path / "chromium.sb"
        profile.write_text(seatbelt_profile(9), encoding="utf-8")
        identity = tmp_path / "identity.json"
        wrapper = tmp_path / "wrapper.py"
        wrapper.write_text(
            build_launch_wrapper(
                profile,
                fake_browser,
                tmp_path / "profile",
                identity,
                (),
                supervisor_pid=supervisor.pid,
            ),
            encoding="utf-8",
        )
        wrapper.chmod(0o700)

        launcher = subprocess.Popen([str(wrapper), "--headless"])  # noqa: S603
        _assert_watchdog_recovers(launcher, supervisor, identity)
    finally:
        if launcher is not None and launcher.poll() is None:
            launcher.kill()
            launcher.wait(timeout=5)
        if supervisor.poll() is None:
            supervisor.kill()
            supervisor.wait(timeout=5)


@pytest.mark.skipif(
    platform.system() != "Linux", reason="the network-namespace launcher needs Linux"
)
def test_netns_watchdog_kills_the_browser_when_the_supervisor_is_sigkilled(tmp_path):
    if not browser_linux.netns_available():
        pytest.skip(browser_linux.unavailable_reason())
    supervisor = subprocess.Popen(  # noqa: S603 - fixed argv, test process
        [sys.executable, "-c", "import time; time.sleep(120)"]
    )
    launcher = None
    try:
        fake_browser = _fake_browser(tmp_path)
        (tmp_path / "profile").mkdir()
        identity = tmp_path / "identity.json"
        wrapper = tmp_path / "launcher.py"
        wrapper.write_text(
            browser_linux.build_netns_launcher(
                browser_path=str(fake_browser),
                profile_dir=str(tmp_path / "profile"),
                identity_path=str(identity),
                injected_args=(
                    "--proxy-server=http://127.0.0.1:{ARGUS_NETNS_PROXY_PORT}",
                    "--proxy-bypass-list=<-loopback>",
                    "--no-sandbox",
                ),
                unix_proxy_path=str(tmp_path / "proxy.sock"),
                supervisor_pid=supervisor.pid,
            ),
            encoding="utf-8",
        )
        wrapper.chmod(0o700)

        launcher = subprocess.Popen([str(wrapper), "--headless"])  # noqa: S603
        _assert_watchdog_recovers(launcher, supervisor, identity)
        record = json.loads(identity.read_text(encoding="utf-8"))
        assert record["network_namespace"] is True
        # The relay shares the browser's process group, so namespace cleanup
        # takes every process with it, not only the browser main process.
        assert int(record["relay_pid"]) > 0
        assert _wait_dead(int(record["relay_pid"]))
        assert _wait_dead(int(record["watchdog_pid"]))
    finally:
        if launcher is not None and launcher.poll() is None:
            launcher.kill()
            launcher.wait(timeout=5)
        if supervisor.poll() is None:
            supervisor.kill()
            supervisor.wait(timeout=5)
