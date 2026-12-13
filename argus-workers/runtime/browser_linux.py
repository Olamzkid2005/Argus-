"""Linux network confinement for the Argus-managed browser.

The macOS boundary is Seatbelt. Linux has no equivalent sandbox-exec profile
that can allow one proxy endpoint and deny every other destination without
privileges. The mechanism here is a user plus network namespace created by
``unshare``:

* the browser (and a small relay process) run in a fresh network namespace;
* that namespace has only its own loopback interface, so there is no route to
  any external address and no DNS server;
* the relay listens on the namespace's ``127.0.0.1`` and forwards the browser's
  proxy traffic to the host proxy over a filesystem ``AF_UNIX`` socket;
* the host proxy still makes every authorization decision. The namespace is
  the bypass boundary; the proxy is the scope boundary.

Nothing is read from the browser's arguments to decide this. If user
namespaces are disabled (``kernel.unprivileged_userns_clone=0``, a restrictive
seccomp policy, or a container without ``CAP_SYS_ADMIN``/user-namespace
support), preparation fails closed with the prerequisite named. It never falls
back to a browser with proxy flags only.

Known limitation: Chromium sees UID 0 inside the user namespace, so it is
launched with ``--no-sandbox``. Renderer sandboxing is therefore weaker on this
path; the network boundary does not depend on it. This is documented in the
V2 report and must not be presented as equivalent to the macOS boundary.
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
import threading
from typing import Any

MECHANISM = "linux network namespace + authorized proxy"

#: Placeholder replaced inside the namespace once the relay has bound a port.
PROXY_PORT_PLACEHOLDER = "{ARGUS_NETNS_PROXY_PORT}"

_PROBE_LOCK = threading.Lock()
_PROBE_RESULT: bool | None = None

_PROBE_SOURCE = r"""
import errno, json, socket, sys
targets = json.loads(sys.argv[1])
out = {}
for name, host, port, kind in targets:
    try:
        if kind == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(2)
            s.sendto(b"probe", (host, port))
            out[name] = "allowed"
            s.close()
        else:
            s = socket.create_connection((host, port), 2)
            out[name] = "allowed"
            s.close()
    except PermissionError as exc:
        out[name] = f"denied:{exc.errno}"
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.EACCES):
            out[name] = f"denied:{exc.errno}"
        elif exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
            out[name] = f"unreachable:{exc.errno}"
        else:
            out[name] = f"unreachable:{exc.errno}"
print(json.dumps(out))
"""


class LinuxBoundaryUnavailable(RuntimeError):
    """The host cannot provide a Linux browser network namespace."""


def unshare_executable() -> str | None:
    return shutil.which("unshare")


def _user_namespace_works(unshare: str) -> bool:
    """Whether an unprivileged user+network namespace can be created."""
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [
                unshare,
                "--user",
                "--map-root-user",
                "--net",
                "--",
                sys.executable,
                "-c",
                # A successful namespace creation is the capability test.
                "import socket; print('ok')",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0 and "ok" in completed.stdout


def netns_available(*, refresh: bool = False) -> bool:
    """Whether this host can confine a browser in a network namespace."""
    global _PROBE_RESULT
    if platform.system() != "Linux":
        return False
    unshare = unshare_executable()
    if not unshare:
        return False
    with _PROBE_LOCK:
        if _PROBE_RESULT is None or refresh:
            _PROBE_RESULT = _user_namespace_works(unshare)
        return _PROBE_RESULT


def unavailable_reason() -> str:
    """A prerequisite an operator can act on, never a generic 'unsupported'."""
    if platform.system() != "Linux":
        return f"network namespaces are a Linux mechanism, not {platform.system()}"
    if not unshare_executable():
        return (
            "the 'unshare' command (util-linux) is required to create the "
            "browser's network namespace and was not found"
        )
    return (
        "unprivileged user/network namespaces are not available; enable "
        "kernel.unprivileged_userns_clone or grant the worker the ability to "
        "create a user namespace"
    )


def probe_netns_denied(
    targets: list[tuple[str, str, int, str]], *, timeout: float = 25.0
) -> dict[str, str]:
    """Prove from inside a real network namespace that direct egress fails.

    ``unreachable:`` is a valid pass here, unlike the Seatbelt probe: a
    namespace with no external interface returns ENETUNREACH, which proves the
    route is absent. ``allowed`` for any target refuses the boundary.
    """
    unshare = unshare_executable()
    if not unshare:
        raise LinuxBoundaryUnavailable(unavailable_reason())
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [
                unshare,
                "--user",
                "--map-root-user",
                "--net",
                "--",
                sys.executable,
                "-c",
                _PROBE_SOURCE,
                json.dumps(targets),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise LinuxBoundaryUnavailable(
            f"the Linux namespace probe could not run: {exc}"
        ) from exc
    if completed.returncode != 0:
        raise LinuxBoundaryUnavailable(
            "the Linux namespace probe exited with "
            f"{completed.returncode}: {completed.stderr.strip()[:300]}"
        )
    try:
        return dict(json.loads(completed.stdout.strip().splitlines()[-1]))
    except (ValueError, IndexError) as exc:
        raise LinuxBoundaryUnavailable(
            f"the Linux namespace probe returned unreadable output: {completed.stdout[:200]!r}"
        ) from exc


_LAUNCHER = r'''#!/usr/bin/env python3
"""Generated by Argus. Not user-editable."""
import fcntl
import json
import os
import select
import socket
import struct
import sys
import threading
import time

CFG = __CFG__


def _strip(args):
    kept = []
    disabled = []
    for value in args:
        if value.startswith("--user-data-dir="):
            continue
        if value == "--no-proxy-server" or value.startswith("--proxy-server="):
            continue
        if value.startswith("--proxy-bypass-list="):
            continue
        if value.startswith("--host-resolver-rules="):
            continue
        if value.startswith("--disable-features="):
            disabled.extend(v for v in value.split("=", 1)[1].split(",") if v)
            continue
        kept.append(value)
    merged = list(dict.fromkeys(disabled + [v for a in CFG["injected"] if a.startswith("--disable-features=") for v in a.split("=", 1)[1].split(",")]))
    kept += [a for a in CFG["injected"] if not a.startswith("--disable-features=")]
    if merged:
        kept.append("--disable-features=" + ",".join(merged))
    kept.append("--user-data-dir=" + CFG["profile"])
    return kept


def _loopback_up():
    # SIOCGIFFLAGS / SIOCSIFFLAGS on "lo": dependency-free equivalent of
    # `ip link set lo up`. The namespace starts with loopback DOWN.
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        request = struct.pack("16sH", b"lo", 0)
        flags = struct.unpack("16sH", fcntl.ioctl(sock.fileno(), 0x8913, request))[1]
        fcntl.ioctl(sock.fileno(), 0x8914, struct.pack("16sH", b"lo", flags | 0x1 | 0x40))
    finally:
        sock.close()


def _pump(left, right):
    sockets = [left, right]
    for item in sockets:
        item.settimeout(None)
    while True:
        try:
            readable, _, _ = select.select(sockets, [], [], 1.0)
        except (OSError, ValueError):
            return
        for source in readable:
            try:
                data = source.recv(65536)
            except OSError:
                return
            if not data:
                return
            try:
                (right if source is left else left).sendall(data)
            except OSError:
                return


def _relay(listener, unix_path, browser_pid):
    while True:
        try:
            try:
                os.kill(browser_pid, 0)
            except OSError:
                return
            conn, _ = listener.accept()
        except OSError:
            return
        def serve(client=conn):
            upstream = None
            try:
                upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                upstream.settimeout(10)
                upstream.connect(unix_path)
                upstream.settimeout(None)
                _pump(client, upstream)
            except OSError:
                pass
            finally:
                for item in (client, upstream):
                    if item is not None:
                        try:
                            item.close()
                        except OSError:
                            pass
        threading.Thread(target=serve, daemon=True).start()


def main():
    args = _strip(sys.argv[1:])
    if os.environ.get("ARGUS_NETNS_INSIDE") != "1":
        env = dict(os.environ)
        env["ARGUS_NETNS_INSIDE"] = "1"
        os.execvpe(
            CFG["unshare"],
            [CFG["unshare"], "--user", "--map-root-user", "--net", "--",
             sys.executable, os.path.abspath(__file__)] + sys.argv[1:],
            env,
        )
    _loopback_up()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(128)
    port = int(listener.getsockname()[1])
    browser_pid = os.getpid()
    relay_pid = os.fork()
    if relay_pid == 0:
        try:
            _relay(listener, CFG["unix_proxy"], browser_pid)
        finally:
            os._exit(0)
    listener.close()
    argv = [CFG["chrome"]] + [a.replace("{ARGUS_NETNS_PROXY_PORT}", str(port)) for a in args]
    with open(CFG["identity"], "w") as handle:
        json.dump(
            {
                "pid": browser_pid,
                "argv": argv,
                "profile": CFG["profile"],
                "relay_pid": relay_pid,
                "proxy_port": port,
                "network_namespace": True,
            },
            handle,
        )
    os.execv(CFG["chrome"], argv)


if __name__ == "__main__":
    main()
'''


def build_netns_launcher(
    *,
    browser_path: str,
    profile_dir: str,
    identity_path: str,
    injected_args: tuple[str, ...],
    unix_proxy_path: str,
    unshare_path: str | None = None,
) -> str:
    """Return the generated launcher Playwright spawns on Linux.

    The launcher re-execs itself under ``unshare --user --map-root-user
    --net``, brings up the namespace's loopback, starts a relay child, then
    execs Chromium with the relay's port as its forced proxy. The browser PID
    is preserved through both execs, so the OS process table still shows the
    exact argv written to the identity file.
    """
    unshare = unshare_path or unshare_executable()
    if not unshare:
        raise LinuxBoundaryUnavailable(unavailable_reason())
    config = {
        "chrome": browser_path,
        "profile": profile_dir,
        "identity": identity_path,
        "unix_proxy": unix_proxy_path,
        "unshare": unshare,
        "injected": list(injected_args),
    }
    return _LAUNCHER.replace("__CFG__", repr(config))


def launcher_argument_scan(script: str) -> dict[str, Any]:
    """Facts tests can assert about a generated launcher without executing it."""
    return {
        "uses_unshare": "--map-root-user" in script and "--net" in script,
        "has_placeholder": "{ARGUS_NETNS_PROXY_PORT}" in script,
        "strips_outer_proxy": '--proxy-server=' in script,
        "has_identity": '"identity"' in script,
        "has_loopback_setup": "0x8914" in script,
        "length": len(script),
    }
