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

Known limitation and security classification: Chromium sees UID 0 inside the
user namespace, so the launcher passes ``--no-sandbox``. Chromium's own root
check refuses to enable the namespace/seccomp renderer sandbox for UID 0. The
setuid helper cannot help: inside the namespace it is not real root. A nested
unprivileged user namespace would be the alternative, but this backend has not
verified that path on a real Linux host, so it is not claimed. The network
namespace still denies IP egress, but renderer compromise would expose the
host filesystem (no mount namespace), host AF_UNIX sockets (which can proxy
traffic to daemons such as Docker), and process visibility (no PID namespace).
Therefore the Linux backend is **not production-ready** until renderer
isolation and a mount/PID/AF_UNIX boundary are designed and verified on Linux.
Do not describe it as equivalent to the macOS Seatbelt boundary.
"""

from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import sys
import threading
from typing import Any

MECHANISM = "linux network namespace + authorized proxy"

#: Placeholder replaced inside the namespace once the relay has bound a port.
PROXY_PORT_PLACEHOLDER = "{ARGUS_NETNS_PROXY_PORT}"

#: The key the probe uses for its independent namespace observation. It is not
#: a destination, so it is never accepted as one and never counted as a
#: destination result.
NAMESPACE_KEY = "__namespace__"

#: Errno values that are *defensible evidence the route is absent* inside the
#: namespace. Only these may be reported as ``unreachable``.
#:
#: ``ENETUNREACH``  no route to the destination network (the namespace case);
#: ``EHOSTUNREACH`` routing exists but the next hop answered unreachable;
#: ``EADDRNOTAVAIL`` no local address of the right family exists to source from.
UNREACHABLE_ERRNOS: frozenset[int] = frozenset({101, 113, 99})  # ENETUNREACH/EHOSTUNREACH/EADDRNOTAVAIL

#: Errno values that are *defensible evidence access was denied* by policy
#: (LSM/seccomp/namespace capability), not by a network condition.
DENIED_ERRNOS: frozenset[int] = frozenset({1, 13})  # EPERM/EACCES

#: Every class the probe may report. ``inconclusive`` fails closed: a refused
#: or timed-out connection proves the application did not answer, never that
#: the destination is unreachable.
STATUS_ALLOWED = "allowed"
STATUS_DENIED = "denied"
STATUS_UNREACHABLE = "unreachable"
STATUS_INCONCLUSIVE = "inconclusive"
STATUS_ERROR = "error"

_STATUSES = (
    STATUS_ALLOWED,
    STATUS_DENIED,
    STATUS_UNREACHABLE,
    STATUS_INCONCLUSIVE,
    STATUS_ERROR,
)

#: ``status`` or ``status:detail``. Every status except ``allowed`` must
#: carry a non-empty detail, so a truncated or hand-written value cannot slip
#: through as evidence.
_RESULT_SHAPE = re.compile(r"^(?P<status>[a-z]+)(?::(?P<detail>.+))?$")


def _split_status(value: Any) -> tuple[str, str]:
    """Split one probe value into ``(status, detail)``, or ``("", "")``.

    Anything that is not exactly one of the known statuses - with a detail for
    every status that needs one - is rejected rather than coerced.
    """
    match = _RESULT_SHAPE.match(str(value))
    if match is None:
        return "", ""
    status = match.group("status")
    detail = match.group("detail") or ""
    if status not in _STATUSES:
        return "", ""
    if status == STATUS_ALLOWED:
        # `allowed` is the only status that legitimately has no detail.
        return (status, "") if detail == "" else ("", "")
    return (status, detail) if detail else ("", "")

_PROBE_LOCK = threading.Lock()
_PROBE_RESULT: bool | None = None

_PROBE_SOURCE = r"""
import errno, json, socket, sys

targets = json.loads(sys.argv[1])

DENIED = {errno.EPERM, errno.EACCES}
UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL}


def _classify(exc):
    number = getattr(exc, "errno", None)
    if number in DENIED:
        return "denied:%d" % number
    if number in UNREACHABLE:
        return "unreachable:%d" % number
    # ECONNREFUSED, ETIMEDOUT and every unknown failure say nothing about
    # whether a route exists: a reachable host is allowed to refuse or stall.
    return "inconclusive:%s" % ("none" if number is None else number)


def _attempt(host, port, kind):
    if kind == "udp":
        sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET,
                             socket.SOCK_DGRAM)
        try:
            sock.settimeout(2)
            sock.sendto(b"probe", (host, port))
            return "allowed"
        except OSError as exc:
            return _classify(exc)
        finally:
            try:
                sock.close()
            except OSError:
                pass
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(2)
        sock.connect((host, port))
        return "allowed"
    except OSError as exc:
        return _classify(exc)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _rows(path, minimum):
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()[1:]
    except OSError:
        return None
    rows = []
    for line in lines:
        fields = line.split()
        if len(fields) >= minimum:
            rows.append(fields)
    return rows


def _namespace():
    # Interfaces and routes as the kernel reports them in THIS namespace.
    # Connection exceptions alone cannot distinguish "no route" from "nothing
    # listening", so the probe also reads the namespace's own route tables.
    # /proc/net reflects the current network namespace, not the host's.
    facts = {
        "interfaces": sorted(name for _, name in socket.if_nameindex()),
        "ipv4_routes": [],
        "ipv6_routes": [],
        "routes_readable": False,
    }
    v4 = _rows("/proc/net/route", 4)
    v6 = _rows("/proc/net/ipv6_route", 10)
    if v4 is None or v6 is None:
        return facts
    facts["routes_readable"] = True
    for fields in v4:
        if fields[0] == "lo":
            continue
        facts["ipv4_routes"].append(
            {"iface": fields[0], "destination": fields[1], "flags": fields[3]}
        )
    for fields in v6:
        if fields[9] == "lo":
            continue
        facts["ipv6_routes"].append(
            {"iface": fields[9], "destination": fields[0], "flags": fields[8]}
        )
    return facts


out = {}
for name, host, port, kind in targets:
    out[name] = _attempt(host, port, kind)
out["__namespace__"] = _namespace()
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


class ProbeReportError(LinuxBoundaryUnavailable):
    """The probe's output is missing, malformed or does not match the request."""


def _parse_probe_output(raw: str, expected: set[str]) -> dict[str, str]:
    """Parse and fully validate one probe report, or refuse it.

    Nothing is inferred from partial output. A report that omits a requested
    destination, repeats a key, carries an unknown key or an unshaped value is
    rejected: an attacker who can influence the probe's stdout must not be
    able to shorten the list of destinations that are checked.
    """
    last = raw.strip().splitlines()[-1] if raw.strip() else ""
    if not last:
        raise ProbeReportError("the Linux namespace probe produced no output")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        seen: dict[str, Any] = {}
        for key, value in pairs:
            if key in seen:
                raise ProbeReportError(
                    f"the Linux namespace probe reported {key!r} more than once"
                )
            seen[key] = value
        return seen

    try:
        decoded = json.loads(last, object_pairs_hook=reject_duplicates)
    except ProbeReportError:
        raise
    except ValueError as exc:
        raise ProbeReportError(
            f"the Linux namespace probe returned unreadable output: {raw[:200]!r}"
        ) from exc
    if not isinstance(decoded, dict):
        raise ProbeReportError("the Linux namespace probe did not return an object")

    missing = sorted(expected - set(decoded))
    if missing:
        raise ProbeReportError(
            "the Linux namespace probe did not report " + ", ".join(missing)
        )
    unexpected = sorted(set(decoded) - expected - {NAMESPACE_KEY})
    if unexpected:
        raise ProbeReportError(
            "the Linux namespace probe reported unknown destinations: "
            + ", ".join(unexpected)
        )

    results: dict[str, str] = {}
    for name in sorted(expected):
        value = decoded[name]
        if not isinstance(value, str):
            raise ProbeReportError(
                f"the Linux namespace probe reported {name!r} as {type(value).__name__}"
            )
        status, _detail = _split_status(value)
        if not status:
            raise ProbeReportError(
                f"the Linux namespace probe reported an unknown status for {name!r}: {value!r}"
            )
        results[name] = value
    namespace = decoded.get(NAMESPACE_KEY)
    if not isinstance(namespace, dict):
        raise ProbeReportError(
            f"the Linux namespace probe did not report its {NAMESPACE_KEY} facts"
        )
    results[NAMESPACE_KEY] = json.dumps(namespace, sort_keys=True)
    return results


def probe_netns_denied(
    targets: list[tuple[str, str, int, str]], *, timeout: float = 40.0
) -> dict[str, str]:
    """Prove from inside a real network namespace that direct egress fails.

    A namespace with no external interface returns ``ENETUNREACH``, which
    proves the route is absent, so ``unreachable:<errno>`` is a valid pass
    here. Only the errnos in :data:`UNREACHABLE_ERRNOS` qualify. A refused or
    timed-out connection is ``inconclusive:<errno>`` and never a pass: a
    destination can be perfectly reachable while the application behind it
    does not answer.
    """
    unshare = unshare_executable()
    if not unshare:
        raise LinuxBoundaryUnavailable(unavailable_reason())
    expected = {str(name) for name, _host, _port, _kind in targets}
    if not expected:
        raise ProbeReportError("the Linux namespace probe was given no destinations")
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
    return _parse_probe_output(completed.stdout, expected)


def classify_probe_results(results: dict[str, Any] | None) -> tuple[bool, str]:
    """Whether these Linux probe results prove the namespace has no egress.

    Fail closed in every ambiguous case. Only two classes are evidence:

    * ``denied:<errno>`` with EPERM/EACCES - access refused by policy;
    * ``unreachable:<errno>`` with ENETUNREACH/EHOSTUNREACH/EADDRNOTAVAIL -
      the kernel states there is no route or no source address.

    ``allowed`` proves the boundary is fake. ``inconclusive`` (ECONNREFUSED,
    ETIMEDOUT, anything unknown) proves nothing and is treated as a failure.
    The namespace's own route table must also corroborate the exceptions, so a
    probe that is somehow lied to still needs a matching route table.
    """
    if not results:
        return False, "the Linux namespace probe returned no results"
    if NAMESPACE_KEY not in results:
        return False, "the Linux namespace probe did not report its route table"

    destinations = {
        name: value for name, value in results.items() if name != NAMESPACE_KEY
    }
    if not destinations:
        return False, "the Linux namespace probe checked no destinations"

    for name, value in sorted(destinations.items()):
        text = str(value)
        status, detail = _split_status(text)
        if not status:
            return False, f"the probe result for {name} is not a known status: {text}"
        if status == STATUS_ALLOWED:
            return False, f"direct egress to {name} succeeded inside the namespace"
        if status == STATUS_DENIED:
            if detail.strip() not in {str(number) for number in DENIED_ERRNOS}:
                return False, f"{name} was denied with unexpected errno {detail}"
            continue
        if status == STATUS_UNREACHABLE:
            if detail.strip() not in {str(number) for number in UNREACHABLE_ERRNOS}:
                return False, (
                    f"{name} was reported unreachable with errno {detail}, which "
                    "does not prove the route is absent"
                )
            continue
        if status == STATUS_INCONCLUSIVE:
            return False, (
                f"the probe for {name} was inconclusive (errno {detail}): a "
                "refused or timed-out connection does not prove the destination "
                "is unreachable"
            )
        return False, f"the probe for {name} failed with {status}:{detail}"

    try:
        namespace = json.loads(str(results[NAMESPACE_KEY]))
    except ValueError:
        return False, "the Linux namespace route table is not readable JSON"
    if not isinstance(namespace, dict):
        return False, "the Linux namespace route table is not an object"
    if namespace.get("routes_readable") is not True:
        return False, "the namespace's own route tables could not be read"
    interfaces = namespace.get("interfaces")
    if not isinstance(interfaces, list) or not interfaces:
        return False, "the namespace reported no network interfaces"
    external = [name for name in interfaces if str(name) != "lo"]
    if external:
        return False, (
            "the namespace still has non-loopback interfaces: " + ", ".join(external)
        )
    for family in ("ipv4_routes", "ipv6_routes"):
        routes = namespace.get(family)
        if not isinstance(routes, list):
            return False, f"the namespace did not report {family}"
        if routes:
            return False, (
                f"the namespace still has {family}: "
                + json.dumps(routes[:3], sort_keys=True)
            )
    return True, ""


def probe_report_is_blocked(results: dict[str, Any] | None) -> bool:
    """Convenience wrapper: whether the boundary may be called established."""
    ok, _reason = classify_probe_results(results)
    return ok


_LAUNCHER = r'''#!/usr/bin/env python3
"""Generated by Argus. Not user-editable."""
import fcntl
import json
import os
import select
import signal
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
        if value == "--proxy-auto-detect" or value.startswith("--proxy-pac-url"):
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


def _detach_stdio():
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    if devnull > 2:
        os.close(devnull)


def _alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _signal(pid, sig):
    # The browser owns a process group so its renderer/GPU children die with
    # it. A non-leader PID falls back to a single-process signal.
    try:
        if os.getpgid(pid) == pid:
            os.killpg(pid, sig)
        else:
            os.kill(pid, sig)
        return True
    except OSError:
        return False


def _watchdog(supervisor_pid, browser_pid):
    _detach_stdio()
    try:
        os.setsid()
    except OSError:
        pass
    while _alive(supervisor_pid) and _alive(browser_pid):
        time.sleep(0.25)
    if _alive(browser_pid):
        for sig in (signal.SIGTERM, signal.SIGKILL):
            if not _signal(browser_pid, sig):
                return
            for _ in range(40):
                if not _alive(browser_pid):
                    return
                time.sleep(0.05)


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
    # Own a session/process group so the watchdog can terminate every browser
    # child, not only the main process. Ignored when the caller already did it.
    try:
        os.setsid()
    except OSError:
        pass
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
    watchdog_pid = os.fork()
    if watchdog_pid == 0:
        _watchdog(CFG["supervisor_pid"], browser_pid)
        os._exit(0)
    relay_pid = os.fork()
    if relay_pid == 0:
        try:
            _detach_stdio()
            _relay(listener, CFG["unix_proxy"], browser_pid)
        finally:
            os._exit(0)
    listener.close()
    argv = [CFG["chrome"]] + [a.replace("{ARGUS_NETNS_PROXY_PORT}", str(port)) for a in args]
    with open(CFG["identity"], "w") as handle:
        json.dump(
            {
                "pid": browser_pid,
                "watchdog_pid": watchdog_pid,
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
    supervisor_pid: int,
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
    if int(supervisor_pid) <= 0:
        raise LinuxBoundaryUnavailable(
            "the Linux launcher needs the supervisor PID for orphan recovery"
        )
    config = {
        "chrome": browser_path,
        "profile": profile_dir,
        "identity": identity_path,
        "unix_proxy": unix_proxy_path,
        "unshare": unshare,
        "injected": list(injected_args),
        "supervisor_pid": int(supervisor_pid),
    }
    return _LAUNCHER.replace("__CFG__", repr(config))


def launcher_argument_scan(script: str) -> dict[str, Any]:
    """Facts tests can assert about a generated launcher without executing it."""
    return {
        "uses_unshare": "--map-root-user" in script and "--net" in script,
        "has_placeholder": "{ARGUS_NETNS_PROXY_PORT}" in script,
        "strips_outer_proxy": '--proxy-server=' in script,
        "has_identity": '"identity"' in script,
        "has_watchdog": "_watchdog" in script and "watchdog_pid" in script,
        "has_loopback_setup": "0x8914" in script,
        "length": len(script),
    }
