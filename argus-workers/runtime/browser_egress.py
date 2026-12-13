"""An enforceable network boundary for the Argus-managed browser.

Playwright request routing decides what the *browser asks for*; it is not a
network boundary. A page can still open a socket the router never sees (raw
WebSocket, service worker, QUIC, a DNS lookup, a direct-IP connection), and a
resolution race can move an authorized hostname onto an unauthorized address.
This module adds the missing layer for Chromium:

* a dedicated, Argus-owned browser process launched with a per-engagement
  profile directory and a forced outbound proxy;
* a loopback HTTP proxy that authorizes every destination with the existing
  :class:`runtime.egress_authority.EgressAuthority` (same scope validator and
  Phase 6 engagement policy as every other path) and journals the lifecycle
  with :class:`runtime.egress_audit.NetworkAuditRecorder`;
* an OS-level boundary (macOS Seatbelt via ``sandbox-exec``) that denies every
  network operation except the proxy endpoint, inherited by every Chromium
  child process. Without that boundary the proxy is merely a suggestion;
* a runtime attestation that only reports ``ENFORCED`` after a confined
  direct-socket probe, a journal probe, and a proxy-forcing canary succeed.

The boundary is deliberately browser-specific. The AEE broker
(:mod:`aee.target_egress`) hands a child pre-connected ``AF_UNIX`` channels
and denies socket creation entirely; Chromium cannot run that way (it needs to
create its own sockets to reach the proxy), so a browser-compatible transport
is required. The authorization and audit components are reused unchanged.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import platform
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from runtime import browser_egress_state as state
from runtime.egress_audit import (
    AuditUnavailable,
    NetworkAuditRecorder,
    new_network_request_id,
)
from runtime.egress_authority import (
    EgressAuthority,
    EgressRequest,
    connect_pinned,
    normalize_host,
)

logger = logging.getLogger(__name__)

#: Only these methods are relayed by the proxy. Anything else (including
#: TRACE, TRACK and extension methods) is refused and journaled before any
#: upstream connection is attempted.
ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"})

#: Bounded header read: an unbounded request head is a memory attack.
MAX_HEAD_BYTES = 64 * 1024
MAX_BODY_RELAY = 0

CANARY_HOST = "argus-egress-canary.invalid"
CANARY_PATH = "/__argus_canary__"
ATTEST_PATH = "/__argus_egress__/attest"
HEALTH_PATH = "/__argus_egress__/health"
FINALIZE_PATH = "/__argus_egress__/finalize"
TOKEN_HEADER = "x-argus-egress-token"
ENFORCEMENT_SOURCE = "browser_proxy"
MECHANISM = "seatbelt + authorized proxy"
#: Version 2 binds the exact run, slot, proxy instance and policy version. A
#: version-1 record has no slot identity and must never satisfy V2 enforcement.
ATTESTATION_VERSION = 2


class BrowserEgressUnsupported(RuntimeError):
    """This host cannot provide an OS-level boundary for the browser."""


class BrowserEgressFailed(RuntimeError):
    """Enforcement was expected and could not be established or attested."""


def _now() -> datetime:
    return datetime.now(UTC)


#: A CONNECT tunnel carries an opaque byte stream: TLS on any port, plain
#: HTTP, WebSocket or a non-HTTP protocol. Its scheme is therefore not inferred
#: from the port; :meth:`EgressAuthority.evaluate` authorizes it as ``tcp`` and
#: requires a scope entry that does not claim a scheme.
TUNNEL_SCHEME = "tcp"


def _host_for_url(host: str, port: int, scheme: str) -> str:
    text = f"[{host}]" if ":" in host else host
    return f"{scheme}://{text}:{int(port)}"


# --- Seatbelt ---------------------------------------------------------------


def seatbelt_profile(proxy_port: int) -> str:
    """The macOS confinement profile for Chromium.

    ``deny network*`` is the boundary. The only outbound IP the profile names is
    the loopback proxy port, and ``remote ip`` accepts only ``*`` or
    ``localhost`` as a host, so the rule is spelled that way. Unix-domain
    sockets are allowed because Chromium's process singleton and its IPC use
    them; they are not an IP egress path.

    Everything else is allowed on purpose: this boundary is network-only, and
    the browser is isolated by its dedicated profile directory rather than by
    pretending a filesystem sandbox exists.
    """
    return "".join(
        [
            "(version 1)\n",
            "(allow default)\n",
            "(deny network*)\n",
            "(allow network-bind (local unix-socket))\n",
            "(allow network-outbound (remote unix-socket))\n",
            "(allow network-bind (local ip \"localhost:*\"))\n",
            # Chromium's CDP endpoint and process singleton listen on loopback;
            # listen(2) is an inbound operation, not an egress path.
            "(allow network-inbound (local ip \"localhost:*\"))\n",
            f'(allow network-outbound (remote ip "localhost:{int(proxy_port)}"))\n',
        ]
    )


def _sandbox_exec() -> str:
    executable = shutil.which("sandbox-exec")
    if not executable:
        raise BrowserEgressUnsupported(
            "sandbox-exec is unavailable, so the browser cannot be confined"
        )
    return executable


def build_launch_wrapper(
    profile_path: Path,
    browser_path: Path,
    profile_dir: Path,
    identity_path: Path,
    injected_args: tuple[str, ...],
    *,
    supervisor_pid: int,
) -> str:
    """The Argus launcher Playwright spawns instead of the raw browser.

    Playwright's own transport (a pipe) is the only one that works reliably in
    this runtime, and it refuses a caller-supplied ``--user-data-dir``. The
    launcher therefore rewrites the profile directory Playwright chose to the
    dedicated engagement profile, strips any proxy override, adds the egress
    flags and records its own PID plus the exact argv before ``exec``.

    Because ``exec`` preserves the PID through ``sandbox-exec`` into Chromium,
    the recorded identity is the browser's, and the supervisor can later prove
    from the OS process table that the running browser is this launch.
    """
    if int(supervisor_pid) <= 0:
        raise BrowserEgressFailed(
            "the browser launcher needs the supervisor PID for orphan recovery"
        )
    payload = {
        "profile": str(profile_dir),
        "identity": str(identity_path),
        "chrome": str(browser_path),
        "sandbox_exec": _sandbox_exec(),
        "profile_path": str(profile_path),
        "injected": list(injected_args),
        "supervisor_pid": int(supervisor_pid),
    }
    return (
        "#!/usr/bin/env python3\n"
        "import json, os, signal, sys, time\n"
        f"cfg = {payload!r}\n"
        "args = []\n"
        "disabled = []\n"
        "for value in sys.argv[1:]:\n"
        "    if value.startswith('--user-data-dir='):\n"
        "        continue\n"
        "    if value == '--no-proxy-server' or value.startswith('--proxy-server='):\n"
        "        continue\n"
        "    if value.startswith('--proxy-bypass-list='):\n"
        "        continue\n"
        "    if value.startswith('--host-resolver-rules='):\n"
        "        continue\n"
        "    if value.startswith('--disable-features='):\n"
        "        disabled.extend(v for v in value.split('=', 1)[1].split(',') if v)\n"
        "        continue\n"
        "    args.append(value)\n"
        "merged = list(dict.fromkeys(disabled + [v for a in cfg['injected'] if a.startswith('--disable-features=') for v in a.split('=', 1)[1].split(',')]))\n"
        "args += [a for a in cfg['injected'] if not a.startswith('--disable-features=')]\n"
        "if merged:\n"
        "    args.append('--disable-features=' + ','.join(merged))\n"
        "args.append('--user-data-dir=' + cfg['profile'])\n"
        "argv = [cfg['chrome']] + args\n"
        "def _alive(pid):\n"
        "    try:\n"
        "        os.kill(pid, 0)\n"
        "        return True\n"
        "    except OSError:\n"
        "        return False\n"
        "def _signal(pid, sig):\n"
        "    # Kill the browser's own process group so renderer/GPU children die\n"
        "    # with it. If the launcher could not create the group, fall back to\n"
        "    # the single process rather than signalling an unrelated group.\n"
        "    try:\n"
        "        if os.getpgid(pid) == pid:\n"
        "            os.killpg(pid, sig)\n"
        "        else:\n"
        "            os.kill(pid, sig)\n"
        "        return True\n"
        "    except OSError:\n"
        "        return False\n"
        "def _watchdog(supervisor_pid, browser_pid):\n"
        "    devnull = os.open(os.devnull, os.O_RDWR)\n"
        "    for fd in (0, 1, 2):\n"
        "        os.dup2(devnull, fd)\n"
        "    if devnull > 2:\n"
        "        os.close(devnull)\n"
        "    try:\n"
        "        os.setsid()\n"
        "    except OSError:\n"
        "        pass\n"
        "    while _alive(supervisor_pid) and _alive(browser_pid):\n"
        "        time.sleep(0.25)\n"
        "    if _alive(browser_pid):\n"
        "        for sig in (signal.SIGTERM, signal.SIGKILL):\n"
        "            if not _signal(browser_pid, sig):\n"
        "                return\n"
        "            for _ in range(40):\n"
        "                if not _alive(browser_pid):\n"
        "                    return\n"
        "                time.sleep(0.05)\n"
        "browser_pid = os.getpid()\n"
        "try:\n"
        "    os.setsid()\n"
        "except OSError:\n"
        "    pass\n"
        "watchdog_pid = os.fork()\n"
        "if watchdog_pid == 0:\n"
        "    _watchdog(cfg['supervisor_pid'], browser_pid)\n"
        "    os._exit(0)\n"
        "with open(cfg['identity'], 'w') as handle:\n"
        "    json.dump({'pid': browser_pid, 'watchdog_pid': watchdog_pid, 'argv': argv, 'profile': cfg['profile']}, handle)\n"
        "os.execv(cfg['sandbox_exec'], [cfg['sandbox_exec'], '-f', cfg['profile_path'], '--'] + argv)\n"
    )


_PROBE_SOURCE = r"""
import json, socket, sys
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
        # A sandbox refusal is EPERM/EACCES. "No route to host" would also be
        # an OSError, and is not evidence that the boundary works, so it is
        # reported separately and never counts as a pass.
        if exc.errno in (1, 13):
            out[name] = f"denied:{exc.errno}"
        else:
            out[name] = f"unreachable:{exc.errno}"
print(json.dumps(out))
"""


def probe_direct_egress_denied(
    profile_path: Path,
    targets: list[tuple[str, str, int, str]],
    *,
    timeout: float = 20.0,
) -> dict[str, str]:
    """Prove, in a confined child, that direct egress is denied by the OS.

    The probe runs under the same profile file the browser is launched with and
    attempts the raw connections a page or a compromised renderer would try:
    the local test network (authorized or not), a public address and UDP DNS.
    A single ``allowed`` result means the boundary is not real.
    """
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [
                _sandbox_exec(),
                "-f",
                str(profile_path),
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
        raise BrowserEgressFailed(f"the egress probe could not run: {exc}") from exc
    if completed.returncode != 0:
        raise BrowserEgressFailed(
            "the egress probe exited with "
            f"{completed.returncode}: {completed.stderr.strip()[:300]}"
        )
    try:
        return dict(json.loads(completed.stdout.strip().splitlines()[-1]))
    except (ValueError, IndexError) as exc:
        raise BrowserEgressFailed(
            f"the egress probe returned unreadable output: {completed.stdout[:200]!r}"
        ) from exc


# --- Proxy ------------------------------------------------------------------


@dataclass
class ProxyDecision:
    """One proxied request's outcome, for tests and callers."""

    method: str
    host: str
    port: int
    allowed: bool
    reason: str
    network_request_id: str = ""
    peer_address: str = ""
    bytes_relayed: int = 0
    kind: str = "connect"
    #: The one validated DNS snapshot this attempt may dial. It is captured
    #: with the verdict and never re-resolved before connecting.
    addresses: tuple[str, ...] = ()
    candidate_address: str = ""
    #: The slot and proxy instance that made this decision. A decision is
    #: never reported without the identity that is accountable for it.
    slot_id: str = ""
    proxy_instance_id: str = ""
    policy_version: str = ""


class BrowserEgressProxy:
    """A loopback HTTP proxy that authorizes and journals every destination.

    It accepts CONNECT (HTTPS) and absolute-form HTTP requests, which is all
    Chromium sends through ``--proxy-server``. It is authenticated with a
    per-run token so another local process cannot borrow the boundary, and it
    refuses a request whose verdict cannot be journaled.
    """

    def __init__(
        self,
        *,
        engagement_id: str,
        authority: EgressAuthority,
        recorder: NetworkAuditRecorder,
        token: str,
        run_id: str,
        canary_nonce: str,
        attestation_provider: Any = None,
        finalize_provider: Any = None,
        resolver: Any = None,
        connector: Any = None,
        timeout: float = 15.0,
        on_event: Any = None,
        slot_id: str = "",
        proxy_instance_id: str = "",
        policy_version: str = "",
    ) -> None:
        self.engagement_id = engagement_id
        self.authority = authority
        self.recorder = recorder
        self.token = token
        self.run_id = run_id
        self.canary_nonce = canary_nonce
        self.slot_id = slot_id or ""
        self.proxy_instance_id = proxy_instance_id or ""
        self.policy_version = policy_version or ""
        self.attestation_provider = attestation_provider
        self.finalize_provider = finalize_provider
        self.timeout = float(timeout)
        self._resolver = resolver
        self._connector = connector
        self._on_event = on_event
        self._server: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._unix_server: socket.socket | None = None
        self._unix_thread: threading.Thread | None = None
        self.unix_path = ""
        self._closed = threading.Event()
        self._lock = threading.Lock()
        self._decisions: list[ProxyDecision] = []
        self._threads: list[threading.Thread] = []
        self.port = 0
        self.started = False
        #: Requests that reached the proxy (browser forcing evidence).
        self.requests_seen = 0
        self.canary_hits = 0
        self.audit_failures = 0

    # -- lifecycle --

    def start(self, unix_path: str | Path | None = None) -> int:
        """Start the proxy, optionally also on a Unix socket.

        The TCP listener is the control/attestation endpoint and the macOS
        browser path. On Linux the browser lives in a network namespace whose
        loopback is not the host's; a relay inside that namespace reaches this
        proxy over a filesystem Unix socket instead. It is the same proxy, the
        same authority and the same journal on both listeners.
        """
        if self.started:
            raise RuntimeError("the browser egress proxy is already started")
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(128)
        server.settimeout(0.5)
        self._server = server
        self.port = int(server.getsockname()[1])
        self._thread = threading.Thread(
            target=self._accept_loop, name="argus-browser-egress", daemon=True
        )
        self._thread.start()
        if unix_path is not None:
            path = Path(unix_path)
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            unix_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            unix_server.bind(str(path))
            unix_server.listen(128)
            unix_server.settimeout(0.5)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            self._unix_server = unix_server
            self.unix_path = str(path)
            self._unix_thread = threading.Thread(
                target=self._unix_accept_loop,
                name="argus-browser-egress-unix",
                daemon=True,
            )
            self._unix_thread.start()
        self.started = True
        return self.port

    def close(self) -> None:
        self._closed.set()
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
        if self._unix_server is not None:
            try:
                self._unix_server.close()
            except OSError:
                pass
            self._unix_server = None
        if self.unix_path:
            try:
                Path(self.unix_path).unlink(missing_ok=True)
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._unix_thread is not None:
            self._unix_thread.join(timeout=2.0)
            self._unix_thread = None
        with self._lock:
            threads = list(self._threads)
            self._threads.clear()
        for thread in threads:
            thread.join(timeout=1.0)
        self.started = False

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def proxy_url_with_credentials(self) -> str:
        return f"http://argus:{self.token}@127.0.0.1:{self.port}"

    @property
    def decisions(self) -> list[ProxyDecision]:
        with self._lock:
            return list(self._decisions)

    # -- serving --

    @property
    def alive(self) -> bool:
        """Whether every listener the proxy was started with is still up."""
        if not (
            self.started
            and not self._closed.is_set()
            and self._thread is not None
            and self._thread.is_alive()
        ):
            return False
        if self._unix_server is not None:
            return bool(self._unix_thread is not None and self._unix_thread.is_alive())
        return True

    def _accept_loop(self) -> None:
        assert self._server is not None
        while not self._closed.is_set():
            try:
                conn, _ = self._server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(
                target=self._serve_connection, args=(conn,), daemon=True
            )
            thread.start()
            with self._lock:
                self._threads.append(thread)

    def _unix_accept_loop(self) -> None:
        assert self._unix_server is not None
        while not self._closed.is_set():
            try:
                conn, _ = self._unix_server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            thread = threading.Thread(
                target=self._serve_connection, args=(conn,), daemon=True
            )
            thread.start()
            with self._lock:
                self._threads.append(thread)

    def _serve_connection(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(self.timeout)
            head = self._read_head(conn)
            if not head:
                return
            first_line, headers, rest = head
            parts = first_line.split()
            if len(parts) != 3:
                self._respond(conn, 400, "malformed proxy request")
                return
            method, target, _version = parts[0].upper(), parts[1], parts[2]
            lowered = {key.lower(): value for key, value in headers}

            if method == "CONNECT":
                self._handle_connect(conn, target, lowered)
                return
            if not self._authorized_client(lowered):
                self._respond(conn, 407, "proxy authentication required")
                return
            self._handle_http(conn, method, target, headers, rest)
        except (OSError, ValueError) as exc:
            logger.debug("browser egress connection closed: %s", exc)
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _read_head(
        self, conn: socket.socket
    ) -> tuple[str, list[tuple[str, str]], bytes] | None:
        data = bytearray()
        while b"\r\n\r\n" not in data:
            if len(data) > MAX_HEAD_BYTES:
                return None
            chunk = conn.recv(4096)
            if not chunk:
                return None
            data.extend(chunk)
        head, _, rest = bytes(data).partition(b"\r\n\r\n")
        lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines or not lines[0].strip():
            return None
        headers: list[tuple[str, str]] = []
        for line in lines[1:]:
            if not line:
                continue
            name, _, value = line.partition(":")
            headers.append((name.strip(), value.strip()))
        return lines[0].strip(), headers, rest

    def _authorized_client(self, headers: dict[str, str]) -> bool:
        presented = headers.get(TOKEN_HEADER, "")
        authorization = headers.get("proxy-authorization", "")
        lowered = authorization.lower()
        if lowered.startswith("bearer "):
            presented = authorization.split(None, 1)[1].strip()
        elif lowered.startswith("basic "):
            encoded = authorization.split(None, 1)[1].strip()
            try:
                decoded = base64.b64decode(encoded).decode("utf-8", "replace")
            except (ValueError, base64.binascii.Error):  # type: ignore[attr-defined]
                decoded = ""
            _user, _, password = decoded.partition(":")
            presented = password or ""
        return bool(presented) and _constant_time_equals(presented, self.token)

    def _handle_http(
        self,
        conn: socket.socket,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
        rest: bytes,
    ) -> None:
        # Control endpoints are only reachable as origin-form requests to the
        # proxy itself. Chromium always uses absolute-form through a proxy, so
        # no page can call them even if it learns the port.
        origin_form = target.startswith("/")
        if origin_form:
            if not self._authorized_client({k.lower(): v for k, v in headers}):
                self._respond(conn, 407, "proxy authentication required")
                return
            if target.split("?", 1)[0] == ATTEST_PATH:
                self._serve_attestation(conn)
                return
            if target.split("?", 1)[0] == FINALIZE_PATH:
                self._serve_finalize(conn)
                return
            if target.split("?", 1)[0] == HEALTH_PATH:
                self._respond(conn, 200, "ok")
                return
            self._respond(conn, 404, "not a proxy target")
            return

        if not target.lower().startswith(("http://", "https://")):
            self._deny(conn, "", 0, f"unsupported proxy target {target[:80]!r}", method)
            return
        try:
            from urllib.parse import urlsplit

            parts = urlsplit(target)
            host = normalize_host(parts.hostname or "")
            port = int(parts.port or (443 if parts.scheme == "https" else 80))
            scheme = parts.scheme.lower()
        except (ValueError, TypeError):
            self._deny(conn, "", 0, "the proxy target could not be parsed", method)
            return

        if method not in ALLOWED_METHODS:
            self._deny(
                conn,
                host,
                port,
                f"HTTP method {method!r} is not relayed by the browser egress proxy",
                method,
                status=405,
            )
            return

        if host == CANARY_HOST and parts.path == CANARY_PATH:
            # The canary proves the browser used this proxy. It delivers the
            # run nonce and nothing else; it never dials a destination.
            with self._lock:
                self.canary_hits += 1
            body = self.canary_nonce.encode()
            self._respond(
                conn,
                200,
                body,
                content_type="text/plain",
                extra_headers=["Cache-Control: no-store"],
            )
            return

        self.requests_seen += 1
        decision_record = self._authorize(
            method="GET" if method == "HEAD" else method,
            host=host,
            port=port,
            scheme=scheme,
            kind="http",
        )
        if not decision_record.allowed:
            self._respond(conn, 403, decision_record.reason)
            return

        upstream = self._dial(decision_record)
        if upstream is None:
            self._respond(conn, 502, "no authorized address accepted the connection")
            return
        try:
            origin_target = parts.path or "/"
            if parts.query:
                origin_target = f"{origin_target}?{parts.query}"
            forwarded = [f"{method} {origin_target} {_version_default()}"[:MAX_HEAD_BYTES]]
            forwarded.append(f"Host: {parts.netloc.rsplit('@', 1)[-1]}")
            for name, value in headers:
                lowered = name.lower()
                if lowered in (
                    "proxy-authorization",
                    "proxy-connection",
                    "connection",
                    "host",
                    "keep-alive",
                    TOKEN_HEADER,
                ):
                    continue
                forwarded.append(f"{name}: {value}")
            forwarded.append("Connection: close")
            payload = ("\r\n".join(forwarded) + "\r\n\r\n").encode("iso-8859-1")
            upstream.sendall(payload)
            if rest:
                upstream.sendall(rest)
            self._relay(conn, upstream)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _handle_connect(
        self, conn: socket.socket, target: str, headers: dict[str, str]
    ) -> None:
        if not self._authorized_client(headers):
            self._respond(conn, 407, "proxy authentication required")
            return
        host_text, _, port_text = target.rpartition(":")
        host = normalize_host(host_text.strip().strip("[]"))
        try:
            port = int(port_text)
        except ValueError:
            self._deny(conn, host, 0, "the CONNECT target port is not an integer", "CONNECT")
            return
        self.requests_seen += 1
        decision_record = self._authorize(
            method="CONNECT",
            host=host,
            port=port,
            scheme=TUNNEL_SCHEME,
            kind="connect",
        )
        if not decision_record.allowed:
            self._respond(conn, 403, decision_record.reason)
            return
        upstream = self._dial(decision_record)
        if upstream is None:
            self._respond(conn, 502, "no authorized address accepted the connection")
            return
        try:
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self._relay(conn, upstream)
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    # -- authorization and audit --

    def _authorize(
        self, *, method: str, host: str, port: int, scheme: str, kind: str
    ) -> ProxyDecision:
        request_id = new_network_request_id()
        verdict_reason = ""
        verdict = None
        try:
            verdict = self.authority.evaluate(
                EgressRequest(
                    host=host,
                    port=port,
                    scheme=scheme if scheme in ("http", "https") else "tcp",
                    protocol="tcp",
                    source=ENFORCEMENT_SOURCE,
                    tool="browser",
                    engagement_id=self.engagement_id,
                    network_request_id=request_id,
                    tunnel=kind == "connect",
                )
            )
        except Exception as exc:  # noqa: BLE001 - a failed evaluation denies
            self.audit_failures += 1
            verdict_reason = f"authorization could not be evaluated: {type(exc).__name__}"
            verdict = None

        allowed = bool(verdict and verdict.allowed)
        reason = verdict.reason if verdict is not None else verdict_reason

        # Journal the attempt and the decision before any connection is made.
        try:
            self.recorder.attempted(
                request_id,
                host=host,
                port=port,
                addresses=verdict.addresses if verdict else (),
                candidate_address=verdict.candidate_address if verdict else "",
                scheme=scheme,
                enforcement_source=ENFORCEMENT_SOURCE,
                visibility="connection",
                required=True,
            )
            self.recorder.decision(
                request_id,
                allowed=allowed,
                reason=reason,
                host=host,
                port=port,
                addresses=verdict.addresses if verdict else (),
                candidate_address=verdict.candidate_address if verdict else "",
                scheme=scheme,
                enforcement_source=ENFORCEMENT_SOURCE,
                visibility="connection",
                scope_rule=verdict.scope_rule if verdict else "",
                required=True,
            )
        except AuditUnavailable:
            self.audit_failures += 1
            allowed = False
            reason = (
                "the egress decision could not be journaled, so the connection "
                "is refused"
            )

        decision = ProxyDecision(
            method=method,
            host=host,
            port=port,
            allowed=allowed,
            reason=reason,
            network_request_id=request_id,
            kind=kind,
            addresses=tuple(verdict.addresses) if allowed and verdict else (),
            candidate_address=(verdict.candidate_address if allowed and verdict else ""),
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=self.policy_version,
        )
        with self._lock:
            self._decisions.append(decision)
        if self._on_event is not None:
            try:
                self._on_event(decision)
            except Exception:  # noqa: BLE001 - observers must not break enforcement
                pass
        return decision

    def _dial(self, decision: ProxyDecision) -> socket.socket | None:
        # The verdict's validated snapshot is the only address set dialed. A
        # second resolution here would let a rebinding answer move the
        # connection off the address the authority approved.
        addresses = decision.addresses
        if not addresses:
            self._result(decision, "connect_failed", error="no validated address snapshot")
            return None
        connector = self._connector
        paired = connect_pinned(
            addresses,
            decision.port,
            timeout=self.timeout,
            connector=connector,
        )
        if paired is None:
            self._result(decision, "connect_failed", error="no address accepted the connection")
            return None
        upstream, peer = paired
        decision.peer_address = peer
        self._result(decision, "connected", peer_address=peer)
        return upstream

    def _result(
        self,
        decision: ProxyDecision,
        outcome: str,
        *,
        peer_address: str = "",
        error: Any = None,
    ) -> None:
        try:
            self.recorder.result(
                decision.network_request_id,
                outcome=outcome,
                peer_address=peer_address,
                host=decision.host,
                port=decision.port,
                enforcement_source=ENFORCEMENT_SOURCE,
                visibility="connection",
                error=error,
                required=False,
            )
        except AuditUnavailable:
            self.audit_failures += 1

    def _deny(
        self,
        conn: socket.socket,
        host: str,
        port: int,
        reason: str,
        method: str,
        *,
        status: int = 403,
    ) -> None:
        request_id = new_network_request_id()
        try:
            if host and 1 <= int(port) <= 65535:
                self.recorder.decision(
                    request_id,
                    allowed=False,
                    reason=reason,
                    host=host,
                    port=int(port),
                    enforcement_source=ENFORCEMENT_SOURCE,
                    visibility="connection",
                    required=True,
                )
            else:
                # An unparseable destination is recorded as such; no host or
                # port is invented to make it look like a real destination.
                self.recorder.denied_unknown(
                    request_id,
                    raw_destination=f"{method} {host or '?'}:{port or '?'}",
                    exc=ValueError(reason),
                    reason=reason,
                    enforcement_source=ENFORCEMENT_SOURCE,
                    required=True,
                )
        except AuditUnavailable:
            self.audit_failures += 1
        self.requests_seen += 1
        with self._lock:
            self._decisions.append(
                ProxyDecision(
                    method=method,
                    host=host,
                    port=port,
                    allowed=False,
                    reason=reason,
                    network_request_id=request_id,
                    slot_id=self.slot_id,
                    proxy_instance_id=self.proxy_instance_id,
                    policy_version=self.policy_version,
                )
            )
        self._respond(conn, status, reason)

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        sockets = [client, upstream]
        for item in sockets:
            item.settimeout(None)
        while not self._closed.is_set():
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
                destination = upstream if source is client else client
                try:
                    destination.sendall(data)
                except OSError:
                    return

    def _respond(
        self,
        conn: socket.socket,
        status: int,
        body: str | bytes,
        *,
        content_type: str = "text/plain; charset=utf-8",
        extra_headers: list[str] | None = None,
    ) -> None:
        payload = body.encode() if isinstance(body, str) else body
        reasons = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 407: "Proxy Authentication Required", 409: "Conflict", 502: "Bad Gateway"}
        if status == 407:
            # Chromium only retries with credentials after a challenge; without
            # this header the run token could never be presented.
            extra_headers = ["Proxy-Authenticate: Basic realm=\"argus\"", *(extra_headers or [])]
        lines = [
            f"HTTP/1.1 {status} {reasons.get(status, 'Error')}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(payload)}",
            "Connection: close",
        ]
        lines.extend(extra_headers or [])
        try:
            conn.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + payload)
        except OSError:
            pass

    def _serve_finalize(self, conn: socket.socket) -> None:
        provider = self.finalize_provider
        if provider is None:
            self._respond(conn, 404, "finalization is not available")
            return
        try:
            payload = provider()
        except Exception as exc:  # noqa: BLE001 - a failed attestation denies
            self._respond(conn, 409, f"attestation refused: {type(exc).__name__}: {exc}")
            return
        self._respond(conn, 200, payload, content_type="application/json")

    def _serve_attestation(self, conn: socket.socket) -> None:
        provider = self.attestation_provider
        if provider is None:
            self._respond(conn, 404, "no attestation")
            return
        try:
            payload = provider()
        except Exception as exc:  # noqa: BLE001 - an unreadable attestation denies
            self._respond(conn, 500, f"attestation unavailable: {type(exc).__name__}")
            return
        self._respond(conn, 200, payload, content_type="application/json")


def _version_default() -> str:
    return "HTTP/1.1"


def _constant_time_equals(left: str, right: str) -> bool:
    import hmac

    return hmac.compare_digest(left.encode(), right.encode())


def _signal_process_tree(pid: int, sig: int) -> bool:
    """Signal the browser's process group, or just the process.

    A browser that owns its process group takes its renderer and GPU children
    with it. A PID that is not a group leader must never make ``killpg`` reach
    the supervisor's own group, so the single-process path is used then.
    """
    try:
        if os.getpgid(pid) == pid:
            os.killpg(pid, sig)
        else:
            os.kill(pid, sig)
        return True
    except OSError:
        return False


# --- Attestation ------------------------------------------------------------


@dataclass(frozen=True)
class BrowserEgressLaunch:
    """A prepared, not-yet-attested confined browser launch.

    Nothing here proves enforcement. It names the boundary the driver must use
   : the wrapper to launch, the profile it will force, the token-protected
    proxy, and the endpoint that attests the running process afterwards.
    """

    run_id: str
    engagement_id: str
    scope_fingerprint: str
    proxy_url: str
    proxy_attest_url: str
    proxy_finalize_url: str
    proxy_token: str
    profile_dir: str
    executable_path: str
    identity_path: str
    injected_args: tuple[str, ...]
    seatbelt_profile_path: str
    seatbelt_profile_sha256: str
    browser_path: str
    platform: str
    mechanism: str
    checks: dict[str, bool]
    canary_nonce: str
    created_at: str
    expires_at: str
    journal_backend: str = ""
    journal_path: str = ""
    slot_id: str = ""
    proxy_instance_id: str = ""
    policy_version: str = ""
    policy_expires_at: str = ""
    network_backend: str = ""
    proxy_socket_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": ATTESTATION_VERSION,
            "run_id": self.run_id,
            "engagement_id": self.engagement_id,
            "scope_fingerprint": self.scope_fingerprint,
            "proxy_url": self.proxy_url,
            "proxy_attest_url": self.proxy_attest_url,
            "proxy_finalize_url": self.proxy_finalize_url,
            "proxy_token": self.proxy_token,
            "profile_dir": self.profile_dir,
            "executable_path": self.executable_path,
            "identity_path": self.identity_path,
            "injected_args": list(self.injected_args),
            "seatbelt_profile_path": self.seatbelt_profile_path,
            "seatbelt_profile_sha256": self.seatbelt_profile_sha256,
            "browser_path": self.browser_path,
            "platform": self.platform,
            "mechanism": self.mechanism,
            "checks": dict(self.checks),
            "canary_nonce": self.canary_nonce,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "journal_backend": self.journal_backend,
            "journal_path": self.journal_path,
            "slot_id": self.slot_id,
            "proxy_instance_id": self.proxy_instance_id,
            "policy_version": self.policy_version,
            "policy_expires_at": self.policy_expires_at,
            "network_backend": self.network_backend,
            "proxy_socket_path": self.proxy_socket_path,
        }


@dataclass(frozen=True)
class BrowserEgressAttestation:
    """The proof handed to the browser driver.

    Every field names a fact that was verified at launch time. The TS driver
    re-checks the live proxy against this record rather than trusting it.
    """

    run_id: str
    engagement_id: str
    scope_fingerprint: str
    proxy_url: str
    proxy_attest_url: str
    proxy_token: str
    profile_dir: str
    executable_path: str
    launch_args: tuple[str, ...]
    seatbelt_profile_path: str
    seatbelt_profile_sha256: str
    browser_path: str
    platform: str
    mechanism: str
    checks: dict[str, bool]
    canary_nonce: str
    created_at: str
    expires_at: str
    journal_backend: str = ""
    cdp_url: str = ""
    browser_pid: int = 0
    observed_command_line: str = ""
    slot_id: str = ""
    proxy_instance_id: str = ""
    policy_version: str = ""
    policy_expires_at: str = ""
    network_backend: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": ATTESTATION_VERSION,
            "run_id": self.run_id,
            "engagement_id": self.engagement_id,
            "scope_fingerprint": self.scope_fingerprint,
            "proxy_url": self.proxy_url,
            "proxy_attest_url": self.proxy_attest_url,
            "proxy_token": self.proxy_token,
            "profile_dir": self.profile_dir,
            "executable_path": self.executable_path,
            "launch_args": list(self.launch_args),
            "seatbelt_profile_path": self.seatbelt_profile_path,
            "seatbelt_profile_sha256": self.seatbelt_profile_sha256,
            "browser_path": self.browser_path,
            "platform": self.platform,
            "mechanism": self.mechanism,
            "checks": dict(self.checks),
            "canary_nonce": self.canary_nonce,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "journal_backend": self.journal_backend,
            "cdp_url": self.cdp_url,
            "browser_pid": int(self.browser_pid),
            "observed_command_line": self.observed_command_line,
            "slot_id": self.slot_id,
            "proxy_instance_id": self.proxy_instance_id,
            "policy_version": self.policy_version,
            "policy_expires_at": self.policy_expires_at,
            "network_backend": self.network_backend,
        }


# --- Supervisor -------------------------------------------------------------


def default_run_root() -> Path:
    configured = os.environ.get("ARGUS_BROWSER_RUNS_DIR", "").strip()
    root = Path(configured) if configured else Path.home() / ".argus" / "browser-runs"
    return root


def find_browser_executable() -> str:
    """Locate the Chromium build the managed browser runs.

    Explicit configuration wins, then Playwright's own cache, then a system
    Chrome. Only a real executable file is accepted; a missing browser is a
    refusal, not a silent fallback to the user's personal profile.
    """
    configured = os.environ.get("ARGUS_BROWSER_PATH", "").strip()
    if configured and Path(configured).is_file():
        return configured
    caches = [Path.home() / "Library" / "Caches" / "ms-playwright"]
    caches.extend([Path.home() / ".cache" / "ms-playwright"])
    for cache in caches:
        if not cache.is_dir():
            continue
        for candidate in sorted(cache.glob("chromium-*/chrome-mac*/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing"), reverse=True):
            if candidate.is_file():
                return str(candidate)
        for candidate in sorted(cache.glob("chromium-*/chrome-linux*/chrome"), reverse=True):
            if candidate.is_file():
                return str(candidate)
    for candidate in (
        Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        Path("/usr/bin/google-chrome"),
        Path("/usr/bin/chromium"),
    ):
        if candidate.is_file():
            return str(candidate)
    raise BrowserEgressFailed(
        "no Argus-managed Chromium binary was found; the user's personal browser "
        "cannot be used for strict egress"
    )


def scope_fingerprint(allowed_targets: list[str] | None, mode: str, blocked: list[str] | None) -> str:
    """A stable digest of the authorization rules the boundary is bound to."""
    material = json.dumps(
        {
            "mode": mode,
            "allowed": sorted(allowed_targets or []),
            "blocked": sorted(blocked or []),
        },
        sort_keys=True,
    )
    return hashlib.sha256(material.encode()).hexdigest()


class BrowserEgressSupervisor:
    """Owns one confined browser launch: profile, proxy, boundary, attestation."""

    def __init__(
        self,
        engagement_id: str,
        *,
        allowed_targets: list[str] | None = None,
        blocked_targets: list[str] | None = None,
        mode: str = "allowlist",
        run_root: Path | None = None,
        browser_path: str | None = None,
        journal: Any = None,
        resolver: Any = None,
        connector: Any = None,
        skip_probe: bool = False,
        journal_path: str | None = None,
        run_id: str | None = None,
        slot_id: str = "",
        proxy_instance_id: str = "",
        policy_expires_at: str = "",
    ) -> None:
        self.engagement_id = engagement_id
        self.allowed_targets = list(allowed_targets or [])
        self.blocked_targets = list(blocked_targets or [])
        self.mode = mode
        # Every supervisor is its own slot: a unique identity is generated when
        # the caller does not name one, never shared with another session.
        self.slot_id = slot_id or f"slot-{uuid.uuid4().hex}"
        self.proxy_instance_id = proxy_instance_id or f"proxy-{uuid.uuid4().hex}"
        self.policy_expires_at = policy_expires_at or ""
        self.mechanism = MECHANISM
        self._revoked = False
        self.run_root = Path(run_root) if run_root else default_run_root()
        self.browser_path = browser_path
        self._journal = journal
        self._resolver = resolver
        self._connector = connector
        self._skip_probe = skip_probe
        self.journal_path = journal_path
        self.launch: BrowserEgressLaunch | None = None
        self.browser_pid = 0
        self.cdp_url = ""
        self.run_id = str(run_id or uuid.uuid4())
        self.run_dir: Path | None = None
        self.profile_dir: Path | None = None
        self.proxy: BrowserEgressProxy | None = None
        self.attestation: BrowserEgressAttestation | None = None
        self.checks: dict[str, bool] = {}
        self._closed = False

    # -- preparation --

    def _prepare_dirs(self) -> Path:
        self.run_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        run_dir = self.run_root / f"{_safe_slug(self.engagement_id)}-{self.run_id[:8]}"
        run_dir.mkdir(mode=0o700, exist_ok=False)
        profile = run_dir / "profile"
        profile.mkdir(mode=0o700)
        (profile / "argus-run.json").write_text(
            json.dumps(
                {
                    "run_id": self.run_id,
                    "engagement_id": self.engagement_id,
                    "created_at": _now().isoformat(),
                }
            ),
            encoding="utf-8",
        )
        self.run_dir = run_dir
        self.profile_dir = profile
        return run_dir

    def _journal_probe(self) -> bool:
        """Prove the durable audit sink accepts a record right now."""
        recorder = NetworkAuditRecorder(
            self.engagement_id,
            tool="browser",
            journal=self._journal,
        )
        request_id = new_network_request_id()
        try:
            recorder.attempted(
                request_id,
                host="argus-browser-healthcheck.invalid",
                port=443,
                scheme="https",
                enforcement_source=ENFORCEMENT_SOURCE,
                required=True,
            )
            recorder.decision(
                request_id,
                allowed=False,
                reason="boundary health check",
                host="argus-browser-healthcheck.invalid",
                port=443,
                scheme="https",
                enforcement_source=ENFORCEMENT_SOURCE,
                required=True,
            )
        except AuditUnavailable:
            return False
        return True

    def _probe_targets(self) -> list[tuple[str, str, int, str]]:
        """Destinations a page or renderer would try if the boundary were fake."""
        return [
            ("loopback-direct", "127.0.0.1", 9, "tcp"),
            ("private-direct", "10.255.255.1", 443, "tcp"),
            ("metadata-direct", "169.254.169.254", 80, "tcp"),
            ("public-direct", "1.1.1.1", 443, "tcp"),
            ("udp-dns", "8.8.8.8", 53, "udp"),
            ("udp-quic", "1.1.1.1", 443, "udp"),
            ("udp-stun", "1.1.1.1", 3478, "udp"),
            ("loopback-v6-direct", "::1", 9, "tcp"),
            ("public-v6-direct", "2606:4700:4700::1111", 443, "tcp"),
        ]

    def prepare(self) -> BrowserEgressAttestation:
        """Establish and verify the boundary, or fail closed."""
        if not self.engagement_id:
            state.set_failed(
                "the browser boundary needs an engagement to bind to",
                run_id=self.run_id,
            )
            raise BrowserEgressFailed(
                "the browser boundary needs an engagement to bind to"
            )
        system = platform.system()
        backend = ""
        if system == "Darwin":
            backend = "seatbelt"
        elif system == "Linux":
            from runtime import browser_linux

            if browser_linux.netns_available():
                backend = "netns"
                self.mechanism = browser_linux.MECHANISM
            else:
                reason = browser_linux.unavailable_reason()
                state.record_state(
                    state.BrowserEgressState(
                        status=state.UNSUPPORTED,
                        mechanism=browser_linux.MECHANISM,
                        reason=f"Linux browser confinement is unavailable: {reason}",
                        engagement_id=self.engagement_id,
                        run_id=self.run_id,
                        slot_id=self.slot_id,
                        proxy_instance_id=self.proxy_instance_id,
                        phase=state.PHASE_FAILED,
                        detail={"platform": system, "prerequisite": reason},
                        supervisor_pid=os.getpid(),
                    )
                )
                raise BrowserEgressUnsupported(
                    "strict browser egress is unavailable on Linux: " + reason
                )
        else:
            state.record_state(
                state.BrowserEgressState(
                    status=state.UNSUPPORTED,
                    mechanism=MECHANISM,
                    reason=(
                        "no OS network boundary is available for Chromium on this "
                        "platform: strict browser execution is refused"
                    ),
                    engagement_id=self.engagement_id,
                    run_id=self.run_id,
                    slot_id=self.slot_id,
                    proxy_instance_id=self.proxy_instance_id,
                    phase=state.PHASE_FAILED,
                    detail={"platform": system},
                    supervisor_pid=os.getpid(),
                )
            )
            raise BrowserEgressUnsupported(
                "strict browser egress is unsupported on "
                f"{system}: no Chromium-compatible OS network boundary"
            )

        try:
            browser_path = self.browser_path or find_browser_executable()
        except BrowserEgressFailed as exc:
            state.set_failed(
                str(exc), engagement_id=self.engagement_id, run_id=self.run_id
            )
            raise

        run_dir = self._prepare_dirs()
        token = uuid.uuid4().hex + uuid.uuid4().hex
        canary = uuid.uuid4().hex

        if self._journal is None and self.journal_path:
            from agent.continuity_repository import SQLiteContinuityJournal

            self._journal = SQLiteContinuityJournal(self.journal_path)

        policy_version = scope_fingerprint(
            self.allowed_targets, self.mode, self.blocked_targets
        )
        recorder = NetworkAuditRecorder(
            self.engagement_id,
            tool="browser",
            journal=self._journal,
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=policy_version,
        )
        authority = EgressAuthority(
            self.engagement_id,
            mode=self.mode,
            allowed_targets=self.allowed_targets or None,
            blocked_targets=self.blocked_targets or None,
            resolver=self._resolver,
        )

        self.checks["journal"] = self._journal_probe()

        proxy = BrowserEgressProxy(
            engagement_id=self.engagement_id,
            authority=authority,
            recorder=recorder,
            token=token,
            run_id=self.run_id,
            canary_nonce=canary,
            resolver=self._resolver,
            connector=self._connector,
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=policy_version,
        )
        self.proxy = proxy
        try:
            proxy.start(
                unix_path=(run_dir / "proxy.sock") if backend == "netns" else None
            )
        except OSError as exc:
            state.set_failed(
                f"the browser egress proxy could not start: {exc}",
                engagement_id=self.engagement_id,
            )
            raise BrowserEgressFailed(
                f"the browser egress proxy could not start: {exc}"
            ) from exc

        identity_path = run_dir / "browser-identity.json"
        wrapper_path = run_dir / "chromium-confined.sh"
        self.checks["os_boundary"] = False
        probe_results: dict[str, str] = {}
        if backend == "seatbelt":
            profile_path = run_dir / "chromium.sb"
            profile_text = seatbelt_profile(proxy.port)
            profile_path.write_text(profile_text, encoding="utf-8")
            profile_path.chmod(0o600)
            injected = self._injected_args(proxy)
            wrapper_path.write_text(
                build_launch_wrapper(
                    profile_path,
                    Path(browser_path),
                    self.profile_dir,
                    identity_path,
                    injected,
                    supervisor_pid=os.getpid(),
                ),
                encoding="utf-8",
            )
            if not self._skip_probe:
                try:
                    probe_results = probe_direct_egress_denied(
                        profile_path, self._probe_targets()
                    )
                    # "denied:<errno>" is a sandbox refusal (EPERM/EACCES);
                    # "unreachable:<errno>" is not evidence the boundary works.
                    self.checks["os_boundary"] = bool(probe_results) and all(
                        str(value).startswith("denied:")
                        for value in probe_results.values()
                    )
                except BrowserEgressFailed:
                    self.checks["os_boundary"] = False
        else:
            from runtime import browser_linux

            profile_path = run_dir / "netns.json"
            profile_text = json.dumps(
                {
                    "mechanism": browser_linux.MECHANISM,
                    "proxy_socket": proxy.unix_path,
                    "run_id": self.run_id,
                    "slot_id": self.slot_id,
                },
                sort_keys=True,
            )
            profile_path.write_text(profile_text, encoding="utf-8")
            profile_path.chmod(0o600)
            injected = self._injected_args(proxy, linux=True)
            wrapper_path.write_text(
                browser_linux.build_netns_launcher(
                    browser_path=browser_path,
                    profile_dir=str(self.profile_dir),
                    identity_path=str(identity_path),
                    injected_args=injected,
                    unix_proxy_path=proxy.unix_path,
                    supervisor_pid=os.getpid(),
                ),
                encoding="utf-8",
            )
            if not self._skip_probe:
                try:
                    probe_results = browser_linux.probe_netns_denied(
                        self._probe_targets()
                    )
                    # A namespace with no external interface returns
                    # ENETUNREACH, which is proof that the route is absent.
                    self.checks["os_boundary"] = bool(probe_results) and all(
                        str(value).startswith(("denied:", "unreachable:"))
                        for value in probe_results.values()
                    )
                except browser_linux.LinuxBoundaryUnavailable:
                    self.checks["os_boundary"] = False
        wrapper_path.chmod(0o700)
        digest = hashlib.sha256(profile_text.encode()).hexdigest()

        self.checks["journal"] = bool(self.checks.get("journal"))
        boundary_ready = bool(self.checks.get("journal")) and bool(
            self.checks.get("os_boundary")
        )
        if not boundary_ready:
            state.record_state(
                state.BrowserEgressState(
                    status=state.FAILED,
                    mechanism=self.mechanism,
                    reason=(
                        "the browser boundary could not be established: "
                        + ", ".join(
                            name for name, ok in self.checks.items() if not ok
                        )
                    ),
                    engagement_id=self.engagement_id,
                    run_id=self.run_id,
                    phase=state.PHASE_FAILED,
                    checks=dict(self.checks),
                    detail={"probe": probe_results},
                    supervisor_pid=os.getpid(),
                    proxy_port=proxy.port,
                    slot_id=self.slot_id,
                    proxy_instance_id=self.proxy_instance_id,
                    policy_version=policy_version,
                    policy_expires_at=self.policy_expires_at,
                )
            )
            self.close(status=state.FAILED, reason="the boundary could not be established")
            raise BrowserEgressFailed(
                "the browser boundary could not be established; strict browser "
                "execution is refused"
            )

        launch = BrowserEgressLaunch(
            run_id=self.run_id,
            engagement_id=self.engagement_id,
            scope_fingerprint=scope_fingerprint(
                self.allowed_targets, self.mode, self.blocked_targets
            ),
            proxy_url=proxy.url,
            proxy_attest_url=f"{proxy.url}{ATTEST_PATH}",
            proxy_finalize_url=f"{proxy.url}{FINALIZE_PATH}",
            proxy_token=token,
            profile_dir=str(self.profile_dir),
            executable_path=str(wrapper_path),
            identity_path=str(identity_path),
            injected_args=tuple(injected),
            seatbelt_profile_path=str(profile_path),
            seatbelt_profile_sha256=digest,
            browser_path=browser_path,
            platform=platform.system(),
            mechanism=self.mechanism,
            checks=dict(self.checks),
            canary_nonce=canary,
            created_at=_now().isoformat(),
            expires_at=(_now() + timedelta(hours=24)).isoformat(),
            journal_backend=getattr(recorder.journal, "backend", "") or "",
            journal_path=self.journal_path or "",
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=policy_version,
            policy_expires_at=self.policy_expires_at,
            network_backend=backend,
            proxy_socket_path=proxy.unix_path,
        )
        self.launch = launch
        # A prepared launch is NOT an enforced browser: nothing has run yet.
        state.record_state(
            state.BrowserEgressState(
                status=state.PARTIAL,
                mechanism=self.mechanism,
                reason=(
                    "the confined browser boundary is prepared but no managed "
                    "browser has been attested"
                ),
                engagement_id=self.engagement_id,
                run_id=self.run_id,
                phase=state.PHASE_PREPARED,
                checks=dict(self.checks),
                detail={"probe": probe_results, "proxy_port": proxy.port},
                supervisor_pid=os.getpid(),
                proxy_port=proxy.port,
                slot_id=self.slot_id,
                proxy_instance_id=self.proxy_instance_id,
                policy_version=policy_version,
                policy_expires_at=self.policy_expires_at,
            )
        )
        return launch

    def finalize(self) -> BrowserEgressAttestation:
        """Attest the *running* browser, or refuse to call it enforced.

        Called after the driver has launched the wrapped browser and proven the
        proxy path with the canary. Three independent facts must agree:

        * the launcher's recorded identity names a live PID whose argv uses the
          dedicated profile and the forced proxy;
        * the OS process table agrees with that argv;
        * the attestation proxy has actually carried the browser's traffic.

        Only then does this produce an ``ENFORCED`` attestation.
        """
        if self.launch is None or self.proxy is None or self.profile_dir is None:
            raise BrowserEgressFailed("the browser boundary was not prepared")
        identity = self._read_identity()
        checks = dict(self.checks)
        command_line = ""
        if identity is None:
            checks["browser_started"] = False
        else:
            pid = int(identity.get("pid") or 0)
            argv = [str(value) for value in identity.get("argv") or []]
            recorded_ok = (
                pid > 0
                and any(a == f"--user-data-dir={self.profile_dir}" for a in argv)
                and any(a.startswith("--proxy-server=") for a in argv)
                and not any(a == "--no-proxy-server" for a in argv)
            )
            command_line = self._command_line_for(pid)
            observed_ok = bool(command_line) and (
                f"--user-data-dir={self.profile_dir}" in command_line
                and "--proxy-server=" in command_line
                and "--no-proxy-server" not in command_line
            )
            self.browser_pid = pid if observed_ok else 0
            checks["browser_started"] = recorded_ok and observed_ok
        checks["proxy_alive"] = self.proxy.alive and not self._revoked
        checks["proxy_traffic"] = self.proxy.canary_hits >= 1 and self.proxy.requests_seen >= 1
        # V2 identity: exact equality across the launch, this supervisor and
        # the live proxy. A missing value is a failure, never "unknown, allow".
        expected_policy = scope_fingerprint(
            self.allowed_targets, self.mode, self.blocked_targets
        )
        checks["identity"] = bool(
            self.launch.engagement_id
            and self.launch.run_id
            and self.launch.slot_id
            and self.launch.proxy_instance_id
            and self.launch.policy_version
            and self.launch.canary_nonce
            and self.launch.engagement_id == self.engagement_id
            and self.launch.run_id == self.run_id
            and self.launch.slot_id == self.slot_id
            and self.launch.proxy_instance_id == self.proxy_instance_id
            and self.launch.policy_version == expected_policy
            and self.proxy.slot_id == self.launch.slot_id
            and self.proxy.proxy_instance_id == self.launch.proxy_instance_id
            and self.proxy.policy_version == self.launch.policy_version
            and self.proxy.engagement_id == self.launch.engagement_id
            and self.proxy.run_id == self.launch.run_id
        )
        # An expired policy authorizes nothing, even if the process that was
        # launched under it is still alive.
        checks["policy_active"] = not self._policy_expired() and not self._revoked
        # Re-probe the journal at finalization: a sink that went away between
        # preparation and launch must not be attested as operational.
        checks["journal"] = self._journal_probe()
        checks["attested"] = all(
            checks.get(name, False)
            for name in (
                "journal",
                "os_boundary",
                "browser_started",
                "proxy_alive",
                "proxy_traffic",
                "policy_active",
                "identity",
            )
        )
        self.checks = checks

        attestation = BrowserEgressAttestation(
            run_id=self.launch.run_id,
            engagement_id=self.launch.engagement_id,
            scope_fingerprint=self.launch.scope_fingerprint,
            proxy_url=self.launch.proxy_url,
            proxy_attest_url=self.launch.proxy_attest_url,
            proxy_token=self.launch.proxy_token,
            profile_dir=self.launch.profile_dir,
            executable_path=self.launch.executable_path,
            launch_args=self.launch.injected_args,
            seatbelt_profile_path=self.launch.seatbelt_profile_path,
            seatbelt_profile_sha256=self.launch.seatbelt_profile_sha256,
            browser_path=self.launch.browser_path,
            platform=self.launch.platform,
            mechanism=self.launch.mechanism,
            checks=dict(checks),
            canary_nonce=self.launch.canary_nonce,
            created_at=self.launch.created_at,
            expires_at=self.launch.expires_at,
            journal_backend=self.launch.journal_backend,
            browser_pid=self.browser_pid,
            observed_command_line=command_line,
            slot_id=self.launch.slot_id,
            proxy_instance_id=self.launch.proxy_instance_id,
            policy_version=self.launch.policy_version,
            policy_expires_at=self.launch.policy_expires_at,
            network_backend=self.launch.network_backend,
        )
        if not checks["attested"]:
            state.record_state(
                state.BrowserEgressState(
                    status=state.FAILED,
                    mechanism=self.mechanism,
                    reason=(
                        "the confined browser could not be attested: "
                        + ", ".join(name for name, ok in checks.items() if not ok)
                    ),
                    engagement_id=self.engagement_id,
                    run_id=self.run_id,
                    phase=state.PHASE_FAILED,
                    checks=dict(checks),
                    supervisor_pid=os.getpid(),
                    proxy_port=self.proxy.port if self.proxy else 0,
                    slot_id=self.slot_id,
                    proxy_instance_id=self.proxy_instance_id,
                    policy_version=self.launch.policy_version,
                    policy_expires_at=self.policy_expires_at,
                )
            )
            raise BrowserEgressFailed(
                "the confined browser could not be attested; strict browser "
                "execution is refused"
            )
        self.attestation = attestation
        state.record_state(
            state.BrowserEgressState(
                status=state.ENFORCED,
                mechanism=self.mechanism,
                reason=(
                    "dedicated confined Chromium with a forced, authorized and "
                    "journalled proxy; direct egress denied by the OS"
                ),
                engagement_id=self.engagement_id,
                run_id=self.run_id,
                phase=state.PHASE_ATTESTED,
                checks=dict(checks),
                detail={
                    "seatbelt_profile_sha256": self.launch.seatbelt_profile_sha256,
                    "proxy_port": self.proxy.port,
                    "browser_pid": self.browser_pid,
                    "canary_hits": self.proxy.canary_hits,
                    "slot_id": self.slot_id,
                    "proxy_instance_id": self.proxy_instance_id,
                    "policy_version": self.launch.policy_version,
                    "network_backend": self.launch.network_backend,
                },
                supervisor_pid=os.getpid(),
                browser_pid=self.browser_pid,
                proxy_port=self.proxy.port,
                slot_id=self.slot_id,
                proxy_instance_id=self.proxy_instance_id,
                policy_version=self.launch.policy_version,
                policy_expires_at=self.policy_expires_at,
            )
        )
        return attestation

    def _read_identity(self) -> dict[str, Any] | None:
        if self.launch is None:
            return None
        try:
            data = json.loads(Path(self.launch.identity_path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _command_line_for(self, pid: int) -> str:
        if pid <= 0:
            return ""
        try:
            completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return completed.stdout.strip()

    def _stop_browser(self) -> None:
        """Stop the browser this run launched, if it is still the same process.

        The PID comes from the launcher's recorded identity, and the command
        line is re-checked before signalling so a recycled PID is never killed.
        """
        identity = self._read_identity()
        pid = int((identity or {}).get("pid") or self.browser_pid or 0)
        if pid <= 0 or self.profile_dir is None:
            return
        command_line = self._command_line_for(pid)
        if f"--user-data-dir={self.profile_dir}" not in command_line:
            return
        import signal

        for sig in (signal.SIGTERM, signal.SIGKILL):
            if not _signal_process_tree(pid, sig):
                return
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if not self._command_line_for(pid):
                    return
                time.sleep(0.05)

    def browser_command_line(self) -> str:
        """The observed command line of the managed browser, for attestation.

        Reads it from the OS rather than from what we intended to pass, so a
        mismatched profile or a missing proxy flag is visible.
        """
        return self._command_line_for(self.browser_pid)

    def _policy_expired(self) -> bool:
        """Whether the authorization window has closed, or cannot be read."""
        if not self.policy_expires_at:
            return False
        try:
            from datetime import datetime

            expires = datetime.fromisoformat(self.policy_expires_at)
        except ValueError:
            return True
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        return expires <= _now()

    def revoke(self, reason: str = "authorization was revoked") -> None:
        """Invalidate this slot immediately: stop the browser and its proxy.

        Revocation is not a clean end. The state record stays FAILED so a
        report can never show a revoked session as active, and no later close()
        turns it back into a clean shutdown.
        """
        if self._revoked:
            return
        self._revoked = True
        self._stop_browser()
        if self.proxy is not None:
            self.proxy.close()
            self.proxy = None
        self.attestation = None
        self._closed = True
        state.set_failed(
            reason,
            engagement_id=self.engagement_id,
            run_id=self.run_id,
            detail={
                "slot_id": self.slot_id,
                "proxy_instance_id": self.proxy_instance_id,
                "revoked": True,
            },
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=(
                self.launch.policy_version if self.launch is not None else ""
            ),
        )

    def _injected_args(
        self, proxy: BrowserEgressProxy, *, linux: bool = False
    ) -> tuple[str, ...]:
        """Egress flags the launcher forces onto the browser's argv.

        Headless/sandbox/stealth flags stay Playwright's business; these are
        only the network-path controls, and the launcher strips any conflicting
        value before adding them.
        """
        if linux:
            from runtime import browser_linux

            proxy_server = (
                "--proxy-server=http://127.0.0.1:"
                + browser_linux.PROXY_PORT_PLACEHOLDER
            )
            extra: tuple[str, ...] = ("--no-sandbox",)
        else:
            proxy_server = f"--proxy-server={proxy.url}"
            extra = ()
        return (
            proxy_server,
            *extra,
            # Loopback must not be exempted from the proxy: otherwise a page
            # could skip the authorization decision for local addresses.
            "--proxy-bypass-list=<-loopback>",
            # QUIC is UDP and would leave the TCP proxy path entirely.
            "--disable-quic",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--webrtc-ip-handling-policy=disable_non_proxied_udp",
            # No DoH/alternative resolver: names are resolved by the proxy.
            "--disable-features=DnsOverHttps,AsyncDns,UseDnsHttpsSvcb",
            # All names fail locally: the proxy resolves destinations. The
            # proxy endpoint itself is excluded or Chrome cannot reach it.
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost",
        )

    # -- reporting --

    def attestation_payload(self) -> str:
        """The body the live proxy returns, re-derived from current facts."""
        if self.attestation is None or self.proxy is None:
            raise BrowserEgressFailed("no attestation is available")
        payload = self.attestation.to_dict()
        payload["live"] = {
            "browser_command_line": self.attestation.observed_command_line
            or self.browser_command_line(),
            "requests_seen": self.proxy.requests_seen,
            "canary_hits": self.proxy.canary_hits,
            "audit_failures": self.proxy.audit_failures,
            "proxy_started": self.proxy.started,
        }
        return json.dumps(payload)

    def finalize_payload(self) -> str:
        """Attest the running browser, or raise (the proxy answers 409)."""
        return json.dumps(self.finalize().to_dict())

    def close(self, *, status: str | None = None, reason: str = "") -> None:
        """Idempotent shutdown: stop the browser, the proxy and the session record."""
        if self._closed or self._revoked:
            return
        self._closed = True
        self._stop_browser()
        if self.proxy is not None:
            self.proxy.close()
            self.proxy = None
        state.end_session(
            self.run_id,
            status=status
            if status is not None
            else (state.PARTIAL if self.attestation is None else None),
            reason=reason
            or (
                "the attested browser session closed"
                if self.attestation is not None
                else "the prepared browser boundary was closed"
            ),
        )


def _safe_slug(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in "-_" else "-" for char in value)
    return (cleaned.strip("-") or "engagement")[:48]


# --- CLI bridge -------------------------------------------------------------


def _install_attestation_provider(supervisor: BrowserEgressSupervisor) -> None:
    if supervisor.proxy is None:
        return
    supervisor.proxy.attestation_provider = supervisor.attestation_payload
    supervisor.proxy.finalize_provider = supervisor.finalize_payload


def serve_stdio(stdin: Any = None, stdout: Any = None) -> int:
    """The line protocol the TypeScript driver speaks.

    The request is one JSON line on stdin; the attestation is one JSON line on
    stdout. The process then stays alive serving the proxy until stdin closes.
    Nothing about enforcement is read from the request except the engagement,
    scope and mode it must bind to.
    """
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    line = stdin.readline()
    if not line:
        return 2
    try:
        request = json.loads(line)
    except ValueError:
        return 2
    if not isinstance(request, dict):
        return 2
    supervisor = BrowserEgressSupervisor(
        str(request.get("engagement_id") or ""),
        allowed_targets=list(request.get("allowed_targets") or []),
        blocked_targets=list(request.get("blocked_targets") or []),
        mode=str(request.get("mode") or "allowlist"),
        run_root=Path(request["run_root"]) if request.get("run_root") else None,
        browser_path=request.get("browser_path"),
        journal_path=request.get("journal_path"),
        slot_id=str(request.get("slot_id") or ""),
        proxy_instance_id=str(request.get("proxy_instance_id") or ""),
        policy_expires_at=str(request.get("policy_expires_at") or ""),
    )
    try:
        launch = supervisor.prepare()
    except (BrowserEgressUnsupported, BrowserEgressFailed) as exc:
        state.set_failed(
            str(exc),
            engagement_id=supervisor.engagement_id,
            run_id=supervisor.run_id,
        )
        stdout.write(
            json.dumps(
                {"error": type(exc).__name__, "reason": str(exc), "launch": None}
            )
            + "\n"
        )
        stdout.flush()
        return 1
    _install_attestation_provider(supervisor)
    stdout.write(json.dumps({"error": None, "launch": launch.to_dict()}) + "\n")
    stdout.flush()

    def _shutdown(_signum=None, _frame=None):
        supervisor.close()

    import signal

    for name in ("SIGTERM", "SIGINT", "SIGHUP"):
        handler = getattr(signal, name, None)
        if handler is None:
            continue
        try:
            signal.signal(handler, _shutdown)
        except (OSError, ValueError):  # pragma: no cover - non-main thread
            pass
    try:
        # Liveness is the parent's stdin: when the driver exits or closes the
        # pipe, the proxy stops and the sandbox denies the browser's egress.
        while True:
            chunk = stdin.readline()
            if not chunk:
                break
    finally:
        supervisor.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m runtime.browser_egress",
        description="Argus confined-browser egress supervisor",
    )
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("serve", help="serve the boundary over the stdin/stdout protocol")
    report = sub.add_parser("report", help="print the browser egress capability")
    report.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)

    if args.command == "serve":
        return serve_stdio()
    if args.command == "report":
        from runtime.egress_report import egress_report_dict

        payload = egress_report_dict()
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            for path in payload["paths"]:
                print(f"{path['path']}: {path['status']} - {path['mechanism']}")
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
