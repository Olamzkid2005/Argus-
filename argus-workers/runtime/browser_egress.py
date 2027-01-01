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
import hmac
import json
import logging
import os
import platform
import re
import secrets
import select
import shutil
import socket
import subprocess
import sys
import tempfile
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


def redact_text(value: Any) -> str:
    """Bounded, journal-safe text for a denial reason.

    The browser path never journals URLs, headers or bodies. A reason can
    still embed caller-supplied request text, so it is passed through the same
    redactor used for exception text before it reaches evidence or a response.
    """
    from runtime.egress_audit import redact_exception_text

    text = redact_exception_text(str(value))["error_message"]
    return " ".join(text.split())[:1000]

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
        "    if value == '--proxy-auto-detect' or value.startswith('--proxy-pac-url'):\n"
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
        marker: str = "",
        timeout: float = 15.0,
        on_event: Any = None,
        slot_id: str = "",
        proxy_instance_id: str = "",
        policy_version: str = "",
        policy_gate: Any = None,
    ) -> None:
        self.engagement_id = engagement_id
        self.authority = authority
        self.recorder = recorder
        self.token = token
        self.run_id = run_id
        #: Non-secret per-run identity for the liveness health check. Without
        #: it a state report could mistake a reused port for this proxy.
        self.marker = marker
        self.canary_nonce = canary_nonce
        self.slot_id = slot_id or ""
        self.proxy_instance_id = proxy_instance_id or ""
        self.policy_version = policy_version or ""
        #: `() -> (active, reason)`. Consulted for every request, so an expired
        #: or revoked authorization stops new requests immediately instead of
        #: surviving until the supervisor is torn down.
        self.policy_gate = policy_gate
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
            path = Path(self.unix_path)
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass
            # `relay_socket_path` may have had to place the socket in a short
            # private directory; remove that directory once its socket is gone
            # rather than leaving one empty directory per run in the temporary
            # directory. The run directory itself is the caller's to remove.
            if path.parent.name.startswith("argus-egress-"):
                try:
                    path.parent.rmdir()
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
            # A marked health probe answers before the client-token check: the
            # caller proves identity with the per-run marker instead of the
            # proxy token, and the endpoint has no egress effect.
            if (
                self.marker
                and target.startswith("/")
                and target.split("?", 1)[0] == HEALTH_PATH
                and self._serve_health(conn, target)
            ):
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
            parts = authorization.split(None, 1)
            encoded = parts[1].strip() if len(parts) > 1 else ""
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
            self._deny(conn, "", 0, "unsupported proxy target form", method)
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
        gate_verdict = None
        if self.policy_gate is not None:
            try:
                active, why = self.policy_gate()
            except Exception as exc:  # noqa: BLE001 - an unreadable gate denies
                active, why = False, f"the policy state could not be read: {type(exc).__name__}"
            if not active:
                gate_verdict = why or "the authorization is no longer active"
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

        if gate_verdict is not None:
            allowed = False
            reason = gate_verdict
            verdict = None
        else:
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
        safe_reason = redact_text(reason)
        try:
            if host and 1 <= int(port) <= 65535:
                self.recorder.decision(
                    request_id,
                    allowed=False,
                    reason=safe_reason,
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
                    exc=ValueError(safe_reason),
                    reason=safe_reason,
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
                    reason=safe_reason,
                    network_request_id=request_id,
                    slot_id=self.slot_id,
                    proxy_instance_id=self.proxy_instance_id,
                    policy_version=self.policy_version,
                )
            )
        self._respond(conn, status, "the browser egress proxy refused this destination")

    def _gate_active(self) -> bool:
        if self.policy_gate is None:
            return True
        try:
            active, _why = self.policy_gate()
        except Exception:  # noqa: BLE001 - an unreadable gate closes tunnels too
            return False
        return bool(active)

    def _relay(self, client: socket.socket, upstream: socket.socket) -> None:
        sockets = [client, upstream]
        for item in sockets:
            item.settimeout(None)
        while not self._closed.is_set():
            if not self._gate_active():
                return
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

    def _serve_health(self, conn: socket.socket, target: str) -> bool:
        """Answer a marked health probe without disclosing the proxy token.

        Only a caller that already knows this run's random marker gets a 200,
        and the body echoes that marker. The endpoint has no egress effect; it
        exists so the state report can tell this proxy from an unrelated local
        service that inherited the port.
        """
        from urllib.parse import parse_qs, urlsplit

        presented = (parse_qs(urlsplit(target).query).get("marker") or [""])[0]
        if not presented:
            return False
        if not self.marker or not hmac.compare_digest(presented, self.marker):
            self._respond(conn, 404, "not a proxy target")
            return True
        self._respond(conn, 200, f"ok {self.marker}")
        return True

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
    #: ``network+renderer`` or ``network-only``. States what the attestation
    #: actually proved, so a Linux network namespace is never presented as a
    #: full renderer/filesystem boundary.
    boundary_class: str = "network-only"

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
            "boundary_class": self.boundary_class,
        }


# --- Supervisor -------------------------------------------------------------


def default_run_root() -> Path:
    configured = os.environ.get("ARGUS_BROWSER_RUNS_DIR", "").strip()
    if configured:
        return Path(configured)
    from utils.argus_paths import argus_data_dir

    return argus_data_dir() / "browser-runs"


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


_PROBE_RESULT = re.compile(r"^(?P<status>[a-z]+)(?::(?P<detail>.*))?$")


def _probe_status(value: Any) -> str:
    """The class of one probe result (`allowed`, `denied`, ...), or "" ."""
    match = _PROBE_RESULT.match(str(value))
    return match.group("status") if match else ""


def _probe_detail(value: Any) -> str:
    """The errno-shaped detail of one probe result, or "" ."""
    match = _PROBE_RESULT.match(str(value))
    return (match.group("detail") or "") if match else ""


def _canonical_policy_entry(value: str) -> str:
    text = value.strip().lower()
    if "://" in text:
        try:
            from urllib.parse import urlsplit

            parts = urlsplit(text)
            host = normalize_host(parts.hostname or "")
            if host:
                host_text = f"[{host}]" if ":" in host else host
                authority = host_text
                try:
                    port = parts.port
                except ValueError:
                    port = None
                if port is not None:
                    authority = f"{authority}:{port}"
                path = parts.path.rstrip(".") if parts.path != "/" else parts.path
                rebuilt = f"{parts.scheme}://{authority}{path}"
                if parts.query:
                    rebuilt += f"?{parts.query}"
                return rebuilt.rstrip(".") if not parts.query and not path else rebuilt
        except ValueError:
            pass
    if text.startswith("["):
        close = text.find("]")
        if close != -1:
            host = normalize_host(text[1:close])
            rest = text[close + 1 :]
            port = rest[1:] if rest.startswith(":") and rest[1:].isdigit() else ""
            host_text = f"[{host}]" if ":" in host else host
            return f"{host_text}:{port}" if port else host_text
    if text.count(":") == 1:
        host, _, port = text.rpartition(":")
        if port.isdigit():
            return f"{host.rstrip('.')}:{port}"
    if text.count(":") > 1:
        return normalize_host(text)
    return text.rstrip(".")


def _canonical_expiry(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return (
        parsed.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    )


def policy_identity(
    engagement_id: str,
    mode: str,
    allowed_targets: list[str] | tuple[str, ...] | None,
    blocked_targets: list[str] | tuple[str, ...] | None,
    expires_at: str = "",
) -> str:
    """The single canonical V2 policy identity for the whole system.

    One implementation, one digest. Every component that binds authorization
    to a policy - the slot manager, the supervisor, the proxy, the launch
    descriptor, the attestation, the durable evidence journal and the
    TypeScript live check - must derive its version from here. Independent
    hashes over different inputs were how a slot could be prepared under one
    policy and attested under another.

    Inputs that change an actual decision are included: the engagement (a
    policy is never portable across engagements), the normalized mode, the
    canonical target and block lists (order-insensitive, case-folded, stripped
    of surrounding whitespace and trailing dots), and the authorization
    expiry. Collections are sorted so two spellings of the same rule set yield
    one identity.
    """

    def canonical(entries: list[str] | tuple[str, ...] | None) -> list[str]:
        values: set[str] = set()
        for entry in entries or ():
            text = str(entry).strip()
            if not text:
                continue
            values.add(_canonical_policy_entry(text))
        return sorted(values)

    # Normalize here as well as in SlotPolicy and the supervisor. This function
    # is the one canonical identity, and the TypeScript half folds the same
    # aliases; if only the callers normalized, a new caller passing the
    # engagement's raw mode would silently produce a different digest.
    normalized_mode = str(mode or "allowlist").strip().lower() or "allowlist"
    if normalized_mode in ("enforce", "deny_by_default"):
        normalized_mode = "allowlist"

    material = json.dumps(
        {
            "v": 2,
            "engagement_id": str(engagement_id or "").strip(),
            "mode": normalized_mode,
            "allowed": canonical(allowed_targets),
            "blocked": canonical(blocked_targets),
            "expires_at": _canonical_expiry(expires_at),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(material.encode()).hexdigest()


def scope_fingerprint(allowed_targets: list[str] | None, mode: str, blocked: list[str] | None) -> str:
    """Retained helper: the rule-set digest without engagement or expiry.

    Not a policy identity. It answers "are these the same rules?" for
    diagnostics; use :func:`policy_identity` whenever a policy version is
    needed, because a slot's authorization also depends on the engagement it
    belongs to and on when the window closes.
    """
    material = json.dumps(
        {
            "mode": mode,
            "allowed": sorted(allowed_targets or []),
            "blocked": sorted(blocked or []),
        },
        sort_keys=True,
    )
    return hashlib.sha256(material.encode()).hexdigest()


#: ``sun_path`` is 108 bytes on Linux and 104 on macOS, including the NUL.
#: Leave headroom for the file name appended by the caller.
_MAX_UNIX_SOCKET_PATH = 90


def relay_socket_path(run_dir: Path, *, suffix: str = "proxy.sock") -> Path:
    """A Unix socket path that fits ``sun_path``, next to the run when it can.

    The Linux backend reaches the host proxy over a filesystem ``AF_UNIX``
    socket, so the path has to be short. A run root is not under this
    function's control - a long ``ARGUS_DATA_DIR``, or a nested temporary
    directory in a test, is ordinary - and the old code bound
    ``<run_dir>/proxy.sock`` unconditionally, which failed preparation with
    ``AF_UNIX path too long`` only on Linux (the macOS limit is smaller still,
    but its run roots happened to be short). The failure was a hard refusal of
    the whole boundary for a reason that has nothing to do with security.

    The socket name is not evidence and carries no identity: what matters is
    that it lives in a directory only this run can write. So the run directory
    is used when the full path fits, and a short private directory under the
    system temporary directory is used when it does not. Callers remove the
    socket directory on close alongside the run directory.
    """
    candidate = Path(run_dir) / suffix
    if len(str(candidate)) <= _MAX_UNIX_SOCKET_PATH:
        return candidate
    digest = hashlib.sha256(str(run_dir).encode("utf-8")).hexdigest()[:16]
    short = Path(tempfile.gettempdir()) / f"argus-egress-{digest}"
    short.mkdir(parents=True, exist_ok=True, mode=0o700)
    return short / suffix


def _proc_cmdline(pid: int) -> list[str]:
    """The exact argv on Linux, where ``cmdline`` is NUL separated."""
    try:
        raw = Path(f"/proc/{int(pid)}/cmdline").read_bytes()
    except (OSError, ValueError):
        return []
    if not raw:
        return []
    parts = raw.rstrip(b"\x00").split(b"\x00")
    return [part.decode("utf-8", "surrogateescape") for part in parts]


#: ``sysctl`` MIB for macOS ``KERN_PROCARGS2``: ``(CTL_KERN, KERN_PROCARGS2, pid)``.
_CTL_KERN = 1
_KERN_PROCARGS2 = 49
_MAX_ARGV_BYTES = 1 << 20


def _darwin_argv(pid: int) -> list[str]:
    """The exact argv on macOS, via ``KERN_PROCARGS2``.

    The block is ``argc`` (native int), the executable path, then NUL padding,
    then ``argc`` NUL-terminated arguments. Reading it is the only way to keep
    an argument's embedded spaces intact, which is why the flattened ``ps``
    rendering is not used for a decision.
    """
    if sys.platform != "darwin":
        return []
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
    except (OSError, AttributeError):
        return []
    mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, int(pid))
    size = ctypes.c_size_t(0)
    if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0:
        return []
    if not 0 < size.value <= _MAX_ARGV_BYTES:
        return []
    buffer = ctypes.create_string_buffer(size.value)
    if libc.sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
        return []
    raw = buffer.raw[: size.value]
    if len(raw) < 4:
        return []
    argc = int.from_bytes(raw[:4], sys.byteorder)
    if argc < 1 or argc > 65536:
        return []
    rest = raw[4:]
    # Skip the executable path and the NUL padding that follows it.
    end = rest.find(b"\x00")
    if end == -1:
        return []
    rest = rest[end:].lstrip(b"\x00")
    argv: list[str] = []
    for _ in range(argc):
        end = rest.find(b"\x00")
        if end == -1:
            return []
        argv.append(rest[:end].decode("utf-8", "surrogateescape"))
        rest = rest[end + 1 :]
    return argv


def _authoritative_browser_scope(
    engagement_id: str,
) -> tuple[list[str], str] | None:
    """Load the authoritative allowlist, or None when no authority is configured.

    The TypeScript driver resolves the operator's scope and passes the result
    to this process as JSON. That JSON is a *request*, not proof of authority:
    a buggy or malicious driver could widen it. When an authoritative source is
    available (the PostgreSQL engagement record when ``DATABASE_URL`` is set,
    the local SQLite engagement record, or the operator environment allowlist),
    the supervisor checks the requested allowlist against it before enforcing.

    Returns ``(rules, source)``. Raises :class:`BrowserEgressFailed` when an
    authoritative record exists but is unreadable, corrupt, or denies
    everything — an authority failure must not silently fall back to trusting
    the driver. ``None`` means no authority is configured at all (local unit
    tests / development), preserving the explicit allowlist behaviour.
    """
    import os
    import uuid

    from tools.scope_config import parse_environment_allowlist

    def rules_from_scope(scope: dict) -> list[str]:
        domains = [str(item) for item in (scope.get("domains") or []) if str(item).strip()]
        ranges = [str(item) for item in (scope.get("ipRanges") or []) if str(item).strip()]
        return domains + ranges

    from database.connection import local_mode_active

    authority_configured = False
    if local_mode_active():
        authority_configured = True
        db_path = os.getenv("ARGUS_LOCAL_DB", "").strip()
        if not db_path:
            raise BrowserEgressFailed(
                "local mode is active but ARGUS_LOCAL_DB is not set; the engagement "
                "scope cannot be verified, so the driver-supplied allowlist is refused"
            )
        try:
            from database.sqlite_backend import SQLiteEngagementRepo

            row = SQLiteEngagementRepo(db_path).find_by_id(str(engagement_id))
        except Exception as exc:  # noqa: BLE001 - fail closed on unreadable authority
            raise BrowserEgressFailed(
                f"the local engagement scope for {engagement_id} could not be read: {exc}"
            ) from exc
        if row:
            from tools.scope_config import parse_persisted_scope

            raw = row.get("authorized_scope")
            record = parse_persisted_scope(raw)
            if record.denies:
                raise BrowserEgressFailed(
                    f"the engagement {engagement_id} has an unusable authorization record; "
                    "refusing the driver-supplied browser allowlist"
                )
            if record.valid:
                rules = rules_from_scope(record.scope)
                if not rules:
                    raise BrowserEgressFailed(
                        f"the engagement {engagement_id} has no authorized scope for browser traffic"
                    )
                return rules, "local engagement record"
    elif os.getenv("DATABASE_URL"):
        authority_configured = True
        try:
            uuid.UUID(str(engagement_id))
        except (ValueError, TypeError, AttributeError):
            raise BrowserEgressFailed(
                f"the engagement id {engagement_id!r} is not valid for the PostgreSQL "
                "scope authority; refusing the driver-supplied browser allowlist"
            ) from None
        from tools.effective_scope import (
            SOURCE_DENY_ALL,
            SOURCE_ENVIRONMENT,
            SOURCE_POSTGRES,
            SOURCE_UNAVAILABLE,
            SOURCE_UNSCOPED,
            resolve_effective_scope,
        )

        effective = resolve_effective_scope(str(engagement_id))
        if effective.source == SOURCE_UNAVAILABLE:
            raise BrowserEgressFailed(
                "the engagement authorization record could not be read: "
                f"{effective.error or 'authority unavailable'}"
            )
        if effective.source == SOURCE_POSTGRES:
            rules = rules_from_scope(effective.scope)
            if not rules:
                raise BrowserEgressFailed(
                    f"the engagement {engagement_id} has no authorized scope for browser traffic"
                )
            return rules, "engagement record"
        if effective.source == SOURCE_ENVIRONMENT:
            rules = rules_from_scope(effective.scope)
            if rules:
                return rules, "operator allowlist"
        if effective.source in (SOURCE_DENY_ALL, SOURCE_UNSCOPED):
            raise BrowserEgressFailed(
                f"the engagement {engagement_id} has no usable authorization for browser traffic "
                f"(source: {effective.source})"
            )

    environment = parse_environment_allowlist()
    rules = rules_from_scope(environment)
    if rules:
        return rules, "operator allowlist"
    if authority_configured:
        raise BrowserEgressFailed(
            f"the engagement {engagement_id} has no authoritative scope record and no "
            "operator allowlist; refusing the driver-supplied browser allowlist"
        )
    return None


def enforce_requested_scope_authority(
    engagement_id: str,
    allowed_targets: list[str] | tuple[str, ...] | None,
    blocked_targets: list[str] | tuple[str, ...] | None = None,
) -> None:
    """Refuse a driver-supplied allowlist wider than the authoritative scope."""
    authority = _authoritative_browser_scope(engagement_id)
    if authority is None:
        return
    rules, source = authority
    from tools.scope_validator import authorize_target

    for entry in allowed_targets or ():
        text = str(entry).strip()
        if not text:
            continue
        if "*" in text:
            if not any(str(rule).strip().lower() == text.lower() for rule in rules):
                raise BrowserEgressFailed(
                    f"the driver requested browser target {text!r}, which is wider than "
                    f"the authoritative scope ({source}); refusing the session"
                )
            continue
        decision = authorize_target(
            text,
            None,
            mode="allowlist",
            allowed_targets=list(rules),
            blocked_targets=list(blocked_targets or ()),
            reject_internal=False,
        )
        if not decision.authorized:
            raise BrowserEgressFailed(
                f"the driver requested browser target {text!r}, which is not authorized by "
                f"the authoritative scope ({source}): {decision.reason}"
            )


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
        normalized_mode = str(mode or "allowlist").strip().lower()
        if normalized_mode in ("enforce", "deny_by_default"):
            normalized_mode = "allowlist"
        if normalized_mode != "allowlist":
            raise BrowserEgressFailed(
                f"unsupported browser egress mode {mode!r}; the supervisor enforces allowlist only"
            )
        self.mode = normalized_mode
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
        self.proxy_marker = secrets.token_hex(16)
        self.proxy: BrowserEgressProxy | None = None
        self.attestation: BrowserEgressAttestation | None = None
        self.checks: dict[str, bool] = {}
        #: Why the OS probe did not establish the boundary, when it did not.
        self.probe_reason = ""
        #: Facts from the probe, kept for the failure record.
        self.probe_results: dict[str, Any] = {}
        #: What the boundary actually contains. ``network+renderer`` means the
        #: OS denies egress *and* the renderer is sandboxed away from host files,
        #: host AF_UNIX sockets and host processes (macOS Seatbelt).
        #: ``network-only`` means only the network path is confined; on Linux
        #: Chromium runs with ``--no-sandbox`` and keeps the host mount, PID and
        #: AF_UNIX view. A ``network-only`` session is never reported as
        #: equivalent to a full boundary.
        self.boundary_class = "network-only"
        self._closed = False
        self.policy_version = ""
        self._policy_stale = ""
        self._binding_checked = 0.0
        self._watch_stop = threading.Event()
        self._watch_thread: threading.Thread | None = None

    # -- preparation --

    def _prepare_dirs(self) -> Path:
        self.run_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        digest = hashlib.sha256(self.run_id.encode()).hexdigest()[:16]
        run_dir = self.run_root / f"{_safe_slug(self.engagement_id)}-{digest}"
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
        if not self.allowed_targets:
            state.set_failed(
                "the browser boundary needs an explicit allowlist to enforce",
                engagement_id=self.engagement_id,
                run_id=self.run_id,
                slot_id=self.slot_id,
                proxy_instance_id=self.proxy_instance_id,
            )
            raise BrowserEgressFailed(
                "the browser boundary needs an explicit allowlist to enforce"
            )
        # The request comes from the TypeScript driver. Cross-check it against
        # the authoritative engagement/operator scope instead of trusting it.
        try:
            enforce_requested_scope_authority(
                self.engagement_id,
                self.allowed_targets,
                self.blocked_targets,
            )
        except BrowserEgressFailed as exc:
            state.set_failed(
                str(exc),
                engagement_id=self.engagement_id,
                run_id=self.run_id,
                slot_id=self.slot_id,
                proxy_instance_id=self.proxy_instance_id,
            )
            raise
        if self._policy_expired():
            state.record_state(
                state.BrowserEgressState(
                    status=state.FAILED,
                    mechanism=self.mechanism,
                    reason="the authorization window for this engagement has already closed",
                    engagement_id=self.engagement_id,
                    run_id=self.run_id,
                    phase=state.PHASE_FAILED,
                    slot_id=self.slot_id,
                    proxy_instance_id=self.proxy_instance_id,
                    policy_expires_at=self.policy_expires_at,
                )
            )
            raise BrowserEgressFailed(
                "the authorization window for this engagement has already closed"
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
                    proxy_marker=self.proxy_marker,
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

        policy_version = policy_identity(
            self.engagement_id,
            self.mode,
            self.allowed_targets,
            self.blocked_targets,
            self.policy_expires_at,
        )
        self.policy_version = policy_version
        try:
            state.register_policy_binding(
                self.engagement_id,
                version=policy_version,
                expires_at=self.policy_expires_at,
                scope_fingerprint=scope_fingerprint(
                    self.allowed_targets, self.mode, self.blocked_targets
                ),
                run_id=self.run_id,
            )
        except (OSError, ValueError) as exc:
            state.set_failed(
                f"the browser policy binding could not be recorded: {exc}",
                engagement_id=self.engagement_id,
                run_id=self.run_id,
                slot_id=self.slot_id,
                proxy_instance_id=self.proxy_instance_id,
            )
            raise BrowserEgressFailed(
                f"the browser policy binding could not be recorded: {exc}"
            ) from exc
        self._start_policy_watch()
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
            marker=self.proxy_marker,
            slot_id=self.slot_id,
            proxy_instance_id=self.proxy_instance_id,
            policy_version=policy_version,
            policy_gate=self._policy_gate,
        )
        # Record what this backend can actually prove before anything is
        # advertised. A Linux user/network namespace confines egress but not the
        # renderer, so it is deliberately classified below a Seatbelt boundary.
        self.boundary_class = (
            "network+renderer" if backend == "seatbelt" else "network-only"
        )
        self.proxy = proxy
        try:
            proxy.start(
                unix_path=relay_socket_path(run_dir) if backend == "netns" else None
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
                    # "unreachable:<errno>" is not evidence the boundary works
                    # on macOS, where a route exists but the sandbox refused.
                    self.checks["os_boundary"] = bool(probe_results) and all(
                        _probe_status(value) == "denied"
                        and _probe_detail(value) in {"1", "13"}
                        for value in probe_results.values()
                    )
                    if not self.checks["os_boundary"]:
                        self.probe_reason = (
                            "the macOS sandbox probe did not report an EPERM/EACCES "
                            "refusal for every destination"
                        )
                except BrowserEgressFailed as exc:
                    self.checks["os_boundary"] = False
                    self.probe_reason = str(exc)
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
                    # Only `denied:` with EPERM/EACCES and `unreachable:` with
                    # an errno that proves the route is absent count. A refused
                    # or timed-out connection is inconclusive and fails closed.
                    self.checks["os_boundary"], self.probe_reason = (
                        browser_linux.classify_probe_results(probe_results)
                    )
                except browser_linux.LinuxBoundaryUnavailable as exc:
                    self.checks["os_boundary"] = False
                    self.probe_reason = str(exc)
        wrapper_path.chmod(0o700)
        digest = hashlib.sha256(profile_text.encode()).hexdigest()
        self.probe_results = dict(probe_results)

        self.checks["journal"] = bool(self.checks.get("journal"))
        boundary_ready = bool(self.checks.get("journal")) and bool(
            self.checks.get("os_boundary")
        )
        if not boundary_ready:
            failed = ", ".join(name for name, ok in self.checks.items() if not ok)
            reason = f"the browser boundary could not be established: {failed}"
            if self.probe_reason:
                reason = f"{reason} ({self.probe_reason})"
            state.record_state(
                state.BrowserEgressState(
                    status=state.FAILED,
                    mechanism=self.mechanism,
                    reason=reason,
                    engagement_id=self.engagement_id,
                    run_id=self.run_id,
                    phase=state.PHASE_FAILED,
                    checks=dict(self.checks),
                    detail={"probe": probe_results, "probe_reason": self.probe_reason},
                    supervisor_pid=os.getpid(),
                    proxy_marker=self.proxy_marker,
                    proxy_port=proxy.port,
                    slot_id=self.slot_id,
                    proxy_instance_id=self.proxy_instance_id,
                    policy_version=policy_version,
                    policy_expires_at=self.policy_expires_at,
                )
            )
            self.close(
                status=state.FAILED,
                reason=reason,
            )
            raise BrowserEgressFailed(
                "the browser boundary could not be established; strict browser "
                f"execution is refused ({self.probe_reason or failed})"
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
                proxy_marker=self.proxy_marker,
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
            # The recorded vector is checked structurally as well, so a
            # launcher that wrote an unrelated argv cannot pass on PID alone.
            recorded_ok = pid > 0 and self._argv_matches(argv)
            observed = self._observed_argv(pid)
            command_line = " ".join(observed)
            # Exact argument equality against the live process, not a substring
            # of a rendered command line. `_argv_matches` requires the dedicated
            # profile path, exactly one forced proxy on the recorded backend,
            # and no proxy-disabling or bypass-widening flag.
            observed_ok = bool(observed) and self._argv_matches(observed)
            self.browser_pid = pid if observed_ok else 0
            checks["browser_started"] = recorded_ok and observed_ok
        checks["proxy_alive"] = self.proxy.alive and not self._revoked
        checks["proxy_traffic"] = self.proxy.canary_hits >= 1 and self.proxy.requests_seen >= 1
        # V2 identity: exact equality across the launch, this supervisor and
        # the live proxy. A missing value is a failure, never "unknown, allow".
        expected_policy = policy_identity(
            self.engagement_id,
            self.mode,
            self.allowed_targets,
            self.blocked_targets,
            self.policy_expires_at,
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
            boundary_class=self.boundary_class,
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
                    proxy_marker=self.proxy_marker,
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
                    # What this attestation actually proved. The network
                    # namespace denies IP egress, but it does not confine the
                    # renderer's view of the host filesystem, its AF_UNIX
                    # sockets or its process table, so a Linux session is a
                    # network boundary only. The capability report reads this
                    # field and refuses to advertise equivalence with Seatbelt.
                    "boundary_class": self.boundary_class,
                    "renderer_isolation": self.boundary_class == "network+renderer",
                },
                supervisor_pid=os.getpid(),
                proxy_marker=self.proxy_marker,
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
        """The process's display command line, for recording only.

        Never used to make a security decision: ``ps`` renders a flattened
        string, so a substring match can be satisfied by a value that only
        looks like the flag (for example a ``--user-data-dir=.../profile``
        path that is a prefix of another run's path, or a URL query). Every
        decision uses :meth:`_observed_argv` instead.
        """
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

    def _observed_argv(self, pid: int) -> list[str]:
        """The process's argument vector as separate values.

        The vector must come from a source that preserves argument boundaries.
        A rendered ``ps`` command line does not: this run injects
        ``--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1``, whose
        spaces would split one argument into five and make every real macOS
        browser fail attestation, and a flattened string is equally unable to
        distinguish ``--proxy-server x`` from ``--proxy-server=x``. So the
        exact vector is read from the kernel: ``/proc/<pid>/cmdline`` on Linux
        and ``KERN_PROCARGS2`` on macOS. ``ps`` is only a last resort for an
        operating system that offers neither.

        A process whose arguments cannot be read yields an empty list, which
        every caller treats as a failure rather than as a match. PID reuse is
        handled by the caller, which compares the whole vector (including the
        dedicated profile path and the forced proxy) against what this run
        recorded; a recycled PID running an unrelated process cannot produce
        that vector.
        """
        if pid <= 0:
            return []
        exact = _proc_cmdline(pid) or _darwin_argv(pid)
        if exact:
            return exact
        try:
            completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
                ["ps", "-p", str(pid), "-o", "command=", "-ww"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        text = completed.stdout.strip()
        return text.split() if text else []

    def _argv_matches(self, argv: list[str]) -> bool:
        """Whether an observed argument vector is exactly this run's browser.

        Exact values, not substrings: the profile directory must be equal to
        the dedicated one, the proxy must be the recorded endpoint, and no
        argument may disable or replace the proxy.
        """
        if not argv or self.launch is None or self.profile_dir is None:
            return False
        profile = f"--user-data-dir={self.profile_dir}"
        if profile not in argv:
            return False
        if "--no-proxy-server" in argv:
            return False
        if any(
            item == "--proxy-auto-detect" or item.startswith("--proxy-pac-url")
            for item in argv
        ):
            return False
        proxies = [item for item in argv if item.startswith("--proxy-server=")]
        if len(proxies) != 1:
            return False
        for item in argv:
            if item.startswith("--user-data-dir=") and item != profile:
                return False
            if item == "--user-data-dir" or item == "--proxy-server":
                return False
            # Only the exact loopback-preserving bypass is acceptable. A prefix
            # such as `<-loopback>,*` would widen direct egress.
            if (
                item == "--proxy-bypass-list"
                or item.startswith("--proxy-bypass-list=")
            ) and item != "--proxy-bypass-list=<-loopback>":
                return False
            if item == "--host-resolver-rules":
                return False
            if item.startswith("--host-resolver-rules="):
                injected_rules = [
                    injected
                    for injected in self.launch.injected_args
                    if injected.startswith("--host-resolver-rules=")
                ]
                if item not in injected_rules:
                    return False
        backend = self.launch.network_backend or ""
        proxy_arg = proxies[0]
        if backend == "netns":
            # Inside the Linux namespace the browser talks to the relay on the
            # namespace's own loopback, on the port the launcher chose.
            if not re.match(r"^--proxy-server=http://127\.0\.0\.1:\d+$", proxy_arg):
                return False
        elif backend == "seatbelt":
            expected = f"--proxy-server={self.launch.proxy_url}"
            if proxy_arg != expected:
                return False
        else:
            return False
        return True

    def _stop_browser(self) -> None:
        """Stop the browser this run launched, if it is still the same process.

        The PID comes from the launcher's recorded identity, and the command
        line is re-checked before signalling so a recycled PID is never killed.
        """
        identity = self._read_identity()
        pid = int((identity or {}).get("pid") or self.browser_pid or 0)
        if pid <= 0 or self.profile_dir is None:
            return
        # Exact argument equality, not a substring: signalling a recycled PID
        # that merely mentions this profile path would kill an unrelated
        # process. A PID that no longer carries this run's exact vector is left
        # alone and treated as already gone.
        if not self._argv_matches(self._observed_argv(pid)):
            return
        import signal

        for sig in (signal.SIGTERM, signal.SIGKILL):
            if not _signal_process_tree(pid, sig):
                return
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if not self._observed_argv(pid):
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
            expires = datetime.fromisoformat(self.policy_expires_at.replace("Z", "+00:00"))
        except ValueError:
            # An unparseable expiry cannot be shown to be in the future, so it
            # authorizes nothing.
            return True
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        return expires <= _now()

    def _refresh_policy_binding(self) -> bool:
        """Whether the durable binding still names this session's version.

        A policy change written by another Argus process is observed here. The
        read is throttled, but every request and every tunnel wakeup consults
        the resulting flag, so an old version cannot keep authorizing traffic.
        """
        now = time.monotonic()
        if now - self._binding_checked < 0.5:
            return not self._policy_stale
        self._binding_checked = now
        binding = state.policy_binding(self.engagement_id)
        version = str((binding or {}).get("version") or "")
        if version and self.policy_version and version != self.policy_version:
            self._policy_stale = (
                "the engagement's browser policy changed; this session's "
                "authorization is no longer current"
            )
        return not self._policy_stale

    def _start_policy_watch(self) -> None:
        if self._watch_thread is not None:
            return
        self._watch_thread = threading.Thread(
            target=self._policy_watch_loop,
            name="argus-browser-policy-watch",
            daemon=True,
        )
        self._watch_thread.start()

    def _policy_watch_loop(self) -> None:
        while not self._watch_stop.wait(0.5):
            if self._revoked or self._closed:
                return
            if not self._refresh_policy_binding():
                self.revoke(self._policy_stale)
                return

    def _stop_policy_watch(self) -> None:
        self._watch_stop.set()
        thread = self._watch_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)
        self._watch_thread = None

    def _policy_gate(self) -> tuple[bool, str]:
        """Whether this session may still authorize a *new* request.

        Consulted by the proxy for every request. A closed window, a revoked
        session or a superseded policy version stops new requests at once; it
        does not wait for teardown.
        """
        if self._revoked:
            return False, "the session's authorization was revoked"
        if self._closed:
            return False, "the browser egress session is closed"
        if not self._refresh_policy_binding():
            return False, self._policy_stale
        if self._policy_expired():
            return False, (
                "the authorization window for this engagement has closed "
                f"({self.policy_expires_at})"
            )
        return True, ""

    def _live_checks(self) -> dict[str, bool]:
        """Re-derive the enforcement checks from current facts.

        The attestation taken at launch is a snapshot. The live endpoint must
        not replay it: an expired window, a revoked session, a dead proxy or a
        dead browser has to be visible to whoever re-verifies, or a stale
        answer would keep authorizing a session that no longer exists.
        """
        recorded = dict(self.attestation.checks if self.attestation else {})
        active, _why = self._policy_gate()

        identity = self._read_identity()
        browser_ok = False
        if identity is not None and self.profile_dir is not None:
            pid = int(identity.get("pid") or 0)
            observed = self._observed_argv(pid)
            browser_ok = self._argv_matches(observed) and pid == self.browser_pid

        expected_policy = policy_identity(
            self.engagement_id,
            self.mode,
            self.allowed_targets,
            self.blocked_targets,
            self.policy_expires_at,
        )
        identity_ok = bool(
            self.launch is not None
            and self.proxy is not None
            and self.launch.engagement_id == self.engagement_id
            and self.launch.run_id == self.run_id
            and self.launch.slot_id == self.slot_id
            and self.launch.proxy_instance_id == self.proxy_instance_id
            and self.launch.policy_version == expected_policy
            and self.proxy.slot_id == self.slot_id
            and self.proxy.proxy_instance_id == self.proxy_instance_id
            and self.proxy.policy_version == expected_policy
            and self.proxy.engagement_id == self.engagement_id
            and self.proxy.run_id == self.run_id
        )
        checks = dict(recorded)
        checks["identity"] = identity_ok
        checks["policy_active"] = active
        checks["proxy_alive"] = bool(
            self.proxy is not None and self.proxy.alive and not self._revoked
        )
        checks["proxy_traffic"] = bool(
            self.proxy is not None
            and self.proxy.canary_hits >= 1
            and self.proxy.requests_seen >= 1
        )
        checks["browser_started"] = bool(recorded.get("browser_started")) and browser_ok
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
        return checks

    def revoke(self, reason: str = "authorization was revoked") -> None:
        """Invalidate this slot immediately: stop the browser and its proxy.

        Revocation is not a clean end. The state record stays FAILED so a
        report can never show a revoked session as active, and no later close()
        turns it back into a clean shutdown.
        """
        if self._revoked:
            return
        self._revoked = True
        self._stop_policy_watch()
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
        """The body the live proxy returns, re-derived from current facts.

        The checks are recomputed here, not replayed from the launch snapshot,
        so an expired policy, a revoked session, a dead proxy or a dead browser
        is visible to whoever re-verifies. The ``live`` block carries the
        current observations the TypeScript side compares against the process
        table.
        """
        if self.attestation is None or self.proxy is None:
            raise BrowserEgressFailed("no attestation is available")
        payload = self.attestation.to_dict()
        live_checks = self._live_checks()
        payload["checks"] = live_checks
        observed_argv = self._observed_argv(self.browser_pid)
        payload["live"] = {
            "browser_command_line": " ".join(observed_argv),
            "browser_argv": observed_argv,
            "browser_pid": self.browser_pid,
            "requests_seen": self.proxy.requests_seen,
            "canary_hits": self.proxy.canary_hits,
            "audit_failures": self.proxy.audit_failures,
            "proxy_started": self.proxy.started,
            "policy_expires_at": self.policy_expires_at,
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
        self._stop_policy_watch()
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
        # A `{"revoke": "..."}` line invalidates authorization immediately,
        # before process teardown, so a policy change cannot leave a live
        # authorized browser behind.
        while True:
            chunk = stdin.readline()
            if not chunk:
                break
            try:
                command = json.loads(chunk)
            except ValueError:
                continue
            if isinstance(command, dict) and "revoke" in command:
                supervisor.revoke(str(command.get("revoke") or "authorization was revoked"))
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
