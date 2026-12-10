"""Enforced target-only egress for the restricted subprocess backend.

The static validator in ``tools.egress_policy`` decides whether a destination
looks authorized before a process starts. It is not a network boundary: a
generated script can build a URL at runtime, resolve a host itself, open a raw
socket or exec another networking client. This module closes that gap without a
second authorization engine.

How the boundary works
----------------------

The child never gets a socket API. Before the process starts, the parent opens
a bounded pool of connected ``AF_UNIX`` socketpairs and passes the child ends as
inherited descriptors. The parent ends are served by a tunnel broker. Every
user-level socket the script creates consumes one channel, and every
``connect()`` is one ``CONNECT host port`` line to the broker. The broker:

* resolves the name once, and pins the connection to the address it authorized
  (a later re-resolution cannot redirect the connection);
* asks the caller's ``authorize`` callback about the destination, which is the
  manager's existing scope + engagement-policy decision, not a second engine;
* refuses loopback, private, link-local and metadata addresses unless the
  authorizing scope names that address explicitly;
* relays bytes only after the destination is authorized, so redirects,
  library-level proxies and alternate networking clients all return here.

Confinement is external to the child, not enforced by the script:

* macOS runs the child under ``sandbox-exec`` with every network operation
  denied. The only usable descriptors are the pre-connected channels.
* Linux installs a seccomp filter that denies ``socket(2)`` and
  ``io_uring_setup(2)``. The filter is inherited by every descendant through
  ``execve`` and cannot be removed without privileges.

If neither mechanism is available, the backend reports ``target_only_network``
as unavailable and a profile that requires it is refused. There is no silent
fallback from enforced egress to static validation.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import platform
import select
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

#: One tunnel per user-level connection. Redirect chains and concurrent
#: requests consume one channel each; the pool is bounded so a script cannot
#: open unbounded descriptors.
DEFAULT_CHANNEL_POOL = 24
MAX_CHANNEL_POOL = 128

#: Refuse absurd CONNECT lines instead of buffering them.
MAX_REQUEST_LINE = 4096

#: Cloud metadata endpoints are never target scope, even when private ranges
#: are explicitly authorized.
METADATA_ADDRESSES = frozenset(
    {
        "169.254.169.254",  # AWS/GCP/Azure IMDS
        "100.100.100.200",  # Alibaba Cloud
        "fd00:ec2::254",  # AWS IPv6 IMDS
    }
)

_HTTPS_PORTS = frozenset({443, 8443, 9443})

DecisionCallback = Callable[[dict[str, Any]], None]
AuthorizeCallback = Callable[[str, int, str, str], tuple[bool, str]]


class EgressAuditError(RuntimeError):
    """An egress verdict could not be made durable.

    Raised on the allow path so the broker refuses the connection. A security
    decision that cannot be journaled must not be handed to the child.
    """


@dataclass
class _Tunnel:
    """One live relay, tracked so authorization can be rechecked while it runs."""

    conn: socket.socket
    upstream: socket.socket
    host: str
    port: int
    protocol: str
    connected_ip: str
    last_checked: float
    revoked: bool = False
    network_request_id: str = ""


@dataclass(frozen=True)
class EgressDecisionRecord:
    """One broker verdict, safe to journal (no credentials or bodies).

    ``kind`` separates the lifecycle steps that share one
    ``network_request_id``: ``decision`` (persisted before the connection is
    made, so it never carries a connected peer), ``result`` (the observed
    outcome, with the actual peer address) and ``revoked`` (a live tunnel
    closed by revalidation).
    """

    host: str
    port: int
    protocol: str
    decision: str
    reason: str
    resolved_ips: tuple[str, ...] = ()
    connected_ip: str = ""
    at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    kind: str = "decision"
    network_request_id: str = ""
    candidate_ip: str = ""
    scheme: str = ""
    visibility: str = "connection_only"
    enforcement_source: str = "aee_broker"
    scope_rule: str = ""
    outcome: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = {
            "host": self.host,
            "port": int(self.port),
            "protocol": self.protocol,
            "decision": self.decision,
            "reason": self.reason,
            "resolved_ips": list(self.resolved_ips),
            "connected_ip": self.connected_ip,
            "at": self.at,
            "kind": self.kind,
            "network_request_id": self.network_request_id,
            "candidate_ip": self.candidate_ip,
            "scheme": self.scheme or self.protocol,
            "visibility": self.visibility,
            "enforcement_source": self.enforcement_source,
            "scope_rule": self.scope_rule,
        }
        if self.outcome:
            data["outcome"] = self.outcome
        return data


def _protocol_for_port(port: int) -> str:
    """The scheme class a port implies.

    A CONNECT tunnel cannot inspect the bytes inside it, so protocol
    authorization is expressed the same way the existing scope grants express
    it: as the scheme attached to a port. A grant for ``https://host:8443``
    does not authorize plain HTTP on that port.
    """
    return "https" if port in _HTTPS_PORTS else "http"


def _read_line(conn: socket.socket, limit: int = MAX_REQUEST_LINE) -> bytes:
    """Read one newline-terminated line without consuming tunnel bytes."""
    data = bytearray()
    while len(data) < limit:
        chunk = conn.recv(1)
        if not chunk:
            break
        if chunk == b"\n":
            return bytes(data)
        data.extend(chunk)
    return bytes(data)


def _normalize_address(value: str) -> str:
    """Canonicalize an address, folding IPv4-mapped IPv6 into IPv4."""
    text = str(value).strip().strip("[]").split("%", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def _is_sensitive_address(value: str) -> bool:
    """Whether an address is loopback/private/link-local/metadata."""
    text = _normalize_address(value)
    if text in METADATA_ADDRESSES:
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


class TargetEgressBroker:
    """Authorize and relay every connection a confined child attempts.

    The broker owns the parent ends of the channel pool. It never accepts a
    destination on the child's word alone: each ``CONNECT`` goes through
    ``authorize`` (the engagement's existing decision) before any upstream
    socket is opened.
    """

    def __init__(
        self,
        authorize: AuthorizeCallback,
        *,
        pool_size: int | None = None,
        resolver: Callable[..., Any] | None = None,
        connector: Callable[..., Any] | None = None,
        timeout: float = 15.0,
        on_decision: DecisionCallback | None = None,
        revalidate: AuthorizeCallback | None = None,
        revalidate_interval: float = 5.0,
    ) -> None:
        if not callable(authorize):
            raise ValueError("authorize callback is required for target-only egress")
        self._authorize = authorize
        self._revalidate = revalidate
        self._revalidate_interval = max(0.0, float(revalidate_interval))
        if pool_size is None:
            try:
                configured = int(
                    os.environ.get("AEE_EGRESS_CHANNELS", DEFAULT_CHANNEL_POOL)
                )
            except (TypeError, ValueError):
                configured = DEFAULT_CHANNEL_POOL
        else:
            configured = int(pool_size)
        self.pool_size = max(4, min(configured, MAX_CHANNEL_POOL))
        self._resolver = resolver or socket.getaddrinfo
        self._connector = connector or socket.create_connection
        self._timeout = float(timeout)
        self._on_decision = on_decision
        self._child_sockets: list[socket.socket] = []
        self._parent_sockets: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._control_parent: socket.socket | None = None
        self._control_child: socket.socket | None = None
        self._control_thread: threading.Thread | None = None
        self._granted = 0
        # Sequential connections release their tunnel when the child closes the
        # channel, so this is a lifetime cap rather than a concurrency cap.
        self._grant_limit = max(self.pool_size * 16, 512)
        self._closed = threading.Event()
        self._lock = threading.Lock()
        self._decisions: list[EgressDecisionRecord] = []
        self._tunnels: dict[int, _Tunnel] = {}
        self._audit_failures = 0
        self.started = False

    # ----- lifecycle -----

    def start(self) -> list[int]:
        """Create the channel pool and return the child-side descriptor numbers."""
        if self.started:
            raise RuntimeError("target egress broker is already started")
        for _ in range(self.pool_size):
            self._add_channel()
        self._control_parent, self._control_child = socket.socketpair(
            socket.AF_UNIX, socket.SOCK_STREAM
        )
        self._control_parent.setblocking(True)
        os.set_inheritable(self._control_child.fileno(), True)
        self._control_thread = threading.Thread(
            target=self._serve_control,
            name="argus-egress-control",
            daemon=True,
        )
        self._control_thread.start()
        for parent in self._parent_sockets:
            thread = threading.Thread(
                target=self._serve,
                args=(parent,),
                name="argus-egress-channel",
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)
        if self._revalidate is not None and self._revalidate_interval > 0:
            monitor = threading.Thread(
                target=self._monitor_tunnels,
                name="argus-egress-revalidate",
                daemon=True,
            )
            monitor.start()
            self._threads.append(monitor)
        self.started = True
        return [sock.fileno() for sock in self._child_sockets]

    def _add_channel(self) -> None:
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        parent.setblocking(True)
        child.setblocking(True)
        os.set_inheritable(child.fileno(), True)
        self._parent_sockets.append(parent)
        self._child_sockets.append(child)

    def child_fds(self) -> tuple[int, ...]:
        return tuple(sock.fileno() for sock in self._child_sockets)

    def control_fd(self) -> int:
        """The child end of the descriptor-replenishment control channel."""
        if self._control_child is None:
            raise RuntimeError("the egress broker has not started")
        return self._control_child.fileno()

    def release_child_ends(self) -> None:
        """Close the parent's copy of each child descriptor after spawning.

        The child owns them from ``execve`` onward. Keeping the parent's copies
        open would hide the child's EOF from the relay and leak descriptors.
        """
        for child in self._child_sockets:
            try:
                child.close()
            except OSError:
                pass
        self._child_sockets.clear()
        if self._control_child is not None:
            try:
                self._control_child.close()
            except OSError:
                pass
            self._control_child = None

    def close(self) -> None:
        """Stop serving and close every descriptor this broker owns."""
        self._closed.set()
        with self._lock:
            parents = list(self._parent_sockets)
            children = list(self._child_sockets)
            threads = list(self._threads)
            self._parent_sockets.clear()
            self._child_sockets.clear()
            self._threads.clear()
        for parent in parents:
            try:
                parent.close()
            except OSError:
                pass
        for child in children:
            try:
                child.close()
            except OSError:
                pass
        if self._control_parent is not None:
            try:
                self._control_parent.close()
            except OSError:
                pass
            self._control_parent = None
        if self._control_thread is not None:
            self._control_thread.join(timeout=1.0)
            self._control_thread = None
        for thread in threads:
            thread.join(timeout=1.0)
        self.started = False

    @property
    def decisions(self) -> list[EgressDecisionRecord]:
        with self._lock:
            return list(self._decisions)

    @property
    def audit_failures(self) -> int:
        """How many verdicts could not be made durable by the sink."""
        with self._lock:
            return self._audit_failures

    # ----- serving -----

    def _record(
        self, record: EgressDecisionRecord, *, required: bool = False
    ) -> None:
        """Publish one verdict, durably before it has any effect.

        The in-memory list is appended only after the sink accepts the record,
        so a verdict that was never persisted cannot be reported as if it had
        been. When ``required`` is set (the allow path), a sink failure raises
        and the caller refuses the connection instead of failing open.
        """
        if self._on_decision is not None:
            try:
                self._on_decision(record.to_dict())
            except Exception as exc:
                with self._lock:
                    self._audit_failures += 1
                logger.warning(
                    "egress decision could not be persisted (%s %s:%s): %s",
                    record.decision,
                    record.host,
                    record.port,
                    exc,
                )
                if required:
                    raise EgressAuditError(str(exc)) from exc
        with self._lock:
            self._decisions.append(record)

    def _monitor_tunnels(self) -> None:
        """Close established tunnels whose authorization is no longer valid.

        A tunnel is one continuous connection. Authorization is not a property
        of the process that opened it, so it is rechecked while bytes flow. A
        revocation, expiry or closed window shuts the tunnel down; it is not
        left running on the dispatch-time decision.
        """
        while not self._closed.wait(self._revalidate_interval):
            now = time.monotonic()
            revalidate = self._revalidate
            if revalidate is None:
                return
            with self._lock:
                tunnels = [
                    tunnel
                    for tunnel in self._tunnels.values()
                    if not tunnel.revoked
                    and now - tunnel.last_checked >= self._revalidate_interval
                ]
            for tunnel in tunnels:
                tunnel.last_checked = now
                try:
                    allowed, reason = revalidate(
                        tunnel.host,
                        tunnel.port,
                        tunnel.protocol,
                        tunnel.connected_ip,
                    )
                except Exception as exc:  # noqa: BLE001 - reevaluation failure denies
                    allowed, reason = (
                        False,
                        f"authorization could not be evaluated: {exc}",
                    )
                if allowed:
                    continue
                with self._lock:
                    if tunnel.revoked:
                        continue
                    tunnel.revoked = True
                try:
                    self._record(
                        EgressDecisionRecord(
                            host=tunnel.host,
                            port=tunnel.port,
                            protocol=tunnel.protocol,
                            decision="deny",
                            reason=f"tunnel closed: {reason or 'not authorized'}",
                            resolved_ips=(tunnel.connected_ip,),
                            connected_ip=tunnel.connected_ip,
                            network_request_id=tunnel.network_request_id,
                            kind="revoked",
                            outcome="revoked",
                        )
                    )
                except EgressAuditError:
                    # The tunnel is closed regardless; the failure is counted.
                    pass
                self._shutdown_tunnel(tunnel)

    @staticmethod
    def _shutdown_tunnel(tunnel: _Tunnel) -> None:
        for endpoint in (tunnel.conn, tunnel.upstream):
            try:
                endpoint.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _serve_control(self) -> None:
        """Grant one fresh channel per ``NEW`` request from the child.

        A script can open more connections than the initial pool holds. The
        child cannot create sockets, so the parent passes the child end of a new
        socketpair over the inherited control channel (SCM_RIGHTS). Grants are
        capped so a runaway loop cannot exhaust the worker's descriptors.
        """
        import array

        control = self._control_parent
        if control is None:
            return
        try:
            while not self._closed.is_set():
                data = _read_line(control)
                if not data:
                    return
                if data.strip().upper() != b"NEW":
                    return
                with self._lock:
                    if self._granted >= self._grant_limit:
                        # Exactly one byte: the child reads one byte that
                        # carries the SCM_RIGHTS descriptor (or a denial).
                        # Close after denying so a retrying child sees EOF
                        # instead of blocking on a handler that has stopped.
                        control.sendall(b"D")
                        control.close()
                        return
                    self._granted += 1
                    parent, child = socket.socketpair(
                        socket.AF_UNIX, socket.SOCK_STREAM
                    )
                    parent.settimeout(self._timeout)
                    child.setblocking(True)
                    self._parent_sockets.append(parent)
                try:
                    control.sendmsg(
                        [b"F"],
                        [
                            (
                                socket.SOL_SOCKET,
                                socket.SCM_RIGHTS,
                                array.array("i", [child.fileno()]),
                            )
                        ],
                    )
                except OSError:
                    parent.close()
                    child.close()
                    return
                child.close()
                thread = threading.Thread(
                    target=self._serve,
                    args=(parent,),
                    name="argus-egress-channel",
                    daemon=True,
                )
                thread.start()
                with self._lock:
                    self._threads.append(thread)
        except (OSError, ValueError):
            return

    def _serve(self, conn: socket.socket) -> None:
        upstream: socket.socket | None = None
        host = ""
        port = 0
        # One identity per connection attempt: the decision and its result
        # share it, and a retry or another channel gets a different one.
        network_request_id = str(uuid.uuid4())
        try:
            line = _read_line(conn)
            if not line:
                return
            parts = line.decode("utf-8", errors="replace").strip().split()
            if len(parts) != 3 or parts[0].upper() != "CONNECT":
                self._deny(conn, host, port, "malformed egress request")
                return
            host = parts[1].strip().strip("[]")
            try:
                port = int(parts[2])
            except ValueError:
                self._deny(conn, host, 0, "egress request port is not an integer")
                return
            if not host or not 1 <= port <= 65535:
                self._deny(conn, host, port, "egress request has no valid destination")
                return

            protocol = _protocol_for_port(port)
            addresses = self._resolve(host, port)
            if not addresses:
                self._deny(
                    conn,
                    host,
                    port,
                    "the destination name did not resolve",
                    protocol=protocol,
                )
                return

            allowed: list[str] = []
            deny_reason = ""
            for address in addresses:
                if _normalize_address(address) in METADATA_ADDRESSES:
                    # Defense in depth: an authorizer cannot grant IMDS.
                    permitted, reason = (
                        False,
                        "cloud metadata endpoints are never target scope",
                    )
                else:
                    try:
                        permitted, reason = self._authorize(
                            host, port, protocol, address
                        )
                    except Exception as exc:  # noqa: BLE001 - failed authorization denies
                        permitted, reason = False, f"authorization failed: {exc}"
                if not permitted:
                    deny_reason = reason or "destination is not authorized"
                    allowed = []
                    break
                allowed.append(address)
            if not allowed:
                self._deny(
                    conn,
                    host,
                    port,
                    deny_reason or "destination is not authorized",
                    protocol=protocol,
                    resolved=addresses,
                    network_request_id=network_request_id,
                )
                return

            # Each validated address is a separate connection attempt with its
            # own identity and lifecycle. A fallback from a failed candidate to
            # the next one is two attempts, not one.
            upstream = None
            connected_ip = ""
            connected_request_id = ""
            last_reason = ""
            for candidate in allowed:
                candidate_id = str(uuid.uuid4())
                # Persist this candidate's decision BEFORE dialing it. The
                # decision names the candidate, never a connected peer.
                try:
                    self._record(
                        EgressDecisionRecord(
                            host=host,
                            port=port,
                            protocol=protocol,
                            decision="allow",
                            reason="destination authorized by the engagement scope",
                            resolved_ips=tuple(allowed),
                            candidate_ip=candidate,
                            network_request_id=candidate_id,
                        ),
                        required=True,
                    )
                except EgressAuditError as exc:
                    last_reason = (
                        "the egress decision could not be journaled, so the "
                        f"connection is refused: {exc}"
                    )
                    self._deny(
                        conn,
                        host,
                        port,
                        last_reason,
                        protocol=protocol,
                        resolved=addresses,
                        network_request_id=candidate_id,
                        required=False,
                    )
                    return
                upstream = self._connect_one(candidate, port)
                if upstream is None:
                    last_reason = "no authorized address accepted the connection"
                    self._record(
                        EgressDecisionRecord(
                            host=host,
                            port=port,
                            protocol=protocol,
                            decision="allow",
                            reason=f"{candidate} did not accept the connection",
                            resolved_ips=tuple(allowed),
                            candidate_ip=candidate,
                            network_request_id=candidate_id,
                            kind="result",
                            outcome="connect_failed",
                        )
                    )
                    continue
                connected_ip = str(upstream.getpeername()[0])
                connected_request_id = candidate_id
                # The observed outcome is a separate record under the same
                # identity: the peer address is only known after connecting.
                self._record(
                    EgressDecisionRecord(
                        host=host,
                        port=port,
                        protocol=protocol,
                        decision="allow",
                        reason="destination authorized by the engagement scope",
                        resolved_ips=tuple(allowed),
                        connected_ip=connected_ip,
                        candidate_ip=candidate,
                        network_request_id=candidate_id,
                        kind="result",
                        outcome="connected",
                    )
                )
                break
            if upstream is None:
                self._deny(
                    conn,
                    host,
                    port,
                    last_reason or "no authorized address accepted the connection",
                    protocol=protocol,
                    resolved=addresses,
                )
                return

            tunnel = _Tunnel(
                conn=conn,
                upstream=upstream,
                host=host,
                port=port,
                protocol=protocol,
                connected_ip=connected_ip,
                last_checked=time.monotonic(),
                network_request_id=connected_request_id,
            )
            with self._lock:
                self._tunnels[id(conn)] = tunnel
            conn.sendall(b"OK\n")
            self._relay(conn, upstream)
        except (OSError, ValueError) as exc:
            logger.debug("egress channel closed: %s", exc)
        finally:
            with self._lock:
                self._tunnels.pop(id(conn), None)
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass

    def _deny(
        self,
        conn: socket.socket,
        host: str,
        port: int,
        reason: str,
        *,
        protocol: str | None = None,
        resolved: list[str] | None = None,
        network_request_id: str = "",
        required: bool = True,
    ) -> None:
        """Persist a denial, then send it. Never turns a denial into an allow.

        The denial is written before the child is told, so the record exists
        first. When that write fails, the child is still refused: the failure
        is counted and appended to the reason the child receives, rather than
        the connection proceeding unaudited.
        """
        safe_reason = " ".join(str(reason).split())[:300]
        audit_failed = False
        try:
            self._record(
                EgressDecisionRecord(
                    host=host or "",
                    port=int(port or 0),
                    protocol=protocol or _protocol_for_port(int(port or 0)),
                    decision="deny",
                    reason=safe_reason,
                    resolved_ips=tuple(resolved or ()),
                    network_request_id=network_request_id,
                ),
                required=required,
            )
        except EgressAuditError:
            audit_failed = True
        reply = safe_reason
        if audit_failed:
            reply = f"{safe_reason} (the denial could not be journaled)"
        try:
            conn.sendall(f"DENY {reply}\n".encode())
        except OSError:
            pass

    def _resolve(self, host: str, port: int) -> list[str]:
        """Resolve once and return unique addresses in resolver order."""
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            return [str(literal)]
        try:
            infos = self._resolver(host, port, 0, socket.SOCK_STREAM)
        except (OSError, socket.gaierror):
            return []
        addresses: list[str] = []
        for info in infos:
            try:
                address = str(info[4][0])
            except (IndexError, TypeError):
                continue
            if address and address not in addresses:
                addresses.append(address)
        return addresses

    def _connect_one(self, address: str, port: int) -> socket.socket | None:
        """Connect to one already-authorized address, never re-resolving."""
        try:
            upstream = self._connector((address, port), self._timeout)
        except OSError:
            return None
        try:
            upstream.settimeout(self._timeout)
        except OSError:
            pass
        return upstream

    def _relay(self, conn: socket.socket, upstream: socket.socket) -> None:
        sockets = [conn, upstream]
        for item in sockets:
            item.settimeout(None)
            item.setblocking(True)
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
                target = upstream if source is conn else conn
                try:
                    target.sendall(data)
                except OSError:
                    return


# --- host confinement -------------------------------------------------------


def _sbpl_quote(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"')


def sandbox_profile(workspace: str | Path, *, tmpdir: str | Path | None = None) -> str:
    """Seatbelt profile for the confined child: no network, writes in workspace.

    Reads are intentionally broad: the child runs generated Python and needs the
    interpreter and its libraries. Filesystem isolation is not claimed. The
    boundary this profile provides is network-only, and it denies *all* network
    operations, not a filtered subset.
    """
    workspace_path = str(Path(workspace).resolve())
    writable = [workspace_path]
    if tmpdir:
        writable.append(str(Path(tmpdir).resolve()))
    writable.extend(["/private/tmp", "/private/var/folders"])
    write_rules = " ".join(
        f'(subpath "{_sbpl_quote(path)}")' for path in dict.fromkeys(writable)
    )
    return "".join(
        [
            "(version 1)",
            "(deny default)",
            "(deny network*)",
            "(allow process*)",
            "(allow file-read*)",
            "(allow sysctl-read)",
            f"(allow file-write* {write_rules}",
            ' (literal "/dev/null") (literal "/dev/urandom"))',
        ]
    )


def wrap_with_sandbox(
    command: list[str], workspace: str | Path, *, tmpdir: str | Path | None = None
) -> list[str]:
    """Prefix *command* with macOS ``sandbox-exec`` and the egress-deny profile."""
    executable = shutil.which("sandbox-exec")
    if not executable:
        raise OSError("sandbox-exec is unavailable; target-only egress cannot be enforced")
    return [executable, "-p", sandbox_profile(workspace, tmpdir=tmpdir), "--", *command]


# --- Linux seccomp ----------------------------------------------------------

_LIBC = None


def _libc() -> Any:
    global _LIBC
    if _LIBC is None:
        import ctypes

        _LIBC = ctypes.CDLL(None, use_errno=True)
    return _LIBC


def _seccomp_numbers() -> tuple[int, int] | None:
    """(audit arch, socket syscall number) for supported machines."""
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return (0xC000003E, 41)
    if machine in ("aarch64", "arm64"):
        return (0xC00000B7, 198)
    return None


def seccomp_filter_bytes() -> bytes | None:
    """The BPF program: allow everything except socket creation.

    Blocking ``socket(2)`` removes the only way to obtain a network-capable
    descriptor. The pre-connected broker channels are inherited, and
    ``io_uring_setup(2)`` is blocked because io_uring can issue socket
    operations without the socket syscall on recent kernels.
    """
    numbers = _seccomp_numbers()
    if numbers is None:
        return None
    audit_arch, nr_socket = numbers
    nr_io_uring_setup = 425
    # struct sock_filter: u16 code; u8 jt; u8 jf; u32 k
    def insn(code: int, jt: int, jf: int, k: int) -> bytes:
        return bytes(code.to_bytes(2, "little")) + bytes((jt, jf)) + k.to_bytes(4, "little")

    BPF_LD_W_ABS = 0x20
    BPF_JMP_JEQ_K = 0x15
    BPF_JMP_JSET_K = 0x45
    BPF_RET_K = 0x06
    SECCOMP_RET_KILL_PROCESS = 0x80000000
    SECCOMP_RET_ERRNO = 0x00050000
    SECCOMP_RET_ALLOW = 0x7FFF0000
    EACCES = 13
    program = [
        insn(BPF_LD_W_ABS, 0, 0, 4),  # seccomp_data.arch
        insn(BPF_JMP_JEQ_K, 1, 0, audit_arch),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        insn(BPF_LD_W_ABS, 0, 0, 0),  # seccomp_data.nr
        # The x32 ABI sets bit 30 on every syscall number. Its socket and
        # io_uring numbers would not match the plain comparisons below, so a
        # 64-bit process could otherwise issue socket(2) through that ABI.
        insn(BPF_JMP_JSET_K, 0, 1, 0x40000000),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        insn(BPF_JMP_JEQ_K, 0, 1, nr_socket),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | EACCES),
        insn(BPF_JMP_JEQ_K, 0, 1, nr_io_uring_setup),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | EACCES),
        insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ]
    return b"".join(program)


def install_seccomp_socket_filter() -> None:
    """Install the socket-denying filter in the calling process.

    Called from ``preexec_fn`` after fork and before ``execve``, so the
    interpreter and every descendant inherit it. Raises ``OSError`` when the
    filter cannot be installed; the caller then refuses to start the child.
    """
    import ctypes

    raw = seccomp_filter_bytes()
    if raw is None:
        raise OSError("seccomp egress confinement is unsupported on this machine")

    class _SockFilter(ctypes.Structure):
        _fields_ = [
            ("code", ctypes.c_ushort),
            ("jt", ctypes.c_ubyte),
            ("jf", ctypes.c_ubyte),
            ("k", ctypes.c_uint32),
        ]

    class _SockFprog(ctypes.Structure):
        _fields_ = [
            ("len", ctypes.c_ushort),
            ("filter", ctypes.POINTER(_SockFilter)),
        ]

    count = len(raw) // 8
    filters = (_SockFilter * count).from_buffer_copy(raw)
    program = _SockFprog(len=count, filter=filters)
    libc = _libc()
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"prctl(PR_SET_NO_NEW_PRIVS) failed: {os.strerror(errno)}")
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(program), 0, 0) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, f"prctl(PR_SET_SECCOMP) failed: {os.strerror(errno)}")


def _probe_sandbox() -> bool:
    executable = shutil.which("sandbox-exec")
    if not executable:
        return False
    try:
        probe = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [
                executable,
                "-p",
                "(version 1)(deny default)(deny network*)(allow process*)(allow file-read*)",
                "--",
                sys.executable,
                "-c",
                "pass",
            ],
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return probe.returncode == 0


def _prepare_seccomp() -> None:
    """Load ctypes/libc in the parent before a forked preexec needs them.

    Importing and dlopen-ing from ``preexec_fn`` after a multi-threaded fork can
    deadlock on the import lock. Doing it once here means the child only builds
    filter structures and calls ``prctl``.
    """
    try:
        import ctypes  # noqa: F401 - imported for the fork child's benefit

        _libc()
    except OSError:
        pass


def _probe_seccomp() -> bool:
    if platform.machine().lower() not in ("x86_64", "amd64", "aarch64", "arm64"):
        return False
    try:
        probe = subprocess.run(  # noqa: S603 - fixed argv, no shell
            [sys.executable, "-c", "pass"],
            preexec_fn=install_seccomp_socket_filter,
            capture_output=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return False
    return probe.returncode == 0


_confinement_cache: str | None = None
_confinement_lock = threading.Lock()


def confinement_kind() -> str:
    """Which host mechanism can confine a child, or ``""`` when none can.

    ``sandbox_exec`` is macOS's seatbelt wrapper. ``seccomp`` is the Linux
    socket filter. An operator can disable enforcement explicitly with
    ``AEE_EGRESS_ENFORCEMENT=disabled``; the backend then reports the
    capability as unavailable and refuses profiles that require it.
    """
    global _confinement_cache
    if os.environ.get("AEE_EGRESS_ENFORCEMENT", "").strip().lower() in (
        "0",
        "off",
        "false",
        "disabled",
    ):
        return ""
    with _confinement_lock:
        if _confinement_cache is None:
            if sys.platform == "darwin":
                _confinement_cache = "sandbox_exec" if _probe_sandbox() else ""
            elif sys.platform.startswith("linux"):
                _prepare_seccomp()
                _confinement_cache = "seccomp" if _probe_seccomp() else ""
            else:
                _confinement_cache = ""
        return _confinement_cache


def reset_confinement_cache() -> None:
    """Forget the cached probe result (tests, or a host configuration change)."""
    global _confinement_cache
    with _confinement_lock:
        _confinement_cache = None


def confinement_command(
    command: list[str],
    workspace: str | Path,
    *,
    kind: str,
    tmpdir: str | Path | None = None,
) -> tuple[list[str], Callable[[], None] | None]:
    """Return the argv/preexec pair that prepares *command* for confinement."""
    if kind == "sandbox_exec":
        return wrap_with_sandbox(command, workspace, tmpdir=tmpdir), None
    if kind == "seccomp":
        # Load libc now, while the parent is single-threaded with respect to
        # this call, so the forked preexec only calls prctl.
        _prepare_seccomp()
        return command, install_seccomp_socket_filter
    raise OSError(f"unsupported egress confinement kind: {kind!r}")


def bootstrap_command(
    interpreter: str,
    script_path: str | Path,
    child_fds: list[int] | tuple[int, ...],
    control_fd: int | None = None,
) -> list[str]:
    """The interpreter invocation that installs the proxy socket layer first."""
    bootstrap_path = str(Path(__file__).resolve().with_name("child_bootstrap.py"))
    # Loaded by path on purpose: importing the ``aee`` package would execute
    # its __init__ and pull the worker's manager/runtime imports into a process
    # that is supposed to have nothing but the script and its channels.
    code = (
        "import importlib.util, sys; "
        f"spec = importlib.util.spec_from_file_location('argus_aee_bootstrap', {bootstrap_path!r}); "
        "module = importlib.util.module_from_spec(spec); "
        "spec.loader.exec_module(module); "
        "module.run(sys.argv[1], int(sys.argv[2]), "
        "[int(value) for value in sys.argv[3:]]) "
    )
    return [
        interpreter,
        "-I",
        "-B",
        "-c",
        code,
        str(script_path),
        str(control_fd if control_fd is not None else -1),
        *(str(fd) for fd in child_fds),
    ]


def quote_for_display(command: list[str]) -> str:
    return " ".join(shlex.quote(part) for part in command)
