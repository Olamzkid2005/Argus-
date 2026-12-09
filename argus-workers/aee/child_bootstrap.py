"""Child-side network bootstrap for AEE target-only execution.

The confined child has no usable socket API: ``sandbox-exec`` denies every
network operation on macOS, and the Linux seccomp filter makes ``socket(2)``
fail. This module installs the only channel the child is allowed to use — the
pre-connected descriptors the backend inherited from the parent's tunnel
broker — and maps the ordinary ``socket`` API onto them.

Each ``socket.socket(AF_INET, SOCK_STREAM)`` consumes one pooled channel, and
``connect((host, port))`` sends one ``CONNECT host port`` line to the broker,
which authorizes the destination before opening it. ``getaddrinfo`` never
performs a DNS lookup here: the name is handed to the broker, which resolves it
once and pins the address it authorized.

The mapping is deliberately small. Datagram sockets, server sockets and raw
sockets are refused rather than emulated, because the broker only relays
authorized stream destinations.
"""

from __future__ import annotations

import array
import errno
import os
import runpy
import socket
import sys
import threading

_MAX_LINE = 8192
_fds: list[int] = []
_fd_lock = threading.Lock()
_control: socket.socket | None = None
_control_lock = threading.Lock()
_RealSocket = socket.socket
_installed = False


def _request_channel() -> int:
    """Ask the parent for one fresh channel over the inherited control socket."""
    control = _control
    if control is None:
        raise OSError(
            errno.EMFILE,
            "the AEE egress channel pool is exhausted and no control channel "
            "is available",
        )
    with _control_lock:
        control.sendall(b"NEW\n")
        _message, ancillary, _flags, _address = control.recvmsg(
            1, socket.CMSG_SPACE(array.array("i").itemsize)
        )
    if not ancillary:
        raise OSError(
            errno.EMFILE,
            "the AEE egress broker refused to grant another channel",
        )
    descriptor = array.array("i")
    descriptor.frombytes(ancillary[0][2][: descriptor.itemsize])
    fd = int(descriptor[0]) if descriptor else -1
    if fd < 0:
        raise OSError(errno.EMFILE, "the AEE egress broker sent an invalid channel")
    os.set_inheritable(fd, False)
    return fd


def _take_channel() -> int:
    with _fd_lock:
        if _fds:
            return _fds.pop(0)
    return _request_channel()


def _read_line(sock: socket.socket) -> bytes:
    data = bytearray()
    while len(data) < _MAX_LINE:
        chunk = sock.recv(1)
        if not chunk:
            break
        if chunk == b"\n":
            return bytes(data)
        data.extend(chunk)
    return bytes(data)


class _TargetSocket(_RealSocket):
    """A stream socket backed by one authorized tunnel channel."""

    def __init__(self, family: int = -1, type: int = -1, proto: int = -1, fileno=None):
        if fileno is not None:
            super().__init__(family, type, proto, fileno=fileno)
            return
        if type not in (-1, socket.SOCK_STREAM):
            raise OSError(
                errno.EACCES,
                "only stream sockets are available through the AEE egress broker",
            )
        super().__init__(fileno=_take_channel())
        self._argus_connected = False

    def connect(self, address) -> None:  # type: ignore[override]
        if getattr(self, "_argus_connected", False):
            raise OSError(errno.EISCONN, "the AEE egress channel is already connected")
        if not isinstance(address, tuple) or len(address) < 2:
            raise OSError(
                errno.EAFNOSUPPORT,
                "AEE egress accepts IP host/port destinations only",
            )
        host = str(address[0])
        try:
            port = int(address[1])
        except (TypeError, ValueError):
            raise OSError(errno.EINVAL, "AEE egress destination port is invalid") from None
        request = f"CONNECT {host} {port}\n".encode()
        try:
            self.sendall(request)
            response = _read_line(self)
        except OSError as exc:
            raise ConnectionRefusedError(
                errno.ECONNREFUSED,
                f"AEE egress channel failed for {host}:{port}: {exc}",
            ) from exc
        if not response.startswith(b"OK"):
            reason = response.decode("utf-8", errors="replace").strip()
            if reason.startswith("DENY "):
                reason = reason[5:]
            raise ConnectionRefusedError(
                errno.ECONNREFUSED,
                f"AEE egress denied {host}:{port}: {reason or 'not authorized'}",
            )
        self._argus_connected = True

    def connect_ex(self, address) -> int:  # type: ignore[override]
        try:
            self.connect(address)
        except OSError as exc:
            return int(exc.errno or errno.ECONNREFUSED)
        return 0

    # The channel is an AF_UNIX stream. TLS and urllib3 may set TCP options;
    # they do not apply to the local channel and must not turn into a failure
    # that hides an otherwise authorized request.
    def setsockopt(self, level, optname, value, *args):  # type: ignore[override]
        if level == socket.IPPROTO_TCP:
            return None
        return super().setsockopt(level, optname, value, *args)

    def getsockopt(self, level, optname, *args):  # type: ignore[override]
        if level == socket.IPPROTO_TCP:
            return 0
        return super().getsockopt(level, optname, *args)

    def accept(self):  # type: ignore[override]
        raise OSError(errno.EOPNOTSUPP, "listening sockets are not available in AEE")


def _deny_lookup(*_args, **_kwargs):
    raise socket.gaierror(
        socket.EAI_NONAME,
        "DNS is resolved by the Argus egress broker, not by the script",
    )


def _getaddrinfo(
    host,
    port,
    family: int = 0,
    type: int = 0,
    proto: int = 0,
    flags: int = 0,
):
    """Return a name-preserving address so the broker resolves it exactly once."""
    if host is None:
        raise socket.gaierror(socket.EAI_NONAME, "a destination name is required")
    text = host.decode("utf-8") if isinstance(host, bytes) else str(host)
    try:
        number = int(port)
    except (TypeError, ValueError):
        number = 0
    if not text or not 1 <= number <= 65535:
        raise socket.gaierror(socket.EAI_SERVICE, "a valid destination port is required")
    address_family = socket.AF_INET6 if ":" in text else socket.AF_INET
    return [(address_family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (text, number))]


def install(
    channel_fds: list[int] | tuple[int, ...], control_fd: int = -1
) -> None:
    """Install the socket mapping. Idempotent within the child process."""
    global _control, _installed
    with _fd_lock:
        _fds[:] = [int(fd) for fd in channel_fds]
    if control_fd is not None and int(control_fd) >= 0 and _control is None:
        _control = _RealSocket(fileno=int(control_fd))
    if _installed:
        return
    socket.socket = _TargetSocket  # type: ignore[assignment]
    socket.getaddrinfo = _getaddrinfo  # type: ignore[assignment]
    socket.gethostbyname = _deny_lookup  # type: ignore[assignment]
    socket.gethostbyname_ex = _deny_lookup  # type: ignore[assignment]
    socket.gethostbyaddr = _deny_lookup  # type: ignore[assignment]
    _installed = True


def run(
    script_path: str,
    control_fd: int = -1,
    channel_fds: list[int] | tuple[int, ...] = (),
) -> None:
    """Install the mapping and execute the submitted script as ``__main__``."""
    install(channel_fds, control_fd)
    sys.argv = [script_path]
    runpy.run_path(script_path, run_name="__main__")
