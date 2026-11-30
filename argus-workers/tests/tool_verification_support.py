"""Shared helpers for Generated Tool Verification.

Two concerns live here so individual verifiers stay small:

* :class:`HttpProbe` — the CSRF/form/session mechanics every form-based
  verifier needs (login, register, session checks).
* :func:`fixture_url` — starts a controlled fixture app once per test session
  and returns its base URL.
* :func:`parser_for` / :func:`parse_tool_output` — the real parser the
  pipeline uses for a tool's output, so "verification" ends in the finding
  the product would actually emit.
"""

from __future__ import annotations

import atexit
import logging
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import Any

import requests

from tests.test_generated_tool_verification import WORKER_ROOT

logger = logging.getLogger(__name__)

FIXTURE_ROOT = WORKER_ROOT / "test_fixtures"
CSRF_RE = re.compile(
    r'name="(?P<name>_token|csrf_token|csrfmiddlewaretoken)"\s+'
    r'(?:type="hidden"\s+)?value="(?P<value>[^"]+)"'
)


# ── HTTP probe ──────────────────────────────────────────────────────────


class HttpProbe:
    """Cookie-preserving HTTP client with form/CSRF helpers."""

    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()

    def url(self, path: str) -> str:
        return f"{self.base_url}/{path.lstrip('/')}"

    def get(self, path: str, **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        return self.session.get(self.url(path), **kwargs)

    def post(self, path: str, data: dict[str, Any], **kwargs: Any) -> requests.Response:
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", True)
        return self.session.post(self.url(path), data=data, **kwargs)

    def csrf_token(self, path: str) -> str | None:
        """Fetch ``path`` and return its CSRF token, if the form has one."""
        resp = self.get(path)
        match = CSRF_RE.search(resp.text)
        return match.group("value") if match else None

    def form_fields(self, path: str) -> dict[str, str]:
        """Return ``{input name: type}`` for every input on ``path``."""
        resp = self.get(path)
        fields: dict[str, str] = {}
        for tag in re.findall(r"<input[^>]*>", resp.text, re.I):
            name = re.search(r'name="([^"]+)"', tag)
            if not name:
                continue
            type_ = re.search(r'type="([^"]+)"', tag)
            fields[name.group(1)] = type_.group(1) if type_ else "text"
        return fields

    def submit(self, path: str, values: dict[str, Any]) -> requests.Response:
        """Submit ``values`` to ``path``, adding the page's CSRF token."""
        data = dict(values)
        token = self.csrf_token(path)
        if token:
            data.setdefault("_token", token)
        return self.post(path, data)

    def session_cookie_names(self) -> list[str]:
        return [c.name for c in self.session.cookies]


# ── Fixture apps ────────────────────────────────────────────────────────

_FIXTURES: dict[str, str] = {}
_PROCS: list[subprocess.Popen[str]] = []


def _health_ok(url: str, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/health", timeout=2) as resp:
                if resp.status == 200:
                    return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    return False


def _stop_all() -> None:
    for proc in _PROCS:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


atexit.register(_stop_all)


def _drain(stream) -> None:
    """Consume a fixture's output forever so it can never block on a full pipe.

    The Flask dev server logs one line per request to stderr. With
    ``subprocess.PIPE`` and nobody reading, the ~64 KiB OS buffer fills after a
    few hundred requests and the fixture blocks inside ``write()`` — every later
    request then hangs until the client's socket timeout, which is exactly how
    tools late in the session started failing with 90s timeouts against a
    fixture that had been healthy for the first 90% of the run.
    """
    try:
        for _ in stream:
            pass
    except Exception:
        pass


def fixture_url(name: str) -> str:
    """Start (once per session) and return a fixture app's base URL."""
    if name in _FIXTURES:
        return _FIXTURES[name]

    fixture_dir = FIXTURE_ROOT / name
    app = fixture_dir / "app.py"
    if not app.exists():
        raise RuntimeError(f"Fixture '{name}' not found at {app}")

    proc = subprocess.Popen(
        [sys.executable, "app.py", "0"],
        cwd=str(fixture_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    _PROCS.append(proc)

    url: str | None = None
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline and url is None:
        if proc.poll() is not None:
            _, stderr = proc.communicate()
            raise RuntimeError(f"Fixture '{name}' exited early:\n{stderr}")
        line = proc.stderr.readline() if proc.stderr else ""
        match = re.search(r"https?://(\S+)", line)
        if match:
            url = f"http://{match.group(1).rstrip('/')}"
        else:
            time.sleep(0.05)

    if url:
        # Start draining now: the URL is known, so nothing else needs the text.
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                threading.Thread(target=_drain, args=(stream,), daemon=True).start()

    if not url or not _health_ok(url):
        raise RuntimeError(f"Fixture '{name}' did not become healthy")
    _FIXTURES[name] = url
    logger.info("Fixture '%s' running at %s", name, url)
    return url


# ── Parser integration ──────────────────────────────────────────────────


def parser_for(tool_name: str):
    """Return an instance of the pipeline parser for a tool, or None.

    The parser package registers each parser by its module name, and tool names
    map onto module names by normalising ``-`` to ``_`` (``npm-audit`` →
    ``npm_audit``), so no separate tool→class table is needed.
    """
    from parsers import parsers as parser_package

    registry = parser_package._parser_registry
    parser_cls = registry.get(tool_name.replace("-", "_"))
    return parser_cls() if parser_cls is not None else None


def parse_tool_output(tool_name: str, raw_output: str) -> list[dict] | None:
    """Parse raw tool output with the product parser; None if there is none."""
    parser = parser_for(tool_name)
    if parser is None:
        return None
    try:
        return parser.parse(raw_output)
    except Exception as exc:
        # A parser that raises on this output did not produce a finding; the
        # caller can still fall back to the structured records in the output.
        logger.warning("%s parser raised on this output: %s", tool_name, exc)
        return None


# ── Evidence shape ──────────────────────────────────────────────────────


def finding_shape_problems(findings: list[dict]) -> list[str]:
    """Problems with parsed findings that make them unusable downstream."""
    problems: list[str] = []
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            problems.append(f"finding {index} is not a dict")
            continue
        for key in ("type", "severity", "endpoint"):
            if not finding.get(key):
                problems.append(f"finding {index} missing '{key}'")
    return problems


def command_output(result) -> str:
    """Combined stdout/stderr of a CompletedProcess."""
    if result is None:
        return ""
    return f"{result.stdout or ''}\n{result.stderr or ''}".strip()


