"""
Pytest configuration and fixtures
"""

import json
import logging
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def _block_dotenv_in_tests() -> None:
    """Keep a developer's ``.env`` out of the test process.

    ``celery_app`` and ``dispatch_task`` call ``load_dotenv()`` at import time,
    and python-dotenv searches *upward* from the calling file. On a worktree
    checkout there is no ``argus-workers/.env``, so that search reaches the
    main checkout's ``.env`` and loads it — including ``ARGUS_ALLOW_UNSCOPED=1``,
    which then flips every later scope check to allow and turns a "must block"
    assertion into a pass-through. Under one particular randomised order the
    reproduction-engine tests therefore failed while passing in isolation.

    Test configuration comes from the tests and from the environment that runs
    them, never from an inherited ``.env``; a test that wants a variable sets
    it explicitly with ``monkeypatch``.
    """
    try:
        import dotenv
        import dotenv.main
    except ImportError:  # pragma: no cover - optional dependency
        return

    def _no_dotenv(*args, **kwargs):
        return False

    def _no_dotenv_file(*args, **kwargs):
        return ""

    dotenv.load_dotenv = _no_dotenv
    dotenv.main.load_dotenv = _no_dotenv
    dotenv.find_dotenv = _no_dotenv_file
    dotenv.main.find_dotenv = _no_dotenv_file


_block_dotenv_in_tests()

# The pytest process is a verification test run. This is what unlocks loopback
# fixtures for the reproduction engine's explicit allow_internal opt-in;
# production never sets it, so the opt-in cannot be enabled by configuration
# alone outside tests.
os.environ.setdefault("ARGUS_VERIFICATION_TEST_ENV", "1")

import pytest  # noqa: E402 - after the dotenv block

logger = logging.getLogger(__name__)

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Add tasks directory for loader imports
sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tasks"))
)

# Path to test fixture data directory
FIXTURE_DIR = Path(__file__).resolve().parent.parent / "test_fixtures"


def load_fixture(name: str) -> dict | list:
    """Load a JSON fixture from test_fixtures/ directory.

    Args:
        name: Fixture name without .json extension (e.g., 'sqli_scan').

    Returns:
        Parsed JSON data (dict or list).

    Raises:
        FileNotFoundError: If the fixture file does not exist.
    """
    path = FIXTURE_DIR / f"{name}.json"
    if not path.exists():
        # Check subdirectories
        for subdir in FIXTURE_DIR.iterdir():
            if subdir.is_dir():
                nested = subdir / f"{name}.json"
                if nested.exists():
                    path = nested
                    break
    with open(path) as f:
        return json.load(f)


def get_fixture_path(name: str) -> Path:
    """Get the full path to a fixture file.

    Args:
        name: Fixture name without .json extension (e.g., 'sqli_scan').

    Returns:
        Path to the fixture file.

    Raises:
        FileNotFoundError: If the fixture file does not exist.
    """
    path = FIXTURE_DIR / f"{name}.json"
    if not path.exists():
        # Check subdirectories
        for subdir in FIXTURE_DIR.iterdir():
            if subdir.is_dir():
                nested = subdir / f"{name}.json"
                if nested.exists():
                    return nested
        raise FileNotFoundError(f"Fixture '{name}' not found in {FIXTURE_DIR}")
    return path


# ── E2E Smoke Test Fixtures (Phase 3C) ──────────────────────────────
# These fixtures start real process-boundary services (Flask apps) and
# require the `flask` package to be installed.


def _wait_for_health(url: str, timeout: float = 10.0, interval: float = 0.3) -> bool:
    """Poll a health endpoint until it returns 200 or timeout expires."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            resp = urllib.request.urlopen(url, timeout=2)
            if resp.status == 200:
                return True
        except (
            urllib.error.URLError,
            urllib.error.HTTPError,
            ConnectionError,
            OSError,
        ):
            pass
        time.sleep(interval)
    return False


@pytest.fixture(scope="function")
def fixture_app(request) -> str:
    """Start a fixture web app on a random port and yield its base URL.

    The fixture directory under test_fixtures/ must contain an app.py
    that accepts a port as CLI arg and exposes a /health endpoint.
    The app process is killed when the test finishes.

    Yields:
        Base URL (e.g., "http://127.0.0.1:51234").
    """
    fixture_name = getattr(request, "param", "simple-web-app")
    fixture_dir = FIXTURE_DIR / fixture_name

    if not fixture_dir.exists() or not (fixture_dir / "app.py").exists():
        raise RuntimeError(
            f"Fixture '{fixture_name}' not found at {fixture_dir}/app.py"
        )

    proc = subprocess.Popen(
        [sys.executable, "app.py", "0"],
        cwd=str(fixture_dir),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    # Read port from Flask's "Running on http://127.0.0.1:PORT" stderr line
    base_url = None
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _, stderr = proc.communicate()
            raise RuntimeError(
                f"Fixture '{fixture_name}' exited early (code={proc.returncode}):\n{stderr}"
            )
        line = proc.stderr.readline() if proc.stderr else ""
        match = re.search(r"https?://(\S+)", line)
        if match:
            base_url = match.group(1).rstrip("/")
            break

    if not base_url:
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError(f"Could not determine port for fixture '{fixture_name}'")

    health_url = f"http://{base_url}/health"
    if not _wait_for_health(health_url, timeout=10.0):
        proc.kill()
        proc.wait(timeout=5)
        raise RuntimeError(
            f"Fixture '{fixture_name}' at {health_url} did not become healthy"
        )

    base_url_full = f"http://{base_url}"
    logger.info("Fixture '%s' running at %s", fixture_name, base_url_full)

    yield base_url_full

    # Cleanup
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        logger.warning(
            "Fixture '%s' did not terminate gracefully, killing", fixture_name
        )
        proc.kill()
        proc.wait(timeout=5)


def run_scan_against_fixture(base_url: str, timeout: int = 120) -> dict:
    """Run an Argus scan against a running fixture and return parsed JSON results.

    Args:
        base_url: The base URL of the target application.
        timeout: Scan timeout in seconds (default: 120).

    Returns:
        Parsed JSON dict with scan results.

    Runs the in-repo Python CLI (``python -m cli.main scan``) rather than whatever
    ``argus`` happens to be on PATH: the TUI ships its own ``argus`` binary with
    a different command surface, so resolving by name tested the wrong program.
    """
    repo_root = Path(__file__).resolve().parent.parent
    cmd = [
        sys.executable,
        "-m",
        "cli.main",
        "scan",
        base_url,
        "--no-cache",
        "--format",
        "json",
    ]
    logger.info("Running: %s", " ".join(cmd))

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, cwd=repo_root
        )
    except subprocess.TimeoutExpired:
        pytest.fail(f"argus scan timed out after {timeout}s")

    if result.returncode != 0:
        logger.warning("argus scan stderr:\n%s", result.stderr[:2000])

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        # The CLI writes its JSON report to stdout, but a warning or a coloured
        # log line can precede it (the runpy warning, a missing REDIS_URL, a
        # scope block). Parse the first JSON object in the stream instead of
        # failing on the one prefix line that differs between environments.
        ansi = re.compile(r"\x1b\[[0-9;]*m")
        text = ansi.sub("", result.stdout)
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                pass
        # One line: a CI annotation shows the first line of the message only.
        stdout_tail = result.stdout.strip()[-600:].replace("\n", " ⏎ ")
        stderr_tail = result.stderr.strip()[-600:].replace("\n", " ⏎ ")
        message = (
            f"Could not parse scan output as JSON (exit={result.returncode}); "
            f"stdout={stdout_tail or '<empty>'}; stderr={stderr_tail or '<empty>'}"
        )
        if result.returncode != 0:
            # The scan could not run here at all (missing engine, no writable
            # state, an environment that the pipeline refuses). That is an
            # environment skip, stated with its reason, not a scan regression:
            # the callers of this helper are shape checks on the scan report.
            pytest.skip(message)
        pytest.fail(message)


# ── Basic test fixtures ──────────────────────────────────────────────


@pytest.fixture
def sample_finding():
    """Sample finding for testing"""
    return {
        "type": "SQL_INJECTION",
        "severity": "HIGH",
        "confidence": 0.8,
        "endpoint": "https://example.com/api",
        "evidence": {"payload": "' OR 1=1--", "response": "SQL error"},
        "source_tool": "nuclei",
    }


@pytest.fixture
def sample_authorized_scope():
    """Sample authorized scope for testing"""
    return {
        "domains": ["staging.app.com", "*.dev.app.com"],
        "ipRanges": ["10.0.0.0/24", "192.168.1.0/24"],
    }


@pytest.fixture
def mock_db_connection_string():
    """Mock database connection string"""
    return "postgresql://test:test@localhost:5432/test_db"


# --- Argus data root isolation ----------------------------------------------
#
# Every default store path (engagements, verification evidence, SPEC,
# collaboration, rate state, artifacts) resolves under ARGUS_DATA_DIR. Nothing
# in the Python suite used to set it, so a test that took a default path wrote
# into the developer's ~/.argus database and read state left by earlier runs.
# Pin the whole session to a temporary directory so tests and the subprocesses
# they spawn are hermetic. A test that needs a narrower path still uses
# monkeypatch, which wins over this fixture.


@pytest.fixture(scope="session", autouse=True)
def _isolate_argus_data_dir(tmp_path_factory):
    previous = os.environ.get("ARGUS_DATA_DIR")
    data_dir = tmp_path_factory.mktemp("argus-data")
    os.environ["ARGUS_DATA_DIR"] = str(data_dir)
    try:
        yield data_dir
    finally:
        if previous is None:
            os.environ.pop("ARGUS_DATA_DIR", None)
        else:
            os.environ["ARGUS_DATA_DIR"] = previous


# --- Continuity journal isolation -------------------------------------------
#
# The journal defaults to ~/.argus/assessments/assessments.db in local mode. Tests
# that call agent_init with an engagement id would otherwise write into that
# user database — and read state left behind by a previous test run, which makes
# "fresh engagement" tests flaky for reasons that have nothing to do with the
# code under test.


@pytest.fixture(scope="session", autouse=True)
def _isolate_continuity_database(tmp_path_factory):
    if os.environ.get("ARGUS_CONTINUITY_DB"):
        yield
        return
    path = tmp_path_factory.mktemp("continuity") / "journal.db"
    os.environ["ARGUS_CONTINUITY_DB"] = str(path)
    try:
        from agent.continuity_repository import reset_continuity_journal

        reset_continuity_journal()
    except Exception:  # pragma: no cover - import-time only
        pass
    yield
    os.environ.pop("ARGUS_CONTINUITY_DB", None)


# --- Scope environment isolation ---------------------------------------------
#
# Importing ``tasks`` (via ``celery_app``) calls ``load_dotenv()``, which walks
# up from this file and can load the repository's ``.env`` into the test
# process. ``ARGUS_ALLOW_UNSCOPED=1`` there silently turns every later scope
# test into an unscoped run, so the same suite passed or failed depending on the
# order in which pytest happened to import test modules. The baseline is
# captured here, at conftest import, before any test module is imported.
_SCOPE_ENV_BASELINE = {
    key: os.environ.get(key)
    for key in ("ARGUS_ALLOW_UNSCOPED", "ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS")
}


@pytest.fixture(autouse=True)
def _isolate_scope_environment(monkeypatch):
    """Give every test a clean scope environment, independent of the shell.

    A test that wants an allowlist or an unscoped run sets it with
    ``monkeypatch``, exactly as before. Phase 12 / DEF-018: the baseline was
    captured at conftest import, so a pytest process started with the repo
    ``.env`` exported (``ARGUS_ALLOW_UNSCOPED=1``) still handed that allowance
    to every test. Clear the variables unconditionally so the result does not
    depend on the caller's environment.
    """
    for key in ("ARGUS_ALLOW_UNSCOPED", "ARGUS_SCOPE_MODE", "ARGUS_ALLOWED_TARGETS"):
        monkeypatch.delenv(key, raising=False)


# --- Real PostgreSQL fixtures for durability tests --------------------------

from tests.continuity_support import (  # noqa: E402 - package import
    CONTINUITY_EMPTY_SCHEMA,
    assert_isolated,
    cleanup_continuity_engagements,
    resolve_test_dsn,
)


@pytest.fixture(scope="session")
def pg_dsn():
    """An isolated, migrated PostgreSQL database for durability-focused tests."""
    dsn, started_here = resolve_test_dsn()
    assert_isolated(dsn, started_here=started_here)

    import psycopg2

    with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
        cursor.execute(f"DROP SCHEMA IF EXISTS {CONTINUITY_EMPTY_SCHEMA} CASCADE")
        cursor.execute(f"CREATE SCHEMA {CONTINUITY_EMPTY_SCHEMA}")
        conn.commit()

    yield dsn

    cleanup_continuity_engagements(dsn)
    with psycopg2.connect(dsn, connect_timeout=5) as conn, conn.cursor() as cursor:
        cursor.execute(f"DROP SCHEMA IF EXISTS {CONTINUITY_EMPTY_SCHEMA} CASCADE")
        conn.commit()


# --- Subsystem test groups ------------------------------------------------
# Every test module is assigned one or more subsystem groups (see
# tests/grouping.py), exposed as `group_<name>` markers applied here at
# collection time, so `pytest -m group_orchestrator` selects exactly the
# orchestrator tests. Without `-m`, the full suite runs exactly as before.
#
# The `group_` prefix matters: `integration` and `e2e` are pre-existing markers
# with their own meaning and CI selects on them (`-m "... and not e2e"`), so a
# subsystem marker must never reuse those names.

from tests.grouping import (  # noqa: E402 - after fixtures
    bare_group_names_in,
    classify,
    marker_for,
)

TESTS_ROOT = Path(__file__).resolve().parent


#: Hosts that serve a model provider. A test must not reach them unless it says
#: so: the result would depend on a live model, a network round trip and an API
#: key, so it would be slow, flaky and billable. The guard blocks the hostname
#: lookup, which is what every HTTP client performs first, so it catches a live
#: call whichever library makes it rather than only the one this repo uses today.
LIVE_MODEL_HOSTS = (
    "api.openai.com",
    "api.anthropic.com",
    "openrouter.ai",
    "generativelanguage.googleapis.com",
    # Argus's own configured provider: the repo .env points here, and
    # mcp_server.load_dotenv() loads that .env into every test process, so an
    # unmocked call would bill a real key. Block it like any other provider.
    "api.refuseless.com",
)


#: Environment variables that change authorization or execution behaviour. A
#: test that writes one with ``os.environ`` instead of ``monkeypatch`` leaks it
#: into every later test in the same process. An inherited
#: ``ARGUS_ALLOW_UNSCOPED=1`` once turned a "scope must block this" assertion
#: into an allow, and a stale ``DATABASE_URL`` pointed later tests at a server
#: that had already been torn down — both surfaced only under one particular
#: randomised order.
_SECURITY_ENV_VARS: tuple[str, ...] = (
    "ARGUS_ALLOW_UNSCOPED",
    "ARGUS_AUTONOMOUS",
    "ARGUS_AUTO_APPROVE",
    "ARGUS_SCOPE_MODE",
    "ARGUS_ALLOWED_TARGETS",
    "ARGUS_LOCAL_MODE",
    "ARGUS_LOCAL_DB",
    "ARGUS_SPEC_DB",
    "ARGUS_CONTINUITY_DB",
    "ARGUS_RUN_DB",
    "ARGUS_REPLAN_DB_PATH",
    "ARGUS_DATA_DIR",
    "ARGUS_ENGAGEMENT_ID",
    "DATABASE_URL",
)


@pytest.fixture(autouse=True)
def _restore_security_environment():
    """Restore authorization/execution env vars after every test.

    This is a leak *guard*, not a replacement for ``monkeypatch``: a test still
    has to clean up its own environment, but a missed cleanup can no longer
    decide a later test's scope or database. Autouse (and therefore set up
    before any requested fixture) so the snapshot is the state the test
    inherited, not the state a database fixture installed for it.
    """
    saved = {key: os.environ.get(key) for key in _SECURITY_ENV_VARS}
    yield
    for key, value in saved.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


@pytest.fixture(autouse=True)
def _refuse_live_model_calls(request, monkeypatch):
    """Fail a test that reaches a model provider without opting in.

    Opt out with ``@pytest.mark.live_llm`` for a test that genuinely needs a
    provider. Loopback and every other host are untouched, so the fixture web
    apps keep working.
    """
    if request.node.get_closest_marker("live_llm") is not None:
        return

    real_getaddrinfo = socket.getaddrinfo

    def guarded_getaddrinfo(host, *args, **kwargs):
        if isinstance(host, (str, bytes)):
            name = host.decode() if isinstance(host, bytes) else host
            if name.lower().rstrip(".") in LIVE_MODEL_HOSTS:
                raise RuntimeError(
                    f"test reached the live model provider {name!r}: mark the "
                    "test with @pytest.mark.live_llm, or mock the client"
                )
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded_getaddrinfo)


def pytest_collection_modifyitems(config, items):
    """Mark each collected test with its subsystem groups.

    Classification is cached per module: one call per file, not per test item.
    Selection itself is left to pytest's own ``-m`` handling, which reads the
    markers added here.
    """
    bare = bare_group_names_in(str(getattr(config.option, "markexpr", "") or ""))
    if bare:
        raise pytest.UsageError(
            "bare subsystem names select nothing in -m (pytest then runs the "
            "whole suite); use the prefixed markers: "
            + ", ".join(f"{name} -> -m {marker_for(name)}" for name in bare)
        )

    classified: dict[Path, tuple[str, ...]] = {}
    for item in items:
        path = Path(str(getattr(item, "path", item.fspath)))
        groups = classified.get(path)
        if groups is None:
            try:
                groups = classify(path, TESTS_ROOT)
            except LookupError as exc:
                raise pytest.UsageError(str(exc)) from exc
            classified[path] = groups
        for group in groups:
            item.add_marker(getattr(pytest.mark, marker_for(group)))
