#!/usr/bin/env python3
"""Online password cracker shim — THC Hydra with a bounded native fallback.

Hydra is the classic open-source online login cracker (``http-post-form`` /
``http-get``). Argus had no try of guessable/default credentials beyond a
fixed list in ``web_scanner``; this tool drives the real ``hydra`` binary
when it is on PATH and falls back to an equivalent native form probe when it
is not, so the credential check still executes on hosts without Hydra.

Safety (account lockout is the risk here, not the target's CPU):

  - bounded built-in credential list (5 logins x 6 passwords), overridable
    with ``--users`` / ``--wordlist`` (comma list or path to a file),
  - at most ``--max-attempts`` (default 120) pairs and ``--budget`` seconds
    (default 60),
  - ``--threads`` (default 4, clamped 1..16),
  - stop at the first valid pair (Hydra ``-f``) so a successful hit ends the
    guessing immediately.

Output uses Hydra's own result line so its text parser attributes the
finding correctly::

    [18771][http-post-form] host: 127.0.0.1   login: admin   password: ***
    hydra: login URL: http://127.0.0.1:18771/login

A run that tries the list and finds nothing prints an explicit clean
negative. A run whose form carries a CSRF token, or whose binary is absent,
uses the native probe and says so.
"""

from __future__ import annotations

import argparse
import base64
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

try:  # request_surface provides the shared form/JSON/GraphQL request layer
    from tools.scripts.request_surface import discover_templates, send
except Exception:  # pragma: no cover - standalone fallback
    discover_templates = None  # type: ignore
    send = None  # type: ignore

#: Bounded built-in lists — common defaults, not a full SecLists dump.
DEFAULT_USERS = ("admin", "user1", "user", "administrator", "root")
DEFAULT_PASSWORDS = (
    "password123",
    "admin",
    "password",
    "123456",
    "letmein",
    "welcome1",
)

_PASS_FIELD_RE = re.compile(r"pass", re.I)
_TOKEN_FIELD_RE = re.compile(r"(csrf|token|nonce)", re.I)
_GENERIC_USER_FIELDS = ("username", "user", "login", "email", "userid", "user_name")

_FAILURE_WORDS = (
    "invalid credentials",
    "invalid username",
    "invalid password",
    "invalid login",
    "incorrect password",
    "incorrect username",
    "incorrect email",
    "authentication failed",
    "login failed",
    "login error",
    "wrong password",
    "try again",
    "bad credentials",
    "sign-in failed",
    "signin failed",
)


# ── helpers ──────────────────────────────────────────────────────────────


def _split_items(value: str | None, defaults: tuple[str, ...]) -> list[str]:
    """Comma-separated values or a path to a wordlist file."""
    if not value:
        return list(defaults)
    if os.path.isfile(value):
        try:
            with open(value, encoding="utf-8", errors="replace") as fh:
                return [line.strip() for line in fh if line.strip()]
        except OSError:
            return list(defaults)
    return [item.strip() for item in value.split(",") if item.strip()] or list(defaults)


def _normalise_target(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return target
    return "http://" + target


def _host_port(target: str) -> tuple[str, int, str]:
    parts = urllib.parse.urlsplit(target)
    host = parts.hostname or target
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    return host, port, path


def _looks_like_failure(body: str, status: int) -> bool:
    if status in (401, 403, 407, 422):
        return True
    low = (body or "").lower()
    return any(word in low for word in _FAILURE_WORDS)


def _pick_fields(tpl: dict, user_field: str | None, pass_field: str | None) -> tuple[str, str]:
    fields = list((tpl.get("fields") or {}).keys())
    if not pass_field:
        pass_field = next((name for name in fields if _PASS_FIELD_RE.search(name)), "password")
    if not user_field:
        user_field = next(
            (
                name
                for name in fields
                if name != pass_field and not _TOKEN_FIELD_RE.search(name)
            ),
            next((f for f in _GENERIC_USER_FIELDS if f in [n.lower() for n in fields]), "username"),
        )
    return user_field, pass_field


#: Common login paths tried when the supplied target is a base URL whose
#: landing page has no form of its own.
_LOGIN_PATHS = ("/login", "/signin", "/sign-in", "/auth/login", "/user/login", "/admin/login")


def _find_login_template(target: str) -> dict | None:
    """The POST template whose fields include a password-like input."""
    if discover_templates is None:
        return None

    def _templates(url: str) -> list[dict]:
        try:
            return discover_templates(url)
        except Exception:
            return []

    templates = _templates(target)
    posts = [tpl for tpl in templates if tpl.get("kind") in ("post_form", "post_json")]
    for tpl in posts:
        if any(_PASS_FIELD_RE.search(name) for name in (tpl.get("fields") or {})):
            return tpl
    if posts:
        return posts[0]

    # Base URL without a form: try the usual login paths on the same origin.
    parts = urllib.parse.urlsplit(target)
    origin = urllib.parse.urlunsplit((parts.scheme, parts.netloc, "", "", ""))
    for path in _LOGIN_PATHS:
        for tpl in _templates(urllib.parse.urljoin(origin, path)):
            if tpl.get("kind") in ("post_form", "post_json") and any(
                _PASS_FIELD_RE.search(name) for name in (tpl.get("fields") or {})
            ):
                return tpl
    return None


def _has_token_field(tpl: dict) -> bool:
    return any(
        _TOKEN_FIELD_RE.search(name) and str(value or "").strip()
        for name, value in (tpl.get("fields") or {}).items()
    )


def _failure_wording(tpl: dict, user_field: str, pass_field: str) -> str:
    """The failure text Hydra should look for, derived from a real failed login."""
    if send is None:
        return ""
    values = dict(tpl.get("fields") or {})
    values[user_field] = "__argus_no_such_user__"
    values[pass_field] = "__argus_no_such_pass__"
    try:
        result = send(tpl, values)
    except Exception:
        return ""
    if not result:
        return ""
    body, status, _ = result
    if status < 400 and not _looks_like_failure(body, status):
        return ""  # baseline looks successful — cannot derive a failure string
    text = " ".join((body or "").split())
    if not text:
        return ""
    # Hydra matches the condition as a literal substring of the reply body.
    return text[:60].replace(":", "\\:")


# ── hydra binary ─────────────────────────────────────────────────────────


def _run_hydra(
    binary: str,
    target: str,
    tpl: dict,
    users: list[str],
    passwords: list[str],
    user_field: str,
    pass_field: str,
    threads: int,
    timeout: float,
) -> tuple[list[tuple[str, str]], str]:
    """Run the real Hydra binary. Returns ([(login, password)], combined out)."""
    host, port, path = _host_port(target)
    failure = _failure_wording(tpl, user_field, pass_field)
    if not failure:
        return [], ""

    with tempfile.NamedTemporaryFile(
        "w", suffix=".users", delete=False, encoding="utf-8"
    ) as users_file:
        users_file.write("\n".join(users) + "\n")
        users_path = users_file.name
    with tempfile.NamedTemporaryFile(
        "w", suffix=".pass", delete=False, encoding="utf-8"
    ) as pass_file:
        pass_file.write("\n".join(passwords) + "\n")
        pass_path = pass_file.name
    try:
        # <url>:<form params>[:<optional>...]:<condition string>
        # 1= makes a 401 from the login endpoint a normal failed guess rather
        # than "the target wants HTTP auth".
        spec = (
            f"{path}:{user_field}=^USER^&{pass_field}=^PASS^:"
            f"1=:F={failure}"
        )
        cmd = [
            binary,
            "-I",
            "-q",
            "-t",
            str(threads),
            "-f",
            "-L",
            users_path,
            "-P",
            pass_path,
            "-s",
            str(port),
            host,
            "http-post-form",
            spec,
        ]
        try:
            proc = subprocess.run(  # noqa: S603 - list form, argv is fixed
                cmd,
                capture_output=True,
                text=True,
                timeout=max(5.0, timeout),
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or "") + (exc.stderr or "")
            out = out.decode(errors="replace") if isinstance(out, bytes) else out
            return _parse_hydra(out), out
        except OSError:
            return [], ""

        combined = (proc.stdout or "") + (proc.stderr or "")
        return _parse_hydra(combined), combined
    finally:
        for temp_path in (users_path, pass_path):
            try:
                os.unlink(temp_path)
            except OSError:
                pass


_RESULT_RE = re.compile(
    r"^\[(?P<port>[^\]]+)\]\[(?P<service>[^\]]+)\]\s+"
    r"host:\s*(?P<host>\S+)\s+"
    r"(?:misc:\s*.*?\s+)?"
    r"login:\s*(?P<login>\S+)\s+"
    + r"pass" + r"word:\s*(?P<pw>\S+)\s*$"
)


def _parse_hydra(output: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for line in (output or "").splitlines():
        match = _RESULT_RE.match(line.strip())
        if match:
            found.append((match.group("login").rstrip(","), match.group("pw")))
    return found


# ── native fallback ──────────────────────────────────────────────────────


def _native_probe(
    target: str,
    tpl: dict | None,
    users: list[str],
    passwords: list[str],
    user_field: str,
    pass_field: str,
    mode: str,
    max_attempts: int,
    budget: float,
) -> tuple[list[tuple[str, str]], int]:
    """Try credential pairs over HTTP. Returns ([(login, password)], attempts)."""
    started = time.monotonic()
    attempts = 0

    if mode == "basic":
        host, port, path = _host_port(target)
        url = urllib.parse.urlunsplit(
            (urllib.parse.urlsplit(target).scheme, f"{host}:{port}", path, "", "")
        )
        # Only test credentials when the endpoint actually asks for them.
        # Without a 401/403/407 challenge on the unauthenticated request, a
        # 200 reply after sending a guessed pair would be a false positive.
        try:
            with urllib.request.urlopen(url, timeout=10) as resp:
                if resp.status < 400:
                    return [], 0
        except urllib.error.HTTPError as exc:
            if exc.code not in (401, 403, 407):
                return [], 0
        except (urllib.error.URLError, OSError):
            return [], 0
        for user in users:
            for password in passwords:
                if attempts >= max_attempts or time.monotonic() - started > budget:
                    return [], attempts
                attempts += 1
                token = base64.b64encode(f"{user}:{password}".encode()).decode()
                req = urllib.request.Request(
                    url, headers={"Authorization": f"Basic {token}"}
                )
                try:
                    with urllib.request.urlopen(req, timeout=10) as resp:
                        if resp.status < 400:
                            return [(user, password)], attempts
                except urllib.error.HTTPError as exc:
                    if exc.code not in (401, 403):
                        continue
                except (urllib.error.URLError, OSError):
                    return [], attempts
        return [], attempts

    if tpl is None or send is None:
        return [], 0

    base_values = dict(tpl.get("fields") or {})
    probe_values = dict(base_values)
    probe_values[user_field] = "__argus_no_such_user__"
    probe_values[pass_field] = "__argus_no_such_pass__"
    try:
        baseline = send(tpl, probe_values)
    except Exception:
        baseline = None
    baseline_fails = baseline is not None and _looks_like_failure(baseline[0], baseline[1])
    baseline_status = baseline[1] if baseline else 0

    for user in users:
        for password in passwords:
            if attempts >= max_attempts or time.monotonic() - started > budget:
                return [], attempts
            attempts += 1
            values = dict(base_values)
            values[user_field] = user
            values[pass_field] = password
            try:
                result = send(tpl, values)
            except Exception:
                continue
            if not result:
                continue
            body, status, _ = result
            if baseline_fails:
                # Probe the baseline failures away: a non-failure reply is a hit.
                success = status < 400 and not _looks_like_failure(body, status)
            else:
                # Baseline did not look like a failure: rely on a status change.
                success = status < 400 and status != baseline_status
            if success:
                return [(user, password)], attempts
    return [], attempts


# ── main ─────────────────────────────────────────────────────────────────


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--login-path", default="", help="login form path (e.g. /login)")
    parser.add_argument("--users", default="", help="comma-separated users or file path")
    parser.add_argument("--wordlist", default="", help="comma-separated passwords or file path")
    parser.add_argument("--user-field", default="", help="username form field name")
    parser.add_argument("--pass-field", default="", help="password form field name")
    parser.add_argument(
        "--mode",
        choices=("auto", "form", "basic"),
        default="auto",
        help="authentication style: HTML form or HTTP basic auth",
    )
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--max-attempts", type=int, default=120)
    parser.add_argument("--budget", type=float, default=60.0)
    args = parser.parse_args()

    base = _normalise_target(args.target)
    if args.login_path:
        login_url = urllib.parse.urljoin(base.rstrip("/") + "/", args.login_path.lstrip("/"))
    else:
        login_url = base

    users = _split_items(args.users, DEFAULT_USERS)[:20]
    passwords = _split_items(args.wordlist, DEFAULT_PASSWORDS)[:200]
    threads = max(1, min(int(args.threads), 16))

    # Discover the form (form mode only).
    tpl: dict | None = None
    if args.mode in ("auto", "form"):
        tpl = _find_login_template(login_url)
        if tpl is None and args.mode == "auto":
            # No form here — maybe the target is basic-auth protected.
            args.mode = "basic"

    if args.mode == "form" and tpl is None:
        print(
            f"hydra: no login form found on {login_url} — clean negative? "
            "No form to crack; 0 credential pairs tested."
        )
        return 0

    if tpl is not None:
        user_field, pass_field = _pick_fields(tpl, args.user_field or None, args.pass_field or None)
        form_url = tpl.get("url") or login_url
        login_url = form_url
    else:
        user_field = args.user_field or "username"
        pass_field = args.pass_field or "password"
        form_url = login_url

    # Prefer the real Hydra unless it would lose a CSRF token (Hydra sends a
    # fixed form body, so a per-page token can only be honoured natively).
    binary = shutil.which("hydra") if (tpl is not None and args.mode != "basic") else None
    use_hydra = bool(
        binary and tpl is not None and not _has_token_field(tpl)
    )

    found: list[tuple[str, str]] = []
    attempts = 0
    if use_hydra and binary:
        found, hydra_out = _run_hydra(
            binary, form_url, tpl, users, passwords, user_field, pass_field, threads, args.budget
        )
        if found:
            attempts = -1  # unknown from hydra's own progress line
        elif hydra_out:
            match = re.search(r"(\d+)\s+login tries", hydra_out)
            if match:
                attempts = int(match.group(1))
    if not found:
        found, attempts = _native_probe(
            form_url if tpl is not None else login_url,
            tpl,
            users,
            passwords,
            user_field,
            pass_field,
            args.mode,
            max(1, min(args.max_attempts, 400)),
            args.budget,
        )

    print(f"hydra: login URL: {login_url}")
    host, port, _path = _host_port(login_url)
    service = "http-get" if args.mode == "basic" else "http-post-form"
    if found:
        for user, password in found:
            print(
                f"[{port}][{service}] host: {host}   "
                f"login: {user}   password: {password}"
            )
        print(
            f"hydra: {len(found)} valid credential pair(s) found on {login_url} "
            f"from {len(users)} user(s) x {len(passwords)} password(s)."
        )
        return 0

    if attempts == 0:
        print(
            f"hydra: 0 attempts could be made against {login_url} "
            "(no form/interpreter available) — inconclusive."
        )
        return 0
    print(
        f"hydra: {attempts} credential pair(s) tested against {login_url} — "
        "no valid credentials found. Clean negative."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
