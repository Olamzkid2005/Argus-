"""W4.1 session lifecycle fixture: login tokens, logout, expiry."""

from __future__ import annotations

import secrets
import time

from flask import Flask, jsonify, make_response, request

app = Flask(__name__)
_SESSIONS: dict[str, dict] = {}


def _new_session(
    email: str,
    *,
    ttl: float = 3600,
    ignore_expiry: bool = False,
    mode: str = "default",
) -> str:
    token = secrets.token_hex(16)
    now = time.time()
    _SESSIONS[token] = {
        "email": email,
        "expires_at": now + ttl if not ignore_expiry else 0,
        "ignore_expiry": ignore_expiry,
        "mode": mode,
        "ttl": ttl,
        "last_seen": now,
        "created_at": now,
        "logged_out": False,
    }
    return token


def _current():
    token = request.cookies.get("session", "")
    data = _SESSIONS.get(token)
    if not data or data.get("logged_out"):
        return None
    now = time.time()
    if not data.get("ignore_expiry"):
        mode = data.get("mode", "default")
        if mode == "idle":
            if now - data.get("last_seen", 0) > data.get("ttl", 0):
                return None
        elif mode == "absolute":
            if now - data.get("created_at", 0) > data.get("ttl", 0):
                return None
        elif now > data.get("expires_at", 0):
            return None
    data["last_seen"] = now
    return data


@app.route("/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True) or request.form
    email = str(payload.get("email") or "alice@test.com")
    ttl = float(payload.get("ttl") or 3600)
    mode = str(payload.get("mode") or "default")
    ignore_expiry = bool(payload.get("ignore_expiry"))
    token = _new_session(email, ttl=ttl, mode=mode, ignore_expiry=ignore_expiry)
    resp = make_response(jsonify({"status": "ok", "token": token}))
    resp.set_cookie("session", token, path="/")  # deliberately missing HttpOnly/Secure/SameSite
    return resp


@app.route("/login-unsafe-expiry", methods=["POST"])
def login_unsafe_expiry():
    payload = request.get_json(silent=True) or request.form
    email = str(payload.get("email") or "alice@test.com")
    token = _new_session(email, ignore_expiry=True)
    resp = make_response(jsonify({"status": "ok", "token": token}))
    resp.set_cookie("session", token, path="/")
    return resp


@app.route("/api/protected")
def protected():
    data = _current()
    if not data:
        return jsonify({"error": "unauthenticated"}), 401
    return jsonify({"user": data["email"], "secret": "protected-data-123"})


@app.route("/logout", methods=["POST"])
def logout():
    token = request.cookies.get("session", "")
    if token in _SESSIONS:
        _SESSIONS[token]["logged_out"] = True
    return jsonify({"status": "logged_out"})


@app.route("/logout-vulnerable", methods=["POST"])
def logout_vulnerable():
    # Planted flaw: reports success without invalidating the server session.
    return jsonify({"status": "logged_out"})


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port)
