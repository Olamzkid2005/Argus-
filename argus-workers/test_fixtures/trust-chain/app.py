"""Trust-chain fixture — two identities, one protected API, one planted BOLA.

Small app used by the W1.4 trust-chain integration test: it has an HTML login
form with CSRF, an authenticated identity endpoint, and two object endpoints.
``GET /api/data/1`` is owned by Bob but served to any logged-in session, so a
scan as Alice must produce an object-level-authorization finding; the scan
finding is then attached to one engagement and its proof submitted to the
Python verification ledger.

Endpoints:
  GET  /health          — liveness probe
  GET  /login           — login form (CSRF token)
  POST /login           — session login
  GET  /api/me          — current identity
  GET  /api/data/<id>   — object; id 1 belongs to bob, id 2 to alice
"""

from __future__ import annotations

import uuid

from flask import Flask, jsonify, make_response, redirect, request, session

app = Flask(__name__)
app.secret_key = "trust-chain-fixture-secret"

_USERS: dict[str, str] = {
    "alice@test.com": "alice-pw-123",
    "bob@test.com": "bob-pw-123",
}

_USERS_BY_NAME: dict[str, str] = {
    "alice": "alice@test.com",
    "bob": "bob@test.com",
}

_CSRF_TOKENS: set[str] = set()

_OBJECTS: dict[int, dict] = {
    1: {"id": 1, "owner": "bob", "account_number": "BOX-1001", "balance": 4200},
    2: {"id": 2, "owner": "alice", "account_number": "ALC-2002", "balance": 1500},
}


def _csrf_token() -> str:
    token = uuid.uuid4().hex
    _CSRF_TOKENS.add(token)
    return token


@app.route("/login", methods=["GET"])
def login_page():
    token = _csrf_token()
    html_content = f"""<!DOCTYPE html>
<html><head><title>Sign In</title></head>
<body>
  <h1>Sign In</h1>
  <form method="post" action="/login">
    <input name="_token" type="hidden" value="{token}">
    <input name="email" type="email" required>
    <input name="password" type="password" required>
    <button type="submit">Sign In</button>
  </form>
</body></html>"""
    resp = make_response(html_content, 200)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    return resp


@app.route("/login", methods=["POST"])
def login_handler():
    token = request.form.get("_token") or request.form.get("csrf_token")
    if token not in _CSRF_TOKENS:
        return "<h1>CSRF validation failed</h1>", 403
    email = request.form.get("email") or request.form.get("username") or ""
    password = request.form.get("password", "")
    if _USERS.get(email) == password:
        session["user"] = email
        return redirect("/api/me")
    return "<h1>Invalid credentials</h1>", 401


@app.route("/health")
def health():
    return "ok"


@app.route("/api/me")
def api_me():
    user = session.get("user")
    if not user:
        return jsonify({"error": "unauthenticated"}), 401
    return jsonify({"email": user, "username": user.split("@", 1)[0]})


@app.route("/api/data/<int:object_id>")
def api_data(object_id: int):
    user = session.get("user")
    if not user:
        return jsonify({"error": "unauthenticated"}), 401
    item = _OBJECTS.get(object_id)
    if item is None:
        return jsonify({"error": "not found"}), 404
    # Planted vulnerability: any authenticated session receives any object.
    return jsonify(item)


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port)
