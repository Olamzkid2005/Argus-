"""W2 fixture — governed signup, two identities, object map and BOLA/BOPLA flaws.

Planted behaviours:
  * /register accepts a signup form, ignores an extra ``role`` field (so no
    role claim is ever created), and returns a normal account.
  * /api/data/1 (owner bob) is readable and writable by any authenticated
    session (BOLA + BOPLA write flaw; sensitive field ``credit_limit``).
  * /api/data/2 (owner alice) is readable by any session but its PUT is
    denied (protected property-write control).
  * /api/data/3 (owner bob) is denied to other identities (protected object).
  * /api/data/4 (owner bob) serves unrelated public content to other
    identities (a 200 that must not count as BOLA).
  * /api/widgets/9 (owner bob) is discoverable only through /openapi.json.
"""

from __future__ import annotations

import uuid

from flask import Flask, jsonify, make_response, redirect, request, session

app = Flask(__name__)
app.secret_key = "w2-lab-secret"

_USERS: dict[str, str] = {
    "alice@test.com": "alice-pw-123",
    "bob@test.com": "bob-pw-123",
}
_CSRF_TOKENS: set[str] = set()
_OBJECTS: dict[int, dict] = {
    1: {"id": 1, "owner": "bob", "account_number": "BOB-1", "balance": 4200, "credit_limit": 500},
    2: {"id": 2, "owner": "alice", "account_number": "ALC-2", "balance": 1500, "credit_limit": 400},
    3: {"id": 3, "owner": "bob", "account_number": "BOB-3", "balance": 700, "credit_limit": 100},
    4: {"id": 4, "owner": "bob", "account_number": "BOB-4", "balance": 50, "credit_limit": 10},
}
_WIDGETS = {9: {"id": 9, "owner": "bob", "widget_name": "gear"}}


def _csrf_token() -> str:
    token = uuid.uuid4().hex
    _CSRF_TOKENS.add(token)
    return token


def _form_page(title: str, action: str, include_role: bool = False) -> str:
    role_field = '<input name="role" type="text">' if include_role else ""
    token = _csrf_token()
    return f"""<!DOCTYPE html>
<html><head><title>{title}</title></head>
<body><h1>{title}</h1>
<form method="post" action="{action}">
  <input name="_token" type="hidden" value="{token}">
  <input name="email" type="email" required>
  <input name="password" type="password" required>
  {role_field}
  <button type="submit">Submit</button>
</form></body></html>"""


@app.route("/login", methods=["GET"])
def login_page():
    resp = make_response(_form_page("Sign In", "/login"), 200)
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


@app.route("/register", methods=["GET"])
def register_page():
    resp = make_response(_form_page("Create Account", "/register", include_role=True), 200)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    return resp


@app.route("/register", methods=["POST"])
def register_handler():
    token = request.form.get("_token") or request.form.get("csrf_token")
    if token not in _CSRF_TOKENS:
        return "<h1>CSRF validation failed</h1>", 403
    email = request.form.get("email") or request.form.get("username") or ""
    password = request.form.get("password", "")
    confirm = request.form.get("password_confirm", password)
    if not email or not password or password != confirm:
        return jsonify({"error": "invalid registration"}), 422
    if email in _USERS:
        return jsonify({"error": "exists"}), 409
    # Extra fields such as role are rejected/ignored: no role claim is created.
    _USERS[email] = password
    session["user"] = email
    return jsonify({"status": "created", "email": email, "role": "user"})


@app.route("/api/me")
def api_me():
    user = session.get("user")
    if not user:
        return jsonify({"error": "unauthenticated"}), 401
    return jsonify({"email": user, "username": user.split("@", 1)[0]})


@app.route("/api/data/<int:object_id>", methods=["GET", "PUT"])
def api_data(object_id: int):
    user = session.get("user")
    if not user:
        return jsonify({"error": "unauthenticated"}), 401
    item = _OBJECTS.get(object_id)
    if item is None:
        return jsonify({"error": "not found"}), 404
    owner = item["owner"]
    caller = user.split("@", 1)[0]
    if request.method == "GET":
        if object_id == 3 and caller != owner:
            return jsonify({"error": "forbidden"}), 403
        if object_id == 4 and caller != owner:
            return jsonify({"public": "welcome page", "message": "nothing private here"})
        return jsonify(item)
    # PUT
    if object_id in (2, 3) and caller != owner:
        return jsonify({"error": "forbidden"}), 403
    payload = request.get_json(silent=True) or {}
    for key in ("credit_limit", "card_limit", "funding_limit", "balance", "exchange_rate"):
        if key in payload:
            item[key] = payload[key]
    return jsonify(item)


@app.route("/api/widgets/<int:widget_id>")
def api_widget(widget_id: int):
    user = session.get("user")
    if not user:
        return jsonify({"error": "unauthenticated"}), 401
    item = _WIDGETS.get(widget_id)
    return jsonify(item) if item else (jsonify({"error": "not found"}), 404)


@app.route("/openapi.json")
def openapi():
    return jsonify(
        {
            "openapi": "3.0.0",
            "info": {"title": "W2 lab", "version": "1"},
            "paths": {
                "/api/data/{id}": {"get": {}, "put": {}},
                "/api/widgets/9": {"get": {}},
            },
        }
    )


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port)
