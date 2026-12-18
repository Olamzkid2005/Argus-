"""W4.3 CSRF fixture with state read-back.

GET /account/settings and /account/settings-strict render the same form (with
a valid CSRF token). /account/settings-weak accepts a missing token but rejects
an invalid one; /account/settings-strict rejects both.
"""

from __future__ import annotations

import secrets

from flask import Flask, jsonify, request

app = Flask(__name__)
_TOKENS: set[str] = set()
_STATE = {"display_name": "initial"}


def _token() -> str:
    value = secrets.token_hex(12)
    _TOKENS.add(value)
    return value


def _form(action: str) -> str:
    token = _token()
    return f"""<!DOCTYPE html><html><body>
<h1>Settings</h1>
<form method="post" action="{action}">
  <input name="_token" type="hidden" value="{token}">
  <input name="display_name" type="text">
  <button type="submit">Save</button>
</form></body></html>"""


@app.route("/account/settings")
def settings_page():
    return _form("/account/settings-weak")


@app.route("/account/settings-strict")
def settings_strict_page():
    return _form("/account/settings-strict")


@app.route("/account/settings-weak", methods=["POST"])
def settings_weak():
    token = request.form.get("_token")
    if token is not None and token not in _TOKENS:
        return jsonify({"error": "invalid token"}), 403
    # Planted flaw: a missing token is accepted.
    _STATE["display_name"] = request.form.get("display_name", "")
    return jsonify({"status": "saved", "display_name": _STATE["display_name"]})


@app.route("/account/settings-strict", methods=["POST"])
def settings_strict():
    token = request.form.get("_token")
    if token not in _TOKENS:
        return jsonify({"error": "csrf token required"}), 403
    _STATE["display_name"] = request.form.get("display_name", "")
    return jsonify({"status": "saved", "display_name": _STATE["display_name"]})


@app.route("/api/account/settings-weak", methods=["POST"])
def api_settings_weak():
    token = request.headers.get("X-CSRF-Token")
    if token is not None and token not in _TOKENS:
        return jsonify({"error": "invalid token"}), 403
    payload = request.get_json(silent=True) or {}
    _STATE["display_name"] = str(payload.get("display_name", ""))
    return jsonify({"status": "saved", "display_name": _STATE["display_name"]})


@app.route("/api/account/settings-strict", methods=["POST"])
def api_settings_strict():
    token = request.headers.get("X-CSRF-Token")
    if token not in _TOKENS:
        return jsonify({"error": "csrf token required"}), 403
    payload = request.get_json(silent=True) or {}
    _STATE["display_name"] = str(payload.get("display_name", ""))
    return jsonify({"status": "saved", "display_name": _STATE["display_name"]})


@app.route("/openapi.json")
def openapi():
    return jsonify(
        {
            "openapi": "3.0.0",
            "info": {"title": "CSRF lab", "version": "1"},
            "paths": {
                "/api/account/settings-weak": {"post": {}},
                "/api/account/settings-strict": {"post": {}},
            },
        }
    )


@app.route("/account/state")
def state():
    return jsonify(_STATE)


@app.route("/account/reset", methods=["POST"])
def reset():
    _STATE["display_name"] = "initial"
    return jsonify({"status": "reset"})


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port)
