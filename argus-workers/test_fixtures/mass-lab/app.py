"""W4.6 mass-assignment fixture.

POST /api/cards creates/updates a card for the X-User identity and accepts
sensitive limit/balance fields while ignoring unknown fields. GET /api/cards/1
reads it back. POST /register accepts is_admin/role fields; GET /api/users/<email>
reads the user back. State is isolated per identity.
"""

from __future__ import annotations

from flask import Flask, jsonify, request

app = Flask(__name__)
_CARDS: dict[str, dict] = {}
_USERS: dict[str, dict] = {}
_ALLOWED_CARD = ("name",)
_SENSITIVE_CARD = ("credit_limit", "card_limit", "funding_limit", "balance", "exchange_rate")


@app.route("/api/cards", methods=["POST"])
def cards_create():
    user = request.headers.get("X-User", "alice")
    payload = request.get_json(silent=True) or {}
    card = _CARDS.setdefault(user, {"id": 1, "name": "default", "owner": user, "credit_limit": 100})
    for key in _ALLOWED_CARD + _SENSITIVE_CARD:
        if key in payload:
            card[key] = payload[key]
    return jsonify(card)


@app.route("/api/cards/1")
def cards_get():
    user = request.headers.get("X-User", "alice")
    card = _CARDS.get(user)
    if not card:
        return jsonify({"error": "not found"}), 404
    return jsonify(card)


@app.route("/api/cards/reset", methods=["POST"])
def cards_reset():
    _CARDS.clear()
    _USERS.clear()
    return jsonify({"status": "reset"})


@app.route("/register", methods=["POST"])
def register():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email") or "new@example.test")
    user = {"email": email, "role": "user", "is_admin": False}
    if "is_admin" in payload:
        user["is_admin"] = bool(payload["is_admin"])
    if "role" in payload:
        user["role"] = payload["role"]
    # Unknown extra fields (e.g. nickname) are ignored.
    _USERS[email] = user
    return jsonify(user)


@app.route("/api/users/<path:email>")
def user_get(email: str):
    user = _USERS.get(email)
    return jsonify(user) if user else (jsonify({"error": "not found"}), 404)


@app.route("/openapi.json")
def openapi():
    return jsonify(
        {
            "openapi": "3.0.0",
            "info": {"title": "Mass lab", "version": "1"},
            "paths": {"/api/cards": {"post": {}}},
            "components": {
                "schemas": {
                    "Card": {
                        "properties": {
                            "name": {"type": "string"},
                            "credit_limit": {"type": "integer"},
                        }
                    }
                }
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
