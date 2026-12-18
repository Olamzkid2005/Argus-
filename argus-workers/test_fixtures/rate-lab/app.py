"""W4.7 rate-limit fixture.

POST /login has no rate limit; POST /api/transfer rate-limits after 5 calls
with HTTP 429 + Retry-After; POST /api/cards is an undocumented endpoint that
is known by the caller and accepts every request; /api/missing returns 404.
"""

from __future__ import annotations

import threading

from flask import Flask, jsonify

app = Flask(__name__)
_LOCK = threading.Lock()
_COUNTS = {"transfer": 0}


@app.route("/login", methods=["POST"])
def login():
    return jsonify({"error": "invalid credentials"}), 401


@app.route("/api/transfer", methods=["POST"])
def transfer():
    with _LOCK:
        _COUNTS["transfer"] += 1
        count = _COUNTS["transfer"]
    if count > 5:
        resp = jsonify({"error": "too many requests"})
        resp.status_code = 429
        resp.headers["Retry-After"] = "30"
        return resp
    return jsonify({"status": "accepted", "count": count})


@app.route("/api/cards", methods=["POST"])
def cards():
    return jsonify({"status": "ok"})


@app.route("/forgot-password", methods=["POST"])
def forgot_password():
    return jsonify({"status": "sent"})


@app.route("/api/missing", methods=["POST"])
def missing():
    return jsonify({"error": "not found"}), 404


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port)
