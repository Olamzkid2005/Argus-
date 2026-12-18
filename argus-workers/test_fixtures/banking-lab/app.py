"""W3 fixture — banking lab with state read-back and planted business-flow flaws.

State:
  GET /api/account/<name>         -> {"name": name, "balance": n}
  GET /api/transfers               -> {"count": n, "last": {...}}
  GET /api/v1/forgot-password/status -> {"leaked": bool, "pin_length": n}

Planted flaws:
  POST /api/transfer      accepts negative/zero/huge amounts and mutates balances.
  POST /api/transfer-race two concurrent requests both credit from a barrier.
  POST /api/v1/forgot-password sets leaked=True and returns a 3-digit PIN.

Safe controls:
  POST /api/transfer-strict rejects amount <= 0 with 422 and no state change.
  POST /api/transfer-noop returns 200 but never changes state.
"""

from __future__ import annotations

import threading

from flask import Flask, jsonify, request

app = Flask(__name__)
_LOCK = threading.Lock()
_STATE = {
    "alice": 1000,
    "bob": 500,
    "transfers": [],
}
_RESET = {"leaked": False, "pin": ""}
_RACE_BARRIER = threading.Barrier(2, timeout=3)


@app.route("/api/account/<name>")
def account(name: str):
    if name not in ("alice", "bob"):
        return jsonify({"error": "not found"}), 404
    return jsonify({"name": name, "balance": _STATE[name]})


@app.route("/api/transfers")
def transfers():
    with _LOCK:
        return jsonify({"count": len(_STATE["transfers"]), "last": _STATE["transfers"][-1] if _STATE["transfers"] else {}})


def _apply_transfer(payload: dict, *, allow_invalid: bool) -> tuple[int, dict]:
    frm = payload.get("from", "alice")
    to = payload.get("to", "bob")
    amount = payload.get("amount")
    if not isinstance(amount, (int, float)):
        return 422, {"error": "amount required"}
    if not allow_invalid and (amount <= 0 or to not in _STATE or amount > _STATE.get(frm, 0)):
        return 422, {"error": "rejected"}
    with _LOCK:
        _STATE[frm] = _STATE.get(frm, 0) - amount
        _STATE[to] = _STATE.get(to, 0) + amount
        _STATE["transfers"].append({"from": frm, "to": to, "amount": amount})
    return 200, {"status": "accepted", "from": frm, "to": to, "amount": amount}


@app.route("/api/transfer", methods=["POST"])
def transfer():
    return jsonify(_apply_transfer(request.get_json(silent=True) or {}, allow_invalid=True)[1])


@app.route("/api/transfer-strict", methods=["POST"])
def transfer_strict():
    status, body = _apply_transfer(request.get_json(silent=True) or {}, allow_invalid=False)
    return jsonify(body), status


@app.route("/api/transfer-noop", methods=["POST"])
def transfer_noop():
    return jsonify({"status": "ok", "message": "nothing changed"})


@app.route("/api/transfer-race", methods=["POST"])
def transfer_race():
    payload = request.get_json(silent=True) or {}
    try:
        _RACE_BARRIER.wait()
    except Exception:
        pass
    # Both concurrent requests credit: duplicate payout flaw.
    amount = payload.get("amount", 100)
    with _LOCK:
        _STATE["alice"] += amount
        _STATE["transfers"].append({"from": "alice", "to": "bob", "amount": amount, "duplicate": True})
    return jsonify({"status": "accepted", "amount": amount})


@app.route("/api/v1/forgot-password", methods=["POST"])
def forgot_password():
    _RESET["leaked"] = True
    _RESET["pin"] = "123"
    return jsonify({"status": "sent", "pin": _RESET["pin"]})


@app.route("/api/v1/forgot-password/status")
def forgot_password_status():
    return jsonify({"leaked": _RESET["leaked"], "pin_length": len(_RESET["pin"])})


@app.route("/api/reset", methods=["POST"])
def reset_state():
    _STATE["alice"] = 1000
    _STATE["bob"] = 500
    _STATE["transfers"] = []
    _RESET.update({"leaked": False, "pin": ""})
    return jsonify({"status": "reset"})


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port, threaded=True)
