"""W3 fixture — banking lab with state read-back and planted business-flow flaws.

State read-backs:
  GET /api/account/<name>              -> {"name": name, "balance": n}
  GET /api/transfers                   -> {"count": n, "last": {...}}
  GET /api/transactions                -> {"owner": "bob", "transactions": [...]}
  GET /api/virtual-cards/<id>          -> card with balance/limits/number
  GET /api/v1/payments                 -> {"count": n, "card": {"number", "cvv"}}
  GET /api/v1/payments/<id>            -> payment object with owner
  GET /api/bill-payments/latest        -> {"reference": ..., "count": n}
  GET /api/bill-payments/history       -> {"owner": "bob", "payments": [...]}
  GET /api/v1/forgot-password/status   -> {"leaked": bool, "pin_length": n}
  GET /api/cart                        -> {"total": n, "items": [...]}

Planted flaws:
  POST /api/transfer             accepts negative/zero/huge amounts and mutates balances.
  POST /api/transfer-race        concurrent duplicates both credit.
  POST /api/virtual-cards        accepts mass-assigned balance/funding/limit fields and
                                 issues predictable card numbers.
  POST /api/virtual-cards/<id>/fund trusts client currency/exchange rate and double-credits
                                 concurrent funding.
  POST /api/virtual-cards/<id>/limit accepts limit updates.
  POST /api/bill-payments        accepts invalid amounts and predictable references.
  POST /api/v1/payments          accepts over-limit and replayed merchant payments; stores
                                 raw card/CVV.
  GET  /api/bill-payments/history, /api/transactions, /api/v1/payments/1 expose the other
       identity's data.
  POST /api/v1/forgot-password   leaks a 3-digit PIN.
  POST /api/cart/items           accepts negative, zero and excessive quantities.

Safe controls:
  POST /api/transfer-strict rejects amount <= 0 with 422 and no state change.
  POST /api/transfer-noop returns 200 but never changes state.
"""

from __future__ import annotations

import threading

from flask import Flask, jsonify, request

app = Flask(__name__)
_LOCK = threading.Lock()
_RACE_BARRIER = threading.Barrier(2, timeout=3)


def _default_card(card_id: int) -> dict:
    return {
        "id": card_id,
        "owner": "alice",
        "name": f"seed-{card_id}",
        "balance": 0,
        "credit_limit": 100,
        "funding_limit": 100,
        "card_number": f"unissued-{card_id}",
        "currency": "NGN",
        "cvv": "000",
    }


def _initial_state() -> dict:
    return {
        "accounts": {"alice": 1000, "bob": 500},
        "transfers": [],
        "cards": {1: _default_card(1), 2: _default_card(2)},
        "next_card_id": 1,
        "bills": [],
        "bill_reference": 0,
        "payments": [
            {
                "id": 1,
                "owner": "alice",
                "merchant_id": "1",
                "amount": 100,
                "reference": "seed-ref",
                "card": {"number": "4111111111111111", "cvv": "123"},
            }
        ],
        "payments_count": 0,
        "forgot": {"leaked": False, "pin": ""},
        "cart": {"items": [], "total": 0},
    }


_STATE = _initial_state()


@app.route("/api/account/<name>")
def account(name: str):
    if name not in _STATE["accounts"]:
        return jsonify({"error": "not found"}), 404
    return jsonify({"name": name, "balance": _STATE["accounts"][name]})


@app.route("/api/transfers")
def transfers():
    with _LOCK:
        return jsonify(
            {
                "count": len(_STATE["transfers"]),
                "last": _STATE["transfers"][-1] if _STATE["transfers"] else {},
            }
        )


@app.route("/api/transactions")
def transactions():
    # Cross-account history flaw: alice receives bob's history.
    return jsonify({"owner": "bob", "transactions": _STATE["transfers"][-10:]})


def _apply_transfer(payload: dict, *, allow_invalid: bool) -> tuple[int, dict]:
    frm = payload.get("from", "alice")
    to = payload.get("to", "bob")
    amount = payload.get("amount")
    if not isinstance(amount, (int, float)):
        return 422, {"error": "amount required"}
    if not allow_invalid and (
        amount <= 0 or to not in _STATE["accounts"] or amount > _STATE["accounts"].get(frm, 0)
    ):
        return 422, {"error": "rejected"}
    with _LOCK:
        _STATE["accounts"][frm] = _STATE["accounts"].get(frm, 0) - amount
        if to in _STATE["accounts"]:
            _STATE["accounts"][to] = _STATE["accounts"].get(to, 0) + amount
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
    amount = payload.get("amount", 100)
    with _LOCK:
        _STATE["accounts"]["alice"] += amount
        _STATE["transfers"].append(
            {"from": "alice", "to": "bob", "amount": amount, "duplicate": True}
        )
    return jsonify({"status": "accepted", "amount": amount})


# ── Virtual cards ───────────────────────────────────────────────────────


@app.route("/api/virtual-cards", methods=["POST"])
def create_card():
    payload = request.get_json(silent=True) or {}
    with _LOCK:
        card_id = _STATE["next_card_id"]
        _STATE["next_card_id"] = 2 if card_id == 1 else 1
        card = _default_card(card_id)
        card["name"] = str(payload.get("name") or card["name"])
        # Mass assignment flaw: accept limit/balance fields from the client.
        for key in ("balance", "credit_limit", "funding_limit", "exchange_rate", "currency"):
            if key in payload:
                card[key] = payload[key]
        # Predictable card number flaw.
        card["card_number"] = f"400000000000000{card_id}"
        _STATE["cards"][card_id] = card
        return jsonify(card)


@app.route("/api/virtual-cards/<int:card_id>", methods=["GET", "POST"])
def card_detail(card_id: int):
    if card_id not in _STATE["cards"]:
        return jsonify({"error": "not found"}), 404
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        with _LOCK:
            for key in ("name", "balance", "credit_limit", "funding_limit", "currency"):
                if key in payload:
                    _STATE["cards"][card_id][key] = payload[key]
    return jsonify(_STATE["cards"][card_id])


@app.route("/api/virtual-cards/<int:card_id>/fund", methods=["POST"])
def card_fund(card_id: int):
    if card_id not in _STATE["cards"]:
        return jsonify({"error": "not found"}), 404
    payload = request.get_json(silent=True) or {}
    amount = payload.get("amount", 0)
    rate = payload.get("exchange_rate", 1)
    try:
        amount = float(amount)
        rate = float(rate)
    except (TypeError, ValueError):
        return jsonify({"error": "invalid amount"}), 422
    with _LOCK:
        # Client-controlled exchange rate flaw and concurrent double-credit.
        _STATE["cards"][card_id]["balance"] = (
            _STATE["cards"][card_id].get("balance", 0) + amount * rate
        )
    return jsonify(_STATE["cards"][card_id])


@app.route("/api/virtual-cards/<int:card_id>/limit", methods=["POST"])
def card_limit(card_id: int):
    if card_id not in _STATE["cards"]:
        return jsonify({"error": "not found"}), 404
    payload = request.get_json(silent=True) or {}
    with _LOCK:
        if "credit_limit" in payload:
            _STATE["cards"][card_id]["credit_limit"] = payload["credit_limit"]
    return jsonify(_STATE["cards"][card_id])


# ── Bill payments ───────────────────────────────────────────────────────


@app.route("/api/bill-payments", methods=["POST"])
def bill_payment():
    payload = request.get_json(silent=True) or {}
    amount = payload.get("amount", 0)
    if not isinstance(amount, (int, float)):
        return jsonify({"error": "amount required"}), 422
    with _LOCK:
        _STATE["accounts"]["alice"] = _STATE["accounts"]["alice"] - amount
        _STATE["bill_reference"] += 1
        reference = f"BILL-REF-{_STATE['bill_reference']:03d}"
        _STATE["bills"].append(
            {
                "owner": "alice",
                "biller_id": payload.get("biller_id", "1"),
                "amount": amount,
                "reference": reference,
            }
        )
    return jsonify({"status": "accepted", "reference": reference})


@app.route("/api/bill-payments/latest")
def bill_latest():
    reference = (
        _STATE["bills"][-1]["reference"]
        if _STATE["bills"]
        else f"BILL-REF-{_STATE['bill_reference']:03d}"
    )
    return jsonify({"reference": reference, "count": len(_STATE["bills"])})


@app.route("/api/bill-payments/history")
def bill_history():
    return jsonify({"owner": "bob", "payments": _STATE["bills"][-10:]})


# ── Merchant payments ───────────────────────────────────────────────────


@app.route("/api/v1/payments", methods=["GET", "POST"])
def merchant_payments():
    if request.method == "GET":
        return jsonify(
            {
                "count": len(_STATE["payments"]),
                "payments": _STATE["payments"][-10:],
                "card": {"number": "4111111111111111", "cvv": "123"},
            }
        )
    payload = request.get_json(silent=True) or {}
    amount = payload.get("amount", 0)
    with _LOCK:
        _STATE["accounts"]["alice"] = _STATE["accounts"]["alice"] - (
            amount if isinstance(amount, (int, float)) else 0
        )
        _STATE["payments_count"] += 1
        payment = {
            "id": 100 + _STATE["payments_count"],
            "owner": "alice",
            "merchant_id": str(payload.get("merchant_id", "1")),
            "amount": amount,
            "reference": payload.get("reference", f"pay-{_STATE['payments_count']}"),
            "card": {"number": "4111111111111111", "cvv": "123"},
        }
        _STATE["payments"].append(payment)
    return jsonify(payment)


@app.route("/api/v1/payments/<int:payment_id>")
def merchant_payment_detail(payment_id: int):
    for payment in _STATE["payments"]:
        if payment["id"] == payment_id:
            return jsonify(payment)
    return jsonify({"error": "not found"}), 404


# ── Cart / ecommerce ───────────────────────────────────────────────────


@app.route("/api/cart", methods=["GET"])
def cart():
    with _LOCK:
        return jsonify(
            {
                "total": _STATE["cart"]["total"],
                "items": list(_STATE["cart"]["items"]),
            }
        )


@app.route("/api/cart/items", methods=["POST"])
def cart_add_item():
    payload = request.get_json(silent=True) or {}
    product_id = str(payload.get("product_id") or "")
    quantity = payload.get("quantity", 0)
    if isinstance(quantity, bool) or not isinstance(quantity, (int, float)):
        return jsonify({"error": "quantity required"}), 422
    with _LOCK:
        # Planted flaw: negative/zero/excessive quantities are accepted and
        # directly change the cart total.
        total = int(_STATE["cart"]["total"]) + int(quantity) * 100
        _STATE["cart"]["total"] = total
        _STATE["cart"]["items"].append(
            {"product_id": product_id, "quantity": quantity}
        )
        return jsonify(
            {"status": "accepted", "product_id": product_id, "total": total}
        )


# ── Password reset ──────────────────────────────────────────────────────


@app.route("/api/v1/forgot-password", methods=["POST"])
def forgot_password():
    with _LOCK:
        _STATE["forgot"] = {"leaked": True, "pin": "123"}
    return jsonify({"status": "sent", "pin": _STATE["forgot"]["pin"]})


@app.route("/api/v1/forgot-password/status")
def forgot_password_status():
    return jsonify(
        {
            "leaked": _STATE["forgot"]["leaked"],
            "pin_length": len(_STATE["forgot"]["pin"]),
        }
    )


@app.route("/api/reset", methods=["POST"])
def reset_state():
    global _STATE
    with _LOCK:
        _STATE = _initial_state()
    return jsonify({"status": "reset"})


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port, threaded=True)
