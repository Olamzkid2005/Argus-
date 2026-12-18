"""W5.2 fixture repo + API: payment controller authorization weakness."""

from flask import Flask, jsonify

app = Flask(__name__)
_PAYMENTS = {
    42: {"id": 42, "owner": "alice", "amount": 900, "currency": "USD"},
}


@app.route("/api/payments/<int:payment_id>", methods=["GET"])
def get_payment(payment_id: int):
    payment = _PAYMENTS.get(payment_id)
    if not payment:
        return jsonify({"error": "not found"}), 404
    return jsonify(payment)


@app.route("/admin/export", methods=["GET"])
def admin_export():
    return jsonify({"export": "all"})


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port)
