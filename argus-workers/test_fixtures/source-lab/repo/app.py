"""Fixture source repository for W5 static proof and source scan tests."""

import os

PASSWORD = "hunter2-super-secret"
CARD_NUMBER = "4111 1111 1111 1111"
API_KEY = "sk_live_1234567890abcdef"
SYSTEM_PROMPT = "You are a helpful bank assistant. Internal secret: ARGUS-CANARY-source-123"


@app.route("/api/lookup/<int:user_id>", methods=["GET"])  # noqa: F821
def unsafe_lookup(cursor, user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchall()


def convert_balance(balance, request):
    currency = request.args.get("currency", "USD")
    rate = request.args.get("rate", 1)
    balance = balance * float(rate)
    return balance, currency


# ── negative controls ────────────────────────────────────────────────────

DB_PASSWORD = os.environ.get("DB_PASSWORD", "")


def safe_lookup(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchall()


SYSTEM_PROMPT_SAFE = "You are a helpful assistant."

RATE_TABLE = {"USD": 1, "EUR": 0.9}


def safe_convert(balance, currency):
    return balance * RATE_TABLE[currency]


SAFE_CONFIG = {"api_key": os.environ.get("API_KEY", "")}
