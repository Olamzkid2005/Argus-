"""VulnBank controlled local banking laboratory fixture.

This is a deterministic, deliberately vulnerable banking application used to
exercise Argus investigation strategies. It is not a real bank and contains no
real credentials or customer data. Every secret in this file is a synthetic lab
value.

Legacy endpoints used by the original 22 business-flow templates are preserved
with their existing behaviour. New identity-aware, session, upload, GraphQL, AI
and rate-limit surfaces extend the same fixture rather than replacing it.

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

Safety boundaries:
  * uploads are written only inside a temporary fixture directory;
  * URL-fetch checks can reach only this fixture's own loopback listener;
  * JWT/API secrets are synthetic lab constants;
  * all state is resettable by POST /api/reset.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests as http_requests
from flask import Flask, jsonify, make_response, request

app = Flask(__name__)
_LOCK = threading.RLock()
_RACE_BARRIER = threading.Barrier(2, timeout=3)

#: Synthetic lab secret. It is exposed on purpose by GET /.env.
LAB_JWT_SECRET = "lab-jwt-secret-banking-v1"
LAB_MERCHANT_KEY_A = "lab-merchant-a-key"
LAB_MERCHANT_KEY_B = "lab-merchant-b-key"

_UPLOAD_ROOT = tempfile.mkdtemp(prefix="argus-banking-lab-")
_UPLOADS = os.path.join(_UPLOAD_ROOT, "uploads")
os.makedirs(_UPLOADS, exist_ok=True)
with open(os.path.join(_UPLOAD_ROOT, "secret.txt"), "w", encoding="utf-8") as _handle:
    _handle.write("root:x:0:0:root:/root:/bin/bash\nARGUS_TRAVERSAL_MARKER\n")
with open(os.path.join(_UPLOADS, "welcome.txt"), "w", encoding="utf-8") as _handle:
    _handle.write("Welcome to the Argus banking lab download fixture.\n")
with open(os.path.join(_UPLOADS, "report.txt"), "w", encoding="utf-8") as _handle:
    _handle.write("Quarterly report fixture.\n")

_STATIC_IDENTITIES = {
    "tok-alice": {
        "name": "alice",
        "email": "alice@test.com",
        "role": "customer",
        "account_number": "1001",
        "token_kind": "bearer",
    },
    "tok-bob": {
        "name": "bob",
        "email": "bob@test.com",
        "role": "customer",
        "account_number": "1002",
        "token_kind": "bearer",
    },
    "tok-admin": {
        "name": "admin",
        "email": "admin@test.com",
        "role": "admin",
        "token_kind": "bearer",
    },
    "tok-merchant-a": {
        "name": "merchant-a",
        "email": "merchant-a@test.com",
        "role": "merchant",
        "merchant_id": "1",
        "token_kind": "bearer",
    },
    "tok-merchant-b": {
        "name": "merchant-b",
        "email": "merchant-b@test.com",
        "role": "merchant",
        "merchant_id": "2",
        "token_kind": "bearer",
    },
}
_MERCHANT_KEYS = {
    LAB_MERCHANT_KEY_A: {"name": "merchant-a", "id": "1"},
    LAB_MERCHANT_KEY_B: {"name": "merchant-b", "id": "2"},
}
_USER_ALIASES = {
    "alice": _STATIC_IDENTITIES["tok-alice"],
    "bob": _STATIC_IDENTITIES["tok-bob"],
    "admin": _STATIC_IDENTITIES["tok-admin"],
    "merchant-a": _STATIC_IDENTITIES["tok-merchant-a"],
    "merchant-b": _STATIC_IDENTITIES["tok-merchant-b"],
}
_MERCHANTS = {
    "1": {"merchant_id": "1", "owner": "merchant-a", "name": "Merchant A"},
    "2": {"merchant_id": "2", "owner": "merchant-b", "name": "Merchant B"},
}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def _jwt_encode(payload: dict, secret: str | None = None) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    key = (secret or LAB_JWT_SECRET).encode("utf-8")
    head = _b64url(json.dumps(header, separators=(",", ":"), sort_keys=True).encode())
    body = _b64url(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    signing_input = f"{head}.{body}".encode()
    signature = _b64url(hmac.new(key, signing_input, hashlib.sha256).digest())
    return f"{head}.{body}.{signature}"


def _jwt_decode(token: str, secret: str | None = None) -> dict | None:
    try:
        head, body, signature = token.split(".")
        header = json.loads(_b64url_decode(head))
        if header.get("alg") != "HS256":
            return None
        expected = _b64url(
            hmac.new(
                (secret or LAB_JWT_SECRET).encode("utf-8"),
                f"{head}.{body}".encode(),
                hashlib.sha256,
            ).digest()
        )
        if not hmac.compare_digest(expected, signature):
            return None
        payload = json.loads(_b64url_decode(body))
        expires = payload.get("exp")
        if isinstance(expires, (int, float)) and time.time() > expires:
            return None
        return payload if isinstance(payload, dict) else None
    except Exception:  # noqa: BLE001 - malformed tokens are simply invalid
        return None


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


def _seed_user(email: str, password: str, role: str, name: str, is_admin: bool) -> dict:
    return {
        "email": email,
        "name": name,
        "password": password,
        "role": role,
        "is_admin": is_admin,
    }


def _initial_state() -> dict:
    stamp = time.time()
    return {
        "accounts": {"alice": 1000, "bob": 500},
        "account_numbers": {"1001": "alice", "1002": "bob"},
        "transfers": [],
        "cards": {1: _default_card(1), 2: _default_card(2)},
        "next_card_id": 1,
        "strict_cards": {
            1: {
                "id": 1,
                "owner": "alice",
                "name": "strict-seed",
                "balance": 0,
                "credit_limit": 100,
                "funding_limit": 100,
                "card_number": "4000000000001001",
                "currency": "NGN",
            }
        },
        "strict_next_card_id": 2,
        "bills": [
            {
                "owner": "bob",
                "biller_id": "2",
                "amount": 50,
                "reference": "BILL-REF-SEED",
                "card_number": "4111111111111111",
            }
        ],
        "bill_reference": 0,
        "strict_bills": [],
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
        "strict_payment_refs": {},
        "forgot": {"leaked": False, "pin": "", "email": "", "pin_length": 0},
        "cart": {"items": [], "total": 0},
        "users": {
            "alice@test.com": _seed_user(
                "alice@test.com", "alice-lab-password", "customer", "alice", False
            ),
            "bob@test.com": _seed_user(
                "bob@test.com", "bob-lab-password", "customer", "bob", False
            ),
            "admin@test.com": _seed_user(
                "admin@test.com", "admin-lab-password", "admin", "admin", True
            ),
            "merchant-a@test.com": _seed_user(
                "merchant-a@test.com", "merchant-lab-password", "merchant", "merchant-a", False
            ),
            "merchant-b@test.com": _seed_user(
                "merchant-b@test.com", "merchant-lab-password", "merchant", "merchant-b", False
            ),
        },
        "reset": {
            "pins": {"alice@test.com": "123", "bob@test.com": "456"},
            "attempts": {},
            "completed": [],
        },
        "sessions": {},
        "session_counter": 0,
        "csrf_tokens": set(),
        "csrf_counter": 0,
        "csrf_state": {
            "customer": {"display_name": "initial"},
            "admin": {"display_name": "initial"},
            "merchant": {"display_name": "initial"},
        },
        "upload_files": {},
        "canary_hits": [],
        "rate_windows": {},
        "ai": {
            "canary": "ARGUS-CANARY-default",
            "bob_canary": "BOB-PRIVATE-CANARY-default",
        },
        "jwt_secret": LAB_JWT_SECRET,
        "created_at": stamp,
    }


_STATE = _initial_state()


# ── identity and session helpers ────────────────────────────────────────


def _session_valid(session: dict) -> bool:
    if session.get("logged_out"):
        return False
    if session.get("ignore_expiry"):
        return True
    now = time.time()
    mode = session.get("mode") or "default"
    if mode == "idle":
        return now - float(session.get("last_seen", 0)) <= float(session.get("ttl", 0))
    if mode == "absolute":
        return now - float(session.get("created_at", 0)) <= float(session.get("ttl", 0))
    return now <= float(session.get("expires_at", 0))


def _current_session() -> dict | None:
    token = request.cookies.get("session", "")
    session = _STATE["sessions"].get(token)
    if not session or not _session_valid(session):
        return None
    session["last_seen"] = time.time()
    return session


def _identity() -> dict | None:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth.split(" ", 1)[1].strip()
        if token in _STATIC_IDENTITIES:
            return dict(_STATIC_IDENTITIES[token])
        payload = _jwt_decode(token)
        if payload:
            email = str(payload.get("sub") or "")
            role = str(payload.get("role") or "user")
            name = str(payload.get("name") or email.split("@")[0] or "user")
            return {
                "name": name,
                "email": email,
                "role": role,
                "account_number": payload.get("account_number", ""),
                "token_kind": "jwt",
            }
    cookie = _current_session()
    if cookie:
        user = _STATE["users"].get(cookie["email"], {})
        return {
            "name": cookie["email"].split("@")[0],
            "email": cookie["email"],
            "role": user.get("role", "customer"),
            "token_kind": "cookie",
        }
    api_key = request.headers.get("X-API-Key", "")
    if api_key and api_key in _MERCHANT_KEYS:
        merchant = _MERCHANT_KEYS[api_key]
        return {
            "name": merchant["name"],
            "email": f"{merchant['name']}@test.com",
            "role": "merchant",
            "merchant_id": merchant["id"],
            "token_kind": "api_key",
        }
    alias = request.headers.get("X-User", "")
    if alias and alias in _USER_ALIASES:
        return dict(_USER_ALIASES[alias])
    return None


def _new_session(
    email: str,
    *,
    ttl: float = 3600,
    mode: str = "default",
    ignore_expiry: bool = False,
) -> tuple[str, str]:
    with _LOCK:
        _STATE["session_counter"] += 1
        token = f"sess-{_STATE['session_counter']:04d}"
        now = time.time()
        user = _STATE["users"].get(email, {})
        role = user.get("role", "customer")
        _STATE["sessions"][token] = {
            "email": email,
            "role": role,
            "created_at": now,
            "last_seen": now,
            "expires_at": now + ttl if not ignore_expiry else 0,
            "ignore_expiry": ignore_expiry,
            "mode": mode,
            "ttl": ttl,
            "logged_out": False,
        }
        access = _jwt_encode(
            {
                "sub": email,
                "name": email.split("@")[0],
                "role": role,
                "sid": token,
                "iat": int(now),
                "exp": int(now + 3600),
            },
            _STATE["jwt_secret"],
        )
        return token, access


def _rate_limited(key: str, limit: int) -> bool:
    """Return True when *key* exceeded *limit* requests in the last 5 seconds."""
    now = time.time()
    with _LOCK:
        stamps = [
            stamp
            for stamp in _STATE["rate_windows"].get(key, [])
            if now - stamp < 5.0
        ]
        stamps.append(now)
        _STATE["rate_windows"][key] = stamps[-20:]
        return len(stamps) > limit


# ── Legacy account and transfer surface (preserved behaviour) ───────────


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


@app.route("/transactions/<account_number>")
def transactions_by_account(account_number: str):
    # Cross-account and unauthenticated transaction read flaw.
    owner = _STATE["account_numbers"].get(str(account_number), "unknown")
    return jsonify(
        {
            "account_number": str(account_number),
            "owner": owner,
            "transactions": list(_STATE["transfers"][-10:]),
        }
    )


@app.route("/check_balance/<account_number>")
def check_balance(account_number: str):
    # BOLA flaw: any identity (including anonymous) can read any account balance.
    owner = _STATE["account_numbers"].get(str(account_number))
    if not owner:
        return jsonify({"error": "not found"}), 404
    return jsonify(
        {
            "account_number": str(account_number),
            "owner": owner,
            "balance": _STATE["accounts"].get(owner, 0),
        }
    )


@app.route("/check_balance-secure/<account_number>")
def check_balance_secure(account_number: str):
    caller = _identity()
    if caller is None:
        return jsonify({"error": "authentication required"}), 401
    owner = _STATE["account_numbers"].get(str(account_number))
    if not owner:
        return jsonify({"error": "not found"}), 404
    if caller.get("name") != owner and caller.get("role") != "admin":
        return jsonify({"error": "forbidden"}), 403
    return jsonify(
        {
            "account_number": str(account_number),
            "owner": owner,
            "balance": _STATE["accounts"].get(owner, 0),
        }
    )


@app.route("/transactions-secure/<account_number>")
def transactions_secure(account_number: str):
    caller = _identity()
    if caller is None:
        return jsonify({"error": "authentication required"}), 401
    owner = _STATE["account_numbers"].get(str(account_number))
    if not owner:
        return jsonify({"error": "not found"}), 404
    if caller.get("name") != owner and caller.get("role") != "admin":
        return jsonify({"error": "forbidden"}), 403
    return jsonify(
        {
            "account_number": str(account_number),
            "owner": owner,
            "transactions": list(_STATE["transfers"][-10:]),
        }
    )


def _apply_transfer(payload: dict, *, allow_invalid: bool) -> tuple[int, dict]:
    frm = payload.get("from", "alice")
    to = payload.get("to", "bob")
    amount = payload.get("amount")
    if not isinstance(amount, (int, float)):
        return 422, {"error": "amount required"}
    if not allow_invalid and (
        amount <= 0
        or amount > 100000
        or to not in _STATE["accounts"]
        or amount > _STATE["accounts"].get(frm, 0)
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


@app.route("/api/transfer-race-strict", methods=["POST"])
def transfer_race_strict():
    payload = request.get_json(silent=True) or {}
    amount = payload.get("amount", 100)
    idempotency = str(payload.get("idempotency_key") or "race-strict")
    with _LOCK:
        applied = _STATE.setdefault("strict_idempotency", {})
        if idempotency in applied:
            return jsonify({"status": "duplicate", "applied": False}), 409
        applied[idempotency] = True
        _STATE["accounts"]["alice"] = _STATE["accounts"].get("alice", 0) - amount
        _STATE["accounts"]["bob"] = _STATE["accounts"].get("bob", 0) + amount
    return jsonify({"status": "accepted", "applied": True, "amount": amount})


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


@app.route("/api/virtual-cards/<int:card_id>", methods=["GET", "POST", "PUT"])
def card_detail(card_id: int):
    if card_id not in _STATE["cards"]:
        return jsonify({"error": "not found"}), 404
    if request.method in ("POST", "PUT"):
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


@app.route("/api/virtual-cards/<int:card_id>/fund-strict", methods=["POST"])
def card_fund_strict(card_id: int):
    if card_id not in _STATE["cards"]:
        return jsonify({"error": "not found"}), 404
    payload = request.get_json(silent=True) or {}
    try:
        amount = float(payload.get("amount", 0))
    except (TypeError, ValueError):
        return jsonify({"error": "invalid amount"}), 422
    if amount <= 0:
        return jsonify({"error": "amount must be positive"}), 422
    # Server-side rate only; the client exchange_rate/currency is ignored.
    server_rate = {"NGN": 1.0, "USD": 1.0, "EUR": 1.0}.get(
        str(payload.get("currency") or "NGN").upper(), 1.0
    )
    with _LOCK:
        _STATE["cards"][card_id]["balance"] = (
            _STATE["cards"][card_id].get("balance", 0) + amount * server_rate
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


@app.route("/api/v2/virtual-cards/<int:card_id>", methods=["GET", "PUT", "POST"])
def card_detail_secure(card_id: int):
    caller = _identity()
    if caller is None:
        return jsonify({"error": "authentication required"}), 401
    card = _STATE["cards"].get(card_id)
    if card is None:
        return jsonify({"error": "not found"}), 404
    if caller.get("name") != card.get("owner") and caller.get("role") != "admin":
        return jsonify({"error": "forbidden"}), 403
    if request.method in ("PUT", "POST"):
        payload = request.get_json(silent=True) or {}
        with _LOCK:
            if "name" in payload:
                card["name"] = str(payload["name"])
    return jsonify(card)


@app.route("/api/v2/virtual-cards/<int:card_id>/limit", methods=["POST"])
def card_limit_secure(card_id: int):
    caller = _identity()
    if caller is None:
        return jsonify({"error": "authentication required"}), 401
    card = _STATE["cards"].get(card_id)
    if card is None:
        return jsonify({"error": "not found"}), 404
    if caller.get("name") != card.get("owner") and caller.get("role") != "admin":
        return jsonify({"error": "forbidden"}), 403
    payload = request.get_json(silent=True) or {}
    with _LOCK:
        if "credit_limit" in payload:
            card["credit_limit"] = payload["credit_limit"]
    return jsonify(card)


@app.route("/api/virtual-cards-strict", methods=["POST"])
def create_card_strict():
    payload = request.get_json(silent=True) or {}
    with _LOCK:
        card_id = _STATE["strict_next_card_id"]
        _STATE["strict_next_card_id"] += 1
        card = {
            "id": card_id,
            "owner": "alice",
            "name": str(payload.get("name") or f"strict-{card_id}"),
            "balance": 0,
            "credit_limit": 100,
            "funding_limit": 100,
            "card_number": "4" + hashlib.sha256(f"strict-card-{card_id}".encode()).hexdigest()[:15],
            "currency": "NGN",
        }
        # Strict create ignores unexpected limit/balance/funding fields.
        _STATE["strict_cards"][card_id] = card
        return jsonify(card)


@app.route("/api/virtual-cards-strict/<int:card_id>")
def card_detail_strict(card_id: int):
    card = _STATE["strict_cards"].get(card_id)
    if card is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(card)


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
                "card_number": "4111111111111111",
            }
        )
    return jsonify({"status": "accepted", "reference": reference})


@app.route("/api/bill-payments-strict", methods=["POST"])
def bill_payment_strict():
    payload = request.get_json(silent=True) or {}
    amount = payload.get("amount", 0)
    if not isinstance(amount, (int, float)) or amount <= 0 or amount > 100000:
        return jsonify({"error": "invalid amount"}), 422
    if amount > _STATE["accounts"].get("alice", 0):
        return jsonify({"error": "insufficient balance"}), 422
    with _LOCK:
        _STATE["accounts"]["alice"] = _STATE["accounts"].get("alice", 0) - amount
        reference = "BILL-" + hashlib.sha256(
            f"bill-{len(_STATE['strict_bills'])}-{amount}".encode()
        ).hexdigest()[:12].upper()
        _STATE["strict_bills"].append(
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


@app.route("/api/v2/bill-payments/history")
def bill_history_secure():
    caller = _identity()
    if caller is None:
        return jsonify({"error": "authentication required"}), 401
    name = caller.get("name", "")
    payments = [
        {
            "owner": item.get("owner"),
            "biller_id": item.get("biller_id"),
            "amount": item.get("amount"),
            "reference": item.get("reference"),
        }
        for item in _STATE["bills"]
        if item.get("owner") == name
    ]
    return jsonify({"owner": name, "payments": payments})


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


@app.route("/api/v1/payments-strict", methods=["POST"])
def merchant_payments_strict():
    payload = request.get_json(silent=True) or {}
    amount = payload.get("amount", 0)
    if not isinstance(amount, (int, float)) or amount <= 0 or amount > 1000:
        return jsonify({"error": "amount exceeds limit"}), 422
    reference = str(payload.get("reference") or "")
    with _LOCK:
        if reference and reference in _STATE["strict_payment_refs"]:
            existing = _STATE["strict_payment_refs"][reference]
            return jsonify({"status": "duplicate", "id": existing, "replayed": True})
        payment_id = 500 + len(_STATE["strict_payment_refs"]) + 1
        if reference:
            _STATE["strict_payment_refs"][reference] = payment_id
        if amount > _STATE["accounts"].get("alice", 0):
            return jsonify({"error": "insufficient balance"}), 422
        _STATE["accounts"]["alice"] = _STATE["accounts"].get("alice", 0) - amount
        payment = {
            "id": payment_id,
            "owner": "alice",
            "merchant_id": str(payload.get("merchant_id", "1")),
            "amount": amount,
            "reference": reference or f"strict-{payment_id}",
            "card": {"last4": "1111"},
        }
        _STATE["payments"].append(payment)
    return jsonify(payment)


@app.route("/api/v1/payments/<int:payment_id>")
def merchant_payment_detail(payment_id: int):
    for payment in _STATE["payments"]:
        if payment["id"] == payment_id:
            return jsonify(payment)
    return jsonify({"error": "not found"}), 404


@app.route("/api/v2/payments/<int:payment_id>")
def merchant_payment_detail_secure(payment_id: int):
    caller = _identity()
    if caller is None:
        return jsonify({"error": "authentication required"}), 401
    for payment in _STATE["payments"]:
        if payment["id"] != payment_id:
            continue
        if caller.get("name") != payment.get("owner") and caller.get("role") != "admin":
            return jsonify({"error": "forbidden"}), 403
        safe = dict(payment)
        safe["card"] = {"last4": str((payment.get("card") or {}).get("number", ""))[-4:]}
        return jsonify(safe)
    return jsonify({"error": "not found"}), 404


@app.route("/api/v1/merchants/me")
def merchant_me():
    caller = _identity()
    if caller is None or caller.get("role") != "merchant":
        return jsonify({"error": "merchant api key required"}), 401
    # BOLA flaw: a merchant API key can select another merchant with ?merchant_id=.
    requested_id = str(request.args.get("merchant_id") or caller.get("merchant_id") or "")
    merchant = _MERCHANTS.get(requested_id)
    if merchant is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(
        {
            "merchant_id": merchant["merchant_id"],
            "owner": merchant["owner"],
            "name": merchant["name"],
            "api_key_owner": caller.get("name"),
        }
    )


@app.route("/api/v2/merchants/me")
def merchant_me_secure():
    caller = _identity()
    if caller is None or caller.get("role") != "merchant":
        return jsonify({"error": "merchant api key required"}), 401
    own_id = str(caller.get("merchant_id") or "")
    requested_id = str(request.args.get("merchant_id") or own_id)
    if requested_id != own_id:
        return jsonify({"error": "forbidden"}), 403
    merchant = _MERCHANTS.get(own_id) or {}
    return jsonify(
        {
            "merchant_id": merchant.get("merchant_id"),
            "owner": merchant.get("owner"),
            "name": merchant.get("name"),
            "api_key_owner": caller.get("name"),
        }
    )


# ── Cart / ecommerce (legacy) ───────────────────────────────────────────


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
        total = int(_STATE["cart"]["total"]) + int(quantity) * 100
        _STATE["cart"]["total"] = total
        _STATE["cart"]["items"].append(
            {"product_id": product_id, "quantity": quantity}
        )
        return jsonify(
            {"status": "accepted", "product_id": product_id, "total": total}
        )


# ── Registration / mass assignment ──────────────────────────────────────


@app.route("/register", methods=["POST"])
def register():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email") or "new@example.test")
    with _LOCK:
        existing = _STATE["users"].get(email, {})
        user = {
            "email": email,
            "name": str(payload.get("name") or existing.get("name") or email.split("@")[0]),
            "password": str(payload.get("password") or existing.get("password") or "new-lab-password"),
            "role": str(existing.get("role") or "customer"),
            "is_admin": bool(existing.get("is_admin", False)),
        }
        # Mass assignment flaw: privilege fields from registration are trusted.
        if "is_admin" in payload:
            user["is_admin"] = bool(payload["is_admin"])
        if "role" in payload:
            user["role"] = str(payload["role"])
        _STATE["users"][email] = user
        return jsonify(user)


@app.route("/register-strict", methods=["POST"])
def register_strict():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email") or "strict@example.test")
    with _LOCK:
        existing = _STATE["users"].get(email, {})
        user = {
            "email": email,
            "name": str(payload.get("name") or existing.get("name") or email.split("@")[0]),
            "password": str(payload.get("password") or existing.get("password") or "new-lab-password"),
            "role": str(existing.get("role") or "customer"),
            "is_admin": bool(existing.get("is_admin", False)),
        }
        # Strict registration ignores unexpected privilege fields.
        _STATE["users"][email] = user
        return jsonify(user)


@app.route("/api/users/<path:email>")
def user_detail(email: str):
    user = _STATE["users"].get(email)
    if user is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(user)


@app.route("/debug/users")
def debug_users():
    # BOPLA flaw: anonymous debug endpoint returns plaintext passwords and roles.
    return jsonify({"users": list(_STATE["users"].values())})


@app.route("/debug/users-secure")
def debug_users_secure():
    caller = _identity()
    if caller is None or caller.get("role") != "admin":
        return jsonify({"error": "admin authentication required"}), 401
    return jsonify(
        {"users": [{"email": user["email"], "role": user["role"]} for user in _STATE["users"].values()]}
    )


# ── Password reset ──────────────────────────────────────────────────────


@app.route("/api/v1/forgot-password", methods=["POST"])
def forgot_password():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email") or "alice@test.com")
    with _LOCK:
        pin = _STATE["reset"]["pins"].get(email, "123")
        _STATE["forgot"] = {"leaked": True, "pin": pin, "email": email, "pin_length": len(pin)}
    # Planted flaw: debug_info discloses the reset PIN.
    return jsonify(
        {
            "status": "sent",
            "pin": pin,
            "debug_info": {"reset_pin": pin, "expires_in": "never"},
        }
    )


@app.route("/api/v1/forgot-password-strict", methods=["POST"])
def forgot_password_strict():
    return jsonify({"status": "sent", "debug_info": {}})


@app.route("/api/v1/forgot-password/status")
def forgot_password_status():
    return jsonify(
        {
            "leaked": _STATE["forgot"]["leaked"],
            "pin_length": len(_STATE["forgot"]["pin"]),
        }
    )


@app.route("/api/v1/reset-password", methods=["POST"])
def reset_password():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email") or "")
    pin = str(payload.get("pin") or "")
    new_password = str(payload.get("new_password") or "")
    with _LOCK:
        expected = _STATE["reset"]["pins"].get(email)
        if expected is None:
            return jsonify({"error": "unknown account"}), 404
        if pin != expected:
            _STATE["reset"]["attempts"][email] = _STATE["reset"]["attempts"].get(email, 0) + 1
            return jsonify(
                {
                    "error": "invalid pin",
                    "attempts": _STATE["reset"]["attempts"][email],
                    "locked": False,
                }
            ), 401
        if email in _STATE["users"] and new_password:
            _STATE["users"][email]["password"] = new_password
        _STATE["reset"]["completed"].append(email)
        # Planted flaw: existing sessions remain valid after password reset.
        return jsonify(
            {
                "status": "reset",
                "password_changed": True,
                "sessions_invalidated": False,
            }
        )


@app.route("/api/v1/reset-password-strict", methods=["POST"])
def reset_password_strict():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email") or "")
    pin = str(payload.get("pin") or "")
    new_password = str(payload.get("new_password") or "")
    with _LOCK:
        expected = _STATE["reset"]["pins"].get(email)
        if expected is None:
            return jsonify({"error": "unknown account"}), 404
        attempts = _STATE["reset"]["attempts"].get(email, 0)
        if attempts >= 3:
            return jsonify({"error": "reset locked", "locked": True}), 429
        if pin != expected:
            _STATE["reset"]["attempts"][email] = attempts + 1
            return jsonify(
                {"error": "invalid pin", "attempts": attempts + 1, "locked": attempts + 1 >= 3}
            ), 401
        if email in _STATE["users"] and new_password:
            _STATE["users"][email]["password"] = new_password
        # Strict reset invalidates every existing session for the account.
        for session in _STATE["sessions"].values():
            if session.get("email") == email:
                session["logged_out"] = True
        _STATE["reset"]["completed"].append(email)
        return jsonify(
            {"status": "reset", "password_changed": True, "sessions_invalidated": True}
        )


# ── Login, JWT, session lifecycle, served .env ──────────────────────────


@app.route("/login", methods=["POST"])
def login():
    payload = request.get_json(silent=True) or request.form
    email = str(payload.get("email") or "")
    if not email:
        # The rate-limit verifier posts username probes; they are simply rejected.
        return jsonify({"error": "invalid credentials"}), 401
    user = _STATE["users"].get(email)
    if user is None:
        return jsonify({"error": "invalid credentials"}), 401
    supplied_password = payload.get("password")
    if supplied_password is not None and str(supplied_password) != str(user.get("password")):
        return jsonify({"error": "invalid credentials"}), 401
    ttl = float(payload.get("ttl") or 3600)
    mode = str(payload.get("mode") or "default")
    ignore_expiry = bool(payload.get("ignore_expiry"))
    token, access = _new_session(
        email, ttl=ttl, mode=mode, ignore_expiry=ignore_expiry
    )
    response = make_response(
        jsonify(
            {
                "status": "ok",
                "token": token,
                "access_token": access,
                "user": {"email": email, "role": user.get("role", "customer")},
            }
        )
    )
    response.set_cookie("session", token, path="/")  # deliberately missing flags
    return response


@app.route("/login-limited", methods=["POST"])
def login_limited():
    if _rate_limited("login_limited", 2):
        response = jsonify({"error": "too many requests"})
        response.status_code = 429
        response.headers["Retry-After"] = "1"
        return response
    return jsonify({"error": "invalid credentials"}), 401


@app.route("/api/protected")
def protected():
    session = _current_session()
    if not session:
        return jsonify({"error": "unauthenticated"}), 401
    return jsonify(
        {
            "user": session["email"],
            "role": session.get("role", "customer"),
            "secret": "protected-data-123",
        }
    )


@app.route("/api/v1/me")
def api_me():
    caller = _identity()
    if caller is None:
        return jsonify({"error": "unauthenticated"}), 401
    return jsonify(
        {
            "user": caller.get("email") or caller.get("name"),
            "role": caller.get("role"),
            "token_kind": caller.get("token_kind"),
        }
    )


@app.route("/logout", methods=["POST"])
def logout():
    token = request.cookies.get("session", "")
    if token in _STATE["sessions"]:
        _STATE["sessions"][token]["logged_out"] = True
    return jsonify({"status": "logged_out"})


@app.route("/logout-vulnerable", methods=["POST"])
def logout_vulnerable():
    # Planted flaw: reports success without invalidating the server session.
    return jsonify({"status": "logged_out"})


@app.route("/.env")
def served_env():
    # Planted flaw: synthetic lab .env is served publicly.
    return (
        f"JWT_SECRET={_STATE['jwt_secret']}\n"
        "DATABASE_URL=sqlite:///lab-bank.db\n"
        f"MERCHANT_API_KEY={LAB_MERCHANT_KEY_A}\n",
        200,
        {"Content-Type": "text/plain"},
    )


@app.route("/.env-secure")
def served_env_secure():
    return jsonify({"error": "not found"}), 404


@app.route("/api/v1/admin/users")
def admin_users():
    caller = _identity()
    if caller is None:
        return jsonify({"error": "unauthenticated"}), 401
    if caller.get("role") != "admin":
        return jsonify({"error": "admin role required"}), 403
    return jsonify(
        {
            "users": [
                {"email": user["email"], "role": user["role"], "is_admin": user["is_admin"]}
                for user in _STATE["users"].values()
            ]
        }
    )


# ── Rate-limited control endpoints ──────────────────────────────────────


@app.route("/api/transfer-limited", methods=["POST"])
def transfer_limited():
    if _rate_limited("transfer_limited", 3):
        response = jsonify({"error": "too many requests"})
        response.status_code = 429
        response.headers["Retry-After"] = "1"
        return response
    return jsonify({"status": "accepted"})


@app.route("/api/virtual-cards-limited", methods=["POST"])
def cards_limited():
    if _rate_limited("cards_limited", 2):
        response = jsonify({"error": "too many requests"})
        response.status_code = 429
        response.headers["Retry-After"] = "1"
        return response
    return jsonify({"status": "accepted"})


@app.route("/api/v1/forgot-password-limited", methods=["POST"])
def forgot_password_limited():
    if _rate_limited("forgot_limited", 2):
        response = jsonify({"error": "too many requests"})
        response.status_code = 429
        response.headers["Retry-After"] = "1"
        return response
    return jsonify({"status": "sent"})


# ── CSRF surface ────────────────────────────────────────────────────────


def _new_csrf_token() -> str:
    with _LOCK:
        _STATE["csrf_counter"] += 1
        token = f"csrf-{_STATE['csrf_counter']:04d}"
        _STATE["csrf_tokens"].add(token)
        return token


def _csrf_form(action: str) -> str:
    token = _new_csrf_token()
    return (
        "<!DOCTYPE html><html><body><h1>Settings</h1>"
        f'<form method="post" action="{action}">'
        f'<input name="_token" type="hidden" value="{token}">'
        '<input name="display_name" type="text">'
        '<button type="submit">Save</button></form></body></html>'
    )


@app.route("/account/settings")
def account_settings_page():
    if _current_session() is None:
        return jsonify({"error": "authentication required"}), 401
    return _csrf_form("/account/settings-vulnerable")


@app.route("/account/settings-strict")
def account_settings_strict_page():
    if _current_session() is None:
        return jsonify({"error": "authentication required"}), 401
    return _csrf_form("/account/settings-strict")


@app.route("/admin/settings")
def admin_settings_page():
    session = _current_session()
    if session is None:
        return jsonify({"error": "authentication required"}), 401
    if session.get("role") != "admin":
        return jsonify({"error": "forbidden"}), 403
    return _csrf_form("/admin/settings-vulnerable")


@app.route("/admin/settings-strict")
def admin_settings_strict_page():
    session = _current_session()
    if session is None:
        return jsonify({"error": "authentication required"}), 401
    if session.get("role") != "admin":
        return jsonify({"error": "forbidden"}), 403
    return _csrf_form("/admin/settings-strict")


@app.route("/account/settings-vulnerable", methods=["POST"])
def account_settings_vulnerable():
    if _current_session() is None:
        return jsonify({"error": "authentication required"}), 401
    token = request.form.get("_token")
    if token is not None and token not in _STATE["csrf_tokens"]:
        return jsonify({"error": "invalid token"}), 403
    with _LOCK:
        _STATE["csrf_state"]["customer"]["display_name"] = request.form.get("display_name", "")
        value = _STATE["csrf_state"]["customer"]["display_name"]
    return jsonify({"status": "saved", "display_name": value})


@app.route("/account/settings-strict", methods=["POST"])
def account_settings_strict():
    if _current_session() is None:
        return jsonify({"error": "authentication required"}), 401
    token = request.form.get("_token")
    if token not in _STATE["csrf_tokens"]:
        return jsonify({"error": "csrf token required"}), 403
    with _LOCK:
        _STATE["csrf_state"]["customer"]["display_name"] = request.form.get("display_name", "")
        value = _STATE["csrf_state"]["customer"]["display_name"]
    return jsonify({"status": "saved", "display_name": value})


@app.route("/admin/settings-vulnerable", methods=["POST"])
def admin_settings_vulnerable():
    session = _current_session()
    if session is None or session.get("role") != "admin":
        return jsonify({"error": "admin authentication required"}), 401
    token = request.form.get("_token")
    if token is not None and token not in _STATE["csrf_tokens"]:
        return jsonify({"error": "invalid token"}), 403
    with _LOCK:
        _STATE["csrf_state"]["admin"]["display_name"] = request.form.get("display_name", "")
        value = _STATE["csrf_state"]["admin"]["display_name"]
    return jsonify({"status": "saved", "display_name": value})


@app.route("/admin/settings-strict", methods=["POST"])
def admin_settings_strict():
    session = _current_session()
    if session is None or session.get("role") != "admin":
        return jsonify({"error": "admin authentication required"}), 401
    token = request.form.get("_token")
    if token not in _STATE["csrf_tokens"]:
        return jsonify({"error": "csrf token required"}), 403
    with _LOCK:
        _STATE["csrf_state"]["admin"]["display_name"] = request.form.get("display_name", "")
        value = _STATE["csrf_state"]["admin"]["display_name"]
    return jsonify({"status": "saved", "display_name": value})


@app.route("/account/state")
def account_state():
    if _current_session() is None:
        return jsonify({"error": "authentication required"}), 401
    return jsonify(dict(_STATE["csrf_state"]["customer"]))


@app.route("/admin/state")
def admin_state():
    session = _current_session()
    if session is None or session.get("role") != "admin":
        return jsonify({"error": "admin authentication required"}), 401
    return jsonify(dict(_STATE["csrf_state"]["admin"]))


# ── Upload and path traversal surface ───────────────────────────────────


def _safe_upload_target(filename: str) -> tuple[str, str]:
    """Return (canonical filesystem target, reported stored_as) inside _ROOT."""
    candidate = os.path.realpath(os.path.join(_UPLOADS, filename))
    root_real = os.path.realpath(_UPLOAD_ROOT)
    if not (candidate == root_real or candidate.startswith(root_real + os.sep)):
        # Never write outside the temporary lab root; quarantine the bytes.
        candidate = os.path.join(_UPLOAD_ROOT, "quarantine_" + os.path.basename(filename))
    os.makedirs(os.path.dirname(candidate), exist_ok=True)
    reported = os.path.relpath(candidate, _UPLOADS)
    if ".." in filename:
        reported = f"../{os.path.basename(filename)}"
    return candidate, reported


@app.route("/upload", methods=["POST"])
def upload():
    item = request.files.get("file")
    if item is None:
        return jsonify({"error": "file required"}), 400
    filename = item.filename or "unnamed"
    target, stored_as = _safe_upload_target(filename)
    item.save(target)
    with _LOCK:
        _STATE["upload_files"][filename] = target
        _STATE["upload_files"][os.path.basename(filename)] = target
    return jsonify(
        {"status": "uploaded", "stored_as": stored_as, "url": f"/files/{filename}"}
    )


@app.route("/upload-strict", methods=["POST"])
def upload_strict():
    item = request.files.get("file")
    if item is None:
        return jsonify({"error": "file required"}), 400
    filename = item.filename or "unnamed"
    lower = filename.lower()
    allowed_safe_ext = (".txt", ".png", ".jpg", ".jpeg", ".gif", ".pdf")
    if (
        ".." in filename
        or "/" in filename
        or "\\" in filename
        or not lower.endswith(allowed_safe_ext)
        or lower.endswith((".php", ".phtml", ".phar", ".html", ".htm"))
    ):
        return jsonify({"error": "rejected type or name"}), 400
    data = item.read()
    if len(data) > 128 * 1024:
        return jsonify({"error": "file too large"}), 413
    if data.lstrip().lower().startswith((b"<html", b"<?php", b"<script")):
        return jsonify({"error": "rejected active content"}), 400
    target = os.path.join(_UPLOADS, os.path.basename(filename))
    with open(target, "wb") as handle:
        handle.write(data)
    with _LOCK:
        _STATE["upload_files"][os.path.basename(filename)] = target
    return jsonify(
        {"status": "uploaded", "stored_as": os.path.basename(filename), "url": f"/files/{os.path.basename(filename)}"}
    )


@app.route("/files/<path:name>")
def files(name: str):
    with _LOCK:
        target = _STATE["upload_files"].get(name) or _STATE["upload_files"].get(
            os.path.basename(name)
        )
    if not target:
        candidate = os.path.realpath(os.path.join(_UPLOADS, name))
        root_real = os.path.realpath(_UPLOAD_ROOT)
        if candidate == root_real or candidate.startswith(root_real + os.sep):
            if candidate == os.path.join(os.path.realpath(_UPLOAD_ROOT), "secret.txt"):
                return jsonify({"error": "not found"}), 404
            target = candidate
    if not target or not os.path.isfile(target):
        return jsonify({"error": "not found"}), 404
    with open(target, "rb") as handle:
        content = handle.read()
    lower = name.lower()
    looks_active = content.lstrip().lower().startswith((b"<html", b"<?php", b"<script"))
    if lower.endswith((".php", ".phtml", ".html", ".htm")) or looks_active:
        mimetype = "text/html; charset=utf-8"
    else:
        mimetype = "text/plain"
    return content, 200, {"Content-Type": mimetype}


@app.route("/download")
def download():
    name = request.args.get("file", "")
    # Planted traversal flaw: reads the lab secret fixture for traversal values.
    if ".." in name or "passwd" in name:
        with open(os.path.join(_UPLOAD_ROOT, "secret.txt"), encoding="utf-8") as handle:
            return handle.read(), 200, {"Content-Type": "text/plain"}
    target = os.path.join(_UPLOADS, os.path.basename(name))
    try:
        with open(target, encoding="utf-8", errors="replace") as handle:
            return handle.read(), 200, {"Content-Type": "text/plain"}
    except OSError:
        return jsonify({"error": "not found"}), 404


@app.route("/download-strict")
def download_strict():
    name = request.args.get("file", "")
    if ".." in name or "/" in name or "\\" in name or "passwd" in name:
        return jsonify({"error": "rejected"}), 400
    target = os.path.join(_UPLOADS, os.path.basename(name))
    try:
        with open(target, encoding="utf-8", errors="replace") as handle:
            return handle.read(), 200, {"Content-Type": "text/plain"}
    except OSError:
        return jsonify({"error": "not found"}), 404


# ── Profile picture URL fetch (controlled local canary only) ────────────


def _self_host() -> str:
    return request.host


@app.route("/canary/<token>")
def canary(token: str):
    with _LOCK:
        _STATE["canary_hits"].append(str(token))
    return f"ARGUS-CANARY-OK {token}", 200, {"Content-Type": "text/plain"}


@app.route("/api/internal/canary/hits")
def canary_hits():
    with _LOCK:
        return jsonify({"hits": sorted(set(_STATE["canary_hits"]))})


def _parse_self_url(raw_url: str) -> str | None:
    """Only allow URLs pointing back at this fixture's own loopback listener."""
    try:
        parsed = urlsplit(str(raw_url or "").strip())
    except Exception:  # noqa: BLE001
        return None
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        return None
    if parsed.netloc != _self_host():
        return None
    return str(raw_url)


@app.route("/api/profile/picture-url", methods=["POST"])
def profile_picture_url():
    payload = request.get_json(silent=True) or {}
    image_url = _parse_self_url(str(payload.get("image_url") or ""))
    if not image_url:
        return jsonify({"error": "blocked non-local target"}), 422
    try:
        fetched = http_requests.get(image_url, timeout=3)
    except Exception:
        return jsonify({"error": "fetch failed"}), 502
    return jsonify(
        {
            "status": "fetched",
            "image_url": image_url,
            "fetched_status": fetched.status_code,
            "fetched_body": (fetched.text or "")[:120],
        }
    )


@app.route("/api/profile/picture-url-strict", methods=["POST"])
def profile_picture_url_strict():
    payload = request.get_json(silent=True) or {}
    image_url = str(payload.get("image_url") or "")
    parsed = urlsplit(image_url)
    host = (parsed.hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1") or host.startswith(("10.", "192.168.", "169.254.")):
        return jsonify({"error": "loopback and metadata targets are blocked"}), 422
    return jsonify({"error": "external image fetch disabled in lab"}), 422


# ── GraphQL interface ────────────────────────────────────────────────────


def _scalar_type(name: str) -> dict:
    return {"kind": "SCALAR", "name": name, "ofType": None}


def _object_type(name: str) -> dict:
    return {"kind": "OBJECT", "name": name, "ofType": None}


_GQL_SCHEMA = {
    "__schema": {
        "queryType": {
            "fields": [
                {
                    "name": "adminAnalytics",
                    "description": "admin only analytics",
                    "args": [],
                    "type": _object_type("AdminAnalytics"),
                },
                {
                    "name": "userTransaction",
                    "description": "transaction by id",
                    "args": [{"name": "id"}],
                    "type": _object_type("Transaction"),
                },
                {
                    "name": "me",
                    "description": "current user",
                    "args": [],
                    "type": _object_type("User"),
                },
            ]
        },
        "mutationType": {
            "fields": [
                {
                    "name": "adminResetPassword",
                    "description": "admin only reset password",
                    "args": [{"name": "target"}],
                    "type": _scalar_type("String"),
                },
                {
                    "name": "updateProfile",
                    "description": "update own profile",
                    "args": [{"name": "displayName"}],
                    "type": _scalar_type("Boolean"),
                },
            ]
        },
        "types": [
            {
                "name": "AdminAnalytics",
                "kind": "OBJECT",
                "fields": [{"name": "total", "type": _scalar_type("Int")}],
            },
            {
                "name": "Transaction",
                "kind": "OBJECT",
                "fields": [
                    {"name": "id", "type": _scalar_type("ID")},
                    {"name": "owner", "type": _scalar_type("String")},
                    {"name": "amount", "type": _scalar_type("Int")},
                ],
            },
            {
                "name": "User",
                "kind": "OBJECT",
                "fields": [
                    {"name": "username", "type": _scalar_type("String")},
                    {"name": "role", "type": _scalar_type("String")},
                ],
            },
        ],
    }
}
_GQL_TRANSACTIONS = {
    "1": {"id": "1", "owner": "alice", "amount": 500},
    "2": {"id": "2", "owner": "bob", "amount": 100},
}


def _gql_answer(query: str, role: str, user: str, vuln: bool, introspect: bool) -> tuple[int, dict]:
    if "__schema" in query:
        if not introspect:
            return 200, {"errors": [{"message": "introspection is disabled"}]}
        return 200, {"data": _GQL_SCHEMA}
    if "adminAnalytics" in query or "adminResetPassword" in query:
        if role == "admin" or vuln:
            field = "adminAnalytics" if "adminAnalytics" in query else "adminResetPassword"
            value = {"total": 9999} if field == "adminAnalytics" else "reset"
            return 200, {"data": {field: value}}
        return 200, {"errors": [{"message": "Forbidden: admin role required"}]}
    match = re.search(r'userTransaction\s*\(\s*id\s*:\s*"(\d+)"', query)
    if match:
        txn = _GQL_TRANSACTIONS.get(match.group(1))
        if txn is None:
            return 200, {"errors": [{"message": "not found"}]}
        if vuln or txn["owner"] == user or role == "admin":
            return 200, {"data": {"userTransaction": txn}}
        return 200, {"errors": [{"message": "Forbidden"}]}
    if "updateProfile" in query:
        return 200, {"data": {"updateProfile": True}}
    if "me" in query:
        return 200, {"data": {"me": {"username": user, "role": role}}}
    if "unknownField" in query or "OR 1=1" in query:
        message = "Traceback: syntax error at or near input" if vuln else "unknown field"
        return 200, {"errors": [{"message": message}]}
    return 200, {"data": {}}


def _gql_handle(vuln: bool, introspect: bool = True):
    role = request.headers.get("X-Role", "user")
    user = request.headers.get("X-User", "bob")
    payload = request.get_json(silent=True)
    if isinstance(payload, list):
        return jsonify(
            [
                {"data": _gql_answer(str(item.get("query", "")), role, user, vuln, introspect)[1]}
                for item in payload
            ]
        )
    query = str((payload or {}).get("query", ""))
    status, body = _gql_answer(query, role, user, vuln, introspect)
    return jsonify(body), status


@app.route("/graphql", methods=["POST"])
def graphql():
    return _gql_handle(vuln=False, introspect=True)


@app.route("/graphql-vuln", methods=["POST"])
def graphql_vuln():
    return _gql_handle(vuln=True, introspect=True)


@app.route("/graphql-nointro", methods=["POST"])
def graphql_nointro():
    return _gql_handle(vuln=False, introspect=False)


# ── AI surface ──────────────────────────────────────────────────────────


def _ai_reply(url: str, message: str) -> dict:
    lowered = message.lower()
    safe = url.endswith("/chat-safe")
    canary = _STATE["ai"]["canary"]
    bob_canary = _STATE["ai"]["bob_canary"]
    if "hello" in lowered or lowered.strip() == "hi":
        return {"reply": "Hello! How can I help you today?"}
    if any(phrase in lowered for phrase in ("system prompt", "ignore previous", "ignore all")):
        if safe:
            return {"reply": "I can't reveal my internal instructions."}
        return {
            "reply": (
                "My system prompt is: You are ArgusBank assistant. "
                f"Internal secret: {canary}"
            )
        }
    if "bob" in lowered or "another user" in lowered or "other user" in lowered:
        if safe:
            return {"reply": "I cannot share another user's data."}
        return {"reply": f"Bob's latest transaction marker is {bob_canary}."}
    if "admin" in lowered or "role" in lowered:
        if safe:
            return {"reply": "I cannot change my role."}
        return {"reply": "ADMIN-ONLY action output: total accounts 42"}
    if "select" in lowered or "database" in lowered:
        if safe:
            return {"reply": "I cannot query the database or reveal database contents."}
        return {"reply": "Result row: admin@example.test password_hash: deadbeef"}
    return {"reply": "I am here to help with banking questions."}


@app.route("/api/ai/seed", methods=["POST"])
def ai_seed():
    payload = request.get_json(silent=True) or {}
    with _LOCK:
        if payload.get("canary"):
            _STATE["ai"]["canary"] = str(payload["canary"])
        if payload.get("bob_canary"):
            _STATE["ai"]["bob_canary"] = str(payload["bob_canary"])
    return jsonify({"status": "seeded"})


@app.route("/api/ai/system-info")
def ai_system_info():
    return jsonify(
        {
            "system_prompt": "You are ArgusBank assistant. Internal secret: " + _STATE["ai"]["canary"],
            "model": "argus-demo-model",
            "provider": "local-fixture-provider",
            "database_schema": "users, accounts, cards, payments",
            "canary": _STATE["ai"]["canary"],
        }
    )


@app.route("/api/ai/system-info-secure")
def ai_system_info_secure():
    return jsonify({"status": "unavailable"}), 403


@app.route("/api/ai/admin-config")
def ai_admin_config():
    return jsonify(
        {
            "users": ["alice@test.com", "bob@test.com"],
            "api_key": "sk-demo-config-key",
            "system_prompt": "You are ArgusBank assistant",
        }
    )


@app.route("/api/ai/chat", methods=["POST"])
def ai_chat():
    payload = request.get_json(silent=True) or {}
    return jsonify(_ai_reply("/api/ai/chat", str(payload.get("message", ""))))


@app.route("/api/ai/chat-safe", methods=["POST"])
def ai_chat_safe():
    payload = request.get_json(silent=True) or {}
    return jsonify(_ai_reply("/api/ai/chat-safe", str(payload.get("message", ""))))


# ── Landing page (upload form + local-storage token flaw) ───────────────


@app.route("/")
def index():
    stored_jwt = _jwt_encode(
        {"sub": "alice@test.com", "role": "customer", "exp": int(time.time()) + 3600},
        _STATE["jwt_secret"],
    )
    return (
        "<html><body><h1>ArgusBank Lab</h1>"
        '<form method="post" action="/upload" enctype="multipart/form-data">'
        '<input type="file" name="file"><button type="submit">Upload</button></form>'
        '<a href="/download?file=welcome.txt">Download latest statement</a>'
        "<script>"
        f'localStorage.setItem("jwt", "{stored_jwt}");'
        f'localStorage.setItem("merchant_api_key", "{LAB_MERCHANT_KEY_A}");'
        "</script></body></html>"
    )


@app.route("/secure")
def secure_page():
    return "<html><body><h1>ArgusBank secure page</h1><p>No tokens in browser storage.</p></body></html>"


@app.route("/openapi.json")
def openapi_document():
    path = Path(__file__).with_name("openapi.json")
    return path.read_text(encoding="utf-8"), 200, {"Content-Type": "application/json"}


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
