"""W4.4 GraphQL fixture: introspection, per-role queries, object access, batching.

POST /graphql is the safe endpoint (admin field denied to users; object query
denies non-owners). POST /graphql-vuln returns admin data to normal users and
another user's transaction object.
"""

from __future__ import annotations

import re

from flask import Flask, jsonify, request

app = Flask(__name__)
_TRANSACTIONS = {
    "1": {"id": "1", "owner": "alice", "amount": 500},
    "2": {"id": "2", "owner": "bob", "amount": 100},
}
def _scalar_type(name: str) -> dict:
    return {"kind": "SCALAR", "name": name, "ofType": None}


def _object_type(name: str) -> dict:
    return {"kind": "OBJECT", "name": name, "ofType": None}


_SCHEMA = {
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


def _answer(query: str, role: str, user: str, vuln: bool):
    if "__schema" in query:
        return 200, {"data": _SCHEMA}
    if "adminAnalytics" in query or "adminResetPassword" in query:
        if role == "admin" or vuln:
            field = "adminAnalytics" if "adminAnalytics" in query else "adminResetPassword"
            value = {"total": 9999} if field == "adminAnalytics" else "reset"
            return 200, {"data": {field: value}}
        return 200, {"errors": [{"message": "Forbidden: admin role required"}]}
    match = re.search(r'userTransaction\s*\(\s*id\s*:\s*"(\d+)"', query)
    if match:
        txn = _TRANSACTIONS.get(match.group(1))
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


def _handle_endpoint(vuln: bool):
    role = request.headers.get("X-Role", "user")
    user = request.headers.get("X-User", "bob")
    payload = request.get_json(silent=True)
    if isinstance(payload, list):
        return jsonify(
            [{"data": _answer(str(item.get("query", "")), role, user, vuln)[1]} for item in payload]
        )
    query = str((payload or {}).get("query", ""))
    status, body = _answer(query, role, user, vuln)
    return jsonify(body), status


@app.route("/graphql", methods=["POST"])
def graphql():
    return _handle_endpoint(vuln=False)


@app.route("/graphql-vuln", methods=["POST"])
def graphql_vuln():
    return _handle_endpoint(vuln=True)


@app.route("/health")
def health():
    return "ok"


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    app.run(host="127.0.0.1", port=port)
