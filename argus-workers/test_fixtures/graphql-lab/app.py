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
_SCHEMA = {
    "__schema": {
        "queryType": {
            "fields": [
                {"name": "adminAnalytics", "description": "admin only analytics", "args": []},
                {"name": "userTransaction", "description": "transaction by id", "args": [{"name": "id"}]},
                {"name": "me", "description": "current user", "args": []},
            ]
        }
    }
}


def _answer(query: str, role: str, user: str, vuln: bool):
    if "__schema" in query:
        return 200, {"data": _SCHEMA}
    if "adminAnalytics" in query:
        if role == "admin" or vuln:
            # Aliased query support: return the same scalar under any alias.
            return 200, {"data": {"adminAnalytics": {"total": 9999}}}
        return 200, {"errors": [{"message": "Forbidden: admin role required"}]}
    match = re.search(r'userTransaction\s*\(\s*id\s*:\s*"(\d+)"', query)
    if match:
        txn = _TRANSACTIONS.get(match.group(1))
        if txn is None:
            return 200, {"errors": [{"message": "not found"}]}
        if vuln or txn["owner"] == user or role == "admin":
            return 200, {"data": {"userTransaction": txn}}
        return 200, {"errors": [{"message": "Forbidden"}]}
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
