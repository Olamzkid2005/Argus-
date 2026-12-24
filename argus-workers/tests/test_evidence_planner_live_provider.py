"""End-to-end test through the REAL configured LLMClient (local HTTP provider).

No scripted planner engine and no mocked LLMClient: the normal runtime resolves
LLMClient from LLM_PROVIDER/LLM_MODEL/LLM_API_KEY/LLM_API_URL and performs a
real HTTP chat-completions call against a local OpenAI-compatible test server.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from tasks.graph_planner import run_planner_turn

from tests.evidence_planner_support import (
    DB_AVAILABLE,
    add_fact,
    decision,
    engagement_with_goal,
)

pytestmark = pytest.mark.skipif(
    not DB_AVAILABLE, reason="DATABASE_URL not reachable in this environment"
)


class _Provider:
    def __init__(self, reply: dict) -> None:
        self.reply = reply
        self.requests: list[dict] = []
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # silence test server logs
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                try:
                    provider.requests.append(json.loads(body))
                except Exception:
                    provider.requests.append({"raw": body.decode("utf-8", "replace")})
                payload = {
                    "id": "chatcmpl-test",
                    "object": "chat.completion",
                    "model": "e2e-provider-model",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": json.dumps(provider.reply),
                            },
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": {"prompt_tokens": 33, "completion_tokens": 17},
                }
                encoded = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}/v1/chat/completions"

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._server.shutdown()
        self._server.server_close()


def test_real_configured_provider_drives_planner_intent_creation(monkeypatch):
    engagement_id, d, assets, goal = engagement_with_goal(assets=1)
    fact = add_fact(d, engagement_id, "authentication endpoint discovered")
    reply = decision(
        proposals=[
            {
                "objective": "Investigate session enforcement across the tenant boundary",
                "target_asset_ids": [str(assets[0]["id"])],
                "from_fact_ids": [str(fact["id"])],
                "goal_node_id": str(goal["id"]),
                "priority": 88,
                "expected_yield": "establish the authorization behavior for the cited evidence",
                "rationale": "the discovered authentication and endpoint facts imply a boundary to verify",
            }
        ]
    )

    with _Provider(reply) as provider:
        monkeypatch.setenv("LLM_PROVIDER", "generic")
        monkeypatch.setenv("LLM_MODEL", "e2e-provider-model")
        monkeypatch.setenv("LLM_API_KEY", "test-key-1234567890")
        monkeypatch.setenv("LLM_API_URL", provider.url)
        monkeypatch.setenv("LLM_MAX_TOKENS", "500")
        monkeypatch.delenv("ARGUS_ALLOW_AMBIENT_LLM_ENV", raising=False)
        monkeypatch.delenv("ARGUS_LLM_GRAPH_PLANNER", raising=False)

        result = run_planner_turn(engagement_id, dispatcher=d)

    assert provider.requests, "the real provider endpoint was never called"
    sent = provider.requests[0]
    assert sent["model"] == "e2e-provider-model"
    assert any(msg.get("role") == "system" for msg in sent["messages"])
    assert result["planner_kind"] == "llm"
    assert result["provider"] == "generic"
    assert result["model"] == "e2e-provider-model"
    assert result["created"], "the validated model proposal was not persisted"
    assert len(result["created"]) == 1
    payload = result["created"][0]["payload"]
    assert payload["objective"].startswith("Investigate session enforcement")
    assert payload["from_fact_ids"] == [str(fact["id"])]
    turn = d.find_planner_turns(engagement_id)[0]
    assert turn["planner_kind"] == "llm"
    assert turn["model_name"] == "e2e-provider-model"
    assert turn["input_tokens"] == 33
    assert turn["output_tokens"] == 17
