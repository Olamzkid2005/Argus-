"""Shared helpers for evidence-driven planner tests (real PostgreSQL)."""

from __future__ import annotations

import json
import os
import uuid
from typing import Any

from llm_client import LLMResponse

from database.dispatcher_graph import DispatcherGraph
from database.graph_repository import ExplorationGraphRepository, GraphNodeKind


def db_available() -> bool:
    url = os.getenv("DATABASE_URL", os.getenv("TEST_DATABASE_URL"))
    if not url:
        return False
    try:
        import psycopg2

        psycopg2.connect(url, connect_timeout=3).close()
        return True
    except Exception:
        return False


DB_AVAILABLE = db_available()


def create_engagement(engagement_id: str) -> None:
    import psycopg2

    conn = psycopg2.connect(os.environ["DATABASE_URL"])
    try:
        with conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO engagements (id, org_id, target, status)
                VALUES (%s, %s, %s, 'running')
                ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status
                """,
                (engagement_id, str(uuid.uuid4()), "https://planner.example.com"),
            )
    finally:
        conn.close()


def dispatcher() -> DispatcherGraph:
    return DispatcherGraph(ExplorationGraphRepository())


def raw_query(sql: str, params: tuple = ()) -> list[tuple]:
    import psycopg2

    conn = psycopg2.connect(os.environ["DATABASE_URL"])
    try:
        with conn, conn.cursor() as cur:
            cur.execute(sql, params)
            try:
                return list(cur.fetchall())
            except Exception:
                return []
    finally:
        conn.close()


def engagement_with_goal(
    *, assets: int = 1, asset_prefix: str = "host"
) -> tuple[str, DispatcherGraph, list[dict], dict]:
    engagement_id = str(uuid.uuid4())
    create_engagement(engagement_id)
    d = dispatcher()
    goal = d.create_node(
        engagement_id,
        GraphNodeKind.GOAL,
        payload={"objective": "prove authorization across tenant boundaries"},
    )
    created = [
        d.ensure_asset(
            f"{asset_prefix}{i}.example.com", "subdomain", scope_id=engagement_id
        )
        for i in range(assets)
    ]
    return engagement_id, d, created, goal


def add_fact(dispatcher: DispatcherGraph, engagement_id: str, summary: str) -> dict:
    node = dispatcher.create_node(
        engagement_id,
        GraphNodeKind.FACT,
        payload={"summary": summary},
        origin="worker",
    )
    return node


class ScriptedLLMClient:
    """Provider-boundary stand-in for LLMClient with scripted replies."""

    def __init__(
        self,
        replies: list[Any],
        *,
        provider: str = "test-provider",
        model: str = "test-model",
        available: bool = True,
        input_tokens: int = 120,
        output_tokens: int = 80,
        cost_usd: float = 0.001,
    ) -> None:
        self.replies = list(replies)
        self.provider = provider
        self.model = model
        self._available = available
        self.input_tokens = input_tokens
        self.output_tokens = output_tokens
        self.cost_usd = cost_usd
        self.calls: list[dict[str, Any]] = []

    def is_available(self) -> bool:
        return self._available

    def chat_sync(self, messages, **kwargs):
        self.calls.append({"messages": messages, "kwargs": kwargs})
        if not self.replies:
            raise RuntimeError("no scripted reply left")
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        if not isinstance(reply, str):
            reply = json.dumps(reply)
        return LLMResponse(
            text=reply,
            input_tokens=self.input_tokens,
            output_tokens=self.output_tokens,
            cost_usd=self.cost_usd,
        )

    @property
    def last_prompt(self) -> str:
        return self.calls[-1]["messages"][-1]["content"]


def decision(
    *,
    proposals: list[dict[str, Any]] | None = None,
    hypotheses: list[dict[str, Any]] | None = None,
    no_new_work: bool = False,
    rationale: str = "",
) -> dict[str, Any]:
    return {
        "assessment": {
            "established": ["known facts assessed"],
            "uncertainties": ["what remains to establish"],
            "evidence_gaps": ["uncovered direction"],
            "negative_results": [],
        },
        "hypotheses": hypotheses or [],
        "proposals": proposals or [],
        "no_new_work": no_new_work,
        "no_new_work_rationale": rationale,
    }
