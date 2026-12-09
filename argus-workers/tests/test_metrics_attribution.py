"""Phase 5 provider/model attribution and unavailable semantics."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from metrics.assessment_metrics import _provider_model_breakdown


def test_provider_model_breakdown_groups_phase_provider_model():
    rows = [
        ("recon", "openai", "gpt-4o-mini", 3, 100, 50, 0.01),
        ("recon", "anthropic", "claude", 1, 20, 10, 0.02),
    ]
    result = _provider_model_breakdown(rows)
    assert result.available is True
    assert len(result.rows) == 2
    assert result.rows[0]["phase"] == "recon"
    assert result.rows[1]["provider"] == "anthropic"
    assert result.rows[0]["decisions"] == 3


def test_provider_model_breakdown_is_unavailable_not_zero():
    result = _provider_model_breakdown([])
    assert result.available is False
    assert result.reason == "no_agent_decisions"
    assert result.rows == ()


def test_decision_repository_persists_provider_model_and_pass_id():
    from database.repositories.agent_decision_repository import (
        AgentDecisionRepository,
    )

    cursor = MagicMock()
    cursor.fetchone.return_value = ("00000000-0000-0000-0000-000000000001",)
    context = MagicMock()
    context.__enter__.return_value = cursor
    context.__exit__.return_value = False

    with patch(
        "database.repositories.agent_decision_repository.db_cursor",
        return_value=context,
    ):
        repo = AgentDecisionRepository("postgresql://test")
        repo.log_decision(
            engagement_id="550e8400-e29b-41d4-a716-446655440000",
            phase="recon",
            iteration=1,
            tool_selected="nuclei",
            arguments={},
            llm_provider="openai",
            llm_model="gpt-4o-mini",
            assessment_pass_id="pass-1",
        )

    sql = cursor.execute.call_args[0][0]
    params = cursor.execute.call_args[0][1]
    assert "llm_provider" in sql
    assert "llm_model" in sql
    assert "assessment_pass_id" in sql
    assert "openai" in params
    assert "pass-1" in params
