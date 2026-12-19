"""Wiring tests for the `argus business-flows` operator surface."""

from __future__ import annotations

import json

from cli.cmd.flows import cmd_flows
from cli.main import build_parser


def _parse(argv: list[str]):
    return build_parser().parse_args(argv)


def test_flows_lists_templates(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    assert cmd_flows(_parse(["business-flows", "flows", "--json"])) == 0
    flows = json.loads(capsys.readouterr().out)
    assert any(item["id"] == "bill-history-bola" for item in flows)
    assert {item["domain"] for item in flows} >= {"banking", "ecommerce"}
    assert all(item["id"] for item in flows)


def test_flows_filters_by_domain_and_tag(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    assert cmd_flows(_parse(["business-flows", "flows", "--json", "--domain", "ecommerce"])) == 0
    flows = json.loads(capsys.readouterr().out)
    assert [item["id"] for item in flows] == ["ecommerce-cart-negative-quantity"]

    assert cmd_flows(_parse(["business-flows", "flows", "--json", "--tag", "ecommerce"])) == 0
    assert [item["id"] for item in json.loads(capsys.readouterr().out)] == [
        "ecommerce-cart-negative-quantity"
    ]

    assert cmd_flows(_parse(["business-flows", "flows", "--domain", "nope"])) == 1
    assert "no flow templates" in capsys.readouterr().err


def test_flows_provisioning_and_rate_limit_approvals(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    assert cmd_flows(
        _parse(["business-flows", "provision-enable", "eng-1", "--max-accounts", "2"])
    ) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["enabled"] is True

    assert cmd_flows(
        _parse(
            [
                "business-flows",
                "provision-approve",
                "eng-1",
                "--approved-by",
                "operator-1",
            ]
        )
    ) == 0
    assert json.loads(capsys.readouterr().out)["approved_by"] == "operator-1"

    assert cmd_flows(
        _parse(
            [
                "business-flows",
                "rate-limit-approve",
                "eng-1",
                "login",
                "--approved-by",
                "operator-1",
                "--target",
                "https://app.example.com",
            ]
        )
    ) == 0
    assert json.loads(capsys.readouterr().out)["endpoint_class"] == "login"


def test_flows_flow_approval_and_lab_target(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    assert cmd_flows(
        _parse(
            [
                "business-flows",
                "lab-approve",
                "eng-1",
                "--target",
                "https://lab.example.com",
                "--approved-by",
                "operator-1",
            ]
        )
    ) == 0
    assert json.loads(capsys.readouterr().out)["approved_by"] == "operator-1"

    assert cmd_flows(
        _parse(
            [
                "business-flows",
                "flow-approve",
                "eng-1",
                "bill-history-bola",
                "--target",
                "https://lab.example.com",
                "--approved-by",
                "operator-1",
            ]
        )
    ) == 0
    approval = json.loads(capsys.readouterr().out)
    assert approval["flow_id"] == "bill-history-bola"
    assert approval["approved_by"] == "operator-1"
    assert approval["flow_sha256"]


def test_flows_promotion_gate_passes(capsys):
    assert cmd_flows(_parse(["business-flows", "promotion-gate"])) == 0
    assert "OK" in capsys.readouterr().out


def test_flows_flow_run_dry_run_executes_dispatch(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_RUN_DB", str(tmp_path / "assessments.db"))
    rc = cmd_flows(
        _parse(
            [
                "business-flows",
                "flow-run",
                "eng-1",
                "bill-history-bola",
                "--target",
                "https://lab.example.com",
                "--dry-run",
            ]
        )
    )
    assert rc == 0
    output = json.loads(capsys.readouterr().out)
    assert output["flow_id"] == "bill-history-bola"
    assert output["dry_run"] is True
    assert output["requests_sent"] == 0


def test_flows_health_dispatches_tool_health_check(capsys):
    assert cmd_flows(_parse(["business-flows", "health", "--json"])) == 0
    results = json.loads(capsys.readouterr().out)
    names = {item["tool"] for item in results}
    assert "browser-verifier:bola" in names
    assert "ai-surface" in names


def test_flows_regression_dry_run_dispatches_matrix(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    assert (
        cmd_flows(
            _parse(
                [
                    "business-flows",
                    "regression",
                    "--target",
                    "https://lab.test",
                    "--dry-run",
                    "--json",
                ]
            )
        )
        == 0
    )
    summary = json.loads(capsys.readouterr().out)
    assert summary["dry_run"] is True
    assert summary["counts"]["coverage_status"]["verified"] == 0
    assert summary["counts"]["coverage_status"]["not_executed"] >= 14
