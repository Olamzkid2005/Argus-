"""Wiring tests for the `argus vulnbank` operator surface."""

from __future__ import annotations

import json

from cli.cmd.vulnbank import cmd_vulnbank
from cli.main import build_parser


def _parse(argv: list[str]):
    return build_parser().parse_args(argv)


def test_vulnbank_flows_lists_templates(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    assert cmd_vulnbank(_parse(["vulnbank", "flows", "--json"])) == 0
    flows = json.loads(capsys.readouterr().out)
    assert any(item["id"] == "bill-history-bola" for item in flows)


def test_vulnbank_provisioning_and_rate_limit_approvals(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    assert cmd_vulnbank(
        _parse(["vulnbank", "provision-enable", "eng-1", "--max-accounts", "2"])
    ) == 0
    record = json.loads(capsys.readouterr().out)
    assert record["enabled"] is True

    assert cmd_vulnbank(
        _parse(
            [
                "vulnbank",
                "provision-approve",
                "eng-1",
                "--approved-by",
                "operator-1",
            ]
        )
    ) == 0
    assert json.loads(capsys.readouterr().out)["approved_by"] == "operator-1"

    assert cmd_vulnbank(
        _parse(
            [
                "vulnbank",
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


def test_vulnbank_flow_approval_and_lab_target(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_DATA_DIR", str(tmp_path / "data"))
    assert cmd_vulnbank(
        _parse(
            [
                "vulnbank",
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

    assert cmd_vulnbank(
        _parse(
            [
                "vulnbank",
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


def test_vulnbank_promotion_gate_passes(capsys):
    assert cmd_vulnbank(_parse(["vulnbank", "promotion-gate"])) == 0
    assert "OK" in capsys.readouterr().out
