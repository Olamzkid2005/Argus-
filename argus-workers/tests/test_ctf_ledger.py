"""Durable CTF objective and per-flag ledger tests."""

from __future__ import annotations

from tools.ctf_ledger import (
    apply_updates,
    infer_flag_total,
    ledger_summary,
    load_ledger,
)


def test_ctf_ledger_tracks_each_flag_and_persists(tmp_path):
    db_path = tmp_path / "ctf.db"

    created = apply_updates(
        "eng-ctf",
        objective="Capture all 4 CTF flags on the target",
        flags_total=4,
        db_path=db_path,
    )
    assert created["errors"] == []
    assert created["declared_flags"] == 4
    assert [flag["flag_id"] for flag in created["flags"]] == [
        "flag-1",
        "flag-2",
        "flag-3",
        "flag-4",
    ]
    summary = ledger_summary(created)
    assert summary["tracked"] is True
    assert summary["total_flags"] == 4
    assert summary["captured_flags"] == 0
    assert summary["remaining_flags"] == 4
    assert summary["complete"] is False

    # A captured claim with no value and no evidence is refused.
    refused = apply_updates(
        "eng-ctf",
        flag_updates=[{"flag_id": "flag-1", "status": "captured"}],
        db_path=db_path,
    )
    assert refused["errors"]
    assert "flag-1" in refused["errors"][0]
    assert load_ledger("eng-ctf", db_path=db_path)["flags"][0]["status"] == "not_started"

    # A value or evidence reference records the capture.
    captured = apply_updates(
        "eng-ctf",
        flag_updates=[
            {
                "flag_id": "flag-1",
                "label": "Partner portal leak",
                "status": "captured",
                "value": "flag{first}",
                "evidence_ref": "evidence/flag-1.txt",
            },
            {"flag_id": "flag-2", "status": "in_progress", "note": "tried JWT confusion"},
        ],
        db_path=db_path,
    )
    assert captured["errors"] == []
    summary = ledger_summary(captured)
    assert summary["captured_flags"] == 1
    assert summary["remaining_flags"] == 3
    assert summary["complete"] is False

    reloaded = ledger_summary(load_ledger("eng-ctf", db_path=db_path))
    flags = {flag["flag_id"]: flag for flag in reloaded["flags"]}
    assert flags["flag-1"]["status"] == "captured"
    assert flags["flag-1"]["value"] == "flag{first}"
    assert flags["flag-1"]["evidence_ref"] == "evidence/flag-1.txt"
    assert flags["flag-1"]["label"] == "Partner portal leak"
    assert flags["flag-2"]["status"] == "in_progress"
    assert flags["flag-3"]["status"] == "not_started"

    # An evidence reference alone is enough to capture a flag.
    evidence_only = apply_updates(
        "eng-ctf",
        flag_updates=[
            {"flag_id": "flag-2", "status": "captured", "evidence_ref": "evidence/flag-2.png"},
            {"flag_id": "flag-3", "status": "captured", "value": "flag{third}"},
            {"flag_id": "flag-4", "status": "captured", "value": "flag{fourth}"},
        ],
        db_path=db_path,
    )
    assert evidence_only["errors"] == []
    done = ledger_summary(load_ledger("eng-ctf", db_path=db_path))
    assert done["captured_flags"] == 4
    assert done["remaining_flags"] == 0
    assert done["complete"] is True
    assert done["status"] == "completed"


def test_ctf_flag_update_accepts_json_and_rejects_bad_status(tmp_path):
    db_path = tmp_path / "ctf.db"
    result = apply_updates(
        "eng-ctf-2",
        flags_total=2,
        flag_updates='[{"flag_id": "flag-2", "value": "flag{two}"}]',
        db_path=db_path,
    )
    assert result["errors"] == []
    assert ledger_summary(result)["captured_flags"] == 1

    bad = apply_updates(
        "eng-ctf-2",
        flag_updates=[{"flag_id": "flag-1", "status": "maybe"}],
        db_path=db_path,
    )
    assert bad["errors"]
    reloaded = ledger_summary(load_ledger("eng-ctf-2", db_path=db_path))
    assert reloaded["captured_flags"] == 1
    assert reloaded["flags"][0]["status"] == "not_started"


def test_infer_flag_total_reads_ctf_objective():
    assert infer_flag_total("Capture all 4 CTF flags on target") == 4
    assert infer_flag_total("flags: 3") == 3
    assert infer_flag_total("find 2 challenges") == 2
    assert infer_flag_total("check login") == 0
