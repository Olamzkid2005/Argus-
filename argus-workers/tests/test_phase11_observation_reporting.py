"""Mapped observations in the threat report (Phase 11.2.3, contract P-D).

``detection.mapping.map_observations`` existed with no production caller: the
threat footprint derived its ATT&CK section from findings alone, so nothing the
assessment had actually *observed* during reconnaissance (endpoints, parameters,
auth contexts, failed attempts) could reach a report.

These tests pin the integration contract, in both directions:

* mapped observations reach the generated footprint **and** the rendered
  markdown, with their provenance intact;
* the finding-derived ATT&CK output does not change when observations are
  supplied or withheld, so existing reports stay comparable;
* observation-derived techniques are reported separately from finding-derived
  ones. Merging them would launder an inferred observation into the same list a
  reproduced finding occupies, which is exactly the over-claiming the footprint
  exists to prevent;
* empty or unmappable input invents nothing.
"""

from __future__ import annotations

from detection.footprint import build_footprint, render_markdown

TARGET = "https://app.example/"

#: An observation as the durable index returns it: reconnaissance facts, no
#: proof status, so every association must come out ``inferred``.
OBSERVATIONS = [
    {
        "kind": "endpoint",
        "value": "https://app.example/admin",
        "endpoint": "https://app.example/admin",
        "source_tool": "httpx",
    },
    {
        "kind": "parameter",
        "value": "id",
        "parameter": "id",
        "source_tool": "ffuf",
    },
    {
        "kind": "failure",
        "value": "https://app.example/admin",
        "source_tool": "nuclei",
    },
]

FINDINGS = [
    {
        "finding_type": "sqli",
        "endpoint": "https://app.example/item",
        "source_tool": "sqlmap",
        "proof_status": "reproduced",
    }
]


def _observation_block(footprint: dict) -> dict:
    return (footprint.get("attack") or {}).get("from_observations") or {}


# ---------------------------------------------------------------------------
# Observations reach the report
# ---------------------------------------------------------------------------


def test_mapped_observations_reach_the_footprint() -> None:
    footprint = build_footprint(TARGET, FINDINGS, observations=OBSERVATIONS)

    block = _observation_block(footprint)
    techniques = {item["technique_id"] for item in block.get("mappings") or []}
    assert {"T1590", "T1592", "T1595"} <= techniques, (
        "endpoint, parameter and failure observations must each map to their "
        "pinned technique"
    )
    assert footprint["derived_from"]["observations"] == len(OBSERVATIONS)


def test_mapped_observations_reach_the_rendered_report() -> None:
    markdown = render_markdown(
        build_footprint(TARGET, FINDINGS, observations=OBSERVATIONS)
    )
    assert "T1590" in markdown, "mapped observations must appear in the report"
    assert "from observations" in markdown.lower()


def test_observation_provenance_survives_into_the_report() -> None:
    """A claim must stay traceable to the observations that support it."""
    footprint = build_footprint(TARGET, FINDINGS, observations=OBSERVATIONS)
    for mapping in _observation_block(footprint)["mappings"]:
        assert mapping["source_observation_ids"], (
            "every observation-derived mapping must name its source observations"
        )
        assert mapping["rule_id"] and mapping["rule_version"]
        assert mapping["vocabulary_version"]


# ---------------------------------------------------------------------------
# No over-claiming
# ---------------------------------------------------------------------------


def test_observations_are_not_promoted_to_finding_proof() -> None:
    """Reconnaissance facts are inferred; they must never join the observed list."""
    footprint = build_footprint(TARGET, FINDINGS, observations=OBSERVATIONS)
    attack = footprint["attack"]

    finding_techniques = {m["technique_id"] for m in attack["observed"] + attack["inferred"]}
    block = _observation_block(footprint)
    for mapping in block["mappings"]:
        assert mapping["mapping_kind"] == "inferred", (
            "an observation without reproduced proof and evidence is inferred"
        )
        assert mapping["technique_id"] not in finding_techniques, (
            "an observation-derived technique must not be merged into the "
            "finding-derived lists; that would make it read as finding evidence"
        )
        assert mapping["technique_id"] not in {m["technique_id"] for m in attack["observed"]}


def test_finding_output_is_unchanged_by_observations() -> None:
    """Adding observations must not move the finding-derived numbers."""
    without = build_footprint(TARGET, FINDINGS)
    with_obs = build_footprint(TARGET, FINDINGS, observations=OBSERVATIONS)

    assert without["attack"]["observed"] == with_obs["attack"]["observed"]
    assert without["attack"]["inferred"] == with_obs["attack"]["inferred"]
    assert without["attack"]["counts"] == with_obs["attack"]["counts"]
    assert without["vulnerabilities"] == with_obs["vulnerabilities"]
    assert without["assets"] == with_obs["assets"]


def test_reproduced_observation_can_be_observed_without_being_a_finding() -> None:
    """A verified observation is reported as observed, in its own list."""
    proof = {
        "kind": "endpoint",
        "value": "https://app.example/api/x",
        "proof_status": "reproduced",
        "contract_id": "sql-injection-differential-response",
        "evidence_refs": ["artifact:req", "artifact:res"],
        "source_tool": "sqlmap",
    }
    footprint = build_footprint(TARGET, FINDINGS, observations=[proof])
    block = _observation_block(footprint)
    mapping = block["mappings"][0]

    assert mapping["mapping_kind"] == "observed"
    assert mapping["contract_id"] == "sql-injection-differential-response"
    assert mapping["evidence_refs"] == ["artifact:req", "artifact:res"]
    # Still not laundered into the finding list.
    assert mapping["technique_id"] not in {
        m["technique_id"] for m in footprint["attack"]["observed"]
    }


# ---------------------------------------------------------------------------
# Empty and unmappable input
# ---------------------------------------------------------------------------


def test_no_observations_leaves_the_report_as_it_was() -> None:
    baseline = build_footprint(TARGET, FINDINGS)
    assert "from_observations" not in (baseline.get("attack") or {})
    assert "observations" not in baseline["derived_from"]


def test_empty_observation_list_adds_nothing() -> None:
    footprint = build_footprint(TARGET, FINDINGS, observations=[])
    block = _observation_block(footprint)
    assert block.get("mappings") == []
    assert block.get("counts", {}).get("observations_mapped") == 0
    markdown = render_markdown(footprint)
    assert "T1590" not in markdown


def test_unmappable_observations_are_counted_not_invented() -> None:
    footprint = build_footprint(
        TARGET,
        FINDINGS,
        observations=[{"kind": "imaginary", "value": "x"}, {"nonsense": True}],
    )
    block = _observation_block(footprint)
    assert block["mappings"] == []
    assert block["counts"]["observations_unmapped"] == 2


def test_observation_limitations_are_carried_into_the_report() -> None:
    footprint = build_footprint(TARGET, FINDINGS, observations=OBSERVATIONS)
    assert _observation_block(footprint)["limitations"], (
        "the mapping contract's own limitations must travel with the result"
    )


# ---------------------------------------------------------------------------
# Findings-only reports keep working
# ---------------------------------------------------------------------------


def test_report_still_builds_with_no_findings_and_no_observations() -> None:
    footprint = build_footprint("", [])
    assert footprint["attack"]["observed"] == []
    markdown = render_markdown(footprint)
    assert "Threat footprint" in markdown


# ---------------------------------------------------------------------------
# The production report path, end to end
# ---------------------------------------------------------------------------


def _seed_index(db_path: str, engagement_id: str) -> None:
    """Record observations through the real durable index."""
    from agent.observation_index import get_observation_index, reset_observation_index

    reset_observation_index()
    index = get_observation_index(db_path, force_backend="sqlite")
    index.record(
        engagement_id,
        kind="endpoint",
        value="https://app.example/admin",
        endpoint="https://app.example/admin",
        source_tool="httpx",
    )
    index.record(
        engagement_id,
        kind="parameter",
        value="id",
        parameter="id",
        source_tool="ffuf",
    )
    index.close()
    reset_observation_index()


def test_report_cli_reports_observations_from_the_real_index(tmp_path, monkeypatch) -> None:
    """The report command, not just build_footprint, must include them."""
    from cli.cmd.report import _threat_footprint, _threat_section

    db_path = str(tmp_path / "assessments.db")
    engagement = "ENG-phase11-pd"
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_LOCAL_DB", db_path)
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", db_path)
    _seed_index(db_path, engagement)

    summary = {"target_url": TARGET}
    footprint = _threat_footprint(engagement, summary, FINDINGS)
    assert footprint is not None, "precondition: the footprint must build"

    block = _observation_block(footprint)
    assert block["mappings"], (
        "observations recorded in the durable index must reach the report"
    )
    assert {"T1590", "T1592"} <= {
        m["technique_id"] for m in block["mappings"]
    }

    # The JSON threat block carries them too, with provenance.
    section = _threat_section(footprint)
    assert section["from_observations"]["mappings"]
    for entry in section["from_observations"]["mappings"]:
        assert entry["source_observation_ids"], (
            "a serialised observation mapping must name its source observations"
        )


def test_report_cli_with_an_empty_index_is_unchanged(tmp_path, monkeypatch) -> None:
    """No stored observations must reproduce the findings-only report exactly."""
    from cli.cmd.report import _threat_footprint

    db_path = str(tmp_path / "assessments.db")
    monkeypatch.setenv("ARGUS_LOCAL_MODE", "1")
    monkeypatch.setenv("ARGUS_LOCAL_DB", db_path)
    monkeypatch.setenv("ARGUS_CONTINUITY_DB", db_path)

    footprint = _threat_footprint("ENG-empty", {"target_url": TARGET}, FINDINGS)
    assert footprint is not None
    assert "from_observations" not in footprint["attack"]
    assert "observations" not in footprint["derived_from"]


def test_unreadable_index_costs_the_block_not_the_report(monkeypatch) -> None:
    """A broken index must lose the observation block, never the report."""
    import agent.observation_index as index_module
    from cli.cmd import report as report_module

    def _boom(*args, **kwargs):
        raise RuntimeError("index exploded")

    # Fail at the real seam: the loader asks the index module for an index.
    monkeypatch.setattr(index_module, "get_observation_index", _boom)

    assert report_module._load_observations("ENG-broken") is None

    footprint = report_module._threat_footprint(
        "ENG-broken", {"target_url": TARGET}, FINDINGS
    )
    assert footprint is not None, "the report must still build"
    assert "from_observations" not in footprint["attack"]
    # And the finding-derived report is intact.
    assert footprint["derived_from"]["findings"] == len(FINDINGS)
