"""Cross-tool/pass observation identity and provenance (Phase 10 P10-1/P10-2)."""

from __future__ import annotations

from agent.engagement_observations import EngagementObservationStore, Observation
from agent.observation_index import get_observation_index
from orchestrator_pkg.scan import _finding_fingerprint


def _index(tmp_path):
    return get_observation_index(
        str(tmp_path / "observations.db"), force_backend="sqlite"
    )


class TestObservationIndex:
    def test_same_observation_from_two_tools_merges_provenance(self, tmp_path):
        index = _index(tmp_path)
        first = index.record(
            "ENG-1",
            kind="endpoint",
            value="https://api.test/admin",
            source_tool="httpx",
            action_id="a-1",
            pass_id="RUN-1",
            sequence=1,
        )
        second = index.record(
            "ENG-1",
            kind="endpoint",
            value="https://api.test/admin",
            source_tool="katana",
            action_id="a-2",
            pass_id="RUN-1",
            sequence=2,
        )
        assert first.created is True
        assert second.created is False
        assert second.merged is True
        entries = index.entries("ENG-1")
        assert len(entries) == 1
        provenance = entries[0]["provenance"]
        assert {item["source_tool"] for item in provenance} == {"httpx", "katana"}
        assert entries[0]["source_count"] == 2
        index.close()

    def test_same_tool_in_two_passes_keeps_both_sources(self, tmp_path):
        index = _index(tmp_path)
        for pass_id, sequence in (("RUN-1", 1), ("RUN-2", 9)):
            index.record(
                "ENG-1",
                kind="parameter",
                value="id",
                endpoint="https://api.test/item",
                parameter="id",
                source_tool="ffuf",
                action_id="same-action",
                pass_id=pass_id,
                sequence=sequence,
            )
        entries = index.entries("ENG-1")
        assert len(entries) == 1
        assert {item["pass_id"] for item in entries[0]["provenance"]} == {
            "RUN-1",
            "RUN-2",
        }
        index.close()

    def test_distinct_parameters_remain_separate(self, tmp_path):
        index = _index(tmp_path)
        for parameter in ("id", "redirect"):
            index.record(
                "ENG-1",
                kind="parameter",
                value=parameter,
                endpoint="https://api.test/item",
                parameter=parameter,
                source_tool="ffuf",
            )
        assert len(index.entries("ENG-1")) == 2
        index.close()

    def test_distinct_payloads_remain_separate(self, tmp_path):
        index = _index(tmp_path)
        for payload in ("' OR 1=1", "../../etc/passwd"):
            index.record(
                "ENG-1",
                kind="finding",
                value="injection",
                endpoint="https://api.test/item",
                finding_type="sqli",
                payload=payload,
                source_tool="sqlmap",
            )
        assert len(index.entries("ENG-1")) == 2
        index.close()


class TestInMemoryObservationMerge:
    def test_duplicate_keeps_both_sources(self):
        store = EngagementObservationStore()
        first = Observation(
            engagement_id="ENG-1",
            kind="endpoint",
            value="https://api.test/admin",
            source_tool="httpx",
            action_id="a-1",
        )
        second = Observation(
            engagement_id="ENG-1",
            kind="endpoint",
            value="https://api.test/admin",
            source_tool="katana",
            action_id="a-2",
        )
        assert store.record(first) is True
        assert store.record(second) is False
        records = store.records("ENG-1", ["endpoint"])
        assert len(records) == 1
        assert {item["source_tool"] for item in records[0].sources} == {
            "httpx",
            "katana",
        }


class TestFindingFingerprint:
    def test_source_tool_does_not_change_identity(self):
        base = {
            "type": "sqli",
            "endpoint": "https://api.test/item",
            "parameter": "id",
            "payload": "' OR 1=1",
        }
        assert _finding_fingerprint(
            {**base, "source_tool": "sqlmap"}
        ) == _finding_fingerprint({**base, "source_tool": "nuclei"})

    def test_parameter_and_payload_change_identity(self):
        base = {"type": "sqli", "endpoint": "https://api.test/item"}
        first = {**base, "parameter": "id", "payload": "a"}
        second = {**base, "parameter": "id", "payload": "b"}
        third = {**base, "parameter": "redirect", "payload": "a"}
        assert len(
            {
                _finding_fingerprint(first),
                _finding_fingerprint(second),
                _finding_fingerprint(third),
            }
        ) == 3


class TestContinuityObservationMerge:
    def test_reducer_keeps_later_source_for_same_observation(self):
        from agent.continuity_memory import EngagementMemory, apply_event
        from agent.continuity_repository import OBSERVATION_RECORDED, ContinuityEvent

        memory = EngagementMemory(engagement_id="ENG-1")
        first = ContinuityEvent(
            engagement_id="ENG-1",
            sequence=1,
            event_type=OBSERVATION_RECORDED,
            tool="httpx",
            payload={"kind": "endpoint", "value": "https://api.test/admin"},
        )
        second = ContinuityEvent(
            engagement_id="ENG-1",
            sequence=2,
            event_type=OBSERVATION_RECORDED,
            tool="katana",
            payload={"kind": "endpoint", "value": "https://api.test/admin"},
        )
        assert apply_event(memory, first) is None
        assert apply_event(memory, second) is None
        assert len(memory.observations) == 1
        sources = memory.observations[0]["sources"]
        assert {item["source_tool"] for item in sources} == {"httpx", "katana"}
