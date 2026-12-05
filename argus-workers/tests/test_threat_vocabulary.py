"""Tests for detection.vocabulary — the pinned threat vocabulary contract.

These tests pin the provenance the mapping relies on (ATT&CK release, commit,
licence, attribution) and prove the loader fails closed instead of degrading
into an empty vocabulary.
"""

import json

import pytest

from detection.vocabulary import (
    CATALOG_PATH,
    ThreatVocabularyError,
    get_vocabulary,
    load_vocabulary,
    normalize_finding_type,
)


def _catalogue() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def _write(tmp_path, raw: dict):
    path = tmp_path / "threat_vocabulary.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    return path


class TestPinnedCatalogue:
    """The provenance a consumer can check without trusting this code."""

    def test_attack_source_pins_release_and_commit(self):
        vocab = get_vocabulary()
        assert vocab.attack_version == "20.1"
        assert vocab.attack_source["ref"] == "v20.1"
        commit = vocab.attack_source["commit"]
        assert len(commit) == 40
        int(commit, 16)

    def test_licence_and_attribution_are_recorded(self):
        vocab = get_vocabulary()
        assert "Terms of Use" in vocab.licence["name"]
        assert "MITRE" in vocab.attribution()
        assert "non-exclusive" in vocab.licence["grant"]

    def test_vocabulary_version_is_declared(self):
        vocab = get_vocabulary()
        assert vocab.vocabulary_version == "1.0.0"
        assert vocab.schema_version == 1

    def test_phase_9_boundary_is_data_not_prose(self):
        raw = _catalogue()
        interface = raw["phase_9_interface"]
        assert "Phase 9" in interface["taxonomy_owner"]
        assert "must not" in interface["rule"]
        assert "not implemented" in interface["status"]
        assert "threat-intelligence" in interface["rule"].lower()

    def test_every_rule_names_a_technique_in_the_vocabulary(self):
        vocab = get_vocabulary()
        for rule in vocab.rules:
            assert rule.technique_id in vocab.techniques

    def test_every_observed_rule_requires_reproduction_evidence(self):
        vocab = get_vocabulary()
        observed = [rule for rule in vocab.rules if rule.mapping_kind == "observed"]
        assert observed, "the vocabulary must be able to describe observed behaviour"
        for rule in observed:
            assert rule.requires
            assert rule.evidence_refs
            kinds = {predicate.get("kind") for predicate in rule.requires}
            assert kinds & {"proof_status_in", "contract_id_in"}

    def test_every_rule_declares_id_and_version(self):
        vocab = get_vocabulary()
        for rule in vocab.rules:
            assert rule.rule_id.startswith("argus.attack.rule.")
            assert rule.rule_version
            assert 0.0 <= rule.confidence <= 1.0

    def test_technique_lookup_is_exact_and_bounded(self):
        vocab = get_vocabulary()
        assert vocab.technique("T1190") is not None
        assert vocab.technique("t1190") is not None
        assert vocab.technique("T9999") is None

    def test_finding_type_normalisation(self):
        assert normalize_finding_type("sql-injection") == "SQL_INJECTION"
        assert normalize_finding_type(" Known  Vulnerability ") == "KNOWN_VULNERABILITY"
        assert normalize_finding_type(None) == ""


class TestFailClosed:
    """A broken catalogue raises rather than mapping nothing."""

    def test_missing_catalogue_raises(self, tmp_path):
        with pytest.raises(ThreatVocabularyError, match="not found"):
            load_vocabulary(tmp_path / "absent.json")

    def test_unparseable_catalogue_raises(self, tmp_path):
        path = tmp_path / "threat_vocabulary.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(ThreatVocabularyError, match="unreadable"):
            load_vocabulary(path)

    def test_unsupported_schema_version_raises(self, tmp_path):
        raw = _catalogue()
        raw["schema_version"] = 2
        with pytest.raises(ThreatVocabularyError, match="schema_version"):
            load_vocabulary(_write(tmp_path, raw))

    def test_short_commit_is_not_a_pin(self, tmp_path):
        raw = _catalogue()
        raw["attack"]["source"]["commit"] = "f59b03e"
        with pytest.raises(ThreatVocabularyError, match="40-character"):
            load_vocabulary(_write(tmp_path, raw))

    def test_technique_with_unknown_tactic_raises(self, tmp_path):
        raw = _catalogue()
        raw["techniques"][0]["tactics"] = ["not-a-tactic"]
        with pytest.raises(ThreatVocabularyError, match="unknown tactic"):
            load_vocabulary(_write(tmp_path, raw))

    def test_rule_citing_unknown_technique_raises(self, tmp_path):
        raw = _catalogue()
        rule = raw["rules"][0]
        rule["technique_id"] = "T9999"
        with pytest.raises(ThreatVocabularyError, match="not in this vocabulary"):
            load_vocabulary(_write(tmp_path, raw))

    def test_unknown_predicate_kind_raises(self, tmp_path):
        raw = _catalogue()
        observed = next(
            rule for rule in raw["rules"] if rule["mapping_kind"] == "observed"
        )
        observed["match"]["requires"] = [{"kind": "always_true"}]
        with pytest.raises(ThreatVocabularyError, match="unknown predicate kind"):
            load_vocabulary(_write(tmp_path, raw))

    def test_observed_rule_without_evidence_raises(self, tmp_path):
        raw = _catalogue()
        observed = next(
            rule for rule in raw["rules"] if rule["mapping_kind"] == "observed"
        )
        observed["match"]["requires"] = []
        with pytest.raises(
            ThreatVocabularyError, match="observed rule must require"
        ):
            load_vocabulary(_write(tmp_path, raw))

    def test_observed_rule_without_refs_raises(self, tmp_path):
        raw = _catalogue()
        observed = next(
            rule for rule in raw["rules"] if rule["mapping_kind"] == "observed"
        )
        observed["evidence_refs"] = []
        with pytest.raises(
            ThreatVocabularyError, match="evidence it rests on"
        ):
            load_vocabulary(_write(tmp_path, raw))

    def test_duplicate_rule_id_raises(self, tmp_path):
        raw = _catalogue()
        raw["rules"].append(json.loads(json.dumps(raw["rules"][0])))
        with pytest.raises(ThreatVocabularyError, match="duplicate rule"):
            load_vocabulary(_write(tmp_path, raw))
