"""Tests for tools.verification.evidence_collector — Category: class"""

from pathlib import Path

from tools.verification.evidence_collector import VerificationEvidenceCollector


class TestVerificationEvidenceCollector:
    """Tests for the VerificationEvidenceCollector class."""

    def test_instantiation(self):
        """Default instantiation succeeds."""
        instance = VerificationEvidenceCollector()
        assert instance is not None

    def test_str_repr(self):
        """String and repr work on instantiated object."""
        instance = VerificationEvidenceCollector()
        assert isinstance(str(instance), str)
        assert isinstance(repr(instance), str)

    def test_repeated_collection_does_not_overwrite_artifacts(self, tmp_path):
        collector = VerificationEvidenceCollector(output_dir=str(tmp_path))
        finding = {"id": "f-1"}

        first = collector.collect(
            finding, {"evidence": {"response": {"attempt": 1}}}
        )
        second = collector.collect(
            finding, {"evidence": {"response": {"attempt": 2}}}
        )

        first_paths = {item["path"] for item in first["artifacts"]}
        second_paths = {item["path"] for item in second["artifacts"]}
        assert first_paths.isdisjoint(second_paths)
        assert all(Path(path).is_file() for path in first_paths | second_paths)
        first_response = next(
            Path(item["path"])
            for item in first["artifacts"]
            if item["path"].endswith("response.json")
        )
        assert '"attempt": 1' in first_response.read_text(encoding="utf-8")

    def test_finding_id_cannot_escape_output_directory(self, tmp_path):
        root = tmp_path / "evidence"
        collector = VerificationEvidenceCollector(output_dir=str(root))

        evidence = collector.collect(
            {"id": "../../outside"}, {"evidence": {"x": 1}}
        )

        resolved_root = root.resolve()
        for item in evidence["artifacts"]:
            path = Path(item["path"]).resolve()
            assert resolved_root in path.parents
        assert not (tmp_path / "outside").exists()

    def test_default_directory_reads_argus_evidence_dir(self, tmp_path, monkeypatch):
        target = tmp_path / "env-evidence"
        monkeypatch.setenv("ARGUS_EVIDENCE_DIR", str(target))
        collector = VerificationEvidenceCollector()

        evidence = collector.collect({"id": "f-env"}, {"evidence": {"x": 1}})

        assert all(
            str(target.resolve()) in str(Path(item["path"]).resolve())
            for item in evidence["artifacts"]
        )
