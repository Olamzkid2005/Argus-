"""Tests for parsers.parsers.hydra — Category: parser"""

from parsers.parsers.hydra import HydraParser

_SAMPLE_LINE = (
    "[18771][http-post-form] host: 127.0.0.1   misc: /login:username=^USER^&password=^PASS^"
    "   login: admin   password:password123"
)


class TestHydraParser:
    """Tests for the HydraParser parser."""

    def setup_method(self):
        self.parser = HydraParser()

    def test_empty_input(self):
        assert self.parser.parse("") == []

    def test_malformed_input(self):
        assert self.parser.parse("NOT A VALID INPUT") == []

    def test_parses_valid_input(self):
        raw = "hydra: login URL: http://127.0.0.1:18771/login\n" + _SAMPLE_LINE
        result = self.parser.parse(raw)
        assert len(result) == 1
        finding = result[0]
        assert finding["type"] == "DEFAULT_CREDENTIALS"
        assert finding["severity"] == "HIGH"
        assert finding["endpoint"] == "http://127.0.0.1:18771/login"
        assert finding["evidence"]["username"] == "admin"
        assert finding["evidence"]["password"] == "password123"
        assert finding["tool"] == "hydra"

    def test_clean_negative_has_no_findings(self):
        raw = (
            "hydra: 30 credential pair(s) tested against http://127.0.0.1:1/login — "
            "no valid credentials found. Clean negative."
        )
        assert self.parser.parse(raw) == []

    def test_dedupes_repeated_pair(self):
        raw = _SAMPLE_LINE + "\n" + _SAMPLE_LINE
        assert len(self.parser.parse(raw)) == 1
