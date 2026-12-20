"""Tests for parsers.parsers.injector — Category: parser"""

from parsers.parsers.injector import InjectorParser


class TestInjectorParser:
    """Tests for the InjectorParser parser."""

    def setup_method(self):
        self.parser = InjectorParser()

    def test_empty_input(self):
        assert self.parser.parse("") == []

    def test_malformed_input(self):
        assert self.parser.parse("NOT A VALID INPUT") == []

    def test_parses_ssti_block(self):
        raw = (
            "sqlmap identified the following injection point(s):\n"
            "URL: http://127.0.0.1:5000/search?q=1\n"
            "Parameter: q\n"
            "Type: SSTI\n"
            "Title: [injector] ssti: jinja/twig {{7*7}} evaluated 49 server-side\n"
            "Payload: MARK{{7*7}}MARK\n"
        )
        result = self.parser.parse(raw)
        assert len(result) == 1
        assert result[0]["type"] == "SSTI"
        assert result[0]["evidence"]["parameter"] == "q"
        assert result[0]["tool"] == "injector"

    def test_maps_nosql_and_ldap_types(self):
        raw = (
            "sqlmap identified the following injection point(s):\n"
            "URL: http://127.0.0.1:5000/find\n"
            "Parameter: name\n"
            "Type: NOSQL\n"
            "Title: [injector] nosql: operator $ne changed the response status 401->200\n"
            "Payload: {\"name\": {\"$ne\": null}}\n"
            "URL: http://127.0.0.1:5000/ldap\n"
            "Parameter: u\n"
            "Type: LDAP\n"
            "Title: [injector] ldap: wildcard * changed the response status 401->200\n"
            "Payload: *\n"
        )
        types = [finding["type"] for finding in self.parser.parse(raw)]
        assert types == ["NOSQL_INJECTION", "LDAP_INJECTION"]

    def test_clean_negative_has_no_findings(self):
        raw = (
            "injector: 1 request template(s) tested with deterministic "
            "differentials — target does not seem injectable. Clean negative."
        )
        assert self.parser.parse(raw) == []
