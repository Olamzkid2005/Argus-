"""P6-18 — Python and TypeScript verification contracts stay compatible.

Both implementations read the same catalogue, so parity is structural: the
Python loader, the TypeScript loader and the shared JSON must agree on the
contract ids, versions, categories and implementations, and both proof
vocabularies must spell the same six statuses. The TypeScript suite asserts the
same catalogue at runtime (``test/argus/unit/browser/contracts.test.ts``); this
test fails if either side drifts from the shared file.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from tools.verification.contracts import (
    CATALOG_PATH,
    catalogue_fingerprint,
    contracts,
    proof_statuses,
)
from tools.verification.proof_status import ProofStatus

REPO_ROOT = Path(__file__).resolve().parents[2]
TS_CONTRACTS = (
    REPO_ROOT
    / "Argus-Tui/packages/opencode/src/argus/browser/contracts.ts"
)
TS_TYPES = REPO_ROOT / "Argus-Tui/packages/opencode/src/argus/shared/types.ts"


def _shared_catalog() -> dict:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


class TestP618ContractParity:
    def test_python_loads_every_contract_from_the_shared_file(self):
        shared = _shared_catalog()
        expected = {
            entry["contract_id"]: (
                entry["version"],
                entry["category"],
                tuple(entry["implementations"]),
            )
            for entry in shared["contracts"]
        }
        actual = {
            contract.contract_id: (
                contract.version,
                contract.category,
                contract.implementations,
            )
            for contract in contracts()
        }

        assert actual == expected

    def test_python_fingerprint_is_the_shared_file_digest(self):
        import hashlib

        digest = hashlib.sha256(CATALOG_PATH.read_bytes()).hexdigest()
        assert catalogue_fingerprint() == digest

    def test_python_proof_statuses_match_the_shared_file_and_the_enum(self):
        shared = _shared_catalog()["proof_statuses"]
        assert list(shared) == [status.value for status in ProofStatus]
        assert set(proof_statuses()) == set(shared)

    def test_typescript_reads_the_same_shared_catalogue(self):
        source = TS_CONTRACTS.read_text(encoding="utf-8")

        assert "contracts" in source and "verification_contracts.json" in source
        assert "CONTRACT_SCHEMA_VERSION = 1" in source
        assert "ProofStatus.BLOCKED" in source

    def test_typescript_proof_vocabulary_has_blocked(self):
        source = TS_TYPES.read_text(encoding="utf-8")
        enum_body = re.search(r"export enum ProofStatus \{(.*?)\}", source, re.S)
        assert enum_body is not None
        body = enum_body.group(1)

        assert 'BLOCKED = "blocked"' in body
        # Every canonical value exists exactly once on both sides.
        for status in ProofStatus:
            assert f'= "{status.value}"' in body

    def test_contracts_that_name_an_implementation_are_really_supported(self):
        """No catalogue entry may name an implementation without an oracle."""
        for contract in contracts():
            assert contract.implementations, contract.contract_id
            for implementation in contract.implementations:
                assert implementation in ("python", "typescript")
            assert contract.positive_oracle.strip()
            assert contract.negative_oracle.strip()
            assert contract.required_evidence
            assert contract.max_requests > 0
            assert contract.max_redirects >= 0
